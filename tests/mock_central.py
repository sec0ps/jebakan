# =============================================================================
# Jebakan - Python-Based Honeypot System
# =============================================================================
#
# Author: Keith Pachulski
# Company: Red Cell Security, LLC
# Email: keith@redcellsecurity.org
# Website: www.redcellsecurity.org
#
# Copyright (c) 2025 Keith Pachulski. All rights reserved.
#
# License: This software is licensed under the MIT License.
#          You are free to use, modify, and distribute this software
#          in accordance with the terms of the license.
#
# Purpose: This module is part of the Jebakan honeypot system, designed to
#          create convincing decoy systems to attract and detect attackers.
#          It provides service emulation, attack logging, and threat intelligence
#          gathering capabilities for cybersecurity research and network protection.
#
# DISCLAIMER: This software is provided "as-is," without warranty of any kind,
#             express or implied, including but not limited to the warranties
#             of merchantability, fitness for a particular purpose, and non-infringement.
#             In no event shall the authors or copyright holders be liable for any claim,
#             damages, or other liability, whether in an action of contract, tort, or otherwise,
#             arising from, out of, or in connection with the software or the use or other dealings
#             in the software.
#
# =============================================================================
#!/usr/bin/env python3
"""
Reference central server for tests: its own CA, one mutual-TLS listener, state in memory.

Run it by hand to try a honeypot against it:

    python3 tests/mock_central.py            prints an enrollment token and what arrives
"""

import base64
import datetime
import gzip
import hashlib
import http.server
import ipaddress
import json
import os
import re
import secrets
import ssl
import sys
import tempfile
import threading
import time
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

NOW = lambda: datetime.datetime.now(datetime.timezone.utc)
PEM = serialization.Encoding.PEM


class CA:
    """Certificates that pass Python 3.13's strict checks: key identifiers, key usage, basic constraints."""

    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Jebakan test CA")])
        self.cert = self._build(self.name, self.key.public_key(), 3650, ca=True)
        self.pem = self.cert.public_bytes(PEM).decode()
        self.fingerprint = hashlib.sha256(self.cert.public_bytes(serialization.Encoding.DER)).hexdigest()

    def _build(self, subject, public, days, ca=False, server=False):
        b = x509.CertificateBuilder().subject_name(subject).issuer_name(self.name).public_key(public).serial_number(x509.random_serial_number()) \
            .not_valid_before(NOW() - datetime.timedelta(minutes=5)).not_valid_after(NOW() + datetime.timedelta(days=days)) \
            .add_extension(x509.BasicConstraints(ca, None), True).add_extension(x509.SubjectKeyIdentifier.from_public_key(public), False) \
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()), False) \
            .add_extension(x509.KeyUsage(not ca, False, False, False, False, ca, ca, False, False), True)
        if not ca:
            b = b.add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), False)
        if server:
            b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
        return b.sign(self.key, hashes.SHA256())

    def server(self):
        k = ec.generate_private_key(ec.SECP256R1())
        c = self._build(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]), k.public_key(), 90, server=True)
        return k.private_bytes(PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()) + c.public_bytes(PEM)

    def client(self, csr_pem, honeypot_id):
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        if not csr.is_signature_valid:
            raise ValueError("bad CSR")
        return self._build(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, honeypot_id)]), csr.public_key(), 90).public_bytes(PEM).decode()


class MockCentral:
    def __init__(self, port=0, limit=2, interval=5):
        self.ca, self.limit, self.interval = CA(), limit, interval
        self.tokens, self.pots, self.configs, self.uploads = {}, {}, {}, {}
        self.down = False
        srv = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a):
                pass

            def reply(self, status, body=None):
                raw = body.encode() if isinstance(body, str) else b"" if body is None else json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do(self):
                raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.headers.get("Transfer-Encoding") == "chunked":
                    raw = b""
                    while n := int(self.rfile.readline(), 16):
                        raw += self.rfile.read(n)
                        self.rfile.readline()
                    self.rfile.readline()
                if srv.down:
                    return self.reply(503)
                if self.headers.get("Content-Encoding") == "gzip":
                    raw = gzip.decompress(raw)
                cert = self.connection.getpeercert()
                who = dict(x[0] for x in cert["subject"])["commonName"] if cert else None
                self.reply(*srv.route(self.command, self.path, raw, who))
            do_GET = do_POST = do_PUT = do

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        with tempfile.TemporaryDirectory() as d:
            for n, b in (("s.pem", self.ca.server()), ("ca.pem", self.ca.pem.encode())):
                with open(os.path.join(d, n), "wb") as f:
                    f.write(b)
            ctx.load_cert_chain(os.path.join(d, "s.pem"))
            ctx.load_verify_locations(os.path.join(d, "ca.pem"))
        ctx.verify_mode = ssl.CERT_OPTIONAL               # the two enrollment routes have no client certificate yet
        self.http = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.http.socket = ctx.wrap_socket(self.http.socket, server_side=True)
        self.url = f"https://127.0.0.1:{self.http.server_port}"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    def token(self, ttl=3600, ca=None):
        t = {"u": self.url, "h": ca or self.ca.fingerprint, "i": secrets.token_urlsafe(9), "s": secrets.token_urlsafe(32), "x": int(time.time()) + ttl}
        self.tokens[t["i"]] = hashlib.sha256(t["s"].encode()).hexdigest()
        return "jebakan1." + base64.urlsafe_b64encode(json.dumps(t).encode()).rstrip(b"=").decode()

    def command(self, pot, type, args=None, expires_in=600):
        c = {"id": uuid.uuid4().hex, "type": type, "args": args or {}, "expires_at": (NOW() + datetime.timedelta(seconds=expires_in)).isoformat()}
        self.pots[pot]["commands"].append(c)
        return c["id"]

    def route(self, method, path, raw, who):
        no = lambda s, d: (s, {"status": s, "title": "Refused", "detail": d})
        if path == "/v1/ca.pem":
            return 200, self.ca.pem
        body = json.loads(raw) if raw[:1] == b"{" else {}
        if path == "/v1/enroll":
            want = self.tokens.pop(body.get("token_id"), None)
            if not want or want != hashlib.sha256(body["token_secret"].encode()).hexdigest():
                return no(401, "The token is unknown or already used")
            if sum(not p["revoked"] for p in self.pots.values()) >= self.limit:
                return no(409, f"This server's license allows {self.limit} honeypots")
            pid = str(uuid.uuid4())
            self.pots[pid] = {"revoked": False, "commands": [], "results": {}, "events": {}, "beats": [], "want": 0, "renew": None, "renewed": 0}
            return 200, {"honeypot_id": pid, "client_cert_pem": self.ca.client(body["csr_pem"], pid), "api_url": self.url, "heartbeat_interval_s": self.interval}
        pot = self.pots.get(who)
        if not pot or pot["revoked"]:
            return no(403, "This honeypot was removed")
        part = path.split("/")[3:]
        if part == ["heartbeat"]:
            pot["beats"].append(body)
            cmds, pot["commands"] = pot["commands"], []
            return 200, {"server_time": NOW().isoformat(), "heartbeat_interval_s": self.interval, "config_version": pot["want"], "renew_after": pot["renew"], "commands": cmds}
        if part == ["events"]:
            for e in body["events"]:
                pot["events"].setdefault((body["stream"], e["seq"]), e)
            return 200, {"ack_seq": body["events"][-1]["seq"]}
        if part[0] == "config":
            return 200, self.configs[int(part[1])]
        if part[0] == "commands":
            pot["results"][part[1]] = body
            return 204, None
        if part == ["renew"]:
            pot["renewed"], pot["renew"] = pot["renewed"] + 1, None
            return 200, {"client_cert_pem": self.ca.client(body["csr_pem"], who)}
        if part[0] in ("captures", "recordings") and method == "PUT":
            self.uploads[part[1]] = raw
            return 204, None
        return no(404, "Not found")


if __name__ == "__main__":
    m = MockCentral(int(sys.argv[1]) if len(sys.argv) > 1 else 9443)
    print("python3 jebakan.py --enroll", m.token())
    seen = 0
    while True:
        time.sleep(2)
        for pid, p in m.pots.items():
            for (_, seq), e in list(p["events"].items())[seen:]:
                print(pid[:8], seq, e["source_ip"], e["service"], e["kind"], re.sub(r"[^ -~]", ".", e["event"])[:100])
            seen = len(p["events"])
