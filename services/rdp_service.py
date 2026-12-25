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
RDP: X.224 negotiation, TLS, and Network Level Authentication (CredSSP/NTLM).

The username cookie, workstation, domain and a crackable NetNTLMv2 hash are what the client
actually sent. RDP never reveals a cleartext password at this stage, so none is reported.
"""

import datetime
import os
import re
import ssl
import struct

from services.base_service import BaseService


def der(tag, body):
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else b"\x81" + bytes([n]) if n < 256 else b"\x82" + struct.pack(">H", n)) + body


def certificate(folder, cn):
    """Self-signed certificate like the one Windows generates; cached per computer name."""
    path = os.path.join(folder, "rdp_" + re.sub(r"[^\w.-]", "_", cn) + ".pem")
    if not os.path.exists(path):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization as ser
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        key = rsa.generate_private_key(65537, 2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn[:64])])
        start = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=40)
        cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()) \
            .not_valid_before(start).not_valid_after(start + datetime.timedelta(days=182)).sign(key, hashes.SHA256())
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.TraditionalOpenSSL, ser.NoEncryption()) + cert.public_bytes(ser.Encoding.PEM))
    return path


class RDPService(BaseService):
    name = "rdp"

    def __init__(self, *a):
        super().__init__(*a)
        d = os.path.join(os.path.dirname(self.hub.db_path), "keys")
        os.makedirs(d, mode=0o700, exist_ok=True)
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(certificate(d, self.sc["server_name"]))
        try:
            self.tls.set_ciphers("ALL:@SECLEVEL=0")           # old bots speak old TLS
            self.tls.minimum_version = ssl.TLSVersion.TLSv1
        except (ssl.SSLError, ValueError):
            pass

    def handle(self, sock, sess):
        h = self.recvn(sock, 4)
        if h[0] != 3:
            sess.log("rdp_not_tpkt", raw=h.hex())
            return
        pdu = self.recvn(sock, struct.unpack(">H", h[2:])[0] - 4, 4096)
        cookie = re.search(rb"mstshash=([^\r\n]{1,100})", pdu)
        want = struct.unpack("<I", pdu[-4:])[0] if len(pdu) >= 14 and pdu[-8:-4] == b"\x01\x00\x08\x00" else 0
        user = cookie[1].decode("latin1") if cookie else None
        sess.log("rdp_connect", kind="auth" if user else "info", username=user, requested_protocols=want,
                 nla=bool(want & 2), tls=bool(want & 1))
        if not want & 2:
            # the reply a server with NLA enforced gives: HYBRID_REQUIRED_BY_SERVER
            sock.sendall(b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x03\x00\x08\x00\x05\x00\x00\x00")
            return
        sock.sendall(b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x1f\x08\x00\x02\x00\x00\x00")
        try:
            t = self.tls.wrap_socket(sock.dup(), server_side=True)
        except (ssl.SSLError, OSError) as e:
            sess.log("rdp_tls_failed", error=str(e)[:200])
            return
        with t:
            t.settimeout(30)
            self.nla(t, sess)

    def read_ts(self, t):
        h = self.recvn(t, 2)
        n = h[1]
        if n & 0x80:
            n = int.from_bytes(self.recvn(t, n & 0x7f, 4), "big")
        body = self.recvn(t, n, 65536)
        ver = re.search(rb"\xa0\x03\x02\x01(.)", body[:8], re.S)
        i = body.find(b"NTLMSSP\0")
        return ver[1][0] if ver else 2, body[i:] if i >= 0 else b""

    def nla(self, t, sess):
        ver, m1 = self.read_ts(t)
        if len(m1) < 16 or m1[8] != 1:
            sess.log("rdp_non_ntlm_auth")
            return
        challenge = os.urandom(8)
        nb = self.sc["domain"].upper()[:15] or self.sc["server_name"].upper()[:15]
        host = self.sc["server_name"]
        u16 = lambda s: s.encode("utf-16-le")
        av = lambda i, b: struct.pack("<HH", i, len(b)) + b
        ft = int((datetime.datetime.now(datetime.timezone.utc) - datetime.datetime(1601, 1, 1, tzinfo=datetime.timezone.utc)).total_seconds() * 1e7)
        info = av(2, u16(nb)) + av(1, u16(host.upper()[:15])) + av(4, u16("corp.local")) + av(3, u16(host.lower() + ".corp.local")) + av(7, struct.pack("<Q", ft)) + av(0, b"")
        try:
            v = [int(x) for x in self.sc["os_version"].split(".")]
            osver = struct.pack("<BBH3xB", v[0], v[1], v[2], 15)
        except (ValueError, IndexError, struct.error):
            osver = struct.pack("<BBH3xB", 10, 0, 17763, 15)
        name = u16(nb)
        m2 = b"NTLMSSP\0" + struct.pack("<IHHII", 2, len(name), len(name), 56, 0xe28a8215) + challenge + bytes(8) \
            + struct.pack("<HHI", len(info), len(info), 56 + len(name)) + osver + name + info
        head = der(0xa0, der(2, bytes([min(ver, 6)])))
        t.sendall(der(0x30, head + der(0xa1, der(0x30, der(0x30, der(0xa0, der(4, m2)))))))
        _, m3 = self.read_ts(t)
        if len(m3) < 64 or m3[8] != 3:
            sess.log("rdp_auth_incomplete")
            return

        def field(off):
            n, _, o = struct.unpack_from("<HHI", m3, off)
            return m3[o:o + n]
        nt, uni = field(20), struct.unpack_from("<I", m3, 60)[0] & 1
        dec = lambda b: b.decode("utf-16-le" if uni else "latin1", "replace")
        dom, user, ws = dec(field(28)), dec(field(36)), dec(field(44))
        if len(nt) > 24:
            hsh, kind = f"{user}::{dom}:{challenge.hex()}:{nt[:16].hex()}:{nt[16:].hex()}", "NetNTLMv2"
        else:
            hsh, kind = f"{user}::{dom}:{field(12).hex()}:{nt.hex()}:{challenge.hex()}", "NetNTLMv1"
        self.login(sess, user, None, domain=dom, workstation=ws, hash=hsh, hash_type=kind)
        # TSRequest.errorCode = STATUS_LOGON_FAILURE
        t.sendall(der(0x30, head + (der(0xa4, der(2, b"\xc0\x00\x00\x6d")) if ver >= 3 else b"")))
