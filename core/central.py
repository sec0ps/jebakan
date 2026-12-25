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
Optional connection to a central server (docs/PROTOCOL.md).

Every connection is opened from here, over TLS that trusts only the server's own CA, which is
pinned by the enrollment token. After enrollment the honeypot proves itself with a client
certificate. Losing the server costs nothing locally: events stay in the database and are sent
when it is back. The server can change settings and pick from a fixed list of commands. It
cannot run code, open a shell, read arbitrary files or change the local console's own access.
"""

import base64
import gzip
import hashlib
import hmac
import json
import logging
import os
import random
import re
import shutil
import socket
import ssl
import tempfile
import threading
import time
import uuid
import warnings
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

log = logging.getLogger("honeypot.central")
PROTOCOL = "1.0"
PREFIX = "jebakan1."
TIMEOUT = 20
BATCH_EVENTS, BATCH_BYTES = 500, 2 << 20
COMMANDS = ("start_service", "stop_service", "restart_service", "disconnect_session", "upload_capture", "upload_recording", "unenroll")


class CentralError(Exception):
    """Message is shown to the operator."""


class Revoked(Exception):
    pass


def https_url(url):
    u = urlsplit(url)
    if u.scheme != "https" or not u.hostname or u.username or u.password:
        raise CentralError("The server address must be https, without credentials in it")
    return url.rstrip("/")


def decode_token(text):
    """jebakan1.<base64url JSON>: u server URL, h CA SHA-256, i token id, s secret, x expiry."""
    text = "".join((text or "").split())
    if not text.startswith(PREFIX):
        raise CentralError("That is not a Jebakan enrollment token")
    try:
        body = text[len(PREFIX):]
        d = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        t = {"url": https_url(str(d["u"])), "ca": str(d["h"]).lower(), "id": str(d["i"]), "secret": str(d["s"]), "expires": int(d["x"])}
    except (ValueError, KeyError, TypeError):
        raise CentralError("The token is damaged. Copy it again from the central server") from None
    if not re.fullmatch(r"[0-9a-f]{64}", t["ca"]) or len(t["secret"]) < 32:
        raise CentralError("The token is damaged. Copy it again from the central server")
    if time.time() >= t["expires"]:
        raise CentralError("The token has expired. Issue a new one on the central server")
    return t


def ca_fingerprint(pem):
    m = re.search(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", pem, re.S)
    if not m:
        raise CentralError("The server did not return a CA certificate")
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(m[0])).hexdigest()


def problem(r):
    """Reason from an RFC 9457 problem body, or the status code."""
    try:
        d = r.json()
        return str(d.get("detail") or d.get("title"))[:300]
    except (ValueError, AttributeError):
        return f"HTTP {r.status_code}"


class Identity:
    """Key, certificate, pinned CA and server address, in one 0700 folder."""

    def __init__(self, folder):
        self.dir = folder
        # key and certificate share a file, so replacing it can never leave a mismatched pair
        self.pem, self.ca, self.state = (os.path.join(folder, n) for n in ("client.pem", "ca.pem", "identity.json"))

    def write(self, path, data, mode=0o600):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir)
        with os.fdopen(fd, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
        os.chmod(tmp, mode)
        os.replace(tmp, path)

    def load(self):
        try:
            with open(self.state) as f:
                d = json.load(f)
            return d if all(os.path.exists(p) for p in (self.pem, self.ca)) else None
        except (OSError, ValueError):
            return None

    def stamp(self):
        """Changes whenever another process enrolls or unenrolls this copy."""
        try:
            return os.stat(self.state).st_mtime_ns
        except OSError:
            return 0

    def new_key(self):
        """(PEM private key, PEM CSR). The key never leaves this machine."""
        k = ec.generate_private_key(ec.SECP256R1())
        csr = x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, socket.gethostname()[:64] or "jebakan")])).sign(k, hashes.SHA256())
        return (k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
                csr.public_bytes(serialization.Encoding.PEM).decode())

    def wipe(self):
        for p in (self.state, self.pem, self.ca):
            try:
                os.unlink(p)
            except FileNotFoundError:
                pass

    @staticmethod
    def check_pair(key_pem, cert_pem):
        """The certificate must be for our key. Returns its expiry."""
        try:
            cert = x509.load_pem_x509_certificate(cert_pem.encode())
            pub = lambda k: k.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            if pub(cert.public_key()) != pub(serialization.load_pem_private_key(key_pem, None).public_key()):
                raise ValueError
        except (ValueError, TypeError):
            raise CentralError("The server returned a certificate that does not match this honeypot's key") from None
        end = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=timezone.utc)
        return end.timestamp()


def enroll(folder, token_text, version):
    """Trade a one-time token for a client certificate."""
    ids, t = Identity(folder), decode_token(token_text)
    if ids.load():
        raise CentralError("This honeypot is already connected. Disconnect it first")
    head = {"X-Jebakan-Protocol": PROTOCOL, "X-Jebakan-Version": version}
    try:
        # Unverified on purpose: nothing is trusted yet, and the answer is used only if it matches the hash in the token.
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            r = requests.get(t["url"] + "/v1/ca.pem", verify=False, timeout=TIMEOUT, headers=head)
        if r.status_code != 200:
            raise CentralError(f"The server did not provide its CA certificate: {problem(r)}")
        if not hmac.compare_digest(ca_fingerprint(r.text), t["ca"]):
            raise CentralError("The server's CA does not match the token. Either the token is for another server or the connection is being intercepted")
        ids.write(ids.ca, r.text, 0o644)
        key, csr = ids.new_key()
        r = requests.post(t["url"] + "/v1/enroll", verify=ids.ca, timeout=TIMEOUT, headers=head,
                          json={"token_id": t["id"], "token_secret": t["secret"], "csr_pem": csr, "hostname": socket.gethostname(), "version": version})
        if r.status_code != 200:
            raise CentralError(f"The server refused: {problem(r)}")
        d = r.json()
        end = ids.check_pair(key, d["client_cert_pem"])
        state = {"honeypot_id": str(uuid.UUID(str(d["honeypot_id"]))), "url": https_url(d.get("api_url") or t["url"]), "not_after": end, "interval": int(d.get("heartbeat_interval_s") or 30)}
    except requests.exceptions.SSLError as e:
        ids.wipe()
        raise CentralError(f"The server's certificate was not accepted: {str(e)[:200]}") from None
    except requests.RequestException as e:
        ids.wipe()
        raise CentralError(f"Could not reach {t['url']}: {type(e).__name__}") from None
    except (KeyError, ValueError, TypeError, AttributeError):
        ids.wipe()
        raise CentralError("The server sent an incomplete reply") from None
    except CentralError:
        ids.wipe()
        raise
    ids.write(ids.pem, key + d["client_cert_pem"].encode())
    ids.write(ids.state, json.dumps(state))               # last: its presence means enrolled
    return state


class Backoff:
    """Exponential with full jitter, 2 to 300 seconds, so a fleet does not return all at once."""

    def __init__(self):
        self.n, self.at = 0, 0

    def ready(self):
        return time.time() >= self.at

    def ok(self):
        self.n = self.at = 0

    def fail(self, r=None):
        self.n += 1
        wait = random.uniform(1, min(300, 2 * 2 ** min(self.n, 9)))
        try:
            wait = max(wait, min(float(r.headers.get("Retry-After")), 3600)) if r is not None else wait
        except (TypeError, ValueError):
            pass
        self.at = time.time() + wait


class Central:
    """The connection, on its own thread. Does nothing until the honeypot is enrolled."""

    def __init__(self, cfg, hub, manager, version, folder):
        self.cfg, self.hub, self.mgr, self.version = cfg, hub, manager, version
        self.ids = Identity(folder)
        self.stop_event, self.wake = threading.Event(), threading.Event()
        self.lock = threading.Lock()
        self._load()
        self.thread = threading.Thread(target=self._run, daemon=True, name="central")
        self.thread.start()

    def _load(self):
        self.stamp, self.id = self.ids.stamp(), self.ids.load()
        self.error, self.last_ok, self.renew_at, self.next_beat, self.want = "", 0, None, 0, 0
        self.beat, self.events, self.conf = Backoff(), Backoff(), Backoff()
        if self.id and self.meta("central_id") != self.id["honeypot_id"]:
            # a new enrollment starts with what happens from now on
            with self.hub.db() as db:
                top = db.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
            for k, v in (("central_id", self.id["honeypot_id"]), ("central_ack", top), ("central_config", 0), ("central_state", "none"),
                         ("central_error", ""), ("central_rejected", 0), ("central_revoked", 0), ("central_done", "[]"), ("central_results", "[]")):
                self.meta(k, v)
        self.http = requests.Session()
        self.http.headers.update({"X-Jebakan-Protocol": PROTOCOL, "X-Jebakan-Version": self.version})

    def meta(self, key, value=None):
        with self.hub.db() as db:
            if value is not None:
                db.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (key, str(value)))
                return value
            r = db.execute("SELECT v FROM meta WHERE k=?", (key,)).fetchone()
            return r[0] if r else None

    def num(self, key):
        return int(self.meta(key) or 0)

    def managed(self):
        """True once the server has supplied a configuration. Local edits would be overwritten, so they are refused."""
        return bool(self.id) and self.num("central_config") > 0

    def status(self):
        me = self.id
        if not me:
            return {"enrolled": False}
        ack = self.num("central_ack")
        with self.hub.db() as db:
            backlog = db.execute("SELECT COUNT(*) FROM events WHERE id>?", (ack,)).fetchone()[0]
        return {"enrolled": True, "url": me["url"], "honeypot_id": me["honeypot_id"], "revoked": bool(self.num("central_revoked")), "last_contact": self.last_ok or None,
                "error": self.error, "backlog": backlog, "managed": self.managed(), "config_version": self.num("central_config"), "certificate_expires": me["not_after"]}

    # --- operator actions ---------------------------------------------------
    def enroll(self, token):
        with self.lock:
            enroll(self.ids.dir, token, self.version)
            self._load()
        self.wake.set()

    def unenroll(self):
        """Forget the server. Settings it applied stay as they are and become editable again."""
        with self.lock:
            self.ids.wipe()
            self.meta("central_id", "")
            self._load()

    # --- loop ---------------------------------------------------------------
    def _run(self):
        while not self.stop_event.is_set():
            try:
                with self.lock:
                    if self.ids.stamp() != self.stamp:    # --enroll or --unenroll ran in another process
                        self._load()
                    if self.id and not self.num("central_revoked"):
                        self._step()
            except Revoked as e:
                self.meta("central_revoked", 1)
                self.error = f"The server no longer accepts this honeypot: {e}"
                log.error("%s. Nothing more will be sent until it is enrolled again", self.error)
            except requests.RequestException as e:
                self.error = f"Cannot reach the server ({type(e).__name__})"
            except Exception:
                log.exception("central connection error")
                self.stop_event.wait(10)
            self.wake.wait(1)
            self.wake.clear()

    def close(self):
        self.stop_event.set()
        self.wake.set()
        self.thread.join(3)

    def _step(self):
        now = time.time()
        if now >= self.next_beat and self.beat.ready():
            self._heartbeat()
        self._results()
        if self.want > self.num("central_config") and self.want != self.num("central_rejected") and self.conf.ready():
            self._fetch_config()
        if self.events.ready() and self.last_ok:
            self._send_events()
        if self.renew_at and now >= self.renew_at:
            self._renew()

    def call(self, method, path, backoff, **kw):
        """One request. verify is passed every time: requests lets REQUESTS_CA_BUNDLE override a session's own setting."""
        kw.setdefault("timeout", TIMEOUT)
        try:
            r = self.http.request(method, self.id["url"] + path, verify=self.ids.ca, cert=self.ids.pem, allow_redirects=False, **kw)
        except requests.RequestException:
            backoff.fail()
            raise
        if r.status_code == 403:
            raise Revoked(problem(r))
        if r.status_code == 426:
            raise Revoked(f"it no longer supports protocol {PROTOCOL}")
        if r.status_code == 429 or r.status_code >= 500:
            backoff.fail(r)
        else:
            backoff.ok()
        return r

    def _heartbeat(self):
        live = self.mgr.live()
        c = self.cfg.snapshot()
        with self.hub.db() as db:
            last = db.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
        body = {"time": datetime.now(timezone.utc).isoformat(), "uptime_s": int(time.time() - self.hub.started), "version": self.version, "hostname": socket.gethostname(),
                "persona": {k: c["deception"]["system_info"][k] for k in ("hostname", "os")},
                "services": {n: {"port": s["port"], "enabled": s["enabled"], "level": s["interaction_level"], "running": n in live, "sessions": len(live.get(n, [])), "error": self.mgr.errors.get(n)} for n, s in c["services"].items()},
                "config": {"version": self.num("central_config"), "state": self.meta("central_state"), "error": self.meta("central_error")},
                "events": {"stream": self.meta("stream"), "last_seq": last, "acked_seq": self.num("central_ack"), "dropped": self.hub.dropped},
                "disk_free_mb": shutil.disk_usage(os.path.dirname(self.hub.db_path)).free >> 20, "certificate_expires": datetime.fromtimestamp(self.id["not_after"], timezone.utc).isoformat()}
        r = self.call("POST", "/v1/honeypot/heartbeat", self.beat, json=body)
        if r.status_code != 200:
            self.error = f"The server refused the heartbeat: {problem(r)}"
            self.next_beat = time.time() + 30
            return
        d = r.json()
        self.next_beat = time.time() + max(5, min(int(d.get("heartbeat_interval_s") or self.id["interval"]), 3600))
        self.want = int(d.get("config_version") or 0)
        self.last_ok, self.error = time.time(), ""
        if d.get("renew_after"):
            self.renew_at = datetime.fromisoformat(str(d["renew_after"]).replace("Z", "+00:00")).timestamp()
        for cmd in (d.get("commands") or [])[:50]:
            if isinstance(cmd, dict):
                self._command(cmd)
                if not self.id:
                    return

    def _send_events(self):
        ack = self.num("central_ack")
        with self.hub.db() as db:
            rows = [dict(r) for r in db.execute("SELECT * FROM events WHERE id>? ORDER BY id LIMIT ?", (ack, BATCH_EVENTS))]
        if not rows:
            return
        events, size = [], 0
        for r in rows:
            e = {"seq": r["id"], "time": datetime.fromtimestamp(r["ts"], timezone.utc).isoformat(), "service": r["service"], "kind": r["kind"], "event": r["command"], "source_ip": r["ip"],
                 "source_port": r["port"], "session": r["session"], "risk": r["risk"], "anomaly": bool(r["anomaly"]), "data": json.loads(r["data"])}
            size += len(r["data"]) + len(r["command"]) + 300
            if events and size > BATCH_BYTES:
                break
            events.append(e)
        body = gzip.compress(json.dumps({"stream": self.meta("stream"), "events": events}).encode())
        r = self.call("POST", "/v1/honeypot/events", self.events, data=body, headers={"Content-Type": "application/json", "Content-Encoding": "gzip"})
        if r.status_code == 200:
            got = int(r.json().get("ack_seq", ack))
            if ack < got <= events[-1]["seq"]:
                self.meta("central_ack", got)
                if len(rows) == BATCH_EVENTS:
                    self.wake.set()
            else:
                self.events.fail()
        elif r.status_code < 500 and r.status_code != 429:
            # resending would fail the same way and block everything behind it; the events stay in the local database
            log.error("server refused events %s to %s: %s", events[0]["seq"], events[-1]["seq"], problem(r))
            self.meta("central_ack", events[-1]["seq"])

    def _fetch_config(self):
        v = self.want
        r = self.call("GET", f"/v1/honeypot/config/{v}", self.conf)
        if r.status_code != 200:
            self.conf.fail(r)
            return
        try:
            d = r.json()
            if not isinstance(d, dict) or d.get("version") != v:
                raise ValueError("the document is not the version that was asked for")
            self.cfg.apply_document(d)
        except ValueError as e:
            self.meta("central_rejected", v)
            self.meta("central_state", "rejected")
            self.meta("central_error", str(e)[:500])
            self.hub.log_attack("central", "system", 0, "config_rejected", {"version": v, "error": str(e)[:500]}, kind="system")
        else:
            self.meta("central_config", v)
            self.meta("central_state", "applied")
            self.meta("central_error", "")
            self.hub.log_attack("central", "system", 0, "config_applied", {"version": v}, kind="system")
            self.mgr.sync_enabled()
        self.next_beat = 0

    # --- commands -----------------------------------------------------------
    def _command(self, c):
        cid, kind, args = str(c.get("id", ""))[:64], c.get("type"), c.get("args") if isinstance(c.get("args"), dict) else {}
        done = json.loads(self.meta("central_done") or "[]")
        if not re.fullmatch(r"[\w-]{1,64}", cid) or cid in done:
            return
        self.meta("central_done", json.dumps((done + [cid])[-500:]))      # before running: a crash must not repeat it
        status, detail = "done", ""
        try:
            if c.get("expires_at") and datetime.fromisoformat(str(c["expires_at"]).replace("Z", "+00:00")).timestamp() < time.time():
                status = "expired"
            elif kind not in COMMANDS:
                status, detail = "failed", "unknown command"
            elif kind == "unenroll":
                self._result(cid, "done", "")
                self._results()
                log.warning("disconnected by the central server")
                self.ids.wipe()
                self.meta("central_id", "")
                self._load()
                return
            else:
                detail = getattr(self, "_do_" + kind)(args) or ""
        except (CentralError, ValueError, TypeError) as e:
            status, detail = "failed", str(e)[:300]
        self.hub.log_attack("central", "system", 0, "command", {"id": cid, "type": str(kind)[:40], "args": args, "status": status}, kind="system")
        self._result(cid, status, detail)

    def _result(self, cid, status, detail):
        q = json.loads(self.meta("central_results") or "[]")
        self.meta("central_results", json.dumps((q + [{"id": cid, "status": status, "detail": detail}])[-500:]))

    def _results(self):
        q = json.loads(self.meta("central_results") or "[]")
        while q and self.beat.ready():
            r = self.call("POST", f"/v1/honeypot/commands/{q[0]['id']}/result", self.beat, json=q[0])
            if r.status_code == 429 or r.status_code >= 500:
                return
            q.pop(0)
            self.meta("central_results", json.dumps(q))

    def _service(self, args):
        n = args.get("service")
        if n not in self.cfg.data["services"]:
            raise CentralError("no such service")
        return n

    def _do_start_service(self, args):
        n = self._service(args)
        if not self.mgr.start(n):
            raise CentralError(self.mgr.errors.get(n, "did not start"))

    def _do_stop_service(self, args):
        self.mgr.stop(self._service(args))

    def _do_restart_service(self, args):
        n = self._service(args)
        if not self.mgr.restart(n):
            raise CentralError(self.mgr.errors.get(n, "did not start"))

    def _do_disconnect_session(self, args):
        if not self.mgr.kick(str(args.get("session"))):
            raise CentralError("the session has ended")

    def _upload(self, path, url):
        try:
            with open(path, "rb") as f:
                r = self.call("PUT", url, Backoff(), data=f, timeout=300, headers={"Content-Type": "application/octet-stream"})
        except FileNotFoundError:
            raise CentralError("no longer stored") from None
        except requests.RequestException as e:
            raise CentralError(f"upload failed: {type(e).__name__}") from None
        if r.status_code not in (200, 201, 204):
            raise CentralError(f"upload refused: {problem(r)}")

    def _do_upload_capture(self, args):
        h = str(args.get("sha256", ""))
        if not re.fullmatch(r"[0-9a-f]{64}", h):
            raise CentralError("sha256 is malformed")
        self._upload(os.path.join(self.hub.capture_dir, h), f"/v1/honeypot/captures/{h}")

    def _do_upload_recording(self, args):
        s = str(args.get("session", ""))
        if not re.fullmatch(r"[0-9a-f]{16}", s):
            raise CentralError("session is malformed")
        self._upload(os.path.join(self.hub.tty_dir, s + ".cast"), f"/v1/honeypot/recordings/{s}")

    # --- certificate --------------------------------------------------------
    def _renew(self):
        self.renew_at = time.time() + 3600                # retry hourly until it works
        key, csr = self.ids.new_key()
        r = self.call("POST", "/v1/honeypot/renew", self.beat, json={"csr_pem": csr})
        if r.status_code != 200:
            log.warning("certificate renewal refused: %s", problem(r))
            return
        try:
            cert = r.json()["client_cert_pem"]
            end = Identity.check_pair(key, cert)
        except (CentralError, KeyError, ValueError, TypeError) as e:
            log.warning("certificate renewal failed: %s", e)
            return
        self.ids.write(self.ids.pem, key + cert.encode())
        self.id["not_after"] = end
        self.ids.write(self.ids.state, json.dumps(self.id))
        self.stamp, self.renew_at = self.ids.stamp(), None
        self.http.close()
        log.info("client certificate renewed")
