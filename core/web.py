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
Web console: JSON API and static files on the standard library's HTTP server.

Everything the console shows was typed by an attacker. The API returns JSON only, the page
inserts it as text, never HTML, and the Content-Security-Policy blocks inline script as a backstop.
"""

import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import ssl
import tempfile
import threading
import time
from http.cookies import CookieError, SimpleCookie
from urllib.parse import parse_qsl, urlsplit

from core.central import CentralError
from core.config import PROFILES, SECTION_SCHEMA, SERVICE_SCHEMA, bind_address

log = logging.getLogger("honeypot.web")
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/style.css": ("style.css", "text/css; charset=utf-8"),
          **{f"/img/{n}.png": (f"img/{n}.png", "image/png") for n in ("logo", "emblem", "favicon")}}
WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")


class Access:
    """The one credential for the console: an access token, or a password once the operator sets one.
    Only a hash is stored, in its own file next to the configuration, so a token made on the command
    line works at once in a running honeypot."""

    def __init__(self, cfg):
        self.path = os.path.join(os.path.dirname(cfg.path), "console.access")

    def current(self):
        """'token:<sha256>', 'password:<salt>$<scrypt>', or an empty string."""
        try:
            with open(self.path) as f:
                return f.read().strip()
        except FileNotFoundError:
            return ""

    def method(self):
        return self.current().partition(":")[0]

    def _save(self, value):
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(self.path))       # mkstemp is 0600
        with os.fdopen(fd, "w") as f:
            f.write(value + "\n")
        os.replace(tmp, self.path)

    @staticmethod
    def _scrypt(pw, salt):
        return salt + "$" + hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=16384, r=8, p=1).hex()

    def new_token(self):
        tok = secrets.token_urlsafe(32)
        self._save("token:" + hashlib.sha256(tok.encode()).hexdigest())
        return tok

    def set_password(self, pw):
        if len(pw) < 12:
            raise ValueError("Use at least 12 characters")
        self._save("password:" + self._scrypt(pw, secrets.token_hex(16)))

    def check(self, secret):
        """The stored value if the secret matches it, otherwise an empty string."""
        stored = self.current()
        method, _, want = stored.partition(":")
        if method == "token":
            got = hashlib.sha256(secret.strip().encode()).hexdigest()
        elif method == "password":
            got = self._scrypt(secret, want.partition("$")[0])
        else:
            return ""
        return stored if hmac.compare_digest(got, want) else ""


class Problem(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status


def console_url(w):
    """Where to open the console, given the web settings."""
    ip = bind_address(w["bind_ip"])
    if ip == "0.0.0.0":                                    # every interface: name the one this machine reaches others from
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            try:
                s.connect(("192.0.2.1", 9))                # UDP connect only picks a route; nothing is sent
                shown = s.getsockname()[0]
            except OSError:
                shown = "127.0.0.1"
        return f"https://{shown}:{w['port']}/"
    return f"{'http' if ipaddress.ip_address(ip).is_loopback else 'https'}://{ip}:{w['port']}/"


class Console(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, cfg, hub, manager, version, central):
        self.cfg, self.hub, self.mgr, self.version, self.central = cfg, hub, manager, version, central
        w = cfg.snapshot()["web"]
        self.access = Access(cfg)
        self.sessions, self.fails, self.slock = {}, {}, threading.Lock()
        self.run = secrets.token_hex(8)                    # changes on every start, so an open page knows to reload itself
        self.tls = None
        ip = bind_address(w["bind_ip"])
        if not ipaddress.ip_address(ip).is_loopback:       # credentials would cross the network
            from services.rdp_service import certificate
            d = os.path.join(os.path.dirname(hub.db_path), "keys")
            os.makedirs(d, mode=0o700, exist_ok=True)
            self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            self.tls.minimum_version = ssl.TLSVersion.TLSv1_2
            self.tls.load_cert_chain(certificate(d, "jebakan-console"))
        super().__init__((ip, w["port"]), Handler)
        self.url = console_url(w)

    def finish_request(self, request, addr):
        request.settimeout(30)
        if self.tls:                                                 # handshake here, on the connection's own thread
            request = self.tls.wrap_socket(request, server_side=True)
        try:
            super().finish_request(request, addr)
        finally:
            if self.tls:
                request.close()

    def handle_error(self, request, addr):
        import sys
        e = sys.exc_info()[1]
        if not isinstance(e, (OSError, ssl.SSLError)):
            log.exception("console request failed")

    def server_bind(self):
        # HTTPServer.server_bind does a reverse DNS lookup; skip it
        socket.socket.setsockopt(self.socket, socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.socket.bind(self.server_address)
        self.server_name, self.server_port = self.server_address


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version, sys_version = "jebakan", ""

    def log_message(self, *a):
        pass

    # --- plumbing -----------------------------------------------------------
    def reply(self, status, body, ctype="application/json", headers=()):
        if not isinstance(body, bytes):
            body = json.dumps(body, default=str).encode()
        self.send_response(status)
        for k, v in (("Content-Type", ctype), ("Content-Length", str(len(body))), ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"), ("X-Frame-Options", "DENY"),
                     ("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'"), *headers):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def token(self):
        try:
            c = SimpleCookie(self.headers.get("Cookie", "")).get("jbk")
            return c.value if c else ""
        except CookieError:
            return ""

    def body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            raise Problem(400, "Bad Content-Length")
        if not 0 <= n <= 8 << 20:
            self.close_connection = True
            raise Problem(413, "Request too large")
        try:
            d = json.loads(self.rfile.read(n) or b"{}")
        except ValueError:
            raise Problem(400, "Malformed JSON")
        if not isinstance(d, dict):
            raise Problem(400, "Expected a JSON object")
        return d

    def do_GET(self):
        self.serve("GET")

    def do_POST(self):
        self.serve("POST")

    def do_PUT(self):
        self.serve("PUT")

    def serve(self, method):
        u = urlsplit(self.path)
        try:
            body = self.body() if method != "GET" else {}
            if method == "GET" and u.path in STATIC:
                name, ctype = STATIC[u.path]
                with open(os.path.join(WEB_DIR, name), "rb") as f:
                    return self.reply(200, f.read(), ctype)
            if not u.path.startswith("/api/"):
                raise Problem(404, "Not found")
            # a cross-site page cannot set this header without a CORS preflight, which is never granted
            if method != "GET" and self.headers.get("X-Jebakan") != "1":
                raise Problem(403, "Missing request header")
            parts = u.path[5:].split("/")
            if parts == ["login"] and method == "POST":
                return self.login(body)
            if parts == ["login"]:                                             # which one the sign-in page should ask for
                return self.reply(200, {"method": self.server.access.method(), "run": self.server.run})
            tok, srv = self.token(), self.server
            with srv.slock:
                end, made_with = srv.sessions.get(tok, (0, ""))
            if end <= time.time() or made_with != srv.access.current():       # a new token or password ends the old sessions
                raise Problem(401, "Sign in required")
            fn = getattr(self, f"{method.lower()}_{re.sub('[^a-z]', '', parts[0])}", None)
            if not fn:
                raise Problem(404, "Not found")
            self.query = dict(parse_qsl(u.query))
            r = fn(parts[1:], body)
            if r is not None:
                self.reply(200, r)
        except Problem as e:
            self.reply(e.status, {"error": str(e)})
        except (ValueError, CentralError) as e:    # config validation, enrollment
            self.reply(400, {"error": str(e)})
        except (OSError, ssl.SSLError):
            raise
        except Exception:
            log.exception("console API error")
            self.reply(500, {"error": "Internal error. Details are in the honeypot log."})

    # --- sign-in ------------------------------------------------------------
    def verify(self, b):
        """Check the credential in a request, slowing down repeated guesses from one source."""
        s, ip = self.server, self.client_address[0]
        with s.slock:
            n, until = s.fails.get(ip, (0, 0))
            if until > time.time():
                raise Problem(429, f"Too many attempts. Try again in {int(until - time.time()) + 1} seconds.")
            n = 0 if until else n                                                # an expired lockout starts a fresh count
            s.fails[ip] = (n + 1, time.time() + 60 if n + 1 >= 5 else 0)       # counted before checking, so parallel guesses do not slip by
        good = s.access.check(str(b.get("secret", "")))
        if not good:
            log.warning("Failed console sign-in from %s", ip)
            raise Problem(403 if self.path != "/api/login" else 401, "That password is wrong" if s.access.method() == "password" else "That access token is not valid")
        with s.slock:
            s.fails.pop(ip, None)
        return good

    def login(self, b):
        s, w = self.server, self.server.cfg.snapshot()["web"]
        good = self.verify(b)
        tok = secrets.token_urlsafe(32)
        with s.slock:
            s.sessions = {k: v for k, v in s.sessions.items() if v[0] > time.time()}
            s.sessions[tok] = (time.time() + w["session_minutes"] * 60, good)
        self.reply(200, {"ok": True}, headers=[("Set-Cookie", f"jbk={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={w['session_minutes'] * 60}" + ("; Secure" if s.tls else ""))])

    def post_logout(self, p, b):
        with self.server.slock:
            self.server.sessions.pop(self.token(), None)
        return {"ok": True}

    def post_access(self, p, b):
        """Switch to a password, or to a new access token. Every other browser is signed out."""
        s, reply = self.server, {"ok": True}
        if s.access.method() == "password":        # a token came in a link the operator may never have read
            self.verify(b)
        if p == ["password"]:
            s.access.set_password(str(b.get("new", "")))
        elif p == ["token"]:
            reply = {"token": s.access.new_token()}
        else:
            raise Problem(404, "Not found")
        with s.slock:
            t = self.token()
            s.sessions = {t: (s.sessions[t][0], s.access.current())} if t in s.sessions else {}
        self.audit("console_sign_in_changed", method=p[0])
        return reply

    # --- reading ------------------------------------------------------------
    def rows(self, sql, args=()):
        with self.server.hub.db() as db:
            return [dict(r) for r in db.execute(sql, args)]

    def num(self, key, default, lo, hi):
        try:
            return max(lo, min(hi, int(self.query.get(key, default))))
        except ValueError:
            return default

    def geo(self, rows):
        ips = list({r["ip"] for r in rows})[:900]
        g = {r["ip"]: json.loads(r["geo"]) for r in self.rows(f"SELECT ip,geo FROM sources WHERE ip IN ({','.join('?' * len(ips))})", ips)} if ips else {}
        for r in rows:
            r["geo"] = g.get(r["ip"])
        return rows

    def get_state(self, p, b):
        s = self.server
        c, live = s.cfg.snapshot(), s.mgr.live()
        return {"version": s.version, "hostname": c["deception"]["system_info"]["hostname"], "started": s.hub.started, "dropped": s.hub.dropped, "queued": s.hub.q.qsize(),
                "delivery": s.hub.delivery_error, "central": s.central.status(),
                "services": [{"name": n, "port": v["port"], "enabled": v["enabled"], "level": v["interaction_level"], "running": n in live, "live": len(live.get(n, [])), "error": s.mgr.errors.get(n)} for n, v in c["services"].items()]}

    def get_overview(self, p, b):
        now = time.time()
        since = now - 86400
        strip = {}
        for r in self.rows("SELECT service, CAST((ts-?)/900 AS INT) b, SUM(kind='connection') c, SUM(kind='login') l, SUM(kind='honeytoken') h, SUM(kind='payload') p FROM events WHERE ts>? AND kind NOT IN ('system','output') GROUP BY 1,2", (since, since)):
            strip.setdefault(r["service"], {})[min(r["b"], 95)] = [r["c"], r["l"], r["h"] + r["p"]]
        one = lambda q: self.rows(q, (since,))[0]["n"]
        J = "json_extract(data,'$.%s')"
        return {"since": since, "strip": strip,
                "totals": {"sources": one("SELECT COUNT(DISTINCT ip) n FROM events WHERE ts>? AND kind NOT IN ('system','output')"), "sessions": one("SELECT COUNT(*) n FROM sessions WHERE start>?"),
                           "logins": one("SELECT COUNT(*) n FROM events WHERE ts>? AND kind='login'"), "payloads": one("SELECT COUNT(DISTINCT sha256) n FROM captures WHERE ts>?")},
                "sources": self.geo(self.rows("SELECT ip, COUNT(*) n, MAX(risk) risk, GROUP_CONCAT(DISTINCT service) services, MAX(ts) last FROM events WHERE ts>? AND kind NOT IN ('system','output') GROUP BY ip ORDER BY n DESC LIMIT 8", (since,))),
                "credentials": self.rows(f"SELECT {J % 'username'} u, {J % 'password'} p, COUNT(*) n FROM events WHERE ts>? AND kind='auth' AND command='login_attempt' GROUP BY 1,2 ORDER BY n DESC LIMIT 8", (since,)),
                "commands": self.rows("SELECT command, COUNT(*) n FROM events WHERE ts>? AND kind='command' AND service IN ('ssh','telnet','vnc','docker','adb') AND command NOT LIKE 'docker_api%' AND command NOT LIKE 'adb_%' GROUP BY 1 ORDER BY n DESC LIMIT 8", (since,)),
                "alerts": self.rows("SELECT * FROM alerts ORDER BY id DESC LIMIT 6")}

    def where(self, cols):
        w, a = [], []
        for k in cols:
            if self.query.get(k):
                w.append(f"{k}=?")
                a.append(self.query[k])
        return w, a

    def event_filter(self):
        w, a = self.where(("service", "kind", "ip", "session"))
        if self.query.get("q"):
            w.append("(instr(lower(command),lower(?)) OR instr(lower(data),lower(?)))")
            a += [self.query["q"]] * 2
        if self.query.get("kind") not in ("system", "output"):
            w.append("kind NOT IN ('system','output')")
        return w, a

    def get_events(self, p, b):
        w, a = self.event_filter()
        if p == ["export"]:
            rows = self.rows(f"SELECT * FROM events WHERE {' AND '.join(w) or '1'} ORDER BY id DESC LIMIT 100000", a)
            body = "".join(json.dumps(dict(r, data=json.loads(r["data"]))) + "\n" for r in rows).encode()
            return self.reply(200, body, "application/x-ndjson", [("Content-Disposition", 'attachment; filename="jebakan-events.ndjson"')])
        for k, op in (("before", "<"), ("after", ">")):
            if self.query.get(k):
                w.append(f"id{op}?")
                a.append(self.num(k, 0, 0, 1 << 60))
        rows = self.rows(f"SELECT * FROM events WHERE {' AND '.join(w) or '1'} ORDER BY id DESC LIMIT ?", a + [self.num("limit", 100, 1, 500)])
        for r in rows:
            r["data"] = json.loads(r["data"])
        return {"events": self.geo(rows)}

    def get_sessions(self, p, b):
        live = {i for v in self.server.mgr.live().values() for i in v}
        if p:
            s = self.rows("SELECT * FROM sessions WHERE id=?", (p[0],))
            if not s:
                raise Problem(404, "No such session")
            ev = self.rows("SELECT id,ts,kind,command,risk,data FROM events WHERE session=? ORDER BY id LIMIT 3000", (p[0],))
            for e in ev:
                e["data"] = json.loads(e["data"])
            cast = os.path.join(self.server.hub.tty_dir, s[0]["id"] + ".cast")
            if p[1:] == ["cast"]:
                try:
                    with open(cast, "rb") as f:
                        return self.reply(200, f.read(), "application/x-asciicast", [("Content-Disposition", f'attachment; filename="jebakan-{s[0]["id"]}.cast"')])
                except FileNotFoundError:
                    raise Problem(404, "There is no recording of this session")
            return {"recorded": os.path.exists(cast), "session": dict(self.geo(s)[0], live=p[0] in live), "events": ev, "captures": self.rows("SELECT * FROM captures WHERE session=?", (p[0],))}
        w, a = self.where(("service", "ip"))
        if self.query.get("show") == "in":
            w.append("authed=1")
        elif self.query.get("show") == "active":
            w.append("commands>0")
        if self.query.get("before"):
            w.append("start<?")
            a.append(float(self.query["before"]))
        rows = self.rows(f"SELECT * FROM sessions WHERE {' AND '.join(w) or '1'} ORDER BY start DESC LIMIT 100", a)
        for r in rows:
            r["live"] = r["id"] in live
        return {"sessions": self.geo(rows)}

    def get_captures(self, p, b):
        if not p:
            return {"captures": self.rows("SELECT sha256, MIN(ts) first, MAX(ts) last, COUNT(*) n, MAX(size) size, MAX(name) name, GROUP_CONCAT(DISTINCT source) source, GROUP_CONCAT(DISTINCT ip) ips, MAX(session) session FROM captures GROUP BY sha256 ORDER BY last DESC LIMIT 300")}
        if not re.fullmatch(r"[0-9a-f]{64}", p[0]):
            raise Problem(404, "No such file")
        try:
            with open(os.path.join(self.server.hub.capture_dir, p[0]), "rb") as f:
                data = f.read() if p[1:] == ["download"] else f.read(8192)
        except FileNotFoundError:
            raise Problem(404, "That file is no longer stored")
        if p[1:] == ["download"]:
            return self.reply(200, data, "application/octet-stream", [("Content-Disposition", f'attachment; filename="{p[0][:16]}.malware"')])
        text = sum(32 <= c < 127 or c in (9, 10, 13) for c in data) > len(data) * 0.9
        return {"text": text, "preview": data.decode("latin1") if text else "\n".join(f"{i:08x}  {data[i:i + 16].hex(' '):<47}  {''.join(chr(c) if 32 <= c < 127 else '.' for c in data[i:i + 16])}" for i in range(0, min(len(data), 1024), 16))}

    def get_alerts(self, p, b):
        return {"alerts": self.rows("SELECT * FROM alerts ORDER BY id DESC LIMIT 200")}

    def get_config(self, p, b):
        return {"version": self.server.version, "sign_in": self.server.access.method(), "config": self.server.cfg.public(), "services": SERVICE_SCHEMA, "sections": SECTION_SCHEMA, "profiles": [{"id": k, "label": v["label"], "about": v["about"], "on": v["on"]} for k, v in PROFILES.items()]}

    # --- changing -----------------------------------------------------------
    def audit(self, action, **d):
        self.server.hub.log_attack("console", "system", 0, action, dict(d, operator=self.client_address[0]), kind="system")

    def local_edits(self):
        if self.server.central.managed():
            raise Problem(409, "The central server sets this honeypot's configuration. Change it there, or disconnect under Settings")

    def post_central(self, p, b):
        c = self.server.central
        if p == ["enroll"]:
            c.enroll(str(b.get("token", "")))
            self.audit("central_enrolled", server=c.id["url"])
        elif p == ["disconnect"]:
            self.audit("central_disconnected")
            c.unenroll()
        else:
            raise Problem(404, "Not found")
        return c.status()

    def service(self, name):
        if name not in SERVICE_SCHEMA:
            raise Problem(404, "No such service")
        return name

    def post_services(self, p, b):
        if len(p) != 2 or p[1] not in ("start", "stop", "restart"):
            raise Problem(404, "Not found")
        n, m = self.service(p[0]), self.server.mgr
        self.audit("service_" + p[1] + "_requested", service=n)
        if getattr(m, p[1])(n) is False:
            raise Problem(409, m.errors.get(n, "The service did not start"))
        return {"ok": True}

    def put_services(self, p, b):
        n, s = self.service(p[0] if p else ""), self.server
        self.local_edits()
        s.cfg.update_service(n, b)
        self.audit("service_config_changed", service=n, settings=sorted(b))
        with s.mgr.lock:
            if n in s.mgr.active and not s.mgr.restart(n):
                raise Problem(409, "Saved, but the service did not restart. " + s.mgr.errors.get(n, ""))
        return {"ok": True}

    def put_section(self, p, b):
        if not p or p[0] not in SECTION_SCHEMA:
            raise Problem(404, "No such section")
        self.local_edits()
        s = self.server
        s.cfg.update_section(p[0], b)
        self.audit("settings_changed", section=p[0], settings=sorted(b))
        if p[0] in ("network", "deception"):
            s.mgr.restart_active()
        return {"ok": True, "errors": s.mgr.errors}

    def post_profile(self, p, b):
        if not p or p[0] not in PROFILES:
            raise Problem(404, "No such profile")
        self.local_edits()
        self.server.cfg.apply_profile(p[0])
        self.audit("profile_applied", profile=p[0])
        self.server.mgr.sync_enabled()
        return {"ok": True, "errors": self.server.mgr.errors}

    def post_kick(self, p, b):
        if not p or not self.server.mgr.kick(p[0]):
            raise Problem(409, "That session has already ended")
        self.audit("session_disconnected", session=p[0])
        return {"ok": True}

    def post_testalert(self, p, b):
        ch = b.get("channel")
        if ch not in ("webhook", "email"):
            raise Problem(400, "Unknown channel")
        try:
            self.server.hub.deliver({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"), "alert_type": "test", "source_ip": "192.0.2.1", "service": "console", "session_id": None, "summary": "Test alert from the Jebakan console"}, ch)
        except Exception as e:
            raise Problem(502, f"Not delivered: {type(e).__name__}: {str(e)[:200]}")
        return {"ok": True}
