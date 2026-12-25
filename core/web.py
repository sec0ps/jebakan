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
import threading
import time
from http.cookies import CookieError, SimpleCookie
from urllib.parse import parse_qsl, urlsplit

from core.central import CentralError
from core.config import PROFILES, SECTION_SCHEMA, SERVICE_SCHEMA, bind_address

log = logging.getLogger("honeypot.web")
STATIC = {"/": ("index.html", "text/html; charset=utf-8"), "/app.js": ("app.js", "text/javascript; charset=utf-8"), "/style.css": ("style.css", "text/css; charset=utf-8")}
WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web")


def hash_password(pw, salt=None):
    salt = salt or secrets.token_bytes(16)
    return salt.hex() + "$" + hashlib.scrypt(pw.encode(), salt=salt, n=16384, r=8, p=1).hex()


def check_password(pw, stored):
    try:
        return hmac.compare_digest(hash_password(pw, bytes.fromhex(stored.split("$")[0])), stored)
    except ValueError:
        return False


class Problem(Exception):
    def __init__(self, status, msg):
        super().__init__(msg)
        self.status = status


class Console(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, cfg, hub, manager, version, central):
        self.cfg, self.hub, self.mgr, self.version, self.central = cfg, hub, manager, version, central
        w = cfg.snapshot()["web"]
        self.allow = [ipaddress.ip_network(n, strict=False) for n in w["allow"]]
        self.sessions, self.fails, self.slock = {}, {}, threading.Lock()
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
        self.url = f"{'https' if self.tls else 'http'}://{ip if ip != '0.0.0.0' else '<this host>'}:{w['port']}/"

    def verify_request(self, request, addr):
        """Addresses outside web.allow are dropped before a byte is exchanged. This machine is always allowed."""
        ip = ipaddress.ip_address(addr[0])
        return ip.is_loopback or any(ip in n for n in self.allow)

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
            tok, srv = self.token(), self.server
            with srv.slock:
                ok = srv.sessions.get(tok, 0) > time.time()
            if not ok:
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
    def login(self, b):
        s, ip, w = self.server, self.client_address[0], self.server.cfg.snapshot()["web"]
        with s.slock:
            n, until = s.fails.get(ip, (0, 0))
            if until > time.time():
                raise Problem(429, f"Too many attempts. Try again in {int(until - time.time()) + 1} seconds.")
            n = 0 if until else n                                                # an expired lockout starts a fresh count
            s.fails[ip] = (n + 1, time.time() + 60 if n + 1 >= 5 else 0)       # counted before checking, so parallel guesses do not slip by
        good = check_password(str(b.get("password", "")), w["password_hash"])
        if not (good and hmac.compare_digest(str(b.get("username", "")).encode(), w["username"].encode())):
            log.warning("Failed console sign-in from %s", ip)
            raise Problem(401, "Wrong username or password")
        tok = secrets.token_urlsafe(32)
        with s.slock:
            s.fails.pop(ip, None)
            s.sessions = {k: v for k, v in s.sessions.items() if v > time.time()}
            s.sessions[tok] = time.time() + w["session_minutes"] * 60
        self.reply(200, {"ok": True}, headers=[("Set-Cookie", f"jbk={tok}; Path=/; HttpOnly; SameSite=Strict; Max-Age={w['session_minutes'] * 60}" + ("; Secure" if s.tls else ""))])

    def post_logout(self, p, b):
        with self.server.slock:
            self.server.sessions.pop(self.token(), None)
        return {"ok": True}

    def post_password(self, p, b):
        c, new = self.server.cfg, str(b.get("new", ""))
        if not check_password(str(b.get("current", "")), c.snapshot()["web"]["password_hash"]):
            raise Problem(400, "Current password is wrong")
        if len(new) < 12:
            raise Problem(400, "Use at least 12 characters")
        with c.lock:
            c.data["web"]["password_hash"] = hash_password(new)
            c.save()
        with self.server.slock:                    # sign every other browser out
            t = self.token()
            self.server.sessions = {t: self.server.sessions[t]}
        return {"ok": True}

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
                "delivery": s.hub.delivery_error, "model": s.hub.model is not None, "central": s.central.status(), "analytics": c["analytics"]["enabled"],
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
                "commands": self.rows("SELECT command, COUNT(*) n FROM events WHERE ts>? AND kind='command' AND service IN ('ssh','telnet','vnc','docker') AND command NOT LIKE 'docker_api%' GROUP BY 1 ORDER BY n DESC LIMIT 8", (since,)),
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
        return {"version": self.server.version, "config": self.server.cfg.public(), "services": SERVICE_SCHEMA, "sections": SECTION_SCHEMA, "profiles": [{"id": k, "label": v["label"], "about": v["about"], "on": v["on"]} for k, v in PROFILES.items()]}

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
