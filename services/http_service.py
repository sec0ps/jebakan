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
HTTP: decoy portal and admin logins, working post-login tools, file reads, uploads and command
injection against the fake host, plus the tracking features from 1.0.x (visitor cookie,
per-visitor tokened links, browser fingerprint).
"""

import base64
import binascii
import hashlib
import html
import json
import mimetypes
import os
import posixpath
import re
from urllib.parse import parse_qsl, unquote

from core.shell import URL
from core.vfs import FSError
from services.base_service import BaseService, LineReader
from services.httpbase import BadRequest, read_request, response

PATTERNS = {k: re.compile(v, re.I) for k, v in {
    "log4shell": r"\$\{(?:jndi|[^}]{0,40}\$\{)",
    "shellshock": r"\(\)\s*\{[^}]{0,20}\}\s*;",
    "sql_injection": r"\bunion\b.{1,40}\bselect\b|\bselect\b.{1,80}\bfrom\b|'\s*(?:or|and)\s+['\d(]|\bor\s+1\s*=\s*1|sleep\(\d|benchmark\(|waitfor\s+delay|information_schema|xp_cmdshell|;\s*drop\s+table",
    "command_injection": r"(?:[;|`&\n]|\$\()\s*(?:/\w+/)*(?:cat|ls|id|uname|whoami|wget|curl|bash|sh|nc|ncat|python\d?|perl|php|ping|busybox|chmod|echo|sleep|tftp)\b",
    "path_traversal": r"\.\.[/\\]|%2e%2e|/etc/(?:passwd|shadow|hosts)|/proc/self|c:\\windows|php://|file://",
    "xss": r"<\s*(?:script|iframe|svg|img)\b|javascript:|\bon(?:error|load|click|mouseover)\s*=",
    "xxe": r"<!ENTITY|<!DOCTYPE[^>]{0,200}SYSTEM",
    "php_injection": r"<\?php|\bbase64_decode\(|\ballow_url_include\b|\beval\(|call_user_func|invokefunction",
}.items()}
SCANNERS = "nikto acunetix nessus nmap masscan zgrab burp sqlmap metasploit hydra w3af dirbuster gobuster dirsearch ffuf feroxbuster zap wfuzz nuclei wpscan openvas censys shodan curl wget python-requests go-http-client".split()
CMD_PARAMS = ("cmd", "c", "exec", "command", "shell", "execute", "do", "run", "x", "0", "1")
BAIT_FILES = {"/.env": "/var/www/html/.env", "/wp-config.php.bak": "/var/www/html/wp-config.php", "/wp-config.php~": "/var/www/html/wp-config.php", "/wp-config.txt": "/var/www/html/wp-config.php",
              "/.aws/credentials": "/root/.aws/credentials", "/backup/backup.sh": "/opt/backup/backup.sh"}
TOKENED = {"/admin/backup.zip", "/config/database.yml", "/api/keys.json"}
# (path pattern, where the injected command is). Seen in botnet and scanner traffic against these products.
IOT = [(re.compile(p, re.I), n) for p, n in (
    (r"^/shell$", "query"),                                              # MVPower and JAWS DVRs: /shell?cd+/tmp;wget...
    (r"^/setup\.cgi$", "cmd"), (r"^/cgi-bin/nas_sharing\.cgi$", "system64"),   # Netgear DGN; D-Link NAS (CVE-2024-3273)
    (r"^/cgi-bin/luci/;stok=", "country"),                               # TP-Link Archer (CVE-2023-1389)
    (r"^/GponForm/diag_Form", "dest_host"), (r"^/boaform/admin/formPing", "target_addr"), (r"^/boaform/", "any"),
    (r"^/goform/", "any"), (r"^/HNAP1", "soap"), (r"^/UD/", "body"), (r"^/ctrlt/DeviceUpgrade", "body"), (r"^/picsdesc\.xml", "body"),
    (r"^/tmUnblock\.cgi", "any"), (r"^/hndUnblock\.cgi", "any"), (r"^/cgi-bin/(?:supervisor|ViewLog|kerbynet|mainfunction|account_mgr)", "any"),
    (r"^/(?:board|ping|command)\.cgi$|^/command\.php$|^/diag_ping", "any"))]
INJECT = re.compile(r"(?:\$\(|`|[;|&\n]\s*)\s*([a-z/][^<`]*)", re.I | re.S)
CSS = "body{font-family:Arial,sans-serif;margin:0;color:#333;background:#f4f5f7}header{background:#24476b;color:#fff;padding:14px 24px}main{max-width:760px;margin:32px auto;background:#fff;padding:24px;border:1px solid #ddd}input,select{padding:7px;margin:4px 0 12px;width:100%;box-sizing:border-box}button{padding:8px 16px;background:#24476b;color:#fff;border:0}.e{color:#b00}pre{background:#111;color:#ddd;padding:12px;overflow:auto}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:6px;text-align:left}"
FP = """<script>addEventListener('load',function(){try{var s=screen,n=navigator,c=document.createElement('canvas'),g=c.getContext('webgl'),d={screen:s.width+'x'+s.height+'x'+s.colorDepth,window:innerWidth+'x'+innerHeight,ua:n.userAgent,lang:(n.languages||[]).join(','),platform:n.platform,cores:n.hardwareConcurrency,touch:n.maxTouchPoints,tz:Intl.DateTimeFormat().resolvedOptions().timeZone,webdriver:!!n.webdriver,ref:document.referrer};if(g){var x=g.getExtension('WEBGL_debug_renderer_info');d.gpu=x?g.getParameter(x.UNMASKED_RENDERER_WEBGL):g.getParameter(g.RENDERER)}var t=c.cloneNode().getContext('2d');t.font='14px Arial';t.fillText('Aq~1',2,15);d.canvas=t.canvas.toDataURL().slice(-64);fetch('/assets/metrics',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(d)})}catch(e){}})</script>"""


class HTTPService(BaseService):
    name = "http"

    def __init__(self, *a):
        super().__init__(*a)
        base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        w = self.sc.get("webroot", "data/http")
        self.webroot = os.path.realpath(w if os.path.isabs(w) else os.path.join(base, w))
        self.routes = {r["path"]: r for r in self.sc.get("routes", [])}
        self.authed = {}

    def handle(self, sock, sess):
        r = LineReader(sock)
        while True:
            try:
                q = read_request(r, (self.config["storage"]["max_capture_mb"] + 1) << 20, sock)
            except BadRequest as e:
                sess.log("malformed_request", detail=str(e))
                return sock.sendall(response(400, self.page_error(400), headers=[("Server", self.sc["server_name"])]))
            Visit(self, sock, sess, q).run()
            if not q.keep:
                return

    def page(self, title, body, track=""):
        return f"<!DOCTYPE html>\n<html><head><title>{html.escape(title)}</title><style>{CSS}</style></head><body><header>{html.escape(self.sc['site_title'])}</header><main>{body}</main>{track}</body></html>\n"

    def page_error(self, status):
        t = {400: ("Bad Request", "Your browser sent a request that this server could not understand."), 403: ("Forbidden", "You don't have permission to access this resource."), 404: ("Not Found", "The requested URL was not found on this server."),
             405: ("Method Not Allowed", "The requested method is not allowed for this URL."), 401: ("Unauthorized", "This server could not verify that you are authorized to access the document requested.")}[status]
        return f'<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n<title>{status} {t[0]}</title>\n</head><body>\n<h1>{t[0]}</h1>\n<p>{t[1]}</p>\n<hr>\n<address>{html.escape(self.sc["server_name"])} Server at {html.escape(self.config["deception"]["system_info"]["hostname"])} Port 80</address>\n</body></html>\n'


class Visit:
    """One request."""

    def __init__(self, svc, sock, sess, q):
        self.s, self.sock, self.sess, self.q = svc, sock, sess, q
        self.high = svc.level == "high"
        self.extra = []
        m = re.search(r"\bPHPSESSID=([0-9a-f]{26})\b", q.headers.get("cookie", ""))
        self.returning = bool(m)
        self.visitor = m[1] if m else hashlib.md5(os.urandom(16)).hexdigest()[:26]
        if not m:
            self.extra.append(("Set-Cookie", f"PHPSESSID={self.visitor}; path=/; HttpOnly"))

    def send(self, status, body="", ctype="text/html; charset=UTF-8"):
        h = [("Server", self.s.sc["server_name"])] + self.extra
        self.sock.sendall(response(status, body, ctype, h, self.q.method == "HEAD", self.q.keep))

    def form(self):
        """Form fields and uploaded files."""
        ct = self.q.headers.get("content-type", "")
        b = self.q.body
        if ct.startswith("multipart/form-data") and "boundary=" in ct:
            fields, files = {}, []
            sep = b"--" + ct.split("boundary=")[1].split(";")[0].strip('" ').encode("latin1")
            for part in b.split(sep)[1:101]:
                head, _, data = part.strip(b"\r\n").partition(b"\r\n\r\n")
                head = head.decode("latin1")
                n, f = re.search(r'\bname="([^"]*)"', head), re.search(r'filename="([^"]*)"', head)
                if f:
                    files.append((f[1], data))
                elif n:
                    fields[n[1]] = data.decode("latin1")
            return fields, files
        if ct.startswith("application/json"):
            j = self.q.json()
            return {str(k): v if isinstance(v, str) else json.dumps(v) for k, v in j.items()} if isinstance(j, dict) else {}, []
        try:
            return dict(parse_qsl(b[:262144].decode("latin1"), keep_blank_values=True, max_num_fields=500)), []
        except ValueError:
            return {}, []

    def run(self):
        q, s, sess = self.q, self.s, self.sess
        fields, files = self.form() if q.body else ({}, [])
        self.params = {**q.query, **fields}
        text = "\n".join([q.target, q.path] + [f"{k}={v}" for k, v in self.params.items()] + [q.headers.get(h, "") for h in ("user-agent", "referer", "cookie", "x-forwarded-for", "x-api-version", "accept")])[:16384]
        found = [k for k, rx in PATTERNS.items() if rx.search(text)]
        if q.body and not fields and not files:
            head = q.body[:8192].decode("latin1")
            found += [k for k, rx in PATTERNS.items() if k not in found and rx.search(head)]
        ua = q.headers.get("user-agent", "")
        tool = next((x for x in SCANNERS if x in ua.lower()), None)
        data = {"method": q.method, "path": q.path[:2000], "target": q.target[:4000], "headers": q.headers, "visitor": self.visitor, "returning": self.returning, "tool": tool}
        if fields:
            data["form"] = {k[:200]: v[:4000] for k, v in list(fields.items())[:50]}
        elif q.body and not files:
            data["body"] = q.body[:4000].decode("latin1")
        if found:
            data["attack_types"] = found
        urls = list(dict.fromkeys(URL.findall("\n".join(self.params.values()))))[:10]
        if urls:
            data["urls"] = urls
        sess.log(f"http_{q.method}", kind="attack" if found else "command", **data)
        for name, blob in files:
            self.upload(name, blob)
        self.route(found, bool(files))

    # --- routing ------------------------------------------------------------
    def route(self, found, uploaded):
        q, s, p = self.q, self.s, self.q.path
        if "shellshock" in found and self.high:
            for h in q.headers.values():
                m = re.search(r"\(\)\s*\{[^}]{0,20}\}\s*;\s*(.+)", h)
                if m:
                    return self.send(200, self.shell(re.sub(r"^echo;\s*", "", m[1])), "text/plain")
        r = s.routes.get(p)
        if r:
            return self.send(r["status"], r["content"], r["content_type"])
        if p == "/assets/metrics" and q.method == "POST":
            self.sess.log("browser_fingerprint", visitor=self.visitor, fingerprint=self.q.json())
            return self.send(204)
        tok = q.query.get("ref", "")
        if p in TOKENED or tok.startswith(self.visitor[:8]) and len(tok) == 16:
            self.sess.log("tracked_link_followed", kind="honeytoken", path=p, token=tok, visitor=self.visitor)
            return self.send(403, s.page_error(403))
        if self.high and s.sc["exploit_decoys"] and self.product(found):
            return
        if q.method == "OPTIONS":
            self.extra.append(("Allow", "GET,POST,OPTIONS,HEAD"))
            return self.send(200)
        if q.method == "PUT":
            if self.high:
                self.upload(posixpath.basename(p), q.body)
                return self.send(201)
            return self.send(405, s.page_error(405))
        if q.method not in ("GET", "POST", "HEAD"):
            return self.send(405, s.page_error(405))
        if q.method != "POST" and self.static(p):
            return
        if p.startswith("/uploads/"):
            return self.webshell(p)
        fs = s.fs(self.sess)
        if p in BAIT_FILES and BAIT_FILES[p] in fs.bait_paths:
            self.sess.log("decoy_file_read", kind="honeytoken", file=p)
            return self.send(200, fs.read(BAIT_FILES[p]), "text/plain")
        if p in ("/.git/config", "/.git/HEAD"):
            return self.send(200, "ref: refs/heads/main\n" if p.endswith("HEAD") else "[core]\n\trepositoryformatversion = 0\n\tbare = false\n[remote \"origin\"]\n\turl = git@git.corp.local:web/portal.git\n", "text/plain")
        if p == "/robots.txt":
            return self.send(200, "User-agent: *\nDisallow: /admin/\nDisallow: /uploads/\nDisallow: /backup/\n", "text/plain")
        if self.high and found:
            out = self.exploit(found)
            if out is not None:
                return self.send(200, out if out.startswith("<!") else s.page("Result", f"<pre>{html.escape(out)}</pre>") if "text/html" in q.headers.get("accept", "") else out)
        if p in ("/manager/html", "/host-manager/html"):
            return self.basic("Tomcat Manager Application")
        if q.headers.get("authorization", "").lower().startswith("basic "):
            return self.basic("Restricted")
        clean = p.rstrip("/") or "/"
        if clean in ("/", "/index.html", "/index.php"):
            return self.home()
        if clean in ("/admin/tools", "/admin/dashboard"):
            return self.dashboard(uploaded)
        if clean in ("/logout", "/admin/logout"):
            s.authed.pop(self.visitor, None)
            return self.redirect("/")
        if clean in s.sc["vulnerable_pages"] or p in s.sc["vulnerable_pages"] or clean in ("/login", "/login.php", "/admin/index.php", "/admin/login.php", "/phpmyadmin/index.php", "/pma"):
            return self.login(clean)
        self.send(404, s.page_error(404))

    # --- products -----------------------------------------------------------
    def php(self, code):
        """Result of the small PHP probes and droppers that arrive in exploit bodies. None if there is nothing to answer."""
        out, hit = "", False
        for m in re.finditer(r"\b(?:system|shell_exec|passthru|exec|popen)\s*\(\s*(['\"])(.+?)\1|\bmd5\s*\(\s*(['\"]?)([^'\")]{0,200})\3\s*\)|\b(?:echo|die|print)\s*\(?\s*(['\"])(.*?)\5|\bphpinfo\s*\(", code[:65536], re.S):
            hit = True
            if m[2]:
                out += self.shell(m[2])
            elif m[4] is not None:
                out += hashlib.md5(m[4].encode("latin1", "replace")).hexdigest()
            elif m[6] is not None:
                out += m[6]
            else:
                out += "<h1>PHP Version 7.4.33</h1><table><tr><td>System</td><td>Linux " + html.escape(self.s.config["deception"]["system_info"]["hostname"]) + "</td></tr></table>"
        return out if hit else None

    def product(self, found):
        """Answer exploit attempts against specific products. True when a reply was sent."""
        q, p, body = self.q, self.q.path, self.q.body[:65536].decode("latin1")
        low = p.lower()

        def reply(name, text, status=200, ctype="text/html; charset=UTF-8"):
            self.sess.log("product_exploit", kind="attack", product=name, path=p[:500])
            self.send(status, text or "", ctype)
            return True
        # Apache 2.4.49/50 path traversal to a shell (CVE-2021-41773, CVE-2021-42013)
        if re.search(r"/(?:\.\.|\.%2e|%2e%2e)/.*bin/(?:ba)?sh$", low) and q.method == "POST":
            return reply("apache-2.4.49", self.shell(re.sub(r"^\s*echo[^;]*;", "", body)), ctype="text/plain")
        if low.endswith("eval-stdin.php"):
            return reply("phpunit", self.php(body))
        args = unquote(q.target.partition("?")[2], "latin1")
        if "auto_prepend_file" in args and "php://input" in args:
            return reply("php-cgi", self.php(body))
        if "invokefunction" in q.target:
            v = [x for k, x in self.params.items() if k.startswith("vars[1]")]
            fn = self.params.get("vars[0]", "")
            if v:
                return reply("thinkphp", hashlib.md5(v[0].encode("latin1", "replace")).hexdigest() if fn == "md5" else self.shell(v[0]))
        ognl = re.search(r"exec\(\s*(?:new\s+java\.lang\.String\[\]\s*\{[^}]*?,)?\s*[\"']([^\"']{1,2000})[\"']\s*\}?\s*\)", unquote(q.target, "latin1") + "\n" + "\n".join(q.headers.values()) + "\n" + body)
        if ognl and ("${" in q.path or "%{" in q.headers.get("content-type", "") or "ognl" in (args + body).lower()):
            out = self.shell(ognl[1])
            self.extra.append(("X-Cmd-Response", out.strip().replace("\n", " ")[:2000]))
            return reply("confluence-struts-ognl", out)
        if low.startswith("/actuator"):
            si, b = self.s.config["deception"]["system_info"], self.s.bait
            docs = {"": {"_links": {n: {"href": f"/actuator/{n}", "templated": False} for n in ("health", "info", "env")}}, "/health": {"status": "UP"}, "/info": {"app": {"name": "portal-api", "version": "2.3.1"}},
                    "/env": {"activeProfiles": ["prod"], "propertySources": [{"name": "systemProperties", "properties": {"java.version": {"value": "11.0.20"}, "os.version": {"value": si["kernel"]}}},
                             {"name": "applicationConfig: [classpath:/application-prod.yml]", "properties": {"spring.datasource.url": {"value": "jdbc:mysql://127.0.0.1:3306/portal"}, "spring.datasource.username": {"value": b.db_user}, "spring.datasource.password": {"value": b.db_pass}}}]}}
            doc = docs.get(low[len("/actuator"):].rstrip("/"))
            if doc is None:
                return False
            if low.startswith("/actuator/env") and self.s.config["deception"]["breadcrumbs"]:
                self.sess.log("decoy_file_read", kind="honeytoken", file=p)
            return reply("spring-actuator", json.dumps(doc), ctype="application/vnd.spring-boot.actuator.v3+json")
        for rx, where in IOT:
            if not rx.search(p):
                continue
            raw = {"query": unquote(args.replace("+", " "), "latin1"), "soap": q.headers.get("soapaction", "") + "\n" + body, "body": html.unescape(body)}.get(where)
            if where == "system64":
                try:
                    raw = base64.b64decode(self.params.get("system", "") + "==").decode("latin1")
                except (binascii.Error, ValueError):
                    raw = ""
            elif where == "cmd":
                raw = self.params.get("cmd", "") if "syscmd" in self.params.get("todo", "") else ""
            cmd = raw if where in ("query", "cmd", "system64") else None
            if cmd is None:
                for v in ([raw] if raw is not None else [self.params[where]] if where in self.params else list(self.params.values()) + [body]):
                    m = INJECT.search(html.unescape(v))
                    if m:
                        cmd = m[1].strip().rstrip(")&;") if v[m.start():m.start() + 2] == "$(" else m[1]
                        break
            if cmd and cmd.strip():
                return reply("embedded-device", self.shell(cmd.replace("${IFS}", " ").replace("$IFS", " ")), ctype="text/plain")
        return False

    def static(self, p):
        """Operator-provided files. realpath containment: a symlink or .. cannot leave the webroot."""
        full = os.path.realpath(os.path.join(self.s.webroot, p.lstrip("/").replace("\0", "")))
        if os.path.isdir(full):
            full = os.path.realpath(os.path.join(full, "index.html"))
        if os.path.commonpath([full, self.s.webroot]) != self.s.webroot or not os.path.isfile(full) or full.endswith(".php"):     # 1.0.x left .php stubs here
            return False
        with open(full, "rb") as f:
            self.send(200, f.read(), mimetypes.guess_type(full)[0] or "application/octet-stream")
        return True

    def redirect(self, to):
        self.extra.append(("Location", to))
        self.send(302)

    def track(self):
        """Hidden links whose token ties a later request back to this visitor, and the fingerprint script."""
        if not self.s.sc["tracking"]:
            return ""
        t = self.visitor[:8] + hashlib.md5((self.visitor + self.sess.id).encode()).hexdigest()[:8]
        return "<div hidden>" + "".join(f'<a href="{x}?ref={t}">{posixpath.basename(x)}</a>' for x in sorted(TOKENED)) + "</div>" + FP

    def home(self):
        self.send(200, self.s.page(self.s.sc["site_title"], "<h2>Welcome</h2><p>Sign in to view schedules, invoices and shared documents.</p><p><a href='/login.php'>Employee sign in</a> &middot; <a href='/admin'>Administration</a></p>", self.track()))

    # --- logins -------------------------------------------------------------
    def login(self, path):
        pma, wp = "phpmyadmin" in path or path == "/pma", "wp-" in path
        title = "phpMyAdmin" if pma else "Log In \u2039 WordPress" if wp else "Administration" if "admin" in path else "Sign in"
        uf, pf = ("pma_username", "pma_password") if pma else ("log", "pwd") if wp else ("username", "password")
        g = lambda *k: next((self.params[x] for x in k if x in self.params), None)
        user, pw, err = g(uf, "username", "user", "login", "email"), g(pf, "password", "pass", "passwd"), ""
        if user is not None and pw is not None:
            ok = self.s.login(self.sess, user, pw, path=path, visitor=self.visitor)
            if ok or self.high and re.search(r"'\s*(or|\|\|)\s", user + pw, re.I) and self.s.sc["auth_mode"] != "none":
                if not ok:
                    self.sess.log("sql_injection_login_bypass", kind="attack", username=user, password=pw)
                if len(self.s.authed) > 5000:
                    self.s.authed.clear()
                self.s.authed[self.visitor] = "admin" if not ok else user
                return self.redirect("/admin/tools")
            err = "<p class=e>Cannot log in to the MySQL server</p>" if pma else "<p class=e><b>Error:</b> The password you entered is incorrect.</p>" if wp else "<p class=e>Invalid username or password.</p>"
        self.send(200, self.s.page(title, f"<h2>{title}</h2>{err}<form method=post action='{html.escape(path)}'><label>Username<input name={uf}></label><label>Password<input type=password name={pf}></label><button>Log In</button></form>", self.track()))

    def basic(self, realm):
        h = self.q.headers.get("authorization", "")
        try:
            u, _, p = base64.b64decode(h.split(None, 1)[1] if " " in h else "", validate=False).decode("latin1").partition(":")
        except (binascii.Error, ValueError):
            u = p = ""
        if u and self.s.login(self.sess, u, p, path=self.q.path, scheme="basic"):
            return self.send(200, self.s.page(realm, "<h2>Applications</h2><table><tr><th>Path</th><th>Running</th></tr><tr><td>/</td><td>true</td></tr><tr><td>/portal</td><td>true</td></tr></table>"))
        self.extra.append(("WWW-Authenticate", f'Basic realm="{realm}"'))
        self.send(401, self.s.page_error(401))

    def dashboard(self, uploaded):
        user = self.s.authed.get(self.visitor)
        if not user:
            return self.redirect("/admin")
        out, host = "", self.params.get("host")
        if host is not None:
            self.sess.command("ping -c 3 " + host, "http_diagnostic", host=host)
            out = f"<pre>{html.escape(self.shell('ping -c 3 ' + host, False))}</pre>"
        if uploaded:
            out = "<p>File uploaded to /uploads/.</p>" if self.high else "<p class=e>Upload directory is not writable.</p>"
        self.send(200, self.s.page("Tools", f"<h2>Server tools</h2><p>Signed in as {html.escape(user)}. <a href='/admin/logout'>Log out</a></p>{out}<h3>Network diagnostics</h3><form method=post><label>Host to ping<input name=host></label><button>Ping</button></form><h3>Upload a document</h3><form method=post enctype=multipart/form-data><input type=file name=file><button>Upload</button></form>", self.track()))

    # --- post-exploitation --------------------------------------------------
    def shell(self, cmd, log=True):
        if not self.high:
            return ""
        if log:
            self.sess.command(cmd[:4000])
        sh = self.s.shell(self.sess, "root")
        sh.user, sh.home = "www-data", "/var/www"
        sh.cwd = "/var/www/html"
        sh.env.update(USER="www-data", HOME="/var/www")
        return sh.batch(cmd)

    def upload(self, name, data):
        name = re.sub(r"[^\w.\- ]", "_", posixpath.basename(name.replace("\\", "/")))[:120] or "upload.bin"
        path = "/var/www/html/uploads/" + name
        self.s.hub.capture(self.sess, data, name, "http upload")
        if self.high:
            fs = self.s.fs(self.sess)
            try:
                fs.mkdirs("/var/www/html/uploads", owner="www-data")
                fs.write(path, data, "www-data")
            except FSError:
                pass

    def webshell(self, p):
        """A script the visitor uploaded earlier. PHP is not interpreted: the command parameter goes to the fake shell."""
        fs = self.s.fs(self.sess)
        n = fs.exists(fs.norm("/var/www/html" + p))
        if not n or n.type != "f":
            return self.send(404, self.s.page_error(404)) if p != "/uploads/" else self.send(403, self.s.page_error(403))
        if not re.search(r"\.(php\d?|phtml|jsp|aspx?)$", p, re.I):
            return self.send(200, n.data, mimetypes.guess_type(p)[0] or "application/octet-stream")
        named = re.findall(r"\$_(?:GET|POST|REQUEST)\[['\"]?(\w+)", n.data.decode("latin1"))
        cmd = next((self.params[k] for k in named + list(CMD_PARAMS) if k in self.params), None)
        self.sess.log("webshell_request", kind="attack", file=p, params=self.params)
        self.send(200, self.shell(cmd) if cmd else "")

    def exploit(self, found):
        """Make a detected exploit appear to work. None means fall through to the normal page."""
        fs = self.s.fs(self.sess)
        vals = list(self.params.values()) + [self.q.path]
        if "path_traversal" in found:
            for v in vals:
                enc = "convert.base64-encode" in v
                v = re.sub(r"^(?:php://filter/[^=]*resource=|file://)", "", v).split("\0")[0]
                i = v.find("../")
                path = fs.norm(v[i:] if i >= 0 else v, "/")
                n = fs.exists(path)
                if n and n.type == "f":
                    if path in fs.bait_paths:
                        self.sess.log("decoy_file_read", kind="honeytoken", file=path)
                    else:
                        self.sess.log("local_file_inclusion", kind="attack", file=path)
                    return base64.b64encode(n.data).decode() if enc else n.data.decode("latin1")
        if "command_injection" in found:
            for v in self.params.values():
                m = re.search(r"(?:[;|`&\n]|\$\()\s*(.+)", v, re.S)
                if m and PATTERNS["command_injection"].search(v):
                    return self.shell(m[1].rstrip("`)"))
        if "php_injection" in found:
            m = re.search(r"(?:system|shell_exec|exec|passthru)\s*\(\s*['\"](.+?)['\"]\s*\)", self.q.body[:8192].decode("latin1") + "\n".join(vals), re.S)
            if m:
                return self.shell(m[1])
            if "invokefunction" in self.q.target:
                a = [v for k, v in self.params.items() if k.startswith("vars[1]")]
                return self.shell(a[0]) if a else None
        return None
