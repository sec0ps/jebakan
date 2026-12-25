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
Configuration: defaults, schema (drives both validation and the web console forms),
load/merge/save, and one-click deployment profiles.
"""

import copy
import fcntl
import ipaddress
import json
import logging
import os
import re
import secrets
import socket
import struct
import tempfile
import threading

log = logging.getLogger("honeypot.config")
LEVELS = ["low", "medium", "high"]
AUTH_MODES = ["list", "after_n", "any", "none"]


def _creds(*pairs):
    return [{"username": u, "password": p} for u, p in pairs]


def _svc(port, creds=(), **extra):
    d = {"enabled": True, "port": port, "interaction_level": "high"}
    if creds:
        d.update(auth_mode="list", auth_accept_after=3, auth_attempts=3, credentials=_creds(*creds))
    d.update(extra)
    return d


DEFAULT_CONFIG = {
    "network": {
        "bind_ip": "0.0.0.0",
        "public_ip": "",          # address advertised in FTP PASV replies; blank = the address the client hit
        "max_connections": 100,   # per service
        "max_per_ip": 20,         # concurrent connections per source, per service
        "geo_api_key": "",
    },
    "services": {
        "ssh": _svc(2222, [("root", "toor"), ("admin", "password123"), ("user", "123456")],
                    banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.7"),
        "http": _svc(8080, [("admin", "admin123")], server_name="Apache/2.4.52 (Ubuntu)",
                     webroot="data/http", site_title="Intranet Portal", tracking=True, exploit_decoys=True,
                     vulnerable_pages=["/admin", "/phpmyadmin", "/wordpress/wp-admin", "/wp-login.php"],
                     routes=[]),
        "ftp": _svc(2121, [("anonymous", "*"), ("admin", "admin"), ("ftpuser", "ftppass")],
                    banner="220 (vsFTPd 3.0.5)"),
        "telnet": _svc(2323, [("root", "root"), ("admin", "admin"), ("user", "password")],
                       banner="Ubuntu 22.04.4 LTS"),
        "mysql": _svc(3306, [("root", ""), ("root", "password"), ("admin", "admin123"), ("dbuser", "dbpass")],
                      server_version="5.7.42-0ubuntu0.18.04.1-log"),
        "mssql": _svc(1433, [("sa", "sa"), ("sa", "password"), ("admin", "admin123")],
                      server_version="Microsoft SQL Server 2019", server_name="SQL-PROD-01",
                      instance_name="MSSQLSERVER"),
        "rdp": _svc(3389, server_name="WIN-SRV2019", domain="CORP", os_version="10.0.17763"),
        "vnc": _svc(5900, [("", "password"), ("", "admin"), ("", "secret")],
                    server_version="RFB 003.008", desktop_name="web-prod-01:0 (root)"),
        "redis": _svc(6379, server_version="5.0.7", require_auth=False, password="redis123"),
        "elasticsearch": _svc(9200, server_version="6.8.0", cluster_name="prod-logging"),
        "docker": _svc(2375, api_version="1.41", docker_version="20.10.7"),
        # off until chosen: a host that answers on every port at once does not look real
        "smb": _svc(4445, [("Administrator", "Password1"), ("admin", "admin")], enabled=False, server_name="", domain="CORP",
                    shares=["Shared"], guest_access=True, ms17_010=True),
        "adb": _svc(5555, enabled=False, model="TX3 mini", device="rk3229_box", android_version="7.1.2"),
        "ollama": _svc(11434, enabled=False, server_version="0.6.5", models=["llama3.1:8b", "qwen2.5-coder:7b", "deepseek-r1:14b", "nomic-embed-text:latest"]),
        "mcp": _svc(8000, enabled=False, server_label="portal-ops"),
    },
    "web": {
        "bind_ip": "127.0.0.1",
        "port": 8088,
        "session_minutes": 480,
    },
    "logging": {
        "dir": "logs/", "level": "INFO", "console": True,
        "rotation": {"enabled": True, "max_size_mb": 10, "backup_count": 5},
    },
    "storage": {"db_path": "data/jebakan.db", "retention_days": 90,
                "capture_dir": "data/captures", "max_capture_mb": 10, "max_capture_total_mb": 1024},
    "fetch": {"enabled": True, "per_source_hour": 20, "per_host_hour": 30, "per_hour": 200},
    "alerts": {
        "min_interval": 300,   # seconds between repeats of the same alert for the same source
        "on": ["honeytoken", "payload"],
        "email": {"enabled": False, "smtp_server": "", "smtp_port": 587, "use_tls": True,
                  "username": "", "password": "", "from_address": "", "to_addresses": []},
        "webhook": {"enabled": False, "url": ""},
        "threshold": {"connection_count": 10, "time_window": 60},
    },
    "siem-server": {"enabled": False, "ip_address": "", "port": 514},
    "deception": {
        "name_from": "",          # "random" or "operator"
        "seed": "",               # per-deployment; every planted secret is derived from it
        "breadcrumbs": True,
        "persist_minutes": 120,   # how long a source sees its own filesystem changes
        "fake_downloads": True,   # wget/curl appear to succeed; real payloads are fetched separately, see "fetch"
        "system_info": {"hostname": "web-prod-01", "os": "Ubuntu 22.04.4 LTS",
                        "kernel": "5.15.0-105-generic", "ip": "10.20.4.15", "arch": "x86_64"},
        "users": ["deploy", "backup"],
        "fake_processes": [{"name": "nginx", "pid": 1234}, {"name": "mysqld", "pid": 2345},
                           {"name": "redis-server", "pid": 3456}],
        "files": [],              # [{"path","content","owner","mode"}] added on top of the built-in tree
    },
    "resource_limits": {"connection_timeout": 300},
}

# --- schema -----------------------------------------------------------------
# (key, type, label, help). Types: bool int port str text level choice:<a|b> list creds routes files procs ip ipopt secret
_AUTH = [
    ("auth_mode", "choice:" + "|".join(AUTH_MODES), "Login policy",
     "Decoy credentials are always accepted unless this is set to reject everything."),
    ("auth_accept_after", "int:1:50", "Accept after N failures", "Only used by the matching login policy."),
    ("auth_attempts", "int:1:50", "Tries per connection", ""),
    ("credentials", "creds", "Accepted credentials", "Use * as a password to match anything."),
]
_COMMON = [("enabled", "bool", "Start with the honeypot", ""), ("port", "port", "Port", ""),
           ("interaction_level", "level", "Interaction level",
            "Low records logins and lets nobody in. Medium gives a read-only session. High lets changes stick.")]
SERVICE_SCHEMA = {
    "ssh": _COMMON + [("banner", "str", "Version banner", "Must start with SSH-2.0-")] + _AUTH,
    "telnet": _COMMON + [("banner", "str", "Login banner", "")] + _AUTH,
    "ftp": _COMMON + [("banner", "str", "Greeting", "Must start with 220")] + _AUTH,
    "http": _COMMON + [
        ("server_name", "str", "Server header", ""), ("site_title", "str", "Site title", ""),
        ("tracking", "bool", "Browser fingerprinting and tracked links", ""),
        ("exploit_decoys", "bool", "Answer known exploits", "Routers, cameras, NAS boxes, PHPUnit, ThinkPHP, PHP-CGI, Apache 2.4.49, Confluence and Spring. Commands run in the fake shell."),
        ("vulnerable_pages", "list", "Login decoy paths", "One path per line."),
        ("routes", "routes", "Custom pages", "Exact-match paths served before anything else."),
    ] + _AUTH,
    "mysql": _COMMON + [("server_version", "str", "Version string", "")] + _AUTH,
    "mssql": _COMMON + [("server_version", "str", "Version string", ""), ("server_name", "str", "Server name", ""),
                        ("instance_name", "str", "Instance name", "")] + _AUTH,
    "rdp": _COMMON + [("server_name", "str", "Computer name", ""), ("domain", "str", "Domain", ""),
                      ("os_version", "str", "Windows build", "major.minor.build, for example 10.0.17763")],
    "vnc": _COMMON + [("server_version", "str", "RFB version", ""), ("desktop_name", "str", "Desktop name", "")] + _AUTH,
    "redis": _COMMON + [("server_version", "str", "Version", ""), ("require_auth", "bool", "Require AUTH", ""),
                        ("password", "str", "Accepted password", "")],
    "elasticsearch": _COMMON + [("server_version", "str", "Version", ""), ("cluster_name", "str", "Cluster name", "")],
    "docker": _COMMON + [("api_version", "str", "API version", ""), ("docker_version", "str", "Engine version", "")],
    "smb": _COMMON + [("server_name", "str", "Computer name", ""), ("domain", "str", "Domain", ""), ("shares", "list", "File shares", "One per line. ADMIN$, C$ and IPC$ are always there."),
                      ("guest_access", "bool", "Let guests open the file shares", "ADMIN$ and C$ still need an accepted login."),
                      ("ms17_010", "bool", "Look vulnerable to EternalBlue", "Worms then send their payload, which is captured. Nothing is run.")] + _AUTH,
    "adb": _COMMON + [("model", "str", "Device model", ""), ("device", "host", "Device name", "Shown in the shell prompt."), ("android_version", "str", "Android version", "")],
    "ollama": _COMMON + [("server_version", "str", "Version", ""), ("models", "list", "Models", "One per line, for example llama3.1:8b. Replies are canned. No model runs.")],
    "mcp": _COMMON + [("server_label", "str", "Server name", "Sent to clients when they connect.")],
}
SECTION_SCHEMA = {
    "network": [
        ("bind_ip", "ip", "Honeypot bind address", "0.0.0.0 listens everywhere."),
        ("public_ip", "ipopt", "Advertised FTP address", "Set this when the honeypot is behind NAT."),
        ("max_connections", "int:1:10000", "Connections per service", ""),
        ("max_per_ip", "int:1:1000", "Connections per source, per service", "")],
    "deception": [
        ("system_info.hostname", "host", "Hostname", "The name attackers see in the shell and on every service. It is not this machine's own name. Leave it blank for a new random one."), ("system_info.os", "str", "Operating system", ""),
        ("system_info.kernel", "str", "Kernel", ""), ("system_info.arch", "str", "Architecture", ""),
        ("system_info.ip", "ip", "Internal address shown", ""),
        ("users", "list", "Extra local users", "One per line."),
        ("fake_processes", "procs", "Processes", "Shown by ps and top."),
        ("breadcrumbs", "bool", "Plant decoy credentials", "Working database logins, keys and config files. Any use raises an alert."),
        ("fake_downloads", "bool", "Downloads appear to succeed", "The attacker sees a placeholder file, never the real content."),
        ("persist_minutes", "int:0:10080", "Keep a source's changes (minutes)", ""),
        ("files", "files", "Custom files", "Placed on the fake filesystem for SSH, Telnet, FTP and HTTP file reads.")],
    "alerts": [
        ("on", "flags:login_success|honeytoken|payload|threshold", "Alert on", ""),
        ("min_interval", "int:0:86400", "Quiet period (seconds)", "Per source and alert type."),
        ("threshold.connection_count", "int:1:100000", "Threshold connections", ""),
        ("threshold.time_window", "int:1:86400", "Threshold window (seconds)", ""),
        ("webhook.enabled", "bool", "Send to webhook", ""), ("webhook.url", "url", "Webhook URL", "JSON POST. Includes a text field, so Slack-style hooks work."),
        ("email.enabled", "bool", "Send email", ""), ("email.smtp_server", "str", "SMTP server", ""),
        ("email.smtp_port", "port", "SMTP port", ""), ("email.use_tls", "bool", "STARTTLS", ""),
        ("email.username", "str", "SMTP username", ""), ("email.password", "secret", "SMTP password", ""),
        ("email.from_address", "str", "From", ""), ("email.to_addresses", "list", "To", "One per line.")],
    "siem-server": [
        ("enabled", "bool", "Forward events", "Newline-delimited JSON over TCP."),
        ("ip_address", "str", "Host", ""), ("port", "port", "Port", "")],
    "storage": [
        ("retention_days", "int:1:3650", "Keep events (days)", ""),
        ("max_capture_mb", "int:1:500", "Largest payload kept (MB)", ""),
        ("max_capture_total_mb", "int:1:100000", "Total payload storage (MB)", "")],
    "fetch": [
        ("enabled", "bool", "Fetch payloads for analysis", "Downloads the files attackers point at, straight from this host's address. Never executed, never shown to the attacker."),
        ("per_source_hour", "int:1:1000", "Fetches per source, per hour", ""),
        ("per_host_hour", "int:1:1000", "Fetches per target host, per hour", ""),
        ("per_hour", "int:1:10000", "Fetches in total, per hour", "")],
}
SECRET_KEYS = {("alerts", "email.password"), ("network", "geo_api_key")}
SECTION_SCHEMA["network"].append(("geo_api_key", "secret", "ipgeolocation.io API key", "Blank disables lookups."))


def _get(d, dotted):
    for k in dotted.split("."):
        d = d.get(k, {}) if isinstance(d, dict) else {}
    return d


def _set(d, dotted, v):
    ks = dotted.split(".")
    for k in ks[:-1]:
        d = d.setdefault(k, {})
    d[ks[-1]] = v


def _line(v, label, limit=300):
    """Single-line string. CR/LF/NUL are refused: these values end up in protocol banners."""
    if not isinstance(v, str) or len(v) > limit or re.search(r"[\r\n\0]", v):
        raise ValueError(f"{label}: must be a single line of at most {limit} characters")
    return v


def validate(typ, v, label):
    """Return a clean value for a schema type or raise ValueError with a readable message."""
    kind, _, arg = typ.partition(":")
    if kind == "bool":
        if not isinstance(v, bool):
            raise ValueError(f"{label}: must be on or off")
        return v
    if kind in ("int", "port"):
        lo, hi = (1, 65535) if kind == "port" else map(int, arg.split(":"))
        try:
            v = int(v)
        except (TypeError, ValueError):
            raise ValueError(f"{label}: must be a number")
        if not lo <= v <= hi:
            raise ValueError(f"{label}: must be between {lo} and {hi}")
        return v
    if kind in ("level", "choice"):
        opts = LEVELS if kind == "level" else arg.split("|")
        if v not in opts:
            raise ValueError(f"{label}: must be one of {', '.join(opts)}")
        return v
    if kind == "flags":
        return [x for x in arg.split("|") if x in (v or [])]
    if kind in ("ip", "ipopt"):
        if kind == "ipopt" and not v:
            return ""
        try:
            return str(ipaddress.IPv4Address(str(v).strip()))
        except ValueError:
            raise ValueError(f"{label}: must be an IPv4 address")
    if kind == "url":
        v = _line(v, label, 2000).strip()
        if v and not re.match(r"https?://[^/\s]+", v):
            raise ValueError(f"{label}: must be an http or https URL")
        return v
    if kind == "host":
        v = _line(v, label).strip()
        if v and not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?", v):
            raise ValueError(f"{label}: use 1 to 63 letters, numbers and hyphens, without a hyphen at either end")
        return v
    if kind in ("str", "secret"):
        return _line(v, label)
    if not isinstance(v, list) or len(v) > 500:
        raise ValueError(f"{label}: must be a list of at most 500 entries")
    if kind == "list":
        return [_line(x, label).strip() for x in v if str(x).strip()]
    out = []
    for i, x in enumerate(v, 1):
        where = f"{label} row {i}"
        if not isinstance(x, dict):
            raise ValueError(f"{where}: malformed")
        if kind == "creds":
            out.append({"username": _line(x.get("username", ""), where), "password": _line(x.get("password", ""), where)})
        elif kind == "procs":
            out.append({"name": _line(x.get("name", ""), where), "pid": validate("int:1:4194304", x.get("pid"), where)})
        else:
            path, content = _line(x.get("path", ""), where).strip(), x.get("content", "")
            if not path.startswith("/") or ".." in path.split("/"):
                raise ValueError(f"{where}: path must be absolute, without ..")
            if not isinstance(content, str) or len(content) > 262144:
                raise ValueError(f"{where}: content must be text under 256 KB")
            if kind == "files":
                mode = str(x.get("mode") or "0644")
                if not re.fullmatch(r"0?[0-7]{3}", mode):
                    raise ValueError(f"{where}: mode must look like 0644")
                out.append({"path": path, "content": content, "owner": _line(x.get("owner") or "root", where), "mode": mode})
            else:
                out.append({"path": path, "content": content, "status": validate("int:100:599", x.get("status", 200), where),
                            "content_type": _line(x.get("content_type") or "text/html; charset=utf-8", where)})
    return out


# --- profiles ---------------------------------------------------------------
def random_hostname(style="linux"):
    """A believable server name. Picked per installation, so there is no shared default to recognize."""
    pick, n = secrets.choice, secrets.randbelow(24) + 1
    site = pick(("nyc", "dal", "chi", "atl", "den", "sea", "iad", "phx", "lon", "fra"))
    if style == "windows":                                                   # NetBIOS names stop at 15 characters
        role = pick(("SQL", "DB", "APP", "FS", "RDS", "ERP", "FIN", "MGMT"))
        return pick((f"{site.upper()}-{role}{n:02}", f"{role}-PRD-{n:02}", f"SRV-{role}{n:02}", f"{site.upper()}{role}{n:02}"))
    if style == "iot":
        return pick(("dvr", "nvr", "ipcam", "gw", "router")) + pick(("", "-")) + secrets.token_hex(2)
    if style == "ai":
        return pick(("gpu", "llm", "ml", "ai", "inference")) + pick(("-", "-prod-", "-dev-", "")) + f"{n:02}"
    role = pick(("db", "redis", "search", "cache", "etl", "docker", "logs") if style == "data" else ("web", "app", "portal", "intranet", "api", "crm", "files", "wiki", "cms", "shop"))
    return pick((f"{role}-{pick(('prod', 'prd', 'live'))}-{n:02}", f"{site}-{role}-{n:02}", f"{site}{role}{n:02}", f"{role}{n:02}", f"{role}-{n:02}-{site}"))


PROFILES = {
    "linux-web": {"label": "Linux web server", "about": "SSH, HTTP, FTP and MySQL on Ubuntu.",
        "on": ["ssh", "http", "ftp", "mysql"],
        "set": {"deception": {"system_info": {"os": "Ubuntu 22.04.4 LTS", "kernel": "5.15.0-105-generic", "arch": "x86_64"}},
                "services": {"ssh": {"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.7"}, "http": {"server_name": "Apache/2.4.52 (Ubuntu)"}}}},
    "windows": {"label": "Windows server", "about": "RDP and MSSQL, with IIS headers on HTTP.",
        "on": ["rdp", "mssql", "http"],
        "names": "windows", "set": {"services": {"http": {"server_name": "Microsoft-IIS/10.0"}}}},
    "data-tier": {"label": "Exposed data tier", "about": "MySQL, Redis, Elasticsearch and an open Docker API.",
        "on": ["ssh", "mysql", "redis", "elasticsearch", "docker"],
        "names": "data", "set": {"deception": {"system_info": {"os": "Ubuntu 20.04.6 LTS", "kernel": "5.4.0-182-generic", "arch": "x86_64"}},
                "services": {"ssh": {"banner": "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.11"}, "redis": {"require_auth": False}}}},
    "windows-files": {"label": "Windows file server", "about": "SMB and RDP. Looks like an unpatched 2008 R2 box, which is what worms and ransomware crews look for.",
        "on": ["smb", "rdp"],
        "names": "windows", "set": {"services": {"rdp": {"os_version": "6.1.7601"}}}},
    "ai-server": {"label": "AI server", "about": "Ollama and an MCP tool server next to SSH.",
        "on": ["ssh", "ollama", "mcp"],
        "names": "ai", "set": {"deception": {"system_info": {"os": "Ubuntu 22.04.4 LTS", "kernel": "5.15.0-105-generic", "arch": "x86_64"}},
                "services": {"ssh": {"banner": "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.7"}}}},
    "android": {"label": "Android TV box", "about": "Open ADB port and nothing else. Aimed at Android botnets.",
        "on": ["adb"],
        "names": "iot", "set": {}},
    "iot": {"label": "IoT device", "about": "Telnet, HTTP and VNC on a small ARM box. Aimed at botnet loaders.",
        "on": ["telnet", "http", "vnc"],
        "names": "iot", "set": {"deception": {"system_info": {"os": "Linux (BusyBox v1.19.4)", "kernel": "3.10.14", "arch": "armv7l"}},
                "services": {"telnet": {"auth_mode": "after_n", "auth_accept_after": 2},
                             "http": {"server_name": "GoAhead-Webs"}}}},
}


def merge(d, u):
    for k, v in u.items():
        if isinstance(v, dict) and isinstance(d.get(k), dict):
            merge(d[k], v)
        else:
            d[k] = copy.deepcopy(v)
    return d


def interface_ip(name):
    """IPv4 address of a network interface. Raises ValueError naming the ones that exist."""
    names = [n for _, n in socket.if_nameindex()]
    if name not in names:
        raise ValueError(f"{name!r} is not an IPv4 address or an interface on this machine. Interfaces: {', '.join(names)}")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            return socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, struct.pack("256s", name.encode()[:15]))[20:24])     # SIOCGIFADDR
        except OSError:
            raise ValueError(f"Interface {name} has no IPv4 address") from None


def bind_address(value):
    """An address as given, or an interface name turned into its current address."""
    try:
        return str(ipaddress.IPv4Address(value))
    except ValueError:
        return interface_ip(value)


class Config:
    """Thread-safe holder for the live configuration and its file."""

    def __init__(self, path, base_dir):
        self.path, self.base_dir = path, base_dir
        self.lock = threading.RLock()
        self.data = copy.deepcopy(DEFAULT_CONFIG)
        existed = os.path.exists(path)
        if existed:
            # A config that exists but cannot be read must stop startup. Falling back to
            # defaults would silently expose services the operator had turned off.
            try:
                with open(path) as f:
                    stored = json.load(f)
            except (OSError, ValueError) as e:
                raise SystemExit(f"error: cannot read {path}: {e}")
            self._migrate(stored)
            merge(self.data, stored)
            for name in set(self.data["services"]) - set(SERVICE_SCHEMA):
                del self.data["services"][name]
        if not self.data["deception"]["seed"]:
            self.data["deception"]["seed"] = secrets.token_hex(16)
            existed = False
        if not self.data["deception"]["name_from"]:                          # a new install, or one from before names were random
            d, svc = self.data["deception"], self.data["services"]
            known = d["system_info"]["hostname"] in ("web-prod-01", "SQL-PROD-01", "data-prod-02", "dvr")
            d["name_from"] = "random" if known else "operator"
            for n, old in (("rdp", "WIN-SRV2019"), ("mssql", "SQL-PROD-01")):
                if svc[n]["server_name"] == old and d["system_info"]["hostname"] != old:
                    svc[n]["server_name"] = random_hostname("windows")
            if known:
                self._rename(self.data, random_hostname())
            existed = False
        if not self.data["services"]["smb"]["server_name"]:                  # one Windows machine behind RDP and SMB
            self.data["services"]["smb"]["server_name"] = self.data["services"]["rdp"]["server_name"]
            existed = False
        if not existed:
            self.save()

    @staticmethod
    def _rename(c, name):
        """Change the fake host's name everywhere it is shown."""
        si, svc = c["deception"]["system_info"], c["services"]
        was, si["hostname"] = si["hostname"], name
        for service, key in (("vnc", "desktop_name"), ("telnet", "banner"), ("rdp", "server_name"), ("mssql", "server_name"), ("smb", "server_name")):
            v = svc[service][key]
            if v == was or v.startswith((was + ":", was + " ")):
                svc[service][key] = name + v[len(was):]

    @staticmethod
    def _migrate(c):
        """Carry 1.0.x settings forward."""
        old = c.get("services", {}).pop("siem", None)     # the old menu wrote SIEM here, the logger read elsewhere
        if old and "siem-server" not in c:
            c["siem-server"] = old
        if c.get("siem-server") and "enabled" not in c["siem-server"]:
            c["siem-server"]["enabled"] = True
        c.pop("global_interaction_level", None)
        c.pop("analytics", None)
        for k in ("allow", "username", "password_hash"):  # replaced by the access token
            c.get("web", {}).pop(k, None)

    def resolve(self, p):
        return p if os.path.isabs(p) else os.path.join(self.base_dir, p)

    def snapshot(self):
        with self.lock:
            return copy.deepcopy(self.data)

    def save(self):
        with self.lock:
            d = os.path.dirname(self.path)
            os.makedirs(d, exist_ok=True)
            fd, tmp = tempfile.mkstemp(dir=d)      # mkstemp is 0600: the file holds API keys and passwords
            with os.fdopen(fd, "w") as f:
                json.dump(self.data, f, indent=4)
            os.replace(tmp, self.path)

    def _named(self, new):
        """After an edit: carry a new name to every service, or pick one if it was left blank."""
        si = new["deception"]["system_info"]
        was, now = self.data["deception"]["system_info"]["hostname"], si["hostname"]
        if was != now:
            si["hostname"] = was
            new["deception"]["name_from"] = "operator" if now else "random"
            self._rename(new, now or random_hostname("iot" if "BusyBox" in si["os"] else "windows" if was == new["services"]["rdp"]["server_name"] else "linux"))

    def _commit(self, new):
        """Swap in a new config and persist it. Restores the old one if the write fails."""
        old, self.data = self.data, new
        try:
            self.save()
        except OSError:
            self.data = old
            raise

    def _apply(self, target, schema, changes, secrets_for=None):
        fields = {k: (t, l) for k, t, l, _ in schema}
        for key, val in changes.items():
            if key not in fields:
                raise ValueError(f"Unknown setting: {key}")
            typ, label = fields[key]
            if typ == "secret" and val is None:       # None = leave the stored secret alone
                continue
            _set(target, key, validate(typ, val, label))

    def update_service(self, name, changes):
        with self.lock:
            new = copy.deepcopy(self.data)
            self._apply(new["services"][name], SERVICE_SCHEMA[name], changes)
            self._check(new)
            self._commit(new)

    def update_section(self, name, changes):
        with self.lock:
            new = copy.deepcopy(self.data)
            self._apply(new[name], SECTION_SCHEMA[name], changes)
            self._named(new)
            self._commit(new)

    def apply_document(self, doc):
        """Apply a central server's configuration: all of it, or none if any value is invalid."""
        with self.lock:
            new = copy.deepcopy(self.data)
            for part, schema in (("services", SERVICE_SCHEMA), ("sections", SECTION_SCHEMA)):
                items = doc.get(part) or {}
                if not isinstance(items, dict):
                    raise ValueError(f"{part}: must be an object")
                for name, changes in items.items():
                    if name not in schema or not isinstance(changes, dict):
                        raise ValueError(f"Unknown or malformed {part} entry: {str(name)[:60]}")
                    self._apply(new["services"][name] if part == "services" else new[name], schema[name], changes)
            self._check(new)
            self._named(new)
            self._commit(new)

    @staticmethod
    def _check(c):
        if not c["services"]["ssh"]["banner"].startswith("SSH-2.0-"):
            raise ValueError("Version banner: must start with SSH-2.0-")
        if not c["services"]["ftp"]["banner"].startswith("220"):
            raise ValueError("Greeting: must start with 220")
        used = {c["web"]["port"]: "the web console"}
        for n, s in c["services"].items():
            if s["port"] in used:
                raise ValueError(f"Port {s['port']} is already assigned to {used[s['port']]}")
            used[s["port"]] = n

    def apply_profile(self, pid):
        p = PROFILES[pid]
        with self.lock:
            new = copy.deepcopy(self.data)
            merge(new, p["set"])
            style, si, svc = p.get("names", "linux"), new["deception"]["system_info"], new["services"]
            if new["deception"]["name_from"] != "operator":                  # a name the operator chose stays
                self._rename(new, random_hostname(style))
            if style == "windows":
                svc["rdp"]["server_name"] = svc["mssql"]["server_name"] = svc["smb"]["server_name"] = si["hostname"]
            if style == "iot":
                svc["telnet"]["banner"], svc["vnc"]["desktop_name"] = si["hostname"] + " login service", si["hostname"]
            for n, s in new["services"].items():
                s["enabled"] = n in p["on"]
            self._commit(new)

    def public(self):
        """Config for the console, with secrets replaced by a set/unset flag."""
        c = self.snapshot()
        c["deception"].pop("seed", None)
        c["deception"].pop("name_from", None)
        for sec, key in SECRET_KEYS:
            _set(c[sec], key, {"set": bool(_get(c[sec], key))})
        return c
