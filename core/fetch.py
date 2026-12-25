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
Payload fetcher: retrieves the files attackers tell the honeypot to download, for analysis.

The URL is chosen by an attacker, so this is built to be useless as a proxy, a scanner or a way
into the local network:
  - the attacker never receives the content; the fake shell keeps showing its placeholder
  - only public addresses are contacted, never this host. The checked address is the one
    connected to, so DNS cannot change in between, and every redirect is checked again
  - GET only, with limits per source, per target host and overall
  - URLs that look like an attack on someone else's server are recorded, not requested
Files go to the capture store and are never executed. Droppers are searched for next-stage URLs.
"""

import collections
import ftplib
import http.client
import ipaddress
import logging
import posixpath
import queue
import re
import socket
import ssl
import struct
import threading
import time
from urllib.parse import unquote, urljoin, urlsplit

from core.shell import URL

log = logging.getLogger("honeypot.fetch")
AGENTS = {"wget": "Wget/1.21.2", "curl": "curl/7.81.0", "windows": "Mozilla/5.0 (Windows NT; Windows NT 10.0; en-US) WindowsPowerShell/5.1.17763.4377"}
# a request line sent to these could be read as commands by the service behind them
BAD_PORTS = {21, 22, 23, 25, 53, 110, 119, 135, 139, 143, 389, 445, 465, 587, 636, 993, 995, 1433, 3306, 3389, 5432, 6379, 11211, 25565, 27017}
ABUSE = re.compile(r"\.\./|\.\.\\|[<>'\"`;|{}\\]|\$\(|\bunion\b.*\bselect\b|\b(?:cmd|exec|command)=|/etc/passwd|<\?|jndi:", re.I)
DOWNLOADER = re.compile(r"\b(?:wget|curl|tftp|ftpget|fetch|lwp-download|urlretrieve|urlopen|certutil|bitsadmin|Invoke-WebRequest|iwr|DownloadString|DownloadFile)\b", re.I)
MAX_STAGE = 3


class Refused(Exception):
    pass


def public_ip(host, own=""):
    """Resolve to one public IPv4 address that is not this machine, or raise Refused."""
    try:
        ip = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except (OSError, UnicodeError):
        raise Refused("host does not resolve")
    a = ipaddress.ip_address(ip)
    if not a.is_global or a.is_multicast:
        raise Refused("not a public address")
    if ip == own:
        raise Refused("address belongs to this honeypot")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.bind((ip, 0))                       # only succeeds for an address on this machine
        except OSError:
            return ip
    raise Refused("address belongs to this honeypot")


def next_stage(data):
    """URLs on download lines of a script, with simple NAME=value variables filled in."""
    if b"\0" in data[:4096]:
        return []
    text = data[:262144].decode("latin1")
    names = dict(re.findall(r"^\s*(?:export\s+)?(\w{1,40})=[\"']?([^\"'\s;$`]{1,300})", text, re.M)[:200])
    found = []
    for line in text.replace(";", "\n").split("\n")[:5000]:
        if DOWNLOADER.search(line):
            line = re.sub(r"\$\{?(\w{1,40})\}?", lambda m: names.get(m[1], m[0]), line[:2000])
            found += [u for u in URL.findall(line) if "$" not in u]
    return list(dict.fromkeys(found))[:20]


class Fetcher:
    def __init__(self, cfg, hub):
        self.cfg, self.hub = cfg, hub
        self.q = queue.Queue(500)
        self.lock = threading.Lock()
        self.times = collections.defaultdict(collections.deque)      # limit key -> request times in the last hour
        self.done = collections.OrderedDict()                        # url -> time of last fetch
        for _ in range(2):
            threading.Thread(target=self._loop, daemon=True, name="fetch").start()

    def submit(self, sess, url, tool="wget", stage=1):
        f = self.cfg.data["fetch"]
        if not f["enabled"] or stage > MAX_STAGE:
            return
        url = url.rstrip(".,)")[:2000]
        try:
            u = urlsplit(url)
            host, port = (u.hostname or "").lower(), u.port
            if not host or u.username or u.scheme.lower() not in ("http", "https", "ftp", "tftp"):
                raise Refused("unsupported URL")
            if port in BAD_PORTS and not (u.scheme.lower() == "ftp" and port == 21):
                raise Refused(f"port {port} is not fetched")
            if ABUSE.search(unquote(url)) or len(u.query) > 200:
                raise Refused("URL looks like an attack on the target")
            with self.lock:
                now = time.time()
                if now - self.done.get(url, 0) < 3600:
                    return
                for key, cap in ((("source", sess.ip), f["per_source_hour"]), (("host", host), f["per_host_hour"]), (("all",), f["per_hour"])):
                    d = self.times[key]
                    while d and now - d[0] > 3600:
                        d.popleft()
                    if len(d) >= cap:
                        raise Refused(f"hourly limit reached ({key[0]})")
                for key in (("source", sess.ip), ("host", host), ("all",)):
                    self.times[key].append(now)
                if len(self.times) > 10000:
                    self.times = collections.defaultdict(collections.deque, {k: d for k, d in self.times.items() if d and now - d[-1] < 3600})
                self.done[url] = now
                if len(self.done) > 10000:
                    self.done.popitem(last=False)
            self.q.put_nowait((sess, url, tool, stage))
        except (Refused, ValueError, queue.Full) as e:
            sess.log("payload_fetch_skipped", url=url, reason=str(e) or "queue full")

    def scan(self, sess, data, stage=1):
        for u in next_stage(data):
            self.submit(sess, u, stage=stage)

    def _loop(self):
        while True:
            sess, url, tool, stage = self.q.get()
            try:
                data, final = self.get(url, AGENTS.get(tool, AGENTS["wget"]))
                if not data:
                    raise Refused("empty response")
                self.hub.capture(sess, data, url, f"fetched, stage {stage}", scan=False)
                if final != url:
                    sess.log("payload_redirected", url=url, final=final)
                self.scan(sess, data, stage + 1)
            except (Refused, OSError, EOFError, ValueError, http.client.HTTPException, ftplib.Error) as e:
                sess.log("payload_fetch_failed", url=url, reason=(str(e) or type(e).__name__)[:200])
            except Exception:
                log.exception("fetch failed")

    def get(self, url, agent):
        """Return (bytes, final URL)."""
        cap = self.cfg.data["storage"]["max_capture_mb"] * 1048576
        end = time.time() + 90                                       # total, so a slow drip cannot hold a worker
        for _ in range(5):
            u = urlsplit(url)
            scheme = u.scheme.lower()
            if scheme not in ("http", "https", "ftp", "tftp") or not u.hostname or u.port in BAD_PORTS and scheme != "ftp":
                raise Refused("redirected to an unsupported URL")
            ip = public_ip(u.hostname, self.cfg.data["network"]["public_ip"])
            if scheme == "ftp":
                return self._ftp(ip, u, cap, end), url
            if scheme == "tftp":
                return self._tftp(ip, u, cap, end), url
            port = u.port or (443 if scheme == "https" else 80)
            c = http.client.HTTPConnection(u.hostname, port, timeout=10)
            c.sock = socket.create_connection((ip, port), 10)        # the address that was checked, not a second lookup
            try:
                if scheme == "https":
                    ctx = ssl._create_unverified_context()           # malware hosts rarely have valid certificates
                    c.sock = ctx.wrap_socket(c.sock, server_hostname=u.hostname)
                default = port == (443 if scheme == "https" else 80)
                c.request("GET", (u.path or "/") + ("?" + u.query if u.query else ""),
                          headers={"Host": u.hostname + ("" if default else f":{port}"), "User-Agent": agent, "Accept": "*/*", "Connection": "close"})
                r = c.getresponse()
                if r.status in (301, 302, 303, 307, 308) and r.getheader("Location"):
                    url = urljoin(url, r.getheader("Location"))
                    if len(url) > 2000 or ABUSE.search(unquote(url)):
                        raise Refused("redirected to a URL that looks like an attack")
                    continue
                if r.status != 200:
                    raise Refused(f"server answered {r.status}")
                return self._read(lambda: r.read1(65536), cap, end), url
            finally:
                c.close()
        raise Refused("too many redirects")

    @staticmethod
    def _read(more, cap, end):
        buf = bytearray()
        while True:
            d = more()
            if not d:
                return bytes(buf)
            buf += d
            if len(buf) > cap:
                raise Refused("larger than the payload limit")
            if time.time() > end:
                raise Refused("took too long")

    def _ftp(self, ip, u, cap, end):
        with ftplib.FTP(timeout=10) as f:                            # ftplib ignores the address in PASV replies
            f.connect(ip, u.port or 21)
            f.login()
            f.voidcmd("TYPE I")
            with f.transfercmd("RETR " + unquote(u.path).lstrip("/")) as s:
                return self._read(lambda: s.recv(65536), cap, end)

    def _tftp(self, ip, u, cap, end):
        name = unquote(u.path).lstrip("/").encode("latin1", "replace").replace(b"\0", b"")
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.sendto(b"\0\x01" + name + b"\0octet\0", (ip, u.port or 69))
            buf, want, peer = bytearray(), 1, None
            while time.time() < end:
                d, addr = s.recvfrom(2048)
                if addr[0] != ip or peer and addr != peer or len(d) < 4:
                    continue
                peer = addr
                op, n = struct.unpack(">HH", d[:4])
                if op == 5:
                    raise Refused("TFTP error")
                if op != 3:
                    continue
                s.sendto(struct.pack(">HH", 4, n), peer)
                if n == want & 0xffff:
                    buf += d[4:]
                    want += 1
                    if len(buf) > cap:
                        raise Refused("larger than the payload limit")
                    if len(d) < 516:
                        return bytes(buf)
        raise Refused("took too long")
