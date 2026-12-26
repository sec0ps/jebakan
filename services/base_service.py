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
Base class for the honeypot services: listener, connection limits, login policy, sessions.
"""

import logging
import re
import socket
import threading
import time
import uuid

from core.shell import URL, Shell
from core.vfs import Bait


class Session:
    """One attacker connection. Everything a service records goes through here, so it always carries the real source."""

    def __init__(self, service, hub, ip, port, local_ip):
        self.id, self.service, self.hub = uuid.uuid4().hex[:16], service, hub
        self.ip, self.port, self.local_ip = ip, port, local_ip
        self.username = None
        self.tries = 0
        self.last = time.time()

    def log(self, event, kind="info", **data):
        self.last = time.time()
        self.hub.log_attack(self.service, self.ip, self.port, event, data, kind=kind, session=self.id)

    def output(self, text):
        """What the fake shell answered. Kept for the session view only: not scored, alerted on or forwarded."""
        if text:
            self.hub.log_attack(self.service, self.ip, self.port, "output", {"text": text[:12000], "size": len(text)}, kind="output", session=self.id)

    def command(self, text, name=None, **data):
        """An interactive command or query. Shells log the raw text; databases pass name= and keep the text in data."""
        if name:
            data["query"] = text
        for url in dict.fromkeys(URL.findall(text)[:10]):
            data.setdefault("urls", []).append(url)
        self.log(name or text, kind="command", **data)


class BaseService:
    name = ""

    def __init__(self, host, port, config, hub, vfs_store):
        self.host, self.port, self.config, self.hub, self.vfs_store = host, port, config, hub, vfs_store
        self.sc = config["services"][self.name]
        self.level = self.sc["interaction_level"]
        self.bait = Bait(config["deception"]["seed"])
        self.timeout = config["resource_limits"]["connection_timeout"]
        self.logger = logging.getLogger(f"honeypot.{self.name}")
        self.lock = threading.Lock()
        self.clients = {}            # socket -> Session
        self.failures = {}           # source -> failed logins, for auth_mode after_n
        self.accepted = {}           # source -> credentials let in by after_n or any, so they keep working
        self.running = False
        self.sock = None

    # --- lifecycle ----------------------------------------------------------
    def start(self):
        """Bind and start accepting. Raises OSError if the port cannot be bound."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((self.host, self.port))
            s.listen(128)
        except OSError:
            s.close()
            raise
        s.settimeout(0.5)
        self.sock, self.running = s, True
        self.thread = threading.Thread(target=self._accept, daemon=True, name=self.name)
        self.thread.start()
        self.hub.log_attack(self.name, "system", 0, "service_start", {"port": self.port}, kind="system")
        self.logger.info("%s honeypot started on %s:%s", self.name.upper(), self.host, self.port)

    def stop(self):
        self.running = False
        if self.sock:
            self.thread.join(2)
            self.sock.close()
        with self.lock:
            open_ = list(self.clients)
        for c in open_:
            self._drop(c)
        self.hub.log_attack(self.name, "system", 0, "service_stop", {"port": self.port}, kind="system")
        self.logger.info("%s honeypot stopped", self.name.upper())

    @staticmethod
    def _drop(sock):
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        sock.close()

    def kick(self, session_id):
        with self.lock:
            socks = [k for k, s in self.clients.items() if s.id == session_id]
        for k in socks:
            self._drop(k)
        return bool(socks)

    def _accept(self):
        while self.running:
            try:
                client, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError as e:
                if self.running:
                    self.logger.error("accept failed: %s", e)
                    time.sleep(0.5)       # out of descriptors: back off instead of spinning
                continue
            net = self.config["network"]
            with self.lock:
                mine = sum(s.ip == addr[0] for s in self.clients.values())
                full = len(self.clients) >= net["max_connections"] or mine >= net["max_per_ip"]
                if not full:
                    sess = Session(self.name, self.hub, addr[0], addr[1], client.getsockname()[0])
                    self.clients[client] = sess
            if full:
                client.close()
                continue
            client.settimeout(self.timeout)
            try:
                threading.Thread(target=self._serve, args=(client, sess), daemon=True).start()
            except RuntimeError:          # thread limit reached
                with self.lock:
                    self.clients.pop(client, None)
                client.close()

    def _serve(self, client, sess):
        start = time.time()
        self.hub.session_open(sess)
        sess.log("connection_attempt", kind="connection")
        try:
            self.handle(client, sess)
        except (OSError, EOFError):
            pass                          # resets and timeouts are normal life for a honeypot
        except Exception as e:
            self.logger.exception("session %s from %s failed", sess.id, sess.ip)
            sess.log("error", error=f"{type(e).__name__}: {e}")
        finally:
            with self.lock:
                self.clients.pop(client, None)
            self._drop(client)
            sess.log("disconnect", duration=round(time.time() - start, 2))
            self.hub.session_close(sess)

    def handle(self, sock, sess):
        raise NotImplementedError

    # --- logins -------------------------------------------------------------
    def candidates(self, username=None):
        """(user, password) pairs that would be accepted; hashed protocols test a client's response against these."""
        out = [(c["username"], c["password"]) for c in self.sc.get("credentials", []) if c["password"] != "*"]
        if self.config["deception"]["breadcrumbs"]:
            out += list(self.bait.pairs)
        return [c for c in out if username is None or c[0] == username]

    def login(self, sess, username, password, **extra):
        """Record a login attempt and decide it. password may be None when only a hash or challenge was seen."""
        sess.tries += 1
        mode, pair = self.sc.get("auth_mode", "list"), (username, password)
        bait = self.bait.pairs.get(pair) if self.config["deception"]["breadcrumbs"] else None
        with self.lock:
            if self.level == "low" or mode == "none":
                ok = False
            else:
                ok = bool(bait) or any(c["username"] == username and c["password"] in ("*", password) for c in self.sc.get("credentials", []))
                ok = ok or mode == "any" or pair in self.accepted.get(sess.ip, ())
                if not ok:
                    if len(self.failures) > 20000:
                        self.failures.clear()
                    self.failures[sess.ip] = n = self.failures.get(sess.ip, 0) + 1
                    ok = mode == "after_n" and n > self.sc["auth_accept_after"]
                if ok and mode in ("any", "after_n"):
                    if len(self.accepted) > 20000:
                        self.accepted.clear()
                    self.accepted.setdefault(sess.ip, set()).add(pair)
                    self.failures.pop(sess.ip, None)
        sess.log("login_attempt", kind="auth", username=username, password=password, success=ok, **extra)
        if bait:
            sess.log("planted_credential_used", kind="honeytoken", username=username, credential=bait)
        if ok:
            sess.username = username
            sess.log("login_success", kind="login", username=username, password=password)
        return ok

    # --- helpers ------------------------------------------------------------
    def fs(self, sess):
        return self.vfs_store.get(sess.ip)

    def shell(self, sess, user="root"):
        fs = self.fs(sess)
        user = re.sub(r"[^\w.@-]", "", user or "")[:32] or "root"
        if user not in fs.users:
            system = {"www-data": 33, "daemon": 1, "bin": 2, "mysql": 112}.get(user)
            fs.users[user] = system or 1000 + len(fs.users)
            if not system:
                fs.mkdirs("/home/" + user, 0o750, user)
        return Shell(sess, fs, self.config, user, self.level, bait=self.bait)

    @staticmethod
    def recvn(sock, n, limit=1 << 24):
        """Read exactly n bytes or raise EOFError."""
        if n > limit:
            raise EOFError("oversized message")
        buf = bytearray()
        while len(buf) < n:
            chunk = sock.recv(min(65536, n - len(buf)))
            if not chunk:
                raise EOFError
            buf += chunk
        return bytes(buf)


class LineReader:
    """Buffered line reader for text protocols, with a length cap."""

    def __init__(self, sock, limit=65536):
        self.sock, self.buf, self.limit = sock, b"", limit

    def line(self):
        while b"\n" not in self.buf:
            if len(self.buf) > self.limit:
                raise EOFError("line too long")
            d = self.sock.recv(4096)
            if not d:
                raise EOFError
            self.buf += d
        l, _, self.buf = self.buf.partition(b"\n")
        return l.rstrip(b"\r")

    def exact(self, n, limit=1 << 24):
        if n > limit or n < 0:
            raise EOFError("oversized message")
        if len(self.buf) < n:
            self.buf += BaseService.recvn(self.sock, n - len(self.buf), limit)
        d, self.buf = self.buf[:n], self.buf[n:]
        return d
