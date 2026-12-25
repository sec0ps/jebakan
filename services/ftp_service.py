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
FTP over the in-memory filesystem: passive data channels, listings, downloads, upload capture.
"""

import posixpath
import socket
import time

from core.vfs import FSError
from services.base_service import BaseService, LineReader


class FTPService(BaseService):
    name = "ftp"

    def handle(self, sock, sess):
        FTPConn(self, sock, sess).run()


class FTPConn:
    PREAUTH = ("USER", "PASS", "QUIT", "FEAT", "SYST", "AUTH", "OPTS", "NOOP")

    def __init__(self, svc, sock, sess):
        self.s, self.sock, self.sess = svc, sock, sess
        self.r = LineReader(sock, 4096)
        self.user, self.authed, self.anon, self.sh, self.pasv, self.rnfr, self.rest = "", False, False, None, None, None, 0

    def reply(self, text):
        self.sock.sendall((text + "\r\n").encode("latin1", "replace"))

    def run(self):
        self.reply(self.s.sc["banner"])
        try:
            while True:
                line = self.r.line().decode("latin1")
                cmd, _, arg = line.partition(" ")
                cmd = cmd.upper()
                if cmd not in ("USER", "PASS"):
                    self.sess.command(line)
                fn = getattr(self, "c_" + cmd, None) if cmd.isalpha() else None
                if not fn:
                    self.reply("500 Unknown command.")
                elif not self.authed and cmd not in self.PREAUTH:
                    self.reply("530 Please login with USER and PASS.")
                else:
                    try:
                        if fn(arg if cmd == "PASS" else arg.strip()) is False:
                            return
                    except FSError as e:
                        self.reply(f"550 {e}.")
        finally:
            if self.pasv:
                self.pasv.close()

    def c_USER(self, a):
        self.user = a
        self.reply("331 Please specify the password.")

    def c_PASS(self, a):
        if self.s.login(self.sess, self.user, a):
            self.authed, self.anon = True, self.user.lower() in ("anonymous", "ftp")
            self.sh = self.s.shell(self.sess, "ftp" if self.anon else self.user)
            if self.anon:
                self.sh.cwd = "/"
            return self.reply("230 Login successful.")
        time.sleep(1)
        self.reply("530 Login incorrect.")
        if self.sess.tries >= self.s.sc["auth_attempts"]:
            return False

    def c_QUIT(self, a):
        self.reply("221 Goodbye.")
        return False

    def c_SYST(self, a):
        self.reply("215 UNIX Type: L8")

    def c_FEAT(self, a):
        self.reply("211-Features:\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n UTF8\r\n211 End")

    def c_NOOP(self, a):
        self.reply("200 NOOP ok.")

    def c_OPTS(self, a):
        self.reply("200 Always in UTF8 mode.")

    def c_AUTH(self, a):
        self.reply("530 Please login with USER and PASS.")

    def c_TYPE(self, a):
        self.reply(f"200 Switching to {'Binary' if a.upper().startswith('I') else 'ASCII'} mode.")

    def c_MODE(self, a):
        self.reply("200 Mode set to S.")

    def c_STRU(self, a):
        self.reply("200 Structure set to F.")

    def c_PWD(self, a):
        self.reply(f'257 "{self.sh.cwd}" is the current directory')
    c_XPWD = c_PWD

    def c_CWD(self, a):
        self.reply("550 Failed to change directory." if self.sh.do_cd([a or "/"], "") else "250 Directory successfully changed.")
    c_XCWD = c_CWD

    def c_CDUP(self, a):
        return self.c_CWD("..")

    # --- data channel -------------------------------------------------------
    def _listen(self):
        if self.pasv:
            self.pasv.close()
        self.pasv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.pasv.bind((self.sess.local_ip, 0))
        self.pasv.listen(1)
        self.pasv.settimeout(15)
        return self.pasv.getsockname()[1]

    def c_PASV(self, a):
        port = self._listen()
        ip = self.s.config["network"]["public_ip"] or self.sess.local_ip
        self.reply(f"227 Entering Passive Mode ({ip.replace('.', ',')},{port >> 8},{port & 255}).")

    def c_EPSV(self, a):
        self.reply(f"229 Entering Extended Passive Mode (|||{self._listen()}|)")

    def c_PORT(self, a):
        # active mode would make the honeypot connect to an address the client picks (FTP bounce)
        self.sess.log("ftp_active_mode_refused", target=a)
        self.reply("500 Illegal PORT command.")
    c_EPRT = c_PORT

    def _open(self):
        if not self.pasv:
            return self.reply("425 Use PORT or PASV first.")
        p, self.pasv = self.pasv, None
        try:
            while True:
                d, addr = p.accept()
                if addr[0] == self.sess.ip:          # ignore third parties racing for the data port
                    d.settimeout(30)
                    return d
                d.close()
        except OSError:
            self.reply("425 Failed to establish connection.")
        finally:
            p.close()

    def _send(self, data, what):
        d = self._open()
        if d:
            with d:
                self.reply("150 " + what)
                d.sendall(data)
            self.reply("226 Transfer complete.")

    def _list(self, a, names):
        p = self.sh.path(next((x for x in a.split() if not x.startswith("-")), ""))
        self.sh._need_read(p)
        n = self.sh.fs.get(p)
        items = sorted(n.kids.items()) if n.type == "d" else [(posixpath.basename(p), n)]
        text = "".join(k + "\n" if names else self.sh.ls_line(k, v) for k, v in items)
        self._send(text.replace("\n", "\r\n").encode("latin1", "replace"), "Here comes the directory listing.")

    def c_LIST(self, a):
        self._list(a, False)

    def c_NLST(self, a):
        self._list(a, True)

    def c_SIZE(self, a):
        self.reply(f"213 {len(self.sh.fs.read(self.sh.path(a)))}")

    def c_MDTM(self, a):
        self.reply("213 " + time.strftime("%Y%m%d%H%M%S", time.gmtime(self.sh.fs.get(self.sh.path(a)).mtime)))

    def c_REST(self, a):
        self.rest = int(a[:15]) if a.isascii() and a.isdigit() else 0
        self.reply(f"350 Restart position accepted ({self.rest}).")

    def c_RETR(self, a):
        p = self.sh.path(a)
        self.sh._need_read(p)
        data = self.sh.fs.read(p)
        self.sh._touch_bait(p)
        self.sess.log("file_download", file=p, size=len(data))
        off, self.rest = self.rest, 0
        self._send(data[off:], f"Opening BINARY mode data connection for {a} ({len(data)} bytes).")

    def _writable(self, p):
        if self.s.level != "high" or self.anon and not p.startswith(("/tmp/", "/srv/", "/var/tmp/")):
            raise FSError("Permission denied")
        if not self.anon:
            self.sh._need_write(p)

    def c_STOR(self, a, append=False):
        p = self.sh.path(a)
        self._writable(p)
        self.sh.fs._parent(p)
        d = self._open()
        if not d:
            return
        self.reply("150 Ok to send data.")
        cap, buf = self.s.config["storage"]["max_capture_mb"] * 1048576, bytearray()
        with d:
            while len(buf) <= cap:
                c = d.recv(65536)
                if not c:
                    break
                buf += c
        self.s.hub.capture(self.sess, bytes(buf), p, "ftp")
        self.sh.fs.write(p, bytes(buf), self.sh.user, append)
        self.reply("226 Transfer complete.")

    def c_APPE(self, a):
        return self.c_STOR(a, True)

    def _change(self, a, fn, ok):
        p = self.sh.path(a)
        self._writable(p)
        fn(p)
        self.reply(ok)

    def c_DELE(self, a):
        self._change(a, self.sh.fs.remove, "250 Delete operation successful.")

    def c_RMD(self, a):
        self._change(a, self.sh.fs.remove, "250 Remove directory operation successful.")

    def c_MKD(self, a):
        self._change(a, lambda p: self.sh.fs.mkdir(p, self.sh.user), f'257 "{self.sh.path(a)}" created')

    def c_RNFR(self, a):
        p = self.sh.path(a)
        self.sh.fs.get(p)
        self.rnfr = p
        self.reply("350 Ready for RNTO.")

    def c_RNTO(self, a):
        if not self.rnfr:
            return self.reply("503 RNFR required first.")
        src, self.rnfr = self.rnfr, None
        self._writable(src)
        self._change(a, lambda p: self.sh.fs.move(src, p), "250 Rename successful.")

    def c_SITE(self, a):
        self.reply("200 SITE CHMOD command ok." if a.upper().startswith("CHMOD") else "500 Unknown SITE command.")
