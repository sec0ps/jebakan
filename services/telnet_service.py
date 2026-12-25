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
Telnet: option negotiation, login, and the shared shell. Works for IoT loaders as well as people.
"""

import re
import time

from core.shell import Exit, LineEditor
from services.base_service import BaseService

IAC = 255


class TelnetService(BaseService):
    name = "telnet"

    def handle(self, sock, sess):
        sock.sendall(bytes([IAC, 251, 1, IAC, 251, 3, IAC, 253, 31]))      # WILL ECHO, WILL SGA, DO NAWS
        io = TelnetIO(sock, sess)
        sock.sendall(f"\r\n{self.sc['banner']}\r\n".encode("latin1", "replace"))
        host = self.config["deception"]["system_info"]["hostname"].split(".")[0]
        user = None
        for _ in range(self.sc["auth_attempts"]):
            u = io.prompt(f"\r\n{host} login: ", True)
            p = io.prompt("Password: ", False)
            if self.login(sess, u, p):
                user = u
                break
            time.sleep(1)
            sock.sendall(b"\r\nLogin incorrect\r\n")
        if user is None:
            return
        sh = self.shell(sess, user)
        ed = LineEditor(sh, io.send)
        try:
            last = time.strftime("%a %b %e %H:%M:%S %Y", time.localtime(time.time() - 71333))
            ed.out(f"Last login: {last} from 10.20.4.41 on pts/0\n" + sh.prompt())
            ed.feed(io.pushback)
            while True:
                ed.feed(io.recv())
        except Exit:
            ed.out("logout\n")
        finally:
            ed.rec.close()


class TelnetIO:
    """Strips telnet commands from the stream and records what the client negotiates."""

    def __init__(self, sock, sess):
        self.sock, self.sess, self.raw, self.pushback, self.seen = sock, sess, b"", b"", False

    def send(self, data):
        self.sock.sendall(data.replace(b"\xff", b"\xff\xff"))

    def recv(self):
        while True:
            d = self.sock.recv(4096)
            if not d:
                raise EOFError
            r = (self.raw + d)[-65536:]
            out, i = bytearray(), 0
            while i < len(r):
                if r[i] != IAC:
                    out.append(r[i])
                    i += 1
                elif i + 1 >= len(r):
                    break
                elif r[i + 1] == IAC:
                    out.append(IAC)
                    i += 2
                elif r[i + 1] == 250:                       # subnegotiation, up to IAC SE
                    end = r.find(bytes([IAC, 240]), i)
                    if end < 0:
                        break
                    i = end + 2
                elif r[i + 1] > 250:
                    if i + 2 >= len(r):
                        break
                    if not self.seen:
                        self.seen = True
                        self.sess.log("telnet_negotiation", options=r[:60].hex())
                    i += 3
                else:
                    i += 2
            self.raw = r[i:]
            if out:
                return bytes(out).replace(b"\r\0", b"\r")

    def prompt(self, text, echo):
        self.sock.sendall(text.encode("latin1", "replace"))
        buf, self.pushback, shown = self.pushback, b"", 0
        while True:
            m = re.search(rb"[\r\n]", buf)
            end = m.start() if m else len(buf)
            if echo:
                self.send(buf[shown:end].replace(b"\x7f", b"\b \b"))
                shown = end
            if m:
                self.pushback = buf[end + 1:].lstrip(b"\n") if m[0] == b"\r" else buf[end + 1:]
                self.sock.sendall(b"\r\n")
                line = []
                for c in buf[:end].decode("latin1"):
                    if c in "\x7f\x08":
                        del line[-1:]
                    elif c >= " ":
                        line.append(c)
                return "".join(line)
            if len(buf) > 512:
                raise EOFError
            buf += self.recv()
            if not buf[:end]:                               # LF left over from the previous CR LF
                buf = buf.lstrip(b"\n") if text.startswith("Pass") else buf
