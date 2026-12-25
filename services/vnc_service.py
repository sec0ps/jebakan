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
VNC (RFB 3.8): the response is checked against the configured passwords, unknown ones are kept in
crackable form, and a successful login gets a live terminal drawn over the framebuffer.
"""

import os
import re
import struct
import time

try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
except ImportError:                                    # cryptography before 43
    from cryptography.hazmat.primitives.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.ciphers import Cipher, modes

from core.shell import Exit, LineEditor
from services.base_service import BaseService

COLS, ROWS, CW, CH = 80, 25, 8, 16
W, H = COLS * CW, ROWS * CH
KEYS = {0xff0d: "\r", 0xff8d: "\r", 0xff08: "\x7f", 0xff09: "\t", 0xff1b: "\x1b", 0xff52: "\x1b[A", 0xff54: "\x1b[B"}
WORDLIST = "password admin 123456 12345678 1234 12345 vnc root secret test qwerty passw0rd letmein changeme default raspberry user support 1111 0000 abc123 iloveyou".split()


def respond(password, challenge):
    """VNC auth: DES-ECB of the challenge with a bit-reversed 8-byte key."""
    key = bytes(int(f"{b:08b}"[::-1], 2) for b in password.encode("latin1", "replace")[:8].ljust(8, b"\0"))
    e = Cipher(TripleDES(key * 3), modes.ECB()).encryptor()
    return e.update(challenge) + e.finalize()


class VNCService(BaseService):
    name = "vnc"

    def handle(self, sock, sess):
        sock.sendall(self.sc["server_version"].encode()[:11] + b"\n")
        ver = self.recvn(sock, 12)
        sess.log("vnc_client", version=ver.decode("latin1").strip())
        old = ver[4:11] < b"003.007"
        if old:
            sock.sendall(struct.pack(">I", 2))
        else:
            sock.sendall(b"\x01\x02")
            if self.recvn(sock, 1) != b"\x02":
                return
        challenge = os.urandom(16)
        sock.sendall(challenge)
        resp = self.recvn(sock, 16)
        known = [p for _, p in self.candidates()] + WORDLIST
        pw = next((p for p in known if respond(p, challenge) == resp), None)
        user = next((u for u, p in self.candidates() if p == pw), "")
        extra = {} if pw is not None else {"hash": f"$vnc$*{challenge.hex().upper()}*{resp.hex().upper()}"}
        if not self.login(sess, user, pw, **extra):
            sock.sendall(struct.pack(">I", 1) + (b"" if old else struct.pack(">I", 22) + b"Authentication failure"))
            return
        sock.sendall(struct.pack(">I", 0))
        self.recvn(sock, 1)
        name = self.sc["desktop_name"].encode("utf-8", "replace")
        sock.sendall(struct.pack(">HH", W, H) + struct.pack(">BBBBHHHBBB3x", 32, 24, 0, 1, 255, 255, 255, 16, 8, 0) + struct.pack(">I", len(name)) + name)
        Desktop(self, sock, sess).run()


class Desktop:
    def __init__(self, svc, sock, sess):
        self.s, self.sock, self.sess = svc, sock, sess
        self.grid, self.x, self.y = [[" "] * COLS for _ in range(ROWS)], 0, 0
        self.dirty, self.want, self.last_full = set(range(ROWS)), False, 0
        self.pixels(32, 0, 1, 255, 255, 255, 16, 8, 0)
        self.sh = svc.shell(sess, "root")
        self.ed = LineEditor(self.sh, self.put)

    def pixels(self, bpp, big, true, rm, gm, bm, rs, gs, bs):
        size = bpp // 8 if bpp in (8, 16, 32) else 4

        def pack(r, g, b):
            v = (r * rm // 255 << rs) | (g * gm // 255 << gs) | (b * bm // 255 << bs) if true else (255 if r > 100 else 0)
            return (v & (1 << size * 8) - 1).to_bytes(size, "big" if big else "little")
        bg, fg = pack(0, 0, 0), pack(204, 204, 204)
        self.rowbits = [b"".join(fg if v >> (7 - i) & 1 else bg for i in range(8)) for v in range(256)]

    def put(self, data):
        text = re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", data.decode("latin1"))
        for c in text:
            if c == "\r":
                self.x = 0
            elif c == "\n":
                self.y += 1
            elif c == "\b":
                self.x = max(0, self.x - 1)
            elif " " <= c <= "~":
                if self.x >= COLS:
                    self.x, self.y = 0, self.y + 1
                if self.y >= ROWS:
                    self.scroll()
                self.grid[self.y][self.x] = c
                self.dirty.add(self.y)
                self.x += 1
            if self.y >= ROWS:
                self.scroll()

    def scroll(self):
        self.grid = self.grid[1:] + [[" "] * COLS]
        self.y = ROWS - 1
        self.dirty = set(range(ROWS))

    def flush(self):
        if not (self.want and self.dirty):
            return
        rows, self.dirty, self.want = sorted(self.dirty), set(), False
        out = [struct.pack(">BxH", 0, len(rows))]
        for y in rows:
            line = [FONT[(ord(c) - 32) * CH:(ord(c) - 31) * CH] for c in self.grid[y]]
            if y == self.y and self.x < COLS:
                line[self.x] = b"\xff" * CH
            out.append(struct.pack(">HHHHi", 0, y * CH, W, CH, 0))
            out += [b"".join(self.rowbits[g[r]] for g in line) for r in range(CH)]
        self.sock.sendall(b"".join(out))

    def run(self):
        rd = lambda n: self.s.recvn(self.sock, n)
        self.ed.out(f"Last login: {time.strftime('%a %b %e %H:%M', time.localtime(time.time() - 40211))} on :0\n" + self.sh.prompt())
        try:
            while True:
                t = rd(1)[0]
                if t == 0:
                    self.pixels(*struct.unpack(">3xBxBBHHHBBB3x", rd(19)))
                    self.dirty = set(range(ROWS))
                elif t == 2:
                    rd(struct.unpack(">xH", rd(3))[0] * 4)
                elif t == 3:
                    self.want = True
                    if not rd(9)[0] and time.time() - self.last_full > 0.2:       # full redraws are rate limited
                        self.dirty, self.last_full = set(range(ROWS)), time.time()
                elif t == 4:
                    down, key = struct.unpack(">B2xI", rd(7))
                    c = KEYS.get(key) or (chr(key) if 32 <= key < 127 else None)
                    if down and c:
                        old = self.y
                        self.ed.feed(c.encode())
                        self.dirty |= {old, min(self.y, ROWS - 1)}
                elif t == 5:
                    rd(5)
                elif t == 6:
                    n = struct.unpack(">3xI", rd(7))[0]
                    self.sess.log("vnc_clipboard", kind="command", text=rd(min(n, 1 << 20)).decode("latin1")[:4000])
                else:
                    self.sess.log("vnc_unknown_message", type=t)
                    return
                self.flush()
        except Exit:
            pass
        finally:
            self.ed.rec.close()


# 8x16 bitmap glyphs for ASCII 32-126, rasterised from DejaVu Sans Mono
FONT = bytes.fromhex(
    "0000000000000000000000000000000000000000101010101010001010000000000000002828282800000000000000000000001212167f2424fe28484800000000000000083e"
    "4948380e09493e08080000000000609090621c66090906000000000000001c202030494d45623d0000000000000010101010000000000000000000000c080810101010101008"
    "08040000000030101008080808080810102000000000000008493e1c6b080000000000000000000000101010fe10101000000000000000000000000000000018181020000000"
    "00000000000000380000000000000000000000000000000000181800000000000000020404080818101020204000000000001c224141494141221c0000000000000038080808"
    "080808083e000000000000003e430101020c18207f000000000000003e4101031c0301433e00000000000000060a1a1222427f0202000000000000007e40407c030101433c00"
    "0000000000001e21405e634141231e000000000000007f0202040408181020000000000000003e4141413e6341613e000000000000003c624141633d01423c00000000000000"
    "00001818000000181800000000000000000018180000001818102000000000000000010e70700e0100000000000000000000007f00007f000000000000000000000040380707"
    "38400000000000000000384404081010001010000000000000001e3321474949494720301e00000000000814141422223e6341000000000000007e4141417e4141417e000000"
    "000000001e214040404040211e000000000000007c424141414141427c000000000000007f4040407f4040407f000000000000007f4040407f40404040000000000000001e21"
    "4040434141211e00000000000000414141417f41414141000000000000007c101010101010107c000000000000001c0404040404044438000000000000004244485070484444"
    "420000000000000040404040404040407f0000000000000063635555554941414100000000000000616151514945454343000000000000001c224141414141221c0000000000"
    "00007e434141437e404040000000000000001c224141414141231e060200000000007e4341417e42414140000000000000003e6140603e0301433e00000000000000fe101010"
    "10101010100000000000000041414141414141413e00000000000000416322222214141408000000000000008181815a5a5a666666000000000000006322141c081436224100"
    "000000000000824428281010101010000000000000007f030604081030607f00000000001c101010101010101010101c00000000000040202010101808080404020000003808"
    "08080808080808080838000000000000102844c60000000000000000000000000000000000000000000000ff000000100800000000000000000000000000000000001c22023e"
    "42463a0000000000404040407c66424242667c0000000000000000001c22404040221c0000000000020202023e66424242663e0000000000000000003c66427e40623c000000"
    "00000c1010107c1010101010100000000000000000003e66424242663a02221c0000404040405c6242424242420000000000100000007010101010107c000000000008000000"
    "38080808080808080870000040404040444850704844420000000000701010101010101010100e0000000000000000007f4949494949490000000000000000005c6242424242"
    "420000000000000000003c66424242663c0000000000000000007c66424242667c4040400000000000003e66424242663a0202020000000000003c3220202020200000000000"
    "000000003c42403c02423c0000000000000010107e10101010100e0000000000000000004242424242463a000000000000000000426624243c18180000000000000000008181"
    "5a5a5a242400000000000000000066241818182466000000000000000000422224241418080810300000000000007e02041820407e00000000001c101010106010101010100c"
    "000000001010101010101010101010101000000070101010100c101010101060000000000000000000003946000000000000"
)
