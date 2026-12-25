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
NTLM as seen from the server: the challenge, the client's answer, and the check against a known password.
Shared by RDP and SMB.
"""

import datetime
import hashlib
import hmac
import struct

OID_SPNEGO, OID_NTLM = b"\x06\x06\x2b\x06\x01\x05\x05\x02", b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x02\x02\x0a"


def der(tag, body):
    n = len(body)
    return bytes([tag]) + (bytes([n]) if n < 128 else b"\x81" + bytes([n]) if n < 256 else b"\x82" + struct.pack(">H", n)) + body


def filetime(ts=None):
    """Windows time: 100 ns units since 1601."""
    ts = datetime.datetime.now(datetime.timezone.utc).timestamp() if ts is None else ts
    return int((ts + 11644473600) * 10000000)


def md4(data):
    """OpenSSL 3 no longer offers MD4, and NTLM is built on it."""
    m = 0xffffffff
    rot = lambda x, n: ((x << n) | (x >> (32 - n))) & m
    data += b"\x80" + bytes((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    a, b, c, d = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
    for i in range(0, len(data), 64):
        x, s = struct.unpack("<16I", data[i:i + 64]), (a, b, c, d)
        for f, k, order, shifts in (
                (lambda x, y, z: x & y | ~x & z, 0, range(16), (3, 7, 11, 19)),
                (lambda x, y, z: x & y | x & z | y & z, 0x5a827999, (0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15), (3, 5, 9, 13)),
                (lambda x, y, z: x ^ y ^ z, 0x6ed9eba1, (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15), (3, 9, 11, 15))):
            for n, j in enumerate(order):
                a, b, c, d = d, rot((a + f(b, c, d) + x[j] + k) & m, shifts[n % 4]), b, c
        a, b, c, d = ((p + q) & m for p, q in zip(s, (a, b, c, d)))
    return struct.pack("<4I", a, b, c, d)


def rc4(key, data):
    s, j, out = list(range(256)), 0, bytearray()
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 255
        s[i], s[j] = s[j], s[i]
    i = j = 0
    for c in data:
        i = (i + 1) & 255
        j = (j + s[i]) & 255
        s[i], s[j] = s[j], s[i]
        out.append(c ^ s[(s[i] + s[j]) & 255])
    return bytes(out)


def challenge_message(challenge, domain, host, os_version):
    """Type 2 message."""
    nb = (domain.upper() or host.upper())[:15]
    u16 = lambda s: s.encode("utf-16-le")
    av = lambda i, b: struct.pack("<HH", i, len(b)) + b
    info = av(2, u16(nb)) + av(1, u16(host.upper()[:15])) + av(4, u16("corp.local")) + av(3, u16(host.lower() + ".corp.local")) + av(7, struct.pack("<Q", filetime())) + av(0, b"")
    try:
        v = [int(x) for x in os_version.split(".")]
        osver = struct.pack("<BBH3xB", v[0], v[1], v[2], 15)
    except (ValueError, IndexError, struct.error):
        osver = struct.pack("<BBH3xB", 10, 0, 17763, 15)
    name = u16(nb)
    return b"NTLMSSP\0" + struct.pack("<IHHII", 2, len(name), len(name), 56, 0xe28a8215) + challenge + bytes(8) \
        + struct.pack("<HHI", len(info), len(info), 56 + len(name)) + osver + name + info


class Answer:
    """Type 3 message, or the bare responses an old SMB1 client sends."""

    def __init__(self, user, domain, workstation, lm, nt, challenge, key=b""):
        self.user, self.domain, self.workstation, self.lm, self.nt, self.challenge, self.key = user, domain, workstation, lm, nt, challenge, key
        if len(nt) > 24:
            self.hash, self.hash_type = f"{user}::{domain}:{challenge.hex()}:{nt[:16].hex()}:{nt[16:].hex()}", "NetNTLMv2"
        else:
            self.hash, self.hash_type = f"{user}::{domain}:{lm.hex()}:{nt.hex()}:{challenge.hex()}", "NetNTLMv1"

    @classmethod
    def parse(cls, m, challenge):
        """None if this is not a complete type 3 message."""
        if len(m) < 64 or m[:8] != b"NTLMSSP\0" or m[8] != 3:
            return None

        def field(off):
            n, _, o = struct.unpack_from("<HHI", m, off)
            return m[o:o + n]
        flags = struct.unpack_from("<I", m, 60)[0]
        dec = lambda b: b.decode("utf-16-le" if flags & 1 else "latin1", "replace")
        return cls(dec(field(36)), dec(field(28)), dec(field(44)), field(12), field(20), challenge, field(52) if flags & 0x40000000 else b"")

    @property
    def anonymous(self):
        return not self.user and len(self.nt) < 16

    def session_key(self, password):
        """The session key if this password produced the answer, otherwise None. NetNTLMv2 only."""
        if len(self.nt) <= 24:
            return None
        k = hmac.new(md4(password.encode("utf-16-le")), (self.user.upper() + self.domain).encode("utf-16-le", "replace"), hashlib.md5).digest()
        if not hmac.compare_digest(hmac.new(k, self.challenge + self.nt[16:], hashlib.md5).digest(), self.nt[:16]):
            return None
        k = hmac.new(k, self.nt[:16], hashlib.md5).digest()
        return rc4(k, self.key) if len(self.key) == 16 else k


# --- SPNEGO wrapping, used by SMB -------------------------------------------
def spnego_hello():
    return der(0x60, OID_SPNEGO + der(0xa0, der(0x30, der(0xa0, der(0x30, OID_NTLM)))))


def mech_list(blob):
    """The mechanism list from a client's first SPNEGO token, exactly as sent. The integrity check covers these bytes."""
    def inner(b):                                          # content of the first DER element, and that element whole
        n, i = b[1], 2
        if n & 0x80:
            i += n & 0x7f
            n = int.from_bytes(b[2:i], "big")
        return b[i:i + n], b[:i + n]
    try:
        body = inner(blob)[0]                              # application 0: the SPNEGO OID, then NegTokenInit
        init = inner(inner(body[len(OID_SPNEGO):])[0])[0]
        return inner(inner(init)[0])[1]
    except IndexError:
        return b""


def signature(key, data):
    """NTLM signature number 0 from server to client, with extended session security and key exchange."""
    k = [hashlib.md5(key + b"session key to server-to-client " + w + b" key magic constant\0").digest() for w in (b"signing", b"sealing")]
    return b"\x01\0\0\0" + rc4(k[1], hmac.new(k[0], bytes(4) + data, hashlib.md5).digest()[:8]) + bytes(4)


def spnego_reply(token=b"", done=False, mic=b""):
    return der(0xa1, der(0x30, der(0xa0, b"\x0a\x01" + (b"\0" if done else b"\x01")) + (b"" if done else der(0xa1, OID_NTLM)) + (der(0xa2, der(4, token)) if token else b"") + (der(0xa3, der(4, mic)) if mic else b"")))
