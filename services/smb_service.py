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
SMB: an old Windows file server. Speaks SMB 2.0.2 and 2.1, plus as much SMB1 as worms use.

What it is here to catch: NetNTLMv2 logins, files dropped on shares, PsExec-style service
installs, and the MS17-010 checks, exploits and DoublePulsar uploads that SMB worms send.
Files live in memory, one tree per source.
"""

import fnmatch
import hashlib
import hmac
import os
import posixpath
import re
import struct
import time

from core.vfs import VFS, FSError
from services.base_service import BaseService
from services.ntlm import Answer, challenge_message, filetime, mech_list, signature, spnego_hello, spnego_reply

OK, MORE, NO_MORE_FILES = 0, 0xc0000016, 0x80000006
NOT_IMPLEMENTED, INVALID_HANDLE, INVALID_PARAMETER, NO_SUCH_FILE, END_OF_FILE = 0xc0000002, 0xc0000008, 0xc000000d, 0xc000000f, 0xc0000011
DENIED, NOT_FOUND, COLLISION, PATH_NOT_FOUND, LOGON_FAILURE, INSUFF_RESOURCES = 0xc0000022, 0xc0000034, 0xc0000035, 0xc000003a, 0xc000006d, 0xc0000205
DISK_FULL, IS_DIR, NOT_SUPPORTED, BAD_SHARE, NOT_EMPTY, NOT_DIR, NO_REFERRAL, SESSION_DELETED = 0xc000007f, 0xc00000ba, 0xc00000bb, 0xc00000cc, 0xc0000101, 0xc0000103, 0xc0000225, 0xc0000203
MAX_IO = 1 << 20
u16 = lambda s: s.encode("utf-16-le", "replace")


class SMBService(BaseService):
    name = "smb"

    def __init__(self, *a):
        super().__init__(*a)
        self.guid = hashlib.md5((self.config["deception"]["seed"] + "smb").encode()).digest()
        self.boot = time.time() - 41 * 86400
        self.trees = {}

    def shares(self):
        """name -> (type, remark). Type 0 is a disk, 3 a pipe; the high bit marks an administrative share."""
        out = {s.strip(): (0, "") for s in self.sc["shares"] if re.fullmatch(r"[\w .$-]{1,60}", s.strip())}
        return {"ADMIN$": (0x80000000, "Remote Admin"), "C$": (0x80000000, "Default share"), "IPC$": (0x80000003, "Remote IPC"), **out}

    def tree(self, ip):
        with self.lock:
            if ip not in self.trees:
                while len(self.trees) >= 200:
                    self.trees.pop(next(iter(self.trees)))
                self.trees[ip] = self.build()
            return self.trees[ip]

    def build(self):
        fs, now, b = VFS(), time.time(), self.bait
        files = {
            "/C$/Windows/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n",
            "/C$/Windows/System32/drivers/etc/hosts": "# Copyright (c) 1993-2009 Microsoft Corp.\r\n10.20.4.21       db-prod-01\r\n10.20.4.30       backup01\r\n",
            "/C$/inetpub/wwwroot/web.config": "<?xml version=\"1.0\"?>\r\n<configuration>\r\n  <system.web><compilation debug=\"false\" /></system.web>\r\n</configuration>\r\n",
            "/C$/Users/Administrator/Desktop/todo.txt": "- move finance share off this box before the 2008 R2 retirement\r\n- ask backup team about failed jobs\r\n",
            "/ADMIN$/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n",
            "/ADMIN$/System32/drivers/etc/hosts": "# Copyright (c) 1993-2009 Microsoft Corp.\r\n",
        }
        for d in ("/C$/Program Files", "/C$/Program Files (x86)", "/C$/PerfLogs", "/C$/Windows/Temp", "/ADMIN$/Temp"):
            fs.mkdirs(d, mtime=now - 200 * 86400)
        for s, (kind, _) in self.shares().items():
            if kind:
                continue
            fs.mkdirs("/" + s, mtime=now - 90 * 86400)
            files.update({f"/{s}/Finance/Q3 forecast.csv": "Region,Q1,Q2,Q3\r\nNorth,412000,398500,441200\r\nSouth,287300,301100,295800\r\n",
                          f"/{s}/HR/holiday schedule.txt": "Office closed: Jan 1, Jul 4, Thanksgiving, Dec 24-25\r\n", f"/{s}/IT/readme.txt": "Deployment files for the server team. Do not move.\r\n"})
            if self.config["deception"]["breadcrumbs"]:
                fs.bait_paths.update({
                    f"/{s}/IT/service accounts.txt": f"SQL portal service account\r\n  {b.db_user} / {b.db_pass}\r\n",
                    f"/{s}/IT/deploy/unattend.xml": f"<unattend>\r\n  <AutoLogon>\r\n    <Username>{b.admin_user}</Username>\r\n    <Password><Value>{b.admin_pass}</Value><PlainText>true</PlainText></Password>\r\n  </AutoLogon>\r\n</unattend>\r\n"})
        for i, (p, t) in enumerate({**files, **fs.bait_paths}.items()):
            fs.put(p, t.encode(), 0o644, "root", now - (30 + i * 11) * 86400)
        return fs

    def handle(self, sock, sess):
        c = Conn(self, sock, sess)
        try:
            while True:
                h = self.recvn(sock, 4)
                if h[0] == 0x81:                                      # NetBIOS session request on 139
                    self.recvn(sock, struct.unpack(">H", h[2:])[0], 1024)
                    sock.sendall(b"\x82\0\0\0")
                    continue
                if h[0]:
                    if h[0] != 0x85:
                        sess.log("smb_malformed", raw=h.hex())
                        return
                    continue
                m = self.recvn(sock, int.from_bytes(h[1:], "big"), MAX_IO + 65536)
                try:
                    out = c.smb2(m) if m[:4] == b"\xfeSMB" else c.v1.message(m) if m[:4] == b"\xffSMB" else None
                except (struct.error, IndexError) as e:
                    sess.log("smb_malformed", error=str(e), raw=m[:64].hex())
                    return
                if out is None:
                    sess.log("smb_malformed", raw=m[:64].hex())
                    return
                if out:
                    sock.sendall(struct.pack(">I", len(out)) + out)
        finally:
            c.close()


class Logon:
    def __init__(self):
        self.challenge, self.user, self.key, self.guest, self.anonymous, self.done, self.mechs = os.urandom(8), None, None, False, False, False, b""


class Open:
    def __init__(self, share, path, node=None, pipe=None):
        self.share, self.path, self.node, self.pipe = share, path, node, pipe
        self.buf, self.dirty, self.delete, self.listing, self.seen = None, False, False, None, False


class Failed(Exception):
    def __init__(self, status):
        super().__init__(hex(status))
        self.status = status


class Conn:
    """One TCP connection: dialect, logons, tree connects and open files."""

    def __init__(self, svc, sock, sess):
        self.svc, self.sock, self.sess, self.sc = svc, sock, sess, svc.sc
        self.logons, self.shares, self.opens, self.next, self.dialect = {}, {}, {}, 1, 0x0210
        self.fs = svc.tree(sess.ip)
        self.v1 = SMB1(self)
        self.commands = [self.negotiate, self.session_setup, self.logoff, self.tree_connect, self.tree_disconnect, self.create, self.close_file, self.flush, self.read,
                         self.write, self.lock, self.ioctl, None, self.echo, self.query_directory, self.change_notify, self.query_info, self.set_info]

    def id(self):
        self.next += 1
        return self.next

    # --- logins -------------------------------------------------------------
    def challenge(self, lg):
        return challenge_message(lg.challenge, self.sc["domain"], self.sc["server_name"], "6.1.7601")

    def check(self, lg, a):
        """Decide a logon. True, or False for a failure."""
        if a.anonymous:
            self.sess.log("smb_anonymous_session")
            lg.anonymous = lg.done = True
            return True
        if self.guest_ok(a.user):
            self.sess.log("smb_guest_session", username=a.user, domain=a.domain, workstation=a.workstation, hash=a.hash, hash_type=a.hash_type)
            lg.user, lg.guest, lg.done = a.user, True, True
            return True
        good = next(((u, p, k) for u, p in self.svc.candidates() if u.lower() == a.user.lower() for k in [a.session_key(p)] if k), None)
        # the clear password is known only when the answer matches one we planted or configured
        ok = self.svc.login(self.sess, good[0] if good else a.user, good[1] if good else None, domain=a.domain, workstation=a.workstation, hash=a.hash, hash_type=a.hash_type)
        if not ok:
            return False
        lg.user, lg.done = a.user, True
        lg.key = good[2] if good and ok else None
        lg.guest = not lg.key                      # without the password there is no signing key, and only guests may go unsigned
        lg.admin = True
        return True

    def guest_ok(self, user):
        return self.sc["guest_access"] and self.svc.level != "low" and user.lower() == "guest"

    def token(self, lg, blob):
        """One round of NTLM, bare or inside SPNEGO. Returns (status, reply)."""
        i = blob.find(b"NTLMSSP\0")
        wrap = i > 0 or blob[:1] in (b"\x60", b"\xa1")
        m = blob[i:] if i >= 0 else b""
        if blob[:1] == b"\x60":
            lg.mechs = mech_list(blob)
        if len(m) >= 12 and m[8] == 1:
            t = self.challenge(lg)
            return MORE, spnego_reply(t) if wrap else t
        a = Answer.parse(m, lg.challenge)
        if a is None:
            if i < 0 and wrap:                     # Kerberos offered first: ask for NTLM
                return MORE, spnego_reply()
            return LOGON_FAILURE, b""
        if not self.check(lg, a):
            return LOGON_FAILURE, b""
        return OK, spnego_reply(done=True, mic=signature(lg.key, lg.mechs) if lg.key and lg.mechs else b"") if wrap else b""

    # --- SMB2 framing -------------------------------------------------------
    def smb2(self, data):
        replies, off, prev = [], 0, None
        for _ in range(64):
            m = data[off:]
            if len(m) < 66 or m[:4] != b"\xfeSMB":
                raise struct.error("short SMB2 message")
            charge, status, cmd, credits, flags, nxt, mid, _, tid, sid = struct.unpack_from("<HIHHIIQIIQ", m, 6)
            m = m[:nxt] if nxt else m
            if flags & 4 and prev:                 # related: carries on from the request before it
                sid, tid = prev["sid"], prev["tid"]
            r = {"sid": sid, "tid": tid, "fid": prev["fid"] if prev and flags & 4 else None, "m": m, "body": m[64:]}
            if cmd == 12:
                return b""
            try:
                if flags & 4 and prev and prev["status"] not in (OK, MORE):
                    raise Failed(prev["status"])
                if cmd >= len(self.commands):
                    raise Failed(INVALID_PARAMETER)
                lg = self.logons.get(sid)
                if cmd > 1 and cmd != 13 and not (lg and lg.done):
                    raise Failed(SESSION_DELETED)
                if cmd > 4 and cmd not in (12, 13) and tid not in self.shares:
                    raise Failed(BAD_SHARE)
                r["lg"], r["share"] = lg, self.shares.get(tid)
                st, body = self.commands[cmd](r)
            except Failed as e:
                st, body = e.status, b"\x09\0\0\0\0\0\0\0\0"
            except FSError as e:
                st, body = {"No space left on device": DISK_FULL, "Is a directory": IS_DIR, "Not a directory": NOT_DIR, "Directory not empty": NOT_EMPTY, "File exists": COLLISION}.get(str(e), NOT_FOUND), b"\x09\0\0\0\0\0\0\0\0"
            r["status"], prev = st, r
            lg = self.logons.get(r["sid"])
            sign = bool(lg and lg.key and (flags & 8 or cmd == 1 and st == OK))
            head = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, charge, st, cmd, max(1, min(credits or 1, 64)), 1 | flags & 4 | (8 if sign else 0), 0, mid, 0xfeff, r["tid"], r["sid"]) + bytes(16)
            replies.append([head + body, sign, lg])
            if not nxt:
                break
            off += nxt
        out = b""
        for i, (p, sign, lg) in enumerate(replies):
            if i < len(replies) - 1:
                p += bytes(-len(p) % 8)
                p = p[:20] + struct.pack("<I", len(p)) + p[24:]
            if sign:
                p = p[:48] + hmac.new(lg.key, p, hashlib.sha256).digest()[:16] + p[64:]
            out += p
        return out

    def negotiate(self, r, offered=None):
        if offered is None:
            n = struct.unpack_from("<H", r["body"], 2)[0]
            offered = struct.unpack_from(f"<{min(n, 32)}H", r["body"], 36)
            self.sess.log("smb_negotiate", dialects=[hex(d) for d in offered], client_guid=r["body"][12:28].hex())
        ours = [d for d in offered if d in (0x0202, 0x0210, 0x02ff)]
        if not ours:
            raise Failed(NOT_SUPPORTED)
        self.dialect = d = max(ours)
        size, blob = 65536 if d == 0x0202 else MAX_IO, spnego_hello()
        return OK, struct.pack("<HHHH16sIIIIQQHHI", 65, 1, d, 0, self.svc.guid, self.caps(), size, size, size, filetime(), filetime(self.svc.boot), 128, len(blob), 0) + blob

    def caps(self):
        return 1 if self.dialect == 0x0202 else 5

    def session_setup(self, r):
        off, n = struct.unpack_from("<HH", r["body"], 12)
        lg = self.logons.get(r["sid"])
        if lg is None or lg.done:
            if len(self.logons) >= 32:
                raise Failed(INSUFF_RESOURCES)
            r["sid"] = 0x400000000000 + self.id() * 4 + 1
            lg = self.logons[r["sid"]] = Logon()
        st, blob = self.token(lg, r["m"][off:off + n])
        if st == LOGON_FAILURE:
            del self.logons[r["sid"]]
            time.sleep(0.5)
            raise Failed(st)
        return st, struct.pack("<HHHH", 9, 2 if lg.anonymous else 1 if lg.done and lg.guest else 0, 72, len(blob)) + blob

    def logoff(self, r):
        lg = self.logons.get(r["sid"])
        if lg:
            lg.done = False
        return OK, b"\x04\0\0\0"

    def tree_connect(self, r):
        off, n = struct.unpack_from("<HH", r["body"], 4)
        path = r["m"][off:off + n].decode("utf-16-le", "replace")
        share, kind = self.find_share(path, r["lg"])
        if len(self.shares) >= 256:
            raise Failed(INSUFF_RESOURCES)
        r["tid"] = self.id()
        self.shares[r["tid"]] = share
        pipe = share == "IPC$"
        return OK, struct.pack("<HBBIII", 16, 2 if pipe else 1, 0, 0x30 if pipe else 0, 0, 0x1f01ff if self.svc.level == "high" else 0x1200a9)

    def find_share(self, path, lg):
        want = path.rsplit("\\", 1)[-1]
        name, (kind, _) = next(((s, v) for s, v in self.svc.shares().items() if s.lower() == want.lower()), (None, (0, "")))
        denied = name and name != "IPC$" and (kind and not getattr(lg, "admin", False) or lg.anonymous and not (self.sc["guest_access"] and self.svc.level != "low"))
        self.sess.command(path[:300], "smb_tree_connect", result="not found" if not name else "denied" if denied else "connected")
        if not name or denied:
            raise Failed(DENIED if denied else BAD_SHARE)
        return name, kind

    def tree_disconnect(self, r):
        self.shares.pop(r["tid"], None)
        return OK, b"\x04\0\0\0"

    def echo(self, r):
        return OK, b"\x04\0\0\0"

    def lock(self, r):
        return OK, b"\x04\0\0\0"

    def flush(self, r):
        return OK, b"\x04\0\0\0"

    def change_notify(self, r):
        raise Failed(NOT_SUPPORTED)

    # --- files --------------------------------------------------------------
    def resolve(self, share, name):
        """Windows path to a tree path, matching existing names without regard to case."""
        parts = [p for p in name.replace("/", "\\").split("\\") if p not in ("", ".")]
        if ".." in parts:
            raise Failed(PATH_NOT_FOUND)
        path, node = "/" + share, self.fs.get("/" + share)
        for i, p in enumerate(parts):
            hit = next((k for k in node.kids if k.lower() == p.lower()), None) if node and node.type == "d" else None
            path = posixpath.join(path, hit or p)
            node = node.kids[hit] if hit else None
            if node is None and i < len(parts) - 1:
                raise Failed(PATH_NOT_FOUND)
        return path, node

    def show(self, path):
        return path.lstrip("/").replace("/", "\\")

    def writable(self):
        if self.svc.level != "high":
            raise Failed(DENIED)

    def create(self, r):
        access, _, _, disp, opts = struct.unpack_from("<5I", r["body"], 24)
        off, n = struct.unpack_from("<HH", r["body"], 44)
        name = r["m"][off:off + n].decode("utf-16-le", "replace") if n else ""
        if len(self.opens) >= 512:
            raise Failed(INSUFF_RESOURCES)
        if r["share"] == "IPC$":
            pipe = name.lower().rsplit("\\", 1)[-1]
            self.sess.command(name[:200], "smb_open_pipe")
            if pipe not in Pipe.UUIDS:
                raise Failed(NOT_FOUND)
            o, action = Open("IPC$", pipe, pipe=Pipe(self, pipe, r["lg"])), 1
        else:
            path, node = self.resolve(r["share"], name)
            action = 1
            if node is None:
                if disp not in (0, 2, 3, 5):
                    raise Failed(NOT_FOUND)
                self.writable()
                if opts & 1:
                    self.fs.mkdir(path)
                    self.sess.command(self.show(path), "smb_mkdir")
                else:
                    self.fs.write(path, b"")
                node, action = self.fs.get(path), 2
            else:
                if disp == 2:
                    raise Failed(COLLISION)
                if opts & 1 and node.type != "d":
                    raise Failed(NOT_DIR)
                if opts & 0x40 and node.type == "d":
                    raise Failed(IS_DIR)
                if disp in (0, 4, 5) and node.type != "d":
                    self.writable()
                    self.fs.write(path, b"")
                    action = 3
                elif access & 0x10000 and opts & 0x1000:
                    self.writable()
            o = Open(r["share"], path, node)
            o.delete = bool(opts & 0x1000)
        fid = r["fid"] = struct.pack("<QQ", self.id(), self.next | 0xffffffff00000000)
        self.opens[fid] = o
        return OK, struct.pack("<HBBI", 89, 0, 0, action) + self.stat(o) + bytes(4) + fid + bytes(8)

    def stat(self, o):
        """Times, sizes and attributes, the way CREATE and CLOSE replies carry them."""
        t = filetime(o.node.mtime) if o.node else 0
        size = self.size(o)
        return struct.pack("<QQQQQQI", t, t, t, t, size + 4095 & ~4095, size, self.attr(o.node))

    @staticmethod
    def attr(node):
        return 0x80 if node is None else 0x10 if node.type == "d" else 0x20

    @staticmethod
    def size(o):
        return len(o.buf) if o.buf is not None else 0 if o.node is None or o.node.type == "d" else len(o.node.data)

    def file(self, r, at):
        fid = r["body"][at:at + 16]
        if fid == b"\xff" * 16 and r["fid"]:
            fid = r["fid"]
        o = self.opens.get(fid)
        if o is None:
            raise Failed(INVALID_HANDLE)
        r["fid"] = fid
        return o

    def finish(self, o):
        """Store what was written, then honour delete-on-close."""
        if o.dirty:
            o.dirty, data = False, bytes(o.buf)
            self.sess.command(self.show(o.path), "smb_write", size=len(data))
            self.sess.hub.capture(self.sess, data, self.show(o.path), "smb upload")
            try:
                self.fs.write(o.path, data)
            except FSError:
                pass                               # the copy for analysis is already kept
        if o.delete and self.svc.level == "high":
            o.delete = False
            self.sess.command(self.show(o.path), "smb_delete")
            try:
                self.fs.remove(o.path)
            except FSError:
                pass

    def close(self):
        for o in self.opens.values():
            if o.dirty:
                self.finish(o)
        self.v1.close()

    def close_file(self, r):
        o = self.file(r, 8)
        self.finish(o)
        del self.opens[r["fid"]]
        full = r["body"][2] & 1 and o.pipe is None
        return OK, struct.pack("<HHI", 60, 1 if full else 0, 0) + (self.stat(o) if full else bytes(52))

    def read(self, r):
        n, off = struct.unpack_from("<IQ", r["body"], 4)
        o = self.file(r, 16)
        if o.pipe:
            data = o.pipe.take(min(n, MAX_IO))
        elif o.node.type == "d":
            raise Failed(IS_DIR)
        else:
            if not o.seen:
                o.seen = True
                self.sess.command(self.show(o.path), "smb_read", size=self.size(o))
                if o.path in self.fs.bait_paths:
                    self.sess.log("decoy_file_read", kind="honeytoken", file=self.show(o.path))
            data = bytes((o.buf if o.buf is not None else o.node.data)[off:off + min(n, MAX_IO)])
            if not data and n:
                raise Failed(END_OF_FILE)
        return OK, struct.pack("<HBBIII", 17, 80, 0, len(data), 0, 0) + data

    def write(self, r):
        doff, n, off = struct.unpack_from("<HIQ", r["body"], 2)
        o, data = self.file(r, 16), r["m"][doff:doff + n]
        if o.pipe:
            o.pipe.feed(data)
        else:
            self.writable()
            if o.node.type == "d":
                raise Failed(IS_DIR)
            if off + len(data) > self.svc.config["storage"]["max_capture_mb"] << 20:
                raise Failed(DISK_FULL)
            self.edit(o)
            if off > len(o.buf):
                o.buf += bytes(off - len(o.buf))
            o.buf[off:off + len(data)] = data
            o.dirty = True
        return OK, struct.pack("<HHIIHH", 17, 0, len(data), 0, 0, 0)

    @staticmethod
    def edit(o):
        if o.buf is None:
            o.buf = bytearray(o.node.data)

    def ioctl(self, r):
        code, = struct.unpack_from("<I", r["body"], 4)
        off, n = struct.unpack_from("<II", r["body"], 24)
        data = r["m"][off:off + n]
        if code == 0x11c017:                       # FSCTL_PIPE_TRANSCEIVE
            o = self.file(r, 8)
            if not o.pipe:
                raise Failed(INVALID_PARAMETER)
            o.pipe.feed(data)
            out = o.pipe.take(MAX_IO)
        elif code == 0x140204:                     # FSCTL_VALIDATE_NEGOTIATE_INFO
            out = struct.pack("<I16sHH", self.caps(), self.svc.guid, 1, self.dialect)
        elif code == 0x60194:
            raise Failed(NO_REFERRAL)
        else:
            raise Failed(NOT_SUPPORTED)
        return OK, struct.pack("<HHI16sIIIIII", 49, 0, code, r["body"][8:24], 112, 0, 112, len(out), 0, 0) + out

    def query_directory(self, r):
        cls, flags = r["body"][2], r["body"][3]
        o = self.file(r, 8)
        off, n, room = struct.unpack_from("<HHI", r["body"], 24)
        if o.pipe or o.node.type != "d":
            raise Failed(INVALID_PARAMETER)
        if cls not in (1, 2, 3, 12, 37, 38):
            raise Failed(INVALID_PARAMETER)
        first = o.listing is None or flags & 0x11
        if first:
            pat = (r["m"][off:off + n].decode("utf-16-le", "replace") if n else "*") or "*"
            pat = pat.replace("<", "*").replace(">", "?").replace('"', ".")
            pat = "*" if pat in ("*.*", "*") else pat
            self.sess.command(self.show(o.path) + ("" if pat == "*" else "\\" + pat[:200]), "smb_list")
            names = [(".", o.node), ("..", o.node)] + sorted(o.node.kids.items())
            o.listing = [(k, v) for k, v in names if fnmatch.fnmatchcase(k.lower(), re.sub(r"\[", "[[]", pat.lower()))]
            if not o.listing:
                raise Failed(NO_SUCH_FILE)
        out, last, room = b"", 0, min(room, MAX_IO)
        while o.listing:
            k, v = o.listing[0]
            name, t, size = u16(k), filetime(v.mtime), 0 if v.type == "d" else len(v.data)
            index = int.from_bytes(hashlib.md5((o.path + k).encode()).digest()[:7], "little")
            if cls == 12:
                e = struct.pack("<III", 0, 0, len(name)) + name
            else:
                e = struct.pack("<IIQQQQQQII", 0, 0, t, t, t, t, size, size + 4095 & ~4095, self.attr(v), len(name))
                e += {1: b"", 2: bytes(4), 3: bytes(30), 37: bytes(32) + struct.pack("<Q", index), 38: bytes(8) + struct.pack("<Q", index)}[cls] + name
            start = len(out) + -len(out) % 8
            if start + len(e) > room:
                if not out:
                    raise Failed(INVALID_PARAMETER)
                break
            if out:
                out = out[:last] + struct.pack("<I", start - last) + out[last + 4:] + bytes(start - len(out))
            out, last = out + e, start
            o.listing.pop(0)
            if flags & 2:
                break
        if not out:
            raise Failed(NO_MORE_FILES)
        return OK, struct.pack("<HHI", 9, 72, len(out)) + out

    def query_info(self, r):
        typ, cls, room = struct.unpack_from("<BBI", r["body"], 2)
        o = self.file(r, 24)
        t = filetime(o.node.mtime) if o.node else 0
        size, attr, isdir = self.size(o), self.attr(o.node), bool(o.node and o.node.type == "d")
        basic = struct.pack("<QQQQII", t, t, t, t, attr, 0)
        std = struct.pack("<QQIBBH", size + 4095 & ~4095, size, 1, o.delete, isdir, 0)
        index = hashlib.md5(o.path.encode()).digest()[:8]
        name = u16("\\" + "\\".join(o.path.split("/")[2:]))
        if typ == 1:
            out = {4: basic, 5: std, 6: index, 7: bytes(4), 8: struct.pack("<I", 0x1f01ff), 9: struct.pack("<I", len(name)) + name, 14: bytes(8), 16: bytes(4), 17: bytes(4),
                   18: basic + std + index + bytes(4) + struct.pack("<I", 0x1f01ff) + bytes(16) + struct.pack("<I", len(name)) + name,
                   22: b"" if isdir else struct.pack("<IIQQ", 0, 14, size, size + 4095 & ~4095) + u16("::$DATA"),
                   34: struct.pack("<QQQQQQII", t, t, t, t, size + 4095 & ~4095, size, attr, 0), 35: struct.pack("<II", attr, 0)}.get(cls)
        elif typ == 2:
            label, fsname = u16("System"), u16("NTFS")
            out = {1: struct.pack("<QIIH", filetime(self.svc.boot - 9e7), 0x5c1f03ae, len(label), 0) + label, 3: struct.pack("<QQII", 26188543, 11302117, 8, 512),
                   4: struct.pack("<II", 7, 0x20), 5: struct.pack("<III", 0x000700ff, 255, len(fsname)) + fsname, 7: struct.pack("<QQQII", 26188543, 11302117, 11302117, 8, 512),
                   8: hashlib.md5(b"vol" + self.svc.guid).digest() + bytes(48)}.get(cls)
        elif typ == 3:                             # owned by Administrators, full control for Everyone
            admins = struct.pack("<BB6s2I", 1, 2, b"\0\0\0\0\0\5", 32, 544)
            out = struct.pack("<BBHIIII", 1, 0, 0x8004, 20, 36, 0, 52) + admins * 2 + struct.pack("<BBHHH", 2, 0, 28, 1, 0) + struct.pack("<BBHI", 0, 3, 20, 0x1f01ff) + struct.pack("<BB6sI", 1, 1, b"\0\0\0\0\0\1", 0)
        else:
            out = None
        if out is None:
            raise Failed(NOT_SUPPORTED)
        out = out[:room]
        return OK, struct.pack("<HHI", 9, 72, len(out)) + out

    def set_info(self, r):
        typ, cls, n, off = struct.unpack_from("<BBIH", r["body"], 2)
        o, d = self.file(r, 16), r["m"][off:off + n]
        if o.pipe or typ != 1:
            return OK, b"\x02\0"
        self.writable()
        if cls == 13:
            if d[:1] != b"\0" and o.node.type == "d" and o.node.kids:
                raise Failed(NOT_EMPTY)
            o.delete = d[:1] != b"\0"
        elif cls == 10:
            ln, = struct.unpack_from("<I", d, 16)
            path, node = self.resolve(o.share, d[20:20 + ln].decode("utf-16-le", "replace"))
            if node and not d[0] and node is not o.node:
                raise Failed(COLLISION)
            self.sess.command(f"{self.show(o.path)} -> {self.show(path)}", "smb_rename")
            if path != o.path:
                self.fs.move(o.path, path)
                o.path = path
        elif cls in (19, 20) and o.node.type != "d":
            size, = struct.unpack_from("<Q", d)
            if size > self.svc.config["storage"]["max_capture_mb"] << 20:
                raise Failed(DISK_FULL)
            if cls == 20:
                self.edit(o)
                o.buf = o.buf[:size] + bytes(max(0, size - len(o.buf)))
        return OK, b"\x02\0"


# --- named pipes ------------------------------------------------------------
class Ndr:
    """Reads the few argument types the pipes below need."""

    def __init__(self, b):
        self.b, self.i = b, 0

    def u32(self):
        self.i += -self.i % 4
        v, = struct.unpack_from("<I", self.b, self.i)
        self.i += 4
        return v

    def skip(self, n):
        self.i += n

    def string(self):
        self.u32()
        self.u32()
        n = self.u32()
        s = self.b[self.i:self.i + n * 2].decode("utf-16-le", "replace").rstrip("\0")
        self.i += n * 2
        return s


def ndr_str(s):
    b = u16(s + "\0")
    return struct.pack("<III", len(b) // 2, 0, len(b) // 2) + b + bytes(-len(b) % 4)


class Pipe:
    """DCE/RPC on a named pipe: enough of srvsvc to list shares and of svcctl to install a service."""
    UUIDS = {"srvsvc": "c84f324b7016d30112785a47bf6ee188", "svcctl": "81bb7a364498f135ad3298f038001003", "lsarpc": "", "samr": "", "wkssvc": "", "netlogon": "", "atsvc": ""}
    NDR = bytes.fromhex("045d888aeb1cc9119fe808002b104860") + b"\x02\0\0\0"

    def __init__(self, conn, name, lg):
        self.c, self.name, self.lg, self.inp, self.out, self.stub = conn, name, lg, b"", b"", b""
        self.services, self.handles = {}, {}

    def take(self, n):
        d, self.out = self.out[:n], self.out[n:]
        return d

    def feed(self, data):
        self.inp = (self.inp + data)[-(1 << 20):]
        while len(self.inp) >= 16:
            n = struct.unpack_from("<H", self.inp, 8)[0]
            if n < 16 or len(self.inp) < n:
                return
            pdu, self.inp = self.inp[:n], self.inp[n:]
            self.pdu(pdu)

    def reply(self, kind, call, body, flags=3):
        self.out += struct.pack("<BBBBIHHI", 5, 0, kind, flags, 0x10, 16 + len(body), 0, call) + body

    def pdu(self, p):
        kind, flags, call = p[2], p[3], struct.unpack_from("<I", p, 12)[0]
        if kind in (11, 14):
            n, i, res, uuids = p[24], 28, b"", []
            for _ in range(min(n, 16)):
                nt = p[i + 2]
                uuids.append(p[i + 4:i + 20].hex())
                good = any(p[i + 24 + 20 * k:i + 44 + 20 * k] == self.NDR for k in range(nt))
                res += struct.pack("<HH", 0 if good else 2, 0 if good else 2) + (self.NDR if good else bytes(20))
                i += 24 + 20 * nt
            self.c.sess.command(f"\\PIPE\\{self.name}", "smb_rpc_bind", interfaces=uuids)
            addr = f"\\PIPE\\{self.name}".encode() + b"\0"
            body = struct.pack("<HHIH", 4280, 4280, 0x53f0, len(addr)) + addr
            body += bytes(-len(body) % 4) + struct.pack("<I", n) + res
            self.reply(kind + 1, call, body)
        elif kind == 0:
            op = struct.unpack_from("<H", p, 22)[0]
            auth = struct.unpack_from("<H", p, 10)[0]
            self.stub = (b"" if flags & 1 else self.stub) + p[40 if flags & 0x80 else 24:len(p) - (auth + 8 if auth else 0)]
            if len(self.stub) > 1 << 20:
                raise EOFError("oversized RPC request")
            if not flags & 2:
                return
            try:
                out = getattr(self, f"{self.name}_{op}", lambda n: None)(Ndr(self.stub))
            except struct.error:
                out = None
            if out is None:
                self.c.sess.command(f"{self.name} opnum {op}", "smb_rpc_call")
                return self.reply(3, call, struct.pack("<IHBBII", 32, 0, 0, 0, 0x1c010002, 0))      # nca_s_op_rng_error
            for i in range(0, len(out), 4256):
                part = out[i:i + 4256]
                self.reply(2, call, struct.pack("<IHBB", len(out) - i, 0, 0, 0) + part, (1 if i == 0 else 0) | (2 if i + 4256 >= len(out) else 0))

    # --- srvsvc
    def srvsvc_15(self, n):
        """NetrShareEnum"""
        if n.u32():
            n.string()
        level = n.u32()
        self.c.sess.command("NetrShareEnum", "smb_rpc_call")
        shares = sorted(self.c.svc.shares().items())
        if level not in (0, 1):
            return struct.pack("<IIIIII", level, level, 0, 0, 0, 124)
        head, strings = b"", b""
        for i, (s, (kind, remark)) in enumerate(shares):
            head += struct.pack("<III", 0x20000 + i * 8, kind, 0x20004 + i * 8) if level else struct.pack("<I", 0x20000 + i * 8)
            strings += ndr_str(s) + (ndr_str(remark) if level else b"")
        return struct.pack("<IIIIII", level, level, 0x1fff0, len(shares), 0x1fff4, len(shares)) + head + strings + struct.pack("<III", len(shares), 0, 0)

    def srvsvc_16(self, n):
        """NetrShareGetInfo"""
        if n.u32():
            n.string()
        want, level = n.string(), n.u32()
        s = next(((k, v) for k, v in self.c.svc.shares().items() if k.lower() == want.lower()), None)
        if not s or level != 1:
            return struct.pack("<III", level, 0, 124 if s else 2310)
        return struct.pack("<IIIII", 1, 0x20000, 0x20004, s[1][0], 0x20008) + ndr_str(s[0]) + ndr_str(s[1][1]) + bytes(4)

    def srvsvc_21(self, n):
        """NetrServerGetInfo"""
        return struct.pack("<IIIIIIII", 101, 0x20000, 500, 0x20004, 6, 1, 0x9003, 0x20008) + ndr_str(self.c.sc["server_name"].upper()) + ndr_str("") + bytes(4)

    # --- svcctl
    def handle(self, what):
        h = os.urandom(20)
        self.handles[h] = what
        return h

    def svcctl_15(self, n):
        """ROpenSCManagerW"""
        ok = getattr(self.lg, "admin", False)
        self.c.sess.command("OpenSCManager", "smb_rpc_call", result="granted" if ok else "denied")
        return (self.handle("") if ok else bytes(20)) + struct.pack("<I", 0 if ok else 5)

    def svcctl_12(self, n):
        """RCreateServiceW"""
        if n.b[:20] not in self.handles:
            return bytes(24) + struct.pack("<I", 6)
        n.skip(20)
        name = n.string()
        if n.u32():
            n.string()
        for _ in range(4):
            n.u32()
        path = n.string()
        if self.c.svc.level != "high":
            return bytes(24) + struct.pack("<I", 5)
        self.c.sess.command(path, "smb_service_command", service=name)
        self.c.sess.log("smb_service_created", kind="attack", service=name, command=path[:4000])
        self.services[name.lower()] = path
        return bytes(4) + self.handle(name) + bytes(4)

    def svcctl_16(self, n):
        """ROpenServiceW"""
        n.skip(20)
        name = n.string()
        known = name.lower() in self.services
        return (self.handle(name) if known else bytes(20)) + struct.pack("<I", 0 if known else 1060)

    def svcctl_19(self, n):
        """RStartServiceW"""
        name = self.handles.get(n.b[:20])
        if not name:
            return struct.pack("<I", 6)
        path = self.services.get(name.lower(), "")
        self.c.sess.log("smb_service_started", kind="attack", service=name, command=path[:4000])
        self.output(path)
        return struct.pack("<I", 1053 if "%comspec%" in path.lower() or "cmd" in path.lower() else 0)       # a bare command never answers the service manager

    def output(self, path):
        """smbexec runs 'echo COMMAND ^> \\\\host\\share\\file' and reads the file back."""
        m = re.search(r"echo (.+?) ?\^> \\\\[^\\]+\\([^\\]+)\\(\S+)", path)
        if not m:
            return
        cmd = m[1].strip()
        host = self.c.sc["server_name"]
        out = {"cd": "C:\\Windows\\system32\r\n", "whoami": "nt authority\\system\r\n", "hostname": host + "\r\n", "ver": "\r\nMicrosoft Windows [Version 6.1.7601]\r\n",
               "ipconfig": "\r\nWindows IP Configuration\r\n\r\n   IPv4 Address. . . . . . . . . . . : " + self.c.svc.config["deception"]["system_info"]["ip"] + "\r\n"}.get(cmd.lower(), "")
        try:
            p, _ = self.c.resolve(m[2] if m[2] in self.c.svc.shares() else "C$", m[3])
            self.c.fs.write(p, out.encode())
        except (Failed, FSError):
            pass

    def svcctl_2(self, n):
        return bytes(4)

    def svcctl_0(self, n):
        self.handles.pop(n.b[:20], None)
        return bytes(24)

    def svcctl_6(self, n):
        return struct.pack("<7I", 0x10, 1, 0, 0, 0, 0, 0) + bytes(4)

    def svcctl_1(self, n):
        return self.svcctl_6(n)


# --- SMB1 -------------------------------------------------------------------
class SMB1:
    """Negotiation, logins and the transactions that MS17-010 scanners, exploits and DoublePulsar use."""
    OS, LANMAN = "Windows Server 2008 R2 Standard 7601 Service Pack 1", "Windows Server 2008 R2 Standard 6.1"

    def __init__(self, conn):
        self.c, self.sess, self.sc = conn, conn.sess, conn.sc
        self.lg, self.exploit, self.pulsar, self.total = Logon(), False, bytearray(), 0
        self.key = struct.unpack("<I", os.urandom(4))[0]

    def close(self):
        if self.pulsar:
            self.store()

    def reply(self, h, status=0, words=b"", data=b"", mid=None, sig=bytes(8), tid=None, uid=None):
        cmd, _, _, flags2, pidh, _, rtid, pid, ruid, rmid = h
        return b"\xffSMB" + struct.pack("<BIBHH8sHHHHH", cmd, status, 0x98, flags2 & 0xc843 | 0x4000, pidh, sig, 0, rtid if tid is None else tid, pid, ruid if uid is None else uid, rmid if mid is None else mid) \
            + bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data

    def message(self, m):
        cmd, status, flags, flags2, pidh, sig, _, tid, pid, uid, mid = struct.unpack_from("<BIBHH8sHHHHH", m, 4)
        h = (cmd, status, flags, flags2, pidh, sig, tid, pid, uid, mid)
        wc = m[32]
        words, n = m[33:33 + wc * 2], struct.unpack_from("<H", m, 33 + wc * 2)[0]
        data = m[35 + wc * 2:35 + wc * 2 + n]
        if cmd == 0x72:
            return self.negotiate(h, data)
        if cmd == 0x73:
            return self.session_setup(h, words, data, 35 + wc * 2)
        if not self.lg.done:
            return self.reply(h, DENIED)
        if cmd == 0x75:
            return self.tree_connect(h, words, data)
        if cmd == 0x2b:
            return self.reply(h, 0, words, data)
        if cmd in (0x25, 0x32):
            return self.transaction(h, m, words)
        if cmd in (0x33, 0xa0, 0xa1, 0x26):        # oversized and secondary transactions: the MS17-010 exploits
            if not self.exploit:
                self.exploit = True
                self.sess.log("ms17_010_exploit_attempt", kind="attack", command=hex(cmd), raw=m[:256].hex())
            return self.reply(h, 0) if cmd == 0xa0 else b""
        if cmd in (0x74, 0x71):
            return self.reply(h, 0, b"\xff\0\0\0" if cmd == 0x74 else b"")
        self.sess.command(hex(cmd), "smb1_command")
        return self.reply(h, DENIED if cmd == 0xa2 else NOT_IMPLEMENTED)

    def negotiate(self, h, data):
        names = [d.decode("latin1") for d in re.findall(rb"\x02([^\0]{1,60})\0", data)]
        self.sess.log("smb_negotiate", dialects=names, smb1=True)
        if any(d.startswith("SMB 2.") for d in names):
            _, body = self.c.negotiate(None, [0x02ff if "SMB 2.???" in names else 0x0202])
            return b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 1, 1, 0, 0, 0, 0, 0) + bytes(16) + body
        if "NT LM 0.12" not in names:
            return self.reply(h, 0, b"\xff\xff")
        ext = bool(h[3] & 0x800)
        words = struct.pack("<HBHHIIIIQhB", names.index("NT LM 0.12"), 3, 50, 1, 4356, 65536, 0, 0xf3fd | (0x80000000 if ext else 0), filetime(), 0, 0 if ext else 8)
        tail = self.c.svc.guid + spnego_hello() if ext else self.lg.challenge + u16(self.sc["domain"].upper() + "\0") + u16(self.sc["server_name"].upper() + "\0")
        return self.reply(h, 0, words, tail)

    def session_setup(self, h, words, data, at):
        names = u16(self.OS + "\0") + u16(self.LANMAN + "\0") + u16(self.sc["domain"].upper() + "\0")
        if len(words) == 24:                       # extended security
            n = struct.unpack_from("<H", words, 14)[0]
            if self.lg.done:
                self.lg = Logon()
            st, blob = self.c.token(self.lg, data[:n])
            if st not in (OK, MORE):
                return self.reply(h, st)
            pad = bytes((1 + len(blob)) % 2)
            return self.reply(h, st, struct.pack("<BBHHH", 0xff, 0, 0, 0, len(blob)), blob + pad + names, uid=0x0800)
        if len(words) != 26:
            return self.reply(h, LOGON_FAILURE)
        lm, nt = struct.unpack_from("<HH", words, 14)
        rest = data[lm + nt:]
        if h[3] & 0x8000:
            rest = rest[(at + lm + nt) % 2:]
            f = (rest + b"\0" * (len(rest) % 2)).decode("utf-16-le", "replace").split("\0")
        else:
            f = rest.decode("latin1").split("\0")
        f += [""] * 4
        self.sess.log("smb_client", os=f[2][:200], lanman=f[3][:200])
        a = Answer(f[0], f[1], "", data[:lm], data[lm:lm + nt], self.lg.challenge)
        if not self.c.check(self.lg, a):
            return self.reply(h, LOGON_FAILURE)
        return self.reply(h, 0, struct.pack("<BBHH", 0xff, 0, 0, int(self.lg.guest)), b"\0" + names, uid=0x0800)

    def tree_connect(self, h, words, data):
        n = struct.unpack_from("<H", words, 6)[0]
        raw = data[n:]
        path = (raw[len(raw[:1].replace(b"\0", b"x")) if raw[:1] == b"\0" else 0:].decode("utf-16-le", "replace") if h[3] & 0x8000 else raw.decode("latin1")).split("\0")[0]
        try:
            share, _ = self.c.find_share(path, self.lg)
        except Failed as e:
            return self.reply(h, e.status)
        pipe = share == "IPC$"
        return self.reply(h, 0, struct.pack("<BBHH", 0xff, 0, 0, 1), (b"IPC\0\0" if pipe else b"A:\0" + u16("NTFS\0")), tid=0x0800)

    def transaction(self, h, m, words):
        timeout, = struct.unpack_from("<I", words, 12)
        pc, po, dc, do = struct.unpack_from("<HHHH", words, 18)
        setup = struct.unpack_from("<H", words, 28)[0] if len(words) >= 30 else None
        if h[0] == 0x25 and setup == 0x23:         # PeekNamedPipe on handle 0: the standard MS17-010 check
            on = self.sc["ms17_010"]
            self.sess.log("ms17_010_check", kind="attack", answered="vulnerable" if on else "patched")
            return self.reply(h, INSUFF_RESOURCES if on else INVALID_HANDLE)
        if h[0] == 0x32 and setup == 0x0e:         # TRANS2_SESSION_SETUP: how DoublePulsar is reached
            op = sum(timeout.to_bytes(4, "little")) & 0xff
            if not self.sc["ms17_010"]:
                self.sess.log("doublepulsar_check", kind="attack", operation=hex(op), answered="not present")
                return self.reply(h, NOT_IMPLEMENTED)
            sig = struct.pack("<II", self.key, 1)
            if op == 0xc8:
                self.receive(m[po:po + pc], m[do:do + dc])
                return self.reply(h, NOT_IMPLEMENTED, mid=h[9] + 0x11 & 0xffff, sig=sig)
            self.sess.log("doublepulsar_check", kind="attack", operation=hex(op), answered="present")
            return self.reply(h, NOT_IMPLEMENTED, mid=h[9] + 0x10 & 0xffff, sig=sig)
        self.sess.command(f"{hex(h[0])} setup {setup}", "smb1_transaction")
        return self.reply(h, NOT_IMPLEMENTED)

    # --- DoublePulsar upload: chunks, each XORed with a key derived from the signature we handed out
    def xor(self, data):
        s = self.key
        k = struct.pack("<I", (2 * s ^ (((s >> 16 | s & 0xff0000) >> 8) | ((s << 16 | s & 0xff00) << 8))) & 0xffffffff)
        return bytes(b ^ k[i % 4] for i, b in enumerate(data))

    def receive(self, params, data):
        if len(params) < 12:
            return
        total, _, off = struct.unpack("<III", self.xor(params[:12]))
        if total > 10 << 20 or off + len(data) > 10 << 20:
            return
        if off > len(self.pulsar):
            self.pulsar += bytes(off - len(self.pulsar))
        self.pulsar[off:off + len(data)] = self.xor(data)
        self.total = total
        if len(self.pulsar) >= total:
            self.store()

    def store(self):
        d, self.pulsar = bytes(self.pulsar), bytearray()
        self.sess.log("doublepulsar_payload", kind="attack", size=len(d), expected=self.total)
        self.sess.hub.capture(self.sess, d, "doublepulsar_shellcode.bin", "doublepulsar upload")
        i = d.find(b"MZ")
        if i > 0 and b"PE\0\0" in d[i:i + 2048]:
            self.sess.hub.capture(self.sess, d[i:], "doublepulsar_payload.dll", "doublepulsar upload")
