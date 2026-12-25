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
Microsoft SQL Server: TDS 7.x login with password recovery, T-SQL batches against the query
engine, and xp_cmdshell on a pretend Windows host.
"""

import base64
import random
import re
import struct
import time

from core.fakesql import FakeDB, Result, SQLError
from core.shell import URL
from services.base_service import BaseService

COLLATION = b"\x09\x04\xd0\x00\x34"
BUILD = (15, 0, 4198)


def bvar(s):
    return bytes([len(s)]) + s.encode("utf-16-le")


def usvar(s):
    return struct.pack("<H", len(s)) + s.encode("utf-16-le")


class MSSQLService(BaseService):
    name = "mssql"

    def handle(self, sock, sess):
        MSSQLConn(self, sock, sess).run()


class MSSQLConn:
    def __init__(self, svc, sock, sess):
        self.s, self.sock, self.sess = svc, sock, sess
        self.server, self.user, self.cmdshell, self.adv = svc.sc["server_name"], "", False, False
        self.tds72 = True              # 7.2 widened row counts and user types; older clients need the narrow form
        self.version = f"{svc.sc['server_version']} (RTM-CU21) (KB5025808) - 15.0.4198.2 (X64) \n\tMay 18 2023 21:33:47 \n\tCopyright (C) 2019 Microsoft Corporation\n\tEnterprise Edition (64-bit) on Windows Server 2019 Standard 10.0 <X64> (Build 17763: ) (Hypervisor)\n"

    def recv(self):
        data, typ = b"", None
        while True:
            h = self.s.recvn(self.sock, 8)
            typ, n = h[0], struct.unpack(">H", h[2:4])[0]
            if n < 8 or len(data) > 4 << 20:
                raise EOFError
            data += self.s.recvn(self.sock, n - 8)
            if h[1] & 1:
                return typ, data

    def send(self, data):
        size = 4088
        chunks = [data[i:i + size] for i in range(0, len(data), size)] or [b""]
        self.sock.sendall(b"".join(struct.pack(">BBHHBB", 4, i == len(chunks) - 1, len(c) + 8, 52, (i + 1) & 255, 0) + c for i, c in enumerate(chunks)))

    # --- tokens -------------------------------------------------------------
    def done(self, rows=None, more=False, error=False, token=0xfd):
        return struct.pack("<BHHQ" if self.tds72 else "<BHHI", token, (0x10 if rows is not None else 0) | more | (2 if error else 0), 0xc1, rows or 0)

    def msg(self, num, cls, text, token=0xaa):
        b = struct.pack("<IBB", num, 1, cls) + usvar(text) + bvar(self.server) + bvar("") + struct.pack("<I" if self.tds72 else "<H", 1)
        return bytes([token]) + struct.pack("<H", len(b)) + b

    def env(self, typ, new, old=""):
        b = bytes([typ]) + bvar(new) + bvar(old)
        return b"\xe3" + struct.pack("<H", len(b)) + b

    def table(self, r):
        out = b"\x81" + struct.pack("<H", len(r.cols))
        ints = [bool(r.rows) and all(isinstance(x[i], int) or x[i] is None for x in r.rows) for i in range(len(r.cols))]
        for i, c in enumerate(r.cols):
            out += struct.pack("<IH" if self.tds72 else "<HH", 0, 9) + (b"\x26\x08" if ints[i] else b"\xe7" + struct.pack("<H", 8000) + COLLATION) + bvar(c[:128])
        for row in r.rows:
            out += b"\xd1"
            for i, v in enumerate(row):
                if ints[i]:
                    out += b"\0" if v is None else b"\x08" + struct.pack("<q", v)
                elif v is None:
                    out += b"\xff\xff"
                else:
                    b = (v.decode("latin1") if isinstance(v, bytes) else str(v))[:4000].encode("utf-16-le")[:8000]
                    out += struct.pack("<H", len(b)) + b
        return out

    # --- login --------------------------------------------------------------
    def run(self):
        typ, d = self.recv()
        if typ == 0x12:
            sent, i = set(), 0
            while i + 5 <= len(d) and d[i] != 0xff:
                sent.add(d[i])
                i += 5
            # a real server answers only the options the client raised; 2 = encryption not supported
            opts = [(t, v) for t, v in ((0, struct.pack(">BBHH", *BUILD, 0)), (1, b"\x02"), (2, b"\0"), (3, b""), (4, b"\0")) if t < 2 or t in sent]
            body, head, off = b"", b"", 5 * len(opts) + 1
            for tok, val in opts:
                head += struct.pack(">BHH", tok, off + len(body), len(val))
                body += val
            self.send(head + b"\xff" + body)
            typ, d = self.recv()
        if typ != 0x10 or len(d) < 94:
            self.sess.log("mssql_unexpected_packet", type=typ, raw=d[:64].hex())
            return

        tds = struct.unpack("<I", d[4:8])[0]
        self.tds72 = tds >= 0x72000000

        def field(i):
            o, n = struct.unpack_from("<HH", d, 36 + i * 4)
            return d[o:o + n * 2]
        text = lambda b: b.decode("utf-16-le", "replace")
        host, user, app, dbname = text(field(0)), text(field(1)), text(field(3)), text(field(8))
        # each byte is nibble-swapped then XORed with 0xA5
        pw = text(bytes(((b ^ 0xa5) >> 4 | (b ^ 0xa5) << 4) & 255 for b in field(2)))
        self.sess.log("mssql_client", host=host, app=app, database=dbname)
        if d[25] & 0x80 and not user:
            self.sess.log("mssql_integrated_auth", kind="auth", username=host)
            return self.send(self.msg(18452, 14, "Login failed. The login is from an untrusted domain and cannot be used with Integrated authentication.") + self.done(error=True))
        if not self.s.login(self.sess, user, pw, client_host=host, app=app):
            return self.send(self.msg(18456, 14, f"Login failed for user '{user}'.") + self.done(error=True))
        self.user = user
        self.sa = user.lower() == "sa"
        self.db = FakeDB(self.s.config["deception"]["seed"], ["master", "tempdb", "model", "msdb", "finance", "hr", "portal", "sys"],
                         {"version": self.version, "servername": self.server, "servicename": self.s.sc["instance_name"], "spid": "52", "language": "us_english", "rowcount": "0", "trancount": "0", "hostname": self.server, "microsoftversion": "251662438"},
                         {"system_user": (0, lambda: user), "suser_sname": (0, lambda: user), "suser_name": (0, lambda: user), "user_name": (0, lambda: "dbo" if self.sa else user),
                          "host_name": (0, lambda: host), "is_srvrolemember": (-1, lambda r, *a: int(self.sa or r.lower() == "public")), "is_member": (1, lambda r: int(self.sa)),
                          "serverproperty": (1, self.prop), "has_dbaccess": (1, lambda n: 1), "has_perms_by_name": (-1, lambda *a: int(self.sa)), "object_id": (-1, lambda *a: 245575913)})
        self.db.names = [n for n in self.db.names if n != "sys"]
        self.db.db.set_authorizer(None)
        self.db.db.execute("DELETE FROM sys.databases WHERE name='sys'")
        self.db.db.execute("DELETE FROM master.sysdatabases WHERE name='sys'")
        self.db.db.set_authorizer(self.db._auth)
        self.db.current = dbname if dbname in self.db.names else "master"
        name = "Microsoft SQL Server"
        ack = b"\x01" + struct.pack(">I", min(tds, 0x74000004)) + bvar(name) + struct.pack(">BBH", *BUILD)
        coll = b"\x07\x05" + COLLATION + b"\0"
        try:
            self.send(self.env(1, self.db.current, "master") + self.msg(5701, 0, f"Changed database context to '{self.db.current}'.", 0xab)
                      + b"\xe3" + struct.pack("<H", len(coll)) + coll + b"\xad" + struct.pack("<H", len(ack)) + ack + self.env(4, "4096", "4096") + self.done())
            self.loop()
        finally:
            self.db.close()

    def prop(self, n):
        return {"productversion": "15.0.4198.2", "edition": "Enterprise Edition (64-bit)", "productlevel": "RTM", "servername": self.server, "machinename": self.server,
                "instancename": None, "isintegratedsecurityonly": 0, "isclustered": 0, "engineedition": 3}.get(str(n).lower())

    # --- batches ------------------------------------------------------------
    def loop(self):
        while True:
            typ, d = self.recv()
            if typ == 6:                                 # attention: client cancelled
                self.send(struct.pack("<BHHQ" if self.tds72 else "<BHHI", 0xfd, 0x20, 0, 0))
                continue
            if typ == 0x0e:                              # transaction manager request
                self.send(self.done())
                continue
            if self.tds72 and len(d) >= 4 and struct.unpack("<I", d[:4])[0] == 22 and len(d) >= 22:
                d = d[22:]                               # ALL_HEADERS, TDS 7.2 and later
            if typ == 3:
                q = self.rpc(d)
                if q is None:
                    self.sess.log("mssql_unsupported_rpc", raw=d[:200].hex())
                    self.send(self.msg(2812, 16, "Could not find stored procedure.") + self.done(error=True))
                    continue
            elif typ == 1:
                q = d.decode("utf-16-le", "replace")
            else:
                self.sess.log("mssql_unexpected_packet", type=typ)
                return
            self.sess.command(q[:8000], "mssql_query")
            self.batch(q, 0xfe if typ == 3 else 0xfd)

    @staticmethod
    def rpc(d):
        """Turn a remote procedure call into the batch it stands for. None if it uses types we do not read."""
        pos = 0

        def take(n):
            nonlocal pos
            if n < 0 or pos + n > len(d):
                raise ValueError
            pos += n
            return d[pos - n:pos]
        u16 = lambda: struct.unpack("<H", take(2))[0]
        try:
            n = u16()
            proc = {10: "sp_executesql", 12: "sp_execute", 13: "sp_prepexec", 11: "sp_prepare"}.get(u16(), "") if n == 0xffff else take(n * 2).decode("utf-16-le", "replace")
            take(2)
            params = []
            while pos < len(d) and len(params) < 200 and d[pos] not in (0x80, 0xff):
                name = take(take(1)[0] * 2).decode("utf-16-le", "replace")
                take(1)
                t = take(1)[0]
                if t in (0xe7, 0xa7, 0xef, 0xaf):
                    big = u16() == 0xffff
                    take(5)
                    if big:                              # MAX types arrive in chunks
                        total, raw = struct.unpack("<Q", take(8))[0], b""
                        while total != 0xffffffffffffffff:
                            c = struct.unpack("<I", take(4))[0]
                            if not c:
                                break
                            raw += take(c)
                        v = None if total == 0xffffffffffffffff else raw
                    else:
                        n = u16()
                        v = None if n == 0xffff else take(n)
                    v = v if v is None else v.decode("utf-16-le" if t in (0xe7, 0xef) else "latin1", "replace")
                elif t in (0x26, 0x68, 0x6d):
                    take(1)
                    raw = take(take(1)[0])
                    v = None if not raw else struct.unpack("<f" if len(raw) == 4 else "<d", raw)[0] if t == 0x6d else int.from_bytes(raw, "little", signed=t == 0x26)
                else:
                    return None
                params.append((name, v))
        except (ValueError, struct.error):
            return None
        lit = lambda v: "NULL" if v is None else "'" + v.replace("'", "''") + "'" if isinstance(v, str) else str(v)
        if proc.lower() in ("sp_executesql", "sp_prepexec"):
            texts = [i for i, (_, v) in enumerate(params) if isinstance(v, str)]
            if not texts:
                return None
            i = texts[0] if proc.lower() == "sp_executesql" else texts[min(1, len(texts) - 1)]
            vals = {k.lower(): lit(v) for k, v in params if k}
            return re.sub(r"@\w+", lambda m: vals.get(m[0].lower(), m[0]), params[i][1])
        return f"exec {proc} " + ", ".join(lit(v) for _, v in params) if proc else None

    @staticmethod
    def split(q):
        out, cur, quote = [], "", False
        for c in q:
            if c == "'":
                quote = not quote
            if c == ";" and not quote:
                out.append(cur)
                cur = ""
            else:
                cur += c
        out.append(cur)
        final = []
        for s in out:                                    # T-SQL needs no semicolon between lines
            final += re.split(r"\n\s*(?=(?:exec|execute|select|insert|update|delete|use|set|declare|reconfigure|drop|create)\b)", s, flags=re.I) if "'" not in s or s.count("'") % 2 == 0 else [s]
        return [s.strip() for s in final if s.strip()][:200]

    def batch(self, q, last):
        q = re.sub(r"/\*.*?\*/", " ", q, flags=re.S)
        q = re.sub(r"--[^\n]*", " ", q)
        out, stmts = b"", self.split(q)
        for i, st in enumerate(stmts):
            try:
                r = self.statement(st)
            except SQLError as e:
                m = str(e)
                num, cls, text = {"table": (208, 16, f"Invalid object name '{m}'."), "column": (207, 16, f"Invalid column name '{m}'."),
                                  "function": (195, 15, f"'{m}' is not a recognized built-in function name."), "proc": (2812, 16, f"Could not find stored procedure '{m}'."),
                                  "database": (911, 16, f"Database '{m}' does not exist. Make sure that the name is entered correctly."),
                                  "readonly": (262, 14, "The user does not have permission to perform this action."),
                                  "off": (15281, 16, "SQL Server blocked access to procedure 'sys.xp_cmdshell' of component 'xp_cmdshell' because this component is turned off as part of the security configuration for this server. A system administrator can enable the use of 'xp_cmdshell' by using sp_configure.")
                                  }.get(e.code, (102, 15, f"Incorrect syntax near '{(m.split() or [''])[0][:60]}'."))
                self.send(out + self.msg(num, cls, text) + self.done(error=True, token=last))
                return
            if isinstance(r, bytes):
                out += r
                r = Result()
            more = i < len(stmts) - 1
            if r.cols is not None:
                out += self.table(r) + self.done(len(r.rows), more=more, token=last if not more else 0xfd)
            else:
                out += self.done(r.affected or None, more=more, token=last if not more else 0xfd)
        self.send(out or self.done(token=last))

    def statement(self, q):
        low = q.lower()
        verb = low.split(None, 1)[0]
        if verb in ("insert", "update", "delete", "drop", "create", "alter", "truncate", "backup", "restore") and self.s.level != "high":
            raise SQLError("readonly", "")
        if verb in ("drop", "delete", "truncate"):
            self.sess.log("mssql_destructive_query", kind="attack", query=q[:4000])
        if verb == "use":
            n = q[3:].strip(" []\"")
            if n.lower() not in self.db.names:
                raise SQLError("database", n)
            old, self.db.current = self.db.current, n.lower()
            return self.env(1, n, old) + self.msg(5701, 0, f"Changed database context to '{n}'.", 0xab)
        if verb == "waitfor":
            m = re.search(r"'(?:(\d+):(\d+):)?(\d+)", q)
            if m:
                time.sleep(min(int(m[1] or 0) * 3600 + int(m[2] or 0) * 60 + int(m[3]), 10))
            return Result()
        if verb in ("set", "reconfigure", "declare", "begin", "commit", "rollback", "grant", "deny", "revoke", "go", "end", "print"):
            return Result()
        if verb == "if":
            return Result()
        m = re.match(r"(?:exec(?:ute)?\s+)?((?:\w*\.){0,2}(?:sp_|xp_)\w+)\s*(.*)$", q, re.I | re.S)
        if m:
            return self.proc(m[1].split(".")[-1].lower(), m[2])
        if verb in ("exec", "execute"):
            m = re.match(r"exec(?:ute)?\s*\(\s*N?'(.*)'\s*\)", q, re.I | re.S)
            if m:
                return self.statement(m[1].replace("''", "'"))
            raise SQLError("proc", (q.split() + [""])[1][:60])
        q = re.sub(r"\b(system_user|current_user)\b(?!\s*\()", "system_user()", q, flags=re.I)
        q = re.sub(r"\bN'", "'", q)
        q = re.sub(r"\bconvert\s*\(\s*\w+(?:\(\w+\))?\s*,\s*([^,()]+(?:\([^()]*\))?)(?:\s*,\s*\d+)?\s*\)", r"\1", q, flags=re.I)
        return self.db.execute(q)

    def proc(self, name, args):
        strs = [s.replace("''", "'") for s in re.findall(r"N?'((?:[^']|'')*)'", args)]
        if name == "sp_configure":
            opt = strs[0].lower() if strs else ""
            val = re.search(r",\s*(?:@configvalue\s*=\s*)?'?(\d+)", args)
            if val:
                self.sess.log("mssql_config_change", kind="attack", option=opt, value=val[1])
                if not self.sa or self.s.level != "high":
                    raise SQLError("readonly", "")
                if "xp_cmdshell" in opt:
                    self.cmdshell = val[1] != "0"
                return self.msg(15457, 0, f"Configuration option '{opt}' changed from {1 - int(val[1] != '0')} to {val[1]}. Run the RECONFIGURE statement to install.", 0xab)
            return Result(["name", "minimum", "maximum", "config_value", "run_value"], [(opt or "xp_cmdshell", 0, 1, int(self.cmdshell), int(self.cmdshell))])
        if name == "xp_cmdshell":
            cmd = strs[0] if strs else ""
            self.sess.command(cmd)
            if self.s.level != "high":
                raise SQLError("readonly", "")
            if not self.cmdshell:
                raise SQLError("off", "")
            return Result(["output"], [(l or None,) for l in windows(self, cmd).split("\n")] + [(None,)])
        if name in ("xp_dirtree", "xp_fileexist", "xp_subdirs"):
            if strs and strs[0].startswith("\\\\"):
                self.sess.log("mssql_unc_path", kind="attack", path=strs[0], procedure=name)       # NTLM relay / hash theft
                return Result(["subdirectory", "depth"], [])
            return Result(["subdirectory", "depth"], [(x, 1) for x in ("Backup", "Program Files", "Program Files (x86)", "Users", "Windows")])
        if name in ("sp_oacreate", "sp_oamethod", "xp_regread", "xp_regwrite", "sp_add_job", "sp_add_jobstep", "sp_start_job", "sp_addlogin", "sp_addsrvrolemember", "sp_addextendedproc"):
            self.sess.log("mssql_dangerous_procedure", kind="attack", procedure=name, args=args[:4000])
            return Result()
        if name == "sp_databases":
            return Result(["DATABASE_NAME", "DATABASE_SIZE", "REMARKS"], [(n, 16384, None) for n in self.db.names])
        if name == "sp_tables":
            return Result(["TABLE_QUALIFIER", "TABLE_OWNER", "TABLE_NAME", "TABLE_TYPE", "REMARKS"], [(self.db.current, "dbo", t, "TABLE", None) for t in self.db.tables(self.db.current)])
        if name == "sp_helpdb":
            return Result(["name", "db_size", "owner", "dbid"], [(n, "     16.00 MB", "sa", i) for i, n in enumerate(self.db.names, 1)])
        if name == "sp_executesql" and strs:
            return self.statement(strs[0])
        if name == "xp_msver":
            return Result(["Index", "Name", "Internal_Value", "Character_Value"], [(1, "ProductName", None, "Microsoft SQL Server"), (2, "ProductVersion", 983040, "15.0.4198.2"), (4, "Platform", None, "NT x64")])
        raise SQLError("proc", name)


def windows(c, cmd):
    """Answers for the commands that follow an xp_cmdshell foothold. Nothing is executed."""
    host, ip = c.server, c.s.config["deception"]["system_info"]["ip"]
    low = cmd.lower().strip()
    if re.search(r"certutil|bitsadmin|powershell|pwsh|mshta|regsvr32|rundll32|curl|wget|ftp ", low):
        c.sess.log("windows_payload_command", kind="attack", command=cmd[:8000])
        enc = re.search(r"-e\w*\s+([A-Za-z0-9+/=]{16,})", cmd)         # powershell -enc: UTF-16 in base64
        if enc:
            try:
                cmd = base64.b64decode(enc[1] + "=" * (-len(enc[1]) % 4)).decode("utf-16-le", "replace")
                c.sess.log("powershell_decoded", kind="attack", script=cmd[:8000])
            except ValueError:
                pass
        for u in list(dict.fromkeys(URL.findall(cmd)))[:5]:
            c.sess.hub.fetcher.submit(c.sess, u, "windows")
        if "certutil" in low:
            return "****  Online  ****\nCertUtil: -URLCache command completed successfully."
        return ""
    out = []
    for part in re.split(r"\s*&&?\s*", cmd)[:20]:
        w = (part.lower().replace(".exe", "").split() or [""])
        if w[0] == "cmd" and len(w) > 2:
            part = part.split(None, 2)[2].strip('"')
            w = part.lower().split() or [""]
        k = w[0]
        if k == "whoami":
            t = "nt service\\mssqlserver" if len(w) == 1 else "\nPRIVILEGES INFORMATION\n----------------------\n\nPrivilege Name                Description                               State\n============================= ========================================= ========\nSeAssignPrimaryTokenPrivilege Replace a process level token             Disabled\nSeImpersonatePrivilege        Impersonate a client after authentication Enabled\nSeCreateGlobalPrivilege       Create global objects                     Enabled"
        elif k == "hostname":
            t = host
        elif k == "ver":
            t = "\nMicrosoft Windows [Version 10.0.17763.4377]"
        elif k == "ipconfig":
            t = f"\nWindows IP Configuration\n\n\nEthernet adapter Ethernet0:\n\n   Connection-specific DNS Suffix  . : corp.local\n   IPv4 Address. . . . . . . . . . . : {ip}\n   Subnet Mask . . . . . . . . . . . : 255.255.255.0\n   Default Gateway . . . . . . . . . : {ip.rsplit('.', 1)[0]}.1"
        elif k == "systeminfo":
            t = f"\nHost Name:                 {host}\nOS Name:                   Microsoft Windows Server 2019 Standard\nOS Version:                10.0.17763 N/A Build 17763\nSystem Type:               x64-based PC\nDomain:                    corp.local\nHotfix(s):                 3 Hotfix(s) Installed."
        elif k in ("net", "net1"):
            c.sess.log("windows_account_command", kind="attack", command=part) if "/add" in w else None
            t = "The command completed successfully.\n" if "/add" in w else f"\nUser accounts for \\\\{host}\n\n-------------------------------------------------------------------------------\nAdministrator            DefaultAccount           Guest\nsqlsvc                   WDAGUtilityAccount\nThe command completed successfully.\n" if "user" in w or "users" in w else "The command completed successfully.\n"
        elif k == "tasklist":
            r = random.Random(1)
            t = "\nImage Name                     PID Session Name        Session#    Mem Usage\n========================= ======== ================ =========== ============\n" + "\n".join(f"{n:<25} {r.randint(300, 9000):>8} Services                   0 {r.randint(4, 900):>6},{r.randint(100, 999)} K" for n in ("lsass.exe", "svchost.exe", "sqlservr.exe", "MsMpEng.exe", "spoolsv.exe"))
        elif k == "dir":
            t = " Volume in drive C has no label.\n Volume Serial Number is 5C3E-91A4\n\n Directory of C:\\Windows\\system32\n\n04/08/2022  09:11 AM    <DIR>          .\n04/08/2022  09:11 AM    <DIR>          ..\n               0 File(s)              0 bytes\n               2 Dir(s)  61,204,221,952 bytes free"
        elif k == "echo":
            t = part[5:]
            if ">" in t:
                c.sess.log("windows_file_write", kind="attack", command=part[:8000])
                t = ""
        elif k in ("type", "more"):
            t = "The system cannot find the file specified."
        elif k in ("cd", "set", "reg", "sc", "schtasks", "wmic", "netsh", "attrib", "icacls", "del", "copy", "move", "mkdir", "taskkill", "start", ""):
            t = "C:\\Windows\\system32" if k == "cd" else "The operation completed successfully." if k == "reg" else ""
        else:
            t = f"'{k}' is not recognized as an internal or external command,\noperable program or batch file."
        out.append(t)
    return "\n".join(out)
