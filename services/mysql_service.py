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
MySQL: wire protocol with verified native-password logins, a working query engine, and the
file-write and UDF paths attackers use to turn a database login into a shell.
"""

import hashlib
import os
import re
import struct

from core.fakesql import FakeDB, Result, SQLError
from core.vfs import FSError
from services.base_service import BaseService

CAPS = 0x1 | 0x2 | 0x4 | 0x8 | 0x200 | 0x2000 | 0x8000 | 0x10000 | 0x20000 | 0x80000    # no SSL, no LOCAL INFILE


def lenenc(n):
    return bytes([n]) if n < 251 else b"\xfc" + struct.pack("<H", n) if n < 65536 else b"\xfd" + struct.pack("<I", n)[:3]


def lstr(s):
    b = s if isinstance(s, bytes) else str(s).encode("utf-8", "replace")
    return lenenc(len(b)) + b


class MySQLService(BaseService):
    name = "mysql"
    conn_id = 40

    def handle(self, sock, sess):
        MySQLConn(self, sock, sess).run()


class MySQLConn:
    def __init__(self, svc, sock, sess):
        self.s, self.sock, self.sess, self.seq = svc, sock, sess, 0
        with svc.lock:
            MySQLService.conn_id += 1
            self.cid = MySQLService.conn_id
        self.sh, self.udf = None, False

    # --- packets ------------------------------------------------------------
    def send(self, *payloads):
        out = b""
        for p in payloads:
            out += struct.pack("<I", len(p))[:3] + bytes([self.seq]) + p
            self.seq = (self.seq + 1) & 255
        self.sock.sendall(out)

    def recv(self):
        h = self.s.recvn(self.sock, 4)
        self.seq = (h[3] + 1) & 255
        return self.s.recvn(self.sock, int.from_bytes(h[:3], "little"), 4 << 20)

    def ok(self, affected=0):
        self.send(b"\0" + lenenc(affected) + b"\0" + struct.pack("<HH", 2, 0))

    def err(self, code, state, msg):
        self.send(b"\xff" + struct.pack("<H", code) + b"#" + state.encode() + msg.encode("utf-8", "replace")[:500])

    def rows(self, r):
        if r.cols is None:
            return self.ok(r.affected)
        eof = b"\xfe" + struct.pack("<HH", 0, 2)
        num = [all(isinstance(x[i], int) or x[i] is None for x in r.rows) and bool(r.rows) for i in range(len(r.cols))]
        cols = [lstr("def") + lstr("") * 3 + lstr(c) * 2 + b"\x0c" + struct.pack("<HIBHB", 33, 1024, 8 if num[i] else 253, 0, 0) + b"\0\0" for i, c in enumerate(r.cols)]
        data = [b"".join(b"\xfb" if v is None else lstr(v) for v in row) for row in r.rows]
        self.send(lenenc(len(r.cols)), *cols, eof, *data, eof)

    # --- login --------------------------------------------------------------
    def run(self):
        salt = bytes(b % 94 + 33 for b in os.urandom(20))
        self.send(b"\x0a" + self.s.sc["server_version"].encode() + b"\0" + struct.pack("<I", self.cid) + salt[:8] + b"\0"
                  + struct.pack("<HBHHB", CAPS & 0xffff, 33, 2, CAPS >> 16, 21) + bytes(10) + salt[8:] + b"\0" + b"mysql_native_password\0")
        p = self.recv()
        if len(p) < 33:
            self.sess.log("mysql_bad_handshake", raw=p[:100].hex())
            return
        caps = struct.unpack("<I", p[:4])[0]
        user, _, rest = p[32:].partition(b"\0")
        user = user.decode("utf-8", "replace")
        n = rest[0] if rest else 0
        resp, rest = rest[1:1 + n], rest[1 + n:]
        dbname = ""
        if caps & 8:
            d, _, rest = rest.partition(b"\0")
            dbname = d.decode("utf-8", "replace")
        plugin = rest.split(b"\0")[0].decode("latin1") if caps & 0x80000 else ""
        if plugin and plugin != "mysql_native_password":            # newer clients default to caching_sha2
            self.send(b"\xfemysql_native_password\0" + salt + b"\0")
            resp = self.recv()

        def scramble(pw):
            if not pw:
                return b""
            h1 = hashlib.sha1(pw.encode()).digest()
            h2 = hashlib.sha1(salt + hashlib.sha1(h1).digest()).digest()
            return bytes(a ^ b for a, b in zip(h1, h2))
        pw = "" if not resp else next((c[1] for c in self.s.candidates() if scramble(c[1]) == resp), None)
        # crackable form for passwords we do not recognise: john/hashcat mysqlna
        extra = {} if pw is not None else {"hash": f"$mysqlna${salt.hex()}*{resp.hex()}"}
        if not self.s.login(self.sess, user, pw, **extra):
            return self.err(1045, "28000", f"Access denied for user '{user}'@'{self.sess.ip}' (using password: {'YES' if resp else 'NO'})")
        self.user = user
        self.db = self._database()
        try:
            self.db.current = dbname if dbname in self.db.names else None
            self.ok()
            self.loop()
        finally:
            self.db.close()

    def _database(self):
        c = self.s
        v = {"version": c.sc["server_version"], "version_comment": "(Ubuntu)", "version_compile_os": "Linux", "version_compile_machine": "x86_64",
             "hostname": c.config["deception"]["system_info"]["hostname"], "datadir": "/var/lib/mysql/", "basedir": "/usr/", "port": "3306",
             "secure_file_priv": "", "plugin_dir": "/usr/lib/mysql/plugin/", "autocommit": "1", "sql_mode": "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES",
             "max_allowed_packet": "16777216", "character_set_client": "utf8", "character_set_connection": "utf8", "character_set_results": "utf8",
             "character_set_server": "latin1", "collation_server": "latin1_swedish_ci", "collation_connection": "utf8_general_ci", "init_connect": "",
             "interactive_timeout": "28800", "wait_timeout": "28800", "license": "GPL", "lower_case_table_names": "0", "net_write_timeout": "60",
             "performance_schema": "0", "query_cache_size": "16777216", "query_cache_type": "OFF", "system_time_zone": "UTC", "time_zone": "SYSTEM",
             "tx_isolation": "REPEATABLE-READ", "transaction_isolation": "REPEATABLE-READ", "auto_increment_increment": "1", "local_infile": "ON", "general_log": "OFF"}
        who = f"{self.user}@{self.sess.ip}"

        def load(p):
            try:
                self.sh._touch_bait(self.sh.path(p))
                self.sess.log("mysql_load_file", kind="attack", file=p)
                return self.sh.fs.read(self.sh.fs.norm(p)).decode("latin1")
            except FSError:
                return None

        def sysexec(cmd):
            if not self.udf:
                return None
            self.sess.command(str(cmd))
            return self.sh.run(str(cmd), log=False)
        fs = c.fs(self.sess)
        fs.users.setdefault("mysql", 112)
        self.sh = c.shell(self.sess, "mysql")
        self.sh.cwd = "/var/lib/mysql"
        return FakeDB(c.config["deception"]["seed"], ["information_schema", "mysql", "finance", "hr", "portal", "wordpress"], v, {
            "version": (0, lambda: v["version"]), "user": (0, lambda: who), "system_user": (0, lambda: who), "session_user": (0, lambda: who),
            "mysql_current_user": (0, lambda: f"{self.user}@%"), "connection_id": (0, lambda: self.cid), "load_file": (1, load),
            "sys_exec": (1, lambda c: 0 if sysexec(c) is not None else None), "sys_eval": (1, sysexec)})

    # --- commands -----------------------------------------------------------
    def loop(self):
        while True:
            p = self.recv()
            op, arg = p[0] if p else 1, p[1:]
            if op == 1:
                return
            if op == 3:
                self.query(arg.decode("utf-8", "replace"))
            elif op == 2:
                self.query("USE `" + arg.decode("utf-8", "replace") + "`")
            elif op == 14:
                self.ok()
            elif op == 4:
                self.send(b"\xfe" + struct.pack("<HH", 0, 2))
            else:
                self.sess.log("mysql_unsupported_command", opcode=op)
                self.err(1047, "08S01", "Unknown command")

    def query(self, raw):
        self.sess.command(raw[:8000], "mysql_query")
        q = re.sub(r"/\*!\d*(.*?)\*/", r"\1", raw, flags=re.S)
        q = re.sub(r"/\*.*?\*/", " ", q, flags=re.S)
        q = re.sub(r"(^|\s)(#|-- )[^\n]*", " ", q).strip().rstrip(";").strip()
        try:
            self.rows(self.run_query(q))
        except SQLError as e:
            k, m = e.code, str(e)
            db = self.db.current or "mysql"
            self.err(*{"table": (1146, "42S02", f"Table '{m if '.' in m else db + '.' + m}' doesn't exist"),
                       "column": (1054, "42S22", f"Unknown column '{m}' in 'field list'"),
                       "function": (1305, "42000", f"FUNCTION {db}.{m} does not exist"),
                       "database": (1049, "42000", f"Unknown database '{m}'"),
                       "readonly": (1290, "HY000", "The MySQL server is running with the --read-only option so it cannot execute this statement"),
                       "file": (1, "HY000", f"Can't create/write to file '{m}' (Errcode: 13 - Permission denied)"),
                       "interrupted": (1317, "70100", "Query execution was interrupted")}.get(
                k, (1064, "42000", f"You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '{m[:80]}' at line 1")))

    def run_query(self, q):
        low, db = q.lower(), self.db
        if not q:
            raise SQLError("syntax", "")
        verb = low.split(None, 1)[0]
        if verb in ("insert", "update", "delete", "drop", "create", "alter", "truncate", "replace", "grant", "revoke", "load") and self.s.level != "high":
            raise SQLError("readonly", "")
        if verb in ("drop", "delete", "truncate"):
            self.sess.log("mysql_destructive_query", kind="attack", query=q[:4000])
        if verb == "use":
            n = q[3:].strip(" `")
            if n not in db.names:
                raise SQLError("database", n)
            db.current = n
            return Result()
        if verb in ("set", "flush", "commit", "rollback", "start", "begin", "lock", "unlock", "grant", "revoke", "analyze", "optimize", "kill", "reset"):
            m = re.search(r"general_log_file\s*=\s*['\"]([^'\"]+)", q, re.I)
            if m or verb == "grant":
                self.sess.log("mysql_persistence_attempt", kind="attack", query=q[:4000])
            return Result()
        if verb == "show":
            return self.show(q, low)
        if verb in ("describe", "desc") or low.startswith("explain ") and len(q.split()) == 2:
            return self.columns(q.split()[1])
        m = re.match(r"(create|drop)\s+(?:database|schema)\s+(?:if\s+(?:not\s+)?exists\s+)?[`'\"]?(\w+)", q, re.I)
        if m:
            if m[1].lower() == "drop":
                if m[2] not in db.names:
                    raise SQLError("database", m[2])
                db.drop_database(m[2])
            elif m[2] not in db.names and len(db.names) < 100:
                db.names.append(m[2])
            return Result(affected=1)
        m = re.match(r"create\s+(?:aggregate\s+)?function\s+(\w+)\s+returns\s+\w+\s+soname\s+['\"]([^'\"]+)", q, re.I)
        if m:
            self.udf = True
            self.sess.log("mysql_udf_created", kind="attack", function=m[1], library=m[2])
            return Result()
        if low.startswith("drop function"):
            return Result()
        m = re.search(r"\s+into\s+(outfile|dumpfile)\s+(['\"])(.+?)\2(.*)$", q, re.I | re.S)
        if m:
            return self.outfile(q[:m.start()] + (" " + m[4] if re.match(r"\s*from\b", m[4], re.I) else ""), m[3])
        q = re.sub(r"\bcurrent_user\b(\s*\(\s*\))?", "mysql_current_user()", q, flags=re.I)
        if verb == "truncate":
            q = re.sub(r"truncate\s+(table\s+)?", "DELETE FROM ", q, flags=re.I)
        r = db.execute(q)
        if r.cols:
            r.cols = [c.replace("mysql_current_user()", "current_user()") for c in r.cols]
        return r

    def outfile(self, q, path):
        if self.s.level != "high":
            raise SQLError("readonly", "")
        r = self.db.execute(q)
        data = "\n".join("\t".join("\\N" if v is None else v.decode("latin1") if isinstance(v, bytes) else str(v) for v in row) for row in r.rows).encode("latin1", "replace")
        self.sess.log("mysql_file_write", kind="attack", file=path)
        self.s.hub.capture(self.sess, data, path, "mysql outfile")
        fs = self.s.fs(self.sess)
        try:
            fs.write(fs.norm(path, "/var/lib/mysql"), data, "mysql")
        except FSError:
            raise SQLError("file", path)
        return Result(affected=len(r.rows))

    def columns(self, t):
        t = t.strip("`;").replace("`", "")
        d, _, t = t.rpartition(".")
        d = d or self.db.current or ""
        rows = self.db.execute(f"SELECT COLUMN_NAME,DATA_TYPE FROM information_schema.columns WHERE TABLE_NAME='{re.sub(r'[^A-Za-z0-9_]', '', t)}'" + (f" AND TABLE_SCHEMA='{re.sub(r'[^A-Za-z0-9_]', '', d)}'" if d else "")).rows
        if not rows:
            raise SQLError("table", t)
        return Result(["Field", "Type", "Null", "Key", "Default", "Extra"], [(a, b, "YES", "", None, "") for a, b in rows])

    def show(self, q, low):
        db, like = self.db, re.search(r"\blike\s+['\"]([^'\"]*)", q, re.I)
        match = lambda s: not like or re.fullmatch(re.escape(like[1].lower()).replace("%", ".*") if like[1].count("%") < 4 else ".*", s.lower())
        if "databases" in low or "schemas" in low:
            return Result(["Database"], [(n,) for n in sorted(db.names) if match(n)])
        if re.match(r"show\s+(full\s+)?tables", low):
            m = re.search(r"\b(?:from|in)\s+`?(\w+)", q, re.I)
            d = m[1] if m else db.current
            if not d:
                raise SQLError("syntax", "No database selected")
            if d not in db.names:
                raise SQLError("database", d)
            return Result([f"Tables_in_{d}"], [(t,) for t in db.tables(d) if match(t)])
        if "variables" in low:
            w = re.search(r"variable_name\s*(?:=|in|like)\s*(.*)", q, re.I | re.S)
            want = [x.lower() for x in re.findall(r"'([^']+)'", w[1])] if w else None
            return Result(["Variable_name", "Value"], sorted((k, v) for k, v in db.vars.items() if (k in want if want else match(k))))
        if "columns" in low or "fields" in low:
            m = re.search(r"\b(?:from|in)\s+(\S+)", q, re.I)
            return self.columns(m[1] if m else "")
        if "grants" in low:
            return Result([f"Grants for {self.user}@%"], [(f"GRANT ALL PRIVILEGES ON *.* TO '{self.user}'@'%' WITH GRANT OPTION",)])
        if "processlist" in low:
            return Result(["Id", "User", "Host", "db", "Command", "Time", "State", "Info"], [(self.cid, self.user, self.sess.ip, db.current, "Query", 0, "starting", q[:100])])
        if "plugins" in low:
            return Result(["Name", "Status", "Type", "Library", "License"], [("mysql_native_password", "ACTIVE", "AUTHENTICATION", None, "GPL"), ("InnoDB", "ACTIVE", "STORAGE ENGINE", None, "GPL")])
        return Result(["Level", "Code", "Message"], [])
