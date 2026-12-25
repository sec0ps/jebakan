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
Query engine behind the MySQL and MSSQL services.

Real SQL against a private in-memory SQLite database per connection, so joins, WHERE clauses,
UNIONs, INSERTs and DROPs behave. An authorizer allow-lists operations: ATTACH, PRAGMA, VACUUM
and extension loading are all refused, which leaves no way to reach a file on this host.
Work per statement, rows, value size and database size are capped.
"""

import hashlib
import random
import re
import sqlite3
import time

_A = sqlite3
ALLOWED = {getattr(_A, "SQLITE_" + n) for n in
           "SELECT READ FUNCTION RECURSIVE INSERT UPDATE DELETE CREATE_TABLE DROP_TABLE CREATE_INDEX DROP_INDEX TRANSACTION ALTER_TABLE CREATE_VIEW DROP_VIEW REINDEX".split()
           if hasattr(_A, "SQLITE_" + n)}
BLOCKED_FN = {"load_extension", "fts3_tokenizer", "edit", "readfile", "writefile"}


class SQLError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


class Result:
    def __init__(self, cols=None, rows=(), affected=0):
        self.cols, self.rows, self.affected = cols, list(rows), affected


FIRST = "James Mary Robert Linda David Susan Karen Paul Laura Kevin Donna Brian Carol Eric Janet Scott Diane Peter Alice Frank".split()
LAST = "Miller Davis Wilson Moore Taylor Thomas Jackson White Harris Clark Lewis Walker Young King Wright Hill Green Baker Nelson Carter".split()


class FakeDB:
    def __init__(self, seed, databases, sysvars, funcs=None):
        """databases: ordered names for user data; the first is the default schema."""
        self.vars, self.current = sysvars, None
        self.names = list(databases)
        self.db = db = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        self.attached = [n for n in ("information_schema", "mysql", "sys", "master", "wordpress", "finance", "hr", "portal") if n in databases or n == "information_schema"]
        for n in self.attached:
            db.execute(f"ATTACH ':memory:' AS {n}")
        r = random.Random("sql" + seed)
        hx = lambda n: "".join(r.choice("0123456789abcdef") for _ in range(n))
        people = [(i + 1, f, l, f"{f[0].lower()}{l.lower()}") for i, (f, l) in enumerate(zip(r.sample(FIRST, 20), r.sample(LAST, 20)))]
        day = lambda: f"{r.randint(2021, 2024)}-{r.randint(1, 12):02}-{r.randint(1, 28):02}"
        T = {
            "portal": {"users": ("id int,username varchar,password_hash varchar,email varchar,role varchar,last_login datetime",
                                 [(i, u, "$2y$10$" + hx(53), f"{u}@corp.local", "admin" if i < 3 else "user", day() + " 08:14:22") for i, _, _, u in people]),
                       "api_tokens": ("id int,user_id int,token varchar,created date", [(i, i, hx(40), day()) for i in range(1, 6)]),
                       "customers": ("id int,company varchar,contact varchar,phone varchar,city varchar",
                                     [(i, f"{l} {r.choice(['LLC', 'Group', 'Partners', 'Supply'])}", f"{f} {l}", f"555-01{r.randint(10, 99)}", r.choice(["Dallas", "Columbus", "Denver", "Tampa"])) for i, f, l, _ in people]),
                       "orders": ("id int,customer_id int,total decimal,status varchar,created date",
                                  [(1000 + i, r.randint(1, 20), round(r.uniform(80, 9000), 2), r.choice(["paid", "open", "shipped"]), day()) for i in range(60)])},
            "wordpress": {"wp_users": ("ID bigint,user_login varchar,user_pass varchar,user_email varchar,user_registered datetime",
                                       [(1, "admin", "$P$B" + hx(30), "admin@corp.local", "2022-03-14 10:02:11"), (2, "editor", "$P$B" + hx(30), "editor@corp.local", "2022-06-02 15:40:09")]),
                          "wp_options": ("option_id bigint,option_name varchar,option_value longtext", [(1, "siteurl", "http://intranet.corp.local"), (2, "admin_email", "admin@corp.local")])},
            "finance": {"invoices": ("id int,vendor varchar,amount decimal,due date", [(i, r.choice(LAST) + " Services", round(r.uniform(200, 24000), 2), day()) for i in range(1, 31)]),
                        "accounts": ("account_id int,name varchar,balance decimal", [(i, f"Operating {i}", round(r.uniform(9000, 400000), 2)) for i in range(1, 5)])},
            "hr": {"employees": ("employee_id int,first_name varchar,last_name varchar,title varchar,hire_date date", [(i, f, l, r.choice(["Analyst", "Engineer", "Manager", "Clerk"]), day()) for i, f, l, _ in people])},
            "mysql": {"user": ("Host varchar,User varchar,authentication_string varchar,plugin varchar,Super_priv varchar,File_priv varchar",
                               [("localhost", "root", "*" + hx(40).upper(), "mysql_native_password", "Y", "Y"), ("%", "svc_portal", "*" + hx(40).upper(), "mysql_native_password", "N", "N"), ("%", "backup", "*" + hx(40).upper(), "mysql_native_password", "N", "Y")]),
                      "func": ("name char,ret tinyint,dl char,type varchar", [])},
        }
        user_dbs = [n for n in T if n in self.attached]
        meta_tables, meta_cols = [], []
        for d in user_dbs:
            for t, (cols, rows) in T[d].items():
                db.execute(f'CREATE TABLE {d}."{t}"({cols})')
                if rows:
                    db.executemany(f'INSERT INTO {d}."{t}" VALUES({",".join("?" * len(rows[0]))})', rows)
                meta_tables.append((d, t, len(rows)))
                meta_cols += [(d, t, *c.split(" ", 1), i + 1) for i, c in enumerate(cols.split(","))]
        self.has_mysql = "mysql" in self.attached
        sch = lambda d: d if self.has_mysql else "dbo"
        db.execute("CREATE TABLE information_schema.schemata(CATALOG_NAME text,SCHEMA_NAME text)")
        db.executemany("INSERT INTO information_schema.schemata VALUES('def',?)", [(n,) for n in self.names])
        db.execute("CREATE TABLE information_schema.tables(TABLE_CATALOG text,TABLE_SCHEMA text,TABLE_NAME text,TABLE_TYPE text,TABLE_ROWS int)")
        db.executemany("INSERT INTO information_schema.tables VALUES(?,?,?,'BASE TABLE',?)", [("def" if self.has_mysql else d, sch(d), t, n) for d, t, n in meta_tables])
        db.execute("CREATE TABLE information_schema.columns(TABLE_CATALOG text,TABLE_SCHEMA text,TABLE_NAME text,COLUMN_NAME text,DATA_TYPE text,ORDINAL_POSITION int)")
        db.executemany("INSERT INTO information_schema.columns VALUES(?,?,?,?,?,?)", [("def" if self.has_mysql else d, sch(d), t, c, ty, i) for d, t, c, ty, i in meta_cols])
        if not self.has_mysql:
            self._mssql_catalog(meta_tables, meta_cols, hx)
        self._functions(funcs or {})
        for n in ["main"] + self.attached:
            db.execute(f"PRAGMA {n}.max_page_count=1024")
        if hasattr(db, "setlimit"):
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1 << 20)
            db.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 1 << 18)
            db.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 200)
            db.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 50)
        db.set_authorizer(self._auth)
        self.deadline = 0
        db.set_progress_handler(lambda: time.time() > self.deadline, 20000)

    @staticmethod
    def _auth(action, a1, a2, dbname, trigger):
        if action == sqlite3.SQLITE_FUNCTION and (a2 or "").lower() in BLOCKED_FN:
            return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK if action in ALLOWED else sqlite3.SQLITE_DENY

    def _mssql_catalog(self, tables, cols, hx):
        db, ids = self.db, {(d, t): 245575913 + i * 16 for i, (d, t, _) in enumerate(tables)}
        db.execute("CREATE TABLE master.sysdatabases(name text,dbid int,crdate text,filename text)")
        db.execute("CREATE TABLE sys.databases(name text,database_id int,create_date text,compatibility_level int,state_desc text,is_trustworthy_on int)")
        for i, n in enumerate(self.names, 1):
            db.execute("INSERT INTO master.sysdatabases VALUES(?,?,?,?)", (n, i, "2022-04-08 09:13:36", f"C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\DATA\\{n}.mdf"))
            db.execute("INSERT INTO sys.databases VALUES(?,?,?,150,'ONLINE',?)", (n, i, "2022-04-08 09:13:36", int(n == "msdb")))
        db.execute("CREATE TABLE master.sysobjects(name text,id int,xtype text,uid int)")
        db.executemany("INSERT INTO master.sysobjects VALUES(?,?,'U',1)", [(t, i) for (d, t), i in ids.items()])
        db.execute("CREATE TABLE master.syscolumns(name text,id int,colid int,length int,xusertype int)")
        db.executemany("INSERT INTO master.syscolumns VALUES(?,?,?,?,?)", [(c, ids[d, t], i, 4 if "int" in ty else 255, 56 if "int" in ty else 231) for d, t, c, ty, i in cols])
        db.execute("CREATE TABLE master.systypes(name text,xusertype int)")
        db.executemany("INSERT INTO master.systypes VALUES(?,?)", [("int", 56), ("nvarchar", 231)])
        logins = [("sa", 1, "S", "SQL_LOGIN", 0), ("NT AUTHORITY\\SYSTEM", 259, "U", "WINDOWS_LOGIN", 0), ("CORP\\sqladmins", 264, "G", "WINDOWS_GROUP", 0), ("svc_portal", 268, "S", "SQL_LOGIN", 0)]
        db.execute("CREATE TABLE sys.server_principals(name text,principal_id int,type text,type_desc text,is_disabled int)")
        db.executemany("INSERT INTO sys.server_principals VALUES(?,?,?,?,?)", logins)
        db.execute("CREATE TABLE sys.sql_logins(name text,principal_id int,password_hash text,is_disabled int)")
        db.executemany("INSERT INTO sys.sql_logins VALUES(?,?,?,0)", [(n, i, "0x0200" + hx(136).upper()) for n, i, t, _, _ in logins if t == "S"])
        db.execute("CREATE TABLE master.syslogins(name text,sysadmin int,password text)")
        db.executemany("INSERT INTO master.syslogins VALUES(?,?,?)", [("sa", 1, "0x0200" + hx(136).upper()), ("svc_portal", 0, "0x0200" + hx(136).upper())])
        db.execute("CREATE TABLE sys.tables(name text,object_id int,schema_id int,type text)")
        db.executemany("INSERT INTO sys.tables VALUES(?,?,1,'U')", [(t, i) for (d, t), i in ids.items()])
        db.execute("CREATE TABLE sys.configurations(name text,value int,value_in_use int)")
        db.executemany("INSERT INTO sys.configurations VALUES(?,?,?)", [("xp_cmdshell", 0, 0), ("show advanced options", 0, 0), ("Ole Automation Procedures", 0, 0), ("clr enabled", 0, 0)])
        db.execute("CREATE TABLE sys.servers(server_id int,name text,is_linked int)")
        db.execute("INSERT INTO sys.servers VALUES(0,?,0)", (self.vars.get("servername", "SQL"),))

    def _functions(self, extra):
        def f(name, n, fn):
            self.db.create_function(name, n, fn)
        s = lambda x: "" if x is None else x if isinstance(x, str) else x.decode("latin1") if isinstance(x, bytes) else str(x)

        def nap(n):
            time.sleep(min(max(float(n or 0), 0), 10))
            self.deadline = time.time() + 2
            return 0
        f("sysvar", 1, lambda n: self.vars.get(n.lower(), ""))
        f("concat", -1, lambda *a: None if any(x is None for x in a) else "".join(map(s, a))[:1 << 20])
        f("concat_ws", -1, lambda sep, *a: s(sep).join(s(x) for x in a if x is not None)[:1 << 20])
        f("md5", 1, lambda x: hashlib.md5(s(x).encode("latin1", "replace")).hexdigest())
        f("sha1", 1, lambda x: hashlib.sha1(s(x).encode("latin1", "replace")).hexdigest())
        f("sleep", 1, nap)
        f("benchmark", 2, lambda n, x: 0)
        f("ascii", 1, lambda x: ord(s(x)[0]) if s(x) else 0)
        f("mid", 3, lambda x, a, b: s(x)[int(a) - 1:int(a) - 1 + int(b)])
        f("len", 1, lambda x: len(s(x)))
        f("isnull", 2, lambda a, b: b if a is None else a)
        f("isnull", 1, lambda a: int(a is None))
        f("now", 0, lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
        f("getdate", 0, lambda: time.strftime("%Y-%m-%d %H:%M:%S"))
        f("db_name", 0, lambda: self.current or "master")
        f("database", 0, lambda: self.current)
        f("schema", 0, lambda: self.current)
        for name, (n, fn) in extra.items():
            f(name, n, fn)

    VAR = re.compile(r"@@(?:(?:global|session)\.)?(\w+)", re.I)

    def _rewrite(self, q):
        """Vendor SQL to SQLite, leaving quoted strings alone."""
        parts = re.split(r"('(?:[^'\\]|\\.|'')*'|\"(?:[^\"\\]|\\.)*\")", q)
        for i in range(0, len(parts), 2):
            p = self.VAR.sub(lambda m: f"sysvar(`{m[1].lower()}`)", parts[i])
            p = re.sub(r"\bif\s*\(", "iif(", p, flags=re.I)
            p = re.sub(r"\b(ENGINE|DEFAULT\s+CHARSET|CHARSET|COLLATE)\s*=?\s*\w+", "", p, flags=re.I) if re.match(r"\s*create", q, re.I) else p
            p = re.sub(r"\bAUTO_INCREMENT(\s*=\s*\d+)?", "", p, flags=re.I)
            p = re.sub(r"\bWITH\s*\(NOLOCK\)", "", p, flags=re.I)
            p = re.sub(r"\bfrom\s+dual\b", "", p, flags=re.I)
            if not self.has_mysql:
                p = re.sub(r"\[(\w+)\]", r"\1", p)
                p = re.sub(r"\b\w+\.(information_schema|sys)\.", r"\1.", p, flags=re.I)
                p = re.sub(r"\b\w+\.(?:dbo)?\.(sys\w+)", r"master.\1", p, flags=re.I)
                p = re.sub(r"\b(\w+)\.(?:dbo)?\.(\w+)", r"\1.\2", p, flags=re.I)
                p = re.sub(r"\bdbo\.", "", p, flags=re.I)
                p = p.replace("+", "||") if re.search(r"'\s*$", parts[i - 1] if i else "") else p
            parts[i] = p
        q = "".join(parts)
        q = re.sub(r"sysvar\(`(\w+)`\)", r"sysvar('\1')", q)
        q = re.sub(r"\\'", "''", q)
        m = re.match(r"\s*select\s+(distinct\s+)?top\s*\(?\s*(\d+)\s*\)?\s+(.*)$", q, re.I | re.S)
        if m and not self.has_mysql:
            q = f"SELECT {m[1] or ''}{m[3].rstrip().rstrip(';')} LIMIT {m[2]}"
        if self.current in self.attached:
            q = re.sub(r"^(\s*create\s+table\s+(?:if\s+not\s+exists\s+)?)([\"`]?\w+[\"`]?)(?!\s*\.)", rf"\1{self.current}.\2", q, flags=re.I)
        return q

    def execute(self, q):
        self.deadline = time.time() + 2
        try:
            cur = self.db.execute(self._rewrite(q))
            if cur.description is None:
                return Result(affected=max(cur.rowcount, 0))
            cols = [re.sub(r"sysvar\('(\w+)'\)", r"@@\1", d[0])[:200] for d in cur.description]
            return Result(cols, cur.fetchmany(2000))
        except sqlite3.Warning:
            raise SQLError("syntax", q)
        except (sqlite3.Error, ValueError, OverflowError) as e:
            msg = str(e)
            m = re.search(r"no such (table|column|function): (\S+)", msg)
            if m:
                raise SQLError(m[1], m[2])
            if "interrupted" in msg:
                raise SQLError("interrupted", msg)
            if "authoriz" in msg or "prohibited" in msg:
                raise SQLError("denied", msg)
            raise SQLError("syntax", q)

    def tables(self, name):
        if name not in self.attached:
            return []
        return [r[0] for r in self.db.execute(f"SELECT name FROM {name}.sqlite_master WHERE type='table' ORDER BY 1")]

    def drop_database(self, name):
        for t in self.tables(name):
            self.db.execute(f'DROP TABLE {name}."{t}"')
        if name in self.names:
            self.names.remove(name)

    def close(self):
        self.db.close()
