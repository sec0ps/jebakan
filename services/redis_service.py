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
Redis: RESP and inline protocol, a live keyspace, and the config-rewrite trick used to drop keys and cron jobs.
"""

import fnmatch
import posixpath
import time

from core.vfs import FSError
from services.base_service import BaseService, LineReader


class Err(str):
    pass


class RedisService(BaseService):
    name = "redis"

    def handle(self, sock, sess):
        RedisConn(self, sock, sess).run()


def enc(v):
    if isinstance(v, Err):
        return ("-" + v.replace("\r", " ").replace("\n", " ") + "\r\n").encode("latin1", "replace")
    if v is True:
        return b"+OK\r\n"
    if v is None:
        return b"$-1\r\n"
    if isinstance(v, int):
        return b":%d\r\n" % v
    if isinstance(v, (list, tuple)):
        return b"*%d\r\n" % len(v) + b"".join(map(enc, v))
    if isinstance(v, str) and v.startswith("+"):
        return v.encode() + b"\r\n"
    b = v.encode("latin1", "replace") if isinstance(v, str) else v
    return b"$%d\r\n" % len(b) + b + b"\r\n"


class RedisConn:
    MAX_KEYS, MAX_BYTES = 5000, 8 * 1048576
    RO = Err("READONLY You can't write against a read only replica.")

    def __init__(self, svc, sock, sess):
        self.s, self.sock, self.sess, b = svc, sock, sess, svc.bait
        self.authed, self.ro, self.bytes = not svc.sc["require_auth"], svc.level != "high", 0
        self.bait = svc.config["deception"]["breadcrumbs"]
        self.db = {b"session:7f3a91": b'{"user_id":1,"role":"admin"}', b"user:1": b'{"username":"admin","email":"admin@corp.local"}',
                   b"queue:mail:pending": b"14"}
        if self.bait:
            self.db[b"config:database"] = f'{{"host":"127.0.0.1","username":"{b.db_user}","password":"{b.db_pass}"}}'.encode()
            self.db[b"api_key"] = b.api_key.encode()
        self.conf = {"dir": "/var/lib/redis", "dbfilename": "dump.rdb", "save": "900 1 300 10", "maxmemory": "0", "appendonly": "no",
                     "requirepass": "", "port": str(svc.port), "slave-read-only": "yes", "protected-mode": "no"}

    def read(self, r):
        l = r.line()
        if not l.startswith(b"*"):
            if b"HTTP/" in l:
                self.sess.log("http_on_redis_port", request=l.decode("latin1"))
                raise EOFError
            return l.split()
        n = int(l[1:])
        if n > 10000:
            raise EOFError
        out, left = [], self.MAX_BYTES
        for _ in range(n):
            h = r.line()
            if h[:1] != b"$":
                raise ValueError
            size = int(h[1:])
            left -= size
            if left < 0:
                raise EOFError
            out.append(r.exact(size))
            r.exact(2)
        return out

    def run(self):
        r = LineReader(self.sock)
        while True:
            try:
                a = self.read(r)
            except ValueError:
                self.sess.log("redis_protocol_error")
                self.sock.sendall(b"-ERR Protocol error\r\n")
                return
            if not a:
                continue
            cmd, args = a[0].decode("latin1").upper(), a[1:]
            text = [x.decode("latin1") for x in args]
            if cmd != "AUTH":
                self.sess.command(" ".join([cmd] + text)[:4000], f"redis_command_{cmd[:32]}")
            fn = getattr(self, "c_" + cmd, None) if cmd.isalpha() else None
            if not self.authed and cmd not in ("AUTH", "QUIT"):
                res = Err("NOAUTH Authentication required.")
            elif not fn:
                res = Err(f"ERR unknown command `{cmd[:128]}`, with args beginning with: " + "".join(f"`{x[:64]}`, " for x in text[:3]))
            else:
                try:
                    res = fn(*args)
                except TypeError:
                    res = Err(f"ERR wrong number of arguments for '{cmd.lower()}' command")
                except FSError as e:
                    res = Err(f"ERR Changing directory: {e}")
            self.sock.sendall(enc(res))
            if cmd == "QUIT":
                return

    def c_AUTH(self, *a):
        pw = a[-1].decode("latin1") if a else ""
        user = a[0].decode("latin1") if len(a) > 1 else "default"
        ok = self.s.level != "low" and pw == self.s.sc["password"]
        self.sess.log("login_attempt", kind="auth", username=user, password=pw, success=ok)
        if not self.s.sc["require_auth"]:
            return Err("ERR Client sent AUTH, but no password is set")
        if not ok:
            return Err("ERR invalid password")
        self.authed = True
        self.sess.log("login_success", kind="login", username=user, password=pw)
        return True

    def c_PING(self, msg=None):
        return "+PONG" if msg is None else msg

    def c_ECHO(self, m):
        return m

    def c_QUIT(self):
        return True

    def c_SELECT(self, n):
        return True

    def c_CLIENT(self, *a):
        return "" if a and a[0].upper() == b"LIST" else True

    def c_COMMAND(self, *a):
        return []

    def c_DBSIZE(self):
        return len(self.db)

    def c_INFO(self, section=b""):
        si, sc = self.s.config["deception"]["system_info"], self.s.sc
        t = {"server": f"# Server\r\nredis_version:{sc['server_version']}\r\nredis_mode:standalone\r\nos:Linux {si['kernel']} {si['arch']}\r\narch_bits:64\r\nprocess_id:3456\r\ntcp_port:{self.s.port}\r\nuptime_in_seconds:3628801\r\nexecutable:/usr/bin/redis-server\r\nconfig_file:/etc/redis/redis.conf\r\n",
             "clients": "# Clients\r\nconnected_clients:3\r\nblocked_clients:0\r\n",
             "memory": "# Memory\r\nused_memory:1016824\r\nused_memory_human:993.0K\r\nmaxmemory:0\r\n",
             "persistence": "# Persistence\r\nloading:0\r\nrdb_last_bgsave_status:ok\r\naof_enabled:0\r\n",
             "replication": "# Replication\r\nrole:master\r\nconnected_slaves:0\r\n",
             "keyspace": f"# Keyspace\r\ndb0:keys={len(self.db)},expires=0,avg_ttl=0\r\n"}
        return t.get(section.decode("latin1").lower()) or "\r\n".join(t.values())

    def c_KEYS(self, pat):
        p = pat[:200].decode("latin1")
        if p.count("*") > 5:                  # keep pattern matching linear
            p = "*"
        return [k for k in self.db if fnmatch.fnmatchcase(k.decode("latin1"), p)]

    def c_SCAN(self, cur, *a):
        return ["0", list(self.db)]

    def c_TYPE(self, k):
        return "+string" if k in self.db else "+none"

    def c_TTL(self, k):
        return -1 if k in self.db else -2

    def c_EXISTS(self, *k):
        return sum(x in self.db for x in k)

    def c_GET(self, k):
        if self.bait and k in (b"config:database", b"api_key"):
            self.sess.log("decoy_key_read", kind="honeytoken", key=k.decode())
        return self.db.get(k)

    def c_MGET(self, *k):
        return [self.c_GET(x) for x in k]

    def c_SET(self, k, v, *opts):
        if self.ro:
            return self.RO
        self.bytes += len(k) + len(v)
        if len(self.db) >= self.MAX_KEYS or self.bytes > self.MAX_BYTES:
            return Err("OOM command not allowed when used memory > 'maxmemory'.")
        self.db[k] = v
        if len(v) > 512 or any(x in v for x in (b"ssh-rsa", b"ssh-ed25519", b"* * *", b"/bin/")):
            self.s.hub.capture(self.sess, v, k.decode("latin1"), "redis SET")
        return True

    def c_SETEX(self, k, t, v):
        return self.c_SET(k, v)

    def c_DEL(self, *k):
        return self.RO if self.ro else sum(self.db.pop(x, None) is not None for x in k)

    def c_FLUSHALL(self, *a):
        self.sess.log("redis_flushall", kind="attack")
        if self.ro:
            return self.RO
        self.db.clear()
        return True
    c_FLUSHDB = c_FLUSHALL

    def c_CONFIG(self, sub, *a):
        sub = sub.upper()
        if sub == b"GET" and a:
            p = a[0].decode("latin1").lower()
            return [x for k, v in self.conf.items() if p in ("*", k) for x in (k, v)]
        if sub == b"SET" and len(a) > 1:
            k, v = a[0].decode("latin1").lower(), a[1].decode("latin1")
            self.sess.log("redis_config_set", kind="attack", parameter=k, value=v)
            if self.ro or len(self.conf) > 100:
                return Err("ERR Unsupported CONFIG parameter: " + k[:50])
            if k == "dir":
                fs = self.s.fs(self.sess)
                if fs.get(fs.norm(v)).type != "d":
                    raise FSError("Not a directory")
            self.conf[k] = v
            return True
        return True if sub in (b"REWRITE", b"RESETSTAT") else Err("ERR Unknown CONFIG subcommand")

    def c_SAVE(self, *a):
        if self.ro:
            return True
        fs = self.s.fs(self.sess)
        path = fs.norm(posixpath.join(self.conf["dir"], self.conf["dbfilename"]))
        dump = b"REDIS0009\xfa\tredis-ver\x055.0.7" + b"".join(b"\x00" + k + v for k, v in self.db.items()) + b"\xff"
        if path != "/var/lib/redis/dump.rdb":
            self.sess.log("redis_file_write", kind="attack", file=path)
            self.s.hub.capture(self.sess, dump, path, "redis SAVE")
        fs.mkdirs(posixpath.dirname(path))
        fs.write(path, dump, "redis")
        return True

    def c_BGSAVE(self, *a):
        self.c_SAVE()
        return "+Background saving started"

    def c_SLAVEOF(self, host, port):
        self.sess.log("redis_replication_hijack", kind="attack", master=f"{host.decode('latin1')}:{port.decode('latin1')}")
        return True
    c_REPLICAOF = c_SLAVEOF

    def c_MODULE(self, sub=b"LIST", *a):
        if sub.upper() == b"LIST":
            return []
        self.sess.log("redis_module_load", kind="attack", args=[x.decode("latin1") for x in a])
        return Err("ERR Error loading the extension. Please check the server logs.")

    def c_EVAL(self, script, *a):
        self.sess.log("redis_lua_eval", kind="attack", script=script.decode("latin1")[:4000])
        return None
