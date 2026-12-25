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
Deception layer: an in-memory Linux filesystem per source address, and the planted secrets.

Nothing here opens a host path. Attackers read and write Python objects, so there is no
path to traverse out of. A source keeps its own changes across reconnects and across
services: a file uploaded over FTP is there when the same address logs in over SSH.
"""

import hashlib
import posixpath
import random
import threading
import time

MAX_BYTES = 8 * 1048576      # per source
MAX_TOTAL = 512 * 1048576    # across all sources
MAX_NODES = 5000


class FSError(Exception):
    """str(e) is the errno text a real tool would print."""


class Node:
    __slots__ = ("type", "mode", "owner", "mtime", "data", "kids")

    def __init__(self, type, mode, owner="root", mtime=0, data=b""):
        self.type, self.mode, self.owner, self.mtime, self.data = type, mode, owner, mtime, data
        self.kids = {} if type == "d" else None

    @property
    def size(self):
        return 4096 if self.type == "d" else len(self.data)

    def modestr(self):
        s = "".join(c if self.mode >> (8 - i) & 1 else "-" for i, c in enumerate("rwxrwxrwx"))
        if self.mode & 0o1000:
            s = s[:8] + "t"
        return self.type.replace("f", "-") + s


class Bait:
    """Decoy secrets derived from the deployment seed: stable here, different everywhere else."""

    def __init__(self, seed):
        r = random.Random(hashlib.sha256(seed.encode()).digest())
        pick = lambda n, a="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789": "".join(r.choice(a) for _ in range(n))
        self.db_user, self.db_pass = "svc_portal", pick(14)
        self.admin_user, self.admin_pass = "sysadmin", pick(12)
        self.aws_id, self.aws_key = "AKIA" + pick(16, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"), pick(40)
        self.api_key = pick(32, "0123456789abcdef")
        self.pairs = {(self.db_user, self.db_pass): "database service account",
                      (self.admin_user, self.admin_pass): "administrator account"}


def build(cfg, bait):
    d, si = cfg["deception"], cfg["deception"]["system_info"]
    host, now, rnd = si["hostname"], time.time(), random.Random(d["seed"])
    fs = VFS()
    users = [c["username"] for c in cfg["services"]["ssh"].get("credentials", [])] + d["users"] + [bait.admin_user]
    users = [u for u in dict.fromkeys(users) if u and u != "root" and u.replace("-", "").replace("_", "").isalnum()]
    fs.users = {"root": 0, **{u: 1000 + i for i, u in enumerate(users)}}
    old = lambda: now - rnd.uniform(20, 400) * 86400

    def put(path, text, mode=0o644, owner="root", age=None):
        fs.put(path, text.encode() if isinstance(text, str) else text, mode, owner, now - age if age is not None else old())

    for p in "bin boot dev etc home lib lib64 media mnt opt proc root run sbin srv sys tmp usr var usr/bin usr/sbin usr/local/bin usr/share " \
             "usr/lib var/log var/www/html var/tmp var/lib var/lib/redis var/lib/mysql srv/ftp var/spool/cron/crontabs var/backups etc/ssh etc/cron.d etc/init.d etc/systemd/system dev/shm".split():
        fs.mkdirs("/" + p, mtime=old())
    fs.mkdirs("/root/.ssh", 0o700)
    fs.get("/root").mode = 0o700
    for p in ("/tmp", "/var/tmp", "/dev/shm"):
        fs.get(p).mode = 0o1777
    exe = lambda n: b"\x7fELF\x02\x01\x01" + b"\0" * 9 + n.encode().ljust(48, b"\0") + bytes(rnd.getrandbits(8) for _ in range(rnd.randint(200, 900)))
    for b in "bash sh ls cat cp mv rm mkdir echo chmod chown ps kill uname date grep sed tar gzip login mount ping su busybox".split():
        put("/bin/" + b, exe(b), 0o755)
    for b in "wget curl python3 perl vim nano ssh scp sudo crontab find awk nc top free id whoami w who last passwd apt git tail head env base64 openssl mysql".split():
        put("/usr/bin/" + b, exe(b), 0o755)

    sysu = "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsys:x:3:3:sys:/dev:/usr/sbin/nologin\n" \
           "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\nsshd:x:110:65534::/run/sshd:/usr/sbin/nologin\nmysql:x:112:117:MySQL Server,,,:/nonexistent:/bin/false\n"
    put("/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n" + sysu + "".join(f"{u}:x:{i}:{i}:{u}:/home/{u}:/bin/bash\n" for u, i in fs.users.items() if i))
    salt = lambda n: "".join(rnd.choice("./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz") for _ in range(n))
    put("/etc/shadow", "".join(f"{u}:$6${salt(8)}${salt(86)}:19700:0:99999:7:::\n" for u in fs.users) + "daemon:*:19700:0:99999:7:::\nwww-data:*:19700:0:99999:7:::\n", 0o640)
    put("/etc/group", "root:x:0:\nsudo:x:27:%s\nwww-data:x:33:\n" % bait.admin_user + "".join(f"{u}:x:{i}:\n" for u, i in fs.users.items() if i))
    put("/etc/hostname", host + "\n")
    put("/etc/hosts", f"127.0.0.1 localhost\n127.0.1.1 {host}\n{si['ip']} {host}.corp.local {host}\n10.20.4.21 db-prod-01.corp.local db-prod-01\n10.20.4.30 backup01.corp.local backup01\n")
    ver = si["os"]
    put("/etc/os-release", f'PRETTY_NAME="{ver}"\nNAME="{ver.split()[0]}"\nVERSION_ID="{".".join(ver.split()[1].split(".")[:2]) if len(ver.split()) > 1 else ""}"\nID={ver.split()[0].lower()}\n')
    put("/etc/issue", ver + " \\n \\l\n\n")
    put("/etc/resolv.conf", "nameserver 10.20.0.2\nsearch corp.local\n")
    put("/etc/crontab", "SHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n30 2\t* * *\troot\t/opt/backup/backup.sh\n")
    put("/etc/ssh/sshd_config", "Port 22\nPermitRootLogin yes\nPasswordAuthentication yes\nSubsystem sftp /usr/lib/openssh/sftp-server\n")
    put("/etc/fstab", "UUID=6f1c2a7e-90b1-4c39-8d5e-2f8f1a0b7c11 / ext4 errors=remount-ro 0 1\n")
    put("/proc/version", f"Linux version {si['kernel']} (buildd@lcy02-amd64-080) (gcc 11.4.0) #115-Ubuntu SMP\n", 0o444)
    model = "ARMv7 Processor rev 5 (v7l)" if si["arch"].startswith("arm") else "Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz"
    put("/proc/cpuinfo", "\n".join(f"processor\t: {i}\nvendor_id\t: GenuineIntel\nmodel name\t: {model}\ncpu MHz\t\t: 2494.140\ncache size\t: 28160 KB\n" for i in range(4)), 0o444)
    put("/proc/meminfo", "MemTotal:        8145532 kB\nMemFree:         1203948 kB\nMemAvailable:    5102216 kB\nBuffers:          214332 kB\nCached:          3560180 kB\nSwapTotal:       2097148 kB\nSwapFree:        2097148 kB\n", 0o444)
    put("/proc/uptime", "3628801.22 14012342.10\n", 0o444)
    put("/proc/mounts", "/dev/sda1 / ext4 rw,relatime 0 0\nproc /proc proc rw 0 0\ntmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n", 0o444)
    fs.put("/dev/null", b"", 0o666, "root", now)
    day = lambda n: time.strftime("%b %e %H:%M:%S", time.localtime(now - n))
    put("/var/log/auth.log", "".join(f"{day(9000 - i * 700)} {host} sshd[{2200 + i * 13}]: Accepted publickey for {u} from 10.20.4.{40 + i} port {50112 + i * 7} ssh2\n" for i, u in enumerate((users or ['root']) * 3)), 0o640, age=600)
    put("/var/log/syslog", "".join(f"{day(8000 - i * 900)} {host} CRON[{3100 + i * 9}]: (root) CMD (cd / && run-parts --report /etc/cron.hourly)\n" for i in range(8)), 0o640, age=300)
    put("/var/www/html/index.html", f"<html><head><title>{cfg['services']['http']['site_title']}</title></head><body></body></html>\n", owner="www-data")
    put("/root/.bashrc", "export PS1='\\u@\\h:\\w\\$ '\n")
    for u in users:
        fs.mkdirs("/home/" + u, 0o750, u, old())
        put(f"/home/{u}/.bashrc", "# ~/.bashrc\n", owner=u)
        put(f"/home/{u}/.profile", "# ~/.profile\n", owner=u)
    if d["breadcrumbs"]:
        b = bait
        fs.bait_paths = {
            "/var/www/html/wp-config.php": f"<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', '{b.db_user}');\ndefine('DB_PASSWORD', '{b.db_pass}');\ndefine('DB_HOST', '127.0.0.1');\n$table_prefix = 'wp_';\n",
            "/var/www/html/.env": f"APP_ENV=production\nDB_HOST=127.0.0.1\nDB_USERNAME={b.db_user}\nDB_PASSWORD={b.db_pass}\nAPI_KEY={b.api_key}\n",
            "/root/.aws/credentials": f"[default]\naws_access_key_id = {b.aws_id}\naws_secret_access_key = {b.aws_key}\nregion = us-east-1\n",
            "/opt/backup/backup.sh": f"#!/bin/bash\n# nightly dump to backup01\nmysqldump -h 127.0.0.1 -u {b.db_user} -p'{b.db_pass}' --all-databases | gzip > /var/backups/db-$(date +%F).sql.gz\n",
            "/root/notes.txt": f"jump account for the new admins until AD is sorted\n  {b.admin_user} / {b.admin_pass}\n",
        }
        for p, t in fs.bait_paths.items():
            put(p, t, 0o600 if p.startswith("/root") else 0o755 if p.endswith(".sh") else 0o644, "www-data" if "/www/" in p else "root")
        put("/root/.bash_history", f"systemctl status mysql\nmysql -u {b.db_user} -p\ncat /root/notes.txt\nvim /opt/backup/backup.sh\naws s3 ls\ndf -h\n", 0o600)
    for f in d["files"]:
        put(f["path"], f["content"], int(f["mode"], 8), f["owner"])
    return fs


class VFS:
    def __init__(self):
        self.root = Node("d", 0o755, mtime=time.time())
        self.bytes, self.nodes, self.users, self.bait_paths = 0, 1, {"root": 0}, {}
        self.lock = threading.RLock()

    @staticmethod
    def norm(path, cwd="/"):
        p = posixpath.normpath(posixpath.join(cwd, path or "."))
        return "/" + p.lstrip("/")

    def get(self, path):
        n = self.root
        for part in [x for x in path.split("/") if x]:
            if n.type != "d":
                raise FSError("Not a directory")
            n = n.kids.get(part)
            if n is None:
                raise FSError("No such file or directory")
        return n

    def exists(self, path):
        try:
            return self.get(path)
        except FSError:
            return None

    def _parent(self, path):
        head, name = posixpath.split(path)
        if not name:
            raise FSError("File exists")
        if len(name) > 255 or len(path) > 4096 or path.count("/") > 64:
            raise FSError("File name too long")
        p = self.get(head)
        if p.type != "d":
            raise FSError("Not a directory")
        return p, name

    def _add(self, parent, name, node):
        if self.nodes >= MAX_NODES:
            raise FSError("No space left on device")
        parent.kids[name] = node
        self.nodes += 1

    def mkdirs(self, path, mode=0o755, owner="root", mtime=None):
        if len(path) > 4096 or path.count("/") > 64:      # also keeps walk() well inside the recursion limit
            raise FSError("File name too long")
        n = self.root
        for part in [x for x in path.split("/") if x]:
            if part not in n.kids:
                self._add(n, part, Node("d", mode, owner, mtime or time.time()))
            n = n.kids[part]
            if n.type != "d":
                raise FSError("Not a directory")

    def put(self, path, data, mode, owner, mtime):
        self.mkdirs(posixpath.dirname(path), mtime=mtime)
        self.write(path, data, owner)
        n = self.get(path)
        n.mode, n.mtime = mode, mtime

    def mkdir(self, path, owner="root"):
        with self.lock:
            p, name = self._parent(path)
            if name in p.kids:
                raise FSError("File exists")
            self._add(p, name, Node("d", 0o755, owner, time.time()))

    def read(self, path):
        n = self.get(path)
        if n.type == "d":
            raise FSError("Is a directory")
        return n.data

    def write(self, path, data, owner="root", append=False):
        with self.lock:
            p, name = self._parent(path)
            n = p.kids.get(name)
            if n and n.type == "d":
                raise FSError("Is a directory")
            if n and path == "/dev/null":
                return
            data = (n.data if n and append else b"") + data
            grow = len(data) - (len(n.data) if n else 0)
            if self.bytes + grow > MAX_BYTES:
                raise FSError("No space left on device")
            if not n:
                n = Node("f", 0o644, owner)
                self._add(p, name, n)
            self.bytes += grow
            n.data, n.mtime = data, time.time()

    def remove(self, path, recursive=False):
        with self.lock:
            p, name = self._parent(path)
            n = p.kids.get(name)
            if n is None:
                raise FSError("No such file or directory")
            if n.type == "d" and n.kids and not recursive:
                raise FSError("Directory not empty")
            for _, k in list(self.walk(path)):
                self.nodes -= 1
                self.bytes -= len(k.data)
            del p.kids[name]

    def move(self, src, dst):
        with self.lock:
            sp, sn = self._parent(src)
            if sn not in sp.kids:
                raise FSError("No such file or directory")
            d = self.exists(dst)
            if d and d.type == "d":
                dst = posixpath.join(dst, sn)
            if (dst + "/").startswith(src + "/"):
                if dst == src:
                    return
                raise FSError("Invalid argument")
            dp, dn = self._parent(dst)
            if dn in dp.kids:
                self.remove(dst, True)
            dp.kids[dn] = sp.kids.pop(sn)

    def walk(self, path):
        n = self.get(path)
        yield path, n
        if n.type == "d":
            for k in sorted(n.kids):
                yield from self.walk(posixpath.join(path, k))

    def uid(self, owner):
        return self.users.get(owner, 33 if owner == "www-data" else 1000)


class VFSStore:
    """Hands each source its own filesystem and forgets it after persist_minutes."""

    def __init__(self, cfg):
        self.cfg, self.lock, self.items = cfg, threading.Lock(), {}

    def get(self, ip):
        with self.lock:
            ttl = self.cfg.data["deception"]["persist_minutes"] * 60
            now = time.time()
            for k in [k for k, (_, t) in self.items.items() if now - t > ttl]:
                del self.items[k]
            fs = self.items.get(ip, (None,))[0]
            if fs is None:
                snap = self.cfg.snapshot()
                fs = build(snap, Bait(snap["deception"]["seed"]))
                while self.items and (len(self.items) >= 200 or sum(f.bytes for f, _ in self.items.values()) > MAX_TOTAL):
                    del self.items[min(self.items, key=lambda k: self.items[k][1])]
            self.items[ip] = (fs, now)
            return fs

    def clear(self):
        with self.lock:
            self.items.clear()
