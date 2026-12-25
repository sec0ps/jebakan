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
Android Debug Bridge: an exposed TV box. Shell, push, pull and app installs, on an Android
filesystem of its own. Botnets reach for this port because it needs no login.
"""

import copy
import posixpath
import re
import struct
import time

from core.shell import Exit, LineEditor, Shell
from core.vfs import VFS, FSError
from services.base_service import BaseService

CNXN, AUTH, OPEN, OKAY, CLSE, WRTE = (struct.unpack("<I", x)[0] for x in (b"CNXN", b"AUTH", b"OPEN", b"OKAY", b"CLSE", b"WRTE"))
MAX_DATA = 1 << 20


class AndroidShell(Shell):
    """The shared fake shell with Android's prompt, users and tools."""
    PROPS = {}

    def __init__(self, sess, fs, cfg, props, level):
        super().__init__(sess, fs, cfg, "shell", level, cwd="/")
        self.props, self.home = props, "/"
        self.env = {"HOME": "/", "USER": "shell", "LOGNAME": "shell", "SHELL": "/system/bin/sh", "PWD": "/", "TERM": "xterm", "HOSTNAME": props["ro.product.device"],
                    "PATH": "/sbin:/system/sbin:/system/bin:/system/xbin:/vendor/bin", "ANDROID_DATA": "/data", "ANDROID_ROOT": "/system", "EXTERNAL_STORAGE": "/sdcard"}

    def prompt(self):
        if self.pending:
            return ""
        return "> " if self.more else f"{self.props['ro.product.device']}:{self.cwd} {'#' if self.user == 'root' else '$'} "

    ANDROID = ("getprop", "setprop", "pm", "am", "settings", "dumpsys", "input", "svc", "logcat", "wm", "monkey", "screencap", "reboot", "su", "stop", "start")

    def command(self, a, stdin=""):
        base = posixpath.basename(a[0])
        if base in self.ANDROID and ("/" not in a[0] or self.fs.exists(self.path(a[0]))):
            if self.level != "high" and base not in ("getprop", "dumpsys", "settings", "wm"):
                self.code = 1
                return "Permission denied\n"
            return getattr(self, "a_" + base, lambda *_: "")(a[1:], stdin) or ""
        out = super().command(a, stdin)
        if out.startswith("bash: "):
            out = "/system/bin/sh: " + out[6:].replace(": command not found", ": not found")
        return out

    def do_id(self, args, _):
        if self.user == "root":
            return "uid=0(root) gid=0(root) groups=0(root) context=u:r:su:s0\n"
        return "uid=2000(shell) gid=2000(shell) groups=2000(shell),1004(input),1007(log),1011(adb),1015(sdcard_rw),1028(sdcard_r),3003(inet) context=u:r:shell:s0\n"

    def do_uname(self, args, _):
        o, si = self.opts(args)[0], self.si
        ver = "#1 SMP PREEMPT Tue Aug 14 17:32:11 CST 2018"
        if "a" in o:
            return f"Linux localhost {si['kernel']} {ver} {si['arch']}\n"
        v = {"s": "Linux", "n": "localhost", "r": si["kernel"], "v": ver, "m": si["arch"]}
        return " ".join(v[k] for k in "snrvm" if k in (o or "s")) + "\n"

    def a_getprop(self, args, _):
        if args:
            return self.props.get(args[0], args[1] if len(args) > 1 else "") + "\n"
        return "".join(f"[{k}]: [{v}]\n" for k, v in sorted(self.props.items()))

    def a_setprop(self, args, _):
        if len(args) == 2 and len(self.props) < 300:
            self.props[args[0][:100]] = args[1][:200]

    def a_su(self, args, _):
        args = [x for x in args if x not in ("0", "root", "-", "--login")]
        if self.user != "root":
            self.sess.log("privilege_escalation", kind="attack", command="su")
        if args[:1] == ["-c"] or args:
            was, self.user = self.user, "root"
            try:
                return self.script(" ".join(args[1:] if args[0] == "-c" else args))
            finally:
                self.user = was
        self.user = "root"

    def a_pm(self, args, _):
        pk = {"com.android.settings": "/system/priv-app/Settings/Settings.apk", "com.android.vending": "/system/priv-app/Phonesky/Phonesky.apk", "com.google.android.youtube.tv": "/data/app/com.google.android.youtube.tv-1/base.apk",
              "com.netflix.mediaclient": "/data/app/com.netflix.mediaclient-1/base.apk", "org.xbmc.kodi": "/data/app/org.xbmc.kodi-1/base.apk", "com.android.shell": "/system/priv-app/Shell/Shell.apk"}
        pk.update({k: f"/data/app/{k}-1/base.apk" for k in getattr(self.fs, "apps", ())})
        if args[:2] == ["list", "packages"]:
            want = next((x for x in args[2:] if not x.startswith("-")), "")
            return "".join(f"package:{v + '=' if '-f' in args else ''}{k}\n" for k, v in pk.items() if want in k)
        if args[:1] == ["path"] and len(args) > 1:
            self.code = int(args[1] not in pk)
            return f"package:{pk[args[1]]}\n" if args[1] in pk else ""
        if args[:1] == ["install"]:
            f = next((x for x in args[1:] if not x.startswith("-")), "")
            n = self.fs.exists(self.path(f)) if f else None
            self.sess.log("android_app_install", kind="attack", file=f)
            if n is None or n.type == "d":
                return f"Error: failed to open file: {f}\n" if f else "Error: no package specified\n"
            apps = self.fs.apps = getattr(self.fs, "apps", [])
            name = re.sub(r"\.apk$", "", posixpath.basename(f))[:80]
            if len(apps) < 50 and name not in apps:
                apps.append(name)
            return f"\tpkg: {f}\nSuccess\n"
        if args[:1] in (["uninstall"], ["disable"], ["disable-user"], ["clear"], ["hide"]):
            self.sess.log("android_app_change", kind="attack", command="pm " + " ".join(args))
            return "Success\n"
        return "usage: pm path [--user USER_ID] PACKAGE\n       pm list packages [-f] [FILTER]\n       pm install [-lrtsfd] [PATH]\n       pm uninstall [-k] PACKAGE\n"

    def a_am(self, args, _):
        if args[:1] in (["start"], ["startservice"], ["broadcast"], ["start-foreground-service"]):
            self.sess.log("android_intent", kind="attack", command="am " + " ".join(args))
            what = next((args[i + 1] for i, x in enumerate(args[:-1]) if x == "-n"), None)
            url = next((args[i + 1] for i, x in enumerate(args[:-1]) if x == "-d"), None)
            intent = " ".join(filter(None, [f"cmp={what}" if what else "act=android.intent.action.VIEW", f"dat={url}" if url else ""]))
            return {"start": f"Starting: Intent {{ {intent} }}\n", "broadcast": f"Broadcasting: Intent {{ {intent} }}\nBroadcast completed: result=0\n"}.get(args[0], f"Starting service: Intent {{ {intent} }}\n")

    def a_settings(self, args, _):
        return {"adb_enabled": "1\n", "android_id": "9f3c1b7a40de5528\n", "install_non_market_apps": "1\n"}.get(args[2] if len(args) > 2 else "", "null\n") if args[:1] == ["get"] else ""

    def a_wm(self, args, _):
        return {"size": "Physical size: 1920x1080\n", "density": "Physical density: 320\n"}.get(args[0] if args else "", "")

    def a_dumpsys(self, args, _):
        return {"battery": "Current Battery Service state:\n  AC powered: true\n  USB powered: false\n  status: 2\n  health: 2\n  present: false\n  level: 100\n"}.get(args[0] if args else "", "")

    def a_reboot(self, args, _):
        self.sess.log("android_reboot", kind="attack")
        raise Exit(0)


class ADBService(BaseService):
    name = "adb"

    def __init__(self, *a):
        super().__init__(*a)
        self.trees = {}
        ver, dev = self.sc["android_version"], self.sc["device"]
        sdk = {"5": "22", "6": "23", "7": "25", "8": "27", "9": "28", "10": "29", "11": "30"}.get(ver.split(".")[0], "25")
        self.props = {"ro.product.name": dev, "ro.product.model": self.sc["model"], "ro.product.device": dev, "ro.product.brand": "Android", "ro.product.manufacturer": "rockchip", "ro.product.board": "rk30sdk",
                      "ro.product.cpu.abi": "armeabi-v7a", "ro.product.cpu.abilist": "armeabi-v7a,armeabi", "ro.build.version.release": ver, "ro.build.version.sdk": sdk, "ro.build.id": "NHG47K", "ro.build.type": "userdebug",
                      "ro.build.tags": "test-keys", "ro.build.fingerprint": f"Android/{dev}/{dev}:{ver}/NHG47K/08141732:userdebug/test-keys", "ro.hardware": "rk30board", "ro.debuggable": "1", "ro.secure": "0", "ro.adb.secure": "0",
                      "service.adb.tcp.port": "5555", "persist.sys.timezone": "America/Chicago", "ro.serialno": "S" + self.bait.api_key[:11].upper(), "dhcp.eth0.ipaddress": self.config["deception"]["system_info"]["ip"], "sys.boot_completed": "1"}
        self.persona = copy.deepcopy(self.config)
        self.persona["deception"]["system_info"].update(os="Android " + ver, kernel="3.10.104", arch="armv7l", hostname=dev)

    def tree(self, ip):
        with self.lock:
            if ip not in self.trees:
                while len(self.trees) >= 200:
                    self.trees.pop(next(iter(self.trees)))
                self.trees[ip] = self.build()
            return self.trees[ip]

    def build(self):
        fs, old = VFS(), time.time() - 380 * 86400
        fs.users = {"root": 0, "shell": 2000}
        for d in "acct cache config data/app data/local/tmp data/data dev/block mnt/media_rw oem proc sbin sdcard/Download sdcard/Movies sdcard/DCIM storage/emulated/0 sys system/app system/priv-app system/xbin system/etc system/lib tmp vendor/bin".split():
            fs.mkdirs("/" + d, mtime=old)
        fs.get("/data/local/tmp").mode, fs.get("/data/local/tmp").owner = 0o771, "shell"
        exe = lambda n: b"\x7fELF\x01\x01\x01" + bytes(9) + n.encode().ljust(400, b"\0")
        for b in "sh toybox toolbox ls cat cp mv rm mkdir chmod ps kill mount getprop setprop pm am settings dumpsys input svc logcat wm screencap monkey reboot ping id uname date grep df top nohup".split():
            fs.put("/system/bin/" + b, exe(b), 0o755, "root", old)
        for b in ("su", "busybox", "wget", "curl", "nc"):
            fs.put("/system/xbin/" + b, exe(b), 0o755, "root", old)
        fs.put("/system/build.prop", "".join(f"{k}={v}\n" for k, v in self.props.items() if k.startswith("ro.")).encode(), 0o644, "root", old)
        fs.put("/system/etc/hosts", b"127.0.0.1       localhost\n::1             ip6-localhost\n", 0o644, "root", old)
        fs.put("/proc/version", b"Linux version 3.10.104 (server@builder) (gcc version 4.8 (GCC) ) #1 SMP PREEMPT Tue Aug 14 17:32:11 CST 2018\n", 0o444, "root", old)
        fs.put("/proc/cpuinfo", "".join(f"processor\t: {i}\nmodel name\t: ARMv7 Processor rev 4 (v7l)\nBogoMIPS\t: 48.00\nFeatures\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4 idiva idivt\n\n" for i in range(4)).encode() + b"Hardware\t: Rockchip RK3229\n", 0o444, "root", old)
        fs.put("/proc/meminfo", b"MemTotal:        2045932 kB\nMemFree:          412880 kB\nMemAvailable:    1108332 kB\n", 0o444, "root", old)
        fs.put("/proc/mounts", b"/dev/block/mmcblk0p11 /system ext4 rw,seclabel,relatime 0 0\n/dev/block/mmcblk0p15 /data ext4 rw,seclabel,nosuid,nodev,noatime 0 0\n", 0o444, "root", old)
        fs.put("/dev/null", b"", 0o666, "root", old)
        fs.put("/sdcard/Download/wifi.txt", b"living room box\nssid HomeNet-5G\n", 0o660, "root", old)
        return fs

    def handle(self, sock, sess):
        Conn(self, sock, sess).run()


class Conn:
    def __init__(self, svc, sock, sess):
        self.svc, self.sock, self.sess = svc, sock, sess
        self.fs, self.streams, self.next, self.maxdata, self.props = svc.tree(sess.ip), {}, 0, 4096, dict(svc.props)
        self.user, self.restart = getattr(self.fs, "adbd", "shell"), False

    def send(self, cmd, a0, a1, data=b""):
        self.sock.sendall(struct.pack("<6I", cmd, a0, a1, len(data), sum(data) & 0xffffffff, cmd ^ 0xffffffff) + data)

    def run(self):
        while True:
            h = self.svc.recvn(self.sock, 24)
            cmd, a0, a1, n, _, magic = struct.unpack("<6I", h)
            if magic != cmd ^ 0xffffffff or n > MAX_DATA:
                self.sess.log("adb_malformed", raw=h.hex())
                return
            data = self.svc.recvn(self.sock, n) if n else b""
            if cmd == CNXN:
                self.maxdata = max(4096, min(a1, 1 << 18))
                self.sess.log("adb_connect", banner=data[:500].decode("latin1").rstrip("\0"), version=hex(a0))
                p = self.props
                self.send(CNXN, 0x01000000, self.maxdata, f"device::ro.product.name={p['ro.product.name']};ro.product.model={p['ro.product.model']};ro.product.device={p['ro.product.device']};".encode())
            elif cmd == OPEN:
                self.open(a0, data.rstrip(b"\0").decode("utf-8", "replace"))
            elif cmd in (WRTE, OKAY, CLSE):
                s = self.streams.get(a1)
                if s is None:
                    if cmd != CLSE:
                        self.send(CLSE, 0, a0)
                elif cmd == WRTE:
                    self.send(OKAY, s.id, s.peer)
                    s.feed(data)
                elif cmd == OKAY:
                    s.ready = True
                    s.pump()
                else:
                    s.gone()
            if self.restart and not self.streams:
                time.sleep(0.3)
                return

    def open(self, peer, what):
        kind, _, arg = what.partition(":")
        if self.svc.level == "low" or len(self.streams) >= 64:
            self.sess.command(what[:4000], "adb_open")
            return self.send(CLSE, 0, peer)
        self.next += 1
        if kind in ("shell", "exec"):
            s = ShellStream(self, self.next, peer, arg, kind == "exec")
        elif kind == "sync":
            s = SyncStream(self, self.next, peer)
        elif kind in ("root", "unroot", "remount", "tcpip", "usb", "reboot", "disable-verity"):
            self.sess.command("adb " + what[:200])
            s = Stream(self, self.next, peer)
            if kind in ("root", "unroot"):
                self.fs.adbd = "root" if kind == "root" else "shell"
                self.restart = True                # adbd really does restart, and clients wait for the drop
            s.write({"root": b"restarting adbd as root\n", "unroot": b"restarting adbd as non root\n", "remount": b"remount succeeded\n", "tcpip": f"restarting in TCP mode port: {arg}\n".encode()[:80]}.get(kind, b""))
            s.close()
        else:                                      # forwards to other hosts and ports are refused, never made
            self.sess.command(what[:4000], "adb_open")
            return self.send(CLSE, 0, peer)

    def shell(self):
        sh = AndroidShell(self.sess, self.fs, self.svc.persona, self.props, self.svc.level)
        sh.user = self.user
        return sh


class Stream:
    """One logical stream. ADB allows a single unacknowledged write per stream, so output is queued."""

    def __init__(self, conn, id, peer):
        self.c, self.id, self.peer, self.out, self.ready, self.closing = conn, id, peer, b"", True, False
        conn.streams[id] = self
        conn.send(OKAY, id, peer)

    def write(self, data):
        self.out += data
        self.pump()

    def pump(self):
        if self.ready and self.out:
            d, self.out, self.ready = self.out[:self.c.maxdata], self.out[self.c.maxdata:], False
            self.c.send(WRTE, self.id, self.peer, d)
        elif self.closing and not self.out and self.c.streams.pop(self.id, None):
            self.c.send(CLSE, self.id, self.peer)

    def close(self):
        self.closing = True
        self.pump()

    def feed(self, data):
        pass

    def gone(self):
        self.c.streams.pop(self.id, None)


class ShellStream(Stream):
    def __init__(self, conn, id, peer, cmd, raw):
        super().__init__(conn, id, peer)
        self.sh, self.ed, self.raw = conn.shell(), None, raw
        if cmd.strip():
            self.c.sess.command(cmd)
            try:
                out = self.sh.batch(cmd)
            except Exit:
                out = ""
            self.write((out if raw else out.replace("\n", "\r\n")).encode("latin1", "replace"))
            self.close()
        else:
            self.ed = LineEditor(self.sh, self.write)
            self.ed.out(self.sh.prompt())

    def feed(self, data):
        if self.ed:
            try:
                self.ed.feed(data)
            except Exit:
                self.close()

    def gone(self):
        super().gone()
        if self.ed:
            self.ed.rec.close()


class SyncStream(Stream):
    """adb push and adb pull."""

    def __init__(self, conn, id, peer):
        super().__init__(conn, id, peer)
        self.inp, self.target, self.data = b"", None, bytearray()

    def fail(self, text):
        self.write(b"FAIL" + struct.pack("<I", len(text)) + text.encode())

    def feed(self, data):
        self.inp += data
        while len(self.inp) >= 8:
            cmd, n = self.inp[:4], struct.unpack_from("<I", self.inp, 4)[0]
            body = 0 if cmd in (b"DONE", b"QUIT") else n
            if body > MAX_DATA:
                raise EOFError("oversized sync request")
            if len(self.inp) < 8 + body:
                return
            d, self.inp = self.inp[8:8 + body], self.inp[8 + body:]
            self.request(cmd, n, d)

    def request(self, cmd, n, d):
        fs, sess, limit = self.c.fs, self.c.sess, self.c.svc.config["storage"]["max_capture_mb"] << 20
        if cmd == b"DATA":
            if self.target is not None and len(self.data) + len(d) <= limit:
                self.data += d
            return
        if cmd == b"DONE":
            if self.target is None:
                return
            (path, mode), data = self.target, bytes(self.data)
            self.target, self.data = None, bytearray()
            sess.command(f"adb push {path}")
            sess.hub.capture(sess, data, path, "adb push")
            if self.c.svc.level != "high":
                return self.fail("couldn't create file: Read-only file system")
            try:
                fs.put(path, data, mode & 0o777, self.c.user, n if 0 < n < 1 << 32 else time.time())
            except FSError as e:
                return self.fail(f"couldn't create file: {e}")
            return self.write(b"OKAY" + bytes(4))
        if cmd == b"QUIT":
            return self.close()
        text = d.decode("utf-8", "replace")
        if cmd == b"SEND":
            path, _, mode = text.rpartition(",")
            self.target, self.data = (fs.norm(path or text), int(mode) if mode.isdigit() else 0o644), bytearray()
            return
        node = fs.exists(fs.norm(text))
        info = lambda x: struct.pack("<III", (0o40000 if x.type == "d" else 0o100000) | x.mode, x.size, int(x.mtime))
        if cmd == b"STAT":
            self.write(b"STAT" + (info(node) if node else bytes(12)))
        elif cmd == b"LIST":
            sess.command(f"adb ls {text}")
            for k, v in sorted(node.kids.items()) if node and node.type == "d" else ():
                name = k.encode()
                self.write(b"DENT" + info(v) + struct.pack("<I", len(name)) + name)
            self.write(b"DONE" + bytes(16))
        elif cmd == b"RECV":
            sess.command(f"adb pull {text}")
            if node is None or node.type == "d":
                return self.fail("No such file or directory" if node is None else "read failed: Is a directory")
            for i in range(0, len(node.data), 65536):
                p = node.data[i:i + 65536]
                self.write(b"DATA" + struct.pack("<I", len(p)) + p)
            self.write(b"DONE" + bytes(4))
        else:
            self.fail("unknown command")
