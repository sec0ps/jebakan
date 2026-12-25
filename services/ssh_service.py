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
SSH: password and key capture, interactive shell, exec, SFTP and tunnel attempts.
"""

import logging
import os
import socket
import threading
import time

import paramiko

from core.shell import Exit, LineEditor
from core.vfs import FSError
from services.base_service import BaseService

logging.getLogger("paramiko").setLevel(logging.CRITICAL)      # scanners make it very noisy


class SSHService(BaseService):
    name = "ssh"

    def __init__(self, *a):
        super().__init__(*a)
        d = os.path.join(os.path.dirname(self.hub.db_path), "keys")
        os.makedirs(d, mode=0o700, exist_ok=True)
        self.keys = [self._key(os.path.join(d, "ssh_rsa"), lambda: paramiko.RSAKey.generate(3072), paramiko.RSAKey),
                     self._key(os.path.join(d, "ssh_ecdsa"), paramiko.ECDSAKey.generate, paramiko.ECDSAKey)]

    @staticmethod
    def _key(path, make, cls):
        if not os.path.exists(path):
            make().write_private_key_file(path)
            os.chmod(path, 0o600)
        return cls(filename=path)

    def handle(self, sock, sess):
        t = paramiko.Transport(sock)
        t.local_version = self.sc["banner"]
        for k in self.keys:
            t.add_server_key(k)
        t.set_subsystem_handler("sftp", SFTP, FakeSFTP, service=self, sess=sess)
        srv = Server(self, sess)
        try:
            try:
                t.start_server(server=srv)
            except (paramiko.SSHException, EOFError):
                sess.log("ssh_negotiation_failed", client=t.remote_version)
                return
            sess.log("ssh_client", client=t.remote_version, cipher=t.remote_cipher, mac=t.remote_mac)
            idle, chans = time.time(), []
            while t.is_active() and self.running:
                chans = [c for c in chans + [t.accept(1)] if c and not c.closed]     # paramiko closes channels nobody references
                if srv.busy:
                    idle = time.time()
                elif time.time() - idle > (self.timeout if srv.authed else 60):
                    break
        finally:
            t.close()

    def run_shell(self, chan, srv):
        sh = self.shell(srv.sess, srv.sess.username)
        ed = LineEditor(sh, chan.sendall, echo=srv.pty)
        try:
            chan.settimeout(self.timeout)
            si = self.config["deception"]["system_info"]
            last = time.strftime("%a %b %e %H:%M:%S %Y", time.localtime(time.time() - 93211))
            ed.out(f"Welcome to {si['os']} (GNU/Linux {si['kernel']} {si['arch']})\n\nLast login: {last} from 10.20.4.41\n" + sh.prompt())
            while True:
                d = chan.recv(4096)
                if not d:
                    break
                ed.feed(d)
        except Exit:
            ed.out("logout\n")
            chan.send_exit_status(0)
        except (OSError, EOFError):
            pass
        finally:
            srv.done(chan)

    # commands that read what the client pipes in
    READS = ("cat >", "cat>", "tee ", "sh -s", "bash -s", "base64 -d", "dd of", "scp -t")

    def run_exec(self, chan, srv, cmd):
        sh, sess = self.shell(srv.sess, srv.sess.username), srv.sess
        try:
            sess.command(cmd)
            sh.history.append(cmd)
            stdin = b""
            if any(x in cmd for x in self.READS) or cmd.strip() in ("sh", "bash", "cat"):
                chan.settimeout(3)
                try:
                    while len(stdin) < self.config["storage"]["max_capture_mb"] * 1048576:
                        d = chan.recv(65536)
                        if not d:
                            break
                        stdin += d
                except socket.timeout:
                    pass
                self.hub.capture(sess, stdin, "stdin", "ssh exec")
            chan.settimeout(self.timeout)
            out = sh._line(cmd, stdin.decode("latin1")) if stdin else sh.script(cmd)
            if sh.pending:
                out, sh.code = "sudo: a terminal is required to read the password\n", 1
            chan.sendall(out.encode("latin1", "replace"))
            chan.send_exit_status(sh.code)
        except Exit:
            chan.send_exit_status(0)
        except (OSError, EOFError):
            pass
        finally:
            srv.done(chan)


class Server(paramiko.ServerInterface):
    def __init__(self, service, sess):
        self.s, self.sess = service, sess
        self.pty, self.authed, self.busy = False, False, 0

    def done(self, chan):
        self.busy -= 1
        chan.close()

    def get_allowed_auths(self, username):
        return "publickey,password,keyboard-interactive"

    def check_auth_password(self, username, password):
        ok = self.s.login(self.sess, username, password)
        self.authed = self.authed or ok
        if not ok and self.sess.tries >= self.s.sc["auth_attempts"] * 2:
            raise EOFError
        return paramiko.AUTH_SUCCESSFUL if ok else paramiko.AUTH_FAILED

    def check_auth_interactive(self, username, submethods):
        self.kbd_user = username
        return paramiko.InteractiveQuery("", "", ("Password: ", False))

    def check_auth_interactive_response(self, responses):
        ok = self.check_auth_password(self.kbd_user, responses[0] if responses else "")
        return ok

    def check_auth_publickey(self, username, key):
        self.sess.log("publickey_offered", kind="auth", username=username, type=key.get_name(),
                      fingerprint=getattr(key, "fingerprint", None), key=key.get_base64())
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_SUCCEEDED if kind == "session" and self.busy < 10 else paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_channel_direct_tcpip_request(self, chanid, origin, destination):
        self.sess.log("tunnel_attempt", kind="attack", destination=f"{destination[0]}:{destination[1]}")
        return paramiko.OPEN_FAILED_CONNECT_FAILED

    def check_port_forward_request(self, address, port):
        self.sess.log("reverse_tunnel_attempt", kind="attack", bind=f"{address}:{port}")
        return False

    def check_channel_pty_request(self, *a):
        self.pty = True
        return True

    def check_channel_window_change_request(self, *a):
        return True

    def check_channel_env_request(self, channel, name, value):
        self.sess.log("ssh_env", name=name.decode("latin1"), value=value.decode("latin1")[:500])
        return True

    def _go(self, fn, *a):
        self.busy += 1
        # paramiko confirms the request after this returns; start slightly later so the reply always goes first
        threading.Timer(0.05, fn, a).start()
        return True

    def check_channel_shell_request(self, channel):
        return self._go(self.s.run_shell, channel, self)

    def check_channel_exec_request(self, channel, command):
        return self._go(self.s.run_exec, channel, self, command.decode("utf-8", "replace"))

    def check_channel_subsystem_request(self, channel, name):
        if name != "sftp" or self.s.level != "high":
            return False
        self.busy += 1
        self.sess.command("sftp session opened")
        return super().check_channel_subsystem_request(channel, name)


class SFTP(paramiko.SFTPServer):
    def finish_subsystem(self):
        super().finish_subsystem()
        self.server.server_ref.busy -= 1


class FakeSFTP(paramiko.SFTPServerInterface):
    """SFTP over the in-memory filesystem."""

    def __init__(self, server, service=None, sess=None, **kw):
        super().__init__(server)
        self.server_ref, self.svc, self.sess = server, service, sess
        self.sh = service.shell(sess, sess.username)

    @staticmethod
    def _attr(name, n):
        a = paramiko.SFTPAttributes()
        a.filename, a.st_size = name, n.size
        a.st_mode = n.mode | (0o040000 if n.type == "d" else 0o100000)
        a.st_uid = a.st_gid = 0 if n.owner == "root" else 1000
        a.st_atime = a.st_mtime = int(n.mtime)
        return a

    @staticmethod
    def _do(fn):
        try:
            r = fn()
            return paramiko.SFTP_OK if r is None else r
        except FSError as e:
            return {"No such file or directory": paramiko.SFTP_NO_SUCH_FILE,
                    "Permission denied": paramiko.SFTP_PERMISSION_DENIED}.get(str(e), paramiko.SFTP_FAILURE)

    def canonicalize(self, path):
        return self.sh.path(path)

    def list_folder(self, path):
        p = self.sh.path(path)
        self.sess.command("sftp ls " + p)

        def f():
            self.sh._need_read(p)
            n = self.sh.fs.get(p)
            return [self._attr(k, v) for k, v in sorted(n.kids.items())] if n.type == "d" else paramiko.SFTP_FAILURE
        return self._do(f)

    def stat(self, path):
        return self._do(lambda: self._attr(path, self.sh.fs.get(self.sh.path(path))))
    lstat = stat

    def open(self, path, flags, attr):
        p, fs = self.sh.path(path), self.sh.fs
        write = flags & (os.O_WRONLY | os.O_RDWR)
        self.sess.command(f"sftp {'put' if write else 'get'} {p}")

        def f():
            if write:
                self.sh._need_write(p)
                fs._parent(p)
                return Handle(self, p, b"" if flags & os.O_TRUNC or not fs.exists(p) else fs.read(p), True)
            self.sh._need_read(p)
            data = fs.read(p)
            self.sh._touch_bait(p)
            return Handle(self, p, data, False)
        return self._do(f)

    def _change(self, verb, path, fn):
        p = self.sh.path(path)
        self.sess.command(f"sftp {verb} {p}")

        def f():
            self.sh._need_write(p)
            fn(p)
        return self._do(f)

    def remove(self, path):
        return self._change("rm", path, self.sh.fs.remove)

    def rmdir(self, path):
        return self._change("rmdir", path, self.sh.fs.remove)

    def mkdir(self, path, attr):
        return self._change("mkdir", path, lambda p: self.sh.fs.mkdir(p, self.sh.user))

    def rename(self, old, new):
        dst = self.sh.path(new)

        def go(p):
            self.sh._need_write(dst)
            self.sh.fs.move(p, dst)
        return self._change("rename", old, go)
    posix_rename = rename

    def chattr(self, path, attr):
        def f(p):
            if attr.st_mode is not None:
                self.sh.fs.get(p).mode = attr.st_mode & 0o7777
        return self._change("chmod", path, f)


class Handle(paramiko.SFTPHandle):
    def __init__(self, owner, path, data, writable):
        super().__init__()
        self.o, self.path, self.data, self.writable = owner, path, bytearray(data), writable
        self.cap = owner.svc.config["storage"]["max_capture_mb"] * 1048576

    def stat(self):
        return self.o._do(lambda: self.o._attr(self.path, self.o.sh.fs.get(self.path)))

    def chattr(self, attr):
        return paramiko.SFTP_OK

    def read(self, offset, length):
        return bytes(self.data[offset:offset + length])

    def write(self, offset, data):
        if not self.writable or offset + len(data) > self.cap:
            return paramiko.SFTP_FAILURE
        if len(self.data) < offset:
            self.data.extend(bytes(offset - len(self.data)))
        self.data[offset:offset + len(data)] = data
        return paramiko.SFTP_OK

    def close(self):
        if self.writable:
            self.writable, data = False, bytes(self.data)
            self.o.svc.hub.capture(self.o.sess, data, self.path, "sftp")
            self.o._do(lambda: self.o.sh.fs.write(self.path, data, self.o.sh.user))
        super().close()
