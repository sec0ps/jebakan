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
Docker Engine API. Containers, exec and logs are stateful, and commands run in the fake shell,
so container-escape and miner deployments play out and leave their full command lines behind.
"""

import hashlib
import json
import re
import struct
import time
import uuid

from core.shell import Exit
from services.base_service import BaseService, LineReader
from services.httpbase import BadRequest, read_request, response


def frame(text, stream=1):
    b = text.encode("latin1", "replace")
    return struct.pack(">BxxxI", stream, len(b)) + b


class DockerService(BaseService):
    name = "docker"

    def __init__(self, *a):
        super().__init__(*a)
        self.state = {}

    def world(self, ip):
        with self.lock:
            if ip not in self.state:
                if len(self.state) >= 500:
                    self.state.pop(next(iter(self.state)))
                now = time.time()
                cid = lambda n: hashlib.sha256((self.config["deception"]["seed"] + n).encode()).hexdigest()
                C = lambda n, img, cmd, age, port: {"id": cid(n), "name": n, "image": img, "cmd": cmd, "created": now - age, "running": True, "logs": "", "binds": [], "port": port, "privileged": False}
                cs = [C("web-app", "nginx:latest", ["nginx", "-g", "daemon off;"], 86400 * 9, 80), C("database", "mysql:5.7", ["mysqld"], 86400 * 40, 3306), C("redis-cache", "redis:alpine", ["redis-server"], 86400 * 40, 6379)]
                self.state[ip] = {"containers": {c["id"]: c for c in cs}, "execs": {}, "images": ["nginx:latest", "mysql:5.7", "redis:alpine", "ubuntu:20.04", "alpine:latest"]}
            return self.state[ip]

    def handle(self, sock, sess):
        r = LineReader(sock)
        while True:
            try:
                q = read_request(r, self.config["storage"]["max_capture_mb"] << 20, sock)
            except BadRequest as e:
                sess.log("malformed_request", detail=str(e))
                return sock.sendall(response(400))
            body = q.body.decode("utf-8", "replace") if "tar" not in q.headers.get("content-type", "") else f"({len(q.body)} byte archive)"
            sess.command(f"{q.method} {q.target}" + (f"\n{body[:6000]}" if body else ""), f"docker_api_{q.method}")
            m = re.match(r"/v\d+\.\d+(/.*)", q.path)
            status, out, stream = self.route(q, m[1] if m else q.path, self.world(sess.ip), sess)
            hdr = [("Api-Version", self.sc["api_version"]), ("Docker-Experimental", "false"), ("Ostype", "linux"), ("Server", f"Docker/{self.sc['docker_version']} (linux)")]
            if stream:
                if q.headers.get("upgrade"):
                    sock.sendall(b"HTTP/1.1 101 UPGRADED\r\nContent-Type: application/vnd.docker.raw-stream\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n")
                else:
                    sock.sendall(response(status, b"", None, hdr + [("Content-Type", "application/vnd.docker.raw-stream")], length=False))
                time.sleep(0.05)          # clients hijack the socket after the headers; the stream must not share their packet
                sock.sendall(out)
                return
            data, ctype = (out, "text/plain; charset=utf-8") if isinstance(out, str) else (json.dumps(out) + "\n", "application/json")
            if status == 204:
                data = ""
            sock.sendall(response(status, data, ctype, hdr, q.method == "HEAD", q.keep))
            if not q.keep:
                return

    def shell_for(self, sess, c):
        sh = self.shell(sess, "root")
        sh.cfg = dict(self.config, deception=dict(self.config["deception"], system_info=dict(self.config["deception"]["system_info"], hostname=c["id"][:12])))
        sh.si = sh.cfg["deception"]["system_info"]
        sh.cwd = "/"
        for b in c["binds"]:
            p = b.split(":")
            if len(p) > 1 and p[0].startswith("/") and p[1].startswith("/"):
                sh.mounts[p[1].rstrip("/") or "/"] = p[0]
        return sh

    def run(self, sess, c, argv):
        if not argv:
            return "", 0
        sh = self.shell_for(sess, c)
        argv = [str(a) for a in argv][:100]
        sess.command(" ".join(argv), container=c["name"])
        try:
            out = sh.command(argv)
            return out, sh.code
        except Exit:
            return "", 0

    def info(self, c):
        return {"Id": c["id"], "Names": ["/" + c["name"]], "Image": c["image"], "ImageID": "sha256:" + hashlib.sha256(c["image"].encode()).hexdigest(), "Command": " ".join(c["cmd"]), "Created": int(c["created"]),
                "Ports": [{"PrivatePort": c["port"], "Type": "tcp"}] if c["port"] else [], "Labels": {}, "State": "running" if c["running"] else "exited", "Status": "Up 9 days" if c["running"] else "Exited (0) 2 seconds ago",
                "HostConfig": {"NetworkMode": "default"}, "NetworkSettings": {"Networks": {"bridge": {"IPAddress": "172.17.0.2", "Gateway": "172.17.0.1"}}}, "Mounts": []}

    def inspect(self, c):
        ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000000Z", time.gmtime(c["created"]))
        return {"Id": c["id"], "Created": ts, "Path": (c["cmd"] or [""])[0], "Args": c["cmd"][1:], "Name": "/" + c["name"], "RestartCount": 0, "Driver": "overlay2", "Platform": "linux",
                "State": {"Status": "running" if c["running"] else "exited", "Running": c["running"], "Paused": False, "Restarting": False, "OOMKilled": False, "Dead": False, "Pid": 4211 if c["running"] else 0, "ExitCode": 0, "Error": "", "StartedAt": ts, "FinishedAt": "0001-01-01T00:00:00Z"},
                "Image": "sha256:" + hashlib.sha256(c["image"].encode()).hexdigest(), "HostConfig": {"Binds": c["binds"], "Privileged": c["privileged"], "NetworkMode": "default", "LogConfig": {"Type": "json-file", "Config": {}}},
                "Config": {"Hostname": c["id"][:12], "Image": c["image"], "Cmd": c["cmd"], "Env": ["PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"], "Tty": False, "Labels": {}}, "NetworkSettings": {"IPAddress": "172.17.0.2", "Gateway": "172.17.0.1", "Networks": {}}, "Mounts": []}

    def image(self, t):
        return {"Id": "sha256:" + hashlib.sha256(t.encode()).hexdigest(), "RepoTags": [t], "RepoDigests": [], "ParentId": "", "Created": 1716239122, "Size": 77810112, "VirtualSize": 77810112, "SharedSize": -1, "Labels": {}, "Containers": -1, "Os": "linux", "Architecture": "amd64", "Config": {"Cmd": ["/bin/sh"]}, "RootFS": {"Type": "layers"}}

    def route(self, q, path, w, sess):
        """Returns (status, body, is_stream)."""
        J = lambda s, o: (s, o, False)
        err = lambda s, m: (s, {"message": m}, False)
        parts, m, si = [p for p in path.split("/") if p], q.method, self.config["deception"]["system_info"]
        if not parts:
            return err(404, "page not found")
        p = parts[0]
        if p == "_ping":
            return J(200, "OK")
        if p == "version":
            return J(200, {"Platform": {"Name": "Docker Engine - Community"}, "Version": self.sc["docker_version"], "ApiVersion": self.sc["api_version"], "MinAPIVersion": "1.12", "GitCommit": "b0f5bc3", "GoVersion": "go1.13.15", "Os": "linux", "Arch": "amd64", "KernelVersion": si["kernel"], "BuildTime": "2021-06-02T11:54:50.000000000+00:00"})
        if self.level == "low" or self.level == "medium" and m not in ("GET", "HEAD"):
            return err(403, "authorization denied by plugin")
        run = sum(c["running"] for c in w["containers"].values())
        if p == "info":
            return J(200, {"ID": "7TRN:IPZB:QYBB:VPBQ:UMPP:KARE:6ZNR:XE6T:7EWV:PKF4:ZOJD:TPYS", "Containers": len(w["containers"]), "ContainersRunning": run, "ContainersPaused": 0, "ContainersStopped": len(w["containers"]) - run, "Images": len(w["images"]), "Driver": "overlay2", "MemoryLimit": True, "SwapLimit": True, "KernelVersion": si["kernel"], "OperatingSystem": si["os"], "OSType": "linux", "Architecture": si["arch"], "NCPU": 4, "MemTotal": 8341024768, "DockerRootDir": "/var/lib/docker", "Name": si["hostname"], "ServerVersion": self.sc["docker_version"], "CgroupDriver": "systemd", "DefaultRuntime": "runc", "SecurityOptions": ["name=apparmor", "name=seccomp,profile=default"], "Swarm": {"LocalNodeState": "inactive"}, "Plugins": {"Volume": ["local"], "Network": ["bridge", "host", "none"]}, "LoggingDriver": "json-file"})
        if p == "images":
            if parts[1:] == ["json"]:
                return J(200, [self.image(t) for t in w["images"]])
            if parts[1:] == ["create"] and m == "POST":
                t = f"{q.query.get('fromImage', 'image')}:{q.query.get('tag') or 'latest'}" if ":" not in q.query.get("fromImage", "") else q.query["fromImage"]
                sess.log("docker_image_pull", kind="attack", image=t)
                if len(w["images"]) < 200:
                    w["images"].append(t)
                return J(200, "".join(json.dumps(x) + "\r\n" for x in ({"status": f"Pulling from {t.split(':')[0]}", "id": t.split(":")[-1]}, {"status": "Pull complete", "id": "a3ed95caeb02"}, {"status": f"Status: Downloaded newer image for {t}"})))
            name = "/".join(parts[1:-1] if parts[-1] in ("json", "history") else parts[1:])
            hit = next((t for t in w["images"] if t in (name, name + ":latest") or self.image(t)["Id"] in (name, "sha256:" + name)), None)
            if not hit:
                return err(404, f"No such image: {name}")
            if m == "DELETE":
                w["images"].remove(hit)
                return J(200, [{"Untagged": hit}])
            return J(200, self.image(hit))
        if p == "build" and m == "POST":
            self.hub.capture(sess, q.body, "build-context.tar", "docker build")
            return J(200, json.dumps({"stream": "Successfully built 5d0da3dc9764\n"}) + "\r\n")
        if p in ("volumes", "networks", "events", "secrets", "swarm", "plugins"):
            return J(200, {"Volumes": [], "Warnings": None} if p == "volumes" else [{"Name": "bridge", "Id": "7ca8ed", "Driver": "bridge", "Scope": "local"}] if p == "networks" else [])
        if p == "exec" and len(parts) > 2:
            e = w["execs"].get(parts[1])
            if not e:
                return err(404, f"No such exec instance: {parts[1]}")
            if parts[2] == "start":
                out, e["code"] = self.run(sess, e["c"], e["cmd"])
                return 200, out.encode("latin1", "replace") if e["tty"] else frame(out) if out else b"", True
            return J(200, {"ID": parts[1], "Running": False, "ExitCode": e.get("code", 0), "ProcessConfig": {"entrypoint": (e["cmd"] or [""])[0], "arguments": e["cmd"][1:]}, "ContainerID": e["c"]["id"]})
        if p != "containers":
            return err(404, "page not found")
        if parts[1:] == ["json"]:
            return J(200, [self.info(c) for c in w["containers"].values() if c["running"] or q.query.get("all", "0") not in ("0", "false", "")])
        if parts[1:] == ["create"]:
            d = q.json()
            if not isinstance(d, dict):
                return err(400, "invalid JSON")
            hc = d.get("HostConfig") if isinstance(d.get("HostConfig"), dict) else {}
            aslist = lambda v: [str(x) for x in v][:200] if isinstance(v, list) else [str(v)] if v else []
            binds = aslist(hc.get("Binds")) + [f"{x.get('Source')}:{x.get('Target')}" for x in hc.get("Mounts") or [] if isinstance(x, dict)]
            img = str(d.get("Image", ""))
            c = {"id": uuid.uuid4().hex * 2, "name": q.query.get("name") or "quirky_" + uuid.uuid4().hex[:6], "image": img, "cmd": aslist(d.get("Entrypoint")) + aslist(d.get("Cmd")), "created": time.time(), "running": False, "logs": "", "binds": binds, "port": None, "privileged": bool(hc.get("Privileged"))}
            risky = [b for b in binds if b.split(":")[0] in ("/", "/etc", "/root", "/var/run/docker.sock", "/home", "/var/spool/cron")]
            sess.log("docker_container_create", kind="attack", image=img, cmd=c["cmd"], binds=binds, privileged=c["privileged"], host_mount=risky, env=aslist(d.get("Env")))
            if img and img not in w["images"] and img + ":latest" not in w["images"]:
                return err(404, f"No such image: {img if ':' in img else img + ':latest'}")
            if len(w["containers"]) >= 200:
                return err(500, "no space left on device")
            w["containers"][c["id"]] = c
            return J(201, {"Id": c["id"], "Warnings": []})
        if len(parts) < 2:
            return err(404, "page not found")
        c = next((c for i, c in w["containers"].items() if i.startswith(parts[1]) or c["name"] == parts[1]), None)
        if not c:
            return err(404, f"No such container: {parts[1]}")
        act = parts[2] if len(parts) > 2 else ""
        if act == "json":
            return J(200, self.inspect(c))
        if act in ("start", "restart"):
            c["running"] = True
            if c["port"] is None:
                out, _ = self.run(sess, c, c["cmd"])
                c["logs"] = (c["logs"] + out)[-65536:]
                c["running"] = any(x in " ".join(c["cmd"]) for x in ("sleep", "tail -f", "daemon", "xmrig"))
            return J(204, "")
        if act in ("stop", "kill", "pause", "unpause"):
            c["running"] = act == "unpause"
            return J(204, "")
        if act == "wait":
            return J(200, {"Error": None, "StatusCode": 0})
        if act in ("logs", "attach"):
            return 200, frame(c["logs"]) if c["logs"] else b"", True
        if act == "top":
            return J(200, {"Titles": ["UID", "PID", "PPID", "C", "STIME", "TTY", "TIME", "CMD"], "Processes": [["root", "4211", "4190", "0", "Nov12", "?", "00:00:03", " ".join(c["cmd"])]]})
        if act == "exec":
            d = q.json()
            if not isinstance(d, dict) or not isinstance(d.get("Cmd"), list):
                return err(400, "No exec command specified")
            if len(w["execs"]) > 1000:
                w["execs"].clear()
            eid = uuid.uuid4().hex * 2
            w["execs"][eid] = {"c": c, "cmd": [str(x) for x in d["Cmd"]], "tty": bool(d.get("Tty"))}
            return J(201, {"Id": eid})
        if act == "archive" and m == "PUT":
            self.hub.capture(sess, q.body, (q.query.get("path") or "archive") + ".tar", "docker cp")
            return J(200, "")
        if m == "DELETE" and not act:
            del w["containers"][c["id"]]
            return J(204, "")
        return err(404, "page not found")
