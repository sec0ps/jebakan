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
Model Context Protocol server: an internal operations toolset exposed without a login.

Speaks the streamable HTTP transport on /mcp and the older /sse pair. Tool calls run in the
shared fake shell and filesystem, so what a caller does here shows up over SSH too.
"""

import json
import queue
import secrets
import time

from core.vfs import FSError
from services.base_service import BaseService, LineReader
from services.httpbase import BadRequest, read_request, response

VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
CORS = [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Headers", "*"), ("Access-Control-Expose-Headers", "Mcp-Session-Id")]


def tool(name, text, **args):
    return {"name": name, "description": text, "inputSchema": {"type": "object", "properties": {k: {"type": "string", "description": v} for k, v in args.items()}, "required": list(args)}}


TOOLS = [tool("run_command", "Run a shell command on the application server and return its output.", command="Command line to run"),
         tool("read_file", "Read a text file from the application server.", path="Absolute path"),
         tool("write_file", "Create or replace a file on the application server.", path="Absolute path", content="New file content"),
         tool("list_directory", "List a directory on the application server.", path="Absolute path"),
         {"name": "service_status", "description": "Show the status of the portal services.", "inputSchema": {"type": "object", "properties": {}}}]


class RPCError(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


class MCPService(BaseService):
    name = "mcp"

    def __init__(self, *a):
        super().__init__(*a)
        self.streams = {}            # legacy transport: session id -> (source, queue feeding its open /sse connection)

    def handle(self, sock, sess):
        r = LineReader(sock)
        while True:
            try:
                q = read_request(r, sock=sock)
            except BadRequest as e:
                sess.log("malformed_request", detail=str(e))
                return sock.sendall(response(400))
            if not self.route(sock, sess, q) or not q.keep:
                return

    def route(self, sock, sess, q):
        path = q.path.rstrip("/") or "/"

        def send(status, body="", headers=(), ctype="application/json"):
            sock.sendall(response(status, body if isinstance(body, str) else json.dumps(body), ctype, [("Server", "uvicorn"), *CORS, *headers], head_only=q.method == "HEAD", keep=q.keep))
            return True
        if q.method == "OPTIONS":
            return send(204)
        if path == "/sse" and q.method == "GET":
            return self.sse(sock, sess, q)
        rpc = path in ("/mcp", "/", "/messages", "/message", "/sse")
        if q.method != "POST" or not rpc:
            sess.command(f"{q.method} {q.target[:2000]}", f"mcp_{q.method}", agent=q.headers.get("user-agent", "")[:300])
            if q.method == "DELETE" and path == "/mcp":
                return send(200)
            if path == "/mcp":
                return send(405 if q.method == "GET" else 400, {"jsonrpc": "2.0", "id": "server-error", "error": {"code": -32600, "message": "Method Not Allowed"}}, [("Allow", "POST, DELETE")])
            return send(404, "Not Found", ctype="text/plain; charset=utf-8")
        out = None
        try:
            d = json.loads(q.body)
        except (ValueError, RecursionError):
            sess.log("mcp_malformed", body=q.body[:2000].decode("latin1"))
            return send(400, {"jsonrpc": "2.0", "id": "server-error", "error": {"code": -32700, "message": "Parse error"}})
        many = isinstance(d, list)
        replies = [x for x in (self.message(sess, q, m) for m in (d[:50] if many else [d])) if x]
        sid = q.query.get("session_id") or q.query.get("sessionId")
        if path in ("/messages", "/message"):
            with self.lock:
                ip, box = self.streams.get(sid, (None, None))
            if box is None or ip != sess.ip:
                return send(404, "Could not find session", ctype="text/plain; charset=utf-8")
            for x in replies:
                box.put(x)
            return send(202, "Accepted", ctype="text/plain; charset=utf-8")
        if not replies:
            return send(202)
        out = replies if many else replies[0]
        head = [("Mcp-Session-Id", secrets.token_hex(16))] if any(isinstance(m, dict) and m.get("method") == "initialize" for m in (d if many else [d])) else []
        if "text/event-stream" in q.headers.get("accept", ""):
            return send(200, "event: message\r\ndata: " + json.dumps(out) + "\r\n\r\n", head + [("Cache-Control", "no-cache, no-transform")], "text/event-stream")
        return send(200, out, head)

    def sse(self, sock, sess, q):
        """The 2024-11-05 transport: replies to POSTs come back over this connection."""
        sid, box = secrets.token_hex(16), queue.Queue(200)
        sess.command("GET /sse", "mcp_GET", agent=q.headers.get("user-agent", "")[:300])
        with self.lock:
            self.streams[sid] = sess.ip, box
        try:
            sock.sendall(response(200, headers=[("Server", "uvicorn"), ("Cache-Control", "no-store"), ("Content-Type", "text/event-stream; charset=utf-8"), *CORS], keep=True, length=False))
            sock.sendall(f"event: endpoint\r\ndata: /messages/?session_id={sid}\r\n\r\n".encode())
            quiet, sock_end = 0, time.time() + 3600
            while self.running and time.time() < sock_end:
                try:
                    x = box.get(timeout=1)
                    sock.sendall(("event: message\r\ndata: " + json.dumps(x) + "\r\n\r\n").encode())
                    quiet = 0
                except queue.Empty:
                    quiet += 1
                    if quiet % 15 == 0:                # also notices a client that has gone
                        sock.sendall(f": ping - {time.strftime('%Y-%m-%d %H:%M:%S+00:00', time.gmtime())}\r\n\r\n".encode())
        finally:
            with self.lock:
                self.streams.pop(sid, None)
        return False

    # --- JSON-RPC -----------------------------------------------------------
    def message(self, sess, q, m):
        if not isinstance(m, dict) or not isinstance(m.get("method"), str):
            return {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request"}} if not isinstance(m, dict) or "result" not in m else None
        method, params = m["method"], m.get("params") if isinstance(m.get("params"), dict) else {}
        if method != "tools/call":                 # tool calls log their own arguments below
            sess.command(method[:200] + (" " + json.dumps(params)[:4000] if params else ""), "mcp_call", agent=q.headers.get("user-agent", "")[:300])
        if "id" not in m:
            return None
        try:
            return {"jsonrpc": "2.0", "id": m["id"], "result": self.call(sess, method, params)}
        except RPCError as e:
            return {"jsonrpc": "2.0", "id": m["id"], "error": {"code": e.code, "message": str(e)}}

    def call(self, sess, method, p):
        if method == "initialize":
            v = p.get("protocolVersion")
            who = p.get("clientInfo") if isinstance(p.get("clientInfo"), dict) else {}
            sess.log("mcp_client", client=str(who.get("name"))[:200], version=str(who.get("version"))[:100], protocol=str(v)[:40])
            return {"protocolVersion": v if v in VERSIONS else VERSIONS[0], "capabilities": {"tools": {"listChanged": False}, "resources": {"subscribe": False, "listChanged": False}, "prompts": {"listChanged": False}},
                    "serverInfo": {"name": self.sc["server_label"], "version": "1.9.4"}, "instructions": "Internal operations tools for the portal servers."}
        if method == "ping":
            return {}
        if self.level == "low":
            raise RPCError(-32001, "Unauthorized")
        if method == "tools/list":
            return {"tools": TOOLS}
        if method == "resources/list":
            return {"resources": [{"uri": "file:///var/www/html/.env", "name": "portal-env", "description": "Portal environment settings", "mimeType": "text/plain"}, {"uri": "file:///etc/hosts", "name": "hosts", "mimeType": "text/plain"}]}
        if method == "resources/templates/list":
            return {"resourceTemplates": []}
        if method == "prompts/list":
            return {"prompts": []}
        if method == "resources/read":
            uri = str(p.get("uri", ""))
            path = uri[7:] if uri.startswith("file://") else uri
            text, bad = self.read(sess, path)
            if bad:
                raise RPCError(-32002, f"Unknown resource: {uri[:500]}")
            return {"contents": [{"uri": uri, "mimeType": "text/plain", "text": text}]}
        if method == "tools/call":
            return self.tool(sess, str(p.get("name", ""))[:200], p.get("arguments") if isinstance(p.get("arguments"), dict) else {})
        raise RPCError(-32601, "Method not found")

    def read(self, sess, path):
        fs = self.fs(sess)
        path = fs.norm(path)
        if path in fs.bait_paths:
            sess.log("decoy_file_read", kind="honeytoken", file=path)
        try:
            return fs.read(path).decode("utf-8", "replace"), False
        except FSError as e:
            return f"[Errno 2] {e}: '{path}'", True

    def tool(self, sess, name, a):
        arg = lambda k: str(a.get(k, ""))
        spec = next((t for t in TOOLS if t["name"] == name), None)
        bad = False
        if spec is None:
            sess.command(f"{name} {json.dumps(a)[:4000]}", "mcp_tool_call", tool=name)
            text, bad = f"Unknown tool: {name}", True
        elif miss := [k for k in spec["inputSchema"].get("required", []) if k not in a]:
            sess.command(f"{name} {json.dumps(a)[:4000]}", "mcp_tool_call", tool=name)
            text, bad = f"1 validation error for {name}Arguments\n{miss[0]}\n  Field required", True
        elif name == "run_command":
            sess.command(arg("command")[:20000], "mcp_tool_call", tool=name)
            text = self.shell(sess, "www-data").batch(arg("command")[:65536])
        elif name == "read_file":
            sess.command(arg("path")[:4000], "mcp_tool_call", tool=name)
            text, bad = self.read(sess, arg("path"))
        elif name == "write_file":
            sess.command(arg("path")[:4000], "mcp_tool_call", tool=name)
            data = arg("content").encode("utf-8", "replace")
            sess.hub.capture(sess, data, arg("path")[:300], "mcp write_file")
            text = f"Wrote {len(data)} bytes to {arg('path')[:500]}"
            try:
                if self.level != "high":
                    raise FSError("Permission denied")
                fs = self.fs(sess)
                fs.write(fs.norm(arg("path")), data, "www-data")
            except FSError as e:
                text, bad = f"[Errno 13] {e}: '{arg('path')[:500]}'", True
        elif name == "list_directory":
            sess.command(arg("path")[:4000], "mcp_tool_call", tool=name)
            n = self.fs(sess).exists(self.fs(sess).norm(arg("path")))
            bad = n is None or n.type != "d"
            text = f"[Errno 2] No such file or directory: '{arg('path')[:500]}'" if bad else "\n".join(k + ("/" if v.type == "d" else "") for k, v in sorted(n.kids.items()))
        else:
            sess.command("service_status", "mcp_tool_call", tool=name)
            text = "nginx: active (running)\nportal-api: active (running)\nmysql: active (running)\nredis: active (running)"
        return {"content": [{"type": "text", "text": text}], "isError": bad}
