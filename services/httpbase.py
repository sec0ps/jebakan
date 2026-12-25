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
Small HTTP/1.x reader and response builder shared by the HTTP, Docker and Elasticsearch services.
"""

import email.utils
import json
import re
from urllib.parse import parse_qsl, unquote, urlsplit

REASON = {200: "OK", 201: "Created", 204: "No Content", 301: "Moved Permanently", 302: "Found", 304: "Not Modified", 400: "Bad Request", 401: "Unauthorized",
          403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed", 409: "Conflict", 413: "Payload Too Large", 500: "Internal Server Error", 501: "Not Implemented", 503: "Service Unavailable"}


class BadRequest(Exception):
    pass


class Request:
    def __init__(self, method, target, version, headers, body, raw_head):
        self.method, self.target, self.version, self.headers, self.body, self.raw_head = method, target, version, headers, body, raw_head
        u = urlsplit(target if target.startswith("/") else "/" + target.split("://", 1)[-1].partition("/")[2])
        self.path = unquote(u.path, "latin1")
        self.query = dict(parse_qsl(u.query, keep_blank_values=True, encoding="latin1", max_num_fields=500)) if u.query.count("&") < 500 else {}
        self.keep = version != "HTTP/1.0" and headers.get("connection", "").lower() != "close"

    def json(self):
        try:
            return json.loads(self.body or b"{}")
        except (ValueError, RecursionError):
            return None


def read_request(r, max_body=12 << 20, sock=None):
    """Read one request from a LineReader. EOFError at end of stream, BadRequest if malformed."""
    line = r.line().decode("latin1")
    while not line:
        line = r.line().decode("latin1")
    m = re.fullmatch(r"(\S{1,20}) (\S+)(?: (HTTP/\d\.\d))?\s*", line)
    if not m:
        raise BadRequest(line[:300])
    headers, raw = {}, [line]
    while True:
        l = r.line().decode("latin1")
        if not l:
            break
        raw.append(l)
        if len(raw) > 200:
            raise BadRequest("too many headers")
        k, _, v = l.partition(":")
        headers[k.strip().lower()] = v.strip()
    if headers.get("expect", "").lower() == "100-continue" and sock:
        sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
    body = b""
    try:
        if "chunked" in headers.get("transfer-encoding", "").lower():
            while True:
                n = int(r.line().split(b";")[0], 16)
                if n == 0:
                    while r.line():
                        pass
                    break
                if n < 0 or len(body) + n > max_body:
                    raise BadRequest("body too large")
                body += r.exact(n)
                r.line()
        elif headers.get("content-length"):
            n = int(headers["content-length"])
            if n < 0 or n > max_body:
                raise BadRequest("body too large")
            body = r.exact(n, max_body)
    except ValueError:
        raise BadRequest("bad length")
    return Request(m[1], m[2], m[3] or "HTTP/1.0", headers, body, "\n".join(raw))


def response(status, body=b"", ctype="text/html; charset=UTF-8", headers=(), head_only=False, keep=False, length=True):
    if isinstance(body, str):
        body = body.encode("utf-8", "replace")
    out = [f"HTTP/1.1 {status} {REASON.get(status, 'Unknown')}", "Date: " + email.utils.formatdate(usegmt=True)]
    out += [f"{k}: {v}" for k, v in headers]
    if length and status not in (204, 304):
        out.append(f"Content-Length: {len(body)}")
    if ctype and body:
        out.append(f"Content-Type: {ctype}")
    out.append("Connection: " + ("keep-alive" if keep else "close"))
    out = [re.sub(r"[\r\n]", " ", l) for l in out]
    return ("\r\n".join(out) + "\r\n\r\n").encode("latin1", "replace") + (b"" if head_only else body)
