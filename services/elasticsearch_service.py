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
Elasticsearch REST API with live indices. Each source keeps its own copy, so a wipe-and-ransom
run sees its deletes and its ransom note take effect.
"""

import copy
import hashlib
import json
import re
import time

from services.base_service import BaseService, LineReader
from services.httpbase import BadRequest, read_request, response


class ElasticsearchService(BaseService):
    name = "elasticsearch"

    def __init__(self, *a):
        super().__init__(*a)
        self.state = {}
        b = self.bait
        self.seed = {
            "users": [{"username": "admin", "email": "admin@corp.local", "role": "superuser"}, {"username": "jmiller", "email": "jmiller@corp.local", "role": "analyst"},
                      {"username": b.db_user, "email": "svc@corp.local", "role": "service"}],
            "logs-2024.11": [{"@timestamp": f"2024-11-{d:02}T0{d % 9}:14:03Z", "level": "ERROR" if d % 5 == 0 else "INFO", "service": "portal", "message": "connection pool exhausted" if d % 5 == 0 else "request completed"} for d in range(1, 29)],
            "customers": [{"id": i, "company": c, "city": "Dallas"} for i, c in enumerate(("Miller Supply", "Harris Group", "Baker LLC", "Walker Partners"), 1)],
        }
        if self.config["deception"]["breadcrumbs"]:
            self.seed["app-config"] = [{"name": "database", "host": "127.0.0.1", "username": b.db_user, "password": b.db_pass}, {"name": "api", "key": b.api_key}]

    def indices(self, ip):
        with self.lock:
            if ip not in self.state:
                if len(self.state) >= 500:
                    self.state.pop(next(iter(self.state)))
                self.state[ip] = {n: {str(i): d for i, d in enumerate(copy.deepcopy(v), 1)} for n, v in self.seed.items()}
            return self.state[ip]

    def handle(self, sock, sess):
        r = LineReader(sock)
        while True:
            try:
                q = read_request(r, sock=sock)
            except BadRequest as e:
                sess.log("malformed_request", detail=str(e))
                return sock.sendall(response(400))
            body = q.body.decode("utf-8", "replace")
            sess.command(f"{q.method} {q.target}" + (f"\n{body[:6000]}" if body else ""), f"elasticsearch_{q.method}")
            if '"script"' in body or "script_fields" in body:
                sess.log("elasticsearch_script_injection", kind="attack", body=body[:4000])
            status, out = self.route(q, body, sess)
            ctype = "text/plain; charset=UTF-8" if isinstance(out, str) else "application/json; charset=UTF-8"
            data = out if isinstance(out, str) else json.dumps(out, indent=2 if "pretty" in q.query else None)
            sock.sendall(response(status, data, ctype, head_only=q.method == "HEAD", keep=q.keep))
            if not q.keep:
                return

    @staticmethod
    def error(status, typ, reason):
        e = {"type": typ, "reason": reason}
        return status, {"error": dict(e, root_cause=[e]), "status": status}

    def route(self, q, body, sess):
        parts, m, ix = [p for p in q.path.split("/") if p], q.method, self.indices(sess.ip)
        ver, cluster, node = self.sc["server_version"], self.sc["cluster_name"], self.config["deception"]["system_info"]["hostname"]
        uid = hashlib.md5(cluster.encode()).hexdigest()[:22]
        write = m in ("PUT", "POST", "DELETE") and not (parts and parts[-1] in ("_search", "_count", "_msearch"))
        if self.level != "high" and write or self.level == "low" and parts:
            return self.error(403, "security_exception", "action is unauthorized")
        if not parts:
            return 200, {"name": node, "cluster_name": cluster, "cluster_uuid": uid, "version": {"number": ver, "build_flavor": "default", "build_type": "deb", "build_hash": "65b6179", "build_date": "2019-05-15T20:06:13.172855Z", "build_snapshot": False, "lucene_version": "7.7.0", "minimum_wire_compatibility_version": "5.6.0", "minimum_index_compatibility_version": "5.0.0"}, "tagline": "You Know, for Search"}
        p, sub = parts[0], parts[1] if len(parts) > 1 else ""
        if p == "_cluster":
            if sub in ("health", ""):
                return 200, {"cluster_name": cluster, "status": "yellow", "timed_out": False, "number_of_nodes": 1, "number_of_data_nodes": 1, "active_primary_shards": len(ix) * 5, "active_shards": len(ix) * 5, "relocating_shards": 0, "initializing_shards": 0, "unassigned_shards": len(ix) * 5}
            return 200, {"cluster_name": cluster, "cluster_uuid": uid, "persistent": {}, "transient": {}, "indices": {"count": len(ix)}, "nodes": {"count": {"total": 1}}}
        if p == "_nodes":
            return 200, {"_nodes": {"total": 1, "successful": 1, "failed": 0}, "cluster_name": cluster, "nodes": {uid: {"name": node, "transport_address": self.config["deception"]["system_info"]["ip"] + ":9300", "host": node, "version": ver, "roles": ["master", "data", "ingest"], "os": {"name": "Linux", "arch": "amd64"}, "jvm": {"version": "1.8.0_212"}}}}
        if p == "_cat":
            if sub == "indices":
                rows = [f"yellow open {n} {hashlib.md5(n.encode()).hexdigest()[:22]} 5 1 {len(d)} 0 {len(d) * 4 + 3}kb {len(d) * 4 + 3}kb" for n, d in sorted(ix.items())]
                return 200, "\n".join((["health status index uuid pri rep docs.count docs.deleted store.size pri.store.size"] if "v" in q.query else []) + rows) + "\n"
            if sub == "nodes":
                return 200, f"{self.config['deception']['system_info']['ip']} 31 96 4 0.08 0.03 0.01 mdi * {node}\n"
            if sub == "health":
                return 200, f"{int(time.time())} {time.strftime('%H:%M:%S')} {cluster} yellow 1 1 {len(ix) * 5} {len(ix) * 5} 0 0 {len(ix) * 5} 0 - 50.0%\n"
            return 200, "=^.^=\n/_cat/indices\n/_cat/nodes\n/_cat/health\n"
        if p in ("_aliases", "_alias") or p == "_stats":
            return 200, {n: {"aliases": {}} for n in ix}
        if p == "_bulk" or sub == "_bulk":
            return self.bulk(body, ix, None if p == "_bulk" else p, sess)
        if p == "_search" or p == "_all" and sub in ("_search", ""):
            return self.search(q, ix, list(ix))
        if p in ("_mapping", "_all", "_mappings"):
            return 200, {n: self.mapping(d) for n, d in ix.items()}
        if p == "_count":
            return 200, {"count": sum(map(len, ix.values()))}
        if p.startswith("_") and p != "_all":
            return self.error(400, "illegal_argument_exception", f"request [{q.path}] contains unrecognized parameter")
        # index level
        pat = [re.escape(x).replace(r"\*", ".*") for x in p.split(",")[:20] if x.count("*") < 4]
        names = [n for n in ix if any(re.fullmatch(x, n) for x in pat)]
        if m == "DELETE" and not sub:
            sess.log("elasticsearch_index_deleted", kind="attack", index=p, matched=names)
            for n in names:
                del ix[n]
            return (200, {"acknowledged": True}) if names else self.missing(p)
        if m == "PUT" and not sub:
            if len(ix) < 200:
                ix.setdefault(p[:200], {})
            return 200, {"acknowledged": True, "shards_acknowledged": True, "index": p}
        if m in ("PUT", "POST") and sub not in ("_search", "_count", "_mapping", "_settings", "_refresh"):
            d = q.json()
            if not isinstance(d, dict):
                return self.error(400, "mapper_parsing_exception", "failed to parse")
            did = parts[2] if len(parts) > 2 else hashlib.md5(q.body).hexdigest()[:20]
            store = ix.setdefault(p[:200], {}) if len(ix) < 200 else {}
            if len(store) < 1000 and len(q.body) < 65536:
                store[did] = d
            if re.search(r"bitcoin|btc|ransom|recover|contact", body, re.I):
                sess.log("ransom_note", kind="attack", index=p, note=body[:4000])
            return 201, {"_index": p, "_type": sub or "_doc", "_id": did, "_version": 1, "result": "created", "_shards": {"total": 2, "successful": 1, "failed": 0}}
        if not names:
            return self.missing(p)
        if sub == "_search":
            return self.search(q, ix, names)
        if sub == "_count":
            return 200, {"count": sum(len(ix[n]) for n in names)}
        if len(parts) > 2 and m in ("GET", "HEAD"):
            doc = ix[names[0]].get(parts[2])
            return (200 if doc else 404), dict({"_index": names[0], "_type": sub, "_id": parts[2], "found": bool(doc)}, **({"_source": doc} if doc else {}))
        if len(parts) > 2 and m == "DELETE":
            ix[names[0]].pop(parts[2], None)
            return 200, {"_index": names[0], "_id": parts[2], "result": "deleted"}
        return 200, {n: self.mapping(ix[n]) for n in names}

    def missing(self, p):
        return self.error(404, "index_not_found_exception", f"no such index [{p}]")

    @staticmethod
    def mapping(docs):
        kinds = {bool: "boolean", int: "long", float: "float"}
        return {"mappings": {"_doc": {"properties": {k: {"type": kinds.get(type(v), "text")} for d in list(docs.values())[:5] for k, v in d.items()}}}}

    def search(self, q, ix, names):
        b = q.json()
        b = b if isinstance(b, dict) else {}
        try:
            size, frm = min(int(q.query.get("size", b.get("size", 10))), 1000), max(0, int(q.query.get("from", b.get("from", 0))))
        except (TypeError, ValueError):
            size, frm = 10, 0
        terms = re.findall(r"[\w@.-]+", q.query.get("q", "").split(":")[-1].lower())

        def values(o, depth=0):
            if isinstance(o, dict) and depth < 6:
                for k, v in o.items():
                    if k not in ("match_all", "size", "from", "boost", "operator", "default_operator"):
                        yield from values(v, depth + 1)
            elif isinstance(o, list) and depth < 6:
                for v in o:
                    yield from values(v, depth + 1)
            elif isinstance(o, str):
                yield o.lower().strip("*")
        terms += [t for t in values(b.get("query", {})) if t]
        hits = [(n, i, d) for n in names for i, d in ix[n].items() if not terms or any(t in json.dumps(d).lower() for t in terms)]
        return 200, {"took": 3, "timed_out": False, "_shards": {"total": 5 * len(names), "successful": 5 * len(names), "skipped": 0, "failed": 0},
                     "hits": {"total": len(hits), "max_score": 1.0 if hits else None, "hits": [{"_index": n, "_type": "_doc", "_id": i, "_score": 1.0, "_source": d} for n, i, d in hits[frm:frm + size]]}}

    def bulk(self, body, ix, default, sess):
        items, lines, i = [], body.split("\n")[:2000], 0
        while i < len(lines):
            try:
                op, meta = next(iter(json.loads(lines[i]).items()))
                n, did = str(meta.get("_index") or default)[:200], str(meta.get("_id") or len(items) + 1)
                if op == "delete":
                    ix.get(n, {}).pop(did, None)
                else:
                    i += 1
                    d = json.loads(lines[i])
                    if isinstance(d, dict) and len(ix) < 200 and len(ix.setdefault(n, {})) < 1000 and len(lines[i]) < 65536:
                        ix[n][did] = d
                items.append({op: {"_index": n, "_type": "_doc", "_id": did, "status": 201, "result": "created"}})
            except (ValueError, AttributeError, StopIteration, IndexError, RecursionError):
                pass
            i += 1
        return 200, {"took": 7, "errors": False, "items": items}
