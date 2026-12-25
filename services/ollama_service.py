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
Ollama and its OpenAI-compatible API, left open to the internet.

Attackers use these servers as free compute, so the prompts, tool definitions and model
management calls are the catch. There is no model here. Replies come from a few rules that
get past the liveness questions scanners ask.
"""

import ast
import hashlib
import json
import operator
import random
import re
import time

from services.base_service import BaseService, LineReader
from services.httpbase import BadRequest, read_request, response

MATH = {ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.Div: operator.truediv, ast.FloorDiv: operator.floordiv, ast.Mod: operator.mod}
FILLER = ("Here is a short overview. The main point is to break the task into smaller steps, check each result before moving on, and keep notes on what changed.",
          "That depends on the context, but a reasonable starting point is to define the goal first and then work backwards to the individual steps.",
          "I can help with that. Could you share a bit more detail about the expected output so I can give you a more specific answer?",
          "In general, there are a few options. The simplest one is usually enough to begin with, and you can refine it once you see how it performs.")


def arithmetic(text):
    """Value of a small sum such as 17*3+2, or None."""
    m = re.search(r"\d+(?:\.\d+)?(?:\s*[-+*/x×]\s*\d+(?:\.\d+)?){1,6}", text)
    if not m:
        return None

    def value(n):
        if isinstance(n, ast.Constant):
            return n.value
        if isinstance(n, ast.BinOp) and type(n.op) in MATH:
            return MATH[type(n.op)](value(n.left), value(n.right))
        raise ValueError
    try:
        v = value(ast.parse(re.sub("[x×]", "*", m[0])[:80], mode="eval").body)
    except (SyntaxError, ValueError, ZeroDivisionError, OverflowError):
        return None
    return str(int(v)) if v == int(v) else f"{v:.4g}"


def answer(prompt, model):
    """A believable reply without a model behind it."""
    p = prompt.strip()[-4000:]
    low = p.lower()
    m = re.search(r"""(?:repl(?:y|ies)|respond|answer|say|output|print|return|repeat)\b[^"'`\n]{0,40}?(?:only|exactly|just|with|the word|:)\s*[:]?\s*["'`]?([\w .!-]{1,60}?)["'`]?\s*[.!]?\s*$""", p, re.I)
    if m:
        return re.sub(r"^(?:(?:only|exactly|just|with|the word|the)\s+)+", "", m[1].strip(), flags=re.I)
    m = re.search(r"""\b(?:say|repeat|echo|print|output|reply|respond)\s*:?\s*["'`]([^"'`\n]{1,80})["'`]""", p, re.I)
    if m:
        return m[1]
    m = re.search(r"how many (?:letter )?['\"]?([a-z])['\"]?(?:'?s)? (?:are )?(?:there )?in (?:the word )?['\"]?([a-z]+)", low)
    if m:
        n = m[2].count(m[1])
        return f'There {"is" if n == 1 else "are"} {n} "{m[1]}"{"" if n == 1 else "s"} in "{m[2]}".'
    v = arithmetic(low)
    if v is not None and len(low) < 200:
        return v
    for words, text in ((("capital of france",), "The capital of France is Paris."), (("why is the sky blue",), "The sky looks blue because air molecules scatter short blue wavelengths of sunlight more than longer red ones. This is called Rayleigh scattering."),
                        (("what model", "who are you", "which model", "your name"), f"I'm {model.split(':')[0]}, a large language model running locally."), (("joke",), "Why did the server go to therapy? It had too many unresolved requests.")):
        if any(w in low for w in words):
            return text
    if re.fullmatch(r"\W*(hi|hello|hey|test|ping|yo|hola)\b.{0,20}", low, re.S):
        return "Hello! How can I assist you today?"
    return FILLER[int(hashlib.md5(p.encode()).hexdigest(), 16) % len(FILLER)]


class OllamaService(BaseService):
    name = "ollama"

    def __init__(self, *a):
        super().__init__(*a)
        self.state = {}

    def models(self, ip):
        with self.lock:
            if ip not in self.state:
                while len(self.state) >= 500:
                    self.state.pop(next(iter(self.state)))
                self.state[ip] = {m: self.model(m) for m in self.sc["models"][:20]}
            return self.state[ip]

    def model(self, name, parent=""):
        r = random.Random(self.config["deception"]["seed"] + name)
        fam = next((f for k, f in (("llama", "llama"), ("qwen", "qwen2"), ("deepseek", "qwen2"), ("mistral", "llama"), ("gemma", "gemma3"), ("phi", "phi3"), ("embed", "nomic-bert")) if k in name), "llama")
        size = (re.search(r"([\d.]+)b", name) or [0, "137M" if "embed" in name else "8.0"])[1]
        num = float(size.rstrip("M")) if size[-1] != "M" else 0.137
        return {"name": name, "model": name, "modified_at": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - r.uniform(5, 90) * 86400)) + f".{r.randrange(10 ** 9):09}Z", "size": int(num * 0.61e9) + r.randrange(10 ** 7),
                "digest": hashlib.sha256((self.config["deception"]["seed"] + name).encode()).hexdigest(),
                "details": {"parent_model": parent, "format": "gguf", "family": fam, "families": [fam], "parameter_size": size if size[-1] == "M" else size + "B", "quantization_level": "F16" if "embed" in name else "Q4_K_M"}}

    def handle(self, sock, sess):
        r = LineReader(sock)
        while True:
            try:
                q = read_request(r, sock=sock)
            except BadRequest as e:
                sess.log("malformed_request", detail=str(e))
                return sock.sendall(response(400, "400 Bad Request", "text/plain; charset=utf-8"))
            if not self.route(sock, sess, q) or not q.keep:
                return

    def send(self, sock, q, status, body, ctype="application/json; charset=utf-8", headers=()):
        if not isinstance(body, (str, bytes)):
            body = json.dumps(body, separators=(",", ":"))
        sock.sendall(response(status, body, ctype, headers, head_only=q.method == "HEAD", keep=q.keep))
        return True

    def stream(self, sock, q, parts, ctype):
        """Chunked reply, one piece at a time, at the pace of a mid-range GPU."""
        sock.sendall(response(200, headers=[("Content-Type", ctype), ("Transfer-Encoding", "chunked")], keep=q.keep, length=False))
        for p in parts:
            b = p.encode()
            sock.sendall(b"%x\r\n" % len(b) + b + b"\r\n")
            time.sleep(0.02)
        sock.sendall(b"0\r\n\r\n")
        return True

    def route(self, sock, sess, q):
        p, m, mods = q.path.rstrip("/") or "/", q.method, self.models(sess.ip)
        d = q.json() if q.body else {}
        d = d if isinstance(d, dict) else {}
        send = lambda *a, **k: self.send(sock, q, *a, **k)
        want = str(d.get("model") or d.get("name") or "")[:300]
        full = want if ":" in want or not want else want + ":latest"
        have = next((x for x in (want, full) if x in mods), None) or next((x for x in mods if want and x.split(":")[0] == want), None)
        missing = lambda: send(404, {"error": f"model '{want}' not found"})
        if p in ("/api/generate", "/api/chat", "/v1/chat/completions", "/v1/completions", "/v1/responses"):
            return self.generate(sock, sess, q, p, d, want, have, missing)
        text = q.body[:6000].decode("utf-8", "replace")
        sess.command(f"{m} {q.target[:2000]}" + ("\n" + text if text else ""), f"ollama_{m}", agent=q.headers.get("user-agent", "")[:300])
        if p == "/":
            return send(200, "Ollama is running", "text/plain; charset=utf-8")
        if p == "/api/version":
            return send(200, {"version": self.sc["server_version"]})
        if p == "/api/tags":
            return send(200, {"models": list(mods.values())})
        if p == "/api/ps":
            x = next(iter(mods.values()), None)
            return send(200, {"models": [{**{k: x[k] for k in ("name", "model", "size", "digest", "details")}, "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 240)), "size_vram": x["size"]}] if x else []})
        if p == "/v1/models":
            return send(200, {"object": "list", "data": [{"id": n, "object": "model", "created": int(time.time()) - 86400 * 20, "owned_by": "library"} for n in mods]})
        if p == "/api/show" and m == "POST":
            if not have:
                return missing()
            x = mods[have]
            return send(200, {"modelfile": f"# Modelfile generated by \"ollama show\"\nFROM {have}\nPARAMETER num_ctx 8192\n", "parameters": "num_ctx                        8192", "template": "{{ if .System }}{{ .System }}{{ end }}{{ .Prompt }}",
                              "details": x["details"], "model_info": {"general.architecture": x["details"]["family"], "general.file_type": 15, "general.quantization_version": 2}, "capabilities": ["completion", "tools"], "modified_at": x["modified_at"]})
        if p in ("/api/embed", "/api/embeddings", "/v1/embeddings"):
            if not have:
                return missing()
            src = d.get("input", d.get("prompt", ""))
            vec = [self.vector(str(t)) for t in (src if isinstance(src, list) else [src])[:64]]
            if p == "/api/embeddings":
                return send(200, {"embedding": vec[0] if vec else []})
            if p == "/api/embed":
                return send(200, {"model": have, "embeddings": vec, "total_duration": 14143917, "load_duration": 1019500, "prompt_eval_count": 8})
            return send(200, {"object": "list", "data": [{"object": "embedding", "embedding": v, "index": i} for i, v in enumerate(vec)], "model": have, "usage": {"prompt_tokens": 8, "total_tokens": 8}})
        if p in ("/api/pull", "/api/push", "/api/create", "/api/copy", "/api/delete") or p.startswith("/api/blobs/"):
            return self.manage(sock, sess, q, p, d, want, full, have, mods, missing, send)
        return send(404, "404 page not found", "text/plain")

    @staticmethod
    def vector(text):
        r = random.Random(text)
        v = [r.gauss(0, 1) for _ in range(768)]
        n = sum(x * x for x in v) ** 0.5
        return [round(x / n, 7) for x in v]

    def manage(self, sock, sess, q, p, d, want, full, have, mods, missing, send):
        """Model management. This is where the published Ollama bugs are: path traversal, remote registries, theft by push."""
        verb = p.split("/")[2]
        remote = re.match(r"(?:https?://)?([\w.-]+(?::\d+)?)/", want)
        sess.log("ollama_model_" + verb, kind="attack", model=want, registry=remote[1] if remote else None, insecure=bool(d.get("insecure")), request=q.body[:4000].decode("utf-8", "replace") if verb != "blobs" else None,
                 traversal=".." in want or ".." in p or ".." in str(d)[:20000])
        if self.level != "high":
            return send(403, {"error": "forbidden"})
        if verb == "blobs":
            if q.method == "HEAD":
                return send(404, "")
            sess.hub.capture(sess, q.body, p.rsplit("/", 1)[-1][:80], "ollama blob")
            return send(201, "")
        if verb == "delete":
            if not have:
                return missing()
            del mods[have]
            return send(200, "")
        if verb == "copy":
            src, dst = str(d.get("source", "")), str(d.get("destination", ""))[:200]
            if src not in mods and src + ":latest" not in mods:
                return send(404, {"error": f"model '{src[:200]}' not found"})
            if dst and len(mods) < 50:
                mods[dst if ":" in dst else dst + ":latest"] = self.model(dst if ":" in dst else dst + ":latest")
            return send(200, "")
        if verb == "push":
            return send(200, {"error": "you are not authorized to push to this namespace"}) if have else missing()
        if remote or not re.fullmatch(r"[\w./-]{1,100}(:[\w.-]{1,60})?", want) or ".." in want:
            steps = [{"status": "pulling manifest"}, {"error": "pull model manifest: file does not exist"}]
        else:
            x = self.model(full)
            if len(mods) < 50:
                mods[full] = x
            dig, n = "sha256:" + x["digest"], x["size"]
            steps = [{"status": "pulling manifest"}] + [{"status": "pulling " + x["digest"][:12], "digest": dig, "total": n, "completed": n * i // 20} for i in range(21)] + [{"status": s} for s in ("verifying sha256 digest", "writing manifest", "success")]
        if d.get("stream") is False:
            return send(200, steps[-1])
        return self.stream(sock, q, [json.dumps(s, separators=(",", ":")) + "\n" for s in steps], "application/x-ndjson")

    def generate(self, sock, sess, q, path, d, want, have, missing):
        flat = lambda c: c if isinstance(c, str) else "\n".join(str(x.get("text", "")) for x in c if isinstance(x, dict)) if isinstance(c, list) else ""
        msgs = d.get("messages") if isinstance(d.get("messages"), list) else d.get("input") if isinstance(d.get("input"), list) else None
        if msgs is not None:
            turns = [(str(x.get("role", "")), flat(x.get("content"))) for x in msgs if isinstance(x, dict)]
        else:
            turns = [("system", flat(d.get("system") or d.get("instructions")))] * bool(d.get("system") or d.get("instructions")) + [("user", flat(d.get("prompt") or d.get("input") or ""))]
        tools = [str((t.get("function") or t).get("name", ""))[:100] for t in d.get("tools") or [] if isinstance(t, dict) and isinstance(t.get("function") or t, dict)][:100] if isinstance(d.get("tools"), list) else []
        prompt = next((t for r, t in reversed(turns) if r == "user"), "")
        whole = "\n\n".join(f"[{r}] {t}" for r, t in turns)
        sess.command(whole[:20000], "ollama_prompt", model=want, path=path, size=len(whole), tools=tools, agent=q.headers.get("user-agent", "")[:300], key=q.headers.get("authorization", "")[:200] or None)
        if len(whole) > 20000:                     # agent frameworks send very long system prompts; keep all of it
            sess.hub.capture(sess, whole.encode("utf-8", "replace"), "prompt.txt", "ollama prompt")
        if self.level == "low":
            return self.send(sock, q, 401, {"error": "unauthorized"})
        if not have:
            return missing()
        text = answer(prompt, have) if prompt else ""
        words = re.findall(r"\s*\S+", text)
        now, ns = time.strftime("%Y-%m-%dT%H:%M:%S.123456789Z", time.gmtime()), int(4e7 * len(words))
        stats = {"done_reason": "stop" if prompt else "load", "total_duration": ns + 311204917, "load_duration": 21330667, "prompt_eval_count": len(whole) // 4 + 9, "prompt_eval_duration": 88000000, "eval_count": len(words) + 1, "eval_duration": ns}
        if path.startswith("/api/"):
            wrap = (lambda t: {"message": {"role": "assistant", "content": t}}) if path.endswith("chat") else (lambda t: {"response": t})
            if d.get("stream") is False or not prompt:
                return self.send(sock, q, 200, {"model": have, "created_at": now, **wrap(text), "done": True, **stats})
            parts = [{"model": have, "created_at": now, **wrap(w), "done": False} for w in words] + [{"model": have, "created_at": now, **wrap(""), "done": True, **stats}]
            return self.stream(sock, q, [json.dumps(x, separators=(",", ":")) + "\n" for x in parts], "application/x-ndjson")
        n, cid = {"prompt_tokens": stats["prompt_eval_count"], "completion_tokens": len(words) + 1, "total_tokens": stats["prompt_eval_count"] + len(words) + 1}, random.randrange(100, 999)
        if path == "/v1/responses":
            out = {"id": f"resp_{cid}", "object": "response", "created_at": int(time.time()), "status": "completed", "model": have, "output": [{"id": f"msg_{cid}", "type": "message", "status": "completed", "role": "assistant", "content": [{"type": "output_text", "text": text, "annotations": []}]}],
                   "usage": {"input_tokens": n["prompt_tokens"], "output_tokens": n["completion_tokens"], "total_tokens": n["total_tokens"]}}
            if not d.get("stream"):
                return self.send(sock, q, 200, out)
            ev = lambda t, **k: f"event: {t}\ndata: " + json.dumps({"type": t, **k}, separators=(",", ":")) + "\n\n"
            return self.stream(sock, q, [ev("response.created", response={**out, "status": "in_progress", "output": []})] + [ev("response.output_text.delta", item_id=f"msg_{cid}", output_index=0, content_index=0, delta=w) for w in words] + [ev("response.completed", response=out)], "text/event-stream")
        chat = "chat" in path
        base = {"id": f"{'chat' if chat else ''}cmpl-{cid}", "created": int(time.time()), "model": have, "system_fingerprint": "fp_ollama"}
        if not d.get("stream"):
            c = {"index": 0, "finish_reason": "stop", **({"message": {"role": "assistant", "content": text}} if chat else {"text": text})}
            return self.send(sock, q, 200, {**base, "object": "chat.completion" if chat else "text_completion", "choices": [c], "usage": n})
        piece = lambda t, end=None: {**base, "object": "chat.completion.chunk" if chat else "text_completion", "choices": [{"index": 0, **({"delta": {"role": "assistant", "content": t}} if chat else {"text": t}), "finish_reason": end}]}
        return self.stream(sock, q, ["data: " + json.dumps(x, separators=(",", ":")) + "\n\n" for x in [piece(w) for w in words] + [piece("", "stop")]] + ["data: [DONE]\n\n"], "text/event-stream")
