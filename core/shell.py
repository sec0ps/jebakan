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
Fake shell shared by SSH, Telnet, the Docker API, VNC and HTTP command injection.

It parses enough sh to follow what intruders and loaders really type (quoting, variables,
pipes, redirects, && || ;, $(...), if/for/while/case, functions, scripts, busybox) and runs it against the source's
in-memory filesystem. It never calls a host command, opens a host file or opens a socket.
"""

import ast
import base64
import binascii
import fnmatch
import hashlib
import posixpath
import random
import re
import time

from core.vfs import FSError

MAX_OUT, MAX_STEPS, MAX_SECONDS = 262144, 2000, 30
URL = re.compile(r"(?:https?|ftp|tftp)://[^\s'\"|;&<>`)]+", re.I)
FAKE_BIN = "bash sh ls cat cp mv rm mkdir echo chmod chown ps kill uname date grep sed tar gzip login mount ping su busybox".split()
# commands that work in a medium (read-only) session
READONLY = set("ls dir cat cd pwd id whoami uname echo hostname ps w who uptime df free head tail grep wc env date exit logout "
               "netstat ss ifconfig ip history clear which file stat printf true false test [ nproc lscpu last busybox enable system shell sh".split())


class Ctl(Exception):
    """break, continue, return and exit. Carries the output produced before it."""

    def __init__(self, kind, code=0):
        super().__init__(kind)
        self.kind, self.code, self.out = kind, code, ""


class Exit(Ctl):
    def __init__(self, code=0):
        super().__init__("exit", code)


class Shell:
    def __init__(self, sess, fs, cfg, user="root", level="high", cwd=None, bait=None):
        self.sess, self.fs, self.cfg, self.user, self.level, self.bait = sess, fs, cfg, user, level, bait
        self.si = cfg["deception"]["system_info"]
        self.home = "/root" if user == "root" else f"/home/{user}"
        self.cwd = cwd or (self.home if fs.exists(self.home) else "/")
        self.env = {"HOME": self.home, "USER": user, "LOGNAME": user, "SHELL": "/bin/bash", "PWD": self.cwd, "TERM": "xterm",
                    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "en_US.UTF-8"}
        self.history, self.code, self.steps, self.depth = [], 0, 0, 0
        self.pending = None        # callable(line) -> output, while a command waits for typed input
        self.secret = False        # True while that input should not be echoed
        self.mounts = {}           # container path -> host path, for Docker sessions
        self.more = ""             # typed lines of an unfinished if/for/while/quote
        self.unfinished = False    # set by the parser
        self.funcs, self.args, self.here = {}, [], []
        self.lines = None          # what read consumes inside a loop fed by a pipe or file
        self.deadline = time.time() + MAX_SECONDS

    # --- front door ---------------------------------------------------------
    def prompt(self):
        if self.pending:
            return ""
        if self.more:
            return "> "
        cwd = "~" + self.cwd[len(self.home):] if (self.cwd + "/").startswith(self.home + "/") else self.cwd
        return f"{self.user}@{self.si['hostname'].split('.')[0]}:{cwd}{'#' if self.user == 'root' else '$'} "

    def _begin(self):
        self.steps, self.depth, self.here, self.deadline = 0, 0, [], time.time() + MAX_SECONDS

    def run(self, line, log=True):
        """Run one line typed at the prompt. Returns text with \\n newlines. Raises Exit when the session should end."""
        if self.pending:
            fn, self.pending, self.secret = self.pending, None, False
            self._begin()
            out = fn(line)
            self.sess.output(out)
            return out
        if not line.strip() and not self.more:
            return ""
        if log and line.strip():
            self.history.append(line.strip())
            del self.history[:-500]
            self.sess.command(line.strip())
        self._begin()
        text = self.more + line
        nodes = self.parse(text)
        if self.unfinished and len(text) < 20000:
            self.more = text + "\n"
            return ""
        self.more = ""
        try:
            out = self.execute(nodes)[:MAX_OUT]
        except Exit as e:
            self.sess.output(e.out)
            raise
        except Ctl as e:
            out = e.out
        self.sess.output(out)
        return out

    def batch(self, text=None, stdin="", argv=None):
        """Run a whole script or one argument vector without a prompt. exit ends only the script."""
        self._begin()
        try:
            out = self.command(argv, stdin) if argv else self.script(text, stdin)
        except Ctl as e:
            out, self.code = e.out, e.code
        out = out[:MAX_OUT]
        self.sess.output(out)
        return out

    def script(self, text, stdin="", args=None):
        """Run script text inside the current shell. args become $1, $2 and so on."""
        self.depth += 1
        saved = self.args
        if args is not None:
            self.args = args
        try:
            if self.depth > 8:
                return "bash: maximum nesting level exceeded\n"
            return self.execute(self.parse(text), stdin)
        finally:
            self.depth -= 1
            self.args = saved

    def child(self, text, args=()):
        """Run a script file as its own process: exit, functions and cd do not leak out."""
        keep = self.cwd, dict(self.env), dict(self.funcs)
        try:
            return self.script(text, args=list(args))
        except Ctl as e:
            self.code = e.code
            return e.out
        finally:
            self.cwd, self.env, self.funcs = keep

    # --- grammar ------------------------------------------------------------
    KEYS = {"if", "then", "elif", "else", "fi", "for", "while", "until", "do", "done", "{", "}"}

    def _heredocs(self, text):
        """Move heredoc bodies aside, leaving a marker redirect in their place."""
        lines, out, i = text.replace("\r", "").replace("\\\n", "").split("\n"), [], 0
        while i < len(lines):
            l = lines[i]
            m = re.search(r"<<-?\s*(['\"]?)(\w+)\1", l)
            i += 1
            if m:
                body = []
                while i < len(lines) and lines[i].strip() != m[2]:
                    body.append(lines[i])
                    i += 1
                if i >= len(lines):
                    self.unfinished = True
                i += 1
                self.here.append(("\n".join(body) + "\n" if body else "", bool(m[1])))
                l = l[:m.start()] + f" <\x01{len(self.here) - 1}\x01 " + l[m.end():]
            out.append(l)
        return "\n".join(out)

    def parse(self, text):
        self.unfinished = False
        toks, items, i = [], self._split(self._heredocs(text)), 0
        while i < len(items):
            op, t = items[i]
            t = t.strip()
            i += 1
            while t:
                w, _, rest = t.partition(" ") if not t[:1] == "{" else ("{", "", t[1:]) if t[1:2] in ("", " ", "\t") else (t, "", "")
                w, rest = w.strip(), rest.strip()
                if w == "case":                       # patterns contain | and ), so work on the raw text
                    raw, depth = t, 1
                    while i < len(items) and not re.search(r"\besac\b", raw):
                        raw += items[i][0] + items[i][1]
                        i += 1
                    self.unfinished |= not re.search(r"\besac\b", raw)
                    body, _, tail = raw.rpartition("esac")
                    toks.append((op, "case", body or raw, tail))
                    break
                f = re.match(r"(?:function\s+([\w.-]+)\s*(?:\(\s*\))?|([\w.-]+)\s*\(\s*\))\s*(.*)$", t, re.S)
                if f:
                    toks.append((op, "func", f[1] or f[2], ""))
                    t = f[3].strip()
                    continue
                if w not in self.KEYS:
                    toks.append((op, "cmd", t, ""))
                    break
                if w in ("fi", "done", "}", "for"):
                    toks.append((op, w, rest, ""))
                    break
                toks.append((op, w, "", ""))
                t, op = rest, ";"
        nodes, pos = self._block(toks, 0, ())
        return nodes

    def _block(self, toks, i, stops, depth=0):
        """Collect nodes until one of the stop keywords. Returns (nodes, index of the stop)."""
        nodes = []
        if depth > 20:
            return nodes, len(toks)
        while i < len(toks):
            op, k, text, extra = toks[i]
            if k in stops:
                return nodes, i
            i += 1
            tail = lambda j: toks[j][2] if j < len(toks) else ""
            if k == "cmd":
                nodes.append((op, "cmd", text, ""))
            elif k == "case":
                nodes.append((op, "case", text, extra))
            elif k == "if":
                arms, other = [], []
                while True:
                    cond, i = self._block(toks, i, ("then",), depth + 1)
                    body, i = self._block(toks, i + 1, ("elif", "else", "fi"), depth + 1)
                    arms.append((cond, body))
                    if i < len(toks) and toks[i][1] == "elif":
                        i += 1
                        continue
                    if i < len(toks) and toks[i][1] == "else":
                        other, i = self._block(toks, i + 1, ("fi",), depth + 1)
                    break
                nodes.append((op, "if", (arms, other), tail(i)))
                i += 1
            elif k in ("while", "until"):
                cond, i = self._block(toks, i, ("do",), depth + 1)
                body, i = self._block(toks, i + 1, ("done",), depth + 1)
                nodes.append((op, k, (cond, body), tail(i)))
                i += 1
            elif k == "for":
                _, i = self._block(toks, i, ("do",), depth + 1)
                body, i = self._block(toks, i + 1, ("done",), depth + 1)
                nodes.append((op, "for", (text, body), tail(i)))
                i += 1
            elif k == "{":
                body, i = self._block(toks, i, ("}",), depth + 1)
                nodes.append((op, "group", body, tail(i)))
                i += 1
            elif k == "func":
                if i < len(toks) and toks[i][1] == "{":
                    body, i = self._block(toks, i + 1, ("}",), depth + 1)
                    nodes.append((op, "func", (text, body), ""))
                    i += 1
                else:
                    self.unfinished |= i >= len(toks)
            # a stray closing word is ignored
        if stops:
            self.unfinished = True
        return nodes, i

    # --- execution ----------------------------------------------------------
    def execute(self, nodes, stdin=""):
        out, pipe, skip = [], None, False
        for n, (op, kind, data, tail) in enumerate(nodes):
            nxt = nodes[n + 1][0] if n + 1 < len(nodes) else ";"
            if op == "|" and skip:
                continue
            skip = op == "&&" and bool(self.code) or op == "||" and not self.code
            if skip:
                continue
            self.steps += 1
            if self.steps > MAX_STEPS or time.time() > self.deadline:
                break
            try:
                res = self._node(kind, data, tail, pipe if op == "|" and pipe is not None else stdin)
            except Ctl as e:
                e.out = ("".join(out) + e.out)[:MAX_OUT]
                raise
            pipe = None
            if nxt == "|":
                pipe = res
            else:
                out.append(res)
                if sum(map(len, out)) > MAX_OUT:
                    break
        return "".join(out)[:MAX_OUT]

    def _node(self, kind, data, tail, stdin):
        if kind == "cmd":
            return self._simple(data, stdin)
        if kind == "func":
            if len(self.funcs) < 100:
                self.funcs[data[0]] = data[1]
            self.code = 0
            return ""
        _, redirs = self._redirects(tail)
        stdin, err = self._stdin(redirs, stdin)
        if err:
            return err
        saved = self.lines
        if stdin and kind in ("while", "until", "for", "group", "if"):
            self.lines, stdin = stdin.splitlines(), stdin if kind == "group" else ""
        try:
            out = getattr(self, "_run_" + {"until": "while"}.get(kind, kind))(data, stdin, kind)
        except Ctl as e:
            e.out = self._stdout(redirs, e.out)
            raise
        finally:
            self.lines = saved
        return self._stdout(redirs, out)

    def _run_group(self, body, stdin, kind):
        return self.execute(body, stdin)

    def _run_if(self, data, stdin, kind):
        arms, other = data
        out = ""
        for cond, body in arms:
            out += self.execute(cond)
            if not self.code:
                return self._join(out, body)
        self.code = 0
        return self._join(out, other)

    def _join(self, out, body):
        try:
            return out + self.execute(body)
        except Ctl as e:
            e.out = out + e.out
            raise

    def _loop(self, body, out):
        """One pass. Returns False when the loop should stop."""
        try:
            out.append(self.execute(body))
        except Ctl as e:
            out.append(e.out)
            if e.kind == "break":
                return False
            if e.kind != "continue":
                e.out = "".join(out)
                raise
        return self.steps <= MAX_STEPS and time.time() <= self.deadline and sum(map(len, out)) < MAX_OUT

    def _run_while(self, data, stdin, kind):
        cond, body = data
        out = []
        while True:
            self.steps += 1
            out.append(self.execute(cond))
            if bool(self.code) != (kind == "until"):
                self.code = 0
                break
            if not self._loop(body, out):
                break
        return "".join(out)

    def _run_for(self, data, stdin, kind):
        m = re.match(r"(\w+)(?:\s+in\b(.*))?$", data[0].strip(), re.S)
        if not m:
            return ""
        out = []
        for w in (self._words(m[2]) if m[2] is not None else list(self.args)):
            self.env[m[1]] = w[:4096]
            if not self._loop(data[1], out):
                break
        return "".join(out)

    def _run_case(self, raw, stdin, kind):
        m = re.match(r"case\s+(.+?)\s+in\b(.*)$", raw, re.S)
        if not m:
            return ""
        val = self._word(m[1])
        for clause in m[2].split(";;"):
            c = re.match(r"\s*\(?([^)]*)\)(.*)$", clause, re.S)
            if c and any(fnmatch.fnmatchcase(val, self._word(p.strip())) for p in c[1].split("|") if p.count("*") < 6):
                return self.script(c[2])
        self.code = 0
        return ""

    # --- parser -------------------------------------------------------------
    def _split(self, line):
        """Split into (operator, text) on ; && || | & and newlines, respecting quotes and $(...)."""
        parts, cur, op, q, par, i = [], "", ";", "", 0, 0
        while i < len(line):
            c = line[i]
            if q:
                cur += c
                if c == "\\" and q == '"' and i + 1 < len(line):
                    i += 1
                    cur += line[i]
                elif c == q:
                    q = ""
            elif c in "'\"`":
                q = c
                cur += c
            elif c == "\\" and i + 1 < len(line):
                cur += line[i:i + 2]
                i += 1
            elif line.startswith("$(", i) or (c == "(" and (par or not cur.strip())):
                par += 1
                cur += line[i:i + 2] if c == "$" else c
                i += c == "$"
            elif c == ")" and par:
                par -= 1
                cur += c
            elif par:
                cur += c
            elif c == "#" and (not cur or cur[-1].isspace()):
                break
            elif c in ";|&\n":
                two = line[i:i + 2]
                if c == "&" and ((cur and cur[-1] in "<>") or two == "&>"):     # 2>&1 and &>
                    cur += c
                else:
                    parts.append((op, cur))
                    op = two if two in ("&&", "||") else c
                    i += two in ("&&", "||")
                    cur = ""
            else:
                cur += c
            i += 1
        parts.append((op, cur))
        if q or par:
            self.unfinished = True
        return parts

    def _expand(self, s):
        """Quote removal, variables and command substitution. Returns [(word, was_quoted)]."""
        words, cur, have, quoted, i, q = [], "", False, False, 0, ""

        def var(i):
            if s.startswith("$((", i) and "))" in s[i:]:
                j = s.index("))", i)
                return self._arith(s[i + 3:j]), j + 2
            if s.startswith("$(", i):
                depth, j = 1, i + 2
                while j < len(s) and depth:
                    depth += {"(": 1, ")": -1}.get(s[j], 0)
                    j += 1
                return self.script(s[i + 2:j - 1]).rstrip("\n"), j
            m = re.match(r"\$(?:\{(\w+|[?$!#@*])(?::?-([^}]*))?[^}]*\}|([1-9]|[A-Za-z_]\w*|0)|([?$!#@*]))", s[i:])
            if not m:
                return "$", i + 1
            name = m[1] or m[3] or m[4]
            if name.isdigit() and name != "0":
                val = self.args[int(name[:4]) - 1] if int(name[:4]) <= len(self.args) else ""
            else:
                val = {"?": str(self.code), "$": "2914", "#": str(len(self.args)), "!": "2951", "0": "-bash", "@": " ".join(self.args), "*": " ".join(self.args)}.get(name)
                val = self.env.get(name, "") if val is None else val
            return (val or m[2] or ""), i + m.end()


        while i < len(s):
            c = s[i]
            if q == "'":
                if c == "'":
                    q = ""
                else:
                    cur += c
                i += 1
            elif c == "\\" and i + 1 < len(s):
                if q and s[i + 1] not in '"\\$`':
                    cur += c
                cur += s[i + 1]
                have = True
                i += 2
            elif c == "$":
                v, i = var(i)
                have = True
                if q:
                    cur += v
                else:
                    bits = v.split()
                    if len(bits) > 1:
                        for b in bits[:-1]:
                            words.append((cur + b, quoted))
                            cur = ""
                        cur = bits[-1]
                    else:
                        cur += v.strip()
            elif c == "`":
                j = s.find("`", i + 1)
                j = len(s) if j < 0 else j
                cur += self.script(s[i + 1:j]).rstrip("\n")
                have, i = True, j + 1
            elif q == '"':
                if c == '"':
                    q = ""
                else:
                    cur += c
                i += 1
            elif c in "'\"":
                q, have, quoted = c, True, True
                i += 1
            elif c.isspace():
                if have or cur:
                    words.append((cur, quoted))
                cur, have, quoted = "", False, False
                i += 1
            else:
                cur += c
                i += 1
            if len(cur) > MAX_OUT:
                cur = cur[:MAX_OUT]
        if have or cur:
            words.append((cur, quoted))
        return words

    def _arith(self, expr):
        """$(( )) over whole numbers. Names become their values; anything else is 0."""
        ops = {ast.Add: lambda a, b: a + b, ast.Sub: lambda a, b: a - b, ast.Mult: lambda a, b: a * b, ast.FloorDiv: lambda a, b: a // b if b else 0,
               ast.Div: lambda a, b: int(a / b) if b else 0, ast.Mod: lambda a, b: a % b if b else 0}

        def ev(n):
            if isinstance(n, ast.Constant) and type(n.value) is int:
                v = n.value
            elif isinstance(n, ast.Name):
                x = self.env.get(n.id, "0")
                v = int(x) if re.fullmatch(r"-?\d{1,18}", x) else 0
            elif isinstance(n, ast.BinOp) and type(n.op) in ops:
                v = ops[type(n.op)](ev(n.left), ev(n.right))
            elif isinstance(n, ast.UnaryOp) and isinstance(n.op, ast.USub):
                v = -ev(n.operand)
            else:
                raise ValueError
            return (v + (1 << 63)) % (1 << 64) - (1 << 63)              # 64-bit wrap, as in bash
        try:
            return str(ev(ast.parse(re.sub(r"\$\{?(\w+)\}?", r"\1", expr[:500]).strip(), mode="eval").body))
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            return "0"

    def _words(self, text):
        """Expand text to its final word list: variables, braces, globs."""
        words = []
        if '"$@"' in text and self.args:                  # stays one word per argument
            head, _, rest = text.partition('"$@"')
            return self._words(head) + list(self.args) + self._words(rest)
        for w, quoted in self._expand(text):
            if quoted:
                words.append(w)
                continue
            m = re.fullmatch(r"([^{}]*)\{([^{}]*)\}([^{}]*)", w)
            alts = [w]
            if m:
                rng = re.fullmatch(r"(\d{1,6})\.\.(\d{1,6})", m[2])
                if rng:
                    lo, hi = int(rng[1]), int(rng[2])
                    alts = [f"{m[1]}{n}{m[3]}" for n in range(lo, min(hi, lo + 999) + 1)]
                elif "," in m[2]:
                    alts = [m[1] + x + m[3] for x in m[2].split(",")[:200]]
            for x in alts:
                words += self._glob(x) if any(c in x for c in "*?[") and x not in ("[", "[[") else [x]
        return words

    REDIR = re.compile(r"(?:(?<=\s)|^)?([012]|&)?(>>|>|<)\s*(&[012]|\"[^\"]*\"|'[^']*'|[^\s;|&<>]+)")

    def _redirects(self, text):
        """Pull redirects out of the unquoted parts of a command."""
        found, spans, q, i = [], [], "", 0
        while i < len(text):
            c = text[i]
            if q:
                i += 2 if c == "\\" and q == '"' else 1
                q = "" if c == q else q
                continue
            if c in "'\"":
                q = c
            elif c == "\\":
                i += 1
            elif c in "<>":
                start = i - 1 if i and text[i - 1] in "012&" and (i == 1 or text[i - 2].isspace()) else i
                m = self.REDIR.match(text, start)
                if m:
                    found.append((m[1] or "", m[2], m[3]))
                    spans.append((start, m.end()))
                    i = m.end()
                    continue
            i += 1
        for a, b in reversed(spans):
            text = text[:a] + " " + text[b:]
        return text, found

    def _stdin(self, redirs, stdin):
        """Input for a command after its < redirects. Returns (text, error)."""
        for _, op, target in redirs:
            if op == "<":
                if target[:1] == "\x01":
                    body, literal = self.here[int(target.strip("\x01"))]
                    # variables expand in an unquoted heredoc; keep the text itself untouched
                    stdin = body if literal else re.sub(r"(?<!\\)\$\{?([A-Za-z_]\w*)\}?", lambda m: self.env.get(m[1], ""), body)
                    continue
                try:
                    p = self.path(self._word(target))
                    self._need_read(p)
                    stdin = self.fs.read(p).decode("latin1")
                except FSError as e:
                    self.code = 1
                    return "", f"bash: {target}: {e}\n"
        return stdin, ""

    def _stdout(self, redirs, out):
        """Send output where the > redirects say. Returns what still reaches the terminal."""
        for fd, op, target in redirs:
            if op == "<" or target.startswith("&"):
                continue
            if fd == "2":
                # errors are not split from output here; an errors-only redirect hides them when the command failed
                if self.code:
                    out = ""
                continue
            t = self._word(target)
            if t.startswith(("/dev/tcp/", "/dev/udp/")):
                self.sess.log("reverse_shell_attempt", kind="attack", target=t)
                self.code = 1
                return f"bash: connect: Connection timed out\nbash: {t}: Connection timed out\n"
            if self.level != "high" and t != "/dev/null":
                self.code = 1
                return f"bash: {t}: Read-only file system\n"
            err = self._write(t, out.encode("latin1", "replace"), op == ">>")
            if err:
                return err
            out = ""
        return out

    def _simple(self, text, stdin):
        text = text.strip()
        if text.startswith("! "):
            out = self._simple(text[2:], stdin)
            self.code = int(not self.code)
            return out
        if text.startswith("("):                       # subshell, possibly with redirects after it
            end, depth = len(text), 0
            for i, c in enumerate(text):
                depth += {"(": 1, ")": -1}.get(c, 0)
                if not depth:
                    end = i
                    break
            _, redirs = self._redirects(text[end + 1:])
            stdin, err = self._stdin(redirs, stdin)
            keep = self.cwd, dict(self.env)
            try:
                out = err or self.script(text[1:end], stdin)
            except Ctl as e:
                out, self.code = e.out, e.code
            self.cwd, self.env = keep
            return self._stdout(redirs, out)
        text, redirs = self._redirects(text)
        words = self._words(text)
        while words and re.fullmatch(r"[A-Za-z_]\w*=.*", words[0], re.S):
            k, v = words.pop(0).split("=", 1)
            if len(self.env) < 200:
                self.env[k] = v[:4096]
        stdin, err = self._stdin(redirs, stdin)
        if err:
            return err
        if words or "$(" not in text and "`" not in text:
            self.code = 0                               # x=$(cmd) keeps the status of cmd
        return self._stdout(redirs, self.command(words, stdin) if words else "")

    def _word(self, w):
        x = self._expand(w)
        return x[0][0] if x else ""

    def _write(self, t, data, append=False):
        p = self.path(t)
        try:
            self._need_write(p)
            self.fs.write(p, data, self.user, append)
        except FSError as e:
            self.code = 1
            return f"bash: {t}: {e}\n"
        low = p.lower()
        if low.endswith("authorized_keys") or "/cron" in low or low.startswith("/etc/") or low.endswith((".bashrc", ".profile", "rc.local")):
            self.sess.log("persistence_attempt", kind="attack", file=p, content=data[:2000].decode("latin1"))
        return ""

    def _need_write(self, p):
        if self.user != "root" and not p.startswith((self.home + "/", "/tmp/", "/var/tmp/", "/dev/")) and p not in ("/tmp", "/var/tmp"):
            n = self.fs.exists(p)
            d = None if n else self.fs.exists(posixpath.dirname(p))              # a new file needs a folder this user may write to
            if not (n and n.owner == self.user or d and (d.owner == self.user or d.mode & 0o002)):
                raise FSError("Permission denied")

    def _need_read(self, p):
        if self.user != "root":
            n = self.fs.exists(p)
            if p.startswith("/root") or n and n.owner != self.user and not n.mode & 0o004:
                raise FSError("Permission denied")

    def _glob(self, w):
        d, pat = posixpath.split(w)
        n = self.fs.exists(self.path(d or "."))
        if not n or n.type != "d" or any(c in d for c in "*?["):
            return [w]
        hits = sorted(k for k in n.kids if fnmatch.fnmatchcase(k, pat) and (pat[0] == "." or k[0] != "."))
        return [posixpath.join(d, k) for k in hits] or [w]

    def path(self, p):
        if p == "~" or p.startswith("~/"):
            p = self.home + p[1:]
        p = self.fs.norm(p, self.cwd)
        for dst, src in self.mounts.items():
            if (p + "/").startswith(dst + "/"):
                return self.fs.norm(src + "/" + p[len(dst):].lstrip("/"))
        return p

    # --- dispatch -----------------------------------------------------------
    def command(self, a, stdin=""):
        name, args = a[0], a[1:]
        base = posixpath.basename(name)
        if base in ("busybox", "nohup", "time", "exec", "command", "builtin", "setsid", "stdbuf", "nice"):
            if base == "busybox":
                if not args:
                    return "BusyBox v1.30.1 (Ubuntu 1:1.30.1-7ubuntu3) multi-call binary.\nUsage: busybox [function [arguments]...]\n"
                if not hasattr(self, "do_" + args[0].replace("-", "_")):      # loaders probe with a made-up applet name
                    self.code = 127
                    return f"{args[0]}: applet not found\n"
            return self.command(args, stdin) if args else ""
        if name in self.funcs:
            saved, self.args = self.args, args
            self.depth += 1
            try:
                return self.execute(self.funcs[name], stdin) if self.depth <= 8 else "bash: maximum function nesting level exceeded\n"
            except Ctl as e:
                if e.kind != "return":
                    raise
                self.code = e.code
                return e.out
            finally:
                self.args = saved
                self.depth -= 1
        fn = getattr(self, "do_" + {"[": "test", "[[": "test", ".": "source", ":": "true"}.get(base, base.replace("-", "_").replace(".", "_")), None)
        if self.level != "high" and base not in READONLY:
            self.code = 127
            return f"bash: {name}: command not found\n"
        if fn and ("/" not in name or self.fs.exists(self.path(name))):
            try:
                return fn(args, stdin) or ""
            except FSError as e:
                self.code = 1
                return f"{base}: {e}\n"
        if "/" in name:
            return self._exec(name, args)
        self.code = 127
        return f"bash: {name}: command not found\n" if len(name) > 1 or not name.isalpha() else f"{name}: command not found\n"

    def _exec(self, name, args):
        p = self.path(name)
        n = self.fs.exists(p)
        if n is None:
            self.code = 127
            return f"bash: {name}: No such file or directory\n"
        if n.type == "d":
            self.code = 126
            return f"bash: {name}: Is a directory\n"
        if not n.mode & 0o111:
            self.code = 126
            return f"bash: {name}: Permission denied\n"
        self.sess.log("payload_executed", kind="attack", file=p, args=args, sha256=hashlib.sha256(n.data).hexdigest(), size=len(n.data))
        if n.data[:4] == b"\x7fELF" or b"\0" in n.data[:256]:
            return ""
        return self.child(n.data.decode("latin1"), args)

    # --- files --------------------------------------------------------------
    @staticmethod
    def opts(args):
        return "".join(x[1:] for x in args if re.fullmatch(r"-[A-Za-z0-9]+", x)), [x for x in args if not (x.startswith("-") and len(x) > 1)]

    def _each(self, cmd, files, fn):
        out = []
        for f in files:
            try:
                out.append(fn(f) or "")
            except FSError as e:
                self.code = 1
                out.append(f"{cmd}: {f}: {e}\n")
        return "".join(out)

    def _touch_bait(self, p):
        if p in self.fs.bait_paths:
            self.sess.log("decoy_file_read", kind="honeytoken", file=p)

    def _read(self, f):
        p = self.path(f)
        self._need_read(p)
        data = self.fs.read(p)
        self._touch_bait(p)
        return data.decode("latin1")

    def ls_line(self, name, n):
        fmt = "%b %e %H:%M" if time.time() - n.mtime < 15552000 else "%b %e  %Y"
        return f"{n.modestr()} {len(n.kids) + 2 if n.kids is not None else 1:>2} {n.owner:<8} {n.owner:<8} {n.size:>8} {time.strftime(fmt, time.localtime(n.mtime))} {name}\n"

    def do_ls(self, args, _):
        o, files = self.opts(args)
        out, many = [], len(files) > 1

        def one(f):
            p = self.path(f)
            self._need_read(p)
            n = self.fs.get(p)
            if n.type != "d" or "d" in o:
                return self.ls_line(f, n) if "l" in o else f + "\n"
            items = [(k, v) for k, v in sorted(n.kids.items()) if "a" in o or "A" in o or k[0] != "."]
            if "a" in o:
                items = [(".", n), ("..", n)] + items
            head = f"{f}:\n" if many else ""
            if "l" in o:
                return head + f"total {sum(8 if k.type == 'd' else (k.size + 4095) // 4096 * 4 for _, k in items)}\n" + "".join(self.ls_line(k, v) for k, v in items)
            return head + ("\n" if "1" in o else "  ").join(k for k, _ in items) + ("\n" if items else "")
        for f in files or ["."]:
            try:
                out.append(one(f))
            except FSError as e:
                self.code = 2
                out.append(f"ls: cannot {'open directory' if 'denied' in str(e) else 'access'} '{f}': {e}\n")
        return "".join(out)
    do_dir = do_ls

    def do_ll(self, args, _):
        return self.do_ls(["-la"] + args, _)

    def do_cd(self, args, _):
        t = args[0] if args else "~"
        t = self.env.get("OLDPWD", self.cwd) if t == "-" else t
        try:
            p = self.path(t)
            self._need_read(p)
            if self.fs.get(p).type != "d":
                raise FSError("Not a directory")
            self.env["OLDPWD"], self.cwd = self.cwd, p
            self.env["PWD"] = p
        except FSError as e:
            self.code = 1
            return f"bash: cd: {t}: {e}\n"

    def do_pwd(self, a, _):
        return self.cwd + "\n"

    def do_cat(self, args, stdin):
        files = self.opts(args)[1]
        return self._each("cat", files, self._read) if files else stdin
    do_more = do_less = do_tac = do_strings = do_cat

    def do_head(self, args, stdin, tail=False):
        n, files, i = 10, [], 0
        while i < len(args):
            m = re.fullmatch(r"-n?(\d+)", args[i])
            if m:
                n = int(m[1])
            elif args[i] in ("-n", "-c") and i + 1 < len(args):
                n = int(re.sub(r"\D", "", args[i + 1]) or 10)
                i += 1
            elif not args[i].startswith("-"):
                files.append(args[i])
            i += 1
        cut = lambda t: "".join(t.splitlines(True)[-n:] if tail else t.splitlines(True)[:n])
        return self._each("tail" if tail else "head", files, lambda f: cut(self._read(f))) if files else cut(stdin)

    def do_tail(self, args, stdin):
        return self.do_head(args, stdin, True)

    def do_grep(self, args, stdin):
        o, rest = self.opts(args)
        if not rest:
            self.code = 2
            return "Usage: grep [OPTION]... PATTERNS [FILE]...\n"
        pat, files = rest[0].lower() if "i" in o else rest[0], rest[1:]
        # literal alternatives only: running attacker regexes would hand them a ReDoS
        alts = [x.replace("\\", "").strip("^$") for x in re.split(r"\\?\|", pat)]
        hit = lambda l: any(x in (l.lower() if "i" in o else l) for x in alts) != ("v" in o)
        find = lambda t, pre="": "".join(pre + l.rstrip("\n") + "\n" for l in t.splitlines() if hit(l))
        if files and ("r" in o or "R" in o):
            files = [p for f in files for p, n in self.fs.walk(self.path(f)) if n.type == "f"][:400]
        out = self._each("grep", files, lambda f: find(self._read(f), f + ":" if len(files) > 1 else "")) if files else find(stdin)
        self.code = self.code or int(not out)
        return f"{len(out.splitlines())}\n" if "c" in o else "" if "q" in o else out
    do_egrep = do_fgrep = do_grep

    def do_wc(self, args, stdin):
        o, files = self.opts(args)
        t = self._read(files[0]) if files else stdin
        v = {"l": t.count("\n"), "w": len(t.split()), "c": len(t)}
        return " ".join(str(v[k]) for k in ("l", "w", "c") if k in o or not o) + (" " + files[0] if files else "") + "\n"

    def do_sort(self, args, stdin):
        o, f = self.opts(args)
        lines = sorted((self._read(f[0]) if f else stdin).splitlines(True), reverse="r" in o, key=lambda l: (self._int(re.match(r"\s*(-?\d*)", l)[1]), l) if "n" in o else l)
        return "".join(dict.fromkeys(lines) if "u" in o else lines)

    def do_uniq(self, args, stdin):
        return "".join(dict.fromkeys(stdin.splitlines(True)))

    def do_awk(self, args, stdin):
        m = re.search(r"print\s+([^}]*)", " ".join(args))
        cols = [int(x) for x in re.findall(r"\$(\d+)", m[1])] if m else [0]
        sep = next((x[2:] for x in args if x.startswith("-F") and len(x) > 2), None)
        rows = [l.split(sep) for l in stdin.splitlines()]
        return "".join(" ".join((" ".join(r) if c == 0 else r[c - 1] if c <= len(r) else "") for c in cols) + "\n" for r in rows)

    def do_cut(self, args, stdin):
        s = " ".join(args)
        d, f = re.search(r"-d\s*(\S)", s), re.search(r"-f\s*(\d+)", s)
        k = int(f[1]) - 1 if f else 0
        return "".join((p[k] if k < len(p) else "") + "\n" for p in (l.split(d[1] if d else "\t") for l in stdin.splitlines()))

    def do_sed(self, args, stdin):
        return stdin
    do_tr = do_xargs = do_sed

    def do_tee(self, args, stdin):
        o, files = self.opts(args)
        return self._each("tee", files, lambda f: self._write(f, stdin.encode("latin1", "replace"), "a" in o)) + stdin

    def do_echo(self, args, _):
        nl, e = "\n", False
        while args and re.fullmatch(r"-[neE]+", args[0]):
            nl, e = "" if "n" in args[0] else nl, e or "e" in args[0]
            args = args[1:]
        s = " ".join(args)
        return (self._esc(s) if e else s) + nl

    @staticmethod
    def _esc(s):
        s = re.sub(r"\\x([0-9a-fA-F]{1,2})", lambda m: chr(int(m[1], 16)), s)
        s = re.sub(r"\\0?([0-7]{3})", lambda m: chr(int(m[1], 8) & 255), s)
        return s.replace("\\n", "\n").replace("\\t", "\t").replace("\\r", "\r").replace("\\\\", "\\")

    def do_printf(self, args, _):
        if not args:
            return ""
        out, rest = self._esc(args[0]), args[1:]
        for x in rest:
            out = re.sub(r"%[sdq]", lambda m: x, out, count=1)
        return out

    def do_touch(self, args, _):
        def f(x):
            p = self.path(x)
            self._need_write(p)
            if self.fs.exists(p):
                self.fs.get(p).mtime = time.time()
            else:
                self.fs.write(p, b"", self.user)
        return self._each("touch", self.opts(args)[1], f)

    def do_mkdir(self, args, _):
        o, dirs = self.opts(args)

        def f(x):
            p = self.path(x)
            self._need_write(p)
            self.fs.mkdirs(p, owner=self.user) if "p" in o else self.fs.mkdir(p, self.user)
        return self._each("mkdir: cannot create directory", dirs, f)

    def do_rm(self, args, _):
        o, files = self.opts(args)

        def f(x):
            p = self.path(x)
            if p == "/":
                raise FSError("it is dangerous to operate recursively on '/'")
            n = self.fs.exists(p)
            if n is None and "f" in o:
                return
            self._need_write(p)
            if n is not None and n.type == "d" and not ("r" in o or "R" in o):
                raise FSError("Is a directory")
            self.fs.remove(p, True)
        return self._each("rm: cannot remove", files, f)

    def do_rmdir(self, args, _):
        def f(x):
            self._need_write(self.path(x))
            self.fs.remove(self.path(x))
        return self._each("rmdir: failed to remove", args, f)
    do_unlink = do_rm

    def do_cp(self, args, _, move=False):
        o, f = self.opts(args)
        if len(f) < 2:
            self.code = 1
            return f"{'mv' if move else 'cp'}: missing file operand\n"
        dst = self.path(f[-1])
        self._need_write(dst)

        def one(x):
            src = self.path(x)
            self._need_read(src)
            if move:
                self._need_write(src)
                return self.fs.move(src, dst)
            d, n = dst, self.fs.get(src)
            if n.type == "d":
                raise FSError("omitting directory")
            if self.fs.exists(d) and self.fs.get(d).type == "d":
                d = posixpath.join(d, posixpath.basename(src))
            self.fs.write(d, n.data, self.user)
            self.fs.get(d).mode = n.mode
        return self._each("mv" if move else "cp", f[:-1], one)

    def do_mv(self, args, _):
        return self.do_cp(args, _, True)

    def do_ln(self, args, _):
        return self.do_cp([x for x in args if not x.startswith("-")], _)

    def do_chmod(self, args, _):
        a = [x for x in args if x not in ("-R", "-v", "-f")]
        if len(a) < 2:
            self.code = 1
            return "chmod: missing operand\n"

        def f(x):
            p = self.path(x)
            n = self.fs.get(p)
            if self.user not in ("root", n.owner):
                raise FSError("Operation not permitted")
            n.mode = int(a[0], 8) & 0o7777 if re.fullmatch(r"[0-7]{1,4}", a[0]) else n.mode | 0o111 if "x" in a[0] and "+" in a[0] else n.mode
        return self._each("chmod: cannot access", a[1:], f)

    def do_chown(self, args, _):
        return self._each("chown: cannot access", self.opts(args)[1][1:], lambda x: self.fs.get(self.path(x)) and "")
    do_chattr = do_chgrp = lambda self, a, _: ""

    def do_stat(self, args, _):
        def f(x):
            n = self.fs.get(self.path(x))
            t = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(n.mtime))
            return f"  File: {x}\n  Size: {n.size}\tBlocks: 8\tIO Block: 4096\t{'directory' if n.type == 'd' else 'regular file'}\nAccess: ({n.mode:04o}/{n.modestr()})  Uid: ({self.fs.uid(n.owner):>5}/{n.owner:>8})\nModify: {t}\n"
        return self._each("stat", self.opts(args)[1], f)

    def do_file(self, args, _):
        def f(x):
            n = self.fs.get(self.path(x))
            d = "directory" if n.type == "d" else "ELF 64-bit LSB executable, x86-64" if n.data[:4] == b"\x7fELF" else "Bourne-Again shell script, ASCII text executable" if n.data[:2] == b"#!" else "ASCII text" if n.data else "empty"
            return f"{x}: {d}\n"
        return self._each("file", self.opts(args)[1], f)

    def do_find(self, args, _):
        start = next((x for x in args if not x.startswith("-")), ".")
        name = next((args[i + 1] for i, x in enumerate(args[:-1]) if x in ("-name", "-iname")), None)
        typ = next((args[i + 1] for i, x in enumerate(args[:-1]) if x == "-type"), None)
        suid = any("4000" in x or "u=s" in x for x in args)
        if suid:
            return "/usr/bin/sudo\n/usr/bin/passwd\n/bin/su\n/bin/mount\n/bin/ping\n"
        root = self.path(start)
        out = []
        for p, n in self.fs.walk(root):
            if (not name or fnmatch.fnmatchcase(posixpath.basename(p), name)) and (not typ or typ == n.type) and (self.user == "root" or not p.startswith("/root/")):
                out.append(start.rstrip("/") + p[len(root.rstrip("/")):] + "\n" if start != "/" else p + "\n")
        return "".join(out[:2000])

    def do_md5sum(self, args, stdin, h=hashlib.md5):
        files = self.opts(args)[1]
        return self._each("md5sum", files, lambda f: h(self._read(f).encode("latin1")).hexdigest() + f"  {f}\n") if files else h(stdin.encode("latin1", "replace")).hexdigest() + "  -\n"

    def do_sha256sum(self, args, stdin):
        return self.do_md5sum(args, stdin, hashlib.sha256)

    def do_base64(self, args, stdin):
        f = [x for x in args if not x.startswith("-")]
        t = self._read(f[0]) if f else stdin
        if any(x in ("-d", "-D", "--decode") for x in args):
            try:
                raw = re.sub(r"\s", "", t)
                return base64.b64decode(raw + "=" * (-len(raw) % 4)).decode("latin1")
            except (binascii.Error, ValueError):
                self.code = 1
                return "base64: invalid input\n"
        return base64.b64encode(t.encode("latin1", "replace")).decode() + "\n"

    def do_dd(self, args, stdin):
        kv = dict(x.split("=", 1) for x in args if "=" in x)
        data = self._read(kv["if"]) if "if" in kv else stdin
        if kv.get("bs", "").isdigit() and kv.get("count", "").isdigit():
            data = data[:int(kv["bs"]) * int(kv["count"])]
        err = self._write(kv["of"], data.encode("latin1", "replace")) if "of" in kv else ""
        return err or ("" if "of" in kv else data) + "1+0 records in\n1+0 records out\n"

    def do_tar(self, args, _):
        return ""
    do_gzip = do_gunzip = do_unzip = do_sync = do_ulimit = do_umask = do_set = do_unset = do_trap = do_wait = do_disown = do_alias = do_stty = do_true = do_tar

    # --- identity and system ------------------------------------------------
    def do_id(self, args, _):
        u, i = self.user, self.fs.uid(self.user)
        g = f"{i}({u})" + (",27(sudo)" if self.bait and u == self.bait.admin_user else "")
        return f"{i}\n" if "-u" in args else f"uid={i}({u}) gid={i}({u}) groups={g}\n"

    def do_whoami(self, a, _):
        return self.user + "\n"

    def do_hostname(self, args, _):
        return (self.si["ip"] if "-I" in args or "-i" in args else self.si["hostname"]) + "\n"

    def do_uname(self, args, _):
        o, arch = self.opts(args)[0], self.si["arch"]
        if "a" in o:
            return f"Linux {self.si['hostname']} {self.si['kernel']} #115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024 {arch} {arch} {arch} GNU/Linux\n"
        v = {"s": "Linux", "n": self.si["hostname"], "r": self.si["kernel"], "v": "#115-Ubuntu SMP Mon Apr 15 09:52:04 UTC 2024", "m": arch, "p": arch, "i": arch, "o": "GNU/Linux"}
        return " ".join(v[k] for k in "snrvmpio" if k in (o or "s")) + "\n"

    def do_arch(self, a, _):
        return self.si["arch"] + "\n"

    def do_nproc(self, a, _):
        return "4\n"

    def do_lscpu(self, a, _):
        return f"Architecture:        {self.si['arch']}\nCPU(s):              4\nThread(s) per core:  2\nModel name:          Intel(R) Xeon(R) Gold 6248 CPU @ 2.50GHz\nHypervisor vendor:   VMware\n"

    def do_uptime(self, a, _):
        return time.strftime(" %H:%M:%S") + " up 42 days,  3:11,  1 user,  load average: 0.08, 0.03, 0.01\n"

    def do_w(self, a, _):
        return self.do_uptime(a, _) + f"USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n{self.user:<8} pts/0    {self.sess.ip:<16} {time.strftime('%H:%M')}    0.00s  0.03s  0.00s w\n"

    def do_who(self, a, _):
        return f"{self.user:<8} pts/0        {time.strftime('%Y-%m-%d %H:%M')} ({self.sess.ip})\n"

    def do_last(self, a, _):
        return f"{self.user:<8} pts/0        {self.sess.ip:<16} {time.strftime('%a %b %e %H:%M')}   still logged in\n\nwtmp begins Mon Jan  1 00:00:01\n"
    do_lastlog = do_last

    def do_date(self, args, _):
        f = next((x[1:] for x in args if x.startswith("+")), "%a %b %e %H:%M:%S UTC %Y")
        return time.strftime(f[:200], time.gmtime()) + "\n"

    def do_env(self, a, _):
        return "".join(f"{k}={v}\n" for k, v in self.env.items())
    do_printenv = do_env

    def do_export(self, args, _):
        for x in args:
            if "=" in x and len(self.env) < 200:
                k, v = x.split("=", 1)
                self.env[k] = v[:4096]

    def do_history(self, args, _):
        if "-c" in args:
            self.sess.log("history_cleared", kind="attack")
            self.history.clear()
            return ""
        return "".join(f"{i:>5}  {h}\n" for i, h in enumerate(self.history, 1))

    def do_ps(self, args, _):
        procs = [("root", 1, "/sbin/init"), ("root", 412, "/lib/systemd/systemd-journald"), ("root", 811, "/usr/sbin/sshd -D")] + \
                [("root", p["pid"], p["name"]) for p in self.cfg["deception"]["fake_processes"]] + [(self.user, 2914, "-bash"), (self.user, 2977, "ps " + " ".join(args))]
        procs.sort(key=lambda p: p[1])
        o = "".join(args)
        if "a" in o or "e" in o:
            if "f" in o and "u" not in o:
                return "UID          PID    PPID  C STIME TTY          TIME CMD\n" + "".join(f"{u:<8} {p:>7}       1  0 Nov12 ?        00:00:03 {c}\n" for u, p, c in procs)
            return "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n" + "".join(f"{u:<8} {p:>7}  0.0  0.1 {p * 37 % 90000 + 7000:>6} {p * 11 % 9000 + 900:>5} ?        Ss   Nov12   0:03 {c}\n" for u, p, c in procs)
        return "    PID TTY          TIME CMD\n   2914 pts/0    00:00:00 bash\n   2977 pts/0    00:00:00 ps\n"

    def do_top(self, args, _):
        return "top -" + self.do_uptime([], "") + "Tasks: 112 total,   1 running, 111 sleeping\n%Cpu(s):  1.2 us,  0.6 sy,  0.0 ni, 98.1 id\n\n" + self.do_ps(["aux"], "")

    def do_kill(self, args, _):
        self.sess.log("process_kill", kind="attack", args=args)
    do_pkill = do_killall = do_kill

    def do_df(self, a, _):
        return "Filesystem      Size  Used Avail Use% Mounted on\nudev            3.9G     0  3.9G   0% /dev\ntmpfs           796M  1.1M  795M   1% /run\n/dev/sda1        97G   31G   66G  32% /\n"

    def do_free(self, args, _):
        return "               total        used        free      shared  buff/cache   available\n" + (
            "Mem:            7954        2972        1175          21        3806        4982\nSwap:           2047           0        2047\n" if "-m" in args else
            "Mem:         8145532     3043336     1203948       21504     3898248     5102216\nSwap:        2097148           0     2097148\n")

    def do_mount(self, a, _):
        return self.fs.read("/proc/mounts").decode()

    def _listening(self):
        names = {"nginx": 80, "apache2": 80, "mysqld": 3306, "redis-server": 6379, "sshd": 22}
        return [(names[p["name"]], p) for p in [{"name": "sshd", "pid": 811}] + self.cfg["deception"]["fake_processes"] if p["name"] in names]

    def do_netstat(self, args, _):
        ip = self.si["ip"]
        return "Active Internet connections (servers and established)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n" + \
            "".join(f"tcp        0      0 {('127.0.0.1' if port in (3306, 6379) else '0.0.0.0') + ':' + str(port):<23} 0.0.0.0:*               LISTEN      {p['pid']}/{p['name']}\n" for port, p in self._listening()) + \
            f"tcp        0      0 {ip + ':22':<23} {self.sess.ip + ':' + str(self.sess.port):<23} ESTABLISHED 2890/sshd: {self.user}\n"

    def do_ss(self, args, _):
        return "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n" + "".join(
            f"tcp   LISTEN 0      128    {('127.0.0.1' if port in (3306, 6379) else '0.0.0.0') + ':' + str(port):<19} 0.0.0.0:*         users:((\"{p['name']}\",pid={p['pid']},fd=3))\n" for port, p in self._listening())

    def do_ifconfig(self, a, _):
        ip = self.si["ip"]
        return f"eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet {ip}  netmask 255.255.255.0  broadcast {ip.rsplit('.', 1)[0]}.255\n        ether 00:50:56:a3:1f:7c  txqueuelen 1000  (Ethernet)\n        RX packets 88213411  bytes 61203311220 (61.2 GB)\n        TX packets 51033987  bytes 20233400119 (20.2 GB)\n\nlo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n"

    def do_ip(self, args, _):
        ip = self.si["ip"]
        gw = ip.rsplit(".", 1)[0] + ".1"
        if args and args[0].startswith("r"):
            return f"default via {gw} dev eth0 proto static\n{ip.rsplit('.', 1)[0]}.0/24 dev eth0 proto kernel scope link src {ip}\n"
        if args and args[0].startswith("n"):
            return f"{gw} dev eth0 lladdr 00:50:56:a3:00:01 REACHABLE\n"
        return f"1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP group default qlen 1000\n    link/ether 00:50:56:a3:1f:7c brd ff:ff:ff:ff:ff:ff\n    inet {ip}/24 brd {ip.rsplit('.', 1)[0]}.255 scope global eth0\n"

    def do_which(self, args, _):
        out = "".join(f"/bin/{x}\n" if x in FAKE_BIN else f"/usr/bin/{x}\n" for x in args if self.fs.exists("/usr/bin/" + x) or x in FAKE_BIN)
        self.code = int(not out)
        return out
    do_whereis = do_type = do_which

    def do_test(self, args, _):
        def one(a):
            if a[:1] == ["!"]:
                return not one(a[1:])
            if len(a) == 2 and a[0].startswith("-"):
                n = self.fs.exists(self.path(a[1]))
                tests = {"-z": not a[1], "-n": bool(a[1]), "-d": bool(n and n.type == "d"), "-f": bool(n and n.type == "f"), "-s": bool(n and n.size),
                         "-x": bool(n and n.mode & 0o111), "-w": bool(n and self.level == "high")}
                return tests.get(a[0], n is not None)
            if len(a) == 3:
                x, op, y = a
                if op in ("=", "==", "!="):
                    return (fnmatch.fnmatchcase(x, y) if y.count("*") < 6 else x == y) != (op == "!=")
                if op == "=~":
                    return y.strip("^$") in x
                i, j = self._int(x), self._int(y)
                return {"-eq": i == j, "-ne": i != j, "-lt": i < j, "-le": i <= j, "-gt": i > j, "-ge": i >= j}.get(op, False)
            return bool(a and a[0])
        ok, cur, op = None, [], "-a"
        for x in [y for y in args if y not in ("]", "]]")] + ["-a"]:
            if x in ("-a", "-o"):
                v = one(cur)
                ok = v if ok is None else (ok and v) if op == "-a" else (ok or v)
                cur, op = [], x
            else:
                cur.append(x)
        self.code = int(not ok)

    def do_false(self, a, _):
        self.code = 1

    @staticmethod
    def _int(v, default=0):
        return int(v) if re.fullmatch(r"-?\d{1,18}", v or "") else default

    def do_exit(self, a, _):
        raise Exit(self._int(a[0]) & 255 if a else self.code)

    def do_break(self, a, _):
        raise Ctl("break")

    def do_continue(self, a, _):
        raise Ctl("continue")

    def do_return(self, a, _):
        raise Ctl("return", self._int(a[0]) & 255 if a else self.code)

    def do_shift(self, a, _):
        self.args = self.args[max(1, self._int(a[0], 1)) if a else 1:]

    def do_local(self, args, _):
        return self.do_export(args, _)
    do_declare = do_typeset = do_readonly = do_local

    def do_read(self, args, stdin):
        names = [x for x in args if not x.startswith("-")] or ["REPLY"]
        if self.lines is None:
            self.lines = stdin.splitlines()
        if not self.lines:
            self.code = 1
            return ""
        parts = self.lines.pop(0).split(None, len(names) - 1)
        for i, n in enumerate(names[:20]):
            self.env[n] = parts[i][:4096] if i < len(parts) else ""

    def do_seq(self, args, _):
        n = [self._int(x, 1) for x in args if re.fullmatch(r"-?\d+", x)]
        lo, step, hi = (1, 1, n[0]) if len(n) == 1 else (n[0], 1, n[1]) if len(n) == 2 else n[:3] if len(n) > 2 else (1, 1, 0)
        return "".join(f"{i}\n" for i in range(lo, hi + (1 if step > 0 else -1), step or 1)[:5000])

    def do_expr(self, args, _):
        v = self._arith(" ".join(args))
        self.code = int(v == "0")
        return v + "\n"
    do_logout = do_quit = do_exit

    def do_clear(self, a, _):
        return "\x1b[H\x1b[2J"

    def do_sleep(self, args, _):
        try:
            time.sleep(max(0, min(float(re.sub(r"[^\d.]", "", args[0]) or 0), 5, self.deadline - time.time())))
        except (IndexError, ValueError):
            pass

    def do_enable(self, a, _):      # router-style warm-up that Mirai descendants send before the shell
        return ""
    do_system = do_shell = do_linuxshell = do_enable

    def do_sh(self, args, stdin):
        if "-c" in args:
            i = args.index("-c")
            return self.child(args[i + 1], args[i + 3:]) if i + 1 < len(args) else ""
        f = self.opts(args)[1]
        if f:
            body = self._read(f[0])
            self.sess.log("payload_executed", kind="attack", file=self.path(f[0]), size=len(body), sha256=hashlib.sha256(body.encode("latin1")).hexdigest())
            return self.child(body, f[1:]) if "\0" not in body else ""
        if stdin.strip():
            self.sess.log("piped_script", kind="attack", script=stdin[:4000])
            return self.child(stdin) if "\0" not in stdin else ""
        return ""
    do_bash = do_dash = do_ash = do_sh

    def do_source(self, args, _):
        return self.script(self._read(args[0]), args=args[1:]) if args else ""

    def do_eval(self, args, _):
        return self.script(" ".join(args))

    def do_python3(self, args, stdin):
        code = args[args.index("-c") + 1] if "-c" in args and args.index("-c") + 1 < len(args) else stdin
        if any(x in ("-V", "--version") for x in args):
            return "Python 3.10.12\n"
        if code:
            self.sess.log("inline_script", kind="attack", interpreter="python", code=code[:4000])
            m = re.search(r"pty\.spawn\(['\"]([^'\"]+)", code)
            return "" if m or "socket" in code else "".join(x + "\n" for x in re.findall(r"print\(['\"]([^'\"]*)['\"]\)", code))
        return ""
    do_python = do_python2 = do_perl = do_ruby = do_php = do_python3

    # --- privilege ----------------------------------------------------------
    def _ask_password(self, prompt, action, who):
        def got(pw):
            self.sess.log("password_entered", kind="auth", prompt=who, password=pw)
            return action(pw)
        self.pending, self.secret = got, True
        return prompt

    def do_sudo(self, args, stdin):
        args = [x for x in args if x not in ("-n", "-S", "-E", "-H")]
        if not args:
            return "usage: sudo -h | -K | -k | -V\n"
        if args == ["-l"]:
            return f"User {self.user} may run the following commands on {self.si['hostname']}:\n    (ALL : ALL) ALL\n"
        if self.user == "root":
            return self._as_root(args, stdin)
        return self._ask_password(f"[sudo] password for {self.user}: ", lambda pw: self._as_root(args, stdin), self.user)

    def _become(self, user):
        self.user = user
        self.home = "/root" if user == "root" else f"/home/{user}"
        self.env.update(USER=user, HOME=self.home)

    def _as_root(self, args, stdin):
        self.sess.log("privilege_escalation", kind="attack", command=" ".join(args))
        if args[0] in ("su", "-i", "-s", "bash", "sh", "/bin/bash", "/bin/sh"):
            self._become("root")
            self.cwd = "/root"
            return ""
        old = self.user
        self.user = "root"
        try:
            return self.command(args, stdin)
        finally:
            self.user = old

    def do_su(self, args, stdin):
        who = (self.opts(args)[1] or ["root"])[0]
        if who not in self.fs.users:
            self.code = 1
            return f"su: user {who} does not exist or the user entry does not contain all the required fields\n"

        def go(_):
            self.sess.log("privilege_escalation", kind="attack", command="su " + who)
            self._become(who)
            return ""
        return go("") if self.user == "root" else self._ask_password("Password: ", go, who)

    def do_passwd(self, args, _):
        who = (args or [self.user])[0]

        def second(pw):
            return "passwd: password updated successfully\n"

        def first(pw):
            self.sess.log("password_change", kind="attack", user=who, password=pw)
            return self._ask_password("Retype new password: ", second, who)
        return self._ask_password("New password: ", first, who)

    def do_chpasswd(self, args, stdin):
        self.sess.log("password_change", kind="attack", input=stdin[:500])

    def do_useradd(self, args, _):
        f = self.opts(args)[1]
        self._need_write("/etc/passwd")
        self.sess.log("account_created", kind="attack", args=args)
        if f:
            i = 1000 + len(self.fs.users)
            self.fs.users[f[-1]] = i
            self.fs.write("/etc/passwd", f"{f[-1]}:x:{i}:{i}::/home/{f[-1]}:/bin/bash\n".encode("latin1", "replace"), append=True)
            self.fs.mkdirs(self.fs.norm("/home/" + f[-1].replace("/", "")), owner=f[-1])
    do_adduser = do_useradd

    def do_crontab(self, args, stdin):
        p = "/var/spool/cron/crontabs/" + self.user
        if "-l" in args:
            n = self.fs.exists(p)
            self.code = int(n is None)
            return n.data.decode("latin1") if n else f"no crontab for {self.user}\n"
        if "-r" in args:
            return self.do_rm(["-f", p], "")
        f = self.opts(args)[1]
        body = self._read(f[0]) if f else stdin
        self.sess.log("persistence_attempt", kind="attack", file="crontab", content=body[:2000])
        self.fs.write(p, body.encode("latin1", "replace"), self.user)

    def do_systemctl(self, args, _):
        a = [x for x in args if not x.startswith("-")]
        if len(a) > 1 and a[0] in ("status", "is-active"):
            return "active\n" if a[0] == "is-active" else f"● {a[1]}.service - {a[1]}\n     Loaded: loaded (/lib/systemd/system/{a[1]}.service; enabled)\n     Active: active (running) since Mon 2024-11-12 03:12:44 UTC; 42 days ago\n   Main PID: 811\n"
        self.sess.log("service_change", kind="attack", args=args)
    do_service = do_systemctl

    def do_iptables(self, args, _):
        if "-L" in args or "-S" in args:
            return "Chain INPUT (policy ACCEPT)\ntarget     prot opt source               destination\n\nChain FORWARD (policy ACCEPT)\n\nChain OUTPUT (policy ACCEPT)\n"
        self.sess.log("firewall_change", kind="attack", args=args)
    do_ufw = do_iptables

    def do_apt(self, args, _):
        pk = " ".join(self.opts(args)[1][1:])
        if self.user != "root":
            self.code = 100
            return "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\n"
        return "Reading package lists... Done\nBuilding dependency tree... Done\n" + (f"E: Unable to locate package {pk}\n" if pk else "")
    do_apt_get = do_yum = do_dnf = do_apt

    # --- network clients (record, never connect) ----------------------------
    def _fake_ip(self, host):
        h = hashlib.sha256(host.encode()).digest()
        return host if re.fullmatch(r"[\d.]+", host) else f"{h[0] % 90 + 100}.{h[1]}.{h[2]}.{h[3] % 253 + 1}"

    def _fetch(self, tool, url, out):
        self.sess.log("download_attempt", kind="attack", tool=tool, url=url, saved_as=out)
        self.sess.hub.fetcher.submit(self.sess, url, tool)
        if not self.cfg["deception"]["fake_downloads"]:
            self.code = 4
            return None
        r = random.Random(url)
        script = re.search(r"\.(sh|py|pl|txt|php|html?)$", url.split("?")[0])
        # inert placeholder of plausible size
        body = b"#!/bin/sh\nexit 0\n" if script else b"\x7fELF\x01\x01\x01" + bytes(9) + bytes(r.getrandbits(8) for _ in range(r.randint(20000, 60000)))
        time.sleep(r.uniform(0.2, 0.9))
        return body

    def do_wget(self, args, _):
        url = next((x for x in args if not x.startswith("-") and ("." in x or "/" in x) and x not in self._vals(args, "-O", "-P", "-o")), None)
        if not url:
            self.code = 1
            return "wget: missing URL\nUsage: wget [OPTION]... [URL]...\n"
        full = url if "://" in url else "http://" + url
        host = full.split("/")[2].split(":")[0]
        name = (self._vals(args, "-O") or [posixpath.basename(full.split("?")[0].split("//", 1)[1].partition("/")[2]) or "index.html"])[0]
        quiet = any(x in ("-q", "-nv") or re.fullmatch(r"-\w*q\w*", x) for x in args)
        body = self._fetch("wget", full, name)
        head = f"--{time.strftime('%Y-%m-%d %H:%M:%S')}--  {full}\n" + (f"Resolving {host} ({host})... {self._fake_ip(host)}\n" if not re.fullmatch(r"[\d.]+", host) else "")
        head += f"Connecting to {host} ({host})|{self._fake_ip(host)}|:80... "
        if body is None:
            return "" if quiet else head + "failed: Connection timed out.\nRetrying.\n\n"
        if name == "-":
            return body.decode("latin1")
        d = (self._vals(args, "-P") or ["."])[0]
        err = self._write(posixpath.join(d, name), body)
        if err:
            return err.replace("bash:", "wget:")
        return "" if quiet else head + f"connected.\nHTTP request sent, awaiting response... 200 OK\nLength: {len(body)} ({len(body) // 1024}K) [application/octet-stream]\nSaving to: '{name}'\n\n{name:<20}100%[===================>]  {len(body) // 1024}K  --.-KB/s    in 0.1s\n\n{time.strftime('%Y-%m-%d %H:%M:%S')} (412 KB/s) - '{name}' saved [{len(body)}/{len(body)}]\n\n"

    @staticmethod
    def _vals(args, *names):
        return [args[i + 1] for i, x in enumerate(args[:-1]) if x in names or (x[0:1] == "-" and x[1:2] != "-" and any(x.endswith(n[1]) and len(n) == 2 for n in names) and len(x) > 2)]

    def do_curl(self, args, _):
        skip = set(self._vals(args, "-o", "-H", "-X", "-d", "-A", "-u", "-m"))
        url = next((x for x in args if not x.startswith("-") and x not in skip), None)
        if not url:
            self.code = 2
            return "curl: try 'curl --help' or 'curl --manual' for more information\n"
        full = url if "://" in url else "http://" + url
        name = (self._vals(args, "-o") or [posixpath.basename(full.split("?")[0]) if any(re.fullmatch(r"-\w*O\w*", x) for x in args) else None])[0]
        body = self._fetch("curl", full, name)
        if body is None:
            self.code = 28
            return f"curl: (28) Failed to connect to {full.split('/')[2]} port 80: Connection timed out\n"
        return self._write(name, body) if name else body.decode("latin1")

    def do_tftp(self, args, _):
        f = (self._vals(args, "-r", "-c") or [x for x in args if not x.startswith("-")] or ["file"])[0]
        host = next((x for x in args if re.fullmatch(r"[\d.]+", x)), "unknown")
        body = self._fetch("tftp", f"tftp://{host}/{f}", f)
        return "tftp: timeout\n" if body is None else self._write((self._vals(args, "-l") or [posixpath.basename(f)])[0], body)
    do_ftpget = do_tftp

    def _connect(self, tool, args):
        self.sess.log("outbound_connection", kind="attack", tool=tool, args=args)
        time.sleep(1)
        self.code = 1

    def do_nc(self, args, _):
        self._connect("nc", args)
        return ""
    do_ncat = do_netcat = do_telnet = do_socat = do_nc

    def do_ssh(self, args, _):
        self._connect("ssh", args)
        self.code = 255
        host = (self.opts(args)[1] or ["host"])[0].split("@")[-1]
        return f"ssh: connect to host {host} port 22: Connection timed out\n"
    do_scp = do_sftp = do_ssh

    def do_ping(self, args, _):
        h = (self.opts(args)[1] or ["localhost"])[-1]
        ip = self._fake_ip(h)
        return f"PING {h} ({ip}) 56(84) bytes of data.\n" + "".join(f"64 bytes from {ip}: icmp_seq={i} ttl=57 time={11 + i / 7:.1f} ms\n" for i in range(1, 4)) + f"\n--- {h} ping statistics ---\n3 packets transmitted, 3 received, 0% packet loss, time 2003ms\n"

    def do_mysql(self, args, _):
        self.sess.log("local_mysql_client", kind="attack", args=args)
        self.code = 1
        return "ERROR 1045 (28000): Access denied for user 'root'@'localhost' (using password: YES)\n"

    def do_vi(self, args, _):
        return ""
    do_vim = do_nano = do_vi

    def do_chroot(self, args, stdin):
        self.sess.log("container_escape_attempt", kind="attack", command="chroot " + " ".join(args))
        return self.command(args[1:], stdin) if len(args) > 1 else ""

    def do_nsenter(self, args, stdin):
        self.sess.log("container_escape_attempt", kind="attack", command="nsenter " + " ".join(args))
        rest = self.opts(args)[1]
        return self.command(rest[1:] if rest and rest[0].isdigit() else rest, stdin) if rest else ""

    def do_reboot(self, args, _):
        self.sess.log("reboot_attempt", kind="attack")
        raise Exit
    do_shutdown = do_halt = do_poweroff = do_reboot


class LineEditor:
    """Terminal line discipline: echo, backspace, ^C ^D ^U ^W, arrow-key history, tab completion."""

    def __init__(self, shell, send, echo=True):
        self.sh, self.send, self.echo = shell, send, echo
        self.rec = shell.sess.hub.record(shell.sess)
        self.buf, self.pos, self.esc, self.last_cr = "", None, "", False

    def out(self, text):
        text = text.replace("\r\n", "\n").replace("\n", "\r\n")
        if text:
            self.rec.write(text)
        self.send(text.encode("latin1", "replace"))

    def _redraw(self, new):
        if self.echo and not self.sh.secret:
            self.out("\b \b" * len(self.buf) + new)
        self.buf = new

    def feed(self, data):
        """Process raw bytes. Raises Exit when the session ends."""
        for c in data.decode("latin1"):
            if self.esc:
                self.esc += c
                if len(self.esc) >= 3 and (c.isalpha() or c == "~") or len(self.esc) > 8:
                    h = self.sh.history
                    if c in "AB" and h:
                        p = len(h) if self.pos is None else self.pos
                        p = max(0, p - 1) if c == "A" else min(len(h), p + 1)
                        self.pos = p
                        self._redraw(h[p] if p < len(h) else "")
                    self.esc = ""
                continue
            if c == "\n" and self.last_cr:
                self.last_cr = False
                continue
            self.last_cr = c == "\r"
            if c in "\r\n":
                line, self.buf, self.pos = self.buf, "", None
                if self.echo or self.sh.secret:
                    self.out("\n")
                try:
                    self.out(self.sh.run(line))
                except Exit as e:
                    self.out(e.out)
                    raise
                self.out(self.sh.prompt())
            elif c in "\x7f\x08":
                if self.buf:
                    self.buf = self.buf[:-1]
                    if self.echo and not self.sh.secret:
                        self.out("\b \b")
            elif c == "\x03":
                self.buf, self.sh.pending, self.sh.secret, self.sh.more = "", None, False, ""
                self.out("^C\n" + self.sh.prompt())
            elif c == "\x04":
                if not self.buf:
                    raise Exit
            elif c in "\x15\x17":
                self._redraw("" if c == "\x15" else self.buf.rstrip().rpartition(" ")[0] + (" " if " " in self.buf.strip() else ""))
            elif c == "\x1b":
                self.esc = c
            elif c == "\t":
                self._complete()
            elif c >= " " and len(self.buf) < 8192:
                self.buf += c
                if self.echo and not self.sh.secret:
                    self.out(c)

    def _complete(self):
        word = self.buf.rpartition(" ")[2]
        d, part = posixpath.split(word)
        n = self.sh.fs.exists(self.sh.path(d or "."))
        hits = sorted(k for k in (n.kids if n and n.type == "d" else ()) if k.startswith(part) and part)
        if len(hits) == 1:
            add = hits[0][len(part):] + ("/" if n.kids[hits[0]].type == "d" else " ")
            self.buf += add
            self.out(add)
