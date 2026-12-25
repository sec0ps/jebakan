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
#!/usr/bin/env python3
"""
Jebakan entry point.

    python3 jebakan.py              start the enabled services and the web console

The first run builds a private virtual environment in ~/.cache/va-pt/venvs/jebakan and re-executes
inside it. Nothing is installed system-wide. Everything above main() uses only the standard library.
"""

import argparse
import hashlib
import json
import logging
import logging.handlers
import os
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
# Central, user-owned venv location shared with the va-pt tools, kept out of the execution
# directory and the repo tree. Override the base with VA_PT_VENV.
VENV_DIR = os.path.join(
    os.environ.get("VA_PT_VENV") or os.path.join(
        os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache"),
        "va-pt", "venvs"),
    "jebakan")
REMOTE_COMMIT_URL = "https://api.github.com/repos/sec0ps/jebakan/commits/main"


def fatal(msg):
    print(f"error: {msg}", file=sys.stderr)
    raise SystemExit(1)


# =============================================================================
# Runtime venv bootstrap
# =============================================================================
def ensure_runtime(venv):
    """Build the venv if needed, keep it in step with requirements*.txt, and re-exec inside it."""
    if sys.version_info < (3, 9):
        fatal("Python 3.9 or later is required")
    if os.path.realpath(sys.prefix) == os.path.realpath(venv):
        return
    if os.geteuid() == 0:
        # an interpreter on a path another user can write to is a local privilege-escalation surface
        p = venv
        while not os.path.exists(p):
            p = os.path.dirname(p)
        if os.stat(p).st_uid != 0:
            fatal(f"running as root, but {p} belongs to another user. Run without sudo, or set VA_PT_VENV to a root-owned folder")
    reqs = [os.path.join(BASE, f) for f in ("requirements.txt", "requirements-ml.txt")]
    try:
        want = [sys.version.replace("\n", " "), hashlib.sha256(b"".join(open(r, "rb").read() for r in reqs)).hexdigest()]
    except OSError as e:
        fatal(e)
    py, stamp = os.path.join(venv, "bin", "python"), os.path.join(venv, ".va-pt-requirements.sha256")
    try:
        with open(stamp) as f:
            have = f.read().splitlines()
    except OSError:
        have = []
    if have != want:
        print(f"runtime: preparing {venv} (first run or changed requirements)", file=sys.stderr)
        if have[:1] != want[:1]:                 # missing, interrupted, or built by another Python
            os.makedirs(os.path.dirname(venv), exist_ok=True)
            r = subprocess.run([sys.executable, "-m", "venv", "--clear", venv], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            if r.returncode:
                shutil.rmtree(venv, ignore_errors=True)
                hint = "\nOn Ubuntu or Debian: sudo apt install python3-venv" if "ensurepip" in r.stdout else ""
                fatal(f"could not create the virtual environment:\n{r.stdout.strip()}{hint}")
        pip = [py, "-m", "pip", "install", "-q", "--disable-pip-version-check", "-r"]
        if subprocess.run(pip + [reqs[0]]).returncode:
            fatal("could not install the required packages (see pip's output above)")
        if subprocess.run(pip + [reqs[1]]).returncode:
            print("runtime: scikit-learn did not install; continuing without anomaly detection", file=sys.stderr)
        with open(stamp, "w") as f:
            f.write("\n".join(want) + "\n")
    os.execv(py, [py, os.path.join(BASE, "jebakan.py")] + sys.argv[1:])


# =============================================================================
# Command line
# =============================================================================
def parse_args():
    p = argparse.ArgumentParser(description="Jebakan honeypot")
    p.add_argument("-c", "--config", default=os.path.join(BASE, "config", "honeypot.json"), help="configuration file")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    p.add_argument("-d", "--daemon", action="store_true", help="run in the background")
    p.add_argument("--stop", action="store_true", help="stop the background instance")
    p.add_argument("--status", action="store_true", help="say whether a background instance is running")
    p.add_argument("--services", help="comma-separated services to run this time, or 'all'")
    p.add_argument("--interaction", choices=["low", "medium", "high"], help="set and save the interaction level for every service")
    p.add_argument("--set", action="append", default=[], metavar="KEY=VALUE", help="set and save a setting, e.g. --set services.ssh.port=22 --set web.port=9000")
    p.add_argument("--web-bind", metavar="ADDRESS", help="set and save where the console listens: an interface name such as eth0, or an IP address (default 127.0.0.1)")
    p.add_argument("--web-port", type=int, metavar="PORT", help="set and save the console port")
    p.add_argument("--enroll", metavar="TOKEN", help="connect this honeypot to a central server (- reads the token from standard input)")
    p.add_argument("--unenroll", action="store_true", help="disconnect from the central server")
    p.add_argument("--no-web", action="store_true", help="run without the web console")
    p.add_argument("--new-token", action="store_true", help="make a new console sign-in link now. It also cancels a console password")
    p.add_argument("--update", action="store_true", help="update from GitHub (fast-forward only, refuses if there are local changes)")
    p.add_argument("--version", action="store_true", help="print the version (the Git commit) and exit")
    p.add_argument("--setup-only", action="store_true", help="build the virtual environment and configuration, then exit")
    p.add_argument("--no-venv", action="store_true", help="use the current interpreter and its packages")
    p.add_argument("--venv-dir", default=VENV_DIR, help=argparse.SUPPRESS)
    p.add_argument("-n", "--no-prompt", action="store_true", help=argparse.SUPPRESS)     # 1.0.x compatibility: there is no prompt now
    return p.parse_args()


def commit():
    """Full commit id this copy was made from, or "".

    Read from .git directly: the git command refuses when the checkout belongs to another user,
    which is the case for /opt/jebakan. A ZIP from GitHub has no .git, but GitHub fills the commit
    into version.txt (see .gitattributes).
    """
    def read(*p):
        try:
            with open(os.path.join(*p)) as f:
                return f.read().strip()
        except OSError:
            return ""
    git = os.path.join(BASE, ".git")
    if os.path.isfile(git):                                   # a linked worktree
        git = os.path.join(BASE, read(git).partition("gitdir: ")[2])
    head = read(git, "HEAD")
    if head.startswith("ref: "):
        ref = head[5:]
        common = os.path.join(git, read(git, "commondir") or ".")
        head = read(git, ref) or read(common, ref) or next((l.split()[0] for l in read(common, "packed-refs").splitlines() if l.endswith(" " + ref)), "")
    head = head or read(BASE, "version.txt")
    return head if len(head) == 40 and all(c in "0123456789abcdef" for c in head) else ""


def version():
    """Short commit id, marked when tracked files differ from that commit."""
    c = commit()
    if not c:
        return "unversioned"
    try:
        r = subprocess.run(["git", "-C", BASE, "status", "--porcelain", "--untracked-files=no"], capture_output=True, text=True, timeout=10)
        changed = os.path.exists(os.path.join(BASE, ".git")) and r.returncode == 0 and r.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        changed = False
    return c[:7] + ("+local" if changed else "")


def update():
    """Update a git checkout. Never discards local work: config, logs and captures live in this tree."""
    git = lambda *a: subprocess.run(["git", "-C", BASE, *a], capture_output=True, text=True)
    if git("rev-parse", "--is-inside-work-tree").returncode:
        fatal("this copy is not a git checkout")
    if git("status", "--porcelain", "--untracked-files=no").stdout.strip():
        fatal("there are local changes; commit or stash them first")
    r = git("pull", "--ff-only")
    if r.returncode:
        fatal("update failed: " + (r.stderr or r.stdout).strip())
    print(r.stdout.strip(), f"\nNow at version {version()}. Restart Jebakan to use it.")


def notify_update(log):
    """Say so when main on GitHub has a commit this copy does not."""
    here = commit()
    if not here:
        return
    try:
        req = urllib.request.Request(REMOTE_COMMIT_URL, headers={"Accept": "application/vnd.github.sha", "User-Agent": "jebakan"})
        with urllib.request.urlopen(req, timeout=5) as r:
            latest = r.read(64).decode().strip()
        if latest == here or len(latest) != 40:
            return
        try:                                                  # a copy with unpushed commits is ahead, not behind
            if subprocess.run(["git", "-C", BASE, "merge-base", "--is-ancestor", latest, "HEAD"], capture_output=True, timeout=10).returncode == 0:
                return
        except (OSError, subprocess.SubprocessError):
            pass
        log.info("Commit %s is available (this is %s). Run: python3 jebakan.py --update", latest[:7], here[:7])
    except Exception:
        log.debug("update check failed", exc_info=True)


def running_pid(pid_file):
    try:
        with open(pid_file) as f:
            pid = int(f.read())
        os.kill(pid, 0)
        with open(f"/proc/{pid}/cmdline", "rb") as f:         # the number may have been reused since
            return pid if b"jebakan.py" in f.read() else None
    except (OSError, ValueError):
        return None


def daemonize(log_path):
    if os.fork():
        os._exit(0)
    os.setsid()
    if os.fork():
        os._exit(0)
    os.umask(0o077)
    sys.stdout.flush()
    sys.stderr.flush()
    fd = os.open(log_path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    null = os.open(os.devnull, os.O_RDONLY)
    os.dup2(null, 0)
    os.dup2(fd, 1)
    os.dup2(fd, 2)


def set_values(cfg, args):
    """Apply --set, --web-*, and --interaction through the same validation the console uses."""
    from core.config import SECTION_SCHEMA, SERVICE_SCHEMA, bind_address, validate
    for item in args.set:
        key, eq, raw = item.partition("=")
        if not eq:
            fatal(f"--set needs KEY=VALUE, got {item!r}")
        try:
            val = json.loads(raw)
        except ValueError:
            val = raw
        parts = key.split(".")
        try:
            if parts[0] == "services" and len(parts) == 3 and parts[1] in SERVICE_SCHEMA:
                typ = {k: t for k, t, _, _ in SERVICE_SCHEMA[parts[1]]}.get(parts[2], "")
                cfg.update_service(parts[1], {parts[2]: raw if typ in ("str", "level") or typ.startswith("choice") else val})
            elif parts[0] == "web" and len(parts) == 2 and parts[1] in ("bind_ip", "port", "session_minutes"):
                if parts[1] == "bind_ip":
                    val = raw.strip()
                    bind_address(val)
                else:
                    val = validate({"port": "port", "session_minutes": "int:5:10080"}[parts[1]], raw, key)
                cfg.data["web"][parts[1]] = val
                cfg.save()
            elif parts[0] in SECTION_SCHEMA and len(parts) > 1:
                sub = ".".join(parts[1:])
                typ = {k: t for k, t, _, _ in SECTION_SCHEMA[parts[0]]}.get(sub, "")
                cfg.update_section(parts[0], {sub: raw if typ in ("str", "secret", "ip", "ipopt", "url") else val})
            else:
                fatal(f"unknown setting: {key}")
        except ValueError as e:
            fatal(e)
        print(f"Saved {key}")
    if args.web_bind or args.web_port:
        try:
            if args.web_bind:
                bind_address(args.web_bind.strip())                  # checks it; the name itself is saved
                cfg.data["web"]["bind_ip"] = args.web_bind.strip()
            if args.web_port:
                cfg.data["web"]["port"] = validate("port", args.web_port, "--web-port")
        except ValueError as e:
            fatal(e)
        cfg.save()
    if args.interaction:
        for n in SERVICE_SCHEMA:
            cfg.update_service(n, {"interaction_level": args.interaction})


def main():
    args = parse_args()
    if args.version:
        return print(version())
    if args.update:
        return update()
    if not args.no_venv:
        ensure_runtime(os.path.abspath(args.venv_dir))
    sys.path.insert(0, BASE)

    from core.config import SERVICE_SCHEMA, Config
    from core.events import EventHub, SafeFormatter
    from core.manager import Manager
    from core.central import Central, CentralError, Identity, enroll
    from core.web import Access, Console, console_url

    os.umask(0o077)
    cfg = Config(os.path.abspath(args.config), BASE)
    conf_dir = os.path.dirname(cfg.path)
    pid_file = os.path.join(conf_dir, "jebakan.pid")
    pid = running_pid(pid_file)
    if args.status:
        print(f"Running (PID {pid})" if pid else "Not running")
        raise SystemExit(0 if pid else 1)
    if args.stop:
        if not pid:
            print("Not running")
            return
        os.kill(pid, signal.SIGTERM)
        for _ in range(100):
            if not running_pid(pid_file):
                print(f"Stopped (PID {pid})")
                return
            time.sleep(0.1)
        fatal(f"PID {pid} is still shutting down")
    access = Access(cfg)
    if args.new_token and not pid:
        access.new_token()                                            # cancels a password
        return print("Sign-in uses a link again. Start Jebakan to get it.")
    set_values(cfg, args)
    c = cfg.snapshot()

    def sign_in_link():
        """A fresh token on every start, unless the operator chose a password."""
        try:
            url = console_url(c["web"])
        except ValueError as e:                                       # the interface is missing or has no address yet
            return f"\nWeb console: {e}\n"
        return f"\nWeb console: {url}\nSign in with your password.\n" if access.method() == "password" else f"\nWeb console: {url}#token={access.new_token()}\n"

    if args.new_token and pid:
        access.new_token()                                            # a running instance uses it at once
        return print(sign_in_link())
    for d in (conf_dir, cfg.resolve(c["logging"]["dir"]), os.path.dirname(cfg.resolve(c["storage"]["db_path"]))):
        os.makedirs(d, exist_ok=True)
        if d.startswith(BASE + os.sep) and not os.path.exists(os.path.join(d, ".gitignore")):
            with open(os.path.join(d, ".gitignore"), "w") as f:      # credentials and captures must not be committed
                f.write("*\n")
    central_dir = os.path.join(os.path.dirname(cfg.resolve(c["storage"]["db_path"])), "central")
    if args.enroll or args.unenroll:                                  # a running instance notices within a second or two
        if args.unenroll:
            Identity(central_dir).wipe()
            print("Disconnected from the central server. The server still lists this honeypot until it is removed there.")
        if args.enroll:
            try:
                state = enroll(central_dir, sys.stdin.read() if args.enroll == "-" else args.enroll, version())
            except CentralError as e:
                fatal(e)
            print(f"Connected to {state['url']} as {state['honeypot_id']}")
        return None if pid else print("Start Jebakan to begin reporting.") if args.enroll else None
    if args.setup_only:
        return print("Setup complete.")
    if pid:
        fatal(f"already running (PID {pid}); use --stop first")
    if args.services:
        names = list(SERVICE_SCHEMA) if args.services.strip().lower() == "all" else [s.strip().lower() for s in args.services.split(",") if s.strip()]
        bad = [n for n in names if n not in SERVICE_SCHEMA]
        if bad:
            fatal(f"unknown service: {', '.join(bad)}. Choose from {', '.join(SERVICE_SCHEMA)}")
    else:
        names = [n for n, s in c["services"].items() if s["enabled"]]

    log_dir = cfg.resolve(c["logging"]["dir"])
    if args.daemon:
        print(f"Starting in the background. Log: {os.path.join(log_dir, 'jebakan.log')}")
        if not args.no_web:
            print(sign_in_link())
        daemonize(os.path.join(log_dir, "daemon.out"))
    root = logging.getLogger()
    root.setLevel(logging.DEBUG if args.verbose else c["logging"]["level"])
    fmt = SafeFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    handlers = [logging.handlers.RotatingFileHandler(os.path.join(log_dir, "jebakan.log"), maxBytes=c["logging"]["rotation"]["max_size_mb"] * 1048576, backupCount=c["logging"]["rotation"]["backup_count"])]
    if c["logging"]["console"] and not args.daemon:
        handlers.append(logging.StreamHandler())
    for h in handlers:
        h.setFormatter(fmt)
        root.addHandler(h)
    logging.getLogger("urllib3").setLevel(logging.INFO)              # debug lines would include the geolocation key
    log = logging.getLogger("honeypot")

    done = threading.Event()
    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, lambda *_: done.set())
    with open(pid_file, "w") as f:
        f.write(str(os.getpid()))
    if os.geteuid() == 0:
        log.warning("Running as root. An ordinary user is safer: keep high ports and redirect the real ones to them.")
    hub = EventHub(cfg)
    mgr = Manager(cfg, hub)
    central = Central(cfg, hub, mgr, version(), central_dir)
    console = None
    try:
        for n in names:
            mgr.start(n)
        if not args.no_web:
            try:
                console = Console(cfg, hub, mgr, version(), central)
                threading.Thread(target=console.serve_forever, daemon=True).start()
                log.info("Web console: %s", console.url)
            except (OSError, ValueError) as e:
                log.error("Web console not started on %s port %s: %s", c["web"]["bind_ip"], c["web"]["port"], getattr(e, "strerror", None) or e)
        if not mgr.active and not console:
            log.error("Nothing started")
            raise SystemExit(1)
        log.info("Jebakan %s: %d of %d services running. Ctrl+C to stop.", version(), len(mgr.active), len(names))
        if console and not args.daemon:                               # printed, not logged: the log file must not hold a working token
            print(sign_in_link(), flush=True)
        threading.Thread(target=notify_update, args=(log,), daemon=True).start()
        done.wait()
        log.info("Shutting down")
    finally:
        if console:
            console.shutdown()
        central.close()
        mgr.stop_all()
        hub.close()
        if os.path.exists(pid_file):
            os.remove(pid_file)


if __name__ == "__main__":
    main()
