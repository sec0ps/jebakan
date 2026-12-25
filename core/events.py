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
Event hub. Services hand events to log_attack(); one writer thread stores them in SQLite
(what the console reads) and in logs/honeypot_attacks.json (same line format as 1.0.x).
Alerts, SIEM forwarding, geolocation and anomaly scoring run off the same stream, on
their own threads, so nothing an attacker does waits on the network.
"""

import collections
import datetime
import hashlib
import ipaddress
import json
import logging
import logging.handlers
import os
import queue
import re
import smtplib
import socket
import sqlite3
import ssl
import threading
import time
from email.message import EmailMessage

import requests

from core.fetch import Fetcher

log = logging.getLogger("honeypot.events")

SCHEMA = """
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL, service TEXT, ip TEXT, port INT,
  session TEXT, kind TEXT, command TEXT, risk REAL, anomaly INT, data TEXT);
CREATE INDEX IF NOT EXISTS ev_ts ON events(ts); CREATE INDEX IF NOT EXISTS ev_ip ON events(ip);
CREATE INDEX IF NOT EXISTS ev_session ON events(session); CREATE INDEX IF NOT EXISTS ev_kind ON events(kind, ts);
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, service TEXT, ip TEXT, port INT, start REAL, end REAL,
  username TEXT, authed INT DEFAULT 0, commands INT DEFAULT 0, risk REAL DEFAULT 0);
CREATE INDEX IF NOT EXISTS se_start ON sessions(start);
CREATE TABLE IF NOT EXISTS captures(id INTEGER PRIMARY KEY, sha256 TEXT, ts REAL, ip TEXT, service TEXT, session TEXT,
  name TEXT, size INT, source TEXT);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, ts REAL, type TEXT, ip TEXT, service TEXT, session TEXT, summary TEXT);
CREATE TABLE IF NOT EXISTS sources(ip TEXT PRIMARY KEY, geo TEXT, ts REAL);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT);
"""
MAX_DATA = 16384          # stored bytes of additional_data per event
INDICATORS = ("wget", "curl", "chmod", "base64", "eval", "/bin/sh", "nc ", "ncat", "/dev/tcp", "/etc/shadow", "crontab",
              "authorized_keys", "xmrig", "stratum+tcp", "xp_cmdshell", "powershell", "certutil", "iptables", "nohup", "history -c")
QUIET = ("system", "output")          # kinds that are not attacker actions
KIND_RISK = {"honeytoken": 0.9, "payload": 0.7, "attack": 0.5, "login": 0.4, "command": 0.2, "auth": 0.1}
FEATURES = 9


def clean(s):
    """Strip control characters so attacker input cannot drive the operator's terminal."""
    return re.sub(r"[\x00-\x08\x0a-\x1f\x7f-\x9f]", lambda m: "\\x%02x" % ord(m.group()), s)


class SafeFormatter(logging.Formatter):
    def format(self, record):
        text = super().format(record)
        return "\n".join(clean(l) for l in text.split("\n")) if record.exc_info else clean(text)


class Profile:
    """Rolling behaviour of one source, used for risk and anomaly scoring."""
    __slots__ = ("first", "count", "services", "commands", "auths", "indicators")

    def __init__(self, ts):
        self.first, self.count, self.services, self.commands = ts, 0, set(), set()
        self.auths = self.indicators = 0

    def feed(self, ev):
        self.count += 1
        self.services.add(ev["service"])
        if len(self.commands) < 500:
            self.commands.add(hash(ev["command"]))
        hits = sum(i in ev["text"] for i in INDICATORS)
        self.indicators += hits
        self.auths += ev["kind"] == "auth"
        age = max(ev["ts"] - self.first, 1.0)
        return hits, [self.count, age, self.count / max(age / 3600, 1 / 60), len(self.services), len(self.commands),
                      self.auths, self.indicators, hits, KIND_RISK.get(ev["kind"], 0)]


class EventHub:
    def __init__(self, cfg):
        self.cfg = cfg
        c = cfg.snapshot()
        self.log_dir = cfg.resolve(c["logging"]["dir"])
        self.db_path = cfg.resolve(c["storage"]["db_path"])
        self.capture_dir = cfg.resolve(c["storage"]["capture_dir"])
        for d in (self.log_dir, os.path.dirname(self.db_path), self.capture_dir):
            os.makedirs(d, mode=0o700, exist_ok=True)
        with self.db() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            # sessions left open by a crash never got an end time
            db.execute("UPDATE sessions SET end=start WHERE end IS NULL")
            # event ids restart if this database is deleted; the stream id lets a central server tell the two apart
            db.execute("INSERT OR IGNORE INTO meta VALUES('stream', lower(hex(randomblob(16))))")
        os.chmod(self.db_path, 0o600)
        self.q = queue.Queue(20000)
        self.dropped = 0
        self.started = time.time()
        self.running = True
        self.profiles = collections.OrderedDict()
        self.model = None
        self.geo_q, self.geo_cache, self.geo_pause = queue.Queue(1000), {}, 0
        self.alert_q, self.alert_last, self.hits = queue.Queue(1000), {}, {}
        self.capture_lock = threading.Lock()
        self.delivery_error = {}
        self.fetcher = Fetcher(cfg, self)
        self.tty_dir = os.path.join(os.path.dirname(self.db_path), "tty")
        os.makedirs(self.tty_dir, mode=0o700, exist_ok=True)
        self.stopped = threading.Event()
        rot = c["logging"]["rotation"]
        self.jsonl = logging.handlers.RotatingFileHandler(
            os.path.join(self.log_dir, "honeypot_attacks.json"),
            maxBytes=rot["max_size_mb"] * 1048576 if rot["enabled"] else 0, backupCount=rot["backup_count"])
        self.jsonl.setFormatter(logging.Formatter("%(message)s"))
        self.writer = threading.Thread(target=self._writer, daemon=True)
        self.writer.start()
        loops = [self._geo_loop, self._alert_loop, self._siem_loop, self._prune_loop]
        if c["analytics"]["enabled"]:
            loops.append(self._ml_loop)
        for fn in loops:
            threading.Thread(target=fn, daemon=True).start()

    def db(self):
        """One short-lived connection per call site; WAL lets readers run beside the writer."""
        db = sqlite3.connect(self.db_path, timeout=10)
        db.row_factory = sqlite3.Row
        return _Closing(db)

    # --- intake -------------------------------------------------------------
    def _put(self, item):
        try:
            self.q.put_nowait(item)
        except queue.Full:
            self.dropped += 1

    def log_attack(self, service, attacker_ip, attacker_port, command, additional_data=None, kind="info", session=None):
        data = additional_data or {}
        blob = json.dumps(data, default=str)
        if len(blob) > MAX_DATA:
            data = {"truncated": True, "size": len(blob), "preview": blob[:MAX_DATA]}
        self._put(("event", {"ts": time.time(), "service": service, "ip": attacker_ip, "port": attacker_port,
                             "command": str(command)[:4096], "data": data, "kind": kind, "session": session,
                             "text": (str(command)[:4096] + " " + blob[:8192]).lower()}))

    def session_open(self, s):
        self._put(("open", (s.id, s.service, s.ip, s.port, time.time())))

    def session_close(self, s):
        self._put(("close", (time.time(), s.id)))

    def record(self, sess):
        """Terminal recording for one interactive session (asciicast v2, plays in asciinema)."""
        return Recorder(os.path.join(self.tty_dir, sess.id + ".cast"), self)

    def capture(self, sess, data, name, source, scan=True):
        """Store an attacker-supplied file by hash, never executable. Returns the hash, or None if over the limits."""
        st = self.cfg.data["storage"]
        if not data:
            return None
        sha = hashlib.sha256(data).hexdigest()
        path = os.path.join(self.capture_dir, sha)
        note = {"name": name, "size": len(data), "sha256": sha, "source": source}
        if len(data) > st["max_capture_mb"] * 1048576:
            sess.log("payload_too_large", kind="payload", **note)
            return None
        with self.capture_lock:
            if not os.path.exists(path):
                total = sum(e.stat().st_size for e in os.scandir(self.capture_dir))
                if total + len(data) > st["max_capture_total_mb"] * 1048576:
                    sess.log("payload_storage_full", kind="payload", **note)
                    return None
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "wb") as f:
                    f.write(data)
        self._put(("capture", (sha, time.time(), sess.ip, sess.service, sess.id, name[:300], len(data), source)))
        sess.log("payload_captured", kind="payload", **note)
        if scan:                      # a dropped script usually names the next stage
            self.fetcher.scan(sess, data)
        return sha

    # --- writer -------------------------------------------------------------
    def _writer(self):
        db = sqlite3.connect(self.db_path, timeout=30)
        while True:
            batch = [self.q.get()]
            while len(batch) < 500:
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break
            stop = None in batch
            try:
                with db:
                    for item in batch:
                        if item:
                            self._store(db, *item)
            except Exception:
                log.exception("event write failed")
            for _ in batch:
                self.q.task_done()
            if stop:
                db.close()
                return

    def _store(self, db, what, v):
        if what == "open":
            db.execute("INSERT OR IGNORE INTO sessions(id,service,ip,port,start) VALUES(?,?,?,?,?)", v)
        elif what == "close":
            db.execute("UPDATE sessions SET end=? WHERE id=?", v)
        elif what == "capture":
            db.execute("INSERT INTO captures(sha256,ts,ip,service,session,name,size,source) VALUES(?,?,?,?,?,?,?,?)", v)
        else:
            self._store_event(db, v)

    def _store_event(self, db, ev):
        ev["risk"], ev["anomaly"] = (0.0, 0) if ev["kind"] in QUIET else self._score(ev)
        db.execute("INSERT INTO events(ts,service,ip,port,session,kind,command,risk,anomaly,data) VALUES(?,?,?,?,?,?,?,?,?,?)",
                   (ev["ts"], ev["service"], ev["ip"], ev["port"], ev["session"], ev["kind"], ev["command"], ev["risk"],
                    ev["anomaly"], json.dumps(ev["data"], default=str)))
        if ev["kind"] == "output":
            return
        if ev["session"]:
            db.execute("UPDATE sessions SET commands=commands+?, risk=MAX(risk,?) WHERE id=?",
                       (ev["kind"] == "command", ev["risk"], ev["session"]))
            if ev["kind"] in ("auth", "login"):
                db.execute("UPDATE sessions SET username=COALESCE(?,username), authed=MAX(authed,?) WHERE id=?",
                           (ev["data"].get("username"), ev["kind"] == "login", ev["session"]))
        self.jsonl.emit(logging.makeLogRecord({"msg": self._line(ev)}))
        if ev["kind"] != "system":
            if ev["ip"] not in self.geo_cache:
                self._want_geo(ev["ip"])
            self._check_alerts(db, ev)

    def _line(self, ev):
        d = {"timestamp": datetime.datetime.fromtimestamp(ev["ts"]).isoformat(), "service": ev["service"],
             "attacker_ip": ev["ip"], "attacker_port": ev["port"], "command": ev["command"], "event": ev["kind"],
             "session_id": ev["session"], "risk_score": ev["risk"], "is_anomaly": ev["anomaly"]}
        if self.geo_cache.get(ev["ip"]):
            d["geolocation"] = self.geo_cache[ev["ip"]]
        if ev["data"]:
            d["additional_data"] = ev["data"]
        return json.dumps(d, default=str)

    # --- scoring ------------------------------------------------------------
    def _score(self, ev):
        p = self.profiles.pop(ev["ip"], None) or Profile(ev["ts"])
        self.profiles[ev["ip"]] = p
        if len(self.profiles) > 20000:
            self.profiles.popitem(last=False)
        hits, vec = p.feed(ev)
        risk = KIND_RISK.get(ev["kind"], 0) + min(0.4, hits * 0.15) + (0.2 if len(p.services) > 3 else 0.1 if len(p.services) > 1 else 0)
        anomaly = 0
        if self.model is not None:
            try:
                anomaly = int(self.model.predict([vec])[0] < 0)
            except Exception:
                log.exception("anomaly model failed, disabling it")
                self.model = None
        return round(min(1.0, risk + 0.1 * anomaly), 2), anomaly

    def _ml_loop(self):
        """Retrain hourly on recorded events, replayed through fresh profiles so live ones are untouched."""
        try:
            from sklearn.ensemble import IsolationForest
        except Exception as e:
            log.warning("scikit-learn unavailable (%s); anomaly detection is off, rule-based risk still applies", e)
            return
        while self.running:
            try:
                with self.db() as db:
                    rows = db.execute("SELECT ts,service,ip,kind,command,data FROM events WHERE kind NOT IN ('system','output') ORDER BY id DESC LIMIT 20000").fetchall()
                if len(rows) >= 200:
                    prof, X = {}, []
                    for r in reversed(rows):
                        ev = dict(r, text=(r["command"] + " " + r["data"][:8192]).lower())
                        X.append(prof.setdefault(r["ip"], Profile(r["ts"])).feed(ev)[1])
                    self.model = IsolationForest(n_estimators=50, contamination=0.05, random_state=42).fit(X)
                    log.info("Anomaly model trained on %d events", len(X))
            except Exception:
                log.exception("model training failed")
            self.stopped.wait(3600)

    # --- alerts -------------------------------------------------------------
    def _check_alerts(self, db, ev):
        a, typ, summary = self.cfg.data["alerts"], None, ""
        if ev["kind"] == "honeytoken":
            typ, summary = "honeytoken", f"planted credential or file used: {ev['command']}"
        elif ev["command"] == "payload_captured":
            typ, summary = "payload", f"file captured: {ev['data'].get('name')} ({ev['data'].get('size')} bytes)"
        elif ev["kind"] == "login":
            typ, summary = "login_success", f"logged in as {ev['data'].get('username') or '(no user)'}"
        elif ev["kind"] == "connection":
            t = a["threshold"]
            h = self.hits.setdefault(ev["ip"], collections.deque(maxlen=t["connection_count"]))
            if h.maxlen != t["connection_count"]:
                h = self.hits[ev["ip"]] = collections.deque(h, maxlen=t["connection_count"])
            h.append(ev["ts"])
            if len(self.hits) > 20000:
                self.hits.clear()
            if len(h) == h.maxlen and ev["ts"] - h[0] <= t["time_window"]:
                typ, summary = "threshold", f"{len(h)} connections in {t['time_window']}s"
                h.clear()
        if typ not in a["on"]:
            return
        key = (typ, ev["ip"])
        if ev["ts"] - self.alert_last.get(key, 0) < a["min_interval"]:
            return
        if len(self.alert_last) > 20000:
            self.alert_last.clear()
        self.alert_last[key] = ev["ts"]
        db.execute("INSERT INTO alerts(ts,type,ip,service,session,summary) VALUES(?,?,?,?,?,?)",
                   (ev["ts"], typ, ev["ip"], ev["service"], ev["session"], summary))
        alert = {"timestamp": datetime.datetime.fromtimestamp(ev["ts"]).isoformat(), "alert_type": typ, "source_ip": ev["ip"],
                 "service": ev["service"], "session_id": ev["session"], "summary": summary}
        log.warning("ALERT %s from %s on %s: %s", typ, ev["ip"], ev["service"], summary)
        try:
            self.alert_q.put_nowait(alert)
        except queue.Full:
            pass

    def deliver(self, alert, channel):
        a = self.cfg.snapshot()["alerts"]
        text = f"Jebakan {alert['alert_type']}: {alert['source_ip']} on {alert['service']}. {clean(alert['summary'])}"
        if channel == "webhook":
            requests.post(a["webhook"]["url"], json=dict(alert, text=text), timeout=10).raise_for_status()
        else:
            m, e = EmailMessage(), a["email"]
            m["Subject"], m["From"], m["To"] = text[:150], e["from_address"], ", ".join(e["to_addresses"])
            m.set_content(json.dumps(alert, indent=2))
            with smtplib.SMTP(e["smtp_server"], e["smtp_port"], timeout=15) as s:
                if e["use_tls"]:
                    s.starttls(context=ssl.create_default_context())
                if e["username"]:
                    s.login(e["username"], e["password"])
                s.send_message(m)

    def _alert_loop(self):
        while self.running:
            alert = self.alert_q.get()
            try:
                with open(os.path.join(self.log_dir, "alerts.json"), "a") as f:
                    f.write(json.dumps(alert) + "\n")
            except OSError as e:
                log.error("alerts.json: %s", e)
            for ch in ("webhook", "email"):
                if self.cfg.data["alerts"][ch]["enabled"]:
                    try:
                        self.deliver(alert, ch)
                        self.delivery_error.pop(ch, None)
                    except Exception as e:
                        self.delivery_error[ch] = str(e)[:200]
                        log.error("%s alert not delivered: %s", ch, e)

    # --- SIEM ---------------------------------------------------------------
    def _siem_loop(self):
        """Forward from the event table. The last id sent is stored, so an outage delays events instead of losing them."""
        while self.running:
            s = dict(self.cfg.data["siem-server"])
            if not s.get("enabled") or not s.get("ip_address"):
                self.delivery_error.pop("siem", None)
                self.stopped.wait(5)
                continue
            try:
                with self.db() as db:
                    row = db.execute("SELECT v FROM meta WHERE k='siem_last'").fetchone()
                    last = int(row[0]) if row else 0
                    rows = db.execute("SELECT * FROM events WHERE id>? AND kind!='output' ORDER BY id LIMIT 500", (last,)).fetchall()
                if rows:
                    with socket.create_connection((s["ip_address"], int(s["port"])), 5) as sock:
                        for r in rows:
                            sock.sendall((self._line(dict(r, data=json.loads(r["data"]))) + "\n").encode())
                    with self.db() as db:
                        db.execute("INSERT OR REPLACE INTO meta VALUES('siem_last',?)", (str(rows[-1]["id"]),))
                self.delivery_error.pop("siem", None)
                self.stopped.wait(0.2 if len(rows) == 500 else 3)
            except Exception as e:
                self.delivery_error["siem"] = str(e)[:200]
                self.stopped.wait(30)

    # --- geolocation --------------------------------------------------------
    def _want_geo(self, ip):
        if len(self.geo_cache) > 50000:
            self.geo_cache.clear()
        self.geo_cache[ip] = {}
        try:
            if self.cfg.data["network"]["geo_api_key"] and ipaddress.ip_address(ip).is_global:
                self.geo_q.put_nowait(ip)
        except (ValueError, queue.Full):
            pass

    def _geo_loop(self):
        while self.running:
            ip = self.geo_q.get()
            key = self.cfg.data["network"]["geo_api_key"]
            if not key or time.time() < self.geo_pause:
                self.geo_cache.pop(ip, None)          # ask again next time this source shows up
                continue
            try:
                with self.db() as db:
                    row = db.execute("SELECT geo FROM sources WHERE ip=? AND ts>?", (ip, time.time() - 30 * 86400)).fetchone()
                if row:
                    self.geo_cache[ip] = json.loads(row[0])
                    continue
                r = requests.get("https://api.ipgeolocation.io/v2/ipgeo", params={"apiKey": key, "ip": ip}, timeout=5)
                if r.status_code in (401, 429):
                    self.geo_pause = time.time() + 300
                    self.delivery_error["geolocation"] = f"API returned {r.status_code}; retrying in 5 minutes"
                    self.geo_cache.pop(ip, None)
                    continue
                r.raise_for_status()
                d = r.json()
                loc, asn = d.get("location") or d, d.get("asn") or {}
                geo = {"country": loc.get("country_name"), "city": loc.get("city"), "isp": d.get("isp"),
                       "asn": asn.get("organization") if isinstance(asn, dict) else asn,
                       "latitude": loc.get("latitude"), "longitude": loc.get("longitude")}
                self.geo_cache[ip] = geo = {k: v for k, v in geo.items() if v}
                with self.db() as db:
                    db.execute("INSERT OR REPLACE INTO sources VALUES(?,?,?)", (ip, json.dumps(geo), time.time()))
                self.delivery_error.pop("geolocation", None)
            except Exception as e:
                # requests puts the full URL, API key included, in its messages
                self.delivery_error["geolocation"] = type(e).__name__

    def _prune_loop(self):
        while self.running:
            try:
                cut = time.time() - self.cfg.data["storage"]["retention_days"] * 86400
                with self.db() as db:
                    for t, col in (("events", "ts"), ("sessions", "start"), ("alerts", "ts"), ("captures", "ts")):
                        db.execute(f"DELETE FROM {t} WHERE {col}<?", (cut,))
                    keep = {r[0] for r in db.execute("SELECT DISTINCT sha256 FROM captures")}
                for e in os.scandir(self.capture_dir):
                    if e.name not in keep and e.stat().st_mtime < cut:
                        os.unlink(e.path)
                for e in os.scandir(self.tty_dir):
                    if e.stat().st_mtime < cut:
                        os.unlink(e.path)
            except Exception:
                log.exception("prune failed")
            self.stopped.wait(21600)

    def close(self):
        self.running = False
        self.stopped.set()
        self.q.put(None)
        self.writer.join(5)


class Recorder:
    """Writes what the terminal showed, with timing. Stops quietly at its size limits."""
    MAX_FILE, MAX_TOTAL = 2 << 20, 512 << 20

    def __init__(self, path, hub):
        self.start, self.left, self.f = time.time(), self.MAX_FILE, None
        try:
            if not os.path.exists(path):
                if sum(e.stat().st_size for e in os.scandir(hub.tty_dir)) > self.MAX_TOTAL:
                    return
                self.f = os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", buffering=1)
                self.f.write(json.dumps({"version": 2, "width": 80, "height": 24, "timestamp": int(self.start)}) + "\n")
        except OSError as e:
            log.error("terminal recording: %s", e)

    def write(self, text):
        if self.f and self.left > 0:
            line = json.dumps([round(time.time() - self.start, 3), "o", text[:65536]]) + "\n"
            self.left -= len(line)
            try:
                self.f.write(line)
            except OSError:
                self.f = None

    def close(self):
        if self.f:
            self.f.close()
            self.f = None


class _Closing:
    """sqlite3's context manager commits but does not close; this does both."""

    def __init__(self, db):
        self.dbc = db

    def __enter__(self):
        return self.dbc

    def __exit__(self, et, ev, tb):
        try:
            if et is None:
                self.dbc.commit()
        finally:
            self.dbc.close()
