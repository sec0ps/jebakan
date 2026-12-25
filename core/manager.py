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
Service manager: starts, stops and reconfigures services while the honeypot runs.
"""

import importlib
import logging
import threading

from core.vfs import VFSStore

log = logging.getLogger("honeypot.manager")
CLASSES = {"ssh": "SSHService", "http": "HTTPService", "ftp": "FTPService", "telnet": "TelnetService", "mysql": "MySQLService",
           "mssql": "MSSQLService", "rdp": "RDPService", "vnc": "VNCService", "redis": "RedisService",
           "elasticsearch": "ElasticsearchService", "docker": "DockerService", "smb": "SMBService", "adb": "ADBService", "ollama": "OllamaService", "mcp": "MCPService"}


class Manager:
    def __init__(self, cfg, hub):
        self.cfg, self.hub, self.vfs = cfg, hub, VFSStore(cfg)
        self.lock = threading.RLock()
        self.active, self.errors = {}, {}

    def start(self, name):
        with self.lock:
            if name in self.active:
                return True
            c = self.cfg.snapshot()
            try:
                cls = getattr(importlib.import_module(f"services.{name}_service"), CLASSES[name])
                svc = cls(c["network"]["bind_ip"], c["services"][name]["port"], c, self.hub, self.vfs)
                svc.start()
            except PermissionError:
                self.errors[name] = f"Port {c['services'][name]['port']} is privileged. Use a port above 1023, redirect to it, or run as root."
            except OSError as e:
                self.errors[name] = f"Port {c['services'][name]['port']}: {e.strerror or e}"
            except Exception as e:
                log.exception("%s failed to start", name)
                self.errors[name] = f"{type(e).__name__}: {e}"
            else:
                self.active[name] = svc
                self.errors.pop(name, None)
                return True
            log.error("%s not started: %s", name, self.errors[name])
            return False

    def stop(self, name):
        with self.lock:
            self.errors.pop(name, None)
            svc = self.active.pop(name, None)
            if svc:
                svc.stop()

    def restart(self, name):
        with self.lock:
            self.stop(name)
            return self.start(name)

    def restart_active(self):
        """Pick up changes that every service depends on (network, deception)."""
        with self.lock:
            self.vfs.clear()
            for n in list(self.active):
                self.restart(n)

    def sync_enabled(self):
        """Make the running set match the enabled flags."""
        with self.lock:
            self.vfs.clear()
            for n, s in self.cfg.snapshot()["services"].items():
                self.stop(n)
                if s["enabled"]:
                    self.start(n)

    def stop_all(self):
        with self.lock:
            for n in list(self.active):
                self.stop(n)

    def live(self):
        with self.lock:
            return {n: [s.id for s in list(v.clients.values())] for n, v in self.active.items()}

    def kick(self, session_id):
        with self.lock:
            return any(v.kick(session_id) for v in self.active.values())
