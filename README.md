# Jebakan: Python Honeypot System

**Jebakan** is a modular, service-rich honeypot platform built to detect, deceive, and document attacker behavior in real time. Designed by Red Cell Security, this Python-based system emulates real-world services across multiple protocols, enabling threat intelligence collection without exposing production assets.

## Features

- **Eleven services:** SSH, Telnet, FTP, HTTP, MySQL, MSSQL, RDP, VNC, Redis, Elasticsearch and the Docker API
- **One fake host behind all of them:** each source gets its own in-memory filesystem and shell. A file uploaded over FTP is there when the same address logs in over SSH
- **Real protocol behaviour:** SFTP, pseudo-terminals, SQL joins and writes, `xp_cmdshell`, Redis file writes, container creation and exec, a live VNC terminal, NetNTLMv2 capture over RDP NLA
- **Planted credentials:** decoy database, administrator and API secrets, unique to each deployment. Any use raises an alert
- **Payload capture:** uploads and dropped files stored by SHA-256, never executed
- **Payload fetching:** files attackers try to download are retrieved for analysis, following droppers up to three stages. Public addresses only, rate limited, never relayed to the attacker
- **Web console:** start, stop and reconfigure services, replay sessions, edit the fake host, manage alerts
- **Forwarding:** SIEM (newline-delimited JSON over TCP), webhook and email alerts, ipgeolocation.io enrichment
- **Scoring:** rule-based risk plus anomaly detection trained on your own events

## Quick start

```
git clone https://github.com/sec0ps/jebakan.git
cd jebakan
python3 jebakan.py
```

The first run builds a virtual environment in `~/.cache/va-pt/venvs/jebakan` (or under `VA_PT_VENV`) and prints the console password once. Nothing is installed system-wide. On Ubuntu, `sudo apt install python3-venv` first if prompted.

The console is at http://127.0.0.1:8088/. To reach it from another machine (or from Windows when running in WSL mirrored networking), use `python3 jebakan.py --web-bind 0.0.0.0`. It then switches to HTTPS with a self-signed certificate. Only private addresses may connect; change that with `--set web.allow=10.1.2.0/24`.

| Command | Does |
|---|---|
| `python3 jebakan.py -d` / `--stop` / `--status` | Background operation |
| `--services ssh,http` | Run only these this time |
| `--interaction low\|medium\|high` | Set the level for every service |
| `--set services.ssh.port=22` | Change any setting from the shell |
| `--reset-password` | New console password |
| `--no-web` | Run without the console |
| `--update` | Fast-forward from GitHub. Refuses if you have local changes |

To run it as a service instead: `sudo python3 install_jebakan.py`.

## Version

The version is the Git commit, shown by `--version`, at startup and in the console. `+local` means tracked files have been edited. `version.txt` is a placeholder that GitHub fills in for ZIP downloads; leave it alone.

## Ports

The defaults are above 1023 so no privileges are needed. To catch traffic on the real ports, redirect them:

```
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222
```

Move your own SSH daemon first.

## Where things are

`config/honeypot.json` holds settings, `data/jebakan.db` events, `data/captures/` payloads, `logs/honeypot_attacks.json` the event log in the 1.0.x line format with added fields. Files in `data/http/` are served by the HTTP service ahead of the built-in pages.

## Security Considerations

- **Network Isolation**: Always run honeypots in isolated networks
- **Resource Monitoring**: Monitor system resources to prevent compromise
- **Legal Compliance**: Ensure your honeypot deployment complies with local laws
- **Data Privacy**: Be mindful of what data you collect and how you store it

## Disclaimer

This tool is for educational and research purposes only. Users are responsible for how they deploy and use this honeypot system. Always obtain proper authorization before deploying honeypots in production environments.

## Contact
For professional services, integrations, or support contact: operations@redcellsecurity.org

## License

**Author**: Keith Pachulski  
**Company**: Red Cell Security, LLC  
**Email**: keith@redcellsecurity.org  
**Website**: www.redcellsecurity.org  

© 2025 Keith Pachulski. All rights reserved.

**License**: This software is licensed under the MIT License. You are free to use, modify, and distribute this software in accordance with the terms of the license.

## Support My Work

If you find my work useful and want to support continued development, you can donate here:

[![Donate](https://img.shields.io/badge/Donate-PayPal-blue.svg)](https://paypal.me/sec0ps)

> **DISCLAIMER**:  
> This software is provided "as-is," without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. In no event shall the authors or copyright holders
> be liable for any claim, damages, or other liability, whether in an action of contract, tort, or otherwise, arising from, out of, or in connection with the software or the use or other dealings in the software.
> This tool is for educational and research purposes only. Users are responsible for how they deploy and use this honeypot system. Always obtain proper authorization before deploying honeypots in production environments.
