# Jebakan: Python Honeypot System (Community Edition)

**Jebakan** is a modular, service-rich honeypot platform built to detect, deceive and document attacker behavior in real time. Designed by Red Cell Security, this Python-based system emulates real-world services across multiple protocols, which lets you collect threat intelligence without exposing production assets. The Community Edition is a complete single honeypot with its own web console. It can also be connected to the Red Cell Security central server, a commercial product that manages multiple honeypots together.

## Features

- **Multi-Protocol Emulation** - SSH, Telnet, FTP, HTTP, MySQL, MSSQL, RDP, VNC, Redis, Elasticsearch, the Docker API, SMB (Server Message Block), ADB (Android Debug Bridge), Ollama and MCP (Model Context Protocol)
- **Shared Fake Host** - Every service presents the same machine. A file an attacker uploads over FTP is there when the same address logs in over SSH
- **Fake Shell** - Runs loops, conditions, functions, pipes and scripts against an in-memory file system. Nothing an attacker types reaches the real host
- **Known Exploit Decoys** - The HTTP service answers exploits for routers, cameras, NAS (network attached storage) devices, Apache 2.4.49, PHPUnit, ThinkPHP, PHP-CGI, Confluence, Struts and Spring Boot Actuator
- **Windows File Server** - SMB poses as an unpatched Windows Server 2008 R2. It records logins, keeps every file dropped on a share, accepts PsExec style service installs and collects the payloads that EternalBlue worms upload
- **AI Endpoints** - Ollama and MCP record the prompts, tool definitions and commands sent by people looking for free computing power or a way in. Replies are canned and no model runs
- **Session Replay** - Interactive SSH, Telnet, VNC and ADB terminal sessions are recorded and played back in the console. Recordings also open in asciinema
- **Planted Credentials** - Fake database, administrator and API (application programming interface) credentials are unique to each honeypot. An alert is raised when one is used
- **Payload Capture** - Uploaded and dropped files are stored by SHA-256 and never executed. Files the attacker tries to download are fetched for analysis
- **Web Console** - Start, stop and configure each service, change the fake host, review sessions and manage alerts
- **Risk Scoring** - Every event gets a score based on what the attacker did, the tools and commands seen and how many services the same address has touched
- **Alerting and Forwarding** - Alerts by email and webhook, and events to a SIEM (security information and event management) system as JSON over TCP

## Installation

### Quick Start

1. Clone the repository
   ```
   git clone https://github.com/sec0ps/jebakan.git
   cd jebakan
   ```

2. Run the honeypot
   ```
   python3 jebakan.py
   ```

The first run builds a virtual environment in `~/.cache/va-pt/venvs/jebakan`, creates the configuration and starts the services. When everything is running, Jebakan prints a link to the web console. Open it to sign in. If Ubuntu reports that the venv module is missing, install it with `sudo apt install python3-venv` and run Jebakan again.

### Installing as a Service

Run the installer as root to have Jebakan start with the system. It copies the program to `/opt/jebakan`, creates a service account and sets up a systemd service. The same script removes it.

```
sudo python3 install_jebakan.py
```

## Web Console

The console is at http://localhost:8088 by default and only answers on the local machine. Change the port with `--web-port`, for example `python3 jebakan.py --web-port 9000`. To open it to your management network, give it the name of the network interface to listen on.

```
python3 jebakan.py --web-bind eth0
```

Jebakan saves the interface name and looks up its address each time it starts, so the console follows the interface if DHCP (Dynamic Host Configuration Protocol) gives it a new address. An IP address also works, and `0.0.0.0` listens on every interface. The console uses HTTPS with a self-signed certificate whenever it listens on anything other than the local machine, so your browser will show a warning the first time.

Jebakan prints the link to the console each time it starts. The link contains an access token, so opening it signs you in.

```
Web console: http://127.0.0.1:8088/#token=...
```

A new token is created on every restart and the old link stops working. Anyone who has the link can open the console, so do not share it. If you lose the link while Jebakan is running, `python3 jebakan.py --new-token` prints a new one. For an installed service, find it with `sudo journalctl -u jebakan | grep token`.

If you want a sign-in that stays the same, set a password under Settings and then Console. Jebakan then asks for the password and no longer creates tokens. If you forget the password, `--new-token` cancels it and goes back to the link.

Keep the console off the interface that faces the internet. Its sign-in page shows that the machine is a honeypot.

## Command Line

| Command | What it does |
|---|---|
| `python3 jebakan.py -d` | Run in the background |
| `python3 jebakan.py --status` | Show whether it is running |
| `python3 jebakan.py --stop` | Stop it |
| `--services ssh,http` | Run only these services this time |
| `--interaction low\|medium\|high` | Set the interaction level for every service |
| `--set services.ssh.port=22` | Change any setting |
| `--web-bind eth0` | Set the interface or address the console listens on |
| `--web-port 9000` | Set the console port |
| `--no-web` | Run without the console |
| `--new-token` | Create a new console link without a restart. It also cancels a console password |
| `--enroll TOKEN` | Connect to a central server |
| `--unenroll` | Disconnect from the central server |
| `--update` | Update from GitHub. It stops if you have changed any of the program files |
| `--version` | Show the version, which is the GitHub commit |

## Services and Ports

| Service | Port | | Service | Port |
|---|---|---|---|---|
| SSH | 2222 | | RDP | 3389 |
| Telnet | 2323 | | VNC | 5900 |
| FTP | 2121 | | Redis | 6379 |
| HTTP | 8080 | | Elasticsearch | 9200 |
| MySQL | 3306 | | Docker API | 2375 |
| MSSQL | 1433 | | SMB | 4445 |
| ADB | 5555 | | Ollama | 11434 |
| MCP | 8000 | | | |

SMB, ADB, Ollama and MCP are off until you turn them on in the console or apply a profile that uses them. The other eleven run by default. A server that answers on all of these ports at once does not look real, so for an internet facing honeypot pick a profile on the Deception page. Profiles include a Linux web server, a Windows file server, an AI server and an Android TV box.

Each service has three interaction levels. Low answers like the real service and records login attempts, but never lets anyone in. Medium accepts logins and gives limited responses. High, which is the default, gives the attacker the full fake environment.

Ports below 1024 need root, so SSH, Telnet, FTP, HTTP and SMB use higher ports by default. Attackers look for these services on their standard ports, so redirect that traffic to Jebakan. An installed service can also use the standard ports directly. Move your own SSH service to another port first or you will lose access to the machine.

```
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-ports 2222
```

## Honeypot Name

Attackers see the honeypot as a server with an ordinary name such as `dal-portal-07`. Jebakan picks a random name when it is installed and keeps it, so a returning attacker finds the same server. The name appears in the shell prompt and on the services, and the console shows it at the top of the page. It has nothing to do with the real name of your machine.

To use a name that fits your network, set it under Settings and then Honeypot name, or from the command line. Leave it blank to get a new random name.

```
python3 jebakan.py --set deception.system_info.hostname=fin-app-02
```

## Payload Fetching

When an attacker runs `wget` or `curl` in the fake shell, Jebakan downloads the file separately and stores it for analysis. It reads downloaded scripts for further links and follows them up to three stages. It only connects to public addresses and limits how often it connects to each one. The attacker never receives the downloaded file.

The honeypot connects to attacker infrastructure when it does this, which shows them its address. Turn it off under Settings and then Payload fetching if you do not want that.

## Connecting to a Central Server

A honeypot runs on its own until it is enrolled with a central server. The central server is a commercial product from Red Cell Security that manages multiple honeypots from one console. Contact operations@redcellsecurity.org for a demo, pricing or to purchase it.

To connect a honeypot, create an enrollment token on the central server and paste it into the honeypot's console under Settings and then Central server. You can also enroll from the command line.

```
python3 jebakan.py --enroll TOKEN
```

The token identifies the server's certificate, so the honeypot will not enroll with anything else. All traffic is encrypted and both sides prove who they are with certificates. The honeypot opens every connection, so you do not need to allow inbound traffic to it from the server.

The server receives events from the time of enrollment and can change settings, start and stop services and request captured files. It cannot run commands on the honeypot. If the server cannot be reached, the honeypot keeps running and sends the stored events when the connection returns. The protocol is described in `docs/PROTOCOL.md`.

## Files

| Location | Content |
|---|---|
| `config/honeypot.json` | Settings |
| `data/jebakan.db` | Events and sessions, kept for 90 days by default |
| `data/captures/` | Captured files. Treat these as live malware |
| `data/tty/` | Terminal recordings |
| `data/http/` | Your own pages. The HTTP service uses these before its built-in pages |
| `logs/honeypot_attacks.json` | Event log in JSON |

## Security Considerations

- **Network Isolation** - Always run honeypots in isolated networks. Block connections from the honeypot to your internal systems
- **Resource Monitoring** - Monitor system resources to prevent compromise
- **Legal Compliance** - Ensure your honeypot deployment complies with local laws
- **Data Privacy** - Be mindful of what data you collect and how you store it. Attackers sometimes enter real credentials

## Testing

The tests check the fake shell, the payload fetcher and the central server connection. They run on the local machine and need no internet access.

```
~/.cache/va-pt/venvs/jebakan/bin/python -m unittest discover -s tests
```

## Disclaimer

This tool is for educational and research purposes only. Users are responsible for how they deploy and use this honeypot system. Always obtain proper authorization before deploying honeypots in production environments.

## Contact
For professional services, integrations, or support contact: operations@redcellsecurity.org

## License

**Author**: Keith Pachulski  
**Company**: Red Cell Security, LLC  
**Email**: keith@redcellsecurity.org  
**Website**: www.redcellsecurity.org  

© 2025-2026 Keith Pachulski. All rights reserved.

**License**: This software is licensed under the MIT License. You are free to use, modify, and distribute this software in accordance with the terms of the license.

## Support My Work

If you find my work useful and want to support continued development, you can donate here:

[![Donate](https://img.shields.io/badge/Donate-PayPal-blue.svg)](https://paypal.me/sec0ps)

> **DISCLAIMER**:  
> This software is provided "as-is," without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and non-infringement. In no event shall the authors or copyright holders
> be liable for any claim, damages, or other liability, whether in an action of contract, tort, or otherwise, arising from, out of, or in connection with the software or the use or other dealings in the software.
> This tool is for educational and research purposes only. Users are responsible for how they deploy and use this honeypot system. Always obtain proper authorization before deploying honeypots in production environments.
