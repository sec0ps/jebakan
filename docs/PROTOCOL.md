# Central Server Protocol 1.0

This is how a Jebakan honeypot talks to a central server. The honeypot side is `core/central.py`. `tests/mock_central.py` is a working server side that keeps everything in memory.

The honeypot opens every connection, so nothing at the honeypot's site has to accept inbound traffic from the server. Requests and replies are JSON over HTTPS (Hypertext Transfer Protocol Secure). Errors use the RFC 9457 problem format and the `detail` text is shown to the operator. Every request carries `X-Jebakan-Protocol` and `X-Jebakan-Version`.

## Enrollment

The server issues a token that works once. It is `jebakan1.` followed by base64url encoded JSON.

| Field | Content |
|---|---|
| `u` | Server URL, https only |
| `h` | SHA-256 of the server's CA (certificate authority) certificate in DER form, lowercase hex |
| `i` | Token ID |
| `s` | Token secret, at least 32 characters |
| `x` | Expiry as a Unix time |

The honeypot fetches `GET /v1/ca.pem` without verifying it and compares the certificate with `h`. A mismatch ends the enrollment before the token secret is sent. From then on the honeypot trusts that CA and no other.

The honeypot generates an ECDSA P-256 key and sends a CSR (certificate signing request) to `POST /v1/enroll`.

```json
{"token_id": "", "token_secret": "", "csr_pem": "", "hostname": "", "version": ""}
```

```json
{"honeypot_id": "<uuid>", "client_cert_pem": "", "api_url": "https://...", "heartbeat_interval_s": 30}
```

The server decides here whether another honeypot is allowed. A refusal is a 4xx status with the reason in `detail`. Certificates need the subject key identifier, authority key identifier and key usage extensions, because Python 3.13 rejects certificates without them.

Every later request uses the client certificate and the server identifies the honeypot from it.

## Heartbeat

`POST /v1/honeypot/heartbeat` reports the time, uptime, version, persona, state of each service, applied configuration, event position, free disk space and certificate expiry. The reply drives everything else.

```json
{"server_time": "", "heartbeat_interval_s": 30, "config_version": 4, "renew_after": null, "commands": []}
```

The honeypot accepts an interval from 5 to 3600 seconds.

## Events

`POST /v1/honeypot/events` carries up to 500 events or about 2 MB, gzip compressed.

```json
{"stream": "", "events": [{"seq": 1201, "time": "", "service": "ssh", "kind": "command", "event": "uname -a", "source_ip": "", "source_port": 0, "session": "", "risk": 0.2, "anomaly": false, "data": {}}]}
```

The server replies with `{"ack_seq": 1201}` once the events are stored. The honeypot sends again from the last acknowledged event after an outage, so the server discards duplicates on honeypot, `stream` and `seq`. `stream` changes when the honeypot's database is replaced and the sequence starts over. Events from before the enrollment are never sent. A 4xx reply other than 403, 426 and 429 makes the honeypot skip the batch, which stays in its local database.

`output` events carry what the fake shell printed. `data` holds text written by attackers, so treat every string as hostile.

## Configuration

When `config_version` in the heartbeat reply is higher than the version in use, the honeypot fetches `GET /v1/honeypot/config/<version>`.

```json
{"version": 4, "services": {"ssh": {"enabled": true, "port": 22}}, "sections": {"deception": {"system_info.hostname": "web-prod-02"}}}
```

The document holds only the settings to change. Names and limits are the same as in the local console. All of it is applied or none of it. The next heartbeat reports `applied` or `rejected` with the reason, and a rejected version is not tried again. The local console becomes read only for these settings once a configuration has been applied. Access to the local console (`web`) cannot be set from the server.

## Commands

A command is `{"id": "", "type": "", "args": {}, "expires_at": ""}`. Each ID runs once. The result goes to `POST /v1/honeypot/commands/<id>/result` as `{"id": "", "status": "done|failed|expired", "detail": ""}`.

| Type | Arguments |
|---|---|
| `start_service`, `stop_service`, `restart_service` | `service` |
| `disconnect_session` | `session` |
| `upload_capture` | `sha256`, sent to `PUT /v1/honeypot/captures/<sha256>` |
| `upload_recording` | `session`, sent to `PUT /v1/honeypot/recordings/<session>` |
| `unenroll` | none |

There is no command that runs code, opens a shell, reads any other file or updates the software.

## Renewal

After `renew_after` passes, the honeypot sends a CSR for a new key to `POST /v1/honeypot/renew` and receives `{"client_cert_pem": ""}`.

## Failures

| Status | What the honeypot does |
|---|---|
| 403 | Treats itself as removed and sends nothing until it is enrolled again |
| 426 | Same, because the server no longer supports this protocol version |
| 429 or 5xx | Waits 2 to 300 seconds with random spread, longer if `Retry-After` says so |

The honeypot keeps running and recording through all of these.
