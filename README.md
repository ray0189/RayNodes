<div align="center">

# RayNodes

**Secure, self-hosted management for your Linux servers.**

One dashboard for every VPS, NAS and Raspberry Pi you own: monitoring, terminal, files, services, Docker, updates and private networking.<br>
Pair a server with a code, like UniFi. No open ports, no VPN, no SSH keys to juggle.

![Go](https://img.shields.io/badge/Go-1.27-00ADD8?logo=go&logoColor=white)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black)
![TLS 1.3](https://img.shields.io/badge/transport-TLS%201.3%20mTLS-2ea44f)
![Platforms](https://img.shields.io/badge/linux-amd64%20%7C%20arm64-lightgrey?logo=linux&logoColor=white)

<img src="docs/screenshots/overview.png" alt="RayNodes overview dashboard" width="900">

</div>

## Why RayNodes

- **Nothing to expose.** Agents dial *out* over port 443 and work fine behind NAT and Cloudflare Tunnel.
- **End-to-end encrypted.** Agent traffic runs mutual TLS 1.3 *inside* the WebSocket. Your proxy or CDN only ever relays ciphertext.
- **Every server decides for itself.** Each node has a local, root-owned policy. The controller cannot enable a capability the server owner did not allow, even for admins.
- **Least privilege.** The agent runs as an unprivileged user; a tiny root helper on a local socket does privileged work and re-checks the policy.
- **Signed everything.** Installers and updates are verified against an Ed25519 release key, with automatic rollback.
- **Light.** About 12 MB of RAM for the agent and about 60 MB for the controller. Single static binaries.

## Features

| | |
|---|---|
| **One-command adoption** | Devices → Add Device gives a single-use, 10-minute install command, like adopting a UniFi device |
| **Monitoring** | Per-core CPU, memory and pressure (PSI), per-disk I/O, per-interface network, every temperature sensor, GPUs and top processes. 1-second live mode while you watch; history kept for up to a year in compressed rollups; no data lost during outages (agents spool and backfill). Per-container CPU, throttling, memory, I/O, restarts and OOM kills, with alerts |
| **Logs** | Opt-in central journal collection with full-text search, secrets masked on the device and again on the controller, no loss across disconnects |
| **Discovery** | See every listening service per device, which process and container owns it, and whether it is reachable from other machines |
| **Drive health** | S.M.A.R.T. status, temperature, wear and error counters for SATA and NVMe drives |
| **Remote terminal** | Full PTY in the browser, multiple tabs, runs as a user you choose per server |
| **Files** | Browse, edit, upload and download inside folders the server allows |
| **Services & logs** | systemd start/stop/restart/enable, live journal, processes |
| **Docker** | Containers, stats, logs, images, volumes, networks; Compose stacks with an in-browser editor (validated before saving, automatic backups) |
| **Updates & power** | apt updates, reboot/shutdown, signed agent upgrades for one device or the whole fleet |
| **Automation** | Run a command on many servers at once; cron-scheduled tasks with history |
| **Private networking** | Forward a port from one node to a service on another, encrypted node-to-node |
| **Uptime monitoring** | HTTP(S), keyword, JSON, TCP, DNS, ping (loss and jitter), WebSocket and database-handshake checks, run from the controller and from chosen devices. Each device can only probe the ranges allowed by its own policy. TLS-expiry warnings and path tracing |
| **Heartbeats, SLOs and status pages** | Push URLs for cron jobs and backups (interval or cron schedule, grace period), 30-day SLOs with error budgets and burn-rate alerts, and opt-in public status pages that never reveal internal details |
| **Alerts & notifications** | Offline, CPU, memory, disk, swap and temperature rules, sent to ntfy, Gotify, Telegram, Discord, Slack, email or webhooks. Also notifies on new devices, security changes and releases |
| **Cloudflare Tunnel** | Optional, from the dashboard: use your existing tunnel or create one. RayNodes only *adds* its two hostnames and never changes your other routes or DNS |
| **Access control** | Users, roles, per-server permissions, passkeys, TOTP + recovery codes, full audit log |

## Screenshots

<table>
<tr>
<td><img src="docs/screenshots/device.png" alt="Device detail"><p align="center"><b>Device detail</b></p></td>
<td><img src="docs/screenshots/terminal.png" alt="Browser terminal"><p align="center"><b>Browser terminal</b></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/files.png" alt="File manager"><p align="center"><b>File manager</b></p></td>
<td><img src="docs/screenshots/networking.png" alt="Private networking"><p align="center"><b>Private node-to-node forwards</b></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/metrics.png" alt="Metrics"><p align="center"><b>Detailed metrics & history</b></p></td>
<td><img src="docs/screenshots/metrics-live.png" alt="Live metrics"><p align="center"><b>1-second live mode</b></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/logs.png" alt="Logs"><p align="center"><b>Central log search</b></p></td>

![Uptime checks from several locations](docs/screenshots/uptime.png)
![Public status page](docs/screenshots/status-page.png)
![Incidents with ranked starting points](docs/screenshots/incidents.png)
<td><img src="docs/screenshots/containers.png" alt="Containers"><p align="center"><b>Container history</b></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/listening.png" alt="Listening services"><p align="center"><b>Service discovery</b></p></td>
<td><img src="docs/screenshots/add-device.png" alt="Add device"><p align="center"><b>One-command device adoption</b></p></td>
<td><img src="docs/screenshots/alerts.png" alt="Alerts"><p align="center"><b>Alerts & notification channels</b></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/cloudflare.png" alt="Cloudflare"><p align="center"><b>Cloudflare Tunnel integration</b></p></td>
<td><img src="docs/screenshots/disks.png" alt="Drive health"><p align="center"><b>Disks & drive health</b></p></td>
</tr>
<tr>
<td><img src="docs/screenshots/automation.png" alt="Automation"><p align="center"><b>Bulk commands & scheduled tasks</b></p></td>
<td><img src="docs/screenshots/security.png" alt="Security"><p align="center"><b>Users, 2FA, passkeys & audit log</b></p></td>
</tr>
</table>

## Quick start

**1. Install the controller** on the machine that will host the dashboard:

```bash
curl -fsSLO https://github.com/ray0189/RayNodes/releases/latest/download/install.sh
sudo bash install.sh        # choose [1] Host
```

**2. Add servers with one command.** In the dashboard open **Devices → Add Device**, pick *Full management* or *Monitoring only*, confirm your password, and copy the generated command. Paste it on any Ubuntu or Debian server as root (or with sudo). The installer:

- verifies its own signature and every binary against the RayNodes release key,
- pins your controller's certificate authority,
- shows exactly what access it grants and waits 15 seconds so you can cancel,
- enrols with a single-use 256-bit token that expires after 10 minutes,
- starts the services, and the device appears in the dashboard within seconds.

The token is passed on standard input, never in a URL, argument or environment variable, and the command removes itself from bash history. No inbound ports are needed. Prefer manual approval? Use the **Pairing code** tab and run the installer's interactive Node mode instead.

Full guide: [docs/INSTALL.md](docs/INSTALL.md).

## How it works

```
 Browser ──HTTPS──▶ Cloudflare ──▶ Controller (Docker)            ◀── dashboard hostname
                                        ▲
                     WSS :443 ──────────┘  inner TLS 1.3 mTLS     ◀── agent hostname
                         │
      ┌──────────────────┼──────────────────┐
   Agent (raynodes)   Agent              Agent        unprivileged service
      │ unix socket
   Helper (root)  ── enforces /etc/raynodes/agent.json
```

Read more in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Building from source

```bash
cd web && npm ci && npm run build && cd ..
go build ./controller/cmd/raynodes-controller ./agent/cmd/raynodes-agent
go test -race ./...
```

## Repository layout

```
install.sh          universal installer (Host / Node / Update / Uninstall)
controller/         controller server, storage, auth, pairing, alerts, scheduler
agent/              node agent, privileged helper and operations
protocol/           wire messages, framing, inner TLS, WebSocket adapter
security/           identities and certificate authority
web/                React + TypeScript dashboard (embedded in the controller)
deployment/         systemd units, runtime Dockerfile, release key script
tests/integration/  end-to-end tests with a real controller and agents
```

## Security

Please report vulnerabilities privately; see [SECURITY.md](SECURITY.md).
