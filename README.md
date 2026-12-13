# RayNodes

Self-hosted, security-first management for Linux servers. One controller, a lightweight agent on each server, and UniFi-style adoption with a pairing code. Nodes connect **outbound** over WSS:443, so you need no inbound ports, VPNs or SSH setup. Agent traffic is end-to-end encrypted *inside* the WebSocket, so Cloudflare Tunnel cannot read it.

## Status
**Phase 1 is complete and tested:** cryptographic identities, the controller CA, the pinned trust bootstrap, secure pairing, end-to-end mTLS transport with multiplexing, heartbeats and automatic reconnection, revocation, certificate renewal, the dashboard (overview, devices, live and historical metrics, add/revoke device, audit log), the installer, signed releases and CI.

Remote administration (Phases 2–5) has not been started yet. That is deliberate: it waits until the foundation has been reviewed.

## Layout
```
install.sh          universal installer (Host / Node / Update / Uninstall)
controller/         controller server, store, auth, pairing
agent/              node agent
protocol/           wire messages, framing, inner TLS, WebSocket adapter
security/           identities and CA
web/                React + TypeScript dashboard (embedded in the controller)
deployment/         systemd unit, runtime Dockerfile, release key script
tests/integration/  end-to-end tests (real controller + agent)
docs/               architecture, threat model, install guide
```

See [docs/INSTALL.md](docs/INSTALL.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [SECURITY.md](SECURITY.md).

## Tests
```bash
go test -race ./...
go test -fuzz=FuzzReadJSON -fuzztime=60s ./protocol/frame
```
