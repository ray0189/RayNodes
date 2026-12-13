# RayNodes observability roadmap and feature-gap matrix

Status as of v0.3.1 (2026-12-13). **Implemented** means the feature is shipped, tested and released.
**Partial** means something exists but does not meet the requirement. **Missing** means nothing exists yet.

Ideas are taken from the documented behaviour of Netdata, Beszel, Zabbix, Prometheus,
VictoriaMetrics, Uptime Kuma, Healthchecks.io, Dozzle, Scrutiny and others. Everything is implemented
independently in Go and TypeScript. No source code is copied from them.

## Gap matrix

| # | Requirement | Status | What exists today | Gap | Phase |
|---|---|---|---|---|---|
| 1 | Advanced host metrics | **Implemented (v0.4.0)** | Total CPU, memory, swap, root disk, total network, load1, uptime, max temperature | Per-core CPU, CPU modes (iowait/steal), PSI pressure, per-disk I/O, per-interface network, all sensors, GPU, process/fd/TCP counts, OOM-kill events | A |
| 2 | Adaptive 1-second live sampling | **Implemented (v0.4.0)** | Fixed interval (default 5 s) | Controller-driven 1 s live mode while someone is watching | A |
| 3 | Docker resource monitoring | Partial | Container list, health, ports, live CPU/memory snapshot, logs, Compose | Stored per-container history, CPU throttling, restart counts and history, OOM kills | B |
| 4 | Historical graphs, retention, compression, downsampling | **Implemented (v0.4.0)** | One JSON row every 10 s, single retention setting, sparklines for the last hour | Compressed tiers (raw, 1 m, 1 h) with automatic rollups, per-node storage quotas, range-based queries, real graphs | A |
| 5 | Application discovery and integrations | Missing | Docker container discovery only | Detect common services by listening ports and processes; optional integration modules | B |
| 6 | Local buffering and backfill | **Implemented (v0.4.0)** | Metrics are lost while a node is disconnected | Bounded on-disk spool on the agent, acknowledged delivery, rate-limited backfill | A |
| 7 | Centralised logs | Partial | Live journal and container logs, viewed on demand | Collection, retention, search and filtering across devices, secret redaction | B |
| 8 | Anomaly detection | Missing | Static threshold rules | Baselines by time of day and day of week | D |
| 9 | Capacity forecasting | Missing | n/a | Trend forecasts with uncertainty, refused when there is too little data | D |
| 10 | Incident correlation and root cause | Missing | Separate alerts | A deterministic correlation engine with evidence and confidence levels | D |
| 11 | Network monitoring (SNMPv3, loss, jitter, paths) | Missing | Per-node controller round-trip latency | ICMP/TCP loss and jitter, traceroute paths, SNMPv3 limited to authorised ranges | C |
| 12 | Multi-node synthetic monitoring | Missing | Checks run from the controller only | Run probes from chosen nodes; compare results by location | C |
| 13 | DNS, ICMP, WebSocket, JSON, push, cron and database monitors | Partial | HTTP(S), keyword and TCP checks | DNS, ICMP, WebSocket, JSON-path, push/heartbeat, cron schedules, database ping | C |
| 14 | Status pages and SLOs | Missing | n/a | Opt-in public status page (no internal details shown), SLOs with error budgets | C |
| 15 | Backup and job heartbeats | Partial | Scheduled-task history | Healthchecks-style ping URLs with grace periods | C |
| 16 | Alert grouping, deduplication, inhibition, escalation, maintenance | Partial | One open alert per rule and node; resolve notifications | Grouping, inhibition (a node is offline, so its other alerts are suppressed), escalation, maintenance windows | D |
| 17 | Prometheus / OpenTelemetry | Missing | n/a | Authenticated `/metrics` export; optional OTLP ingest | E |
| 18 | eBPF APM and dependency discovery | Missing | n/a | Opt-in privileged collector; connection-level service map | E |
| 19 | Security monitoring, vulnerabilities, FIM | Partial | Audit log, package security-update counts, notifications on security changes | File integrity monitoring, SSH login monitoring, CVE matching against installed packages | E |
| 20 | Custom dashboards and templates | Missing | Fixed pages | Dashboard builder over the series API; importable templates | F |
| 21 | App integrations (UniFi, Proxmox, PostgreSQL, Redis, MySQL, Nginx, Caddy, Immich …) | Missing | n/a | A plugin interface plus first-party collectors with encrypted credentials | B/F |
| 22 | Read-only AI diagnostics | Missing | n/a | Optional, read-only, evidence-cited explanations; no actions without approval | F |

Already in place and kept unchanged:

- Pinned mutual TLS 1.3 inside WSS, Ed25519 identities and one-command adoption.
- Signed releases with rollback, RBAC, passkeys, TOTP and the audit log.
- Node-side policies, the privilege-separated helper and the Cloudflare integration.
- Notification channels, SMART drive health, uptime HTTP/TCP checks and the Compose editor.

## Phase A design (monitoring engine)

### Collectors (agent)

- Native Go collectors only; no external stack is required. Collectors read `/proc` and `/sys` directly or use gopsutil.
- Each collector:
  - has a timeout;
  - runs at most once per sample;
  - leaves its fields empty if it fails, without blocking the other collectors.
- Cardinality limits:
  - 128 CPU cores;
  - 16 mounts;
  - 16 block devices;
  - 16 network interfaces (container `veth*` interfaces are summed into one entry);
  - 32 temperature sensors;
  - 8 GPUs;
  - top 5 processes.
- Rates (bytes/s, IOPS, utilisation) are computed on the agent from counter deltas, so a counter reset can never produce a spike.

### Adaptive sampling

- Normal interval: `metrics_interval_seconds` (default 5 s, minimum 2 s).
- While a dashboard user is viewing a device's live graphs, the controller asks that agent for 1-second samples. This lasts at most 120 s and is renewed by the open page.
- The request travels on the metrics stream itself. No new privileged operation is involved and the helper is not touched.

### Delivery, buffering and backfill

- New `metrics2` stream:
  - the agent sends batches;
  - the controller acknowledges each batch by sequence number;
  - the controller can send control messages (live mode) on the same stream.
- Unacknowledged samples stay in a bounded buffer. While disconnected, the buffer is spooled to `state_dir/spool.jsonl`:
  - capped at 16 MiB;
  - it keeps at most one sample every 30 s;
  - when full, the oldest samples are dropped first;
  - it survives agent restarts.
- After reconnecting, the live sample is always sent first. The backlog follows in batches of at most 120 samples, at most 5 batches per second. A terminal session never waits on telemetry, because each yamux stream has its own flow-control window.
- Agents older than this version keep using the legacy `metrics` stream unchanged. A new agent connected to an old controller falls back to `metrics` when no acknowledgement arrives.

### Storage (controller, embedded SQLite)

- Every sample is flattened to named series (`cpu`, `cpu.core.3`, `disk.sda.read_bps` and so on), with at most 512 series per sample.
- Tiers, each row compressed with DEFLATE:
  - `raw`: one row per sample, at most one every 5 s (live 1 s samples stay in memory only), kept 48 h.
  - `1m`: avg, min and max per series, kept 30 days.
  - `1h`: avg, min and max per series, kept 400 days.
- Rollups are computed by the maintenance loop for completed buckets only, and are idempotent.
- Per-node storage quota, default 256 MiB, configurable. When a node exceeds it, its oldest raw rows are pruned first.
- Abuse limits for a malicious node:
  - frames are size-limited;
  - samples arriving faster than 2 per second are dropped;
  - backfilled timestamps are clamped to at most 72 h in the past and never in the future;
  - the agent's clock offset is measured for each batch and corrected.

### API and UI

- `GET /api/nodes/{id}/series?keys=…&range=…` picks the right tier for the range and returns columnar data.
- `GET /api/nodes/{id}/live` returns the in-memory 1 s ring buffer and renews live mode.
- The device page gets a **Metrics** tab with a range selector (live, 1 h, 6 h, 24 h, 7 d, 30 d, 1 y) and charts for:
  - CPU (total and per core);
  - memory and pressure;
  - disk I/O;
  - network per interface;
  - temperatures;
  - GPU.

### Phase A tests

- Unit tests:
  - collector parsers against fixture `/proc` files;
  - the buffer and spool (caps, ordering, restart);
  - flattening and rollups.
- Integration tests:
  - disconnect, then reconnect with backfill and no loss inside the window;
  - duplicate acknowledgements and replays;
  - abuse limits;
  - old agent against new controller, and new agent against old controller.
- Real Linux:
  - containers under systemd;
  - sustained load, with agent CPU and RSS measured.

## Phase A results (v0.4.0)

Measured on Ubuntu 24.04 containers with an 8-core arm64 host:

- **Sustained load:** `stress-ng` ran CPU, memory and disk load for 180 s with 1-second live mode held on.
  - The agent used about 1.7% of one core.
  - Its RSS was 13.4 MB idle and peaked at 16.5 MB.
  - A management operation (`sys.info`) answered in 83–195 ms throughout.
- **Real outage:** the network was cut for 120 s.
  - Samples were spooled to disk (7 KB), then backfilled on reconnect at the 30 s offline resolution.
  - The spool was deleted once the controller acknowledged the samples.
- **Controller restart:** history was kept, and every agent reconnected and resumed sending.
- **Compatibility:** a new agent falls back to the legacy stream when the controller does not acknowledge `metrics2`. Old agents keep using the legacy stream, which is unchanged.
- **Tests:**
  - collector fixtures, also run on a real Linux kernel;
  - spool restart, torn spool lines and memory caps;
  - abuse limits (clock skew, data older than 72 h, floods, replays, series caps) and per-node quota;
  - end-to-end backfill, live mode, rollups and idempotency.
