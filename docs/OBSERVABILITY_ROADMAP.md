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
| 3 | Docker resource monitoring | **Implemented (v0.5.0)** | Container list, health, ports, live CPU/memory snapshot, logs, Compose | Stored per-container history, CPU throttling, restart counts and history, OOM kills | B |
| 4 | Historical graphs, retention, compression, downsampling | **Implemented (v0.4.0)** | One JSON row every 10 s, single retention setting, sparklines for the last hour | Compressed tiers (raw, 1 m, 1 h) with automatic rollups, per-node storage quotas, range-based queries, real graphs | A |
| 5 | Application discovery and integrations | **Discovery implemented (v0.5.0)**; integrations planned for Phase F | Docker container discovery only | Detect common services by listening ports and processes; optional integration modules | B |
| 6 | Local buffering and backfill | **Implemented (v0.4.0)** | Metrics are lost while a node is disconnected | Bounded on-disk spool on the agent, acknowledged delivery, rate-limited backfill | A |
| 7 | Centralised logs | **Implemented for journald (v0.5.0)**; file-based logs planned | Live journal and container logs, viewed on demand | Collection, retention, search and filtering across devices, secret redaction | B |
| 8 | Anomaly detection | **Done (v0.7.0)**: seasonal baselines (hour-of-week, hour-of-day fallback), silent without enough history | Static threshold rules | Baselines by time of day and day of week | D |
| 9 | Capacity forecasting | **Done (v0.7.0)**: Theil–Sen trend with a 90% range; refused with under 3 days of data or no clear growth | n/a | Trend forecasts with uncertainty, refused when there is too little data | D |
| 10 | Incident correlation and root cause | **Done (v0.7.0)**: deterministic incidents linked by shared device or timing, ranked starting points with confidence, never causal claims | Separate alerts | A deterministic correlation engine with evidence and confidence levels | D |
| 11 | Network monitoring (SNMPv3, loss, jitter, paths) | Done in C except SNMPv3 (deferred) | Per-node controller round-trip latency | ICMP/TCP loss and jitter, traceroute paths, SNMPv3 limited to authorised ranges | C |
| 12 | Multi-node synthetic monitoring | Done in C | Checks run from the controller only | Run probes from chosen nodes; compare results by location | C |
| 13 | DNS, ICMP, WebSocket, JSON, push, cron and database monitors | Done in C | HTTP(S), keyword and TCP checks | DNS, ICMP, WebSocket, JSON-path, push/heartbeat, cron schedules, database ping | C |
| 14 | Status pages and SLOs | Done in C | n/a | Opt-in public status page (no internal details shown), SLOs with error budgets | C |
| 15 | Backup and job heartbeats | Done in C | Scheduled-task history | Healthchecks-style ping URLs with grace periods | C |
| 16 | Alert grouping, deduplication, inhibition, escalation, maintenance | **Done (v0.7.0)**: maintenance windows, dependency inhibition, 20 s grouping, acknowledgement and escalation | One open alert per rule and node; resolve notifications | Grouping, inhibition (a node is offline, so its other alerts are suppressed), escalation, maintenance windows | D |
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

## Phase B results (v0.5.0)

### What was built
- **Container metrics** come from cgroup v2 files, so the agent needs no Docker socket.
  - Each container's CPU (100% = one core), time throttled, memory (working set, the same measure as `docker stats`), memory limit, read/write bytes, process count and OOM kills.
  - Names, Compose project, health, restart counts and whether the last exit was out-of-memory come from an internal helper op (`docker.meta`). It runs only when the node policy allows Docker.
  - Limits: at most 64 containers per sample, and 32 containers × 8 series in storage.
  - Notifications fire for container restarts and OOM kills.
- **Service discovery** (`sys.listeners`) lists listening TCP and UDP sockets.
  - Each one is mapped to its process (and container, if any) and tagged: reachable on all interfaces, this machine only, or a specific address.
  - Common services (about 60) are identified by process name, then by port.
  - The scan is read-only and collects no payloads.
- **Centralised logs**:
  - Opt-in per node with `"collect_logs": true` in the agent policy. Default severity is warning and worse; `log_min_priority` changes it, and the helper enforces that ceiling itself.
  - The journal acts as the buffer: delivery resumes from the last acknowledged cursor, so an outage loses nothing the journal still holds.
  - Credentials are masked on the node and again on the controller.
  - The controller treats nodes as untrusted: it re-redacts, truncates lines, clamps timestamps, limits each node to 300 lines/s with a burst of 5,000, and records how many lines it dropped.
  - Storage keeps 14 days by default (`log_retention_days`) with a 128 MB per-node cap (`log_quota_mb`). Search uses a trigram full-text index.
  - Reading collected logs requires the admin capability on that node, the same right as reading the journal on demand.
  - The controller can never request the internal ops `logs.collect` or `docker.meta`; both the controller and the agent refuse them.

### Measured on real Linux
- **Docker-in-Docker node** (real cgroups, Alpine, unprivileged agent):
  - A container limited to 0.5 CPU showed 50% CPU and 50% throttled.
  - Restart counts matched `docker inspect`.
  - With 42 containers, the agent used 0.8% of one core and about 20 MB of memory.
- **Ubuntu node with real journald**:
  - Error and warning lines were collected; info lines were not.
  - A password and an AWS key were masked.
  - Lines written while the agent was stopped were delivered after it restarted, with no duplicates.
- **Log flood** (30,000 error lines):
  - The agent used 1.5% of one core, with memory flat at about 20 MB.
  - A management op still answered in 79–90 ms.
  - Excess lines were dropped by the rate limit, which recorded how many.

### Bugs found by real-system testing (fixed before release)
- `journalctl` rejects `--since` together with `--after-cursor`, so resuming after a reconnect failed silently. The test fake now rejects that combination too.
- Docker recreates a container's cgroup when it restarts, so cgroup OOM counters reset. Docker's own `OOMKilled` flag is now used for the restart alert.
- The series API's 64-key budget let earlier patterns starve the container charts. Containers now use their own query, and patterns can end in a suffix (`ctr.*.cpu`).
- A restart count of zero was indistinguishable from "unknown".
- IPv4 and IPv6 wildcard sockets showed up as duplicate rows.
- Idle interfaces whose series were all zero cluttered the chart legends.

### Not in this phase
- Application integrations (UniFi, Proxmox, databases and so on) are planned for Phase F.
- Logs from files outside the journal are planned for later. Containers using the `journald` log driver are already collected, labelled `container:<name>`.
- cgroup v1 hosts are not supported for container metrics; they get none.


## Phase C results (v0.6.0)

### What was built

- **Shared probe package** (`probe/`) used by the controller and nodes: HTTP(S) status, keyword, JSON path, TCP, DNS (A/AAAA/CNAME/MX/TXT/NS, optional resolver and expected answer), ICMP ping (loss, average latency, jitter), WebSocket handshake, and database handshakes for PostgreSQL, MySQL/MariaDB and Redis. The database checks only confirm that the server answers its protocol greeting; no credentials are sent and no queries are run.
- **SSRF and DNS-rebinding defence.** Every connection goes through a guard that sees the IP address actually dialled, after DNS resolution and on every redirect. Controller checks refuse loopback, link-local (including 169.254.169.254 and fd00:ec2::254), unspecified and multicast addresses. Private LAN ranges are still allowed. *Behaviour change:* a monitor that targets `localhost` on the controller now reports "destination not allowed". Use the host's LAN address instead.
- **Checks from nodes** (`net.probe`, `net.trace`, new capability `probe`). Probing is off unless the node's own `/etc/raynodes/agent.json` lists `probe_allow` CIDRs. The node enforces this list on every dialled address, whatever the controller asks. Probes run in the unprivileged agent: ICMP uses unprivileged ping sockets, and path tracing uses UDP with rising TTL and `IP_RECVERR` (no raw sockets, no root). The UI shows each location's status, latency, loss and jitter, with a "Trace path" action.
- **Heartbeats.** Push URLs carry a 256-bit token, and only its SHA-256 hash is stored. The URL is shown once and can be rotated. Each heartbeat monitor is limited to one ping every 2 s. A job can report `?status=down&msg=…`; the message is redacted. A heartbeat is expected either every N seconds or on a cron schedule, with a grace period. A missed heartbeat raises one alert, not a stream of them.
- **SLOs.** Each monitor can have a 30-day target. The UI shows the remaining error budget. A burn-rate alert fires when failures over one hour reach 14.4 times the sustainable rate (the multi-window threshold from the Google SRE workbook). A daily rollup keeps 400 days of history; raw results are kept for 7 days.
- **Public status pages** at `/status/{slug}`. They are opt-in and unauthenticated, and responses are cached for 30 s. They show only each monitor's public name, its current state and 90 daily uptime bars. They never show targets, IP addresses, error text or probe locations; a test enforces this.

### Measured on real Linux (Docker network, non-root)

- 200 monitors (the cap) checked every 20 s from the controller and two nodes: controller about 1% CPU and 41 MB, agents about 1% CPU and 18–25 MB RSS. Node ops answered in 44–76 ms during the load.
- netem on one node (38 ± 9 ms delay, 4% loss) was reported only for that location (for example 10% loss, 44.5 ms, 6.3 ms jitter) while the other node showed 0.4 ms.
- Scale test (`go test -tags scale -run TestMonitorListScale ./controller/server`): with 6,048,000 stored results (200 monitors × 3 locations × 7 days at one per minute), the full monitor list is computed in 0.92 s.
- Ping latency is no longer reported for runs where every packet was lost (it used to record the elapsed time).
- Path tracing finishes in about 5 s, even when routers don't reply.
- A v0.5.0 database upgraded with its monitors and history intact; the daily rollup is backfilled from existing results.

### Bugs found by real-system testing (fixed before release)

- `tracepath` buffers its output and needed about 57 s when hops don't reply, so the first version returned no hops. It was replaced by a native trace with per-hop deadlines.
- The monitor list read 7 days of raw rows for every monitor on each poll. It now uses SQL aggregates, a per-location index and the daily rollup.

### Not in this phase

- **SNMPv3** is not implemented. It needs a vetted SNMP library and credential storage, and it is planned for a later phase. Nothing in the UI claims SNMP support.
- Custom domains and incident write-ups on status pages.

## Phase D results (v0.7.0)

Built:
- **Alert flow.** Every alert-like signal goes through one path. Maintenance windows (everything, one device, or one monitor; at most 7 days) and dependency inhibition (a monitor marked "depends on" a device that is offline) withhold notifications but still record the alert. If it is still open when the reason lapses, the notification is sent then. Notifications within 20 s are grouped into one message.
- **Acknowledge and escalate.** Operators acknowledge alerts on devices they can see. Rules may escalate an unacknowledged alert to critical once, after 5 minutes to 7 days.
- **Anomaly rules.** The last 15 minutes against the median and robust spread of the same hour on the same weekday over 4 weeks (same hour on recent days until 3 weeks exist), with per-metric floors. No history, no claim.
- **Forecast rules and Capacity panel.** Theil–Sen slope over up to 14 days of hourly data, ignoring history before a sharp drop, with Sen's 90% interval. The range assumes independent errors and is described as understating real uncertainty.
- **Incidents.** Deterministic grouping by shared device or start time within 2 minutes; relapses within 10 minutes reopen. Starting points come from fixed rules (a device that went offline before signals that involve it; the earliest signal) with high, medium or low confidence and the reasons. Every incident carries the note that this is not proven cause. Viewers only see incidents whose devices they may monitor.

Checked:
- Unit tests for baselines, forecasts, correlation, maintenance, inhibition, grouping, escalation, validation, and the schema 8→9 upgrade.
- API test with an operator limited to one device: cannot see, acknowledge or view incidents for others; cannot create maintenance.
- Real Linux demo (isolated network, non-root): an upgraded v0.6.0 database, two devices taken down 20 s apart while one was in maintenance. The muted alert was recorded and not sent; incidents resolved after recovery, including across a controller restart.
- Load: 100 devices × 29 days of hourly history with two anomaly rules and one forecast rule. First evaluation each hour 2.3 s, then 51 ms, 4 MB heap.
- 12 hard kills (`kill -9`) of the controller during activity on a Linux filesystem: `PRAGMA integrity_check` ok.

Bugs found by the demo and fixed: monitor validation dropped `depends_on`; offline time showed the check time instead of last seen; a flapping device was listed twice.

Storage note: keep the controller data directory on a local Linux filesystem (a Docker volume or local bind mount). The demo database was corrupted once when it sat on a macOS Docker Desktop bind mount, which SQLite's WAL mode does not support.

Not in this phase: notification escalation to a different channel or person (escalation re-sends to the same channels as critical); learned or multi-metric anomaly models.
