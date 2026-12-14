# Platform feature-gap matrix and roadmap

This covers the "unified infrastructure management platform" specification. It
starts from what is in the repository as of commit `651e186` (Phases A–F of
the observability roadmap; see `OBSERVABILITY_ROADMAP.md`). "Done" means
implemented and covered by tests. "Partial" names what exists and what is
missing.

## Feature-gap matrix

| # | Module | Status | What exists | What is missing |
|---|--------|--------|-------------|-----------------|
| 1 | Advanced monitoring | **Done** (extend) | 5 s metrics with 3 retention tiers, PSI, SMART, GPU, containers, logs with search, alerts with maintenance, inhibition, grouping and escalation, anomaly and forecast rules, incident correlation, Prometheus export, service map, dashboards | eBPF collectors (opt-in), OTLP ingest |
| 2 | Docker and Compose | **Done** (extend) | containers, images, volumes, networks, stacks, compose read/write, logs, stats, OOM/restart events | image update checks, per-stack resource limits UI, registry credentials |
| 3 | App catalogue | **Missing** | compose write op to build on | signed, versioned template index; deploy form; per-app monitoring and backup templates; updates; optional Cloudflare publishing (the tunnel integration exists) |
| 4 | Cross-node file manager | **Partial** | single-pane browser, read/write/rename/delete/mkdir, streamed upload/download, policy file roots | dual pane, cross-node copy, sync, archives, permissions/ownership edit, search, previews with highlighting, diff, checksums, duplicates, storage analysis, versions |
| 5 | Resumable transfer engine | **Missing** | one-shot streams over the mTLS tunnel | chunked, content-addressed transfers with resume, progress, cancel, rate limit, end-to-end hash check; direct node-to-node with relay fallback |
| 6 | Backup and DR | **Missing** | none (only the controller's own SQLite) | restic/kopia/rclone driver, per-node repository credentials, append-only/immutable targets, schedules, retention, verify, restore, browse, replication; controller backup and restore without re-enrolling |
| 7 | Storage, RAID, ZFS, LVM | **Partial** | disk.info, SMART, filesystem metrics | mdadm/ZFS/LVM status (read-only first), scrubs, then approved changes |
| 8 | systemd | **Partial** | list, start/stop/restart, journal | dependency graph, crash history, unit backups, scheduled maintenance, restart policies |
| 9 | Databases | **Partial** | handshake checks, metrics integrations | per-engine status pages, slow-query views, dump/restore through backups |
| 10 | Networking | **Partial** | interfaces, listeners, connections, forwards (authorised, destination-restricted), probes and traceroute from nodes | private overlay (WireGuard), firewall views |
| 11 | Virtualisation | **Missing** | none | libvirt/Proxmox (read-only first), then lifecycle actions |
| 12 | Antivirus and threat detection | **Partial** | file integrity monitoring, SSH login alerts | ClamAV module (opt-in, resource limited), YARA rules, scheduled and on-demand scans |
| 13 | Quarantine and forensics | **Missing** | per-node revocation | quarantine mode enforced on the agent (network lockdown except the controller), evidence collection, release with approval |
| 14 | Vulnerability management | **Missing** | package update lists | CVE matching against installed packages (OSV/distro feeds), CIS-style checks |
| 15 | Automation | **Partial** | scheduled commands on chosen nodes with audit | the shared job engine (below), runbooks, approvals |
| 16 | Uptime | **Done** | HTTP/keyword/JSON/TCP/DNS/ping/WebSocket/DB/heartbeat/metrics checks from controller and nodes, SLOs, status pages | none |
| 17 | Package updates | **Partial** | list, refresh, upgrade (reauth) | schedules, staged rollouts, reboot coordination, history |
| 18 | External integrations | **Partial** | notifications (several channels), Cloudflare, Prometheus export, metrics integrations with sealed credentials | webhooks in, more providers |
| 19 | AI diagnostics | **Missing** | deterministic incident correlation (the required groundwork) | opt-in, read-only, evidence-citing assistant; actions only as proposals that a person approves |
| 20 | Reporting and compliance | **Partial** | audit log, SLO reports | scheduled PDF/CSV reports, compliance checks, evidence export |

Cross-cutting:

| Area | Status | Missing |
|------|--------|---------|
| Optional modules | **Done** (v0.8.0) | Per-node module selection (node policy capabilities already restrict nodes); agent-side skipping of log collection when central logs are off |
| Background job engine | **Done** (v0.8.0) | Moving existing long operations (package upgrades, agent updates, scheduled tasks) onto it |
| Approvals | **Partial** | reauth exists for dangerous ops; add a two-person rule option for destructive storage, network and recovery operations |

## Phased roadmap

Each phase ships on its own, keeps existing installations working, and is
released only after its tests (unit, integration, real Linux, failure and
interruption) pass.

1. **Foundation (done in v0.8.0).** Module registry (the controller and agent refuse ops of disabled modules), the durable job engine, and controller backup and restore that keeps node enrolments (CA key and database snapshot, encrypted with an operator passphrase).
2. **Backup and DR (#6).** Restic as the engine, run by the agent's helper under resource limits. Each node gets its own repository and credentials, and the controller holds no node's repository password unless the operator chooses to escrow it. Targets that support append-only or object lock (rest-server `--append-only`, S3 object lock) protect history against a compromised node. rclone covers the other providers. Includes verification, restore, snapshot browsing and cross-node restore.
3. **Transfer engine (#5) and file manager (#4).** Chunked transfers that resume, verify each chunk and the whole file with SHA-256, with rate limits, through the job engine. Then the dual-pane UI, cross-node copy and the remaining features. Archive extraction is size-, count- and path-checked, and previews are rendered as text only.
4. **Security (#12, #13, #14).** CVE matching, the ClamAV module, and agent-enforced quarantine with forensics.
5. **Operations (#3, #7, #8, #17).** App catalogue with signed templates, read-only storage views and then approved actions, deeper systemd management, update scheduling.
6. **Wider infrastructure (#9, #10, #11, #18, #20).** Database pages, WireGuard overlay, virtualisation, reporting.
7. **AI diagnostics (#19).** Opt-in and read-only: it summarises incidents with cited evidence and can only propose actions.

Deferred from the observability roadmap: eBPF collectors (the service map uses `/proc`), OTLP ingest, and CVE matching (now part of phase 4 above).

## Phase 1 results (v0.8.0)

- **Modules:** 14 optional modules, all enabled by default. A disabled module's API routes return 404, its device operations are refused at the controller's single operation gateway, and its background loops stop. Changing modules needs an administrator with password or 2FA and is audited. The UI hides disabled pages.
- **Jobs:** a durable job table with a pool of 4 workers. Jobs have progress, cancellation, hard timeouts, retries with exponential backoff (permanent errors and panics are not retried), audit records, a 500-job queue limit and 30-day retention. After a controller restart, jobs that were running are retried if they have attempts left and failed otherwise. The first job kind is an on-demand file-integrity scan.
- **Controller backup and restore:** `raynodes-controller backup|restore`, encrypted with age. Tested on Linux: a backup was taken from a running controller, the controller was destroyed, and the backup was restored onto a new one. The device reconnected under its original ID with the same CA fingerprint and no re-enrolment. A wrong passphrase, a tampered file, path traversal, links and unknown entries are all refused before anything is written.
