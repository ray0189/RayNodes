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
| 4 | Cross-node file manager | **Partial** (v0.8.0) | dual pane over any two devices, drag-and-drop copy between devices, name search, SHA-256 checksums, resumable uploads and downloads, edit/rename/delete/mkdir within policy file roots | sync, archives, permissions/ownership edit, previews with highlighting, diff, duplicates, storage analysis, versions |
| 5 | Resumable transfer engine | **Partial** (v0.8.0) | 8 MiB ranges each checked with SHA-256, whole-file SHA-256 before the file is moved into place, resume from bytes on disk, progress, cancel, retries, average rate limit, as jobs | direct node-to-node (all data is relayed through the controller), content-addressed deduplication, folders (copies are per file) |
| 6 | Backup and DR | **Partial** (v0.8.0) | restic plans per device: schedules, retention, verification and prune, snapshot browsing, restores (including onto another device), append-only targets; controller backup/restore | restic/kopia/rclone driver, per-node repository credentials, append-only/immutable targets, schedules, retention, verify, restore, browse, replication; controller backup and restore without re-enrolling |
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

## Phase 2 results (v0.8.0): backups

Engine: restic, run on the device by the root helper with `nice`, `GOMAXPROCS=2` and `GOMEMLIMIT=1GiB`. The device has to opt in (`allow_backup`), and restores only write inside its `restore_roots`. Backup operations are controller-only: users act through plans, which are permission-checked and audited.

Credentials: each plan's repository password and storage keys are sealed with AES-256-GCM under a purpose bound to the plan's device, so a sealed value cannot be replayed for another device. Credentials are sent only for the duration of a job and pass to restic in its environment, never as arguments. Repository strings that could inject options into ssh or rclone are refused. Changing a plan's repository requires entering the password again.

Tested on Linux (Ubuntu 24.04, restic 0.16.4, rest-server with `--append-only`):
- Incremental backups to a local repository and an append-only rest-server. Retention "keep last 2" removed the oldest local snapshot. The append-only plan never asked for a deletion.
- A device trying to delete its own off-site snapshots with its own credentials got `403 Forbidden`; all snapshots survived.
- Snapshot browsing, and a restore that was byte-identical (203 files, modes and owners preserved).
- Restores outside `restore_roots`, into a non-empty directory, or without re-authentication were refused.
- Verification (`check --read-data-subset=10%`) followed by a prune.
- Killing the device's helper mid-backup: the job failed over to retries. Restarting the controller mid-backup: the job was requeued, the device stopped restic when the stream dropped, and the retry completed.

Known limits:
- **Resuming is not incremental within a run.** Restic 0.16 did not reuse 101 MiB uploaded by an interrupted run; the retry uploaded the full 300 MiB again. Restic only reuses data it has already indexed, which it does periodically during long runs. Leftover data is removed by the next prune, which never happens on append-only targets.
- A retry that runs before the device reconnects uses up an attempt.
- Cross-device restore is covered by unit tests only.
- Database dumps, Docker volume quiescing, whole-system images, rclone-only providers (Google Drive, OneDrive) and replication between repositories are not built yet.

## Phase 3 results (v0.8.0): transfers and file manager

How a transfer works:
- Transfers write to a partial file next to the destination (`.<name>.rnpart-<id>`), which accepts only a range that continues exactly where it ends and matches its SHA-256.
- Before the file is moved into place, the whole file's size and SHA-256 are checked against the source.
- A failed check discards the partial file. A source that changes during the copy stops the job.
- Device-to-device copies are jobs, so they get progress, cancel, retries and recovery after a controller restart. They need file permission on both devices, and replacing an existing file needs re-authentication.
- Browser uploads go in 8 MiB chunks, are checked by the controller and by the device, and resume after a page reload. Downloads support HTTP `Range`.
- A copied file gets the source's permission bits but never setuid, setgid or sticky.

Confinement: every file operation (list, read, edit, upload, download, mkdir, rename, delete, and all transfer steps) runs through Go's `os.Root`, opened at the policy file root that contains the target. Each path step is resolved relative to an open directory, and any step that leaves it, symbolic links included, is refused (`openat` on Linux). My first, hand-written version checked the path only after opening. A test that swaps a directory for a symbolic link between the check and the open showed it creating a partial file outside the roots, so it was replaced. That test now covers every operation and passes on macOS and Linux.

Tests run on Linux (Ubuntu 24.04), unprivileged:
- Chunked writes, refusal of gaps, overlaps and corrupt ranges, verification at commit, resume points, the symlink race, and boundary checks.
- End-to-end, a 20 MiB copy between two enrolled devices was byte-identical with the SHA-256 shown in the job. A device whose policy forbids file access failed at once rather than retrying.
- A resumable upload interrupted after its first chunk continued, and a ranged download returned correct bytes, with `416` for a range past the end of the file.

Known limits:
- Renaming between two different file roots is refused; copy instead.
- Folder copy, sync, archives, previews, diff, duplicate finding and storage analysis are not built yet.
- Interruption test: the destination device disconnected mid-copy of 40 MiB. The job retried after it reconnected and reported "resumed after 24.0 MiB". The result was byte-identical, with no partial file left behind.
