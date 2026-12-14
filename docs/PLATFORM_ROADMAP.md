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
| 3 | App catalogue | **Partial** (v0.8.0) | curated templates compiled into the signed controller (nginx, PostgreSQL, Redis, Gitea), images pinned to versions, typed and validated parameters in a 0600 .env, localhost by default, no-new-privileges; deploy as a job with re-authentication | more templates, per-app monitoring and backup templates, app updates, Cloudflare publishing from the catalogue |
| 4 | Cross-node file manager | **Partial** (v0.8.0) | dual pane over any two devices, drag-and-drop copy between devices, name search, SHA-256 checksums, resumable uploads and downloads, edit/rename/delete/mkdir within policy file roots | sync, archives, permissions/ownership edit, previews with highlighting, diff, duplicates, storage analysis, versions |
| 5 | Resumable transfer engine | **Partial** (v0.8.0) | 8 MiB ranges each checked with SHA-256, whole-file SHA-256 before the file is moved into place, resume from bytes on disk, progress, cancel, retries, average rate limit, as jobs | direct node-to-node (all data is relayed through the controller), content-addressed deduplication, folders (copies are per file) |
| 6 | Backup and DR | **Partial** (v0.8.0) | restic plans per device: schedules, retention, verification and prune, snapshot browsing, restores (including onto another device), append-only targets; controller backup/restore | restic/kopia/rclone driver, per-node repository credentials, append-only/immutable targets, schedules, retention, verify, restore, browse, replication; controller backup and restore without re-enrolling |
| 7 | Storage, RAID, ZFS, LVM | **Partial** (v0.8.0) | disk.info, SMART, filesystem metrics; mdadm, ZFS pool and LVM status every 5 minutes with alerts on degraded, rebuilding, failed or nearly full thin pools | scrubs, then approved changes |
| 8 | systemd | **Partial** (v0.8.0) | list, start/stop/restart, journal; unit details (restarts, exit status, memory, CPU, dependencies; never Environment=), 7-day failure and auto-restart history | dependency graph view, unit backups, restart-policy editing |
| 9 | Databases | **Partial** (v0.9.0) | handshake checks, metrics integrations; PostgreSQL and MySQL/MariaDB dumps inside the container before each backup, checked for the completion marker | per-engine status pages, slow-query views, guided restore |
| 10 | Networking | **Partial** (v0.9.0) | interfaces, listeners, connections, forwards (authorised, destination-restricted), probes and traceroute; read-only WireGuard view with links between devices and stale handshakes | managed overlay (key distribution), firewall views |
| 11 | Virtualisation | **Partial** (v0.9.0) | read-only libvirt view (state, vCPUs, memory, disks, NICs) | Proxmox API, lifecycle actions with approval, consoles |
| 12 | Antivirus and threat detection | **Partial** (v0.8.0) | file integrity monitoring, SSH login alerts; ClamAV module (opt-in, lowest CPU/I/O priority): scheduled and on-demand scans as jobs, alerts on detection | YARA rules, on-access scanning |
| 13 | Quarantine and forensics | **Partial** (v0.8.0) | per-node revocation; file quarantine (re-confirmed by ClamAV on the device, root-only, SHA-256 recorded), release to the recorded path and delete with re-authentication | device network quarantine (lockdown except the controller), evidence collection |
| 14 | Vulnerability management | **Partial** (v0.8.0) | package update lists; daily CVE matching against OSV.dev for Debian, Ubuntu and Alpine (opt-in): severity, fixed versions, new-finding alerts | RPM-based distributions, container image scanning, CIS-style checks |
| 15 | Automation | **Partial** | scheduled commands on chosen nodes with audit | the shared job engine (below), runbooks, approvals |
| 16 | Uptime | **Done** | HTTP/keyword/JSON/TCP/DNS/ping/WebSocket/DB/heartbeat/metrics checks from controller and nodes, SLOs, status pages | none |
| 17 | Package updates | **Partial** (v0.8.0) | list, refresh, upgrade (reauth); scheduled rollouts in device order that stop at the first failure, optional reboot when required and wait for the device, per-device history | maintenance windows tied to alert silencing, rollback |
| 18 | External integrations | **Partial** | notifications (several channels), Cloudflare, Prometheus export, metrics integrations with sealed credentials | webhooks in, more providers |
| 19 | AI diagnostics | **Partial** (v0.10.0) | opt-in incident summaries from Claude that must cite numbered, redacted evidence the controller already holds; no tools, no actions; audited | more evidence sources (recent logs, metrics around the incident), per-team opt-in, local model option |
| 20 | Reporting and compliance | **Partial** (v0.9.0) | audit log, SLO reports; fleet report (JSON/CSV, audited, formula-safe) | scheduled and PDF reports, compliance checks, evidence export |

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

## Phase 4 results (v0.8.0): vulnerabilities, antivirus, quarantine

Opt-in modules: a module can now start switched off. Vulnerability matching and antivirus are both opt-in. The first sends package data to an outside service, and the second loads about 1 GB of signatures on each device it scans.

### Vulnerability matching (module `vulns`)

How it works:
- The device reads its package database directly (`/var/lib/dpkg/status` or `/lib/apk/db/installed`) and runs no commands.
- The controller validates every name and version, since device data is untrusted.
- It queries OSV.dev once per source package, with only names, versions and the release (for example `Ubuntu:24.04:LTS`). Records are cached for a day.
- Severity is the distribution's own rating where one exists (Ubuntu priority), otherwise a CVSS 3.x base score computed with the formula in the FIRST specification. The scores match the specification's worked examples.
- High and critical findings that are new since the last scan raise a security notification.

Tests:
- An integration test with a fake OSV checks matching, fixed versions, binaries grouped under their source package, and the "new findings" count.
- The same test checks what leaves the controller: a malformed package name containing a shell command is never sent, and nothing identifies the device.
- A live run against the real OSV.dev, using the real package database of an Ubuntu 24.04 container, found 168 packages and 98 advisories (1 high, 85 medium, 8 low, 4 unrated), 14 of them with a fixed version. This test runs only with `RAYNODES_LIVE_OSV=1`, so CI never calls outside services.

### Antivirus (module `antivirus`)

Scanning:
- Runs `clamscan` on devices whose policy sets `allow_antivirus`, under `nice -n 19` and `ionice -c3`.
- Stays on one filesystem, never follows symbolic links, skips `/proc`, `/sys`, `/dev`, `/run` and the quarantine, and caps file and scan sizes.
- Scans run as jobs, on a schedule or on demand. A detection raises a critical security notification.

Quarantine:
- The device first checks the file with ClamAV again; a file it doesn't detect is refused.
- The file is renamed aside within its directory without following symbolic links, then copied to `/var/lib/raynodes/quarantine` with mode 0000. Its SHA-256, original path, mode and owner are recorded on the device.
- Release restores only to the recorded path, refuses if anything exists there, and checks the SHA-256.
- Quarantine can be automatic (set per device by an administrator), or done manually by a re-authenticated administrator. Release and delete always need re-authentication.

Tests: real ClamAV 1.5.5 on Ubuntu 24.04, running as root, with the EICAR test file and a one-line custom signature database. They covered:
- Detection, automatic quarantine through the controller, the quarantine list, and release (which needs re-authentication) with owner and mode restored.
- Refusals: a clean file, a symbolic link pointing at a detected file, release onto an existing file, and an invalid quarantine id.
- A device without `allow_antivirus`, whose refused scan is recorded as failed at once.

Fixed along the way: a job refused by device policy failed straight away, but backups and scans didn't record the failure, because their "last attempt" check didn't know about permanent refusals. Both now use one shared check.

Also fixed: running the full test suite as root, for the first time, found that commands run as a user without a home directory (such as `nobody`) failed with a misleading `fork/exec /bin/sh: no such file or directory`. They now start in `/`. The suite passes in three setups: as root with the `raynodes` service account, as root without it, and as an unprivileged user.

Known limits: rpm-based distributions aren't matched yet. Network quarantine of a whole device and forensic evidence collection aren't built yet. Signatures must be kept current on the device with `freshclam`.

## Phase 5 results (v0.8.0): apps, storage, systemd, updates

### App catalogue (module `apps`)

- **Where templates live:** templates are compiled into the controller binary, so the release signature covers them, and there is no separately downloaded index. Images are pinned to versions.
- **How parameters are handled:** parameters are typed (port, IPv4 listen address, name, password) and validated. They go only into the project's `.env` file (mode 0600), never into the Compose text. Empty passwords are generated and shown once to the administrator who deployed.
- **How deploy jobs keep secrets:** the `.env` is sealed (AES-256-GCM, bound to the target device) inside the job's stored arguments.
- **What the device does:** it creates a new directory under `/opt/raynodes-apps/` and refuses one that already exists. It runs `docker compose config` before `up -d`.
- **What a lint test enforces on every template:** no `privileged`, Docker socket, host network or PID namespace, `cap_add` or devices. It also requires images pinned to a version, `no-new-privileges`, and services that listen on 127.0.0.1 by default.

Tested in a disposable Docker-in-Docker container, never against your host's Docker:
- **nginx:** deployed and answered on localhost; its `.env` had mode 0600.
- **Duplicate project name:** refused, and the running app was left alone.
- **PostgreSQL:** deployed with a generated password, which never appears in plain text in the controller's database or its WAL file.
- **Refusals:** a device without Docker permission refused. Invalid ports and addresses, a newline injected into a value, a bad project name, and a missing re-authentication were all refused.

### Storage health (module `storage`)

Every 5 minutes each device reports mdadm arrays (read from `/proc/mdstat`), ZFS pools (`zpool list`/`status`) and LVM volume groups and logical volumes (`vgs`/`lvs` JSON). All of this is read-only.

An item that turns degraded, rebuilding or failed, or a thin pool over 90% full, raises an alert that resolves on recovery. Alert state is kept in memory, so open problems alert again once after a controller restart.

Tested:
- The parsers, against real kernel and tool output formats: a healthy RAID1, a degraded RAID5 with a failed member, a recovering RAID1, an inactive array, ZFS states, missing physical volumes, and a nearly full thin pool.
- End to end, with a device's `mdstat` switched from healthy to degraded and back: the alert opened once and resolved.
- Real arrays and pools were not created: that needs privileged loop devices on a host.

### systemd

- `svc.detail` reads a fixed list of properties: state, last result and exit status, restart count and policy, memory, CPU, tasks, user, unit file, and dependencies. It never reads `Environment=` or other properties that can hold secrets; a test checks this.
- `svc.history` lists unit failures and automatic restarts from the last 7 days, using systemd's catalog message IDs.
- Parsing is tested. Running against a live systemd needs a booted system, which wasn't available in the test containers.

### Scheduled updates (module `packages`)

- A rollout lists devices in order and runs on a schedule. For each device it refreshes, upgrades (security-only via unattended-upgrades, or everything) and reads `/var/run/reboot-required`.
- It reboots only when the rollout allows it and a reboot is required, then waits up to 20 minutes for the device to reconnect.
- The first failure stops the rollout and sends a notification. Runs are never retried automatically.
- Saving or running a rollout needs re-authentication, and each device's result is kept for a year.

Tested:
- A rollout whose first device refuses package operations stopped there and never touched the second device.
- On a real Ubuntu 24.04 container as root (opt-in with `RAYNODES_LIVE_APT=1`), a full upgrade changed 16 packages and reported the pending reboot. A second run upgraded nothing.
- The reboot-and-wait path is not tested end to end.

## Phase 6 results (v0.9.0): databases, WireGuard, virtual machines, reports

### Database dumps in backups

- A backup plan can list containers to dump first: `postgres <container> [role]` runs `pg_dumpall`, and `mysql <container>` runs `mariadb-dump` or `mysqldump`.
- The dump runs inside the container with the container's own credentials, so no database password reaches the controller.
- Output is gzipped to `/var/backups/raynodes-dumps/<plan>/` (mode 0700/0600) through a temporary file. That directory is added to the backup.
- A dump that errors, or that lacks the tool's completion marker (a truncated dump), fails the backup and leaves no file.
- Dumps run `docker exec`, which is root-equivalent, so the device also needs `allow_docker`.
- Tested against real `postgres:16-alpine` and `mariadb:11` in Docker-in-Docker: rows written before the dump were found in it. A truncated dump, a failing tool, and a missing `allow_docker` were each refused.

### WireGuard (module `wireguard`, read-only)

- `wg show all dump` is parsed on the device. Private keys are dropped while parsing, and preshared keys become only "set or not".
- The page shows each interface and its peers. Devices whose keys appear as each other's peers are linked, marked up, stale (endpoint set but no handshake in 3 minutes) or never.
- Tested against a real kernel WireGuard interface (a container with `CAP_NET_ADMIN`). Managing keys or configuring the overlay is not done yet.

### Virtual machines (module `virt`, read-only)

- `virsh -r domstats` gives each VM's state, vCPUs, memory, disks and NICs, falling back to `dominfo` where a driver omits them.
- Tested with real `virsh` against libvirt's built-in test driver. Not tested against KVM, which needs hardware virtualisation.

### Fleet report

- `GET /api/reports/fleet` (JSON, or `?format=csv`) has one row per device the user may monitor: online state, OS, agent, certificate expiry, vulnerability counts, last good backup, last update and pending reboot.
- CSV cells starting with `= + - @` or a tab are prefixed with `'`, so spreadsheets don't run them as formulas.
- Every export is audited.

## Phase 7 results (v0.10.0): AI diagnostics

### How it works

- **Opt-in:** this module is off by default. An administrator turns it on and stores a Claude API key, which needs re-authentication. The key is sealed with AES-256-GCM and is never returned by the API.
- **Who can use it:** an operator who may monitor every device in an incident can ask for a summary of it.
- **What gets sent:** the controller gathers only evidence it already holds, each item numbered (E1, E2, …):
  - the incident's events and rule-based hypotheses;
  - unhealthy storage items, open critical vulnerability counts, and OS, agent version and online state for the devices involved.

  Credentials are removed first: private keys, `password=`/`token=`-style values, Bearer tokens, common API key formats, JWTs, and passwords in URLs. The amount of evidence is capped.
- **What the model can do:** nothing beyond answering. It gets no tools, so it cannot reach devices. Its proposed actions are only text for a person to consider; nothing runs them.
- **How the answer is checked:**
  - The answer must match a JSON schema (structured outputs).
  - Citations of evidence that doesn't exist are removed, and statements left with no evidence are dropped and counted.
  - If the summary itself cites nothing, the answer is refused.
  - The system prompt tells the model to treat evidence text as data, because it comes from monitored machines and may contain injected instructions.
- **Credential isolation:** the request uses only the administrator's key. The SDK's usual environment and profile defaults are disabled, so neither the controller's environment variables, its base URL nor the host's Anthropic sign-ins can change where the data goes or whose account pays.
- **Audit:** each request is audited with the incident, how many evidence items were sent, and the model used.

### Tested

- Tests run against a local stand-in for the Claude API:
  - the module and key gating;
  - re-authentication when setting the key;
  - the key never being returned or stored in plain text;
  - that only the configured key is sent, even with `ANTHROPIC_API_KEY` and `ANTHROPIC_CUSTOM_HEADERS` set in the environment. This test failed before that protection was added;
  - that no tools are sent;
  - that a fabricated citation is removed.
- Redaction and citation checks have unit tests.
- **Not tested:** a live call to the Claude API, which needs a real key and is billed.
