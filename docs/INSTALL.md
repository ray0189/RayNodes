# Installation

## 0. One-time: release signing (repository owner)
```bash
bash deployment/gen-release-key.sh
```
Store `release.key` as the GitHub Actions secret `RELEASE_SIGNING_KEY` and keep an offline copy. Paste the contents of `release.pub` into `RELEASE_PUBKEY` in `install.sh`. Until that's done, the installer refuses to install anything.

Tag a release (`git tag v0.1.0 && git push --tags`). The release workflow builds reproducible amd64/arm64 binaries and publishes signed `SHA256SUMS`.

## 1. Verify and run the installer
```bash
curl -fsSLO https://github.com/<owner>/RayNodes/releases/latest/download/install.sh
curl -fsSLO https://github.com/<owner>/RayNodes/releases/latest/download/install.sh.sig
openssl pkeyutl -verify -pubin -inkey release.pub -rawin -in install.sh -sigfile install.sh.sig
sudo bash install.sh
```

## 2. Host (VPS)
Choose **[1] Host**. Enter `https://management.example.com` and `https://nodes.example.com`, then create the admin.

In your existing Cloudflare Tunnel, add both hostnames pointing at `http://localhost:8443`. Put Cloudflare Access on the **dashboard hostname only**.

Note the printed **CA fingerprint**. It is also shown under Dashboard → Security.

## 3. Node (NAS, other servers)
Choose **[2] Node**. Enter `https://nodes.example.com` and the CA fingerprint. A pairing code appears. In the dashboard, go to Devices → Add Device, enter the code, check that the fingerprint matches what the node printed, confirm your password, and approve.

## 4. Back up and restore the controller

A controller backup holds a consistent snapshot of the database, the CA certificate and key, the key that encrypts stored secrets, and the Cloudflare tunnel token if one exists. It is encrypted with [age](https://age-encryption.org) using a passphrase of at least 12 characters. Keep the passphrase apart from the backup: anyone with both can impersonate your controller to every node.

The passphrase is read from a file (mode 0600) or the `RAYNODES_BACKUP_PASSPHRASE` environment variable, never from a command-line argument.

```bash
raynodes-controller backup --data /var/lib/raynodes --passphrase-file /root/rn-pass --out /root/raynodes-$(date +%F).rnbak
```

The backup can be taken while the controller is running. To restore, stop the controller and restore into an empty data directory:

```bash
raynodes-controller restore --data /var/lib/raynodes --passphrase-file /root/rn-pass --in /root/raynodes-2026-12-14.rnbak
```

Then start the controller. Nodes keep their enrolment: they pin the same CA fingerprint and reconnect by themselves. Restore checks the passphrase, every file's checksum and the database's integrity before anything is written; a damaged or tampered backup changes nothing. `--force` replaces an existing data directory.

Do not run `raynodes-controller fingerprint` or `serve` against an empty data directory before restoring: either one creates a new CA, and nodes will refuse it.

## Local development
```bash
cd web && npm ci && npm run build && cd ..
go test -race ./...
go run ./controller/cmd/raynodes-controller admin create --data ./dev-data
go run ./controller/cmd/raynodes-controller serve --data ./dev-data --public-origin http://localhost:8443
```
