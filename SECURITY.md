# Security

Security is RayNodes' first priority. See [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the full model.

## What is implemented and tested (Phase 1)
- **End-to-end agent encryption:** TLS 1.3 with mutual certificate authentication runs *inside* the WSS connection, so Cloudflare relays ciphertext it cannot decrypt. Go `crypto/tls`, Ed25519 certificates, ephemeral key exchange (forward secrecy), AEAD cipher suites only. There is no custom cryptography.
- **Trust bootstrap:** nodes pin the controller CA by SHA-256 SPKI fingerprint. Fails closed, with no TOFU.
- **Pairing:** controller-generated 40-bit codes, 5-minute expiry, single use, bound to the enrolment TLS session and the node key. Proof of possession uses an Ed25519 signature over the TLS exporter. Approval requires an admin, password re-entry, and a fingerprint match. Rate limits and lockout apply.
- **Revocation:** immediate. Every handshake checks node status and the current certificate serial, and live sessions are dropped.
- **Dashboard:** Argon2id passwords, `__Host-` HttpOnly/Secure/SameSite=Strict session cookies, CSRF tokens plus strict Origin checks, CSP, login lockout, re-auth for sensitive actions, audit log. The audit log never stores passwords, tokens or keys.
- **Least privilege:** the agent runs as an unprivileged user in a hardened systemd sandbox. Node-side policy disables every privileged capability by default.
- **Supply chain:** signed SHA256SUMS (Ed25519), reproducible builds, `go mod verify`, `govulncheck`, `npm audit` in CI.

## Not yet implemented
Passkeys/WebAuthn, TOTP, recovery codes, per-node permissions, controller backup tooling, automatic update checks, and all remote administration (terminal, files, Docker, networking). None of these should be considered present.

## Reporting
Please report vulnerabilities privately through GitHub Security Advisories on this repository.
