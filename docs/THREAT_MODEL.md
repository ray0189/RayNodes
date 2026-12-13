# RayNodes threat model

Status: Phase 1 (identity, pairing, transport, monitoring). Remote administration is **not** implemented, and must not be until this model and its tests have been reviewed again.

## Assets
- Control of managed servers. Remote-admin capabilities will be the most valuable asset. In Phase 1, nodes accept no commands at all.
- The controller CA private key (`ca.key`). Whoever holds it can impersonate the controller to every node.
- Node identity keys (`node.key`). Each one can impersonate one node.
- Administrator credentials and sessions.
- Monitoring data and the audit log.

## Trust boundaries
```
Browser ──HTTPS──▶ Cloudflare ──tunnel──▶ controller :8443 (localhost)        [Cloudflare CAN read this traffic]
Agent ──WSS──▶ Cloudflare ──tunnel──▶ controller  ⟶  inner TLS 1.3 mTLS        [Cloudflare sees only ciphertext]
```

## Threats and mitigations

| Threat | Mitigation | Verified by |
|---|---|---|
| **Cloudflare TLS termination** reads agent traffic | A second TLS 1.3 session runs end-to-end inside the WebSocket, between the agent and the controller CA. Cloudflare only relays its ciphertext. | `TestFullPairingConnectRevoke`, transport tests |
| **MITM / malicious intermediary** impersonates the controller | Nodes pin the controller CA's SHA-256 SPKI fingerprint, which the operator enters at install. The handshake fails closed on a mismatch. There is no TOFU mode and no WebPKI fallback. | `TestWrongPinnedFingerprintFailsClosed`, `TestWrongControllerFingerprintFailsClosed` |
| **Downgrade** | Minimum version is TLS 1.3. ALPN `raynodes/1` is required on both sides; a mismatch aborts the handshake. | `TestTLS12Refused`, `TestNoALPNRefused` |
| **Stolen pairing code** | A code alone grants nothing. It is bound to one live enrolment TLS session and one node key. Approving also requires an authenticated admin, password re-entry, and an exact match on the node fingerprint the admin reviewed. The code dies when its session closes. | `TestCodeIsSingleUseAndBoundToSession`, `TestApproveRequiresReviewedFingerprint` |
| **Pairing brute force** | 40-bit codes, 5-minute TTL, at most 64 pending. Lookup requires an admin session and is limited to 10 per minute per user, plus a global limit of 30 failures per 10 minutes, after which lookups lock. | `TestPairingBruteForceLockout`, pairing unit tests |
| **Replay of enrolment** | Proof of possession is an Ed25519 signature over the TLS exporter of that exact session, so it can't be replayed into another session. Codes are single-use, enforced atomically. | `TestConcurrentTakeOnlyOnce`, single-use tests |
| **Replay of session traffic** | TLS 1.3 record sequence numbers and per-session ephemeral (EC)DHE keys. | Provided by Go `crypto/tls` |
| **Pairing-session hijack** | The certificate is delivered only on the enrolment session that created the code. If delivery fails, the new node is revoked automatically. | Code review: `controller/server/agent.go` |
| **Certificate theft** | Node keys are `0600` and owned by the unprivileged `raynodes` user; the agent refuses looser permissions. Certificates last 90 days and auto-renew. Revocation is immediate: the controller checks node status and the current serial on every handshake and drops the live session. | `TestVerifyNodeHookRejects`, revoke test |
| **Stolen admin credentials** | Argon2id hashing. Per-IP and per-user lockout. Sensitive actions require re-authentication. Sessions use HttpOnly, Secure, SameSite=Strict `__Host-` cookies with 12 h absolute and 1 h idle expiry. Cloudflare Access is recommended in front of the dashboard. | `TestLoginRateLimit` |
| **CSRF / cross-origin** | Strict `Origin` equality plus a per-session CSRF token on every state-changing request. Strict CSP, `frame-ancestors 'none'`. Agent WebSocket endpoints reject any request carrying an `Origin` header. | `TestDashboardCSRFAndOrigin` |
| **Compromised node** | A node holds only its own client certificate. Nodes cannot address each other (Phase 4 will add explicit, audited relays). Controller input is size-limited, strictly decoded, and its timestamps are overwritten. | frame fuzzing |
| **Compromised controller** | **This is the largest residual risk.** Limits on blast radius: node-side policy (`/etc/raynodes/agent.json`) disables every privileged capability by default and the controller cannot change it. The agent runs unprivileged under a hardened systemd sandbox. In Phase 1 the agent executes nothing. | See "Residual risks" |
| **Malicious agent/controller update** | Releases ship SHA256SUMS signed with an offline Ed25519 key. The installer verifies before installing and fails closed. Builds are reproducible (`-trimpath`, fixed buildid). Agent update keeps the previous binary and rolls back if the new one fails to start. | Manual sign/verify test |
| **Privilege escalation** | Agent runs as `raynodes` with no capabilities, `NoNewPrivileges`, `ProtectSystem=strict`, and seccomp `@system-service`. Controller container runs from `scratch` as UID 65532, read-only, all capabilities dropped. | Config review |
| **DoS** | Rate limits on login, enrolment and connect. Caps on WebSocket message size (256 KiB), frame size (64 KiB control), and pending enrolments. Handshake and read deadlines. yamux flow-control windows (backpressure). Optional bandwidth cap. Container memory/PID limits. | Partial |
| **Lateral movement** | No node-to-node path exists in Phase 1. | — |

## Residual risks and open items
1. **Controller compromise:** an attacker with `ca.key` can issue node certificates and impersonate the controller to nodes. Planned: require node-side confirmation (or a second signing key) for high-risk operations, and an offline root with an online intermediate.
2. **Enrolment fingerprint entry is manual.** This is deliberate (no TOFU), but operators may skip comparing values. The dashboard always shows both fingerprints.
3. **WebAuthn/passkeys, TOTP, recovery codes, per-node RBAC** are not implemented yet. Roles (`admin`/`operator`/`viewer`) are enforced server-side.
4. A rare race where approval and enrolment disconnect cross can leave an approved node that never received its certificate. It cannot connect (it has no key match). The admin should revoke it.
5. Cloudflare can read **dashboard** traffic, including passwords typed there. Use Cloudflare Access, and treat Cloudflare as trusted for the browser path only.
