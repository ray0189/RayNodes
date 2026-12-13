#!/usr/bin/env bash
# Generate the Ed25519 release signing key. Keep release.key OFFLINE / in a
# GitHub Actions secret (RELEASE_SIGNING_KEY); embed release.pub in install.sh.
set -euo pipefail
umask 077
openssl genpkey -algorithm ed25519 -out release.key
openssl pkey -in release.key -pubout -out release.pub
echo "Wrote release.key (secret) and release.pub. Embed release.pub into install.sh RELEASE_PUBKEY."
