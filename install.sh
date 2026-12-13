#!/usr/bin/env bash
# RayNodes universal installer.
#
# Every downloaded artifact is verified against SHA256SUMS, and SHA256SUMS is
# verified against an Ed25519 signature made with the release key below.
# Nothing unverified is ever executed. Recommended usage (verify first):
#   curl -fsSLO https://github.com/<owner>/RayNodes/releases/latest/download/install.sh
#   curl -fsSLO https://github.com/<owner>/RayNodes/releases/latest/download/install.sh.sig
#   (verify install.sh.sig as described in docs/INSTALL.md), then: sudo bash install.sh
set -euo pipefail
umask 077

REPO="${RAYNODES_REPO:-ray0189/RayNodes}"
RN_VERSION="${RAYNODES_VERSION:-latest}"
# Release signing public key (Ed25519, PEM). Generated with deployment/gen-release-key.sh.
RELEASE_PUBKEY='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAdzCUm+QwV529aMF+to7IDdqDZDpQ5Se2kf7abUIcGcs=
-----END PUBLIC KEY-----'

PREFIX=/opt/raynodes
BIN=/usr/local/bin
ETC=/etc/raynodes
STATE=/var/lib/raynodes

die() { echo "error: $*" >&2; exit 1; }
say() { echo "$*"; }

need_root() { [ "$(id -u)" -eq 0 ] || die "run as root (sudo bash install.sh)"; }

detect_platform() {
  # Read os-release in a subshell: it defines VERSION, NAME, ID... which must
  # not leak into (and overwrite) the installer's own variables.
  local os_id
  os_id="$( . /etc/os-release 2>/dev/null && echo "${ID:-}")" || die "cannot detect OS"
  case "$os_id" in ubuntu|debian) ;; *) die "unsupported OS '${os_id:-?}' (Ubuntu and Debian are supported)";; esac
  case "$(uname -m)" in x86_64|amd64) ARCH=amd64;; aarch64|arm64) ARCH=arm64;; *) die "unsupported architecture $(uname -m)";; esac
  for c in curl openssl sha256sum systemctl; do command -v "$c" >/dev/null || die "missing required tool: $c"; done
  openssl version | grep -qE '^OpenSSL ([3-9]|[1-9][0-9])\.' || die "OpenSSL 3+ is required for Ed25519 signature verification"
}

release_url() {
  if [ "$RN_VERSION" = latest ]; then echo "https://github.com/$REPO/releases/latest/download/$1"
  else echo "https://github.com/$REPO/releases/download/$RN_VERSION/$1"; fi
}

# get <artifact> <dest>: from GitHub over HTTPS, or from a local release
# directory (RAYNODES_LOCAL_RELEASE, for air-gapped/testing). Either way the
# signature check below is mandatory.
get() {
  if [ -n "${RAYNODES_LOCAL_RELEASE:-}" ]; then cp "$RAYNODES_LOCAL_RELEASE/$1" "$2"
  else curl -fsSL --proto '=https' --tlsv1.2 "$(release_url "$1")" -o "$2"; fi
}

# fetch_verified <artifact> <dest>: download, check signature and hash. Fails closed.
fetch_verified() {
  local name="$1" dest="$2"
  if [ -n "${RAYNODES_RELEASE_PUBKEY_FILE:-}" ]; then RELEASE_PUBKEY="$(cat "$RAYNODES_RELEASE_PUBKEY_FILE")"; fi
  [ "$RELEASE_PUBKEY" != "__RAYNODES_RELEASE_PUBKEY__" ] || die "this installer has no release key embedded; refusing to install unsigned software"
  local tmp; tmp="$(mktemp -d)"; trap "rm -rf '$tmp'; trap - RETURN" RETURN
  printf '%s\n' "$RELEASE_PUBKEY" > "$tmp/release.pub"
  get SHA256SUMS "$tmp/SHA256SUMS"
  get SHA256SUMS.sig "$tmp/SHA256SUMS.sig"
  openssl pkeyutl -verify -pubin -inkey "$tmp/release.pub" -rawin -in "$tmp/SHA256SUMS" -sigfile "$tmp/SHA256SUMS.sig" >/dev/null \
    || die "SIGNATURE VERIFICATION FAILED for SHA256SUMS - aborting"
  get "$name" "$tmp/$name"
  (cd "$tmp" && grep -E "  $name\$" SHA256SUMS | sha256sum -c --status -) || die "checksum mismatch for $name - aborting"
  install -m 0755 "$tmp/$name" "$dest"
}

compose() { if docker compose version >/dev/null 2>&1; then docker compose "$@"; else die "Docker Compose v2 is required"; fi; }

install_host() {
  command -v docker >/dev/null || die "Docker is required for Host mode"
  read -rp "Public dashboard URL (e.g. https://management.example.com): " ORIGIN
  [[ "$ORIGIN" =~ ^https://[A-Za-z0-9.-]+$ ]] || die "must be https://hostname"
  read -rp "Public agent URL (e.g. https://nodes.example.com): " AGENT_URL
  [[ "$AGENT_URL" =~ ^https://[A-Za-z0-9.-]+$ ]] || die "must be https://hostname"
  install -d -m 0755 "$PREFIX/host"
  install -d -m 0700 -o 65532 -g 65532 "$PREFIX/host/data"
  fetch_verified "raynodes-controller-linux-$ARCH" "$PREFIX/host/raynodes-controller"
  cp "$(dirname "$0")/deployment/Dockerfile.runtime" "$PREFIX/host/Dockerfile" 2>/dev/null || cat > "$PREFIX/host/Dockerfile" <<'DF'
FROM scratch
COPY raynodes-controller /raynodes-controller
USER 65532:65532
ENV RAYNODES_DATA=/data RAYNODES_LISTEN=0.0.0.0:8443
VOLUME /data
ENTRYPOINT ["/raynodes-controller"]
CMD ["serve"]
DF
  cat > "$PREFIX/host/docker-compose.yml" <<YML
services:
  controller:
    build: .
    image: raynodes-controller:local
    container_name: raynodes-controller
    restart: unless-stopped
    environment:
      RAYNODES_PUBLIC_ORIGIN: "$ORIGIN"
      RAYNODES_AGENT_URL: "$AGENT_URL"
    ports: ["127.0.0.1:8443:8443"]
    volumes: ["$PREFIX/host/data:/data"]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 256m
    pids_limit: 128
    networks: [raynodes]
  # Optional: only started when COMPOSE_PROFILES=tunnel (Settings > Cloudflare >
  # "Create a new tunnel" writes the connector token it reads).
  cloudflared:
    image: cloudflare/cloudflared:2026.12.0
    container_name: raynodes-cloudflared
    profiles: [tunnel]
    restart: unless-stopped
    command: ["tunnel", "--no-autoupdate", "run", "--token-file", "/token/token"]
    user: "65532:65532"
    volumes: ["$PREFIX/host/data/cloudflared:/token:ro"]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 128m
    networks: [raynodes]
networks:
  raynodes: {}
YML
  install -d -m 0700 -o 65532 -g 65532 "$PREFIX/host/data/cloudflared"
  if [ ! -f "$PREFIX/host/.env" ]; then
    say ""
    say "Cloudflare: if you ALREADY run a tunnel, answer N and add the two hostnames to it"
    say "(by hand, or from Settings > Cloudflare in the dashboard). Answer Y only if you"
    say "want RayNodes to run its own cloudflared, set up from the dashboard later."
    read -rp "Run a bundled cloudflared for RayNodes? [y/N] " cf
    if [[ "$cf" =~ ^[Yy] ]]; then echo "COMPOSE_PROFILES=tunnel" > "$PREFIX/host/.env"; else : > "$PREFIX/host/.env"; fi
  fi
  echo "$AGENT_URL" > "$PREFIX/host/agent_url"
  (cd "$PREFIX/host" && compose build -q && compose run --rm controller fingerprint >/dev/null)
  if [ -s "$PREFIX/host/data/raynodes.db" ]; then
    # Re-run on an existing install: keep users, CA and devices exactly as they are.
    say ""; say "Existing controller data found; keeping current users, devices and CA."
  else
    say ""; say "Create the initial administrator:"
    read -rp "Admin username [admin]: " ADMIN; ADMIN="${ADMIN:-admin}"
    (cd "$PREFIX/host" && compose run --rm -it controller admin create --username "$ADMIN")
  fi
  (cd "$PREFIX/host" && compose up -d)
  FP="$(cd "$PREFIX/host" && compose run --rm controller fingerprint | tr -d '\r')"
  cat <<TXT

RayNodes controller is running on http://127.0.0.1:8443 (localhost only).

Controller CA fingerprint (nodes must be given this exact value):
  $FP

Cloudflare Tunnel: the easiest way is the dashboard: Settings > Cloudflare
(adds only these two hostnames, never changes your other routes). Or add the two
public hostnames to your EXISTING tunnel by hand
(Zero Trust > Networks > Tunnels > your tunnel > Public Hostname), both with
service http://localhost:8443:
  ${ORIGIN#https://}  -> http://localhost:8443   (dashboard; Cloudflare Access recommended)
  ${AGENT_URL#https://} -> http://localhost:8443   (agents; do NOT put Cloudflare Access on this one)
If cloudflared runs in Docker, use http://host.docker.internal:8443 or attach it to the
raynodes network and use http://raynodes-controller:8443. Nothing else is changed.

TXT
  read -rp "Also manage this host as a device? [Y/n] " ans
  if [[ ! "$ans" =~ ^[Nn] ]]; then CONTROLLER_URL="http://127.0.0.1:8443" CA_FP="$FP" install_node; fi
}

install_node() {
  if [ -z "${CONTROLLER_URL:-}" ]; then
    read -rp "Controller URL (e.g. https://nodes.example.com, or http://127.0.0.1:8443 on the host itself): " CONTROLLER_URL
    # Plain http only to this machine; the inner TLS layer still encrypts and pins.
    [[ "$CONTROLLER_URL" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ || "$CONTROLLER_URL" =~ ^http://(127\.0\.0\.1|localhost):[0-9]+$ ]] || die "must be https://hostname (or http://127.0.0.1:PORT on the controller host)"
    say "Enter the controller CA fingerprint (Dashboard > Security, or shown at Host install):"
    read -rp "Fingerprint: " CA_FP
  fi
  local norm; norm="$(echo "$CA_FP" | tr -d ' :-' | tr 'a-f' 'A-F')"
  [[ "$norm" =~ ^[0-9A-F]{64}$ ]] || die "fingerprint must be the full 64-hex-digit SHA-256 value"
  id raynodes >/dev/null 2>&1 || useradd --system --home-dir "$STATE" --shell /usr/sbin/nologin raynodes
  install -d -m 0700 -o raynodes -g raynodes "$STATE"
  install -d -m 0750 -o root -g raynodes "$ETC"
  fetch_verified "raynodes-agent-linux-$ARCH" "$BIN/raynodes-agent"
  [ -n "${P_PRESET:-}" ] || configure_policy
  cat > "$ETC/agent.json" <<JSON
{
  "controller_url": "$CONTROLLER_URL",
  "ca_fingerprint": "$CA_FP",
  "state_dir": "$STATE",
  "helper_socket": "/run/raynodes/helper.sock",
  "metrics_interval_seconds": 15,
  "bandwidth_limit_bytes_per_sec": 0,
  "policy": {
    "allow_terminal": $P_TERM, "terminal_user": "$P_TERM_USER",
    "allow_files": $P_FILES, "file_roots": [$P_ROOTS],
    "allow_docker": $P_DOCKER, "allow_packages": $P_PKG,
    "allow_admin": $P_ADMIN, "allow_network": $P_NET, "network_allow": [$P_NETALLOW]
  }
}
JSON
  chown root:raynodes "$ETC/agent.json"; chmod 0640 "$ETC/agent.json"   # agent can read, only root can change
  say ""; say "RayNodes Node Setup"; say ""; say "Controller URL: $CONTROLLER_URL"
  if [ -n "${JOIN_TOKEN:-}" ]; then
    # Token goes to the agent on stdin only (never argv/env), and only inside
    # the pinned, end-to-end encrypted enrolment session.
    runuser -u raynodes -- "$BIN/raynodes-agent" enrol --config "$ETC/agent.json" --token-stdin <<<"$JOIN_TOKEN" \
      || { JOIN_TOKEN=""; die "enrolment failed: the install command may have expired (10 minutes) or already been used. Generate a new one in Devices > Add Device."; }
    JOIN_TOKEN=""
  else
    runuser -u raynodes -- "$BIN/raynodes-agent" enrol --config "$ETC/agent.json" || die "enrolment failed"
  fi
  for u in raynodes-helper raynodes-agent; do
    fetch_verified "$u.service" "/etc/systemd/system/$u.service"; chmod 0644 "/etc/systemd/system/$u.service"
  done
  systemctl daemon-reload
  systemctl enable --now raynodes-helper raynodes-agent
  say "Agent installed and running (systemctl status raynodes-agent)."
}

# join_install: non-interactive install from the dashboard's one-paste
# command. Details arrive on stdin (a quoted heredoc), never as arguments.
join_install() {
  local line k v J_URL="" J_FP="" J_MODE=""
  JOIN_TOKEN=""
  [ -t 0 ] && die "--join reads the install details from standard input; copy the full command from Devices > Add Device"
  while IFS= read -r line || [ -n "$line" ]; do
    line="${line%$'\r'}"
    [ -z "$line" ] && continue
    k="${line%%=*}"; v="${line#*=}"
    case "$k" in
      controller) J_URL="$v";; fingerprint) J_FP="$v";; mode) J_MODE="$v";; token) JOIN_TOKEN="$v";;
      *) die "unexpected install input";;
    esac
  done
  [[ "$J_URL" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ || "$J_URL" =~ ^http://(127\.0\.0\.1|localhost):[0-9]+$ ]] || die "invalid controller URL"
  [[ "$JOIN_TOKEN" =~ ^[A-Za-z0-9_-]{43}$ ]] || die "invalid install token"
  [ -e "$STATE/node.key" ] && die "this server is already enrolled. To move it, run install.sh, choose Uninstall, then use a new install command."
  case "$J_MODE" in
    full)
      P_TERM=true; P_TERM_USER=root; P_FILES=true; P_ROOTS='"/"'; P_DOCKER=true; P_PKG=true
      P_ADMIN=true; P_NET=true; P_NETALLOW='"127.0.0.1:*"'
      cat <<TXT

==========================================================================
 RayNodes will grant FULL REMOTE ADMINISTRATIVE ACCESS to this server.
==========================================================================
 Controller: $J_URL
 Administrators of that dashboard will be able to:
   - open a root terminal and run any command as root
   - read, write and delete any file
   - manage Docker (root-equivalent), packages, services and processes
   - read system logs, reboot or shut down, and update the agent
   - reach services on this server's 127.0.0.1 through private forwards
 In practice this gives dashboard administrators root on this machine.
 The network-facing agent still runs unprivileged; a local root helper
 performs privileged actions and enforces /etc/raynodes/agent.json.
 Narrow this at any time by editing that file and restarting:
   systemctl restart raynodes-helper raynodes-agent
TXT
      ;;
    monitor)
      P_TERM=false; P_TERM_USER=""; P_FILES=false; P_ROOTS=""; P_DOCKER=false; P_PKG=false
      P_ADMIN=false; P_NET=false; P_NETALLOW=""
      cat <<TXT

==========================================================================
 RayNodes will install in MONITORING-ONLY mode.
==========================================================================
 Controller: $J_URL
 The dashboard will see metrics and system information only. No remote
 terminal, file, Docker, package, service, power or network access.
TXT
      ;;
    *) die "invalid mode";;
  esac
  local delay="${RAYNODES_CONFIRM_DELAY:-15}"
  [[ "$delay" =~ ^[0-9]+$ ]] || delay=15
  say " Running this as root is your local approval. Continuing in $delay seconds;"
  say " press Ctrl+C now to cancel. Nothing has been changed yet."
  say "=========================================================================="
  sleep "$delay"
  P_PRESET=1 CONTROLLER_URL="$J_URL" CA_FP="$J_FP" install_node
  sleep 3
  if systemctl is-active --quiet raynodes-agent && systemctl is-active --quiet raynodes-helper; then
    say ""; say "Done. This server is connected and now appears in your RayNodes dashboard."
  else
    die "services did not start; see: journalctl -u raynodes-agent -u raynodes-helper"
  fi
}

yesno() { local a; read -rp "$1 [y/N] " a; [[ "$a" =~ ^[Yy] ]] && echo true || echo false; }

# Node-side policy: the controller can never enable anything not allowed here.
configure_policy() {
  say ""; say "Node security policy - choose what the controller may do on this server."
  say "Everything defaults to NO. You can change /etc/raynodes/agent.json later (then: systemctl restart raynodes-helper raynodes-agent)."
  P_TERM=$(yesno "Allow remote terminal and commands?")
  P_TERM_USER=""
  if [ "$P_TERM" = true ]; then
    read -rp "  Run terminal sessions as which local user? [${SUDO_USER:-root}] " P_TERM_USER; P_TERM_USER="${P_TERM_USER:-${SUDO_USER:-root}}"
    id "$P_TERM_USER" >/dev/null 2>&1 || die "no such user: $P_TERM_USER"
  fi
  P_FILES=$(yesno "Allow file manager (read/write files as root within chosen folders)?")
  P_ROOTS=""
  if [ "$P_FILES" = true ]; then
    read -rp "  Allowed folders (space separated) [/home /srv /opt /etc /var/log] " r; r="${r:-/home /srv /opt /etc /var/log}"
    for d in $r; do [[ "$d" == /* ]] || die "folders must be absolute"; P_ROOTS="$P_ROOTS${P_ROOTS:+, }\"$d\""; done
  fi
  P_DOCKER=false; command -v docker >/dev/null && P_DOCKER=$(yesno "Allow Docker management (root-equivalent)?")
  P_PKG=$(yesno "Allow package updates (apt)?")
  P_ADMIN=$(yesno "Allow services, processes, logs, reboot/shutdown and agent updates?")
  P_NET=$(yesno "Allow private networking (forwards to/from this node)?")
  P_NETALLOW=""
  if [ "$P_NET" = true ]; then
    read -rp "  Local services other nodes may reach (host:port, space separated, e.g. 127.0.0.1:22) [] " r
    for t in $r; do [[ "$t" =~ ^[A-Za-z0-9.:-]+:[0-9]+$ ]] || die "invalid target $t"; P_NETALLOW="$P_NETALLOW${P_NETALLOW:+, }\"$t\""; done
  fi
}

update() {
  if [ -x "$BIN/raynodes-agent" ]; then
    fetch_verified "raynodes-agent-linux-$ARCH" "$BIN/raynodes-agent.new"
    cp -p "$BIN/raynodes-agent" "$BIN/raynodes-agent.prev"
    mv -f "$BIN/raynodes-agent.new" "$BIN/raynodes-agent"   # atomic rename
    systemctl restart raynodes-helper raynodes-agent
    sleep 10
    if ! systemctl is-active --quiet raynodes-agent || ! systemctl is-active --quiet raynodes-helper; then
      say "New agent failed to start; rolling back."
      mv -f "$BIN/raynodes-agent.prev" "$BIN/raynodes-agent"; systemctl restart raynodes-helper raynodes-agent
      die "update rolled back"
    fi
    say "Agent updated."
  fi
  if [ -d "$PREFIX/host" ]; then
    cp -p "$PREFIX/host/raynodes-controller" "$PREFIX/host/raynodes-controller.prev"
    cp -a "$PREFIX/host/data" "$PREFIX/host/data.backup-$(date +%Y%m%d%H%M%S)"
    fetch_verified "raynodes-controller-linux-$ARCH" "$PREFIX/host/raynodes-controller"
    # Older installs: pass the saved agent URL to the controller (used for install commands).
    if [ -s "$PREFIX/host/agent_url" ] && ! grep -q RAYNODES_AGENT_URL "$PREFIX/host/docker-compose.yml"; then
      local au; au="$(head -n1 "$PREFIX/host/agent_url")"
      if [[ "$au" =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]]; then
        sed -i "s#^\(      RAYNODES_PUBLIC_ORIGIN: .*\)\$#\1\n      RAYNODES_AGENT_URL: \"$au\"#" "$PREFIX/host/docker-compose.yml"
      fi
    fi
    # Older installs: add the optional (off by default) bundled cloudflared service.
    if ! grep -q "raynodes-cloudflared" "$PREFIX/host/docker-compose.yml" && [ "$(tail -n2 "$PREFIX/host/docker-compose.yml")" = "$(printf 'networks:\n  raynodes: {}')" ]; then
      head -n -2 "$PREFIX/host/docker-compose.yml" > "$PREFIX/host/docker-compose.yml.new"
      cat >> "$PREFIX/host/docker-compose.yml.new" <<YML
  cloudflared:
    image: cloudflare/cloudflared:2026.12.0
    container_name: raynodes-cloudflared
    profiles: [tunnel]
    restart: unless-stopped
    command: ["tunnel", "--no-autoupdate", "run", "--token-file", "/token/token"]
    user: "65532:65532"
    volumes: ["$PREFIX/host/data/cloudflared:/token:ro"]
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true"]
    mem_limit: 128m
    networks: [raynodes]
networks:
  raynodes: {}
YML
      mv -f "$PREFIX/host/docker-compose.yml.new" "$PREFIX/host/docker-compose.yml"
      install -d -m 0700 -o 65532 -g 65532 "$PREFIX/host/data/cloudflared"
      [ -f "$PREFIX/host/.env" ] || : > "$PREFIX/host/.env"
      say "Added the optional bundled cloudflared (off; enable with COMPOSE_PROFILES=tunnel in $PREFIX/host/.env)."
    fi
    (cd "$PREFIX/host" && compose build -q && compose up -d)
    say "Controller updated (data backup kept next to data/)."
  fi
}

uninstall() {
  read -rp "Remove RayNodes from this machine? [y/N] " a; [[ "$a" =~ ^[Yy] ]] || exit 0
  if systemctl list-unit-files raynodes-agent.service >/dev/null 2>&1; then
    systemctl disable --now raynodes-agent raynodes-helper 2>/dev/null || true
    rm -f /etc/systemd/system/raynodes-agent.service /etc/systemd/system/raynodes-helper.service; systemctl daemon-reload
  fi
  rm -f "$BIN/raynodes-agent" "$BIN/raynodes-agent.prev"
  read -rp "Delete node identity and config ($STATE, $ETC)? [y/N] " a
  [[ "$a" =~ ^[Yy] ]] && rm -rf "$STATE" "$ETC"
  if [ -d "$PREFIX/host" ]; then
    (cd "$PREFIX/host" && compose down) || true
    read -rp "Delete controller data, CA and database ($PREFIX/host/data)? This cannot be undone. [y/N] " a
    if [[ "$a" =~ ^[Yy] ]]; then rm -rf "$PREFIX"; else rm -f "$PREFIX/host/raynodes-controller"*; fi
  fi
  id raynodes >/dev/null 2>&1 && userdel raynodes 2>/dev/null || true
  say "RayNodes removed. Your Cloudflare tunnel, DNS and other services were not touched."
}

main() {
  need_root; detect_platform
  if [ "${1:-}" = "--join" ]; then join_install; exit 0; fi
  cat <<'MENU'
Welcome to RayNodes

Select installation mode:

[1] Host - Main management controller
[2] Node - Managed Linux server
[3] Update existing installation
[4] Uninstall RayNodes
MENU
  read -rp "> " choice
  case "$choice" in 1) install_host;; 2) install_node;; 3) update;; 4) uninstall;; *) die "invalid choice";; esac
}

main "$@"
