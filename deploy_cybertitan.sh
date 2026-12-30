#!/usr/bin/env bash
# =============================================================================
# deploy_cybertitan.sh — CyberTitan XDR automated deployment
#
# CURRENT-SYSTEM one-shot (2026-12-30): harvested live backend + 9090
# Midnight Ops console + Dec-2026 layers (watchdog 37, retention ISM,
# vuln-ext, ct-intel ctl, AiSOC gateway/engine). Base = xdr-* rename
# package + canonical field fixes #44/#45/#46 (clone-retry extended to
# Shuffle/IRIS). Ansible prototype dropped. Old 8090 = optional bundle.
# Deploys the full stack described in DEPLOYMENT_GUIDE.md onto a fresh
# Ubuntu 22.04 VM: Wazuh 4.14.5 SIEM · Suricata 8.0.6 · Zeek 8.0.9 ·
# Velociraptor 0.77.1 · Shuffle (SOAR, swarm) · DFIR-IRIS 2.4.20 ·
# PostgreSQL 16 · Node 22 dashboard app + log bridge + nginx.
# The legacy :4443 portal is intentionally NOT deployed (not part of the
# main system — owner decision).
#
# Refresh 2026-10-25 (guide v1.1): the base install steps are unchanged.
# --verify-only now also covers the layers built on top of the base since
# 2026-10-23 — the SOAR automation layer, the advanced responses + intel
# pipeline, the integrations (guide §19–§22) — 35 checks in total. Those
# layers are installed by the guided procedures in guide §19–§22 (their
# assets live outside this script); this script verifies them.
#
# Properties: idempotent · resumable (state file) · secrets auto-generated
# into a chmod-600 file, never printed · full logging · --dry-run safe.
#
# Usage:
#   sudo ./deploy_cybertitan.sh [--config config.env] [options]
#   sudo ./deploy_cybertitan.sh --verify-only
#   sudo ./deploy_cybertitan.sh --uninstall [--purge] [--yes]
#
# Options:
#   --config FILE      config file (default: /etc/cybertitan/config.env,
#                      created interactively on first run if missing)
#   --dry-run          print the plan, change nothing
#   --skip-<step>      skip a step: os, repos, wazuh, suricata, zeek,
#                      velociraptor, shuffle, iris, app, firewall, verify,
#                      layers-soar, layers-advanced, layers-misp,
#                      layers-integrations, layers-views, new-system
#   --force-step NAME  re-run one step even if marked done
#   --with-firewall    enable the ufw ruleset from the guide (default: off,
#                      matching the reference system)
#   --verify-only      run the health checks (§15 of the guide) and exit
#   --with-layers      also deploy the one-shot layers, guide sections
#                      19-22 (DEFAULT for a full run)
#   --without-layers   base stack only; sections 19-22 stay manual
#   --uninstall        stop and remove the deployment (data kept)
#   --purge            with --uninstall: also delete data (DBs, volumes,
#                      indices) — irreversible
#   --yes              do not ask for confirmation (uninstall)
#   -h, --help         this text
#
# State & files:
#   /etc/cybertitan/config.env     operator configuration (600)
#   /etc/cybertitan/secrets.env    generated secrets (600) — never logged
#   /var/lib/cybertitan/state.env  step completion markers (resume)
#   /var/log/cybertitan-deploy.log full run log
#   <admin home>/docs/SECRETS_RESTRICTED.txt   human credentials record (600)
#   <admin home>/docs/ACCESS_ALL_TOOLS.md      per-tool URL + login record (600)
# =============================================================================
set -Eeuo pipefail
# package installs must never prompt: a dependency's debconf question
# (e.g. postfix, pulled in by zeek-lts) would otherwise block the run forever
export DEBIAN_FRONTEND=noninteractive

# ---------------------------------------------------------------------------
# Globals
# ---------------------------------------------------------------------------
VERSION_PINS="wazuh=4.14.5 suricata=8.0.6 zeek=8.0.9 velociraptor=0.77.1 node=22 postgresql=16 docker-ce=29.x shuffle_commit=59a54914 iris_commit=56ef91b5"
CT_DIR=/etc/cybertitan
STATE_DIR=/var/lib/cybertitan
STATE_FILE=$STATE_DIR/state.env

# --- One-shot layer inputs (guide sections 19-22; all optional) -------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
WITH_LAYERS="${WITH_LAYERS:-1}"                       # 1 = deploy layers after the base stack
ASSETS_DIR="${ASSETS_DIR:-$SCRIPT_DIR/assets}"        # bundled layer assets (workflows, scripts, templates)
APP_ENV_FILE="${APP_ENV_FILE:-/etc/xdr.env}" # dashboard env file (app_env_set target; was referenced but never defined — set -u killed the first caller)
VT_API_KEY="${VT_API_KEY:-}"                          # VirusTotal key for SOAR enrichment (optional; never hardcoded)
INTEL_AGENT_ID="${INTEL_AGENT_ID:-003}"               # designated agent for intel proactive blocks
INTEL_AGENT_NAME="${INTEL_AGENT_NAME:-}"              # its display name (default: agent-<id>)
INTEL_AGENT_IP="${INTEL_AGENT_IP:-}"                  # its IP (default: this VM's IP; cosmetic in the modelled alert)
LAN_SUBNET="${LAN_SUBNET:-}"                          # firewall LAN range ONLY (allowlist is 127.0.0.0/8 — Titan 2026-11-18/12-27)
MISP_ADMIN_USER="${MISP_ADMIN_USER:-admin@misp.local}"
MISP_ORG="${MISP_ORG:-CyberTitan}"
INTELOWL_ADMIN_USER="${INTELOWL_ADMIN_USER:-ctadmin}"
ARKIME_ADMIN_USER="${ARKIME_ADMIN_USER:-ctadmin}"
MONITOR_IFACE="${MONITOR_IFACE:-}"                    # capture interface for Arkime (default: default-route iface)
LOG_FILE=/var/log/cybertitan-deploy.log
CONFIG_FILE=$CT_DIR/config.env
SECRETS_FILE=$CT_DIR/secrets.env
DRY_RUN=0; VERIFY_ONLY=0; UNINSTALL=0; PURGE=0; ASSUME_YES=0; WITH_FIREWALL=0
FORCE_STEP=""; declare -A SKIP=()
CURRENT_STEP="boot"

# colours (only on a tty)
if [[ -t 1 ]]; then C_R=$'\033[31m'; C_G=$'\033[32m'; C_Y=$'\033[33m'; C_B=$'\033[36m'; C_0=$'\033[0m'
else C_R=""; C_G=""; C_Y=""; C_B=""; C_0=""; fi

# ---------------------------------------------------------------------------
# Logging / execution helpers.  NOTE: nothing in this section ever prints a
# secret value. Commands that carry secrets use run_secret (label only).
# ---------------------------------------------------------------------------
mkdir -p "$STATE_DIR" "$(dirname "$LOG_FILE")" 2>/dev/null || true
log()  { local ts; ts=$(date '+%F %T'); echo "[$ts] $*" | tee -a "$LOG_FILE" >/dev/null; }
say()  { echo "${C_B}==>${C_0} $*"; log "INFO  $*"; }
ok()   { echo "${C_G}  ✓${C_0} $*"; log "OK    $*"; }
warn() { echo "${C_Y}  ! $*${C_0}"; log "WARN  $*"; }
die()  { echo "${C_R}ERROR in step '$CURRENT_STEP': $*${C_0}" >&2; log "ERROR [$CURRENT_STEP] $*"; \
         echo "Re-run the script to resume from this step (state: $STATE_FILE)." >&2; exit 1; }
trap 'die "command failed (line $LINENO): ${BASH_COMMAND:0:120}"' ERR

run() { # run <cmd...> — logged, skipped in dry-run
  log "RUN   $*"
  if [[ $DRY_RUN == 1 ]]; then echo "  [dry-run] $*"; return 0; fi
  "$@"
}
run_secret() { # run_secret <label> <cmd...> — command itself never logged
  log "RUN   (secret) $1"; shift
  if [[ $DRY_RUN == 1 ]]; then echo "  [dry-run] (secret step)"; return 0; fi
  "$@"
}
git_clone_retry() { # git_clone_retry URL DIR [extra clone args] — FIX #46
  # Flaky-egress tolerant clone: forces HTTP/1.1 (the GnuTLS recv error /
  # early-EOF failure mode seen on slow links) and retries up to 4 times,
  # clearing any partial tree between attempts. Field-hit 2026-11-02:
  # the IntelOwl clone died twice at ~99% ("5370 bytes still expected")
  # on a ~50 KB/s link while the smaller MISP clone had succeeded.
  local url=$1 dir=$2; shift 2
  if [[ $DRY_RUN == 1 ]]; then echo "  [dry-run] git clone $* $url $dir (x4 retries, HTTP/1.1)"; return 0; fi
  local try
  for try in 1 2 3 4; do
    [ -d "$dir/.git" ] && return 0
    rm -rf "$dir"
    if git -c http.version=HTTP/1.1 clone "$@" "$url" "$dir"; then return 0; fi
    warn "git clone of $url failed (attempt $try/4) — retrying in 5s"
    sleep 5
  done
  die "git clone of $url failed after 4 attempts"
}
step_done() { grep -q "^STEP_$1=done" "$STATE_FILE" 2>/dev/null; }
mark_done() { [[ $DRY_RUN == 1 ]] && return 0; sed -i "/^STEP_$1=/d" "$STATE_FILE" 2>/dev/null || true; echo "STEP_$1=done" >> "$STATE_FILE" 2>/dev/null || true; }
begin_step() {
  CURRENT_STEP=$1
  if [[ -n "${SKIP[$1]:-}" ]]; then say "STEP $1 — skipped by flag"; return 1; fi
  if step_done "$1" && [[ "$FORCE_STEP" != "$1" ]]; then say "STEP $1 — already done (state), skipping"; return 1; fi
  say "STEP $1 — $2"; return 0
}
end_step() { mark_done "$CURRENT_STEP"; ok "step $CURRENT_STEP complete"; }

# ---------------------------------------------------------------------------
# Config: /etc/cybertitan/config.env, else interactive prompts, else fail.
# ---------------------------------------------------------------------------
cfg_default() { # cfg_default KEY DEFAULT
  if [[ -z "${!1:-}" ]]; then printf -v "$1" '%s' "$2"; fi
}
load_config() {
  if [[ -f "$CONFIG_FILE" ]]; then
    # shellcheck disable=SC1090
    set -a; source "$CONFIG_FILE"; set +a
  fi
  cfg_default CYBERTITAN_TZ "Etc/UTC"
  cfg_default ADMIN_EMAIL "admin@xdr.local"
  cfg_default BUNDLE_PATH ""   # optional old-8090 bundle; empty = placeholder
  cfg_default LAN_SUBNET ""
  cfg_default INDEXER_HEAP "4g"
  cfg_default ENABLE_FIREWALL "$WITH_FIREWALL"
  cfg_default LOGO_DARK_PATH ""
  cfg_default LOGO_LIGHT_PATH ""
  cfg_default DEFAULT_THEME "night"
  cfg_default AISOC_GATEWAY_URL ""
  cfg_default AISOC_GATEWAY_TOKEN ""
  cfg_default ANOMALY_AGENT_URL ""
  cfg_default ANOMALY_AGENT_TOKEN ""
  cfg_default COPILOT_API_URL ""
  cfg_default COPILOT_MODEL ""
  cfg_default COPILOT_API_STYLE "ollama"
  cfg_default COPILOT_API_KEY ""
  cfg_default DOMAIN ""
  cfg_default OLD_DOMAIN ""
  cfg_default VIRUSTOTAL_API_KEY ""
  cfg_default OLLAMA_URL ""
  cfg_default LLM_MODEL "soc-qwen-8b"
  cfg_default BUILD_FRONTEND "0"
  # VT key may arrive under either name; dashboard slot is VIRUSTOTAL_API_KEY
  [[ -n "${VIRUSTOTAL_API_KEY:-}" && -z "${VT_API_KEY:-}" ]] && VT_API_KEY="$VIRUSTOTAL_API_KEY"
  [[ -n "${VT_API_KEY:-}" && -z "${VIRUSTOTAL_API_KEY:-}" ]] && VIRUSTOTAL_API_KEY="$VT_API_KEY"
  : "${VM_IP:=$(hostname -I 2>/dev/null | awk '{print $1}')}"
  : "${VM_HOSTNAME:=$(hostname)}"
  if [[ -z "${VM_IP:-}" ]]; then
    if [[ -t 0 && $DRY_RUN == 0 ]]; then read -rp "VM static LAN IP: " VM_IP
    else die "VM_IP is not set and could not be auto-detected — set it in $CONFIG_FILE"; fi
  fi
  if [[ -t 0 && ! -f "$CONFIG_FILE" && $DRY_RUN == 0 ]]; then
    say "First run: creating $CONFIG_FILE (mode 600)"
    read -rp "Hostname [$VM_HOSTNAME]: " a; VM_HOSTNAME=${a:-$VM_HOSTNAME}
    read -rp "Admin email [$ADMIN_EMAIL]: " a; ADMIN_EMAIL=${a:-$ADMIN_EMAIL}
    read -rp "Optional old-8090 bundle path (Frontend_Glimpse, blank=skip) [$BUNDLE_PATH]: " a; BUNDLE_PATH=${a:-$BUNDLE_PATH}
    read -rp "Public domain for 9090 Host routing (blank=skip) [$DOMAIN]: " a; DOMAIN=${a:-$DOMAIN}
    mkdir -p "$CT_DIR"
    cat > "$CONFIG_FILE" <<EOF
VM_IP=$VM_IP
VM_HOSTNAME=$VM_HOSTNAME
ADMIN_EMAIL=$ADMIN_EMAIL
CYBERTITAN_TZ=$CYBERTITAN_TZ
BUNDLE_PATH=$BUNDLE_PATH
LAN_SUBNET=$LAN_SUBNET
INDEXER_HEAP=$INDEXER_HEAP
ENABLE_FIREWALL=$ENABLE_FIREWALL
EOF
    chmod 600 "$CONFIG_FILE"
  fi
  export VM_IP VM_HOSTNAME ADMIN_EMAIL
}

# ---------------------------------------------------------------------------
# Secrets: generated once into $SECRETS_FILE (600), reused on resume.
# ---------------------------------------------------------------------------
gen_pw() { # strong password: 28 chars, all classes present
  local p
  p=$(LC_ALL=C tr -dc 'A-Za-z0-9!@#%^*_+=' < /dev/urandom | head -c 24 || true)
  echo "Aa1!${p}"
}
gen_token() { openssl rand -hex 32; }
declare -A SECRET_CACHE=()
secret_get() {
  if [[ -n "${SECRET_CACHE[$1]:-}" ]]; then printf '%s' "${SECRET_CACHE[$1]}"; return 0; fi
  { grep -E "^$1=" "$SECRETS_FILE" 2>/dev/null || true; } | head -1 | cut -d= -f2-
}
secret_set() { # secret_set KEY VALUE — writes the file only, never logs VALUE
  SECRET_CACHE[$1]=$2
  if [[ $DRY_RUN == 1 ]]; then log "secret '$1' (dry-run — cached in memory only)"; return 0; fi
  mkdir -p "$CT_DIR"; touch "$SECRETS_FILE"; chmod 600 "$SECRETS_FILE"
  sed -i "/^$1=/d" "$SECRETS_FILE"; printf '%s=%s\n' "$1" "$2" >> "$SECRETS_FILE"
  log "secret '$1' stored in $SECRETS_FILE"
}
secret_ensure() { # secret_ensure KEY pw|token|token40 — echoes nothing; sets global S_VAL
  local v; v=$(secret_get "$1")
  if [[ -z "$v" ]]; then
    if [[ $2 == token ]]; then v=$(gen_token);
    elif [[ $2 == token40 ]]; then v=$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 40 || true);
    else v=$(gen_pw); fi
    secret_set "$1" "$v"
  fi
  S_VAL=$v
}

# ---------------------------------------------------------------------------
# Small idempotency helpers
# ---------------------------------------------------------------------------
pkg_ok() { dpkg -s "$1" >/dev/null 2>&1; }
svc_active() { systemctl is-active --quiet "$1" 2>/dev/null; }
wait_for() { # wait_for LABEL TIMEOUT_SECS cmd...
  local label=$1 tmo=$2; shift 2; local waited=0
  if [[ $DRY_RUN == 1 ]]; then echo "  [dry-run] would wait for: $label"; return 0; fi
  until "$@" >/dev/null 2>&1; do
    sleep 5; waited=$((waited+5))
    [[ $waited -ge $tmo ]] && die "timeout waiting for: $label"
  done
  ok "$label"
}
http_code() { curl -sk -m 8 -o /dev/null -w '%{http_code}' "$1" 2>/dev/null || echo 000; }

# ---------------------------------------------------------------------------
# STEP preflight
# ---------------------------------------------------------------------------
step_preflight() {
  CURRENT_STEP=preflight
  [[ $EUID == 0 ]] || die "run as root (sudo ./deploy_cybertitan.sh)"
  # FIX #44: under plain `sudo`, $HOME becomes /root — but the base steps
  # install the per-user trees (Shuffle, misp-docker, IntelOwl, …) under
  # the ADMIN user's home (resolved via getent SUDO_USER), while several
  # layer steps address those same trees via $HOME. With HOME=/root the
  # layers-soar hotload copied the bundled Shuffle apps into
  # /root/Shuffle/shuffle-apps while the backend scans
  # <admin home>/Shuffle/shuffle-apps — no app ever registered
  # ("store apps did not register after hotload: siemonster, twilio",
  # field-hit 2026-11-02 on a 15 GiB box installed from ~/oneshot).
  # Normalise HOME once, here, so every step sees the same tree.
  if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != "root" ]]; then
    local admin_home; admin_home=$(getent passwd "$SUDO_USER" | cut -d: -f6)
    [[ -n "$admin_home" && -d "$admin_home" ]] && export HOME="$admin_home"
  fi
  local os_id os_ver arch
  os_id=$(. /etc/os-release; echo "$ID"); os_ver=$(. /etc/os-release; echo "$VERSION_ID")
  arch=$(dpkg --print-architecture)
  if [[ "$os_id/$os_ver/$arch" != "ubuntu/22.04/amd64" ]]; then
    [[ $DRY_RUN == 1 ]] && warn "OS is $os_id $os_ver $arch — target is Ubuntu 22.04 amd64 (continuing dry-run)" \
      || die "unsupported OS: $os_id $os_ver $arch (need Ubuntu 22.04 amd64)"
  else ok "OS Ubuntu 22.04 amd64"; fi
  local ram_gb disk_gb
  ram_gb=$(awk '/MemTotal/{printf "%d", $2/1024/1024}' /proc/meminfo)
  disk_gb=$(df -BG --output=avail / | tail -1 | tr -dc '0-9')
  local cpu_n; cpu_n=$(nproc 2>/dev/null || echo 0)
  [[ $cpu_n -lt 8 ]] && warn "CPU ${cpu_n} vCPU — below 8 (recommend 16 vCPU / 64 GiB / 500 GiB NVMe; current reference runs 6/30 with swap pressure)"
  if [[ $ram_gb -lt 8 ]]; then [[ $DRY_RUN == 1 ]] && warn "RAM ${ram_gb} GiB < 8 GiB minimum (dry-run continues)" || die "RAM ${ram_gb} GiB < 8 GiB minimum (recommend 16 vCPU / 64 GiB / 500 GiB)"; fi
  [[ $ram_gb -lt 32 ]] && warn "RAM ${ram_gb} GiB — below 32 GiB (recommend 64 GiB)"
  [[ $disk_gb -lt 120 ]] && warn "free disk ${disk_gb} GiB — tight (recommend 500 GiB NVMe; vuln feed + indices + PCAP grow fast)"
  ok "resources: ${ram_gb} GiB RAM, ${disk_gb} GiB free on /"
  # internet (install-time only) — any HTTP response from a package source counts.
  # Retried: a single 8s probe dies on transient NAT/egress flaps even while
  # bulk traffic works (three preflight deaths on VM2's flaky link, 2026-10-27).
  local probe=000 _try
  for _try in 1 2 3; do
    probe=$(curl -s -m 8 -o /dev/null -w '%{http_code}' https://packages.wazuh.com/4.14/wazuh-install.sh 2>/dev/null || echo 000)
    [[ "$probe" =~ ^(200|301|302|403)$ ]] && break
    [ "$_try" -lt 3 ] && sleep 5
  done
  if [[ "$probe" =~ ^(200|301|302|403)$ ]]; then ok "internet reachable (package source answers)"
  else [[ $DRY_RUN == 1 ]] && warn "internet check inconclusive (HTTP $probe; dry-run continues)" || die "no internet — installation needs it (packages/images)"; fi
  # ports that must be free on a fresh VM (busy = probably already deployed)
  local p busy=0
  for p in 8090 9090 8797 8788 8088 9200 55000 8443 8444 8082 8005 9201 8899 8889 3001 5001; do
    if ss -tln 2>/dev/null | grep -q ":$p "; then
      if step_done app || step_done wazuh; then :; else busy=1; warn "port $p already in use"; fi
    fi
  done
  [[ $busy == 1 && $DRY_RUN == 0 ]] && warn "busy ports above — if this is a partial earlier deploy, resume will skip finished steps; otherwise stop and investigate"
  # the app bundle is an operator-supplied input (no public repo)
  [[ -d "$ASSETS_DIR/app/backend/server" && -d "$ASSETS_DIR/app/frontend-9090/dist" ]] || die "packaged current app layer missing under $ASSETS_DIR/app — package incomplete"
  [[ -z "$BUNDLE_PATH" || -d "$BUNDLE_PATH" ]] || warn "optional old-8090 bundle not found at '$BUNDLE_PATH' — 8090 will serve placeholder"
  ok "preflight complete (pins: $VERSION_PINS)"
}

# ---------------------------------------------------------------------------
# STEP os — hostname, timezone/NTP, sysctl, limits, swap (guide §3)
# ---------------------------------------------------------------------------
step_os() {
  begin_step os "OS preparation" || return 0
  run hostnamectl set-hostname "$VM_HOSTNAME"
  run timedatectl set-timezone "$CYBERTITAN_TZ"
  run timedatectl set-ntp true
  echo "vm.max_map_count=262144" > /tmp/99-xdr.conf
  run install -m 644 /tmp/99-xdr.conf /etc/sysctl.d/99-xdr.conf
  run sysctl -w vm.max_map_count=262144
  if ! grep -q "nofile 65536" /etc/security/limits.d/99-xdr.conf 2>/dev/null; then
    printf '* soft nofile 65536\n* hard nofile 65536\n' > /tmp/99-limits.conf
    run install -m 644 /tmp/99-limits.conf /etc/security/limits.d/99-xdr.conf
  fi
  if ! swapon --show | grep -q .; then
    warn "no swap found — creating 4 GiB /swapfile"
    run fallocate -l 4G /swapfile; run chmod 600 /swapfile
    run mkswap /swapfile; run swapon /swapfile
    if [[ $DRY_RUN == 0 ]] && ! grep -q "^/swapfile" /etc/fstab; then
      echo "/swapfile none swap sw 0 0" >> /etc/fstab
    fi
  fi
  run apt-get update
  end_step
}

# ---------------------------------------------------------------------------
# STEP repos — docker, node 22, postgresql 16 (guide §3.1)
# ---------------------------------------------------------------------------
step_repos() {
  begin_step repos "base repositories + docker + node + postgresql" || return 0
  run apt-get install -y curl gnupg lsb-release ca-certificates jq unzip \
    software-properties-common apt-transport-https openssl
  run install -m 0755 -d /etc/apt/keyrings
  if ! command -v docker >/dev/null 2>&1; then
    run bash -c "curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --batch --yes --dearmor -o /etc/apt/keyrings/docker.gpg"
    echo "deb [arch=amd64 signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu jammy stable" > /tmp/docker.list
    run install -m 644 /tmp/docker.list /etc/apt/sources.list.d/docker.list
    run apt-get update
    run apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
  else ok "docker-ce already installed"; fi
  if ! node --version 2>/dev/null | grep -q "^v22\."; then
    run bash -c "curl -fsSL https://deb.nodesource.com/setup_22.x | bash -"
    run apt-get install -y nodejs
  else ok "node 22 already installed"; fi
  if ! pkg_ok postgresql-16; then
    run bash -c "curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc | gpg --batch --yes --dearmor -o /etc/apt/keyrings/pgdg.gpg"
    echo "deb [signed-by=/etc/apt/keyrings/pgdg.gpg] http://apt.postgresql.org/pub/repos/apt jammy-pgdg main" > /tmp/pgdg.list
    run install -m 644 /tmp/pgdg.list /etc/apt/sources.list.d/pgdg.list
    run apt-get update
    run apt-get install -y postgresql-16
  else ok "postgresql-16 already installed"; fi
  run systemctl enable --now docker postgresql@16-main
  end_step
}

# ---------------------------------------------------------------------------
# STEP wazuh — official assistant 4.14.5 + heap + app reader user (guide §4)
# ---------------------------------------------------------------------------
step_wazuh() {
  begin_step wazuh "Wazuh stack 4.14.5 (assistant) + reader user" || return 0
  local work=/root/xdr-install; run mkdir -p "$work"
  if [[ -d "$work" ]]; then cd "$work"; elif [[ $DRY_RUN == 1 ]]; then warn "dry-run: $work not created — continuing in place"; else die "cannot enter $work"; fi
  if ! pkg_ok wazuh-manager; then
    run curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
    run curl -sO https://packages.wazuh.com/4.14/config.yml
    # single-node config: every node on this VM's IP (python for reliability)
    run python3 - "$VM_IP" <<'PY'
import re, sys
s = open("config.yml").read()
s = re.sub(r"ip: \"<[^>]+>\"", f'ip: "{sys.argv[1]}"', s)
s = re.sub(r"ip: <[^>]+>", f'ip: {sys.argv[1]}', s)
open("config.yml", "w").write(s)
PY
    run bash wazuh-install.sh --generate-config-files
    run bash wazuh-install.sh -a
  else ok "wazuh packages already installed"; fi
  # the 4.14 assistant leaves wazuh-install-files.tar, not an extracted dir —
  # the password harvest + admin certs below live inside it
  if [[ ! -d wazuh-install-files && -f wazuh-install-files.tar ]]; then
    run tar -xf wazuh-install-files.tar
  fi
  run systemctl enable --now wazuh-indexer wazuh-manager wazuh-dashboard filebeat
  # indexer heap (guide §4)
  if ! grep -q "^-Xms$INDEXER_HEAP" /etc/wazuh-indexer/jvm.options 2>/dev/null; then
    run sed -i "s/^-Xms.*/-Xms$INDEXER_HEAP/; s/^-Xmx.*/-Xmx$INDEXER_HEAP/" /etc/wazuh-indexer/jvm.options
    run systemctl restart wazuh-indexer
  fi
  wait_for "wazuh indexer API" 420 bash -c "curl -sk https://127.0.0.1:9200 >/dev/null"
  # harvest the assistant-generated passwords into the secrets file (never printed)
  if [[ -f wazuh-install-files/wazuh-passwords.txt ]]; then
    run_secret "harvest wazuh passwords" python3 - <<'PY'
import re
txt = open("wazuh-install-files/wazuh-passwords.txt").read()
blocks = re.findall(r"(?:indexer|api)_username:\s*'([^']+)'\s*\n\s*(?:indexer|api)_password:\s*'([^']+)'", txt)
sec = {}
try:
    for line in open("/etc/cybertitan/secrets.env"):
        if "=" in line: k, v = line.rstrip("\n").split("=", 1); sec[k] = v
except FileNotFoundError:
    pass
for user, pw in blocks:
    sec[f"WAZUH_BUILTIN_{user.replace('-', '_').upper()}"] = pw
with open("/etc/cybertitan/secrets.env", "w") as f:
    for k, v in sec.items(): f.write(f"{k}={v}\n")
PY
    run chmod 600 wazuh-install-files/wazuh-passwords.txt
    ok "assistant passwords recorded in $SECRETS_FILE (values not printed)"
  fi
  # capture the API user password for the app env ('wazuh' API user)
  local api_pw; api_pw=$(secret_get WAZUH_BUILTIN_WAZUH || true)
  [[ -n "$api_pw" ]] && secret_set WAZUH_API_PASSWORD "$api_pw"
  # read-only indexer user for the app (guide §4.1)
  secret_ensure XDR_READER_PASSWORD pw
  local cert=wazuh-install-files/admin.pem \
        key=wazuh-install-files/admin-key.pem code
  code=$(http_code "https://127.0.0.1:9200/_plugins/_security/api/internalusers/xdr_reader")
  if [[ "$code" != "200" ]]; then
    run_secret "create xdr_reader" curl -sk --cert "$cert" --key "$key" -X PUT \
      "https://127.0.0.1:9200/_plugins/_security/api/internalusers/xdr_reader" \
      -H 'Content-Type: application/json' \
      -d "{\"password\":\"$S_VAL\",\"backend_roles\":[\"readonly\"],\"attributes\":{}}"
  else ok "xdr_reader already exists"; fi
  run_secret "map readall role" curl -sk --cert "$cert" --key "$key" -X PUT \
    "https://127.0.0.1:9200/_plugins/_security/api/rolesmapping/readall" \
    -H 'Content-Type: application/json' \
    -d '{"backend_roles":["readall"],"hosts":[],"users":["xdr_reader"],"and_backend_roles":[]}'
  end_step
}

# ---------------------------------------------------------------------------
# STEP suricata — OISF PPA, EVE json on (guide §5)
# ---------------------------------------------------------------------------
step_suricata() {
  begin_step suricata "Suricata 8.0.6 (Network IDS)" || return 0
  if ! pkg_ok suricata; then
    run add-apt-repository -y ppa:oisf/suricata-stable
    run apt-get update
    run apt-get install -y suricata
  else ok "suricata already installed"; fi
  local iface; iface=$(ip -o -4 route show to default 2>/dev/null | awk '{print $5}' | head -1)
  iface=${iface:-eth0}
  run python3 - "$iface" <<'PY'
import sys
p = "/etc/suricata/suricata.yaml"; s = open(p).read()
import re
s = re.sub(r"(af-packet:\s*\n\s*- interface: ).*", r"\g<1>" + sys.argv[1], s, count=1)
open(p, "w").write(s)
PY
  if [[ -f /etc/suricata/suricata.yaml ]]; then
    grep -q "eve-log:" /etc/suricata/suricata.yaml || die "eve-log section not found in suricata.yaml — enable EVE manually (guide §5)"
  elif [[ $DRY_RUN == 1 ]]; then
    warn "dry-run: suricata.yaml not present yet (install simulated) — eve-log check deferred to the real run"
  else
    die "suricata.yaml missing after install — enable EVE manually (guide §5)"
  fi
  run suricata-update || warn "suricata-update failed (rules can be refreshed later)"
  run systemctl enable --now suricata
  if [[ $DRY_RUN == 1 ]]; then warn "dry-run: suricata service liveness check deferred to the real run"; else svc_active suricata || die "suricata did not start — check journalctl -u suricata"; fi
  end_step
}

# ---------------------------------------------------------------------------
# STEP zeek — OBS packages + persistence + SIEM feed (guide §6, verbatim rules)
# ---------------------------------------------------------------------------
step_zeek() {
  begin_step zeek "Zeek 8.0.9 (Network Monitor) + Wazuh feed" || return 0
  if ! pkg_ok zeek-lts; then
    echo "deb [signed-by=/etc/apt/keyrings/zeek.gpg] http://download.opensuse.org/repositories/security:/zeek/xUbuntu_22.04/ /" > /tmp/zeek.list
    run bash -c "curl -fsSL https://download.opensuse.org/repositories/security:zeek/xUbuntu_22.04/Release.key | gpg --batch --yes --dearmor -o /etc/apt/keyrings/zeek.gpg"
    run install -m 644 /tmp/zeek.list /etc/apt/sources.list.d/security:zeek.list
    run apt-get update
    run apt-get install -y zeek-lts
  else ok "zeek-lts already installed"; fi
  local iface; iface=$(ip -o -4 route show to default 2>/dev/null | awk '{print $5}' | head -1); iface=${iface:-eth0}
  if ! grep -q "^interface=$iface" /opt/zeek/etc/node.cfg 2>/dev/null; then
    cat > /tmp/node.cfg <<EOF
[zeek]
type=standalone
host=localhost
interface=$iface
EOF
    run install -m 644 /tmp/node.cfg /opt/zeek/etc/node.cfg
  fi
  cat > /tmp/zeek.service <<'EOF'
[Unit]
Description=Zeek Network Security Monitor
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/opt/zeek/bin/zeekctl start
ExecStop=/opt/zeek/bin/zeekctl stop
TimeoutStartSec=180

[Install]
WantedBy=multi-user.target
EOF
  run install -m 644 /tmp/zeek.service /etc/systemd/system/zeek.service
  run systemctl daemon-reload
  run /opt/zeek/bin/zeekctl deploy || run /opt/zeek/bin/zeekctl start
  run systemctl enable --now zeek
  run /opt/zeek/bin/zeekctl cron enable || true
  # ---- Wazuh feed: decoder + rules + localfiles (guide §6.1, verbatim) ----
  cat > /tmp/zeek_decoders.xml <<'EOF'
<decoder name="zeek">
  <prematch>^\d+\.\d+.\w+</prematch>
</decoder>
EOF
  run install -m 640 -o root -g wazuh /tmp/zeek_decoders.xml /var/ossec/etc/decoders/zeek_decoders.xml
  cat > /tmp/zeek_rules.xml <<'EOF'
<!-- Zeek rules (local) - deployed by deploy_cybertitan.sh -->
<group name="network_monitor,network,">
  <rule id="101000" level="3">
    <decoded_as>zeek</decoded_as>
    <description>Network monitor event</description>
  </rule>
  <rule id="101001" level="5">
    <if_sid>101000</if_sid>
    <match>NXDOMAIN</match>
    <description>Network monitor: DNS response NXDOMAIN</description>
  </rule>
  <rule id="101002" level="8">
    <if_sid>101000</if_sid>
    <match>Scan::</match>
    <description>Network monitor notice: scan activity detected</description>
  </rule>
  <rule id="101003" level="10">
    <if_sid>101000</if_sid>
    <match>Invalid_Server_Cert</match>
    <description>Network monitor: invalid TLS server certificate observed</description>
  </rule>
</group>
EOF
  run install -m 640 -o root -g wazuh /tmp/zeek_rules.xml /var/ossec/etc/rules/zeek_rules.xml
  if ! grep -q "cybertitan-zeek-localfiles" /var/ossec/etc/ossec.conf 2>/dev/null; then
    run python3 - <<'PY'
s = open("/var/ossec/etc/ossec.conf").read()
block = "  <!-- cybertitan-zeek-localfiles -->\n"
for name in ("conn", "dns", "http", "ssl", "notice", "weird", "files"):
    block += ("  <localfile>\n    <log_format>syslog</log_format>\n"
              f"    <location>/opt/zeek/logs/current/{name}.log</location>\n  </localfile>\n")
s = s.replace("</ossec_config>", block + "</ossec_config>", 1)
open("/var/ossec/etc/ossec.conf", "w").write(s)
PY
    run systemctl restart wazuh-manager
  else ok "zeek localfiles already present in ossec.conf"; fi
  end_step
}

# ---------------------------------------------------------------------------
# STEP velociraptor — 0.77.1 server + GUI admin + API client (guide §7)
# NOTE: server.config.yaml generation is an interactive wizard in
# Velociraptor. If a config already exists the step is fully automatic;
# if not, the script installs everything, then asks you to run the wizard
# once (exact answers printed) and re-run this script — it resumes here.
# ---------------------------------------------------------------------------
step_velociraptor() {
  begin_step velociraptor "Velociraptor 0.77.1 (Endpoint Forensics)" || return 0
  if ! command -v velociraptor >/dev/null; then
    # v0.77.1 ships NO .deb asset — only the bare binary (the server .deb is
    # built from it locally, below, via `velociraptor debian server`)
    cd /tmp
    run curl -sL -o velociraptor.bin \
      "https://github.com/Velocidex/velociraptor/releases/download/v0.77.1/velociraptor-v0.77.1-linux-amd64"
    run install -m 755 /tmp/velociraptor.bin /usr/local/bin/velociraptor
  else ok "velociraptor binary already installed"; fi
  if [[ ! -f /etc/velociraptor/server.config.yaml ]]; then
    warn "Velociraptor server config does not exist yet."
    warn "Run this wizard ONCE, then re-run the deploy script (it resumes):"
    warn "  sudo velociraptor config generate -i"
    warn "Choose: defaults, except GUI port 8889 and frontend on this host."
    if [[ $DRY_RUN == 1 ]]; then
      warn "dry-run: wizard moment noted — continuing the plan (on a real run the script stops here until the wizard has been run once)"
    else
      die "server.config.yaml missing — wizard required (see above)"
    fi
  fi
  # with a config in place, package binary+config into the server .deb —
  # that is what creates the velociraptor_server systemd unit
  if ! systemctl cat velociraptor_server >/dev/null 2>&1; then
    run bash -c "cd /etc/velociraptor && velociraptor --config /etc/velociraptor/server.config.yaml debian server"
    run bash -c "dpkg -i /etc/velociraptor/velociraptor-server-*.amd64.deb || apt-get install -fy"
  else ok "velociraptor_server unit already present"; fi
  secret_ensure VELO_GUI_PASSWORD pw
  # the packaged deployment pins run_as_user: velociraptor in the server
  # config — config-using CLI ops must run as that user; root is refused
  if ! sudo -u velociraptor velociraptor --config /etc/velociraptor/server.config.yaml user show gui-admin >/dev/null 2>&1; then
    run_secret "create velociraptor GUI admin" \
      sudo -u velociraptor velociraptor --config /etc/velociraptor/server.config.yaml \
      user add gui-admin "$S_VAL" --role administrator
  else ok "velociraptor GUI admin exists"; fi
  run mkdir -p /etc/xdr
  if [[ ! -f /etc/xdr/velociraptor-api-client.yaml ]]; then
    # the service user cannot write into root-owned /etc/xdr —
    # generate in /tmp, then install into place
    run sudo -u velociraptor velociraptor --config /etc/velociraptor/server.config.yaml \
      config api_client --role reader,api --name xdr-dashboard \
      /tmp/velociraptor-api-client.yaml
    run install -m 644 /tmp/velociraptor-api-client.yaml /etc/xdr/velociraptor-api-client.yaml
  else ok "velociraptor API client config exists"; fi
  run systemctl enable --now velociraptor_server || run systemctl restart velociraptor_server
  end_step
}

# ---------------------------------------------------------------------------
# STEP shuffle — swarm stack, digest-pinned images (guide §8)
# ---------------------------------------------------------------------------
pin_image() { # pin_image FILE IMAGE DIGEST — replace tag with image@digest
  local file=$1 img=$2 dg=$3
  if [[ $DRY_RUN == 1 ]]; then echo "  [dry-run] pin $img@$dg in $file"; return 0; fi
  sed -i "s|image:\s*$img[^ ]*|image: $img@$dg|" "$file" 2>/dev/null || true
}
step_shuffle() {
  begin_step shuffle "Shuffle (SOAR) — swarm stack" || return 0
  local home_dir; home_dir=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6); home_dir=${home_dir:-/root}
  local dir=$home_dir/Shuffle
  if [[ ! -d $dir/.git ]]; then git_clone_retry https://github.com/Shuffle/Shuffle.git "$dir"; fi
  run git -C "$dir" checkout 59a54914
  if [[ ! -d $dir ]]; then warn "dry-run: clone not present — skipping shuffle file edits"; return 0; fi
  cd "$dir"
  # image pins captured from the reference system (guide §8)
  pin_image docker-compose.yml "ghcr.io/shuffle/shuffle-frontend" "sha256:4d700a6f0822cb081822bd2fa6c633080553bdd4313aed2c4bdce75b87e82836"
  pin_image docker-compose.yml "ghcr.io/shuffle/shuffle-backend" "sha256:d4a5d2bf1f956955b68b099ba1c38997e4b257b2518215e0427f433515bea5c8"
  pin_image docker-compose.yml "ghcr.io/shuffle/shuffle-worker" "sha256:784f80e55e8ede3191fcde48626d6186303f32cade73ce5c0ebe55cff0ae6be7"
  pin_image docker-compose.yml "opensearchproject/opensearch" "sha256:23297b8d8545e129dd58c254ed08d786dc552410ba772983ad2af31048d2f04b"
  # .env: generate once, keep on resume
  secret_ensure SHUFFLE_DEFAULT_PASSWORD pw
  local pw_default=$S_VAL
  secret_ensure SHUFFLE_DEFAULT_APIKEY token; local key_default=$S_VAL
  secret_ensure SHUFFLE_OPENSEARCH_PASSWORD pw; local pw_os=$S_VAL
  secret_ensure SHUFFLE_ENCRYPTION_MODIFIER token; local enc_mod=$S_VAL
  if [[ ! -f .env ]]; then
    run cp .env.example .env 2>/dev/null || run touch .env
  fi
  set_env() { # set_env FILE KEY VALUE (value may be secret → never logged)
    if [[ $DRY_RUN == 1 ]]; then echo "  [dry-run] set $2 in $1"; return 0; fi
    if grep -q "^$2=" "$1"; then sed -i "s|^$2=.*|$2=$3|" "$1"; else echo "$2=$3" >> "$1"; fi
  }
  # ENVIRONMENT_NAME must stay "Shuffle": the backend seeds the org's
  # default environment from it AND stamps every imported workflow's
  # actions with it, while the hooks (layers-soar) and orborus are built
  # around the name "Shuffle". Any other value silently breaks ALL
  # execution dispatch — workflows queue under the custom name where no
  # orborus listens (VM2 rehearsal, FIX #39).
  set_env .env ENVIRONMENT_NAME Shuffle
  set_env .env OUTER_HOSTNAME "$VM_IP"
  set_env .env FRONTEND_PORT 3001
  set_env .env FRONTEND_PORT_HTTPS 3443
  set_env .env BACKEND_PORT 5001
  set_env .env SHUFFLE_DEFAULT_USERNAME admin
  set_env .env SHUFFLE_DEFAULT_PASSWORD "$pw_default"
  set_env .env SHUFFLE_DEFAULT_APIKEY "$key_default"
  set_env .env OPENSEARCH_INITIAL_ADMIN_PASSWORD "$pw_os"
  # the backend authenticates to OpenSearch as admin with
  # SHUFFLE_OPENSEARCH_PASSWORD — a DIFFERENT key in the shipped .env.
  # If the two diverge, the backend loops on "Authentication finally
  # failed for admin" forever; they must always carry the same value
  set_env .env SHUFFLE_OPENSEARCH_PASSWORD "$pw_os"
  # the shipped .env carries SHUFFLE_OPENSEARCH_USERNAME="admin" — with
  # LITERAL quotes. Swarm bakes env_file values verbatim, so the backend
  # would authenticate as the user '"admin"' and loop on 401 forever;
  # set_env rewrites the line and drops the quotes
  set_env .env SHUFFLE_OPENSEARCH_USERNAME admin
  set_env .env SHUFFLE_ENCRYPTION_MODIFIER "$enc_mod"
  # swarm binds/devices resolve on the daemon host — the shipped .env's
  # relative ./shuffle-* paths fail there ("failed to populate volume ...
  # mount ./shuffle-database: no such file or directory"); make them absolute
  set_env .env DB_LOCATION "$dir/shuffle-database"
  set_env .env SHUFFLE_APP_HOTLOAD_LOCATION "$dir/shuffle-apps"
  set_env .env SHUFFLE_FILE_LOCATION "$dir/shuffle-files"
  run mkdir -p "$dir/shuffle-database" "$dir/shuffle-apps" "$dir/shuffle-files"
  # OpenSearch runs as uid 1000 and writes into the bind-mounted data dir —
  # root-owned it dies with AccessDeniedException on the data path
  run chown 1000:1000 "$dir/shuffle-database"
  run chmod 600 .env
  log "shuffle .env written (600, secret values not logged)"
  if ! docker info 2>/dev/null | grep -q "Swarm: active"; then
    run docker swarm init --advertise-addr "$VM_IP"
  else ok "docker swarm already active"; fi
  # swarm services cannot use the compose's bridge network — overlay it
  # (sed range starts at the networks: block; the volumes driver stays local)
  run sed -i '/^networks:/,$ s/driver: bridge/driver: overlay/' docker-compose.yml
  # the shipped compose also publishes the search service on host :9200 — that
  # port belongs to the Wazuh indexer; when swarm takes it first the indexer's
  # http range (9200-9300) spills onto 9201, the Arkime search port. Backend and
  # apps reach the search service over the overlay network, so drop the host
  # publication (idempotent pair-delete; the two lines occur only there)
  run sed -i '/^    ports:$/{N;/^    ports:\n      - 9200:9200$/d}' docker-compose.yml
  # docker stack deploy does NOT read .env — export it for ${...} interpolation
  run bash -c "set -a; . ./.env; set +a; docker stack deploy -c docker-compose.yml shuffle"
  wait_for "shuffle frontend :3001" 600 bash -c "curl -s http://127.0.0.1:3001 -o /dev/null"
  end_step
}

# ---------------------------------------------------------------------------
# STEP iris — compose stack, own certificate, API token note (guide §9)
# ---------------------------------------------------------------------------
step_iris() {
  begin_step iris "DFIR-IRIS 2.4.20 (Case Management)" || return 0
  local home_dir; home_dir=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6); home_dir=${home_dir:-/root}
  local dir=$home_dir/iris-web
  if [[ ! -d $dir/.git ]]; then git_clone_retry https://github.com/dfir-iris/iris-web.git "$dir"; fi
  run git -C "$dir" checkout 56ef91b5
  if [[ ! -d $dir ]]; then warn "dry-run: clone not present — skipping iris file edits"; return 0; fi
  cd "$dir"
  pin_image docker-compose.yml "ghcr.io/dfir-iris/iriswebapp_app" "sha256:d7d23026bdde593278075821d3abc8649fe28d618d5784cc9875bd7a3d05699b"
  pin_image docker-compose.yml "ghcr.io/dfir-iris/iriswebapp_nginx" "sha256:887b1eb8ceae5b1e1483a4a7601d79a6b070e314db5772a617e0a9190c556644"
  pin_image docker-compose.yml "ghcr.io/dfir-iris/iriswebapp_db" "sha256:081ad194332887ca584a9240e8e9dea94129a235e8b38ff42c1938358be432f5"
  pin_image docker-compose.yml "rabbitmq" "sha256:606d8c0d6b3c18d1da9afc53bc7cdb2a8d5486df91b5a9830e9e07626c9ae281"
  # own certificate — the vendor default on the reference EXPIRED in 2022.
  # nginx mounts certificates/web_certificates/ at /www/certs — the pair
  # must live THERE (not in certificates/ itself), and the key must be
  # readable by the container's nginx user (openssl writes keys 600)
  run mkdir -p certificates/web_certificates
  if [[ ! -f certificates/web_certificates/iris.cert ]]; then
    run openssl req -x509 -newkey rsa:4096 -days 825 -nodes \
      -keyout certificates/web_certificates/iris.key -out certificates/web_certificates/iris.cert \
      -subj "/CN=$VM_HOSTNAME"
    run chmod 644 certificates/web_certificates/iris.key
  else ok "iris certificate exists"; fi
  secret_ensure IRIS_ADM_PASSWORD pw; local adm_pw=$S_VAL
  secret_ensure IRIS_SECRET_KEY token; local iris_secret=$S_VAL
  secret_ensure IRIS_PASSWORD_SALT token; local iris_salt=$S_VAL
  secret_ensure IRIS_PG_PASSWORD pw; local pg_pw=$S_VAL
  secret_ensure IRIS_PG_ADMIN_PASSWORD pw; local pg_admin_pw=$S_VAL
  [[ -f .env ]] || run cp .env.example .env 2>/dev/null || run touch .env
  set_env() { if [[ $DRY_RUN == 1 ]]; then echo "  [dry-run] set $2 in $1"; return 0; fi; if grep -q "^$2=" "$1"; then sed -i "s|^$2=.*|$2=$3|" "$1"; else echo "$2=$3" >> "$1"; fi; }
  set_env .env INTERFACE_HTTPS_PORT 8443
  set_env .env SERVER_NAME "$VM_HOSTNAME"
  set_env .env KEY_FILENAME iris.key
  set_env .env CERT_FILENAME iris.cert
  set_env .env IRIS_ADM_USERNAME administrator
  set_env .env IRIS_ADM_PASSWORD "$adm_pw"
  set_env .env IRIS_SECRET_KEY "$iris_secret"
  set_env .env IRIS_SECURITY_PASSWORD_SALT "$iris_salt"
  set_env .env POSTGRES_USER iris
  set_env .env POSTGRES_PASSWORD "$pg_pw"
  set_env .env POSTGRES_ADMIN_USER postgres
  set_env .env POSTGRES_ADMIN_PASSWORD "$pg_admin_pw"
  set_env .env POSTGRES_DB iris
  # the rest of the set the compose passes through — this repo ships NO
  # .env.example at the pinned commit, so an unset var reaches the app as
  # the literal string 'None' (its DB URL build crashes on port 'None')
  set_env .env POSTGRES_SERVER db
  set_env .env POSTGRES_PORT 5432
  set_env .env IRIS_UPSTREAM_SERVER app
  set_env .env IRIS_UPSTREAM_PORT 8000
  set_env .env IRIS_AUTHENTICATION_TYPE local
  run chmod 600 .env
  log "iris .env written (600, secret values not logged)"
  run docker compose up -d
  # the pinned db image is PostgreSQL 12, where gen_random_uuid() comes from
  # the pgcrypto extension — the app's first-boot migrations assume it
  # exists but nothing creates it; ensure it idempotently
  if [[ $DRY_RUN == 0 ]]; then
    for _ in $(seq 1 30); do docker exec iriswebapp_db pg_isready -U postgres >/dev/null 2>&1 && break; sleep 2; done
    run docker exec iriswebapp_db psql -U postgres -d iris -c "CREATE EXTENSION IF NOT EXISTS pgcrypto;"
  fi
  wait_for "iris web :8443" 900 bash -c "curl -sk https://127.0.0.1:8443/ -o /dev/null"
  if [[ -z "$(secret_get IRIS_API_TOKEN || true)" ]]; then
    warn "IRIS API token: log in at https://$VM_IP:8443 (user 'administrator'),"
    warn "create an API key (profile → API key), then add IRIS_API_TOKEN=<key>"
    warn "to $SECRETS_FILE and re-run — the app step consumes it."
  fi
  end_step
}

# ---------------------------------------------------------------------------
# STEP app — DB, bundle, env files, units, nginx, first admin (guide §11)
# ---------------------------------------------------------------------------
step_app() {
  begin_step app "current backend + 9090 console + optional 8090 + bridge + nginx" || return 0
  # Current-system app layer ships IN the package (harvested 2026-12-30):
  # backend /opt/xdr/server, 9090 dist+source. BUNDLE_PATH (Frontend_Glimpse)
  # is now OPTIONAL — it only adds the old 8090 dashboard.
  [[ -d "$ASSETS_DIR/app/backend/server" ]] || die "packaged backend missing at $ASSETS_DIR/app/backend (package incomplete)"
  [[ -d "$ASSETS_DIR/app/frontend-9090/dist" ]] || die "packaged 9090 dist missing (package incomplete)"
  id xdr >/dev/null 2>&1 || run useradd -r -d /opt/xdr -s /usr/sbin/nologin xdr
  secret_ensure APP_DB_PASSWORD pw; local db_pw=$S_VAL
  if [[ $DRY_RUN == 0 ]] && ! sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='xdr'" | grep -q 1; then
    run_secret "create app database" bash -c \
      "sudo -u postgres psql -c \"CREATE USER xdr WITH PASSWORD '$db_pw';\" -c 'CREATE DATABASE xdr OWNER xdr;'"
  else ok "app database exists (or dry-run)"; fi
  run mkdir -p /opt/xdr/server /opt/xdr-redesign /etc/xdr
  # backend: harvested tree, refreshed on every (forced) run; node_modules kept
  run cp -a "$ASSETS_DIR/app/backend/package.json" /opt/xdr/package.json
  run cp -a "$ASSETS_DIR/app/backend/server/." /opt/xdr/server/
  run chmod 755 /opt/xdr/server/wait-indexer.sh
  # backend runtime deps only (frontend deps are not needed on the server);
  # no backend lockfile was harvested, so this resolves from package.json.
  if [[ $DRY_RUN == 0 ]]; then
    ( cd /opt/xdr && run npm install --omit=dev --no-audit --no-fund ) \
      || warn "backend npm install reported an issue — xdr-api may fail to start; re-run --force-step app"
  else log "[dry-run] would npm install backend runtime deps in /opt/xdr"; fi
  # 9090 frontend: prebuilt dist shipped; rebuild from source only if
  # BUILD_FRONTEND=1 and node is present (dist is the proven bundle).
  run mkdir -p /opt/xdr-redesign/dist
  run cp -a "$ASSETS_DIR/app/frontend-9090/dist/." /opt/xdr-redesign/dist/
  run cp -a "$ASSETS_DIR/app/frontend-9090/src" /opt/xdr-redesign/src 2>/dev/null || true
  run cp -a "$ASSETS_DIR/app/frontend-9090/package.json" "$ASSETS_DIR/app/frontend-9090/package-lock.json" "$ASSETS_DIR/app/frontend-9090/index.html" "$ASSETS_DIR/app/frontend-9090/vite.config.js" /opt/xdr-redesign/ 2>/dev/null || true
  if [[ "${BUILD_FRONTEND:-0}" == 1 ]] && command -v node >/dev/null 2>&1 && [[ $DRY_RUN == 0 ]]; then
    ( cd /opt/xdr-redesign && npm ci --no-audit --no-fund && npm run build ) \
      && ok "9090 frontend rebuilt from shipped source" \
      || warn "9090 source rebuild failed — keeping shipped prebuilt dist"
  fi
  # dist perms lesson: cp -a can preserve 770 dirs -> nginx 403. Force readable.
  run find /opt/xdr-redesign/dist -type d -exec chmod 775 {} +
  run find /opt/xdr-redesign/dist -type f -exec chmod a+r {} +
  # 8090 old dashboard: build operator bundle if supplied, else placeholder.
  run mkdir -p /opt/xdr/dist
  if [[ -n "${BUNDLE_PATH:-}" && -d "$BUNDLE_PATH" && -f "$BUNDLE_PATH/package.json" ]]; then
    log "building optional old 8090 dashboard from BUNDLE_PATH=$BUNDLE_PATH"
    if [[ $DRY_RUN == 0 ]]; then
      local _old_build=/opt/xdr-old-build
      run mkdir -p "$_old_build"; run cp -a "$BUNDLE_PATH/." "$_old_build/"
      ( cd "$_old_build" && npm install --no-audit --no-fund && npm run build ) \
        && run cp -a "$_old_build/dist/." /opt/xdr/dist/ \
        || warn "old dashboard build failed — 8090 keeps placeholder, 9090 unaffected"
    fi
  else
    warn "no old-dashboard bundle (BUNDLE_PATH) — 8090 serves placeholder page; 9090 is the current console (see assets/app/frontend-8090/README-OPTIONAL.md)"
    if [[ ! -f /opt/xdr/dist/index.html ]] || grep -q "optional layer not installed" /opt/xdr/dist/index.html 2>/dev/null; then
      printf '<!doctype html><title>CyberTitan XDR — old dashboard (optional layer not installed)</title><h1>Old dashboard: optional layer not installed</h1><p>Use the current console on port 9090. Supply BUNDLE_PATH (Frontend_Glimpse) and re-run --force-step app to enable this 8090 UI.</p>
' > /tmp/xdr-8090-placeholder.html
      run install -m 644 /tmp/xdr-8090-placeholder.html /opt/xdr/dist/index.html
    fi
  fi
  run find /opt/xdr/dist -type d -exec chmod 775 {} + 2>/dev/null || true
  run find /opt/xdr/dist -type f -exec chmod a+r {} + 2>/dev/null || true
  # runtime state dirs (Dec-29 last-good + request queues)
  local d
  for d in lastgood intel-requests intel-results pcap-requests pcap-results \
           report-requests report-results reports retention retention-requests \
           retention-results vuln-ext vuln-ext-requests vuln-ext-results; do
    run install -d -m 750 -o xdr -g xdr "/var/lib/xdr/$d"
  done
  run install -d -m 750 -o xdr -g xdr /var/lib/xdr /opt/xdr/server-data
  run usermod -aG zeek xdr 2>/dev/null || run setfacl -m u:xdr:x /opt/zeek /opt/zeek/logs || true
  # secrets for this layer (all generated on target)
  secret_ensure BRIDGE_TOKEN token; local bridge_tok=$S_VAL
  secret_ensure AISOC_GATEWAY_TOKEN token; local gw_tok=$S_VAL
  secret_ensure WAZUH_API_PASSWORD pw; local wz_pw=$S_VAL
  local wz_builtin; wz_builtin=$(secret_get WAZUH_BUILTIN_WAZUH || true)
  [[ -n "$wz_builtin" ]] && wz_pw=$wz_builtin
  local reader_pw; reader_pw=$(secret_get XDR_READER_PASSWORD || true)
  [[ -n "$reader_pw" || $DRY_RUN == 1 ]] || die "XDR_READER_PASSWORD missing — run the wazuh step first"
  local iris_tok; iris_tok=$(secret_get IRIS_API_TOKEN || true)
  local shuffle_tok; shuffle_tok=$(secret_get SHUFFLE_DEFAULT_APIKEY || true)
  [[ -n "$iris_tok" ]] || warn "IRIS_API_TOKEN not set yet — Cases stay disconnected until human moment 2 (see README), then --force-step app + --force-step layers-soar"
  local vt_key="${VIRUSTOTAL_API_KEY:-${VT_API_KEY:-}}"
  [[ -n "$vt_key" ]] || warn "VIRUSTOTAL_API_KEY empty — dashboard VT lookup + Shuffle enrichment stay not-configured until set in config.env / /etc/xdr.env (never via chat)"
  local cors="http://$VM_IP:8090,http://$VM_IP:9090"
  [[ -n "${DOMAIN:-}" ]] && cors="$cors,https://$DOMAIN"
  umask 077
  cat > /tmp/xdr.env <<EOF
DATABASE_URL=postgres://xdr:$db_pw@127.0.0.1:5432/xdr
NODE_ENV=production
HOST=127.0.0.1
PORT=8797
CORS_ORIGIN=$cors
SESSION_COOKIE_SECURE=false
XDR_STORAGE_DIR=/opt/xdr/server-data
CONNECTOR_TLS_REJECT_UNAUTHORIZED=false
WAZUH_API_URL=https://127.0.0.1:55000
WAZUH_USER=wazuh
WAZUH_PASS=$wz_pw
WAZUH_INDEXER_URL=https://127.0.0.1:9200
WAZUH_INDEXER_USER=xdr_reader
WAZUH_INDEXER_PASS=$reader_pw
WAZUH_MANAGER_IP=$VM_IP
VELOCIRAPTOR_API_CONFIG=/etc/xdr/velociraptor-api-client.yaml
IRIS_API_URL=https://127.0.0.1:8443
IRIS_API_TOKEN=$iris_tok
IRIS_CASES_PATH=/manage/cases/list
ZEEK_LOG_DIR=/opt/zeek/logs/current
SURICATA_EVE_PATH=/var/log/suricata/eve.json
ZEEK_API_URL=http://$VM_IP:8090/bridge
SURICATA_API_URL=http://$VM_IP:8090/bridge
ZEEK_API_TOKEN=$bridge_tok
SURICATA_API_TOKEN=$bridge_tok
SHUFFLE_API_URL=http://127.0.0.1:5001
SHUFFLE_API_TOKEN=$shuffle_tok
VIRUSTOTAL_API_KEY=$vt_key
LOGO_DARK_PATH=${LOGO_DARK_PATH:-}
LOGO_LIGHT_PATH=${LOGO_LIGHT_PATH:-}
DEFAULT_THEME=${DEFAULT_THEME:-night}
AISOC_GATEWAY_URL=${AISOC_GATEWAY_URL:-http://127.0.0.1:8088}
AISOC_GATEWAY_TOKEN=$gw_tok
ANOMALY_AGENT_URL=${ANOMALY_AGENT_URL:-}
ANOMALY_AGENT_TOKEN=${ANOMALY_AGENT_TOKEN:-}
COPILOT_API_URL=${COPILOT_API_URL:-${OLLAMA_URL:-}}
COPILOT_MODEL=${COPILOT_MODEL:-${LLM_MODEL:-soc-qwen-8b}}
COPILOT_API_STYLE=${COPILOT_API_STYLE:-ollama}
COPILOT_API_KEY=${COPILOT_API_KEY:-}
OLLAMA_URL=${OLLAMA_URL:-}
LLM_MODEL=${LLM_MODEL:-soc-qwen-8b}
EOF
  # preserve layer-written keys on re-run (proven necessity, VM2 run 25)
  if [ "$DRY_RUN" != 1 ] && [ -f /etc/xdr.env ]; then
    while IFS= read -r _line; do
      case "$_line" in ''|\#*) continue ;; esac
      _k="${_line%%=*}"
      grep -q "^${_k}=" /tmp/xdr.env || printf '%s
' "$_line" >> /tmp/xdr.env
    done < /etc/xdr.env
  fi
  run install -m 600 -o root -g root /tmp/xdr.env /etc/xdr.env; rm -f /tmp/xdr.env
  log "app env written to /etc/xdr.env (600, values not logged)"
  cat > /tmp/xdr-bridge.env <<EOF
BRIDGE_TOKEN=$bridge_tok
BRIDGE_HOST=127.0.0.1
BRIDGE_PORT=8788
ZEEK_LOG_DIR=/opt/zeek/logs/current
SURICATA_EVE_PATH=/var/log/suricata/eve.json
BRIDGE_CORS_ORIGIN=http://$VM_IP:8090
EOF
  run install -m 600 -o root -g root /tmp/xdr-bridge.env /etc/xdr/bridge.env; rm -f /tmp/xdr-bridge.env
  umask 022
  if ! pkg_ok nginx; then run apt-get install -y nginx; fi
  run systemctl enable --now nginx
  # bridge bearer include GENERATED here — never shipped in the package
  printf 'proxy_set_header Authorization "Bearer %s";
' "$bridge_tok" > /tmp/bridge-auth.inc
  run install -m 600 -o root -g root /tmp/bridge-auth.inc /etc/nginx/xdr-bridge-auth.inc; rm -f /tmp/bridge-auth.inc
  # systemd units: harvested current units + permanent-fix drop-in
  local u
  for u in xdr-api.service xdr-bridge.service xdr-soc-worker.service; do
    run install -m 644 "$ASSETS_DIR/systemd/$u" "/etc/systemd/system/$u"
  done
  run install -d /etc/systemd/system/xdr-api.service.d
  run install -m 644 "$ASSETS_DIR/systemd/xdr-api.service.d/permanent-fix.conf" \
    /etc/systemd/system/xdr-api.service.d/permanent-fix.conf
  # nginx sites from harvested templates (8090 old, 9090 new, domain Host routing)
  local tmpl out
  for pair in "xdr-8090.conf.tmpl:xdr.conf" "xdr-9090.conf.tmpl:xdr-redesign-9090.conf"; do
    tmpl=${pair%%:*}; out=${pair##*:}
    sed -e "s/__VM_IP__/$VM_IP/g" "$ASSETS_DIR/nginx/$tmpl" > "/tmp/$out"
    run install -m 644 "/tmp/$out" "/etc/nginx/sites-enabled/$out"
  done
  if [[ -n "${DOMAIN:-}" ]]; then
    sed -e "s/__VM_IP__/$VM_IP/g" -e "s/__DOMAIN__/$DOMAIN/g" \
      "$ASSETS_DIR/nginx/zz-domain-9090.conf.tmpl" > /tmp/zz-xdr-domain.conf
    run install -m 644 /tmp/zz-xdr-domain.conf /etc/nginx/sites-enabled/zz-xdr-domain.conf
    ok "domain Host routing: $DOMAIN -> 9090 console (on :8090 listener, tunnel forwards here)"
  else
    warn "DOMAIN not set — domain Host routing skipped (set DOMAIN + OLD_DOMAIN in config.env, re-run --force-step app)"
  fi
  if [[ -n "${OLD_DOMAIN:-}" ]]; then
    sed -e "s/__VM_IP__/$VM_IP/g" -e "s/__DOMAIN__/${DOMAIN:-$VM_IP}/g" -e "s/__OLD_DOMAIN__/$OLD_DOMAIN/g" \
      "$ASSETS_DIR/nginx/zz-olddash.conf.tmpl" > /tmp/zz-olddash.conf
    run install -m 644 /tmp/zz-olddash.conf /etc/nginx/sites-enabled/zz-olddash.conf
    ok "old-dashboard Host routing: $OLD_DOMAIN -> 8090"
  fi
  run chown -R xdr:xdr /opt/xdr /opt/xdr-redesign
  run systemctl daemon-reload
  run systemctl enable --now xdr-bridge xdr-api xdr-soc-worker
  run nginx -t
  run systemctl reload nginx
  if [[ $DRY_RUN == 0 ]]; then
    wait_for "app API health" 240 bash -c "curl -s http://127.0.0.1:8797/api/health >/dev/null"
  fi
  secret_ensure DASHBOARD_ADMIN_PASSWORD pw; local adm_pw2=$S_VAL
  if [[ $DRY_RUN == 0 ]]; then
    local setup_code setup_body
    setup_body=$(jq -n --arg e "$ADMIN_EMAIL" --arg p "$adm_pw2" --arg n "Administrator" '{email:$e,password:$p,displayName:$n}')
    setup_code=$(curl -s -o /tmp/setup-resp.json -w '%{http_code}' -X POST \
      http://127.0.0.1:8797/api/auth/setup-admin -H 'Content-Type: application/json' \
      -d "$setup_body" || echo 000)
    if [[ "$setup_code" == "200" || "$setup_code" == "201" ]]; then
      local rec; rec=$(jq -r '.recoveryCode // .recovery_code // empty' /tmp/setup-resp.json 2>/dev/null || true)
      [[ -n "$rec" ]] && secret_set DASHBOARD_RECOVERY_CODE "$rec"
      ok "dashboard admin $ADMIN_EMAIL created via setup API"
    elif [[ "$setup_code" == "409" ]]; then ok "dashboard admin already exists"
    else warn "setup API returned $setup_code — create the admin in the browser at http://$VM_IP:9090"; fi
    rm -f /tmp/setup-resp.json
  fi
  write_credentials_record
  write_access_file
  end_step
}


# Human-readable credentials record (values from the secrets file, 600).
write_credentials_record() {
  local home_dir rec
  if [[ $DRY_RUN == 1 ]]; then log "credentials record (dry-run — not written)"; return 0; fi
  [[ -f "$SECRETS_FILE" ]] || { warn "no secrets file yet — credentials record skipped"; return 0; }
  home_dir=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6); home_dir=${home_dir:-/root}
  rec=$home_dir/docs/SECRETS_RESTRICTED.txt
  run mkdir -p "$home_dir/docs"
  {
    echo "# CyberTitan XDR — credentials record (generated $(date '+%F %T %Z'))"
    echo "# VM: $VM_HOSTNAME ($VM_IP) — keep this file chmod 600, never share it."
    echo
    sed 's/^/  /' "$SECRETS_FILE"
  } > /tmp/secrets-record.txt
  run install -m 600 /tmp/secrets-record.txt "$rec"
  log "credentials record written to $rec"
}

# Per-tool access file (FIX #43): every tool's URL + username + password,
# rendered from THIS box's own secrets file — never from copied values.
# Same 9-block layout as the hand-built original on the rehearsal VM.
# Idempotent: regenerated on every run (step_app writes the base-stack
# version; main() re-renders after the layers so MISP / IntelOwl / Arkime /
# SOAR credentials are included). A value this run does not have is
# rendered as "not configured" — never a plausible-looking placeholder.
write_access_file() {
  local home_dir out
  if [[ $DRY_RUN == 1 ]]; then log "access file (dry-run — not written)"; return 0; fi
  [[ -f "$SECRETS_FILE" ]] || { warn "no secrets file yet — access file skipped"; return 0; }
  home_dir=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6); home_dir=${home_dir:-/root}
  out=$home_dir/docs/ACCESS_ALL_TOOLS.md
  run mkdir -p "$home_dir/docs"
  local v_dash_pw v_dash_rec v_sh_pw v_sh_key v_iris_pw v_iris_tok v_velo_pw
  local v_misp_pw v_misp_key v_misp_user v_io_pw v_io_tok v_ark_pw v_wz_pw v_soar_pw v_wui_pw
  v_dash_pw=$(secret_get DASHBOARD_ADMIN_PASSWORD); v_dash_rec=$(secret_get DASHBOARD_RECOVERY_CODE)
  v_sh_pw=$(secret_get SHUFFLE_DEFAULT_PASSWORD);  v_sh_key=$(secret_get SHUFFLE_DEFAULT_APIKEY)
  v_iris_pw=$(secret_get IRIS_ADM_PASSWORD);       v_iris_tok=$(secret_get IRIS_API_TOKEN)
  v_velo_pw=$(secret_get VELO_GUI_PASSWORD)
  v_misp_pw=$(secret_get MISP_ADMIN_PASSWORD);    v_misp_key=$(secret_get MISP_API_KEY)
  v_misp_user=$(secret_get MISP_ADMIN_EMAIL);      v_misp_user=${v_misp_user:-$MISP_ADMIN_USER}
  v_io_pw=$(secret_get INTELOWL_ADMIN_PASSWORD);   v_io_tok=$(secret_get INTELOWL_API_TOKEN)
  v_ark_pw=$(secret_get ARKIME_ADMIN_PASSWORD)
  v_wz_pw=$(secret_get WAZUH_API_PASSWORD);        v_soar_pw=$(secret_get SOAR_WAZUH_PASSWORD)
  v_wui_pw=$(secret_get WAZUH_BUILTIN_ADMIN)
  local NC="not configured"
  {
    echo "# CyberTitan XDR — Access: all tools ($VM_HOSTNAME, $(date '+%F %T %Z'))"
    echo
    echo "Generated $(date '+%F %T %Z') from the server's own records (~/docs/SECRETS_RESTRICTED.txt). WARNING — this file is chmod 600; never share it."
    echo
    echo "## Dashboard (XDR)"
    echo "- URL (current console): http://$VM_IP:9090"
    echo "- URL (old dashboard, optional): http://$VM_IP:8090"
    echo "- Username: $ADMIN_EMAIL"
    echo "- Password: ${v_dash_pw:-$NC}"
    echo "- Recovery code: ${v_dash_rec:-$NC}"
    echo
    echo "## SOAR (Shuffle)"
    echo "- URL: https://$VM_IP:3443"
    echo "- Username: admin"
    echo "- Password: ${v_sh_pw:-$NC}"
    echo "- API key: ${v_sh_key:-$NC}"
    echo
    echo "## Case Management (IRIS)"
    echo "- URL: https://$VM_IP:8443"
    echo "- Username: administrator"
    echo "- Password: ${v_iris_pw:-$NC}"
    echo "- API token: ${v_iris_tok:-$NC}"
    echo
    echo "## Endpoint Forensics (Velociraptor)"
    echo "- URL: https://$VM_IP:8889"
    echo "- Username: gui-admin"
    echo "- Password: ${v_velo_pw:-$NC}"
    echo
    echo "## MISP (Threat Intel)"
    echo "- URL: http://$VM_IP:8444"
    echo "- Username: $v_misp_user"
    echo "- Password: ${v_misp_pw:-$NC}"
    echo "- API key: ${v_misp_key:-$NC}"
    echo
    echo "## IntelOwl (File Analysis)"
    echo "- URL: http://$VM_IP:8082"
    echo "- Username: $INTELOWL_ADMIN_USER"
    echo "- Password: ${v_io_pw:-$NC}"
    echo "- API token: ${v_io_tok:-$NC}"
    echo
    echo "## Arkime (Network Sessions)"
    echo "- URL: http://$VM_IP:8005"
    echo "- Username: $ARKIME_ADMIN_USER"
    echo "- Password: ${v_ark_pw:-$NC}"
    echo
    echo "## SIEM Dashboard (Wazuh UI)"
    echo "- URL: https://$VM_IP:443"
    echo "- Username: admin"
    echo "- Password: ${v_wui_pw:-$NC}"
    echo "- Note: indexer-internal user wazuh-wui exists, but its recorded password does not authenticate to this UI - use admin above."
    echo
    echo "## SIEM API (Wazuh)"
    echo "- URL: https://$VM_IP:55000"
    echo "- Username: wazuh"
    echo "- Password: ${v_wz_pw:-$NC}"
    echo "- SOAR username: cybertitan-soar"
    echo "- SOAR password: ${v_soar_pw:-$NC}"
    echo
    echo "## Agents (Wazuh)"
    echo "- Manager: $VM_IP"
    echo "- Ports: 1514 (agent events) / 1515 (enrollment)"
    echo "- Password: none — key-based (agent key lives on each agent + the manager)"
  } > /tmp/access-all-tools.txt
  run install -m 600 /tmp/access-all-tools.txt "$out"
  log "access file written to $out"
}

# ---------------------------------------------------------------------------
# STEP firewall — optional (guide §13; reference runs without it)
# ---------------------------------------------------------------------------
step_firewall() {
  if [[ "$ENABLE_FIREWALL" != "1" && $WITH_FIREWALL == 0 ]]; then
    say "STEP firewall — disabled (matches reference; enable with --with-firewall)"; return 0
  fi
  begin_step firewall "ufw ruleset (guide §13)" || return 0
  [[ -n "$LAN_SUBNET" ]] || die "LAN_SUBNET not set in config (e.g. 10.0.2.0/24) — needed for firewall rules"
  run ufw --force reset
  run ufw default deny incoming
  run ufw default allow outgoing
  for port in 22 8090 9090 443 8443 8889 3001 3443 55000 5001 9205; do
    run ufw allow from "$LAN_SUBNET" to any port "$port" proto tcp
  done
  run ufw allow from "$LAN_SUBNET" to any port 1514,1515 proto tcp
  run ufw --force enable
  end_step
}

# ---------------------------------------------------------------------------
# STEP verify — the guide §15 checklist, automated
# ---------------------------------------------------------------------------
VERIFY_FAILS=0
# ---------------------------------------------------------------------------
# Layer helpers + steps (one-shot completion: guide sections 19-22)
# ---------------------------------------------------------------------------

# app_env_set KEY VALUE — idempotently set a key in the dashboard env file.
app_env_set() {
  local k="$1" v="$2"
  if [[ $DRY_RUN == 1 ]]; then log "[dry-run] would set app env key $k"; return 0; fi
  if sudo grep -q "^${k}=" "$APP_ENV_FILE" 2>/dev/null; then
    run sudo sed -i "s|^${k}=.*|${k}=${v}|" "$APP_ENV_FILE"
  else
    run sudo bash -c "printf '%s=%s\n' \"$k\" \"$v\" >> \"$APP_ENV_FILE\""
  fi
}

# state_set/state_get — small key=value store in the deploy state file,
# used to carry fresh IDs (hooks, workflows) between layer steps.
state_set() {
  local k="$1" v="$2"
  sudo install -d "$STATE_DIR"; sudo touch "$STATE_FILE"
  if sudo grep -q "^${k}=" "$STATE_FILE" 2>/dev/null; then
    sudo sed -i "s|^${k}=.*|${k}=${v}|" "$STATE_FILE"
  else
    printf '%s=%s\n' "$k" "$v" | sudo tee -a "$STATE_FILE" >/dev/null
  fi
}
state_get() { { sudo grep "^$1=" "$STATE_FILE" 2>/dev/null || true; } | tail -1 | cut -d= -f2-; }

# probe_any URL — true when the URL answers with any HTTP status at all.
probe_any() { local c; c="$(curl -s -o /dev/null -m 8 -w '%{http_code}' "$1" 2>/dev/null || echo 000)"; [ "$c" != "000" ]; }

# --- SOAR layer (guide section 19 + wave-2 manager configuration) -----------
step_layers_soar() {
  begin_step layers-soar "SOAR layer: Shuffle dispatch fix, Wazuh API user, auth entries, CT-* workflows + hooks, manager SOAR configuration" || return 0
  [ -d "$ASSETS_DIR/workflows" ] || die "bundled assets not found at $ASSETS_DIR (the assets/ folder must sit next to deploy_cybertitan.sh)"
  local SH_TOKEN; SH_TOKEN="$(secret_get SHUFFLE_DEFAULT_APIKEY)"
  if [ -z "$SH_TOKEN" ]; then [[ $DRY_RUN == 1 ]] && warn "SHUFFLE_DEFAULT_APIKEY not present yet (dry-run on a fresh box)" || die "SHUFFLE_DEFAULT_APIKEY missing from $SECRETS_FILE — the base Shuffle step must run first"; fi
  local i
  if [[ $DRY_RUN == 0 ]]; then for i in $(seq 1 36); do curl -s -o /dev/null -m 5 http://127.0.0.1:5001/api/v1/healthcheck && break || sleep 5; done; fi
  if ! curl -s -o /dev/null -m 5 http://127.0.0.1:5001/api/v1/healthcheck; then
    [[ $DRY_RUN == 1 ]] && warn "Shuffle backend not answering yet (dry-run on a fresh box — expected)" || die "Shuffle backend not answering on 127.0.0.1:5001"
  fi

  # 1. Worker dispatch fix (guide 19.1): workers service joins the swarm
  #    executions network, resolves the backend by host entry, and orborus
  #    learns the worker server URL. Adaptive + tolerant: the exact service
  #    name depends on how Shuffle was launched.
  local SH_DIR="$HOME/Shuffle" svc
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] would apply the worker dispatch fix (SHUFFLE_WORKER_SERVER_URL, swarm network, orborus restart)"
  elif [ -f "$SH_DIR/.env" ]; then
    grep -q '^SHUFFLE_WORKER_SERVER_URL=' "$SH_DIR/.env" \
      && sed -i "s|^SHUFFLE_WORKER_SERVER_URL=.*|SHUFFLE_WORKER_SERVER_URL=http://$VM_IP:33333|" "$SH_DIR/.env" \
      || printf '\nSHUFFLE_WORKER_SERVER_URL=http://%s:33333\n' "$VM_IP" >> "$SH_DIR/.env"
  fi
  svc="$(docker service ls --format '{{.Name}}' 2>/dev/null | grep -i worker | head -1 || true)"
  if [ "$DRY_RUN" = 1 ]; then
    : # planned above
  elif [ -n "$svc" ]; then
    run docker service update --network-add shuffle_swarm_executions --host-add "shuffle-backend:$VM_IP" "$svc" || \
      warn "docker service update for $svc reported an issue (may already be attached) — verify execution dispatch in the rehearsal smoke test"
  else
    warn "no Shuffle workers swarm service found — if workflow executions hang at ACCEPTED, apply the manual dispatch fix in guide section 19.1"
  fi
  if [[ $DRY_RUN == 0 ]]; then
    ( cd "$SH_DIR" && docker compose up -d shuffle-orborus ) >/dev/null 2>&1 || \
      warn "orborus restart via compose skipped/failed — restart it so SHUFFLE_WORKER_SERVER_URL takes effect"
  fi

  # 2. Wazuh API user for the SOAR workflows (idempotent).
  secret_ensure SOAR_WAZUH_PASSWORD pw
  local WAPI SOARPW
  WAPI="$(secret_get WAZUH_BUILTIN_WAZUH)"; SOARPW="$(secret_get SOAR_WAZUH_PASSWORD)"
  if [ -z "$WAPI" ]; then [[ $DRY_RUN == 1 ]] && warn "WAZUH_BUILTIN_WAZUH not present yet (dry-run — the Wazuh step harvests it on a real run)" || die "WAZUH_BUILTIN_WAZUH missing — the base Wazuh step must run first"; fi
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] would ensure Wazuh API user 'cybertitan-soar' (administrator) exists with the generated password"
  else
    run_secret "wazuh-api-user" sudo env WAPI="$WAPI" SOAR_USER="cybertitan-soar" SOAR_PASS="$SOARPW" python3 - <<'PYEOF'
import json, os, ssl, urllib.request, base64
ctx = ssl._create_unverified_context()
base = "https://127.0.0.1:55000"
def call(method, path, token=None, body=None, basic=None):
    req = urllib.request.Request(base + path, method=method)
    if basic:
        req.add_header("Authorization", "Basic " + base64.b64encode(basic.encode()).decode())
    if token:
        req.add_header("Authorization", "Bearer " + token)
    data = json.dumps(body).encode() if body is not None else None
    if data: req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, data=data, context=ctx, timeout=30) as r:
        return json.loads(r.read().decode() or "{}")
tok = call("POST", "/security/user/authenticate", basic="wazuh:" + os.environ["WAPI"])["data"]["token"]
users = call("GET", "/security/users", token=tok)["data"]["affected_items"]
me = [u for u in users if u["username"] == os.environ["SOAR_USER"]]
if me:
    uid = me[0]["id"]
    call("PUT", f"/security/users/{uid}", token=tok, body={"password": os.environ["SOAR_PASS"]})
    print(f"SOAR Wazuh API user converged (id {uid})")
else:
    r = call("POST", "/security/users", token=tok, body={"username": os.environ["SOAR_USER"], "password": os.environ["SOAR_PASS"]})
    uid = r["data"]["affected_items"][0]["id"]
    print(f"SOAR Wazuh API user created (id {uid})")
# The 4.x API takes role_ids as QUERY parameters on the POST (a JSON
# body is rejected) — and the assignment must be VERIFIED, never masked:
# without the role the user authenticates but every active-response call
# fails 403 "Permission denied: Resource type: agent:id" (FIX #40).
call("POST", f"/security/users/{uid}/roles?role_ids=1", token=tok)
users = call("GET", "/security/users", token=tok)["data"]["affected_items"]
roles_now = [u.get("roles", []) for u in users if u["id"] == uid][0]
if 1 not in roles_now:
    raise SystemExit(f"administrator role did not land for {os.environ['SOAR_USER']} (roles={roles_now})")
print("administrator role assigned (verified)")
PYEOF
  fi

  # 2b. Store apps the workflows reference. A fresh Shuffle seeds only its
  # default app set; siemonster (SIEM API actions) and twilio (auth-entry
  # app) come from the public app store, whose sync the installer never
  # triggers — so both apps are bundled and hotloaded here. The bundled
  # siemonster api.yaml carries a trimmed large_image: the stock 42 KB
  # base64 icon exceeds the OpenSearch index term limit (32766 bytes),
  # the app document is rejected on save, and the app never registers.
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] would hotload bundled store apps (siemonster 1.0.0, twilio 1.9.0) into Shuffle"
  elif [ -d "$ASSETS_DIR/shuffle-apps" ]; then
    run bash -c "mkdir -p \"$HOME/Shuffle/shuffle-apps\" && cp -r \"$ASSETS_DIR/shuffle-apps/.\" \"$HOME/Shuffle/shuffle-apps/\""
    run_secret "shuffle-app-hotload" sudo env SHUFFLE_TOKEN="$SH_TOKEN" python3 - <<'PYEOF'
import json, os, time, urllib.request
base = "http://127.0.0.1:5001"
def call(method, path):
    req = urllib.request.Request(base + path, method=method, data=b"{}" if method == "POST" else None)
    req.add_header("Authorization", "Bearer " + os.environ["SHUFFLE_TOKEN"])
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read().decode() or "[]")
try:
    call("POST", "/api/v1/apps/run_hotload")
except Exception as e:
    # FIX #45: client timeout != failed hotload; registration poll is verdict.
    print("run_hotload POST did not answer cleanly (%s) - polling anyway" % e)
need = {"siemonster", "twilio"}
names = set()
for i in range(36):
    time.sleep(10)
    try:
        names = {a.get("name") for a in call("GET", "/api/v1/apps")}
    except Exception:
        continue
    if need <= names:
        print("store apps registered:", ", ".join(sorted(need)))
        break
else:
    raise SystemExit("store apps did not register after hotload: " + ", ".join(sorted(need - names)))
PYEOF
  fi

  # 3+4. Auth entries, workflows, hooks (bundled helper; idempotent upserts).
  local IRIS_TOKEN VTKEY
  IRIS_TOKEN="$(secret_get IRIS_API_TOKEN || true)"
  VTKEY="${VT_API_KEY:-}"
  if [ -z "$IRIS_TOKEN" ]; then
    warn "IRIS_API_TOKEN not set yet — the Case Management auth entry is created with a placeholder bearer. After completing human moment 2 (IRIS API token), re-run: ./deploy_cybertitan.sh --force-step layers-soar"
  fi
  if [ -z "$VTKEY" ]; then
    warn "VT_API_KEY not set in config.env — the VirusTotal auth entry is created as NOT-CONFIGURED; IP enrichment stays inactive until the entry is filled in Shuffle (SOAR -> app authentication)"
  fi
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] would upsert 3 Shuffle auth entries, import 10 CT-* workflows, register their webhook hooks"
  else
    run_secret "shuffle-entries-workflows-hooks" sudo env SHUFFLE_TOKEN="$SH_TOKEN" VM_IP="$VM_IP" IRIS_TOKEN="$IRIS_TOKEN" VT_KEY="$VTKEY" \
      SOAR_WAZUH_USER="cybertitan-soar" SOAR_WAZUH_PASSWORD="$SOARPW" ASSETS_DIR="$ASSETS_DIR" \
      CT_STATE_JSON=/tmp/ct_shuffle_state.json python3 "$ASSETS_DIR/tools/shuffle_layer.py"
    # Persist the fresh intel hook/workflow IDs for the intel step.
    local HOOK_INTEL WF_INTEL
    HOOK_INTEL="$(python3 -c "import json;print(json.load(open('/tmp/ct_shuffle_state.json'))['intel_hook_id'])")"
    WF_INTEL="$(python3 -c "import json;print(json.load(open('/tmp/ct_shuffle_state.json'))['intel_workflow_id'])")"
    [ -n "$HOOK_INTEL" ] && [ -n "$WF_INTEL" ] || die "intel hook/workflow IDs missing from Shuffle layer state"
    state_set CT_HOOK_INTEL "$HOOK_INTEL"; state_set CT_INTEL_WF_ID "$WF_INTEL"
  fi

  # 5. Manager-side SOAR configuration.
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] would patch ossec.conf (integrator blocks, AR commands/bindings, VD + SCA), install custom rules/decoders into etc/rules + etc/decoders (fix #41), register ar.conf lines, install shared agent.conf + ct-* scripts"
  else
    run sudo python3 "$ASSETS_DIR/tools/ossec_patch.py" /var/ossec/etc/ossec.conf /tmp/ct_shuffle_state.json
    # FIX #41: Wazuh 4.14 loads custom rules/decoders ONLY from
    # etc/rules/ + etc/decoders/ — the etc/local_rules.xml /
    # local_decoder.xml appends this step used before are never loaded
    # (proven on VM2 via the manager API: ct-yara decoder + rules
    # 100700/100100/100110 absent). rules_place.py installs the bundled
    # additions as etc/rules/ct_rules.xml + etc/decoders/ct_decoders.xml
    # and strips any legacy append so ids are never defined twice.
    run sudo python3 "$ASSETS_DIR/tools/rules_place.py" "$ASSETS_DIR"
    run sudo bash -c "while IFS= read -r l; do [ -n \"\$l\" ] && { grep -qxF \"\$l\" /var/ossec/etc/ar.conf || echo \"\$l\" >> /var/ossec/etc/ar.conf; }; done < \"$ASSETS_DIR/ossec/ar.conf.lines\""
    if ! sudo cmp -s "$ASSETS_DIR/ossec/agent.conf" /var/ossec/etc/shared/default/agent.conf 2>/dev/null; then
      run sudo cp /var/ossec/etc/shared/default/agent.conf "/var/ossec/etc/shared/default/agent.conf.bak-ct" || true
      run sudo install -m 0640 -o root -g wazuh "$ASSETS_DIR/ossec/agent.conf" /var/ossec/etc/shared/default/agent.conf
    fi
    local s
    for s in "$ASSETS_DIR"/ct-scripts/ct-*; do
      run sudo install -m 0750 -o root -g wazuh "$s" "/var/ossec/active-response/bin/$(basename "$s")"
    done
    run sudo /var/ossec/bin/wazuh-control restart
    local j; for j in $(seq 1 24); do systemctl is-active --quiet wazuh-manager && break || sleep 5; done
    systemctl is-active --quiet wazuh-manager || die "wazuh-manager did not come back after the SOAR configuration restart"
  fi
  log "SOAR layer done: workflows + hooks are in Shuffle; manager forwards level>=10 groups to the hooks."
  end_step
}

# --- Advanced layer (guide section 20: intel automation + forensics bridge) -
step_layers_advanced() {
  begin_step layers-advanced "Advanced layer: threat-intel pullers + timers, automatic forensics bridge" || return 0
  local HOOK_INTEL WF_INTEL LAN
  HOOK_INTEL="$(state_get CT_HOOK_INTEL)"; WF_INTEL="$(state_get CT_INTEL_WF_ID)"
  if [ -z "$HOOK_INTEL" ] || [ -z "$WF_INTEL" ]; then [[ $DRY_RUN == 1 ]] && { HOOK_INTEL=DRYRUN; WF_INTEL=DRYRUN; warn "SOAR layer state not present yet (dry-run) — using placeholders"; } || die "SOAR layer state missing — run the layers-soar step first (it records the intel hook/workflow IDs)"; fi
  LAN="127.0.0.0/8"  # allowlist = live state only (Titan 2026-11-18/12-27); LAN_SUBNET is firewall-only
  local AGENT_NAME="${INTEL_AGENT_NAME:-agent-$INTEL_AGENT_ID}" AGENT_IP="${INTEL_AGENT_IP:-$VM_IP}"
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] would install /opt/ct-intel pullers (hook $HOOK_INTEL, agent $INTEL_AGENT_ID/$AGENT_NAME/$AGENT_IP, LAN $LAN), 3 timers, and the forensics bridge on :8899"
  else
    run sudo install -d -m 0750 /opt/ct-intel
    local t
    for t in puller misp_pull expiry; do
      sed -e "s/__HOOK_ID__/$HOOK_INTEL/g" -e "s/__INTEL_WF_ID__/$WF_INTEL/g" \
          -e "s/__AGENT_ID__/$INTEL_AGENT_ID/g" -e "s/__AGENT_NAME__/$AGENT_NAME/g" \
          -e "s/__AGENT_IP__/$AGENT_IP/g" -e "s|__LAN_SUBNET__|$LAN|g" \
          "$ASSETS_DIR/intel/$t.py.tmpl" > "/tmp/$t.py"
      run sudo install -m 0750 -o root -g root "/tmp/$t.py" "/opt/ct-intel/$t.py"
    done
    run sudo bash -c '[ -f /opt/ct-intel/ledger.json ] || echo "{}" > /opt/ct-intel/ledger.json'
    run sudo bash -c '[ -f /opt/ct-intel/misp_side_intel.json ] || echo "[]" > /opt/ct-intel/misp_side_intel.json'
    run sudo bash -c '[ -f /opt/ct-intel/override.txt ] || : > /opt/ct-intel/override.txt'
    local u
    for u in ct-intel-pull.service ct-intel-pull.timer ct-intel-misp-pull.service ct-intel-misp-pull.timer ct-intel-expiry.service ct-intel-expiry.timer; do
      run sudo install -m 0644 "$ASSETS_DIR/systemd/$u" "/etc/systemd/system/$u"
    done
    # Forensics bridge (guide 20.3): files + venv + unit.
    # python3-venv (ensurepip) is NOT in the base package set — without it
    # `python3 -m venv` dies on a fresh box ("ensurepip is not available").
    if ! pkg_ok python3-venv; then run apt-get install -y python3-venv; fi
    run sudo install -d -m 0755 /opt/ct-forensics-bridge
    run sudo install -m 0644 "$ASSETS_DIR/bridge/bridge.py" /opt/ct-forensics-bridge/bridge.py
    run sudo bash -c '[ -f /opt/ct-forensics-bridge/agents.json ] || echo "{}" > /opt/ct-forensics-bridge/agents.json'
    if [ ! -x /opt/ct-forensics-bridge/venv/bin/python ]; then
      run sudo python3 -m venv /opt/ct-forensics-bridge/venv
      run sudo /opt/ct-forensics-bridge/venv/bin/pip install --quiet pyvelociraptor grpcio
    fi
    run sudo install -m 0644 "$ASSETS_DIR/systemd/ct-forensics-bridge.service" /etc/systemd/system/ct-forensics-bridge.service
    run sudo systemctl daemon-reload
    run sudo systemctl enable --now ct-intel-pull.timer ct-intel-misp-pull.timer ct-intel-expiry.timer
    run sudo systemctl enable ct-forensics-bridge.service
    run sudo systemctl restart ct-forensics-bridge.service
    local i; for i in $(seq 1 15); do probe_any http://127.0.0.1:8899/ && break || sleep 2; done
    probe_any http://127.0.0.1:8899/ || warn "forensics bridge not answering on :8899 yet — check: systemctl status ct-forensics-bridge"
  fi
  log "NOTE: the intel pullers dispatch blocks to the designated agent '$INTEL_AGENT_ID' ($AGENT_NAME, $AGENT_IP)."
  log "      No agents exist on a fresh deployment — enrol one, then set INTEL_AGENT_ID/NAME/IP in config.env and re-run --force-step layers-advanced."
  end_step
}

# --- MISP layer (guide section 20.4) -----------------------------------------
step_layers_misp() {
  begin_step layers-misp "MISP layer: official misp-docker, admin + org, API key, Feodo feed" || return 0
  local DIR="$HOME/misp-docker"
  secret_ensure MISP_ADMIN_PASSWORD pw
  # MISP 2.5 authkeys are the legacy format: exactly 40 alphanumeric
  # characters — a 64-char hex token is rejected by cake change_authkey
  # ("The new auth key needs to be 40 characters long and only
  # alphanumeric") and the key silently ends up empty.
  secret_ensure MISP_API_KEY token40
  local MPW MKEY
  MPW="$(secret_get MISP_ADMIN_PASSWORD)"; MKEY="$(secret_get MISP_API_KEY)"
  if [ ! -d "$DIR/.git" ]; then git_clone_retry https://github.com/MISP/misp-docker "$DIR"; fi
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] would generate $DIR/.env (fresh secrets), docker compose up -d, issue the API key via cake change_authkey, add the Feodo freetext feed"
  else
    if [ ! -f "$DIR/.env" ]; then
      ( umask 077; cat > "$DIR/.env" <<EOF
BASE_URL=http://${VM_IP}:8444
ADMIN_EMAIL=${MISP_ADMIN_USER}
ADMIN_ORG=${MISP_ORG}
ADMIN_ORG_UUID=$(uuidgen)
ADMIN_KEY=${MKEY}
ADMIN_PASSWORD=${MPW}
CRON_USER_ID=1
CORE_TAG=v2.5.50
CORE_RUNNING_TAG=v2.5.50
MODULES_TAG=v3.1.0
MODULES_RUNNING_TAG=v3.1.0
GUARD_TAG=latest
GUARD_RUNNING_TAG=latest
MYSQL_HOST=db
MYSQL_LOGIN=misp
MYSQL_PASSWORD=$(openssl rand -hex 16)
MYSQL_ROOT_PASSWORD=$(openssl rand -hex 16)
MARIADB_USER=misp
MARIADB_PASSWORD=$(openssl rand -hex 16)
MARIADB_ROOT_PASSWORD=$(openssl rand -hex 16)
MARIADB_DATABASE=misp
GPG_PASSPHRASE=$(openssl rand -hex 12)
ENCRYPTION_KEY=$(openssl rand -base64 32)
SALT=$(openssl rand -hex 16)
UUID=$(uuidgen)
NGINX_HTTP_PORT=8444
NGINX_HTTPS_PORT=8445
SMARTHOST_ADDRESS=mail
SMARTHOST_PORT=25
SMARTHOST_USER=
SMARTHOST_PASSWORD=
SYNCSERVERS=
ENABLE_DB_SETTINGS=true
ENABLE_BACKGROUND_UPDATES=true
ATTACHMENTS_DIR=
EOF
      )
    fi
    # First boot is long (schema + component updates): compose's own
    # health gate can fail the `up` while core is still initialising.
    # Tolerate that and poll for core health explicitly.
    ( cd "$DIR" && run docker compose up -d ) || warn "compose up reported an issue (common on MISP first boot) — polling core health"
    wait_for "MISP core healthy" 900 bash -c "docker inspect --format '{{.State.Health.Status}}' misp-docker-misp-core-1 2>/dev/null | grep -qx healthy"
    # First boot races: nginx can come up before core finishes initialising.
    ( cd "$DIR" && docker compose restart misp-nginx ) >/dev/null 2>&1 || true
    # Issue/verify the working API key. Two version-dependent paths:
    # (a) current misp-docker entrypoints apply the .env ADMIN_KEY to the
    #     admin user at boot and it authenticates directly — probe first;
    # (b) older behaviour (documented gotcha): MISP 2.5 hashes authkeys,
    #     so the .env value alone does not authenticate and the key must
    #     be set through cake change_authkey. That command addresses the
    #     user BY EMAIL, and the image's initial admin is NOT always the
    #     .env ADMIN_EMAIL (v2.5.50 creates admin@xdr.local) — so
    #     discover the real admin email from the database, never assume.
    local i ok=0
    for i in $(seq 1 60); do probe_any "http://127.0.0.1:8444" && { ok=1; break; } || sleep 10; done
    [ "$ok" = 1 ] || warn "MISP web not answering on :8444 yet — continuing; re-check before relying on the API"
    local key_ok=0
    if [ "$(curl -s -o /dev/null -m 10 -w '%{http_code}' -H "Authorization: $MKEY" -H 'Accept: application/json' http://127.0.0.1:8444/users/view/me || echo 000)" = "200" ]; then
      key_ok=1; log "MISP API key from .env authenticates (entrypoint-applied)"
    else
      local MPW_DB ADMIN_EMAIL_ACTUAL
      MPW_DB="$(grep '^MYSQL_PASSWORD=' "$DIR/.env" | cut -d= -f2-)"
      ADMIN_EMAIL_ACTUAL="$( ( cd "$DIR" && docker compose exec -T db mariadb -umisp -p"$MPW_DB" misp -N -e "SELECT email FROM users WHERE id=1" ) 2>/dev/null | tr -d '[:space:]')"
      [ -n "$ADMIN_EMAIL_ACTUAL" ] || ADMIN_EMAIL_ACTUAL="$MISP_ADMIN_USER"
      log "setting MISP API key via cake for admin user: $ADMIN_EMAIL_ACTUAL"
      ok=0
      for i in $(seq 1 40); do
        if ( cd "$DIR" && docker compose exec -T misp-core /var/www/MISP/app/Console/cake user change_authkey "$ADMIN_EMAIL_ACTUAL" "$MKEY" ) >/dev/null 2>&1; then ok=1; break; fi
        sleep 15
      done
      [ "$ok" = 1 ] || warn "cake change_authkey did not succeed yet — MISP may still be initialising; re-run --force-step layers-misp"
    fi
    # Persist the REAL MISP admin email for the access file (FIX #43):
    # the image's initial admin is not always the .env ADMIN_EMAIL, so
    # discover it from the DB exactly as the cake path does. Best-effort —
    # a failure here must never fail the step (the render falls back to
    # $MISP_ADMIN_USER).
    if [[ -z "$(secret_get MISP_ADMIN_EMAIL)" ]]; then
      local MPW_DB2 ADMIN_EMAIL_REAL
      MPW_DB2="$(grep '^MYSQL_PASSWORD=' "$DIR/.env" 2>/dev/null | cut -d= -f2- || true)"
      ADMIN_EMAIL_REAL=""
      if [[ -n "$MPW_DB2" ]]; then
        ADMIN_EMAIL_REAL="$( ( cd "$DIR" && docker compose exec -T db mariadb -umisp -p"$MPW_DB2" misp -N -e "SELECT email FROM users WHERE id=1" ) 2>/dev/null | tr -d '[:space:]' || true)"
      fi
      [[ -n "$ADMIN_EMAIL_REAL" ]] && secret_set MISP_ADMIN_EMAIL "$ADMIN_EMAIL_REAL"
    fi
    run sudo install -d -m 0750 /opt/ct-intel
    run_secret "misp-key-file" sudo bash -c "printf '%s' \"$MKEY\" > /opt/ct-intel/misp.key && chmod 600 /opt/ct-intel/misp.key"
    # Feodo Tracker freetext feed (check-by-name first; CIRCL OSINT stays
    # enabled-but-not-fetched by default, exactly as on the reference).
    run_secret "feodo-feed" env MKEY="$MKEY" python3 - <<'PYEOF' || warn "Feodo feed registration failed — add it in the MISP UI (Sync actions -> Feeds) per guide 20.4"
import json, os, ssl, urllib.request
ctx = ssl._create_unverified_context()
base = "http://127.0.0.1:8444"
def call(method, path, body=None):
    req = urllib.request.Request(base + path, method=method)
    req.add_header("Authorization", os.environ["MKEY"])
    req.add_header("Accept", "application/json")
    data = json.dumps(body).encode() if body is not None else None
    if data: req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, data=data, context=ctx, timeout=30) as r:
        return json.loads(r.read().decode() or "{}")
feeds = call("GET", "/feeds/index")
names = [f.get("Feed", {}).get("name", "") for f in (feeds if isinstance(feeds, list) else [])]
if any("Feodo" in n for n in names):
    print("Feodo feed already present")
else:
    call("POST", "/feeds/add", {"Feed": {
        "name": "Feodo Tracker IP Blocklist", "provider": "abuse.ch",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
        "rules": "", "enabled": True, "distribution": 3, "default": False,
        "source_format": "freetext", "fixed_event": False, "delta_merge": False,
        "publish": False, "override_ids": False, "settings": "", "tag_id": 0}})
    print("Feodo freetext feed added (fetch it once from the UI or leave it to the schedule)")
PYEOF
  fi
  app_env_set MISP_API_URL "http://127.0.0.1:8444"
  app_env_set MISP_API_TOKEN "$MKEY"
  log "MISP layer done: http://${VM_IP}:8444 (admin ${MISP_ADMIN_USER}; password + API key in $SECRETS_FILE)."
  end_step
}

# --- Integrations layer (guide section 21) -----------------------------------
step_layers_integrations() {
  begin_step layers-integrations "Integrations layer: Sigma rule set, IntelOwl, Arkime, agent-extras staging" || return 0
  # Sigma (21.1): converted rule set onto the manager + converter bundle.
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] would install sigma_rules.xml, the Sigma converter bundle, IntelOwl (v6.8.0 compose), Arkime 5.8.2 + dedicated indexer, and stage agent extras"
  else
    if ! sudo cmp -s "$ASSETS_DIR/wazuh/rules/sigma_rules.xml" /var/ossec/etc/rules/sigma_rules.xml 2>/dev/null; then
      run sudo install -m 0640 -o root -g wazuh "$ASSETS_DIR/wazuh/rules/sigma_rules.xml" /var/ossec/etc/rules/sigma_rules.xml
      run sudo /var/ossec/bin/wazuh-control restart || warn "manager restart after Sigma install failed"
    fi
    run install -d "$HOME/sigma-convert"
    run install -m 0644 "$ASSETS_DIR/sigma/convert_sigma.py" "$ASSETS_DIR/sigma/mapping.json" "$ASSETS_DIR/sigma/curated.txt" "$HOME/sigma-convert/"

    # IntelOwl (21.6): pinned clone, template secrets rotated, canonical
    # compose file set (NEVER the rabbitmq override — it breaks celery).
    local IDIR="$HOME/intelowl"
    secret_ensure INTELOWL_ADMIN_PASSWORD pw
    if [ ! -d "$IDIR/.git" ]; then git_clone_retry https://github.com/intelowlproject/IntelOwl "$IDIR" --depth 1 --branch v6.8.0; fi
    local IO_FRESH=0
    if [ ! -f "$IDIR/docker/env_file_app" ]; then run cp "$IDIR/docker/env_file_app_template" "$IDIR/docker/env_file_app"; IO_FRESH=1; fi
    if [ ! -f "$IDIR/docker/env_file_postgres" ]; then run cp "$IDIR/docker/env_file_postgres_template" "$IDIR/docker/env_file_postgres"; IO_FRESH=1; fi
    # Rotate secrets ONLY on first creation: postgres applies its env
    # password at volume init only, so re-rotating on a later run would
    # desync the app from the existing database.
    if [ "$IO_FRESH" = 1 ]; then
    run env IO_DIR="$IDIR" python3 - <<'PYEOF'
import os, re, secrets
d = os.environ["IO_DIR"]
dbpw = secrets.token_hex(16)
def setkeys(path, pairs):
    lines = open(path).read().splitlines() if os.path.exists(path) else []
    seen = set()
    out = []
    for ln in lines:
        m = re.match(r"^([A-Z0-9_]+)=", ln)
        if m and m.group(1) in pairs:
            out.append(f"{m.group(1)}={pairs[m.group(1)]}"); seen.add(m.group(1))
        else:
            out.append(ln)
    for k, v in pairs.items():
        if k not in seen: out.append(f"{k}={v}")
    open(path, "w").write("\n".join(out) + "\n")
setkeys(os.path.join(d, "docker/env_file_app"),
        {"DJANGO_SECRET": secrets.token_hex(32), "DB_PASSWORD": dbpw})
# Postgres must be initialised with the SAME user/db the app connects
# with (the template's DB_USER/DB_NAME) — forcing postgres/intel_owl here
# while the app uses user/intel_owl_db makes uwsgi die on
# "password authentication failed for user".
appenv = dict(ln.split("=", 1) for ln in open(os.path.join(d, "docker/env_file_app")).read().splitlines() if "=" in ln)
setkeys(os.path.join(d, "docker/env_file_postgres"),
        {"POSTGRES_PASSWORD": dbpw,
         "POSTGRES_USER": appenv.get("DB_USER", "user"),
         "POSTGRES_DB": appenv.get("DB_NAME", "intel_owl_db")})
print("IntelOwl template secrets rotated")
PYEOF
    fi
    run chmod 600 "$IDIR/docker/env_file_app" "$IDIR/docker/env_file_postgres" 2>/dev/null || true
    run install -m 0644 "$ASSETS_DIR/intelowl/local.override.yml" "$IDIR/docker/local.override.yml"
    ( cd "$IDIR" && run docker compose -p intelowl -f docker/default.yml -f docker/postgres.override.yml -f docker/redis.override.yml -f docker/nginx.override.yml -f docker/local.override.yml up -d )
    local i ok=0
    for i in $(seq 1 40); do probe_any http://127.0.0.1:8082 && { ok=1; break; } || sleep 10; done
    [ "$ok" = 1 ] || warn "IntelOwl not answering on :8082 yet — it may still be migrating; re-check shortly"
    local UW; UW="$(docker ps --filter label=com.docker.compose.service=uwsgi --format '{{.Names}}' | head -1 || true)"
    if [ -n "$UW" ]; then
      local IPW; IPW="$(secret_get INTELOWL_ADMIN_PASSWORD)"
      run_secret "intelowl-superuser" docker exec -e DJANGO_SUPERUSER_PASSWORD="$IPW" "$UW" python manage.py createsuperuser --noinput --username "$INTELOWL_ADMIN_USER" --email "ctadmin@cybertitan.local" --first_name CyberTitan --last_name Admin || \
        log "IntelOwl superuser already exists (or is still initialising) — continuing"
      local ITOK
      ITOK="$(docker exec "$UW" python manage.py shell -c "from rest_framework.authtoken.models import Token; from django.contrib.auth import get_user_model; u=get_user_model().objects.filter(username='$INTELOWL_ADMIN_USER').first(); print(Token.objects.get_or_create(user=u)[0].key if u else '')" 2>/dev/null | tail -1 || true)"
      if [ -n "$ITOK" ]; then
        secret_set INTELOWL_API_TOKEN "$ITOK"
        app_env_set INTELOWL_API_URL "http://127.0.0.1:8082"
        app_env_set INTELOWL_API_TOKEN "$ITOK"
      else
        warn "could not mint the IntelOwl API token yet — create one in the IntelOwl admin and re-run --force-step layers-integrations"
      fi
    else
      warn "IntelOwl uwsgi container not found — admin user/token creation skipped; re-run --force-step layers-integrations once it is up"
    fi

    # Arkime (21.7): package install, dedicated OpenSearch container with
    # the documented caps, templated config, db init, admin user, services.
    if [ ! -d /opt/arkime ]; then
      run curl -sL -o /tmp/arkime.deb "https://github.com/arkime/arkime/releases/download/v5.8.2/arkime_5.8.2-1.ubuntu2204_amd64.deb"
      run sudo apt-get install -y /tmp/arkime.deb || { run sudo apt-get install -fy; }
    fi
    if ! docker ps -a --format '{{.Names}}' | grep -qx arkime-opensearch; then
      # Pull by the linux/amd64 MANIFEST digest, not the bare tag (deterministic
      # platform; the package pins its other images the same way).
      local OS_IMG="opensearchproject/opensearch@sha256:7ad3c515e43fb1642ddf2181dfd03402e42e85a16030e098ed1f3fc1404d7e89"
      run docker pull "$OS_IMG"
      # An interrupted pull can leave a corrupt local UNPACK: the layer blobs
      # still verify by digest, but files land truncated (seen live: a 0-byte
      # /usr/bin/bash -> every exec fails "exec format error") and every later
      # pull reuses the poisoned snapshot. Probe the image; on failure purge it
      # (image + prune) and re-pull once so the unpack is rebuilt from the
      # verified blobs.
      if ! docker run --rm --entrypoint /bin/sh "$OS_IMG" -c true 2>/dev/null; then
        warn "Arkime search image fails its exec probe — purging corrupt local unpack and re-pulling"
        run docker rmi "$OS_IMG" || true
        run docker system prune -f
        run docker pull "$OS_IMG"
        docker run --rm --entrypoint /bin/sh "$OS_IMG" -c true 2>/dev/null || die "Arkime search image still fails its exec probe after a clean re-pull"
      fi
      # The 2.19.x entrypoint refuses a FIRST boot without an initial admin
      # password — even with the security plugin disabled at runtime (an
      # already-initialised volume never re-runs the demo install, which is
      # why hand-built systems never trip this).
      secret_ensure ARKIME_OS_ADMIN_PASSWORD pw
      local AOPW; AOPW="$(secret_get ARKIME_OS_ADMIN_PASSWORD)"
      run_secret "arkime-opensearch-run" docker run -d --name arkime-opensearch --restart unless-stopped --memory 3g --cpus 2 \
        -p 127.0.0.1:9201:9200 -e discovery.type=single-node -e plugins.security.disabled=true \
        -e OPENSEARCH_INITIAL_ADMIN_PASSWORD="$AOPW" \
        -e OPENSEARCH_JAVA_OPTS="-Xms2g -Xmx2g" -v arkime-opensearch-data:/usr/share/opensearch/data \
        "$OS_IMG"
    else
      run docker start arkime-opensearch || true
    fi
    ok=0; for i in $(seq 1 40); do curl -s -o /dev/null -m 5 http://127.0.0.1:9201 && { ok=1; break; } || sleep 5; done
    [ "$ok" = 1 ] || die "Arkime OpenSearch did not answer on 127.0.0.1:9201"
    secret_ensure ARKIME_PASSWORD_SECRET token
    secret_ensure ARKIME_ADMIN_PASSWORD pw
    local IFACE ASEC APW
    IFACE="${MONITOR_IFACE:-$(ip -o -4 route show to default 2>/dev/null | awk '{print $5}' | head -1)}"
    [ -n "$IFACE" ] || IFACE="enp0s3"
    ASEC="$(secret_get ARKIME_PASSWORD_SECRET)"; APW="$(secret_get ARKIME_ADMIN_PASSWORD)"
    sed -e "s/__ARKIME_SECRET__/$ASEC/" -e "s/__MONITOR_IFACE__/$IFACE/" "$ASSETS_DIR/arkime/config.ini.tmpl" > /tmp/arkime-config.ini
    run sudo install -d /opt/arkime/etc /opt/arkime/raw /opt/arkime/logs
    # capture drops privileges to nobody — the raw/logs dirs must be writable by it
    run sudo chown nobody:nogroup /opt/arkime/raw /opt/arkime/logs
    run sudo install -m 0600 /tmp/arkime-config.ini /opt/arkime/etc/config.ini; rm -f /tmp/arkime-config.ini
    # the .deb postinst normally fetches the OUI/Geo data; if it silently did
    # not (bad network at install time), capture FATALs on the missing oui.txt
    if [ ! -f /opt/arkime/etc/oui.txt ]; then
      run sudo /opt/arkime/bin/arkime_update_geo.sh || warn "arkime_update_geo.sh reported an issue — capture needs /opt/arkime/etc/oui.txt"
    fi
    # probe by HTTP STATUS: curl exits 0 on a 404, so an exit-code test would
    # read "index missing" as "already initialised" and skip db.pl forever.
    # Wait for the search node to answer at all first (a container restart
    # mid-step otherwise reads as "missing"), and feed db.pl `yes` under a
    # timeout: on an already-initialised cluster db.pl prompts before
    # overwriting and loops FOREVER on that prompt when stdin is EOF
    # (proven on VM2's heal re-run, 2026-10-27). The guard only fires when
    # the sessions index is absent, so there is nothing to overwrite then.
    local _ark_code=000 _ark_try
    for _ark_try in $(seq 1 12); do
      _ark_code="$(curl -s -m 5 -o /dev/null -w '%{http_code}' http://127.0.0.1:9201/arkime_sessions3/_count || echo 000)"
      [ "$_ark_code" != "000" ] && break
      sleep 5
    done
    if [ "$_ark_code" != "200" ]; then
      run sudo bash -c "yes | timeout 300 /opt/arkime/db/db.pl http://127.0.0.1:9201 init" || warn "Arkime db.pl init reported an issue (may already be initialised)"
    fi
    if ! curl -s http://127.0.0.1:9201/arkime_users/_search -H 'Content-Type: application/json' -d '{"query":{"term":{"userId":"'$ARKIME_ADMIN_USER'"}}}' 2>/dev/null | grep -q '"hits":{"total":{"value":1'; then
      # 5.8.x moved user creation out of viewer.js into addUser.js (via the
      # wrapper); its positionals are <user id> <friendly name> <password> —
      # there is NO email argument (an extra one silently shifts the rest)
      run_secret "arkime-admin-user" sudo /opt/arkime/bin/arkime_add_user.sh "$ARKIME_ADMIN_USER" "CyberTitan Admin" "$APW" --admin || \
        warn "Arkime admin creation needs a manual check — see guide 21.7 (arkime_add_user.sh)"
    fi
    run sudo install -m 0644 "$ASSETS_DIR/systemd/arkimecapture.service" /etc/systemd/system/arkimecapture.service
    run sudo install -m 0644 "$ASSETS_DIR/systemd/arkimeviewer.service" /etc/systemd/system/arkimeviewer.service
    run sudo systemctl daemon-reload
    # Capture OFF by default (Titan 2026-12-22 disk-full; Automation toggles it
    # after a PCAP retention cap is set). Viewer on.
    run sudo systemctl disable --now arkimecapture || true
    run sudo systemctl enable --now arkimeviewer || warn "arkimeviewer did not start cleanly — check journalctl -u arkimeviewer"
    app_env_set ARKIME_API_URL "http://127.0.0.1:8005"
    app_env_set ARKIME_USER "$ARKIME_ADMIN_USER"
    app_env_set ARKIME_PASS "$APW"

    # Agent extras staging (21.2/21.3 are agent-side: no agents exist yet).
    local STAGE="$HOME/docs/agents-extras"
    run install -d "$STAGE/yara/custom"
    run install -m 0755 "$ASSETS_DIR/agent-bundle/install-ct-scripts.sh" "$STAGE/install-ct-scripts.sh"
    run install -m 0644 "$ASSETS_DIR/agent-bundle/KALI_INSTALL.md" "$ASSETS_DIR/agent-bundle/README.md" "$STAGE/"
    run install -m 0644 "$ASSETS_DIR/agent-bundle/windows.README.md" "$STAGE/windows-README.md"
    run install -d "$STAGE/scripts-windows" "$STAGE/agent-installers"
    run install -m 0644 "$ASSETS_DIR"/scripts-windows/* "$STAGE/scripts-windows/"
    run install -m 0755 "$ASSETS_DIR/agent-installers/install_agent_linux.sh" "$ASSETS_DIR/agent-installers/install_agent_macos.sh" "$STAGE/agent-installers/"
    run install -m 0644 "$ASSETS_DIR/agent-installers/install_agent_windows.ps1" "$ASSETS_DIR/agent-installers/README.md" "$STAGE/agent-installers/"
    run install -m 0644 "$ASSETS_DIR/yara/index.yar" "$ASSETS_DIR/yara/build_report.json" "$ASSETS_DIR/yara/README.md" "$STAGE/yara/"
    run install -m 0644 "$ASSETS_DIR/yara/custom/cybertitan_test.yar" "$STAGE/yara/custom/"
    run install -m 0755 "$ASSETS_DIR/yara/ct-yara-scan" "$ASSETS_DIR/yara/ct-yara-scan0" "$STAGE/yara/"
  fi
  log "Integrations layer done. Agent-side extras are STAGED at ~/docs/agents-extras/ (no agents exist on a fresh deployment — apply per enrolled agent, then restart wazuh-agent on it)."
  end_step
}

# --- Dashboard views layer (guide section 22) --------------------------------
step_layers_views() {
  begin_step layers-views "Dashboard layer: least-privilege vulnerability reader, views wiring check" || return 0
  secret_ensure VULN_INDEXER_PASS pw
  local VPW; VPW="$(secret_get VULN_INDEXER_PASS)"
  local CERTS="/root/xdr-install/wazuh-install-files"
  if [ "$DRY_RUN" = 1 ]; then
    log "[dry-run] would create indexer role+user dashboard_vuln_reader (VD index pattern only), append VULN_INDEXER_* keys, restart the dashboard, and probe /api/views/* for 401"
  else
    run_secret "vd-reader-role" curl -sk -X PUT "https://127.0.0.1:9200/_plugins/_security/api/roles/dashboard_vuln_reader" \
      --key "$CERTS/admin-key.pem" --cert "$CERTS/admin.pem" \
      -H 'Content-Type: application/json' \
      -d '{"cluster_permissions":[],"index_permissions":[{"index_patterns":["wazuh-states-vulnerabilities-*"],"allowed_actions":["read"]}],"tenant_permissions":[]}' || \
      warn "VD reader role creation returned non-2xx (may already exist)"
    run_secret "vd-reader-user" curl -sk -X PUT "https://127.0.0.1:9200/_plugins/_security/api/internalusers/dashboard_vuln_reader" \
      --key "$CERTS/admin-key.pem" --cert "$CERTS/admin.pem" \
      -H 'Content-Type: application/json' \
      -d "{\"password\":\"$VPW\",\"opendistro_security_roles\":[\"dashboard_vuln_reader\"],\"backend_roles\":[],\"attributes\":{}}" || \
      warn "VD reader user creation returned non-2xx (may already exist)"
    local vd_code alerts_code
    vd_code="$(curl -sk -o /dev/null -w '%{http_code}' -u "dashboard_vuln_reader:$VPW" "https://127.0.0.1:9200/wazuh-states-vulnerabilities-*/_count" || echo 000)"
    alerts_code="$(curl -sk -o /dev/null -w '%{http_code}' -u "dashboard_vuln_reader:$VPW" "https://127.0.0.1:9200/wazuh-alerts-*/_count" || echo 000)"
    log "VD reader check: vulnerabilities _count -> $vd_code (want 200), alerts _count -> $alerts_code (want 403)"
    [ "$alerts_code" = "403" ] || warn "VD reader is NOT properly restricted (alerts returned $alerts_code) — review the role before go-live"
    app_env_set VULN_INDEXER_URL "https://127.0.0.1:9200"
    app_env_set VULN_INDEXER_USER "dashboard_vuln_reader"
    app_env_set VULN_INDEXER_PASS "$VPW"
    run sudo systemctl restart xdr-api.service
    sleep 4
    local code; code="$(curl -s -o /dev/null -m 8 -w '%{http_code}' "http://127.0.0.1:8090/api/views/sca" || echo 000)"
    if [ "$code" = "401" ]; then
      log "views API answers and requires auth (401 anonymous) — OK"
    else
      warn "/api/views/sca returned $code (expected 401) — check the dashboard service"
    fi
  fi
  log "Workspace name + branding are set in the dashboard UI (Administration -> Workspace settings); the views themselves ship inside the app bundle."
  end_step
}

# ---------------------------------------------------------------------------
# STEP new-system — Dec-2026 current-system layer (harvested 2026-12-30):
# indexer users/roles (Security API only), agent groups, CPU weights,
# watchdog (37 checks), retention ISM + timers, vuln-ext OSV/KEV,
# ct-intel ctl path unit, compliance, AiSOC gateway+engine, PCAP helper,
# eve.json logrotate, Arkime capture OFF. Rollback per layer: see README.
# ---------------------------------------------------------------------------
step_new_system() {
  begin_step new-system "current-system layer: watchdog/retention/vuln-ext/intel-ctl/AiSOC/indexer users" || return 0
  if [[ $DRY_RUN == 1 ]]; then
    log "[dry-run] would: create indexer users xdr_reader/dashboard_vuln_reader/gateway/retention_mgr + role xdr_dashboard_readers via Security API; agent groups default/soar-endpoints/yara-dropwatch; CPUWeights api/indexer=200 docker=50; install watchdog(37)+timers, retention ISM policies+snapshot timer, vuln-ext 6h timer (Automation-only controls), ct-intel ctl path unit, compliance timers, AiSOC gateway :8088 + engine (OLLAMA_URL/LLM_MODEL slots), PCAP helper path unit; eve logrotate; Arkime capture OFF/viewer on"
    end_step; return 0
  fi
  # --- indexer users/roles via Security API only (never disk push) ---
  secret_ensure GATEWAY_INDEXER_PASSWORD pw
  secret_ensure RETENTION_MGR_PASSWORD pw
  secret_ensure VULN_INDEXER_PASS pw
  local CERTS=/root/xdr-install/wazuh-install-files
  if [[ -f "$CERTS/admin.pem" ]]; then
    run_secret "indexer-users" env CERT="$CERTS/admin.pem" KEY="$CERTS/admin-key.pem" \
      XDR_READER_PASSWORD="$(secret_get XDR_READER_PASSWORD)" \
      VULN_INDEXER_PASS="$(secret_get VULN_INDEXER_PASS)" \
      GATEWAY_INDEXER_PASSWORD="$(secret_get GATEWAY_INDEXER_PASSWORD)" \
      RETENTION_MGR_PASSWORD="$(secret_get RETENTION_MGR_PASSWORD)" \
      python3 "$ASSETS_DIR/tools/indexer_users.py" \
      || warn "indexer user convergence reported an issue — check Security API manually"
  else
    warn "wazuh admin certs not found at $CERTS — indexer users NOT converged"
  fi
  # --- agent groups (live: default, soar-endpoints, yara-dropwatch) ---
  local g
  for g in default soar-endpoints yara-dropwatch; do
    run install -d -m 750 -o root -g wazuh "/var/ossec/etc/shared/$g"
    [[ -f "/var/ossec/etc/shared/$g/agent.conf" ]] || \
      run bash -c "printf '<agent_config>\n</agent_config>\n' > /var/ossec/etc/shared/$g/agent.conf"
  done
  # --- CPU weights + cold-boot drop-ins (Dec-29 permanent fix) ---
  run install -d /etc/systemd/system/wazuh-indexer.service.d /etc/systemd/system/docker.service.d /etc/systemd/system/wazuh-manager.service.d
  run install -m 644 "$ASSETS_DIR/systemd/wazuh-indexer.service.d/permanent-fix.conf" /etc/systemd/system/wazuh-indexer.service.d/permanent-fix.conf
  run install -m 644 "$ASSETS_DIR/systemd/wazuh-indexer.service.d/cold-boot.conf" /etc/systemd/system/wazuh-indexer.service.d/cold-boot.conf
  run install -m 644 "$ASSETS_DIR/systemd/docker.service.d/permanent-fix.conf" /etc/systemd/system/docker.service.d/permanent-fix.conf
  run install -m 644 "$ASSETS_DIR/systemd/wazuh-manager.service.d/restart.conf" /etc/systemd/system/wazuh-manager.service.d/restart.conf
  # --- /var/lib/xdr dirs (also in app step; harmless to re-assert) ---
  local d
  for d in lastgood intel-requests intel-results pcap-requests pcap-results \
           report-requests report-results reports retention retention-requests \
           retention-results vuln-ext vuln-ext-requests vuln-ext-results; do
    run install -d -m 750 -o xdr -g xdr "/var/lib/xdr/$d"
  done
  # --- opt scripts ---
  run install -d -m 750 /opt/ct-intel /opt/retention /opt/vuln-ext /opt/compliance /opt/xdr-watchdog
  run install -m 750 "$ASSETS_DIR/opt/ct-intel/ctl.py" /opt/ct-intel/ctl.py
  [[ -f /opt/ct-intel/allowlist.txt ]] || run bash -c "printf '127.0.0.0/8\n' > /opt/ct-intel/allowlist.txt"
  [[ -f /opt/ct-intel/override.txt ]] || run touch /opt/ct-intel/override.txt
  run install -m 750 "$ASSETS_DIR/opt/retention/apply.py" /opt/retention/apply.py
  run install -d -m 750 /opt/retention/backups
  umask 077
  printf 'INDEXER_ADMIN_USER=retention_mgr\nINDEXER_ADMIN_PASS=%s\nINDEXER_URL=https://127.0.0.1:9200\n' \
    "$(secret_get RETENTION_MGR_PASSWORD)" > /tmp/retention.env
  run install -m 600 /tmp/retention.env /opt/retention/retention.env; rm -f /tmp/retention.env
  umask 022
  run install -m 750 "$ASSETS_DIR/opt/vuln-ext/collect.py" /opt/vuln-ext/collect.py
  run install -m 750 "$ASSETS_DIR/opt/compliance/report.py" /opt/compliance/report.py
  run install -m 750 "$ASSETS_DIR/opt/compliance/auto_check.py" /opt/compliance/auto_check.py
  run install -m 750 "$ASSETS_DIR/opt/xdr-watchdog/xdr-watchdog.py" /opt/xdr-watchdog/xdr-watchdog.py
  run install -d -m 750 /var/lib/xdr-watchdog
  if [[ ! -f /etc/xdr-watchdog.env ]]; then
    # Telegram/email alerting deferred by Titan: slots ship empty.
    printf '# TELEGRAM_BOT_TOKEN=\n# ALERT_EMAIL_TO=\n# ALERT_EMAIL_FROM=\n# ALERT_EMAIL_SMTP=\n' > /tmp/xdr-watchdog.env
    run install -m 600 /tmp/xdr-watchdog.env /etc/xdr-watchdog.env; rm -f /tmp/xdr-watchdog.env
  fi
  if [[ -f "$ASSETS_DIR/opt/xdr-pcap-helper" ]]; then
    run install -m 750 -o root -g root "$ASSETS_DIR/opt/xdr-pcap-helper" /usr/local/sbin/xdr-pcap-helper
  fi
  # --- AiSOC gateway + engine (LLM host external, slots optional) ---
  id xdrgw >/dev/null 2>&1 || run useradd -r -d /opt/xdr-gateway -s /usr/sbin/nologin xdrgw
  run install -d -m 750 -o xdrgw -g xdrgw /opt/xdr-gateway /opt/xdr-engine
  run install -m 640 -o xdrgw -g xdrgw "$ASSETS_DIR/opt/xdr-gateway/gateway.py" /opt/xdr-gateway/gateway.py
  run install -m 640 -o xdrgw -g xdrgw "$ASSETS_DIR/opt/xdr-engine/engine.py" /opt/xdr-engine/engine.py
  if [[ ! -x /opt/xdr-gateway/venv/bin/python ]]; then
    pkg_ok python3-venv || run apt-get install -y python3-venv
    run python3 -m venv /opt/xdr-gateway/venv
    run /opt/xdr-gateway/venv/bin/pip install --quiet "fastapi==0.162.*" "uvicorn==0.54.*" "pydantic==2.14.*" requests \
      || run /opt/xdr-gateway/venv/bin/pip install --quiet fastapi uvicorn pydantic requests
    run chown -R xdrgw:xdrgw /opt/xdr-gateway/venv
  fi
  secret_ensure AISOC_GATEWAY_TOKEN token; local gw_tok=$S_VAL
  umask 077
  cat > /tmp/xdr-gateway.env <<EOF
OS_URL=https://127.0.0.1:9200
OS_USER=gateway
OS_PASS=$(secret_get GATEWAY_INDEXER_PASSWORD)
OS_VERIFY=false
GATEWAY_TOKEN=$gw_tok
MIN_LEVEL=10
BACKFILL_HOURS=24
IDX_ALERTS=wazuh-alerts-*
IDX_ARCHIVES=wazuh-archives-*
IDX_SURICATA=wazuh-alerts-*
IDX_ZEEK=wazuh-archives-*
IDX_ENDPOINT=wazuh-archives-*
BRIDGE_URL=http://127.0.0.1:8899
WAZUH_API_URL=https://127.0.0.1:55000
WAZUH_API_USER=cybertitan-soar
WAZUH_API_PASS=$(secret_get SOAR_WAZUH_PASSWORD)
IRIS_API_URL=https://127.0.0.1:8443
IRIS_API_TOKEN=$(secret_get IRIS_API_TOKEN)
MISP_API_URL=http://127.0.0.1:8444
MISP_API_TOKEN=$(secret_get MISP_API_KEY)
ARKIME_API_URL=http://127.0.0.1:8005
ARKIME_USER=${ARKIME_ADMIN_USER:-ctadmin}
ARKIME_PASS=$(secret_get ARKIME_ADMIN_PASSWORD)
OLLAMA_URL=${OLLAMA_URL:-}
LLM_MODEL=${LLM_MODEL:-soc-qwen-8b}
EOF
  run install -m 600 /tmp/xdr-gateway.env /etc/xdr-gateway.env; rm -f /tmp/xdr-gateway.env
  cat > /tmp/xdr-engine.env <<EOF
GATEWAY_URL=http://127.0.0.1:8088
GATEWAY_TOKEN=$gw_tok
OLLAMA_URL=${OLLAMA_URL:-}
LLM_MODEL=${LLM_MODEL:-soc-qwen-8b}
LLM_TIMEOUT=600
MAX_ROUNDS=6
EOF
  run install -m 600 -o xdrgw -g xdrgw /tmp/xdr-engine.env /opt/xdr-engine/.env; rm -f /tmp/xdr-engine.env
  umask 022
  [[ -n "${OLLAMA_URL:-}" ]] || warn "OLLAMA_URL empty — AiSOC engine + Copilot stay offline until the LLM host is set (config.env OLLAMA_URL/LLM_MODEL, then --force-step new-system + --force-step app)"
  # --- units + timers + path units (harvested) ---
  local u
  for u in xdr-watchdog.service xdr-watchdog.timer xdr-watchdog-digest.service xdr-watchdog-digest.timer \
           ct-retention.path ct-retention-req.service ct-retention-snapshot.service ct-retention-snapshot.timer \
           ct-vuln-ext.path ct-vuln-ext-req.service ct-vuln-ext.service ct-vuln-ext.timer \
           ct-intel-ctl.path ct-intel-ctl.service \
           ct-compliance-report.path ct-compliance-report.service ct-compliance-auto.service ct-compliance-auto.timer \
           xdr-gateway.service xdr-engine.service xdr-pcap-helper.path xdr-pcap-helper.service; do
    [[ -f "$ASSETS_DIR/systemd/$u" ]] && run install -m 644 "$ASSETS_DIR/systemd/$u" "/etc/systemd/system/$u"
  done
  for u in xdr-gateway xdr-engine; do
    if [[ -f "$ASSETS_DIR/systemd/$u.service.d/order.conf" ]]; then
      run install -d "/etc/systemd/system/$u.service.d"
      run install -m 644 "$ASSETS_DIR/systemd/$u.service.d/order.conf" "/etc/systemd/system/$u.service.d/order.conf"
    fi
  done
  run systemctl daemon-reload
  run systemctl enable --now xdr-watchdog.timer xdr-watchdog-digest.timer \
    ct-retention.path ct-retention-snapshot.timer \
    ct-vuln-ext.path ct-vuln-ext.timer ct-intel-ctl.path \
    ct-compliance-report.path ct-compliance-auto.timer xdr-pcap-helper.path
  run systemctl enable xdr-gateway xdr-engine
  run systemctl restart xdr-gateway xdr-engine || warn "AiSOC gateway/engine did not start cleanly — journalctl -u xdr-gateway -u xdr-engine"
  # --- retention ISM policies (apply.py defines xdr-retention-*) ---
  run python3 /opt/retention/apply.py --apply \
    || warn "retention apply reported an issue — ISM policies may need a re-run once indices exist"
  # --- eve.json logrotate (Dec disk-full lesson) ---
  cat > /tmp/xdr-suricata-eve.logrotate <<'EOF'
/var/log/suricata/eve.json {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
    maxsize 500M
}
EOF
  run install -m 644 /tmp/xdr-suricata-eve.logrotate /etc/logrotate.d/xdr-suricata-eve
  # --- Arkime capture OFF by default, viewer on (Titan 2026-12-22) ---
  if systemctl cat arkimecapture >/dev/null 2>&1; then
    run systemctl disable --now arkimecapture || true
    ok "Arkime capture OFF (enable only from Automation after setting a PCAP retention cap)"
  fi
  if systemctl cat arkimeviewer >/dev/null 2>&1; then
    run systemctl enable --now arkimeviewer || warn "arkimeviewer did not start — journalctl -u arkimeviewer"
  fi
  log "new-system layer done. vuln-ext controls live ONLY in Automation (Titan 2026-12-22)."
  end_step
}

chk() { # chk LABEL cmd...
  local label=$1; shift
  if "$@" >/dev/null 2>&1; then echo "${C_G}  PASS${C_0} $label"
  else echo "${C_R}  FAIL${C_0} $label"; VERIFY_FAILS=$((VERIFY_FAILS+1)); fi
}
step_verify() {
  CURRENT_STEP=verify
  say "VERIFY — health checks (59 checks)"
  if [[ $DRY_RUN == 1 ]]; then log "[dry-run] verify probes skipped (stack not installed yet)"; return 0; fi
  local u
  for u in wazuh-indexer wazuh-manager wazuh-dashboard filebeat suricata zeek \
           velociraptor_server postgresql@16-main docker nginx \
           xdr-api xdr-bridge xdr-soc-worker xdr-gateway xdr-engine \
           arkimeviewer ct-forensics-bridge; do
    chk "service $u" systemctl is-active --quiet "$u"
  done
  chk "indexer https://127.0.0.1:9200 answers" bash -c "curl -sk https://127.0.0.1:9200 >/dev/null"
  chk "wazuh manager agent 000" bash -c "sudo /var/ossec/bin/agent_control -l | grep -q 'ID: 000'"
  chk "suricata eve.json fresh" bash -c "test -s /var/log/suricata/eve.json"
  chk "zeek dns.log exists" bash -c "test -f /opt/zeek/logs/current/dns.log"
  chk "shuffle frontend :3001" bash -c "curl -s http://127.0.0.1:3001 -o /dev/null"
  chk "iris :8443" bash -c "curl -sk https://127.0.0.1:8443/ -o /dev/null"
  chk "velociraptor :8889" bash -c "curl -sk https://127.0.0.1:8889/ -o /dev/null"
  chk "app healthz" bash -c "curl -s http://127.0.0.1:8090/healthz | grep -q ok"
  chk "bridge gate (anonymous → 401)" bash -c "test \$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8090/bridge/alerts) = 401"
  chk "docker stacks running" bash -c "docker service ls >/dev/null 2>&1 || docker ps >/dev/null"
  # --- Layers added since 2026-10-23 (guide §19-§22; read-only probes) ---
  if [[ $WITH_LAYERS == 1 ]]; then
  chk "soar: canonical CT-* workflows in Shuffle" bash -c 'TOK=$(sed -n "s/^SHUFFLE_API_TOKEN=//p" /etc/xdr.env 2>/dev/null); W=$(curl -s -m 10 -H "Authorization: Bearer $TOK" http://127.0.0.1:5001/api/v1/workflows); for n in CT-Common-Ingest CT-Common-EnrichIP CT-Common-CreateCase CT-Auth-BruteForce-Respond CT-Network-BlockIOC CT-Identity-Compromise-Respond CT-Endpoint-Malware-Respond CT-Emergency-Isolate CT-Auth-SuccessEscalation CT-Intel-ProactiveBlock; do case "$W" in *$n*) ;; *) exit 1;; esac; done'
  chk "soar: SIEM->SOAR hook blocks in ossec.conf (>=5)" bash -c "test \$(grep -c 'hooks/webhook_' /var/ossec/etc/ossec.conf) -ge 5"
  chk "soar: ct-* AR scripts on manager (>=10)" bash -c "test \$(ls /var/ossec/active-response/bin/ct-* 2>/dev/null | wc -l) -ge 10"
  chk "soar: ct-yara-scan0 registered (ar.conf) + custom rules/decoder in loaded location (fix #41)" bash -c "grep -q '^ct-yara-scan0' /var/ossec/etc/shared/ar.conf && grep -q 'id=\"100700\"' /var/ossec/etc/rules/ct_rules.xml && grep -q 'id=\"100100\"' /var/ossec/etc/rules/ct_rules.xml && grep -q 'name=\"ct-yara\"' /var/ossec/etc/decoders/ct_decoders.xml"
  chk "intel: pull/misp/expiry timers active" bash -c "systemctl is-active --quiet ct-intel-pull.timer && systemctl is-active --quiet ct-intel-misp-pull.timer && systemctl is-active --quiet ct-intel-expiry.timer"
  chk "misp: containers up (>=6)" bash -c "test \$(docker ps --format '{{.Names}}' | grep -c misp-docker) -ge 6"
  chk "intelowl: containers up (>=7)" bash -c "test \$(docker ps --format '{{.Names}}' | grep -c intelowl_) -ge 7"
  chk "arkime: opensearch container up" bash -c "docker ps --format '{{.Names}}' | grep -q arkime-opensearch"
  chk "views: /api/views/* gated (anonymous -> 401)" bash -c "test \$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8090/api/views/compliance) = 401"
  chk "views: vuln reader reads VD index (200)" bash -c 'VU=$(sed -n "s/^VULN_INDEXER_USER=//p" /etc/xdr.env 2>/dev/null); VP=$(sed -n "s/^VULN_INDEXER_PASS=//p" /etc/xdr.env 2>/dev/null); test $(curl -sk -m 10 -u "$VU:$VP" -o /dev/null -w "%{http_code}" "https://127.0.0.1:9200/wazuh-states-vulnerabilities-*/_count") = 200'
  chk "soar: webhook triggers on CT-* workflows (>=8)" bash -c 'TOK=$(sed -n "s/^SHUFFLE_API_TOKEN=//p" /etc/xdr.env 2>/dev/null); curl -s -m 10 -H "Authorization: Bearer $TOK" http://127.0.0.1:5001/api/v1/workflows | python3 -c "import sys, json; d = json.load(sys.stdin); ws = d if isinstance(d, list) else d.get(\"workflows\", []); n = sum(1 for w in ws if str(w.get(\"name\", \"\")).startswith(\"CT-\") for t in (w.get(\"triggers\") or []) if t.get(\"trigger_type\") == \"WEBHOOK\"); sys.exit(0 if n >= 8 else 1)"'
  chk "advanced: forensics bridge :8899 answers" bash -c "curl -s -m 5 http://127.0.0.1:8899/ -o /dev/null"
  chk "intel: ledger present" bash -c "test -f /opt/ct-intel/ledger.json"
  chk "misp: web :8444 answers" bash -c "curl -s -m 8 http://127.0.0.1:8444 -o /dev/null"
  chk "intelowl: web :8082 answers" bash -c "curl -s -m 8 http://127.0.0.1:8082 -o /dev/null"
  chk "arkime: viewer :8005 answers" bash -c "curl -s -m 8 http://127.0.0.1:8005 -o /dev/null"
  chk "views: vuln reader denied on alerts index (403)" bash -c 'VU=$(sed -n "s/^VULN_INDEXER_USER=//p" /etc/xdr.env 2>/dev/null); VP=$(sed -n "s/^VULN_INDEXER_PASS=//p" /etc/xdr.env 2>/dev/null); test $(curl -sk -m 10 -u "$VU:$VP" -o /dev/null -w "%{http_code}" "https://127.0.0.1:9200/wazuh-alerts-*/_count") = 403'
  fi
  # --- Current-system checks (2026-12-30) ---
  chk "9090 title Midnight Ops" bash -c "curl -s http://127.0.0.1:9090/ | grep -qi 'Midnight Ops'"
  chk "9090 bundle asset served" bash -c "B=\$(curl -s http://127.0.0.1:9090/ | grep -oE 'assets/index-[A-Za-z0-9_-]+\.js' | head -1); test -n \"\$B\" && curl -s -o /dev/null -w '%{http_code}' \"http://127.0.0.1:9090/\$B\" | grep -q 200"
  chk "9090 healthz" bash -c "curl -s http://127.0.0.1:9090/healthz | grep -q ok"
  chk "watchdog timer active" systemctl is-active --quiet xdr-watchdog.timer
  chk "watchdog 37 checks present" bash -c "grep -q 'indexer:json-ready' /opt/xdr-watchdog/xdr-watchdog.py && grep -q 'overview:latency' /opt/xdr-watchdog/xdr-watchdog.py"
  chk "last-good dir writable by xdr" bash -c "sudo -u xdr test -w /var/lib/xdr/lastgood"
  chk "health-gate + heap cap in xdr-api drop-in" bash -c "grep -q 'wait-indexer' /etc/systemd/system/xdr-api.service.d/permanent-fix.conf && grep -q 'max-old-space-size=3072' /etc/systemd/system/xdr-api.service.d/permanent-fix.conf"
  chk "arkime capture OFF by default" bash -c "! systemctl is-active --quiet arkimecapture"
  chk "TI unified route gated (401)" bash -c "test \$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9090/api/views/threat-intel) = 401"
  chk "deploy-command endpoint gated (401)" bash -c "test \$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:9090/api/agents/deploy-command) = 401"
  chk "vuln filter endpoint gated (401)" bash -c "test \$(curl -s -o /dev/null -w '%{http_code}' 'http://127.0.0.1:9090/api/views/vulnerabilities?severity=critical') = 401"
  chk "eve.json logrotate present" bash -c "grep -q 'maxsize 500M' /etc/logrotate.d/xdr-suricata-eve"
  chk "VT env slot present" bash -c "grep -q '^VIRUSTOTAL_API_KEY=' /etc/xdr.env"
  chk "retention ISM policies defined" bash -c "P=\$(sed -n 's/^INDEXER_ADMIN_PASS=//p' /opt/retention/retention.env); curl -sk -u \"retention_mgr:\$P\" https://127.0.0.1:9200/_plugins/_ism/policies/xdr-retention-alerts | grep -q xdr-retention-alerts"
  chk "agent groups present" bash -c "test -d /var/ossec/etc/shared/soar-endpoints && test -d /var/ossec/etc/shared/yara-dropwatch"
  if [[ $VERIFY_FAILS == 0 ]]; then ok "ALL CHECKS PASSED"
  else warn "$VERIFY_FAILS check(s) FAILED — see guide §18 troubleshooting"; fi
  return $VERIFY_FAILS
}

print_summary() {
  cat <<EOF

${C_G}==============================================================${C_0}
 CyberTitan XDR deployment summary
${C_G}==============================================================${C_0}
 Dashboard (9090)    http://$VM_IP:9090  (current console)
 Old dashboard       http://$VM_IP:8090  (optional bundle)
 SIEM (Wazuh UI)     https://$VM_IP:443
 Case Mgmt (IRIS)    https://$VM_IP:8443
 Forensics (Velo)    https://$VM_IP:8889
 SOAR (Shuffle UI)   https://$VM_IP:3443  (automation layer live — guide §19)
 Threat Intel (MISP) http://$VM_IP:8444
 File Analysis       http://$VM_IP:8082  (IntelOwl)
 Network Sessions    http://$VM_IP:8005  (Arkime viewer)
 Layers (one-shot)   sections 19-22 automated when WITH_LAYERS=1 (default);
                     agent-side extras staged in ~/docs/agents-extras/
 Agent ports         $VM_IP:1514 / :1515

 Credentials record  ~/docs/SECRETS_RESTRICTED.txt (chmod 600)
 Access file         ~/docs/ACCESS_ALL_TOOLS.md (chmod 600, per-tool URL + login)
 Secrets store       $SECRETS_FILE (chmod 600)
 Config              $CONFIG_FILE
 Deploy log          $LOG_FILE
 Resume state        $STATE_FILE
${C_G}==============================================================${C_0}
EOF
}

# ---------------------------------------------------------------------------
# Uninstall (guide §17) — data kept unless --purge
# ---------------------------------------------------------------------------
do_uninstall() {
  CURRENT_STEP=uninstall
  if [[ $ASSUME_YES == 0 && $DRY_RUN == 0 ]]; then
    read -rp "Remove the CyberTitan deployment from THIS machine? [y/N] " a
    [[ "$a" =~ ^[Yy]$ ]] || { echo "Aborted."; exit 0; }
  fi
  local home_dir; home_dir=$(getent passwd "${SUDO_USER:-root}" | cut -d: -f6); home_dir=${home_dir:-/root}
  run systemctl disable --now xdr-api xdr-bridge zeek suricata velociraptor_server || true
  run rm -f /etc/nginx/sites-enabled/xdr.conf /etc/nginx/sites-enabled/xdr-redesign-9090.conf /etc/nginx/sites-enabled/zz-xdr-domain.conf /etc/nginx/sites-enabled/zz-olddash.conf /etc/nginx/xdr-bridge-auth.inc
  run systemctl disable --now xdr-watchdog.timer ct-vuln-ext.timer ct-intel-ctl.path xdr-gateway xdr-engine xdr-soc-worker 2>/dev/null || true
  run nginx -t && run systemctl reload nginx || true
  run rm -f /etc/systemd/system/xdr-api.service /etc/systemd/system/xdr-bridge.service /etc/systemd/system/zeek.service
  run systemctl daemon-reload
  (cd "$home_dir/Shuffle" 2>/dev/null && run docker stack rm shuffle) || true
  (cd "$home_dir/iris-web" 2>/dev/null && run docker compose down) || true
  if [[ $PURGE == 1 ]]; then
    warn "--purge: deleting data (app DB, swarm/compose volumes, app dir)"
    run bash -c "sudo -u postgres psql -c 'DROP DATABASE IF EXISTS xdr;' -c 'DROP USER IF EXISTS xdr;'" || true
    (cd "$home_dir/iris-web" 2>/dev/null && run docker compose down -v) || true
    run rm -rf /opt/xdr "$STATE_DIR"
  fi
  run rm -f /var/ossec/etc/rules/zeek_rules.xml /var/ossec/etc/decoders/zeek_decoders.xml /var/ossec/etc/rules/ct_rules.xml /var/ossec/etc/decoders/ct_decoders.xml
  svc_active wazuh-manager && run systemctl restart wazuh-manager || true
  warn "OS packages (wazuh, suricata, zeek, velociraptor, docker, postgresql) were left installed — remove them manually per guide §17 if required."
  warn "Secrets/config kept in $CT_DIR for forensics; delete manually if this machine is being decommissioned."
  ok "uninstall complete"
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
main() {
  while [[ $# -gt 0 ]]; do
    case $1 in
      --dry-run) DRY_RUN=1 ;;
      --verify-only) VERIFY_ONLY=1 ;;
      --with-layers) WITH_LAYERS=1 ;;
      --without-layers) WITH_LAYERS=0 ;;
      --skip-layers) SKIP["layers-soar"]=1; SKIP["layers-advanced"]=1; SKIP["layers-misp"]=1; SKIP["layers-integrations"]=1; SKIP["layers-views"]=1; SKIP["new-system"]=1 ;;
      --uninstall) UNINSTALL=1 ;;
      --purge) PURGE=1 ;;
      --yes) ASSUME_YES=1 ;;
      --with-firewall) WITH_FIREWALL=1 ;;
      --config) CONFIG_FILE=$2; shift ;;
      --force-step) FORCE_STEP=$2; shift ;;
      --skip-*) SKIP[${1#--skip-}]=1 ;;
      -h|--help) awk 'NR<2{next} /^# =+$/{c++; if(c==2) exit} {print}' "$0"; exit 0 ;;
      *) die "unknown option: $1 (see --help)" ;;
    esac
    shift
  done
  touch "$STATE_FILE" "$LOG_FILE" 2>/dev/null || true
  log "=== deploy_cybertitan.sh run: args=[$*] dry_run=$DRY_RUN verify_only=$VERIFY_ONLY uninstall=$UNINSTALL"
  load_config
  if [[ $UNINSTALL == 1 ]]; then do_uninstall; exit 0; fi
  if [[ $VERIFY_ONLY == 1 ]]; then step_verify; exit $?; fi
  step_preflight
  step_os
  step_repos
  step_wazuh
  step_suricata
  step_zeek
  step_velociraptor
  step_shuffle
  step_iris
  step_app
  step_firewall
  if [[ $WITH_LAYERS == 1 ]]; then
    step_layers_soar
    step_layers_advanced
    step_layers_misp
    step_layers_integrations
    step_layers_views
    step_new_system
  else
    say "LAYERS — skipped (--without-layers): guide sections 19-22 stay manual"
  fi
  write_access_file   # re-render with the layer credentials included (FIX #43)
  step_verify || warn "deployment finished with verification failures — see above"
  print_summary
  ok "deployment run finished — re-running this script is safe (idempotent, resumable)"
}
main "$@"
