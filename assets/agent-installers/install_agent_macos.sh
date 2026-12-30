#!/usr/bin/env bash
# =============================================================================
# install_agent_macos.sh — CyberTitan agent installer for macOS  ⚠️ UNTESTED
#
# Installs BOTH endpoint clients for the CyberTitan server
# (main-server, 10.0.2.51):
#   * SIEM agent            Wazuh 4.14.5 (.pkg, Intel + Apple Silicon)
#   * Endpoint Forensics    Velociraptor 0.77.1 client (LaunchDaemon)
#
# Enrolment on this server is KEY-BASED with NO password.
# The Forensics client needs a client.config.yaml generated ON THE
# SERVER (guide §B.4) — pass it with --velo-config.
#
# NOTE: Full Disk Access for both binaries must be granted in
# System Settings → Privacy & Security (or via an MDM PPPC profile).
# A script cannot grant TCC permissions to itself; this script prints
# the exact step and warns loudly if skipped.
#
# Usage:
#   sudo ./install_agent_macos.sh [--manager 10.0.2.51] [--name HOST]
#        [--velo-config ./client.config.yaml] [--sha256 HEX]
#        [--skip-forensics] [--silent]
#        [--status | --upgrade | --uninstall | --dry-run]
#
# Log: /var/log/cybertitan-agent-install.log (secrets are never logged)
# =============================================================================
set -Eeuo pipefail

AGENT_VERSION="4.14.5"
VELO_VERSION="0.77.1"
MANAGER="10.0.2.51"
AGENT_NAME=""
VELO_CONFIG=""
EXPECTED_SHA256=""
SKIP_FORENSICS=0
DRY_RUN=0
SILENT=0
ACTION="install"
LOG_FILE="/var/log/cybertitan-agent-install.log"
WORKDIR="$(mktemp -d /tmp/cybertitan-agent.XXXXXX)"

log()  { echo "[$(date +%F\ %T)] $*" | tee -a "$LOG_FILE" 2>/dev/null || echo "$*"; }
ok()   { log "  ✓ $*"; }
warn() { log "  ! $*"; }
die()  { log "  ERROR: $*"; exit 1; }
run()  { if [[ $DRY_RUN == 1 ]]; then log "  [dry-run] $*"; else log "  \$ $*"; "$@"; fi; }
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT
trap 'die "failed at line $LINENO (step: ${STEP:-init})"' ERR
STEP="init"

while [[ $# -gt 0 ]]; do
  case $1 in
    --manager) MANAGER=$2; shift 2;;
    --name) AGENT_NAME=$2; shift 2;;
    --velo-config) VELO_CONFIG=$2; shift 2;;
    --sha256) EXPECTED_SHA256=$2; shift 2;;
    --skip-forensics) SKIP_FORENSICS=1; shift;;
    --silent) SILENT=1; shift;;
    --dry-run) DRY_RUN=1; shift;;
    --status) ACTION="status"; shift;;
    --upgrade) ACTION="upgrade"; shift;;
    --uninstall) ACTION="uninstall"; shift;;
    -h|--help) grep '^#' "$0" | head -30; exit 0;;
    *) die "unknown argument: $1 (see --help)";;
  esac
done
[[ -n "$AGENT_NAME" ]] || AGENT_NAME="$(hostname -s)"

detect_platform() {
  STEP="detect"
  case "$(uname -m)" in
    x86_64) PKG_ARCH=intel64; VELO_ARCH=darwin-amd64;;
    arm64)  PKG_ARCH=arm64;   VELO_ARCH=darwin-arm64;;
    *) die "unsupported architecture: $(uname -m)";;
  esac
  ok "platform: macOS $(sw_vers -productVersion), $(uname -m) → pkg=$PKG_ARCH"
}

tcp_ok() { nc -z -G 5 "$1" "$2" >/dev/null 2>&1; }

preflight() {
  STEP="preflight"
  [[ $EUID == 0 ]] || die "run with sudo"
  local free_mb; free_mb=$(df -m / | awk 'NR==2{print $4}')
  [[ ${free_mb:-0} -ge 500 ]] || die "less than 500 MB free ($free_mb MB)"
  tcp_ok "$MANAGER" 1514 || die "cannot reach $MANAGER:1514 (SIEM events)"
  tcp_ok "$MANAGER" 1515 || die "cannot reach $MANAGER:1515 (enrolment)"
  ok "manager reachable: 1514 + 1515"
  if [[ $SKIP_FORENSICS == 0 ]]; then
    tcp_ok "$MANAGER" 8000 || die "cannot reach $MANAGER:8000 (Forensics) — or use --skip-forensics"
    ok "forensics frontend reachable: 8000"
  fi
}

download() {
  if [[ $DRY_RUN == 1 ]]; then log "  [dry-run] download $1"; return 0; fi
  curl -fsSL --retry 3 -o "$2" "$1" || die "download failed: $1"
}

verify_sha256() {
  local sum; sum=$(shasum -a 256 "$1" | awk '{print $1}')
  if [[ -n "$EXPECTED_SHA256" ]]; then
    [[ $sum == "$EXPECTED_SHA256" ]] || die "SHA256 MISMATCH for $1 (got $sum)"
    ok "sha256 verified"
  else
    warn "no --sha256 given; package sha256 = $sum (logged — pin it next time)"
    log "  sha256($1) = $sum"
  fi
}

installed_agent_version() {
  pkgutil --pkg-info com.wazuh.pkg.wazuh-agent 2>/dev/null | awk '/^version:/{print $2}' | sed 's/-1$//' || true
}

install_siem() {
  STEP="siem-install"
  local cur; cur=$(installed_agent_version)
  if [[ -n "$cur" && $ACTION == "install" && $cur == "$AGENT_VERSION" ]]; then
    ok "SIEM agent $cur already installed — skipping (idempotent)"
  else
    local pkg="wazuh-agent-${AGENT_VERSION}-1.${PKG_ARCH}.pkg"
    download "https://packages.wazuh.com/4.x/macos/$pkg" "$WORKDIR/$pkg"
    verify_sha256 "$WORKDIR/$pkg"
    # The macOS installer reads deployment variables from /tmp/wazuh_envs.
    if [[ $DRY_RUN == 0 ]]; then
      printf 'WAZUH_MANAGER="%s"\nWAZUH_AGENT_NAME="%s"\n' "$MANAGER" "$AGENT_NAME" > /tmp/wazuh_envs
    else
      log "  [dry-run] write /tmp/wazuh_envs (manager + name)"
    fi
    run installer -pkg "$WORKDIR/$pkg" -target /
    ok "SIEM agent package installed (auto-enrolment via wazuh_envs)"
  fi
  run /Library/Ossec/bin/wazuh-control start || true
  warn "FULL DISK ACCESS: grant /Library/Ossec/bin/wazuh-agentd in System Settings → Privacy & Security → Full Disk Access (or MDM PPPC) — FIM is blind on protected paths without it"
}

install_forensics() {
  STEP="forensics-install"
  [[ $SKIP_FORENSICS == 1 ]] && { log "  forensics skipped (--skip-forensics)"; return 0; }
  [[ -n "$VELO_CONFIG" ]] || die "--velo-config is required (guide §B.4) or pass --skip-forensics"
  [[ -f "$VELO_CONFIG" ]] || die "velo config not found: $VELO_CONFIG"
  if grep -q "0\.0\.0\.0:8000" "$VELO_CONFIG"; then
    warn "config still points at 0.0.0.0:8000 — rewriting to https://$MANAGER:8000/"
    run sed -i '' "s|https://0.0.0.0:8000/|https://$MANAGER:8000/|" "$VELO_CONFIG"
  fi
  grep -q "$MANAGER:8000" "$VELO_CONFIG" || die "config does not point at $MANAGER:8000 — regenerate it (guide §B.4)"
  local bin="velociraptor-v${VELO_VERSION}-${VELO_ARCH}"
  download "https://github.com/Velocidex/velociraptor/releases/download/v${VELO_VERSION}/${bin}" "$WORKDIR/velociraptor"
  run install -m 0755 "$WORKDIR/velociraptor" /usr/local/bin/velociraptor
  # GitHub binaries arrive quarantined on macOS — clear it for OUR binary.
  run xattr -dr com.apple.quarantine /usr/local/bin/velociraptor || true
  run mkdir -p /etc/velociraptor
  run install -m 0600 "$VELO_CONFIG" /etc/velociraptor/client.config.yaml
  if [[ $DRY_RUN == 0 ]]; then
    cat > /Library/LaunchDaemons/com.velociraptor.client.plist <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.velociraptor.client</string>
  <key>ProgramArguments</key><array>
    <string>/usr/local/bin/velociraptor</string><string>client</string>
    <string>-c</string><string>/etc/velociraptor/client.config.yaml</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict></plist>
PLIST
  else
    log "  [dry-run] write /Library/LaunchDaemons/com.velociraptor.client.plist"
  fi
  run launchctl bootstrap system /Library/LaunchDaemons/com.velociraptor.client.plist || true
  run launchctl enable system/com.velociraptor.client || true
  ok "forensics client installed"
  warn "FULL DISK ACCESS: also grant /usr/local/bin/velociraptor in Privacy & Security (or MDM PPPC)"
}

health_check() {
  STEP="health"
  [[ $DRY_RUN == 1 ]] && { log "  [dry-run] health check skipped"; return 0; }
  local fail=0
  /Library/Ossec/bin/wazuh-control status 2>/dev/null | grep -q "is running" \
    && ok "SIEM agent daemons running" || { warn "SIEM agent not fully running"; fail=1; }
  if [[ $SKIP_FORENSICS == 0 ]]; then
    launchctl print system/com.velociraptor.client >/dev/null 2>&1 \
      && ok "forensics LaunchDaemon loaded" || { warn "forensics LaunchDaemon NOT loaded"; fail=1; }
  fi
  for _ in $(seq 1 12); do
    grep -q "Connected to the server" /Library/Ossec/logs/ossec.log 2>/dev/null && break
    sleep 5
  done
  grep -q "Connected to the server" /Library/Ossec/logs/ossec.log 2>/dev/null \
    && ok "SIEM agent connected to $MANAGER (log-verified)" \
    || { warn "no Connected line yet — see AGENT_TROUBLESHOOTING.md"; fail=1; }
  [[ $fail == 0 ]] || die "health check incomplete — see warnings above"
  ok "health check passed — confirm on the manager: agent_control -l shows $AGENT_NAME Active"
}

do_status() {
  detect_platform
  echo "SIEM agent: $(installed_agent_version || echo 'not installed')"
  /Library/Ossec/bin/wazuh-control status 2>/dev/null | head -3 || true
  echo "Forensics:  $(/usr/local/bin/velociraptor version 2>/dev/null | awk '/^version/{print $2}' || echo 'not installed')"
  launchctl print system/com.velociraptor.client >/dev/null 2>&1 && echo "Forensics LaunchDaemon: loaded" || echo "Forensics LaunchDaemon: not loaded"
}

do_uninstall() {
  STEP="uninstall"
  run /Library/Ossec/bin/wazuh-control stop || true
  if [[ -x /Library/Ossec/bin/uninstall.sh ]]; then run /Library/Ossec/bin/uninstall.sh || true; fi
  run rm -rf /Library/Ossec
  run launchctl bootout system/com.velociraptor.client || true
  run rm -f /Library/LaunchDaemons/com.velociraptor.client.plist /usr/local/bin/velociraptor
  run rm -rf /etc/velociraptor
  ok "uninstalled (manager-side agent entry can be removed with manage_agents -r)"
}

main() {
  log "=== CyberTitan macOS agent installer — action=$ACTION manager=$MANAGER name=$AGENT_NAME ==="
  warn "this platform path is UNTESTED against this server (Phase 3 checklist applies)"
  detect_platform
  case $ACTION in
    status) do_status; return 0;;
    uninstall) [[ $SILENT == 1 || $DRY_RUN == 1 ]] || { read -r -p "Uninstall BOTH agents? [y/N] " a; [[ $a == y || $a == Y ]] || exit 1; }
               do_uninstall; return 0;;
  esac
  preflight
  install_siem
  install_forensics
  health_check
  log "=== done ==="
}
main "$@"
