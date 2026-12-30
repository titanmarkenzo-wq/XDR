#!/usr/bin/env bash
# =============================================================================
# install_agent_linux.sh — CyberTitan agent installer for Linux
#
# Installs BOTH endpoint clients for the CyberTitan server
# (main-server, 10.0.2.51):
#   * SIEM agent            Wazuh 4.14.5   (manager 4.14.5 — never newer)
#   * Endpoint Forensics    Velociraptor 0.77.1 client
#
# Enrolment on this server is KEY-BASED with NO password (authd
# use_password=no). --password exists only for future-proofing.
#
# The Forensics client needs a client.config.yaml generated ON THE
# SERVER (guide §B.4) — pass it with --velo-config. The script refuses
# a config that still points at 0.0.0.0 unless it can rewrite it to
# the real server URL (it does, with a warning).
#
# Usage:
#   sudo ./install_agent_linux.sh [--manager 10.0.2.51] [--name HOST]
#        [--group default] [--velo-config ./client.config.yaml]
#        [--sha256 HEX] [--skip-forensics] [--silent]
#        [--status | --upgrade | --uninstall | --dry-run]
#
# Log: /var/log/cybertitan-agent-install.log (secrets are never logged)
# =============================================================================
set -Eeuo pipefail

AGENT_VERSION="4.14.5"
VELO_VERSION="0.77.1"
MANAGER="10.0.2.51"
AGENT_NAME=""
GROUP="default"
ENROLL_PASSWORD=""
VELO_CONFIG=""
EXPECTED_SHA256=""
SKIP_FORENSICS=0
DRY_RUN=0
SILENT=0
ACTION="install"
LOG_FILE="/var/log/cybertitan-agent-install.log"
WORKDIR="$(mktemp -d /tmp/cybertitan-agent.XXXXXX)"

# ---------------------------------------------------------------- output
c_ok=$'\033[32m'; c_warn=$'\033[33m'; c_err=$'\033[31m'; c_off=$'\033[0m'
log()  { echo "[$(date +%F\ %T)] $*" | tee -a "$LOG_FILE" 2>/dev/null || echo "$*"; }
ok()   { log "  ${c_ok}✓${c_off} $*"; }
warn() { log "  ${c_warn}!${c_off} $*"; }
die()  { log "  ${c_err}ERROR:${c_off} $*"; exit 1; }
run()  { if [[ $DRY_RUN == 1 ]]; then log "  [dry-run] $*"; else log "  \$ $*"; "$@"; fi; }
cleanup() { rm -rf "$WORKDIR"; }
trap cleanup EXIT
trap 'die "failed at line $LINENO (step: ${STEP:-init})"' ERR
STEP="init"

usage() { sed -n '2,30p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

# ---------------------------------------------------------------- args
while [[ $# -gt 0 ]]; do
  case $1 in
    --manager) MANAGER=$2; shift 2;;
    --name) AGENT_NAME=$2; shift 2;;
    --group) GROUP=$2; shift 2;;
    --password) ENROLL_PASSWORD=$2; shift 2;;
    --velo-config) VELO_CONFIG=$2; shift 2;;
    --sha256) EXPECTED_SHA256=$2; shift 2;;
    --skip-forensics) SKIP_FORENSICS=1; shift;;
    --silent) SILENT=1; shift;;
    --dry-run) DRY_RUN=1; shift;;
    --status) ACTION="status"; shift;;
    --upgrade) ACTION="upgrade"; shift;;
    --uninstall) ACTION="uninstall"; shift;;
    -h|--help) usage;;
    *) die "unknown argument: $1 (see --help)";;
  esac
done
[[ -n "$AGENT_NAME" ]] || AGENT_NAME="$(hostname)"

# ---------------------------------------------------------------- detect
detect_platform() {
  STEP="detect"
  ARCH="$(uname -m)"
  case $ARCH in
    x86_64)  DEB_ARCH=amd64;  RPM_ARCH=x86_64;  VELO_ARCH=linux-amd64;;
    aarch64) DEB_ARCH=arm64;  RPM_ARCH=aarch64; VELO_ARCH=linux-arm64;;
    *) die "unsupported architecture: $ARCH";;
  esac
  # shellcheck disable=SC1091
  . /etc/os-release
  case " $ID $ID_LIKE " in
    *" debian "*|*" ubuntu "*) FAMILY=deb;;
    *" rhel "*|*" fedora "*|*" centos "*) FAMILY=rpm;;
    *) die "unsupported distro: $ID (use the guide's tarball fallback)";;
  esac
  ok "platform: $ID $VERSION_ID, $ARCH → family=$FAMILY"
}

installed_agent_version() {
  if [[ $FAMILY == deb ]]; then
    dpkg-query -W -f='${Version}' wazuh-agent 2>/dev/null | sed 's/-1$//' || true
  else
    rpm -q --qf '%{VERSION}' wazuh-agent 2>/dev/null || true
  fi
}

tcp_ok() { (exec 3<>"/dev/tcp/$1/$2") 2>/dev/null && exec 3>&- 3<&-; }

# ---------------------------------------------------------------- steps
preflight() {
  STEP="preflight"
  [[ $EUID == 0 ]] || die "run as root (sudo)"
  local free_mb; free_mb=$(df -m / | awk 'NR==2{print $4}')
  [[ ${free_mb:-0} -ge 500 ]] || die "less than 500 MB free on / ($free_mb MB)"
  ok "root + disk ($free_mb MB free)"
  tcp_ok "$MANAGER" 1514 || die "cannot reach $MANAGER:1514 (SIEM events) — fix network/firewall first"
  tcp_ok "$MANAGER" 1515 || die "cannot reach $MANAGER:1515 (enrolment) — fix network/firewall first"
  ok "manager reachable: 1514 + 1515"
  if [[ $SKIP_FORENSICS == 0 ]]; then
    tcp_ok "$MANAGER" 8000 || die "cannot reach $MANAGER:8000 (Forensics) — or rerun with --skip-forensics"
    ok "forensics frontend reachable: 8000"
  fi
  # clock sanity (TLS enrolment dies on skew)
  if command -v timedatectl >/dev/null && [[ $(timedatectl show -p NTPSynchronized --value 2>/dev/null) == "yes" ]]; then
    ok "clock NTP-synchronised"
  else
    warn "NTP sync not confirmed — enrolment TLS is clock-sensitive; sync the clock if enrolment fails"
  fi
}

download() { # download URL DEST
  if [[ $DRY_RUN == 1 ]]; then log "  [dry-run] download $1"; return 0; fi
  # --http1.1 is REQUIRED (field fix, Titan 2026-10-27): with default
  # protocol negotiation, curl stalls against GitHub release downloads
  # (the Velociraptor binary below) on some networks and never
  # completes; forcing HTTP/1.1 downloads cleanly. Applies to every
  # download through this helper, which is safe — HTTP/1.1 works
  # everywhere HTTPS does.
  curl --http1.1 -fsSL --retry 3 -o "$2" "$1" || die "download failed: $1"
}

verify_sha256() { # verify_sha256 FILE
  local sum; sum=$(sha256sum "$1" | awk '{print $1}')
  if [[ -n "$EXPECTED_SHA256" ]]; then
    [[ $sum == "$EXPECTED_SHA256" ]] || die "SHA256 MISMATCH for $1 (got $sum)"
    ok "sha256 verified"
  else
    warn "no --sha256 given; package sha256 = $sum (recorded in the log — pin it next time)"
    log "  sha256($1) = $sum"
  fi
}

install_siem() {
  STEP="siem-install"
  local cur; cur=$(installed_agent_version)
  if [[ -n "$cur" && $ACTION == "install" ]]; then
    if [[ $cur == "$AGENT_VERSION" ]]; then
      ok "SIEM agent $cur already installed — skipping package step (idempotent)"
    else
      warn "SIEM agent $cur installed (target $AGENT_VERSION) — rerun with --upgrade to replace"
    fi
  else
    local pkg url
    if [[ $FAMILY == deb ]]; then
      pkg="wazuh-agent_${AGENT_VERSION}-1_${DEB_ARCH}.deb"
      url="https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/$pkg"
    else
      pkg="wazuh-agent-${AGENT_VERSION}-1.${RPM_ARCH}.rpm"
      url="https://packages.wazuh.com/4.x/yum/$pkg"
    fi
    download "$url" "$WORKDIR/$pkg"
    verify_sha256 "$WORKDIR/$pkg"
    if [[ $FAMILY == deb ]]; then
      run env WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" \
             WAZUH_AGENT_GROUP="$GROUP" dpkg -i "$WORKDIR/$pkg"
    else
      run env WAZUH_MANAGER="$MANAGER" WAZUH_AGENT_NAME="$AGENT_NAME" \
             WAZUH_AGENT_GROUP="$GROUP" rpm -ihv "$WORKDIR/$pkg"
    fi
    ok "SIEM agent package installed (enrolment variables applied)"
  fi
  # If the package was pre-installed without enrolment vars, enrol manually.
  if [[ $DRY_RUN == 0 && -x /var/ossec/bin/agent-auth && ! -s /var/ossec/etc/client.keys ]]; then
    STEP="siem-enrol"
    log "  no client key yet — enrolling via agent-auth"
    if [[ -n "$ENROLL_PASSWORD" ]]; then
      /var/ossec/bin/agent-auth -m "$MANAGER" -p 1515 -A "$AGENT_NAME" -P "$ENROLL_PASSWORD" >/dev/null \
        || die "agent-auth failed (see /var/ossec/logs/ossec.log)"
    else
      /var/ossec/bin/agent-auth -m "$MANAGER" -p 1515 -A "$AGENT_NAME" >/dev/null \
        || die "agent-auth failed (see /var/ossec/logs/ossec.log)"
    fi
    ok "enrolled (key issued by manager)"
  fi
  run systemctl enable --now wazuh-agent
}

install_forensics() {
  STEP="forensics-install"
  [[ $SKIP_FORENSICS == 1 ]] && { log "  forensics skipped (--skip-forensics)"; return 0; }
  [[ -n "$VELO_CONFIG" ]] || die "--velo-config is required (generate it on the server — guide §B.4) or pass --skip-forensics"
  [[ -f "$VELO_CONFIG" ]] || die "velo config not found: $VELO_CONFIG"
  # The 0.0.0.0 trap: rewrite the baked-in placeholder URL to the real server.
  if grep -q "0\.0\.0\.0:8000" "$VELO_CONFIG"; then
    warn "config still points at 0.0.0.0:8000 — rewriting to https://$MANAGER:8000/"
    run sed -i "s|https://0.0.0.0:8000/|https://$MANAGER:8000/|" "$VELO_CONFIG"
  fi
  grep -q "$MANAGER:8000" "$VELO_CONFIG" || die "config does not point at $MANAGER:8000 — regenerate it (guide §B.4)"
  local bin="velociraptor-v${VELO_VERSION}-${VELO_ARCH}"
  download "https://github.com/Velocidex/velociraptor/releases/download/v${VELO_VERSION}/${bin}" "$WORKDIR/velociraptor"
  run install -m 0755 "$WORKDIR/velociraptor" /usr/local/bin/velociraptor
  run mkdir -p /etc/velociraptor
  run install -m 0600 "$VELO_CONFIG" /etc/velociraptor/client.config.yaml
  if [[ $DRY_RUN == 0 ]]; then
    cat > /etc/systemd/system/velociraptor-client.service <<'UNIT'
[Unit]
Description=Velociraptor Client (Endpoint Forensics)
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/velociraptor client -c /etc/velociraptor/client.config.yaml
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
  else
    log "  [dry-run] write /etc/systemd/system/velociraptor-client.service"
  fi
  run systemctl daemon-reload
  run systemctl enable --now velociraptor-client
  ok "forensics client installed"
}

health_check() {
  STEP="health"
  [[ $DRY_RUN == 1 ]] && { log "  [dry-run] health check skipped"; return 0; }
  local fail=0
  systemctl is-active --quiet wazuh-agent && ok "service wazuh-agent: active" || { warn "service wazuh-agent NOT active"; fail=1; }
  if [[ $SKIP_FORENSICS == 0 ]]; then
    systemctl is-active --quiet velociraptor-client && ok "service velociraptor-client: active" || { warn "service velociraptor-client NOT active"; fail=1; }
  fi
  for _ in $(seq 1 12); do
    grep -q "Connected to the server" /var/ossec/logs/ossec.log 2>/dev/null && break
    sleep 5
  done
  if grep -q "Connected to the server" /var/ossec/logs/ossec.log 2>/dev/null; then
    ok "SIEM agent connected to $MANAGER (log-verified)"
  else
    warn "no 'Connected to the server' line yet — check /var/ossec/logs/ossec.log and agent_control on the manager in a minute"
    fail=1
  fi
  [[ $fail == 0 ]] || die "health check incomplete — see warnings above and AGENT_TROUBLESHOOTING.md"
  ok "health check passed — confirm on the manager: agent_control -l shows $AGENT_NAME Active"
}

do_status() {
  detect_platform
  echo "SIEM agent:      $(installed_agent_version || echo 'not installed')  service=$(systemctl is-active wazuh-agent 2>/dev/null || echo inactive)"
  echo "Forensics:       $(/usr/local/bin/velociraptor version 2>/dev/null | awk '/^version/{print $2}' || echo 'not installed')  service=$(systemctl is-active velociraptor-client 2>/dev/null || echo inactive)"
  grep -q "Connected to the server" /var/ossec/logs/ossec.log 2>/dev/null && echo "SIEM connection: log shows Connected" || echo "SIEM connection: no Connected line in log"
}

do_uninstall() {
  STEP="uninstall"
  run systemctl disable --now wazuh-agent || true
  if [[ $FAMILY == deb ]]; then run apt remove --purge -y wazuh-agent || true
  else run yum remove -y wazuh-agent || true; fi
  run rm -rf /var/ossec
  run systemctl disable --now velociraptor-client || true
  run rm -f /etc/systemd/system/velociraptor-client.service /usr/local/bin/velociraptor
  run rm -rf /etc/velociraptor
  run systemctl daemon-reload
  ok "uninstalled (manager-side agent entry can be removed with manage_agents -r)"
}

main() {
  log "=== CyberTitan Linux agent installer — action=$ACTION manager=$MANAGER name=$AGENT_NAME ==="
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
