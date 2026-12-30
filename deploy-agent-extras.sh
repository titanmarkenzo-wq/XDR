#!/usr/bin/env bash
# =============================================================================
# CyberTitan — deploy-agent-extras.sh
#
# One-command install of the AGENT-SIDE extras for an enrolled Wazuh agent:
#   1. ct-* active-response scripts   (package assets/ct-scripts, T-17 stdin)
#   2. YARA scanner                    (ct-yara-scan + ct-yara-scan0, rules,
#                                       python3-yara engine, ct-yara.conf)
#   3. ClamAV                          (clamscan/clamd + signature DBs +
#                                       ct-misp.hdb built from manager MISP)
# …finished by an agent restart (execd command table) and a built-in
# agent-side verification whose result is the script's exit code.
#
# The agent-deploy flow itself installs only the Wazuh agent; this script is
# the documented second step (DEPLOYMENT_GUIDE, agents section). Everything
# is ferried from THIS host (run it on the manager): the agent needs NO
# internet. OS packages and signature DBs are prepared once into a local
# cache (CT_EXTRAS_CACHE) from the Debian/Kali pools + the ClamAV CDN —
# that download happens on the manager side only.
#
# Usage:
#   deploy-agent-extras.sh [--verify-only] <agent-ip> [ssh-user]
#
# Environment:
#   SSHPASS          if set, ssh/scp use sshpass -e and the same password is
#                    fed to sudo -S on the agent (key-based ssh works too:
#                    then sudo must be passwordless or pre-primed)
#   CT_EXTRAS_CACHE  payload cache dir      (default: ~/ct-extras-cache)
#   CT_YARA_CORPUS   manager dir holding the curated Yara-Rules tree
#                    (default: ~/yara-rules2 if present). Without a corpus,
#                    the agent gets the packaged baseline: the CyberTitan
#                    custom rule + the standard EICAR test rule.
#   CT_DB_DOWNLOAD_MAXTIME
#                    per-file cap (seconds) for the in-script ClamAV DB
#                    download when the cache is cold (default 1200). On a
#                    constrained link, pre-warm $CT_EXTRAS_CACHE/clamav-db
#                    out of band and set this low — cached DBs always win.
#   MISP_URL         default http://127.0.0.1:8444
#   MISP_KEY_FILE    default /opt/ct-intel/misp.key (read via sudo, the
#                    value is never printed)
#
# Exit code: 0 = every component PASS, 1 = at least one FAIL.
# Idempotent: re-runs change nothing that is already correct.
# =============================================================================
set -uo pipefail

# --------------------------------------------------------------------------
# Args / config
# --------------------------------------------------------------------------
VERIFY_ONLY=0
if [ "${1:-}" = "--verify-only" ]; then VERIFY_ONLY=1; shift; fi
AGENT_IP="${1:-}"
SSH_USER="${2:-}"
if [ -z "$AGENT_IP" ]; then
  echo "usage: $0 [--verify-only] <agent-ip> [ssh-user]" >&2; exit 2
fi
[ -n "$SSH_USER" ] || SSH_USER="$(id -un 2>/dev/null || echo root)"
# Common lab default: a Kali agent's ssh user is "kali".
case "$AGENT_IP" in *kali*) [ -n "${2:-}" ] || SSH_USER="kali" ;; esac

PKG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ASSETS="$PKG_DIR/assets"
CACHE="${CT_EXTRAS_CACHE:-$HOME/ct-extras-cache}"
DEB_CACHE="$CACHE/debs"
DB_CACHE="$CACHE/clamav-db"
YARA_CACHE="$CACHE/yara"
AR_BIN="/var/ossec/active-response/bin"
EICAR_STR='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
EICAR_FILE="/tmp/ct-eicar.txt"
MARKER_STR='CT-INT2-YARA-TEST-MARKER-7f3a'
MARKER_FILE="/tmp/ct-yara-marker.txt"

PASS_COUNT=0; FAIL_COUNT=0; CHANGED=0
declare -a SUMMARY_LINES=()
note()  { echo "  · $*"; }
ok()    { PASS_COUNT=$((PASS_COUNT+1)); SUMMARY_LINES+=("PASS  $1"); echo "  ✓ $1"; }
bad()   { FAIL_COUNT=$((FAIL_COUNT+1)); SUMMARY_LINES+=("FAIL  $1"); echo "  ✗ $1" >&2; }
skip()  { SUMMARY_LINES+=("SKIP  $1"); echo "  – SKIP: $1"; }
step()  { echo; echo "== $* =="; }

# --------------------------------------------------------------------------
# ssh / scp / sudo plumbing
# --------------------------------------------------------------------------
SSH_OPTS=(-o StrictHostKeyChecking=accept-new -o ConnectTimeout=15 -o BatchMode=no)
if [ -n "${SSHPASS:-}" ] && command -v sshpass >/dev/null 2>&1; then
  XSSH() { sshpass -e ssh "${SSH_OPTS[@]}" "$SSH_USER@$AGENT_IP" "$@"; }
  XSCP() { sshpass -e scp "${SSH_OPTS[@]}" "$@"; }
else
  XSSH() { ssh "${SSH_OPTS[@]}" "$SSH_USER@$AGENT_IP" "$@"; }
  XSCP() { scp "${SSH_OPTS[@]}" "$@"; }
fi
# Run a command on the agent with sudo. The sudo password is streamed over
# the (encrypted) ssh stdin when SSHPASS is set; otherwise sudo -n.
agent_sudo() {
  if [ -n "${SSHPASS:-}" ]; then
    printf '%s\n' "$SSHPASS" | XSSH "sudo -S -p '' $*" 2>/dev/null
  else
    XSSH "sudo -n $*" 2>/dev/null
  fi
}
agent_sh() { XSSH "$@" 2>/dev/null; }
msudo() { if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@" 2>/dev/null; fi; }

sha() { sha256sum "$1" 2>/dev/null | awk '{print $1}'; }

# --------------------------------------------------------------------------
# Manager-side payload cache preparation (manager internet only)
# --------------------------------------------------------------------------
pool_pick() { # $1 listing-url, $2 grep-regex -> newest filename (or empty)
  curl -fsSL --max-time 90 "$1" 2>/dev/null \
    | grep -oE 'href="[^"]+"' | sed 's/href="//; s/"$//' \
    | grep -E "$2" | sort -V | tail -1
}
pool_get() { # $1 base-url, $2 encoded filename, $3 destdir
  local dest="$3/${2//\%2B/+}" tmp="$3/.part-${2//\%2B/+}" try
  # A cached file is trusted only if it is a structurally valid .deb —
  # an interrupted earlier download must never poison the cache.
  if [ -s "$dest" ] && dpkg-deb --info "$dest" >/dev/null 2>&1; then return 0; fi
  rm -f "$dest"
  for try in 1 2 3; do
    # -L is essential: the Kali pool 302-redirects file downloads to a
    # mirror; without it curl "succeeds" with the empty redirect body.
    if curl -fsSL --max-time 900 -o "$tmp" "$1$2" 2>/dev/null \
       && [ -s "$tmp" ] && dpkg-deb --info "$tmp" >/dev/null 2>&1; then
      mv "$tmp" "$dest"; return 0
    fi
    sleep 3
  done
  rm -f "$tmp"
  echo "  · WARNING: could not download a valid $dest" >&2
  return 1
}
valid_debs() { # $1 dir -> echoes the structurally valid .deb paths, one per line
  local d f
  for f in "$1"/*.deb; do
    [ -e "$f" ] || continue
    dpkg-deb --info "$f" >/dev/null 2>&1 && echo "$f"
  done
}
prepare_debs() { # $1 = agent OS id
  mkdir -p "$DEB_CACHE" "$YARA_CACHE"
  local osid="$1"
  if [ "$osid" = "kali" ]; then
    local KC="https://http.kali.org/kali/pool/main/c/clamav/"
    local KM="https://http.kali.org/kali/pool/main/libm/libmspack/"
    local KX="https://http.kali.org/kali/pool/main/libx/libxml2/"
    local KY="https://http.kali.org/kali/pool/main/y/yara/"
    local KYP="https://http.kali.org/kali/pool/main/y/yara-python/"
    local f
    for pat in 'clamav-base_[^"]*_all\.deb' 'libclamav12_[^"]*_amd64\.deb' \
               'clamav_[^"]*_amd64\.deb' 'clamav-daemon_[^"]*_amd64\.deb' \
               'clamav-freshclam_[^"]*_amd64\.deb' 'clamdscan_[^"]*_amd64\.deb'; do
      f="$(pool_pick "$KC" "$pat")"; [ -n "$f" ] && pool_get "$KC" "$f" "$DEB_CACHE"
    done
    f="$(pool_pick "$KM" 'libmspack0t64_[^"]*_amd64\.deb')"; [ -n "$f" ] && pool_get "$KM" "$f" "$DEB_CACHE"
    # libclamav12 (Kali trixie-era) links libxml2.so.16 — the libxml2-16 pkg.
    f="$(pool_pick "$KX" 'libxml2-16_[^"]*_amd64\.deb')"; [ -n "$f" ] && pool_get "$KX" "$f" "$DEB_CACHE"
    f="$(pool_pick "$KYP" 'python3-yara_[^"]*_amd64\.deb')"; [ -n "$f" ] && pool_get "$KYP" "$f" "$YARA_CACHE"
    f="$(pool_pick "$KY" 'libyara10_[^"]*_amd64\.deb')";  [ -n "$f" ] && pool_get "$KY" "$f" "$YARA_CACHE"
    f="$(pool_pick "$KY" 'yara_[^"]*_amd64\.deb')";      [ -n "$f" ] && pool_get "$KY" "$f" "$YARA_CACHE"
  else
    # Debian bookworm set (the reference-proven route for Debian agents).
    local DC="https://deb.debian.org/debian/pool/main/c/clamav/"
    local DM="https://deb.debian.org/debian/pool/main/libm/libmspack/"
    local DY="https://deb.debian.org/debian/pool/main/y/yara/"
    local f
    for pat in 'clamav-base_[^"]*deb12[^"]*_all\.deb' 'libclamav12_[^"]*deb12[^"]*_amd64\.deb' \
               'clamav_[^"]*deb12[^"]*_amd64\.deb' 'clamav-daemon_[^"]*deb12[^"]*_amd64\.deb' \
               'clamav-freshclam_[^"]*deb12[^"]*_amd64\.deb' 'clamdscan_[^"]*deb12[^"]*_amd64\.deb'; do
      f="$(pool_pick "$DC" "$pat")"; [ -n "$f" ] && pool_get "$DC" "$f" "$DEB_CACHE"
    done
    f="$(pool_pick "$DM" 'libmspack0_0\.10[^"]*_amd64\.deb')"; [ -n "$f" ] && pool_get "$DM" "$f" "$DEB_CACHE"
    f="$(pool_pick "$DY" 'python3-yara_[^"]*_amd64\.deb')"; [ -n "$f" ] && pool_get "$DY" "$f" "$YARA_CACHE"
    f="$(pool_pick "$DY" 'libyara[0-9]+_[^"]*_amd64\.deb')"; [ -n "$f" ] && pool_get "$DY" "$f" "$YARA_CACHE"
  fi
}
cvd_ok() { # $1 file -> true only if the CVD is complete (header MD5 verifies)
  [ -s "$1" ] || return 1
  python3 - "$1" <<'PYEOF'
import hashlib, sys
try:
    with open(sys.argv[1], "rb") as fh:
        head = fh.read(512)
        if not head.startswith(b"ClamAV-VDB:"):
            sys.exit(1)
        want = head.split(b":")[5].decode().strip()
        h = hashlib.md5()
        while True:
            chunk = fh.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    sys.exit(0 if h.hexdigest() == want else 1)
except Exception:
    sys.exit(1)
PYEOF
}
prepare_dbs() {
  mkdir -p "$DB_CACHE"
  cvd_ok "$DB_CACHE/main.cvd" && return 0
  note "no complete main.cvd in cache — downloading signature DBs on the manager (ClamAV CDN)…"
  rm -f "$DB_CACHE/main.cvd"   # an invalid main.cvd here is a partial download
  local UA="ClamAV/1.4.3 (OS: linux-gnu, ARCH: x86_64, CPU: x86_64)" f
  local maxt="${CT_DB_DOWNLOAD_MAXTIME:-1200}"
  for f in main.cvd daily.cvd bytecode.cvd; do
    curl -sL -A "$UA" -C - --retry 5 --retry-all-errors --max-time "$maxt" \
      -o "$DB_CACHE/$f" "https://database.clamav.net/$f" 2>/dev/null
  done
  cvd_ok "$DB_CACHE/main.cvd" || note "signature DB download incomplete — minimal-DB mode"
}

# ==========================================================================
# PREFLIGHT
# ==========================================================================
step "Preflight — agent $AGENT_IP (user $SSH_USER)"
[ -d "$ASSETS/ct-scripts" ] || { echo "FATAL: package assets not found next to $0" >&2; exit 2; }

if ! agent_sh 'true'; then echo "FATAL: ssh to $SSH_USER@$AGENT_IP failed" >&2; exit 2; fi
if ! agent_sudo 'true'; then
  echo "FATAL: sudo on the agent failed (set SSHPASS or arrange passwordless sudo)" >&2; exit 2
fi
AGENT_HOSTNAME="$(agent_sh 'hostname' | tr -d '\r')"
AGENT_OS_ID="$(agent_sh '. /etc/os-release; echo $ID' | tr -d '\r')"
AGENT_OS_PRETTY="$(agent_sh '. /etc/os-release; echo $PRETTY_NAME' | tr -d '\r')"
AGENT_HOME="$(agent_sh 'echo $HOME' | tr -d '\r')"
note "agent: $AGENT_HOSTNAME · $AGENT_OS_PRETTY · home $AGENT_HOME"
if [ -z "$AGENT_HOSTNAME" ]; then echo "FATAL: could not identify the agent" >&2; exit 2; fi

# Manager-side registration state (check-only — never duplicated here).
step "Manager-side AR registration (check only)"
if [ -r /var/ossec/etc/shared/ar.conf ] || msudo test -r /var/ossec/etc/shared/ar.conf; then
  MISS=0
  while IFS= read -r line; do
    tok="${line%% *}"
    msudo grep -q "^$tok" /var/ossec/etc/shared/ar.conf || { note "ar.conf missing: $tok"; MISS=1; }
  done < "$ASSETS/ossec/ar.conf.lines"
  [ "$MISS" = 0 ] && ok "manager ar.conf carries every packaged command token" \
                  || bad "manager ar.conf is missing command tokens (fixed by the manager deploy, not here)"
else
  skip "manager ar.conf not readable from this host (not run on the manager?)"
fi

install_file_agent() { # $1 local file, $2 remote abs path, $3 mode, $4 owner
  local local_f="$1" remote="$2" mode="$3" owner="$4"
  local want have tmp="/tmp/ct-extras-$(basename "$remote").$$"
  want="$(sha "$local_f")"
  have="$(agent_sudo "sha256sum $remote 2>/dev/null | awk '{print \$1}'" | tr -d '\r')"
  if [ "$have" = "$want" ]; then return 1; fi   # already correct → no change
  XSCP "$local_f" "$SSH_USER@$AGENT_IP:$tmp" >/dev/null 2>&1 || return 2
  agent_sudo "install -o ${owner%%:*} -g ${owner##*:} -m $mode $tmp $remote && rm -f $tmp" >/dev/null
  have="$(agent_sudo "sha256sum $remote 2>/dev/null | awk '{print \$1}'" | tr -d '\r')"
  [ "$have" = "$want" ] && return 0 || return 2
}

# ==========================================================================
# COMPONENT 1 — ct-* active-response scripts
# ==========================================================================
step "Component 1/3 — ct-* response scripts"
ct_verify() {
  local f name allok=1
  for f in "$ASSETS"/ct-scripts/ct-*; do
    name="$(basename "$f")"
    local have; have="$(agent_sudo "sha256sum $AR_BIN/$name 2>/dev/null | awk '{print \$1}'" | tr -d '\r')"
    if [ "$have" != "$(sha "$f")" ]; then note "ct mismatch/missing: $name"; allok=0; fi
  done
  [ "$allok" = 1 ]
}
if [ "$VERIFY_ONLY" = 0 ]; then
  n=0
  for f in "$ASSETS"/ct-scripts/ct-*; do
    name="$(basename "$f")"
    install_file_agent "$f" "$AR_BIN/$name" 0750 root:wazuh
    case $? in 0) n=$((n+1)); CHANGED=1 ;; 2) note "ct install FAILED: $name" ;; esac
  done
  [ "$n" -gt 0 ] && note "ct-* updated: $n file(s)"
fi
if ct_verify; then ok "ct-*: all 10 scripts on the agent are hash-identical to the package assets"
else bad "ct-*: agent scripts differ from the package assets"; fi

# ==========================================================================
# COMPONENT 2 — YARA scanner
# ==========================================================================
step "Component 2/3 — YARA scanner"
RULES_DIR="$AGENT_HOME/yara-rules"
AGENT_INDEX="$RULES_DIR/index.yar"

yara_engine_ok() { agent_sh 'python3 -c "import yara" 2>/dev/null'; }

if [ "$VERIFY_ONLY" = 0 ]; then
  if ! yara_engine_ok; then
    prepare_debs "$AGENT_OS_ID"
    mapfile -t YDEBS < <(valid_debs "$YARA_CACHE")
    if [ "${#YDEBS[@]}" -gt 0 ]; then
      note "installing python3-yara engine from cache: ${#YDEBS[@]} package(s)"
      agent_sh 'mkdir -p /tmp/ct-extras-yara'
      XSCP "${YDEBS[@]}" "$SSH_USER@$AGENT_IP:/tmp/ct-extras-yara/" >/dev/null 2>&1
      OUT="$(agent_sudo 'dpkg -i /tmp/ct-extras-yara/*.deb 2>&1 | tail -20')"
      echo "$OUT" | sed 's/^/    dpkg: /'
      agent_sudo 'dpkg --configure -a >/dev/null 2>&1'
    else
      note "no valid python3-yara .deb could be prepared in $YARA_CACHE"
    fi
  fi
  # Scanner pair → AR bin.
  for pair in ct-yara-scan ct-yara-scan0; do
    install_file_agent "$ASSETS/yara/$pair" "$AR_BIN/$pair" 0750 root:wazuh
    case $? in 0) CHANGED=1 ;; 2) note "yara scanner install FAILED: $pair" ;; esac
  done
  # Rules tree on the agent.
  agent_sh "mkdir -p $RULES_DIR/custom"
  XSCP "$ASSETS/yara/custom/cybertitan_test.yar" "$SSH_USER@$AGENT_IP:$RULES_DIR/custom/" >/dev/null 2>&1
  XSCP "$ASSETS/yara/build_report.json" "$ASSETS/yara/README.md" "$SSH_USER@$AGENT_IP:$RULES_DIR/" >/dev/null 2>&1
  # Baseline rules (always shipped): the standard EICAR test rule. Skipped
  # when a curated corpus is used — the corpus carries its own eicar rule
  # and YARA forbids duplicate rule names.
  agent_sh "cat > $RULES_DIR/ct-baseline.yar" <<'EOF'
rule eicar
{
    meta:
        description = "EICAR Standard Anti-Virus Test File (baseline test rule, deploy-agent-extras)"
        author = "CyberTitan"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
EOF
  # Index composition.
  CORPUS_DIR="${CT_YARA_CORPUS:-$HOME/yara-rules2}"
  if [ -f "$CORPUS_DIR/index.yar" ]; then
    note "curated corpus found on the manager ($CORPUS_DIR) — ferrying"
    PREFIX="$(grep -oE 'include "[^"]+"' "$CORPUS_DIR/index.yar" | head -1 | sed 's/include "//; s|/[^/]*$||')"
    ( cd "$CORPUS_DIR" && tar -cf - . ) | agent_sh "tar -xf - -C $RULES_DIR"
    # The corpus tree lands in $RULES_DIR and its index.yar becomes the
    # agent index: rewrite its include prefix, then add the custom rule.
    agent_sh "sed -i 's|$PREFIX|$RULES_DIR|g' $AGENT_INDEX"
    agent_sh "grep -q 'custom/cybertitan_test.yar' $AGENT_INDEX || printf 'include \"%s/custom/cybertitan_test.yar\"\n' $RULES_DIR >> $AGENT_INDEX"
  else
    printf 'include "%s/ct-baseline.yar"\ninclude "%s/custom/cybertitan_test.yar"\n' \
      "$RULES_DIR" "$RULES_DIR" | agent_sh "cat > $AGENT_INDEX"
    note "no curated corpus on the manager — baseline ruleset (custom + EICAR test rule)"
  fi
  # Point the AR wrapper at the index (staged via /tmp: agent_sudo owns its
  # stdin for the sudo password, so file content can't be piped through it).
  printf '%s\n' "$AGENT_INDEX" | agent_sh "cat > /tmp/ct-yara.conf.new"
  agent_sudo "install -o root -g root -m 644 /tmp/ct-yara.conf.new /var/ossec/etc/ct-yara.conf"
fi

yara_verify() {
  local errs=""
  yara_engine_ok || errs="$errs engine-missing"
  local h1 h2
  h1="$(agent_sudo "sha256sum $AR_BIN/ct-yara-scan 2>/dev/null | awk '{print \$1}'" | tr -d '\r')"
  h2="$(agent_sudo "sha256sum $AR_BIN/ct-yara-scan0 2>/dev/null | awk '{print \$1}'" | tr -d '\r')"
  [ "$h1" = "$(sha "$ASSETS/yara/ct-yara-scan")" ] || errs="$errs scanner-hash"
  [ "$h2" = "$(sha "$ASSETS/yara/ct-yara-scan0")" ] || errs="$errs wrapper-hash"
  [ -n "$(agent_sudo "cat /var/ossec/etc/ct-yara.conf 2>/dev/null" | tr -d '\r')" ] || errs="$errs no-ct-yara.conf"
  # EICAR + marker scans (direct scanner path).
  printf '%s' "$EICAR_STR" | agent_sh "cat > $EICAR_FILE"
  printf '%s' "$MARKER_STR" | agent_sh "cat > $MARKER_FILE"
  local before after out1 out2
  # NB: wc takes the file as an argument — a shell `<` redirect would be
  # opened by the unprivileged ssh user and fail on /var/ossec perms.
  before="$(agent_sudo "wc -l /var/ossec/logs/yara-scan.log 2>/dev/null | awk '{print \$1}'" | tr -d '\r ')"
  out1="$(agent_sudo "$AR_BIN/ct-yara-scan $AGENT_INDEX $EICAR_FILE 2>/dev/null" | tr -d '\r')"
  out2="$(agent_sudo "$AR_BIN/ct-yara-scan $AGENT_INDEX $MARKER_FILE 2>/dev/null" | tr -d '\r')"
  echo "$out1" | grep -qx 'eicar' || errs="$errs eicar-no-hit"
  echo "$out2" | grep -qx 'cybertitan_int2_suspicious_dropper' || errs="$errs marker-no-hit"
  after="$(agent_sudo "wc -l /var/ossec/logs/yara-scan.log 2>/dev/null | awk '{print \$1}'" | tr -d '\r ')"
  [ "${after:-0}" -gt "${before:-0}" ] || errs="$errs scanlog-not-appended"
  [ -z "$errs" ] || note "yara verify problems:$errs"
  [ -z "$errs" ]
}
if yara_verify; then
  ok "yara: engine + scanner pair (hash-verified) + EICAR/marker hits logged agent-side"
else
  bad "yara: verification failed (see notes above)"
fi

# ==========================================================================
# COMPONENT 3 — ClamAV
# ==========================================================================
step "Component 3/3 — ClamAV"

# Build ct-misp.hdb on the manager from MISP md5 attributes.
# Returns: 0 built (>0 entries) · 2 tooling unavailable · 3 zero hashes.
build_misp_hdb() {
  local keyf="${MISP_KEY_FILE:-/opt/ct-intel/misp.key}"
  local url="${MISP_URL:-http://127.0.0.1:8444}"
  msudo test -r "$keyf" || return 2
  local key resp
  key="$(msudo cat "$keyf")" || return 2
  [ -n "$key" ] || return 2
  resp="$(curl -sk --max-time 90 -H "Authorization: $key" -H 'Accept: application/json' \
           -H 'Content-Type: application/json' -X POST \
           -d '{"returnFormat":"json","type":"md5","limit":50000}' \
           "$url/attributes/restSearch" 2>/dev/null)" || return 2
  [ -n "$resp" ] || return 2
  local tmpjson="$CACHE/.misp-resp.json" n
  printf '%s' "$resp" > "$tmpjson"; chmod 600 "$tmpjson"
  n="$(python3 - "$tmpjson" "$CACHE/ct-misp.hdb" <<'PYEOF'
import json, sys
try:
    with open(sys.argv[1]) as fh:
        data = json.load(fh)
    attrs = data.get("response", {}).get("Attribute", [])
except Exception:
    sys.exit(2)
seen = set()
lines = []
for a in attrs:
    v = (a.get("value") or "").strip().lower()
    if len(v) == 32 and all(c in "0123456789abcdef" for c in v) and v not in seen:
        seen.add(v)
        # .hdb wildcard-size entries REQUIRE a 4th field: the minimum
        # engine FLEVEL (>= 73). Without it libclamav rejects the whole
        # database as malformed (proven on the lab Kali, ClamAV 1.4.6).
        lines.append(f"{v}:*:CT.MISP.Hash.{v[:8]}:90")
with open(sys.argv[2], "w") as fh:
    fh.write("\n".join(lines) + ("\n" if lines else ""))
print(len(lines))
PYEOF
)" || { rm -f "$tmpjson"; return 2; }
  rm -f "$tmpjson"
  [ "${n:-0}" -gt 0 ] && return 0 || return 3
}

clamav_present() { agent_sh 'command -v clamscan >/dev/null'; }
# "Works" = the binary actually loads (an unpacked-but-unconfigured stack
# with a missing shared library must still trigger the install path).
clamav_works() { agent_sh 'clamscan --version >/dev/null 2>&1'; }

if [ "$VERIFY_ONLY" = 0 ]; then
  if ! clamav_works; then
    prepare_debs "$AGENT_OS_ID"
    mapfile -t CDEBS < <(valid_debs "$DEB_CACHE")
    if [ "${#CDEBS[@]}" -gt 0 ]; then
      note "installing ClamAV from cached .debs: ${#CDEBS[@]} package(s)"
      agent_sh 'mkdir -p /tmp/ct-extras-clam'
      XSCP "${CDEBS[@]}" "$SSH_USER@$AGENT_IP:/tmp/ct-extras-clam/" >/dev/null 2>&1
      OUT="$(agent_sudo 'dpkg -i /tmp/ct-extras-clam/*.deb 2>&1')"
      echo "$OUT" | tail -40 | sed 's/^/    dpkg: /'
      agent_sudo 'dpkg --configure -a >/dev/null 2>&1'
      AUDIT="$(agent_sudo 'dpkg --audit 2>/dev/null | head -5')"
      if [ -n "$AUDIT" ]; then
        MISSING="$(printf '%s' "$OUT" | grep -oE '(depends on|Package) [a-z0-9.+-]+' | awk '{print $NF}' | sort -u | tr '\n' ' ')"
        note "packages left unconfigured — unmet dependencies: $MISSING"
        note "(install those on the agent or extend the ferry set; other components continue)"
      fi
    else
      note "no valid ClamAV .debs could be prepared in $DEB_CACHE"
    fi
  fi
  if clamav_works; then
    agent_sudo 'install -d -o clamav -g clamav -m 755 /var/lib/clamav' >/dev/null
    prepare_dbs
    if cvd_ok "$DB_CACHE/main.cvd"; then
      DBS_PRESENT=""
      for dbf in main.cvd daily.cvd bytecode.cvd; do
        [ -s "$DB_CACHE/$dbf" ] || continue
        head -c 10 "$DB_CACHE/$dbf" 2>/dev/null | grep -q 'ClamAV-VDB' \
          || { note "skipping $dbf (incomplete/invalid in cache)"; continue; }
        DBS_PRESENT="$DBS_PRESENT $dbf"
        install_file_agent "$DB_CACHE/$dbf" "/var/lib/clamav/$dbf" 644 clamav:clamav
        case $? in 0) CHANGED=1 ;; 2) note "clamav DB install FAILED: $dbf" ;; esac
      done
      # Full DB present → the minimal test DB is redundant.
      agent_sudo 'rm -f /var/lib/clamav/ct-test.hdb' >/dev/null
      note "signature DBs installed from cache:$DBS_PRESENT"
    else
      # Minimal signature set (labelled): the EICAR test signature only.
      printf '%s\n' '44d88612fea8a8f36de82e1278abb02f:68:Eicar-Test-Signature' > "$CACHE/ct-test.hdb"
      install_file_agent "$CACHE/ct-test.hdb" /var/lib/clamav/ct-test.hdb 644 clamav:clamav
      note "signature DBs: MINIMAL set (ct-test.hdb — EICAR test signature only; full CVDs not cached)"
    fi
    # MISP hash signatures.
    build_misp_hdb
    case $? in
      0) install_file_agent "$CACHE/ct-misp.hdb" /var/lib/clamav/ct-misp.hdb 644 clamav:clamav
         case $? in 0) CHANGED=1 ;; esac
         note "ct-misp.hdb installed ($(wc -l < "$CACHE/ct-misp.hdb") MISP md5 entries)"
         # Load-test guard: a malformed .hdb makes libclamav refuse EVERY
         # database — never leave one behind. (NB: scan a real temp file;
         # clamscan refuses /dev/null with rc=2 even when healthy.)
         agent_sh "printf 'ct-load-test' > /tmp/ct-loadtest.bin"
         if agent_sudo 'clamscan --no-summary /tmp/ct-loadtest.bin >/dev/null 2>&1'; then
           note "ct-misp.hdb passes the engine load test"
         else
           agent_sudo 'rm -f /var/lib/clamav/ct-misp.hdb' >/dev/null
           note "ct-misp.hdb FAILED the engine load test — removed from the agent"
         fi ;;
      3) note "MISP exported 0 md5 attributes — ct-misp.hdb not built (nothing to build)" ;;
      *) note "MISP hash export unavailable (key/API) — ct-misp.hdb skipped" ;;
    esac
    # Daemon (socket-activated). freshclam is intentionally NOT enabled:
    # DB freshness is by re-running this script against a refreshed cache.
    agent_sudo 'systemctl enable --now clamav-daemon.service 2>/dev/null; systemctl is-active clamav-daemon.service' >/dev/null
    agent_sudo 'test -e /var/lib/clamav/daily.cvd -o -e /var/lib/clamav/daily.cld' \
      || note "no daily.cvd on the agent — Debian's clamav-daemon unit stays inactive until one is ferried (ConditionPathExistsGlob); clamscan is unaffected"
  fi
fi

clamav_verify() {
  clamav_present || { note "clamscan not installed"; return 1; }
  printf '%s' "$EICAR_STR" | agent_sh "cat > $EICAR_FILE"
  local out
  out="$(agent_sudo "clamscan --no-summary $EICAR_FILE 2>&1" | tr -d '\r')"
  echo "    clamscan: $out"
  echo "$out" | grep -q 'Eicar-Test-Signature FOUND'
}
if clamav_verify; then
  ok "clamav: clamscan detects the EICAR test file (Eicar-Test-Signature FOUND)"
  DST="$(agent_sudo 'systemctl is-active clamav-daemon.service 2>/dev/null' | tr -d '\r')"
  note "clamav-daemon state: ${DST:-unknown} (reported, not gated)"
else
  bad "clamav: EICAR verification failed"
fi

# ==========================================================================
# RESTART (only when something changed) + agent Active check
# ==========================================================================
step "Agent restart + manager check"
if [ "$VERIFY_ONLY" = 0 ] && [ "$CHANGED" = 1 ]; then
  note "files changed — restarting wazuh-agent (execd command table rebuild)"
  agent_sudo 'systemctl restart wazuh-agent' >/dev/null
  sleep 8
elif [ "$VERIFY_ONLY" = 0 ]; then
  note "no file changes — restart skipped"
fi
ACTIVE_OK=0
if msudo test -x /var/ossec/bin/agent_control; then
  if msudo /var/ossec/bin/agent_control -l 2>/dev/null | grep -E "Name: $AGENT_HOSTNAME([, ])" | grep -q 'Active'; then
    ACTIVE_OK=1; note "manager agent_control: $AGENT_HOSTNAME is Active"
  fi
fi
if [ "$ACTIVE_OK" = 0 ]; then
  ST="$(agent_sudo 'systemctl is-active wazuh-agent' | tr -d '\r')"
  if [ "$ST" = "active" ]; then ACTIVE_OK=1; note "agent service active (manager listing not confirmable from here)"; fi
fi
[ "$ACTIVE_OK" = 1 ] && ok "agent is up after extras install ($AGENT_HOSTNAME)" \
                     || bad "agent not confirmed Active on the manager"

# ==========================================================================
# SUMMARY
# ==========================================================================
step "Summary — agent extras for $AGENT_HOSTNAME ($AGENT_IP)"
printf '%s\n' "${SUMMARY_LINES[@]}"
echo "  components: $PASS_COUNT passed, $FAIL_COUNT failed"
[ "$FAIL_COUNT" = 0 ]
