# CyberTitan SOAR Wave 2 — Agent Script Install (Kali, agent 003)

The wave-2 custom active-response scripts must exist on every agent that
should execute them. The SIEM manager already has them (and the command
definitions are distributed automatically via the shared `agent.conf`), but
Wazuh does **not** distribute active-response executables — install them once
per agent with the block below.

Run this **on the Kali agent** as root (or via sudo). It is idempotent —
re-running it simply rewrites the same files.

What it installs into `/var/ossec/active-response/bin/` (root:root, 750):

| Script | API command | Purpose |
|---|---|---|
| ct-kill-process | ct-kill-process0 | Kill a process by PID (or exact name), with a protected-process denylist |
| ct-quarantine-file | ct-quarantine-file0 | Move a file into the vault `/var/ossec/quarantine/<sha256>.bin` + `.meta` |
| ct-restore-file | ct-restore-file0 | Restore a quarantined file to its original path (refuses to overwrite) |
| ct-block-hash | ct-block-hash0 | Find files by sha256 in /home /tmp /var/tmp /opt /root /usr/local and quarantine them |
| ct-force-reset | ct-force-reset0 | Force password change at next login (`chage -d 0`); refuses root/uid 0 |
| ct-revoke-sessions | ct-revoke-sessions0 | Terminate all sessions of a user (loginctl / pkill); refuses root/uid 0 |
| ct-sinkhole-domain | ct-sinkhole-domain0 | Sinkhole a domain: `/etc/hosts` 0.0.0.0 entry + iptables DROP of resolved public IPs (`delete` action undoes it) |

> **UPDATE 2026-10-24 — stdin protocol fix:** the scripts embedded in the install block below are the ORIGINAL wave-2 (argv) versions and are **superseded**. Wazuh 4.x execd delivers the AR request as JSON on stdin (argv is always empty), so the original scripts noop under workflow/API dispatch. The canonical, fixed scripts live in `~/docs/soar/wave2/scripts/` and in the single-file installer `~/docs/soar/wave2/install-ct-scripts.sh` (rebuilt + byte-verified 2026-10-24) — install with the installer, then restart the agent (`sudo systemctl restart wazuh-agent`). The fixed scripts parse `parameters.extra_args[0]` from the stdin JSON (reading exactly ONE line — execd keeps the pipe open; see SOAR_TROUBLESHOOTING T-16/T-17) and keep the argv fallback for manual runs. Live-verified on Kali (agent 003) 2026-10-24; evidence in SOAR_CHANGELOG.

## Install block (copy-paste, run as root on the agent)

```bash
set -e
BIN=/var/ossec/active-response/bin
mkdir -p "$BIN"
cat > "$BIN/ct-kill-process" <<'CTEOF_ct_kill_process'
#!/bin/bash
# CyberTitan SOAR wave-2 custom active response: ct-kill-process
# Kills a process by PID (preferred, from the alert) or exact process name.
# Defensive argv parsing: the Wazuh AR calling convention prepends standard
# tokens (action, user, srcip, ...); the workflow-supplied target is scanned
# for by pattern, preferring the LAST matching token.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
[ -d "$WAZUH_HOME" ] || WAZUH_HOME="/var/ossec"
LOG="$WAZUH_HOME/logs/active-responses.log"
SCRIPT="$(basename "$0")"
ACTION="${1:-add}"
echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT action=$ACTION argv=[$*]" >> "$LOG" 2>/dev/null
log(){ echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT: $*" >> "$LOG" 2>/dev/null; echo "$SCRIPT: $*"; }

if [ "$ACTION" = "delete" ]; then
  log "delete action not applicable to process kill; noop"
  exit 0
fi

is_denied_name(){
  case "$1" in
    wazuh-*|ossec-*|sshd|systemd|init|dockerd|containerd|containerd-shim*|shuffle*|orborus|kthreadd|ksoftirqd*|kworker*|bash|sh|sudo|login|agetty|dbus-daemon|cron|systemd-*|NetworkManager|dhclient|cloudflared|nginx|postgres|mysqld|opensearch|java)
      return 0 ;;
    *) return 1 ;;
  esac
}

PID=""
NAME=""
for tok in "$@"; do
  [ "$tok" = "$ACTION" ] && continue
  case "$tok" in add|delete|-) continue ;; esac
  if echo "$tok" | grep -qE '^[0-9]+$'; then
    if [ "$tok" -gt 100 ] 2>/dev/null; then PID="$tok"; NAME=""; fi
    continue
  fi
  if echo "$tok" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$'; then continue; fi
  case "$tok" in /*|.*) continue ;; esac
  if echo "$tok" | grep -qE '^[a-zA-Z0-9_][a-zA-Z0-9_.\-]{1,63}$'; then
    NAME="$tok"; PID=""
  fi
done

if [ -n "$PID" ]; then
  if [ ! -d "/proc/$PID" ]; then log "pid $PID not running; noop"; exit 0; fi
  COMM="$(cat /proc/$PID/comm 2>/dev/null)"
  if is_denied_name "$COMM"; then log "REFUSED: pid $PID is protected process '$COMM'"; exit 0; fi
  kill -TERM "$PID" 2>/dev/null; sleep 2
  if [ -d "/proc/$PID" ]; then kill -KILL "$PID" 2>/dev/null; sleep 1; fi
  if [ -d "/proc/$PID" ]; then log "ERROR: pid $PID ($COMM) still alive after KILL"; exit 1; fi
  log "killed pid $PID ($COMM)"
  exit 0
fi

if [ -n "$NAME" ]; then
  if is_denied_name "$NAME"; then log "REFUSED: protected process name '$NAME'"; exit 0; fi
  PIDS="$(pgrep -x "$NAME" 2>/dev/null)"
  if [ -z "$PIDS" ]; then log "process '$NAME' not running; noop"; exit 0; fi
  for p in $PIDS; do
    [ "$p" -le 100 ] 2>/dev/null && { log "skip protected pid $p"; continue; }
    kill -TERM "$p" 2>/dev/null
  done
  sleep 2
  for p in $PIDS; do
    [ -d "/proc/$p" ] && kill -KILL "$p" 2>/dev/null
  done
  log "killed process name '$NAME' pids: $PIDS"
  exit 0
fi

log "no valid pid/name target found in argv; noop"
exit 0
CTEOF_ct_kill_process
cat > "$BIN/ct-quarantine-file" <<'CTEOF_ct_quarantine_file'
#!/bin/bash
# CyberTitan SOAR wave-2 custom active response: ct-quarantine-file
# Copies a file into the quarantine vault (/var/ossec/quarantine/<sha256>.bin
# + .meta), verifies the copy, then removes the original. Restorable with
# ct-restore-file. Defensive argv parsing (see ct-kill-process header).
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
[ -d "$WAZUH_HOME" ] || WAZUH_HOME="/var/ossec"
LOG="$WAZUH_HOME/logs/active-responses.log"
VAULT="$WAZUH_HOME/quarantine"
SCRIPT="$(basename "$0")"
ACTION="${1:-add}"
echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT action=$ACTION argv=[$*]" >> "$LOG" 2>/dev/null
log(){ echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT: $*" >> "$LOG" 2>/dev/null; echo "$SCRIPT: $*"; }

if [ "$ACTION" = "delete" ]; then
  log "delete action not applicable to quarantine (use ct-restore-file); noop"
  exit 0
fi

TARGET=""
for tok in "$@"; do
  case "$tok" in /*) TARGET="$tok" ;; esac
done

if [ -z "$TARGET" ]; then log "no absolute-path target in argv; noop"; exit 0; fi

case "$TARGET" in
  /var/ossec/*) log "REFUSED: path inside /var/ossec: $TARGET"; exit 0 ;;
  /usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/etc/*) log "REFUSED: protected system path: $TARGET"; exit 0 ;;
esac

if [ -L "$TARGET" ]; then log "REFUSED: symlink not quarantined: $TARGET"; exit 0; fi
if [ ! -f "$TARGET" ]; then log "target not a regular file (missing?): $TARGET; noop"; exit 0; fi

HASH="$(sha256sum "$TARGET" 2>/dev/null | awk '{print $1}')"
if ! echo "$HASH" | grep -qE '^[a-f0-9]{64}$'; then log "ERROR: could not hash $TARGET"; exit 1; fi

mkdir -p "$VAULT" 2>/dev/null; chmod 700 "$VAULT" 2>/dev/null
if [ ! -f "$VAULT/$HASH.bin" ]; then
  cp -a "$TARGET" "$VAULT/$HASH.bin" 2>/dev/null || { log "ERROR: copy to vault failed for $TARGET"; exit 1; }
  { echo "path=$TARGET"; echo "sha256=$HASH"; echo "quarantined_at=$(date -Is)"; echo "host=$(hostname)"; echo "by=$SCRIPT"; } > "$VAULT/$HASH.meta"
  chmod 600 "$VAULT/$HASH.bin" "$VAULT/$HASH.meta" 2>/dev/null
else
  log "hash $HASH already in vault; removing original anyway"
fi
VHASH="$(sha256sum "$VAULT/$HASH.bin" 2>/dev/null | awk '{print $1}')"
if [ "$VHASH" != "$HASH" ]; then log "ERROR: vault copy hash mismatch for $TARGET; original kept"; exit 1; fi
rm -f "$TARGET" || { log "ERROR: could not remove original $TARGET"; exit 1; }
log "quarantined $TARGET sha256=$HASH -> vault/$HASH.bin"
exit 0
CTEOF_ct_quarantine_file
cat > "$BIN/ct-restore-file" <<'CTEOF_ct_restore_file'
#!/bin/bash
# CyberTitan SOAR wave-2 custom active response: ct-restore-file
# Restores a quarantined file from the vault to its original path.
# Target: a sha256 (64-hex) or the original absolute path. Manual/runbook
# use (also callable via the SIEM API as ct-restore-file0). Refuses to
# overwrite an existing destination.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
[ -d "$WAZUH_HOME" ] || WAZUH_HOME="/var/ossec"
LOG="$WAZUH_HOME/logs/active-responses.log"
VAULT="$WAZUH_HOME/quarantine"
SCRIPT="$(basename "$0")"
ACTION="${1:-add}"
echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT action=$ACTION argv=[$*]" >> "$LOG" 2>/dev/null
log(){ echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT: $*" >> "$LOG" 2>/dev/null; echo "$SCRIPT: $*"; }

HASH=""
ORIG=""
for tok in "$@"; do
  if echo "$tok" | grep -qE '^[a-f0-9]{64}$'; then HASH="$tok"; fi
  case "$tok" in /*) ORIG="$tok" ;; esac
done

if [ -z "$HASH" ] && [ -n "$ORIG" ]; then
  for m in "$VAULT"/*.meta; do
    [ -f "$m" ] || continue
    if grep -q "^path=$ORIG\$" "$m"; then HASH="$(basename "$m" .meta)"; break; fi
  done
fi

if [ -z "$HASH" ]; then log "no vault entry found for target; noop"; exit 0; fi
META="$VAULT/$HASH.meta"; BIN="$VAULT/$HASH.bin"
if [ ! -f "$META" ] || [ ! -f "$BIN" ]; then log "ERROR: vault entry incomplete for $HASH"; exit 1; fi
DEST="$(grep '^path=' "$META" | head -1 | cut -d= -f2-)"
if [ -z "$DEST" ]; then log "ERROR: meta has no path for $HASH"; exit 1; fi
case "$DEST" in /var/ossec/*|/usr/bin/*|/usr/sbin/*|/bin/*|/sbin/*|/etc/*) log "REFUSED: protected restore destination $DEST"; exit 1 ;; esac
if [ -e "$DEST" ]; then log "ERROR: destination already exists, refusing to overwrite: $DEST"; exit 1; fi
mkdir -p "$(dirname "$DEST")" 2>/dev/null
mv "$BIN" "$DEST" || { log "ERROR: restore move failed to $DEST"; exit 1; }
RHASH="$(sha256sum "$DEST" 2>/dev/null | awk '{print $1}')"
rm -f "$META"
log "restored sha256=$HASH to $DEST (verified hash: $RHASH)"
[ "$RHASH" = "$HASH" ] && exit 0 || { log "ERROR: restored file hash mismatch"; exit 1; }
CTEOF_ct_restore_file
cat > "$BIN/ct-block-hash" <<'CTEOF_ct_block_hash'
#!/bin/bash
# CyberTitan SOAR wave-2 custom active response: ct-block-hash
# Searches bounded directory roots for files matching a sha256 and
# quarantines every match into the vault (same format as ct-quarantine-file).
# Defensive argv parsing (see ct-kill-process header).
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
[ -d "$WAZUH_HOME" ] || WAZUH_HOME="/var/ossec"
LOG="$WAZUH_HOME/logs/active-responses.log"
VAULT="$WAZUH_HOME/quarantine"
SCRIPT="$(basename "$0")"
ACTION="${1:-add}"
echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT action=$ACTION argv=[$*]" >> "$LOG" 2>/dev/null
log(){ echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT: $*" >> "$LOG" 2>/dev/null; echo "$SCRIPT: $*"; }

if [ "$ACTION" = "delete" ]; then log "delete action not applicable to block-hash; noop"; exit 0; fi

HASH=""
for tok in "$@"; do
  if echo "$tok" | grep -qE '^[a-f0-9]{64}$'; then HASH="$tok"; fi
done
if [ -z "$HASH" ]; then log "no sha256 target in argv; noop"; exit 0; fi

mkdir -p "$VAULT" 2>/dev/null; chmod 700 "$VAULT" 2>/dev/null
ROOTS="/home /tmp /var/tmp /opt /root /usr/local"
COUNT=0
for root in $ROOTS; do
  [ -d "$root" ] || continue
  while IFS= read -r f; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    h="$(sha256sum "$f" 2>/dev/null | awk '{print $1}')"
    if [ "$h" = "$HASH" ]; then
      if [ ! -f "$VAULT/$HASH.bin" ]; then
        cp -a "$f" "$VAULT/$HASH.bin" 2>/dev/null || continue
        { echo "path=$f"; echo "sha256=$HASH"; echo "quarantined_at=$(date -Is)"; echo "host=$(hostname)"; echo "by=$SCRIPT"; } > "$VAULT/$HASH.meta"
        chmod 600 "$VAULT/$HASH.bin" "$VAULT/$HASH.meta" 2>/dev/null
      fi
      vh="$(sha256sum "$VAULT/$HASH.bin" 2>/dev/null | awk '{print $1}')"
      if [ "$vh" = "$HASH" ]; then rm -f "$f" && { COUNT=$((COUNT+1)); log "quarantined match: $f"; }; fi
    fi
  done <<EOF
$(timeout 120 find "$root" -maxdepth 6 -type f 2>/dev/null)
EOF
done
log "block-hash $HASH complete: $COUNT file(s) quarantined"
exit 0
CTEOF_ct_block_hash
cat > "$BIN/ct-force-reset" <<'CTEOF_ct_force_reset'
#!/bin/bash
# CyberTitan SOAR wave-2 custom active response: ct-force-reset
# Forces a password change at next login for a user (chage -d 0).
# Refuses root / uid 0 and nonexistent users (graceful noop).
# Defensive argv parsing (see ct-kill-process header).
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
[ -d "$WAZUH_HOME" ] || WAZUH_HOME="/var/ossec"
LOG="$WAZUH_HOME/logs/active-responses.log"
SCRIPT="$(basename "$0")"
ACTION="${1:-add}"
echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT action=$ACTION argv=[$*]" >> "$LOG" 2>/dev/null
log(){ echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT: $*" >> "$LOG" 2>/dev/null; echo "$SCRIPT: $*"; }

if [ "$ACTION" = "delete" ]; then log "delete action not applicable to force-reset; noop"; exit 0; fi

USER_T=""
for tok in "$@"; do
  [ "$tok" = "$ACTION" ] && continue
  case "$tok" in add|delete|-) continue ;; esac
  case "$tok" in /*|*.*) continue ;; esac
  if echo "$tok" | grep -qE '^[a-z_][a-z0-9_-]{0,31}$'; then USER_T="$tok"; fi
done

if [ -z "$USER_T" ]; then log "no username target in argv; noop"; exit 0; fi
if [ "$USER_T" = "root" ]; then log "REFUSED: root account"; exit 0; fi
if ! getent passwd "$USER_T" >/dev/null 2>&1; then log "user '$USER_T' does not exist; graceful noop"; exit 0; fi
UID_T="$(id -u "$USER_T" 2>/dev/null)"
if [ "$UID_T" = "0" ]; then log "REFUSED: uid 0 account '$USER_T'"; exit 0; fi
if chage -d 0 "$USER_T" 2>/dev/null; then
  log "forced password change at next login for user '$USER_T' (uid $UID_T)"
  exit 0
fi
log "ERROR: chage failed for user '$USER_T'"
exit 1
CTEOF_ct_force_reset
cat > "$BIN/ct-revoke-sessions" <<'CTEOF_ct_revoke_sessions'
#!/bin/bash
# CyberTitan SOAR wave-2 custom active response: ct-revoke-sessions
# Terminates all login sessions of a user (loginctl terminate-user,
# falling back to pkill -KILL -u). Refuses root / uid 0; graceful noop
# for nonexistent users. Defensive argv parsing.
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
[ -d "$WAZUH_HOME" ] || WAZUH_HOME="/var/ossec"
LOG="$WAZUH_HOME/logs/active-responses.log"
SCRIPT="$(basename "$0")"
ACTION="${1:-add}"
echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT action=$ACTION argv=[$*]" >> "$LOG" 2>/dev/null
log(){ echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT: $*" >> "$LOG" 2>/dev/null; echo "$SCRIPT: $*"; }

if [ "$ACTION" = "delete" ]; then log "delete action not applicable to revoke-sessions; noop"; exit 0; fi

USER_T=""
for tok in "$@"; do
  [ "$tok" = "$ACTION" ] && continue
  case "$tok" in add|delete|-) continue ;; esac
  case "$tok" in /*|*.*) continue ;; esac
  if echo "$tok" | grep -qE '^[a-z_][a-z0-9_-]{0,31}$'; then USER_T="$tok"; fi
done

if [ -z "$USER_T" ]; then log "no username target in argv; noop"; exit 0; fi
if [ "$USER_T" = "root" ]; then log "REFUSED: root account"; exit 0; fi
if ! getent passwd "$USER_T" >/dev/null 2>&1; then log "user '$USER_T' does not exist; graceful noop"; exit 0; fi
UID_T="$(id -u "$USER_T" 2>/dev/null)"
if [ "$UID_T" = "0" ]; then log "REFUSED: uid 0 account '$USER_T'"; exit 0; fi

if command -v loginctl >/dev/null 2>&1; then
  loginctl terminate-user "$USER_T" 2>/dev/null
  log "revoked sessions via loginctl for user '$USER_T' (uid $UID_T)"
else
  pkill -KILL -u "$USER_T" 2>/dev/null
  log "revoked sessions via pkill for user '$USER_T' (uid $UID_T)"
fi
exit 0
CTEOF_ct_revoke_sessions
cat > "$BIN/ct-sinkhole-domain" <<'CTEOF_ct_sinkhole_domain'
#!/bin/bash
# CyberTitan SOAR wave-2 custom active response: ct-sinkhole-domain
# ADD: sinkholes a domain on this endpoint - appends "0.0.0.0 <domain>" to
# /etc/hosts and adds iptables DROP rules (INPUT src + OUTPUT dst) for every
# public IP the domain resolves to. Resolved IPs are recorded in
# /var/ossec/quarantine/sinkhole-<domain>.ips so DELETE can undo precisely.
# DELETE: removes the hosts line, the iptables rules and the state file.
# Defensive argv parsing (see ct-kill-process header).
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
WAZUH_HOME="${WAZUH_HOME:-/var/ossec}"
[ -d "$WAZUH_HOME" ] || WAZUH_HOME="/var/ossec"
LOG="$WAZUH_HOME/logs/active-responses.log"
VAULT="$WAZUH_HOME/quarantine"
SCRIPT="$(basename "$0")"
ACTION="${1:-add}"
echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT action=$ACTION argv=[$*]" >> "$LOG" 2>/dev/null
log(){ echo "$(date '+%Y-%m-%d %H:%M:%S') $SCRIPT: $*" >> "$LOG" 2>/dev/null; echo "$SCRIPT: $*"; }

DOMAIN=""
for tok in "$@"; do
  [ "$tok" = "$ACTION" ] && continue
  case "$tok" in add|delete|-) continue ;; esac
  case "$tok" in /*) continue ;; esac
  if echo "$tok" | grep -qE '^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)+$'; then DOMAIN="$tok"; fi
done

if [ -z "$DOMAIN" ]; then log "no domain target in argv; noop"; exit 0; fi
case "$DOMAIN" in localhost|*.localhost) log "REFUSED: local domain $DOMAIN"; exit 0 ;; esac

is_public_ipv4(){
  case "$1" in
    127.*|10.*|192.168.*|0.*|169.254.*|224.*|255.255.255.255) return 1 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[0-1].*) return 1 ;;
    *) return 0 ;;
  esac
}

resolve_ips(){
  local ips=""
  ips="$(getent ahosts "$DOMAIN" 2>/dev/null | awk '{print $1}' | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u)"
  if [ -z "$ips" ] && command -v dig >/dev/null 2>&1; then
    ips="$(dig +short A "$DOMAIN" 2>/dev/null | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' | sort -u)"
  fi
  echo "$ips"
}

STATE="$VAULT/sinkhole-$DOMAIN.ips"

if [ "$ACTION" = "delete" ]; then
  ESC="$(echo "$DOMAIN" | sed 's/\./\\./g')"
  if grep -qE "^0\.0\.0\.0[[:space:]]+$ESC([[:space:]]|$)" /etc/hosts; then
    sed -i "/^0\.0\.0\.0[[:space:]]\+$ESC\([[:space:]]\|$\)/d" /etc/hosts \
      && log "removed /etc/hosts sinkhole entry for $DOMAIN"
  else
    log "no /etc/hosts sinkhole entry for $DOMAIN"
  fi
  IPS=""
  [ -f "$STATE" ] && IPS="$(cat "$STATE")"
  if [ -z "$IPS" ]; then IPS="$(resolve_ips)"; fi
  for ip in $IPS; do
    is_public_ipv4 "$ip" || continue
    while iptables -C INPUT -s "$ip" -j DROP 2>/dev/null; do iptables -D INPUT -s "$ip" -j DROP 2>/dev/null; done
    while iptables -C OUTPUT -d "$ip" -j DROP 2>/dev/null; do iptables -D OUTPUT -d "$ip" -j DROP 2>/dev/null; done
    log "removed iptables DROP rules for $ip ($DOMAIN)"
  done
  rm -f "$STATE"
  log "unsinkholed domain $DOMAIN"
  exit 0
fi

# ADD path
mkdir -p "$VAULT" 2>/dev/null; chmod 700 "$VAULT" 2>/dev/null
IPS="$(resolve_ips)"
PUBLIC=""
for ip in $IPS; do
  if is_public_ipv4 "$ip"; then
    PUBLIC="$PUBLIC $ip"
    iptables -C INPUT -s "$ip" -j DROP 2>/dev/null || iptables -I INPUT -s "$ip" -j DROP 2>/dev/null
    iptables -C OUTPUT -d "$ip" -j DROP 2>/dev/null || iptables -I OUTPUT -d "$ip" -j DROP 2>/dev/null
    log "iptables DROP in/out for $ip ($DOMAIN)"
  else
    log "skip non-public resolved IP $ip ($DOMAIN)"
  fi
done
if [ -n "$PUBLIC" ]; then
  for ip in $PUBLIC; do echo "$ip"; done | sort -u > "$STATE"
else
  log "WARNING: no public IPs resolved for $DOMAIN (hosts sinkhole still applied)"
fi
ESC="$(echo "$DOMAIN" | sed 's/\./\\./g')"
if grep -qE "(^|[[:space:]])$ESC([[:space:]]|$)" /etc/hosts; then
  log "/etc/hosts already contains $DOMAIN; hosts entry unchanged"
else
  echo "0.0.0.0 $DOMAIN" >> /etc/hosts && log "added /etc/hosts sinkhole: 0.0.0.0 $DOMAIN"
fi
log "sinkholed domain $DOMAIN (ips:${PUBLIC:- none})"
exit 0
CTEOF_ct_sinkhole_domain
chmod 750 "$BIN"/ct-*
chown root:root "$BIN"/ct-*
for f in "$BIN"/ct-*; do bash -n "$f"; done
echo "installed:"; ls -la "$BIN"/ct-*
```

## Verify

```bash
ls -la /var/ossec/active-response/bin/ct-*
tail -f /var/ossec/logs/active-responses.log   # ct-* lines appear here when a response fires
```

Notes:
- No agent restart is required for the scripts themselves; the command
  definitions arrive via the manager's shared configuration automatically.
  If a command is reported as not defined right after install, run
  `systemctl restart wazuh-agent` once.
- Every script logs its full argv and its outcome to
  `/var/ossec/logs/active-responses.log` on the agent.
- Quarantined files land in `/var/ossec/quarantine/` on the agent and can be
  restored with `ct-restore-file` (see SOAR_RUNBOOK.md).

---

## REQUIRED final step: restart the agent

After installing the scripts, restart the agent so wazuh-execd rebuilds its command table WITH the executables present (execd checks executable presence once, at startup; commands whose executable is missing at startup are dropped for the whole run):

    sudo systemctl restart wazuh-agent

Verify afterwards: the agent log /var/ossec/logs/active-responses.log gains ct-* lines on the next workflow fire, and /var/ossec/logs/ossec.log shows no more "Active response command not present" entries for ct-* commands.


---

**Update 2026-10-24 (advanced responses):** the installer now carries **10** scripts - the original 7 plus `ct-isolate-host`, `ct-unisolate-host` and `ct-unblock-ip`. Same flow as below (run installer -> restart wazuh-agent so execd rebuilds its command table). The isolation pair must be installed together: unisolate restores the ruleset snapshot that isolate saves under `/var/ossec/quarantine/ct-isolate/`.
