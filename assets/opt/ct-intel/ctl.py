#!/usr/bin/env python3
"""CyberTitan intel pipeline dashboard controller (2026-11-11).

Processes JSON action requests written by the dashboard API (user xdr)
into /var/lib/xdr/intel-requests/ and writes results to
/var/lib/xdr/intel-results/<id>.json. Triggered by ct-intel-ctl.path.

Actions: block, unblock, extend (make permanent), pull (feeds now),
pause/resume (pull timers), allowlist_add, allowlist_remove.

Guardrails (Titan D2) are enforced here exactly as in the pullers:
only public routable IPv4, never allowlisted/internal/TEST-NET space.
Blocking reuses puller.fire_and_wait (CT-Intel-ProactiveBlock workflow:
firewall drop on agent 003 + IRIS case + ledger). Unblocking reuses the
expiry job's Wazuh active-response path (ct-unblock-ip0).
"""
import base64
import glob
import ipaddress
import json
import os
import re
import ssl
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, "/opt/ct-intel")
import puller  # noqa: E402  (reads /etc/xdr.env at import)

REQ_DIR = "/var/lib/xdr/intel-requests"
RES_DIR = "/var/lib/xdr/intel-results"
ALLOWLIST_FILE = "/opt/ct-intel/allowlist.txt"
LOG = "/opt/ct-intel/ctl.log"
BUILTIN = ["127.0.0.0/8"]

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def log(msg):
    try:
        with open(LOG, "a") as fh:
            fh.write("%s %s\n" % (puller.now_iso(), msg))
    except OSError:
        pass


def wazuh_env():
    env = {}
    for line in open("/etc/xdr.env"):
        m = re.match(r"^(WAZUH_USER|WAZUH_PASS)=(.*)$", line.strip())
        if m:
            env[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    return env


def wazuh_unblock(ip):
    env = wazuh_env()
    basic = base64.b64encode((env["WAZUH_USER"] + ":" + env["WAZUH_PASS"]).encode()).decode()
    r = urllib.request.Request(
        "https://127.0.0.1:55000/security/user/authenticate?raw=true",
        method="POST", headers={"Authorization": "Basic " + basic})
    with urllib.request.urlopen(r, context=CTX, timeout=30) as resp:
        token = resp.read().decode().strip()
    body = {"command": "ct-unblock-ip0", "arguments": [ip], "alert": {"agent": {"id": "003"}}}
    r = urllib.request.Request(
        "https://127.0.0.1:55000/active-response?agents_list=003",
        data=json.dumps(body).encode(), method="PUT",
        headers={"Authorization": "Bearer " + token, "Content-Type": "application/json"})
    with urllib.request.urlopen(r, context=CTX, timeout=60) as resp:
        out = json.loads(resp.read().decode())
    affected = [str(a) for a in out.get("data", {}).get("affected_items", [])]
    return "003" in affected


def file_allowlist_entries():
    entries = []
    try:
        for line in open(ALLOWLIST_FILE):
            line = line.split("#")[0].strip()
            if line:
                entries.append(line)
    except OSError:
        pass
    return entries


def save_allowlist(entries):
    tmp = ALLOWLIST_FILE + ".tmp"
    with open(tmp, "w") as fh:
        fh.write("# CyberTitan dashboard-managed allowlist (one IP or CIDR per line).\n")
        fh.write("# Entries here are NEVER blocked by the intel pipeline or dashboard actions.\n")
        for e in entries:
            fh.write(e + "\n")
    os.replace(tmp, ALLOWLIST_FILE)
    os.chmod(ALLOWLIST_FILE, 0o644)


def act_block(ip, by):
    if not puller.valid_public(ip, False):
        return False, "Rejected by guardrail: not a public routable IPv4, or it is internal/allowlisted (D2)."
    led = puller.load_ledger()
    ent = led.get(ip)
    if ent and ent.get("status") == "blocked":
        if not ent.get("permanent"):
            ent["expiry"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 24 * 3600))
            puller.save_ledger(led)
        return True, "Already blocked — expiry renewed for 24h."
    run_id = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    exid, case_id, err = puller.fire_and_wait(ip, "manual", run_id, 0)
    if err:
        return False, "Block workflow failed: %s" % err
    led[ip] = {
        "source": "manual",
        "first_seen": (ent or {}).get("first_seen", puller.now_iso()),
        "status": "blocked",
        "expiry": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 24 * 3600)),
        "execution_id": exid,
        "case_id": case_id,
        "blocked_at": puller.now_iso(),
        "blocked_by": by or "dashboard",
    }
    puller.save_ledger(led)
    return True, "Blocked on agent 003 via CT-Intel-ProactiveBlock (case %s)." % (case_id if case_id is not None else "pending")


def act_unblock(ip, by):
    led = puller.load_ledger()
    ent = led.get(ip)
    if not ent or ent.get("status") != "blocked":
        return False, "That IP is not currently blocked in the ledger."
    try:
        done = wazuh_unblock(ip)
    except Exception as e:  # noqa: BLE001
        return False, "Unblock dispatch failed: %s" % str(e)[:120]
    if not done:
        return False, "Agent 003 did not confirm the unblock (agent may be disconnected)."
    ent["status"] = "expired"
    ent["expired_at"] = puller.now_iso()
    ent["released_by"] = by or "dashboard"
    puller.save_ledger(led)
    return True, "Unblocked on agent 003 and marked released in the ledger."


def act_extend(ip, by):
    led = puller.load_ledger()
    ent = led.get(ip)
    if not ent or ent.get("status") != "blocked":
        return False, "That IP is not currently blocked in the ledger."
    ent["expiry"] = None
    ent["permanent"] = True
    ent["permanent_by"] = by or "dashboard"
    puller.save_ledger(led)
    return True, "Block is now permanent (no auto-expiry)."


def act_pull():
    r = subprocess.run(["systemctl", "start", "ct-intel-pull.service", "ct-intel-misp-pull.service"],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        return False, "Could not start the pull services: %s" % (r.stderr or "")[:120]
    return True, "Feed + MISP pull started — new indicators will be blocked automatically (cap 25/run)."


def act_pause(paused):
    verb = "stop" if paused else "start"
    r = subprocess.run(["systemctl", verb, "ct-intel-pull.timer", "ct-intel-misp-pull.timer"],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0:
        return False, "Timer %s failed: %s" % (verb, (r.stderr or "")[:120])
    return True, ("Auto-pull paused (expiry job keeps running)." if paused
                  else "Auto-pull resumed.")


def act_allowlist_add(entry):
    try:
        net = ipaddress.ip_network(entry, strict=False)
    except ValueError:
        return False, "Not a valid IPv4 address or CIDR range."
    if net.version != 4 or net.prefixlen < 8:
        return False, "Range too broad — minimum prefix length is /8."
    for b in BUILTIN:
        if net.subnet_of(ipaddress.ip_network(b)):
            return False, "Already covered by a built-in guardrail (%s) — those cannot be changed." % b
    entries = file_allowlist_entries()
    norm = str(net) if net.prefixlen != 32 else str(net.network_address)
    if norm in entries:
        return True, "Already on the allowlist."
    entries.append(norm)
    save_allowlist(entries)
    return True, "%s added to the allowlist — it can never be blocked now." % norm


def act_allowlist_remove(entry):
    entries = file_allowlist_entries()
    if entry not in entries:
        return False, "That entry is not in the dashboard-managed allowlist (built-in guardrails cannot be removed)."
    entries.remove(entry)
    save_allowlist(entries)
    return True, "%s removed from the allowlist." % entry


def process(path):
    with open(path) as fh:
        req = json.load(fh)
    rid = req.get("id") or os.path.basename(path)[:-5]
    action = req.get("action", "")
    by = req.get("by", "dashboard")
    ip = (req.get("ip") or "").strip()
    entry = (req.get("entry") or "").strip()
    try:
        if action == "block":
            ok, msg = act_block(ip, by)
            target = ip
        elif action == "unblock":
            ok, msg = act_unblock(ip, by)
            target = ip
        elif action == "extend":
            ok, msg = act_extend(ip, by)
            target = ip
        elif action == "pull":
            ok, msg = act_pull()
            target = "pipeline"
        elif action == "pause":
            ok, msg = act_pause(bool(req.get("paused")))
            target = "pipeline"
        elif action == "allowlist_add":
            ok, msg = act_allowlist_add(entry)
            target = entry
        elif action == "allowlist_remove":
            ok, msg = act_allowlist_remove(entry)
            target = entry
        else:
            ok, msg, target = False, "Unknown action.", action
    except Exception as e:  # noqa: BLE001
        ok, msg, target = False, "Controller error: %s" % str(e)[:160], ip or entry or action
    result = {"id": rid, "ok": ok, "action": action, "target": target,
              "message": msg, "at": puller.now_iso(), "by": by}
    os.makedirs(RES_DIR, exist_ok=True)
    tmp = os.path.join(RES_DIR, rid + ".json.tmp")
    with open(tmp, "w") as fh:
        json.dump(result, fh)
    os.replace(tmp, os.path.join(RES_DIR, rid + ".json"))
    log("%s %s %s -> %s: %s" % (action, target, by, "OK" if ok else "FAIL", msg))
    os.unlink(path)


def main():
    os.makedirs(REQ_DIR, exist_ok=True)
    for path in sorted(glob.glob(os.path.join(REQ_DIR, "*.json"))):
        try:
            process(path)
        except Exception as e:  # noqa: BLE001
            log("fatal on %s: %s" % (path, str(e)[:160]))
            try:
                os.unlink(path)
            except OSError:
                pass


if __name__ == "__main__":
    main()
