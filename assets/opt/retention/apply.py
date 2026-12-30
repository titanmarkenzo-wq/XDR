#!/usr/bin/env python3
"""CyberTitan XDR — data-retention applier (Item 3 backend machinery).

Reads dashboard-managed settings from /var/lib/xdr/retention-settings.json:
    {alertsDays: 90, archivesDays: 30, pcapFreePercent: 25}
and:
  * defines OpenSearch ISM policies `xdr-retention-alerts` /
    `xdr-retention-archives` (delete state after the configured index age;
    each policy carries its own ism_template so FUTURE daily indices are
    covered automatically), and attaches the policy to existing indices
    that are YOUNGER than the retention age. Indices already older than
    the retention age are NEVER attached by this script — they are listed
    in status.json so a human decides (raising the retention days in the
    dashboard also resolves it). Deletion only ever happens through ISM;
    this script never deletes an index.
  * sets Arkime's freeSpaceG in /opt/arkime/etc/config.ini (config backed
    up first under /opt/retention/backups/). PCAP files are never touched;
    freeSpaceG is Arkime's own supported retention knob. The new value
    takes effect on the next Arkime capture start — this script never
    restarts capture.
  * writes /var/lib/xdr/retention/status.json (apply outcome, per section)
    and /var/lib/xdr/retention/disk.json (real usage numbers: df mounts,
    per-family index sizes read from the indexer data dir's own index
    metadata, PCAP dir size, growth/day estimate, days-left estimate).

ISM calls need an indexer ADMIN credential: the dashboard indexer users in
/etc/xdr.env (xdr_reader, dashboard_vuln_reader) are read-only and get
HTTP 403 on /_plugins/_ism/*. Admin credentials are read from
/opt/retention/retention.env (root-only, chmod 600). While they are unset
or left at the CHANGE_ME placeholder, the ISM sections report
{ok: false, blocked: true} with the exact reason and everything else
still runs.

Modes:
    (default) / --apply   apply settings, then process any request files
                          in /var/lib/xdr/retention-requests/ (result per
                          request in /var/lib/xdr/retention-results/)
    --snapshot            refresh disk.json only
"""
import base64
import datetime as dt
import glob
import json
import os
import re
import ssl
import subprocess
import sys
import urllib.error
import urllib.request

STATE_DIR = "/var/lib/xdr"
OUT_DIR = os.path.join(STATE_DIR, "retention")
REQ_DIR = os.path.join(STATE_DIR, "retention-requests")
RES_DIR = os.path.join(STATE_DIR, "retention-results")
SETTINGS_FILE = os.path.join(STATE_DIR, "retention-settings.json")
RETENTION_DIR = "/opt/retention"
ADMIN_ENV_FILE = os.path.join(RETENTION_DIR, "retention.env")
BACKUP_DIR = os.path.join(RETENTION_DIR, "backups")
ARKIME_CONF = "/opt/arkime/etc/config.ini"
INDEXER_DATA = "/var/lib/wazuh-indexer/nodes"
LOCK_FILE = os.path.join(RETENTION_DIR, ".apply.lock")

DEFAULTS = {"alertsDays": 90, "archivesDays": 30, "pcapFreePercent": 25}
RANGES = {"alertsDays": (7, 3650), "archivesDays": (1, 365), "pcapFreePercent": (10, 50)}
FAMILIES = {
    "alerts": {"prefix": "wazuh-alerts-", "pattern": "wazuh-alerts-*",
               "policy": "xdr-retention-alerts", "days_key": "alertsDays"},
    "archives": {"prefix": "wazuh-archives-", "pattern": "wazuh-archives-*",
                 "policy": "xdr-retention-archives", "days_key": "archivesDays"},
}

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def load_env_file(path):
    env = {}
    try:
        for line in open(path):
            line = line.strip()
            if "=" in line and not line.startswith("#"):
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    except FileNotFoundError:
        pass
    return env


def write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)
    os.chmod(path, 0o644)


# ─────────────────────────── settings ───────────────────────────

def load_settings():
    settings = dict(DEFAULTS)
    warnings = []
    try:
        raw = json.load(open(SETTINGS_FILE))
    except FileNotFoundError:
        warnings.append("settings file not found — defaults in use "
                        "(the dashboard writes it when retention is saved)")
        raw = {}
    except Exception as e:
        warnings.append(f"settings file unreadable ({str(e)[:80]}) — defaults in use")
        raw = {}
    for key, (lo, hi) in RANGES.items():
        if key in raw:
            v = raw[key]
            if isinstance(v, bool) or not isinstance(v, int):
                warnings.append(f"{key}={v!r} is not an integer — default {DEFAULTS[key]} used")
            elif not (lo <= v <= hi):
                warnings.append(f"{key}={v} out of range {lo}–{hi} — default {DEFAULTS[key]} used")
            else:
                settings[key] = v
    return settings, warnings


# ─────────────────── indexer filesystem scan ───────────────────

DAILY_RE = re.compile(r"(wazuh-(?:alerts|archives)-\d\.x-\d{4}\.\d{2}\.\d{2})")


def _index_meta(uuid_dir):
    """(name, creation_ms) from the index's own state files, else (None, None)."""
    state_files = glob.glob(os.path.join(uuid_dir, "_state", "state-*.st"))
    if not state_files:
        return None, None
    def state_no(p):
        m = re.search(r"state-(\d+)\.st", p)
        return int(m.group(1)) if m else 0
    state_files.sort(key=state_no)
    try:
        raw = open(state_files[-1], "rb").read().decode("latin-1")
    except Exception:
        return None, None
    name = None
    m = DAILY_RE.search(raw)
    if m:
        name = m.group(1)
    else:
        pm = re.search(r"index\.provided_name(.)(.{1,90})", raw)
        if pm:
            seg = pm.group(2)
            nm = re.match(r"([A-Za-z0-9._\-]+)", seg)
            if nm:
                name = nm.group(1)
                dm = re.search(r"\{(\d{4}\.\d{2}\.\d{2})", seg)
                if dm:
                    name = name + dm.group(1)
    created = None
    c = re.search(r"index\.creation_date(.)(\d{12,})", raw)
    if c:
        created = int(c.group(2))
    return name, created


def scan_indices():
    """All wazuh-* indices on local disk: [{name, family, bytes, createdMs}]."""
    out = []
    for uuid_dir in glob.glob(os.path.join(INDEXER_DATA, "*", "indices", "*")):
        name, created = _index_meta(uuid_dir)
        if not name:
            continue
        family = None
        for fam, cfg in FAMILIES.items():
            if name.startswith(cfg["prefix"]):
                family = fam
        if name.startswith("wazuh-states-"):
            family = "states"
        if family is None:
            continue
        try:
            size = int(subprocess.check_output(["du", "-sb", uuid_dir]).split()[0])
        except Exception:
            size = 0
        out.append({"name": name, "family": family, "bytes": size, "createdMs": created})
    return out


def _gb(b):
    return round(b / 1e9, 3)


def _mount_of(path):
    """Longest mount point from /proc/self/mounts containing path."""
    best = "/"
    try:
        for line in open("/proc/self/mounts"):
            parts = line.split()
            if len(parts) >= 2:
                mp = parts[1]
                if (path == mp or path.startswith(mp.rstrip("/") + "/")) and len(mp) >= len(best):
                    best = mp
    except Exception:
        pass
    return best


def build_disk(indices):
    notes = []
    mounts, seen_mounts = [], set()
    for path in ("/", "/var/lib/wazuh-indexer", "/opt/arkime/raw"):
        try:
            st = os.statvfs(path)
        except Exception:
            continue
        mount = _mount_of(path)
        if mount in seen_mounts:
            continue
        seen_mounts.add(mount)
        total = st.f_blocks * st.f_frsize
        avail = st.f_bavail * st.f_frsize
        used = total - avail  # df-style: reserved blocks count as used
        mounts.append({"mount": mount, "totalGb": _gb(total), "usedGb": _gb(used),
                       "freeGb": _gb(avail),
                       "pct": round(100.0 * used / total, 1) if total else 0})
    fam_bytes = {"alerts": 0, "archives": 0, "states": 0}
    for idx in indices:
        fam_bytes[idx["family"]] = fam_bytes.get(idx["family"], 0) + idx["bytes"]
    # PCAP usage
    pcap_gb = None
    pcap_dir = "/opt/arkime/raw"
    try:
        for line in open(ARKIME_CONF):
            m = re.match(r"\s*pcapDir\s*=\s*(\S+)", line)
            if m:
                pcap_dir = m.group(1)
                break
    except Exception:
        pass
    try:
        pcap_bytes = int(subprocess.check_output(["du", "-sb", pcap_dir]).split()[0])
        pcap_gb = _gb(pcap_bytes)
    except Exception as e:
        notes.append(f"pcap dir size unavailable: {str(e)[:80]}")
    # growth/day: completed daily indices (alerts+archives), last 7 dates
    today = dt.datetime.now(dt.timezone.utc).strftime("%Y.%m.%d")
    by_date = {}
    for idx in indices:
        if idx["family"] in ("alerts", "archives"):
            m = re.search(r"-(\d{4}\.\d{2}\.\d{2})$", idx["name"])
            if m and m.group(1) != today:
                by_date[m.group(1)] = by_date.get(m.group(1), 0) + idx["bytes"]
    growth = None
    if by_date:
        dates = sorted(by_date)[-7:]
        growth = sum(by_date[d] for d in dates) / len(dates)
        notes.append("growthPerDayGb = mean combined size of the last "
                     f"{len(dates)} completed daily alerts/archives indices "
                     "(today excluded — still being written)")
    else:
        notes.append("no completed daily indices yet — growth estimate unavailable")
    root = mounts[0] if mounts else None
    days_left = None
    if growth and root and root["freeGb"]:
        days_left = round(root["freeGb"] / _gb(growth), 1)
    disk = {
        "generatedAt": now_iso(),
        "mounts": mounts,
        "indices": {"alertsGb": _gb(fam_bytes.get("alerts", 0)),
                    "archivesGb": _gb(fam_bytes.get("archives", 0)),
                    "statesGb": _gb(fam_bytes.get("states", 0))},
        "indexerTotalGb": _gb(sum(fam_bytes.values())),
        "pcapGb": pcap_gb,
        "pcapDir": pcap_dir,
        "growthPerDayGb": _gb(growth) if growth else None,
        "daysLeftEstimate": days_left,
        "notes": notes,
    }
    return disk


# ─────────────────────────── ISM ───────────────────────────

def http_req(url, user, pw, method="GET", payload=None, extra_headers=None):
    data = json.dumps(payload).encode() if payload is not None else None
    headers = {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode(),
               "Content-Type": "application/json"}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
            body = r.read()
            return r.status, json.loads(body) if body else {}
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read())
        except Exception:
            return e.code, {}
    except Exception as e:
        return -1, {"error": str(e)[:120]}


def admin_credentials():
    """(url, user, pw) or (url, None, reason)."""
    adm = load_env_file(ADMIN_ENV_FILE)
    url = adm.get("INDEXER_URL", "https://127.0.0.1:9200").rstrip("/")
    user = adm.get("INDEXER_ADMIN_USER", "")
    pw = adm.get("INDEXER_ADMIN_PASS", "")
    if not user or not pw or pw == "CHANGE_ME":
        return url, None, ("indexer admin credentials not configured in "
                           "/opt/retention/retention.env — ISM cannot be managed yet")
    return url, (user, pw), ""


def readonly_probe_detail():
    """Evidence for the blocked state: what the read-only dashboard user gets."""
    env = load_env_file("/etc/xdr.env")
    url = env.get("WAZUH_INDEXER_URL", "https://127.0.0.1:9200").rstrip("/")
    user, pw = env.get("WAZUH_INDEXER_USER", ""), env.get("WAZUH_INDEXER_PASS", "")
    if not user:
        return ""
    code, _ = http_req(url + "/_plugins/_ism/policies", user, pw)
    return f" (read-only user '{user}' gets HTTP {code} on GET /_plugins/_ism/policies)"


def ism_policy_body(fam_cfg, days):
    return {
        "policy": {
            "description": f"CyberTitan XDR retention: delete {fam_cfg['pattern']} "
                           f"indices {days} days after creation.",
            "default_state": "hot",
            "states": [
                {"name": "hot", "actions": [],
                 "transitions": [{"state_name": "delete",
                                  "conditions": {"min_index_age": f"{days}d"}}]},
                {"name": "delete", "actions": [{"delete": {}}], "transitions": []},
            ],
            "ism_template": [{"index_patterns": [fam_cfg["pattern"]], "priority": 100}],
        }
    }


def apply_ism_family(fam, cfg, days, indices, url, creds):
    """Returns {ok, blocked?, detail}. Never deletes anything itself."""
    if creds is None:
        return {"ok": False, "blocked": True,
                "detail": "blocked — " + admin_credentials()[2] + readonly_probe_detail()}
    user, pw = creds
    fam_indices = [i for i in indices if i["family"] == fam]
    now_ms = dt.datetime.now(dt.timezone.utc).timestamp() * 1000
    older, young = [], []
    for idx in fam_indices:
        created = idx["createdMs"]
        if created is None:
            m = re.search(r"-(\d{4})\.(\d{2})\.(\d{2})$", idx["name"])
            if m:
                created = dt.datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)),
                                      tzinfo=dt.timezone.utc).timestamp() * 1000
        age_days = (now_ms - created) / 86400000 if created else 0
        (older if age_days > days else young).append(idx["name"])
    # 1) define / update the policy — ISM updates need the optimistic-
    # concurrency QUERY PARAMS (an If-Match header is ignored -> HTTP 409)
    pol_url = f"{url}/_plugins/_ism/policies/{cfg['policy']}"
    code, cur = http_req(pol_url, user, pw)
    put_url = pol_url
    if code == 200 and "_seq_no" in cur:
        put_url = (f"{pol_url}?if_seq_no={cur['_seq_no']}"
                   f"&if_primary_term={cur['_primary_term']}")
    code, resp = http_req(put_url, user, pw, method="PUT",
                          payload=ism_policy_body(cfg, days))
    if code not in (200, 201):
        return {"ok": False,
                "detail": f"policy write failed: PUT {cfg['policy']} -> HTTP {code} "
                          f"{str(resp)[:160]}"}
    # 2) attach to existing indices that are YOUNGER than the retention age
    attached, failed = [], []
    for name in young:
        # skip indices that already carry this policy (explain check) —
        # re-running add on them fails and would poison the status
        ec, ex = http_req(f"{url}/_plugins/_ism/explain/{name}", user, pw)
        if ec == 200 and (ex.get(name) or {}).get("policy_id") == cfg["policy"]:
            attached.append(name)
            continue
        c, r = http_req(f"{url}/_plugins/_ism/add/{name}", user, pw, method="POST",
                        payload={"policy_id": cfg["policy"]})
        if c == 200 and not r.get("failures"):
            attached.append(name)
        else:
            failed.append(name)
    detail = (f"policy {cfg['policy']} defined ({days}d delete, ism_template covers "
              f"new {cfg['pattern']} indices); attached to {len(attached)} existing "
              f"indices younger than {days}d")
    if failed:
        detail += f"; attach failed for {len(failed)}: {', '.join(failed[:5])}"
    if older:
        detail += (f"; NOT attached to {len(older)} indices already older than {days}d "
                   f"(oldest first: {', '.join(older[:5])}) — raising {cfg['days_key']} "
                   f"or removing those indices via the indexer console is a human decision")
    return {"ok": not failed, "detail": detail,
            "attachedCount": len(attached), "skippedOlder": older}


# ─────────────────────────── Arkime ───────────────────────────

def apply_arkime(pct):
    want = f"{pct}%"
    try:
        lines = open(ARKIME_CONF).read().splitlines(keepends=True)
    except Exception as e:
        return {"ok": False, "detail": f"cannot read {ARKIME_CONF}: {str(e)[:100]}"}
    idx, current = None, None
    for i, line in enumerate(lines):
        m = re.match(r"^(\s*freeSpaceG\s*=\s*)(\S+)", line)
        if m:
            idx, current = i, m.group(2)
            break
    if idx is None:
        return {"ok": False, "detail": "freeSpaceG not found in Arkime config — no change made"}
    if current == want:
        return {"ok": True, "detail": f"freeSpaceG already {want} — no change",
                "freeSpaceG": want, "changed": False}
    os.makedirs(BACKUP_DIR, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d-%H%M%S")
    backup_path = os.path.join(BACKUP_DIR, f"config.ini.{stamp}")
    with open(backup_path, "w") as f:
        f.writelines(lines)
    lines[idx] = re.sub(r"^(\s*freeSpaceG\s*=\s*)\S+", r"\g<1>" + want, lines[idx])
    with open(ARKIME_CONF, "w") as f:
        f.writelines(lines)
    verify = None
    for line in open(ARKIME_CONF):
        m = re.match(r"^\s*freeSpaceG\s*=\s*(\S+)", line)
        if m:
            verify = m.group(1)
            break
    if verify != want:
        return {"ok": False, "detail": f"write attempted but re-read shows {verify!r}"}
    return {"ok": True, "changed": True, "freeSpaceG": want,
            "detail": f"freeSpaceG {current} -> {want} (backup: {backup_path}); "
                      f"takes effect on next Arkime capture start — capture was NOT restarted"}


# ─────────────────────────── apply / main ───────────────────────────

def apply_all():
    os.makedirs(OUT_DIR, exist_ok=True)
    settings, warnings = load_settings()
    indices = scan_indices()
    disk = build_disk(indices)
    write_json(os.path.join(OUT_DIR, "disk.json"), disk)
    url, creds, _ = admin_credentials()
    ism = {}
    for fam, cfg in FAMILIES.items():
        ism[fam] = apply_ism_family(fam, cfg, settings[cfg["days_key"]], indices, url, creds)
    ark = apply_arkime(settings["pcapFreePercent"])
    blocked = [f for f, r in ism.items() if r.get("blocked")]
    parts = []
    for fam, r in ism.items():
        parts.append(f"{fam}: {'ok' if r['ok'] else 'BLOCKED' if r.get('blocked') else 'failed'}")
    parts.append(f"arkime: {'ok' if ark['ok'] else 'failed'}")
    message = "Retention apply complete — " + "; ".join(parts) + "."
    if blocked:
        message += " ISM is waiting for indexer admin credentials in /opt/retention/retention.env."
    status = {
        "appliedAt": now_iso(),
        "settings": settings,
        "settingsWarnings": warnings,
        "ism": ism,
        "arkime": ark,
        "disk": {"alertsGb": disk["indices"]["alertsGb"],
                 "archivesGb": disk["indices"]["archivesGb"],
                 "statesGb": disk["indices"]["statesGb"],
                 "pcapGb": disk["pcapGb"],
                 "growthPerDayGb": disk["growthPerDayGb"],
                 "daysLeftEstimate": disk["daysLeftEstimate"]},
        "message": message,
    }
    write_json(os.path.join(OUT_DIR, "status.json"), status)
    print(message)
    return status


def snapshot():
    os.makedirs(OUT_DIR, exist_ok=True)
    indices = scan_indices()
    disk = build_disk(indices)
    write_json(os.path.join(OUT_DIR, "disk.json"), disk)
    print(f"disk.json refreshed: alerts={disk['indices']['alertsGb']}GB "
          f"archives={disk['indices']['archivesGb']}GB pcap={disk['pcapGb']}GB "
          f"growth/day={disk['growthPerDayGb']}GB daysLeft={disk['daysLeftEstimate']}")
    return disk


def process_requests(status=None, error=None):
    """Answer every pending request file with the outcome of ONE apply."""
    os.makedirs(REQ_DIR, exist_ok=True)
    os.makedirs(RES_DIR, exist_ok=True)
    for name in sorted(os.listdir(REQ_DIR)):
        if not name.endswith(".json"):
            continue
        rid = name[:-5]
        if error is not None:
            result = {"ok": False, "message": f"Retention apply failed: {str(error)[:200]}"}
        else:
            ism_blocked = any(r.get("blocked") for r in status["ism"].values())
            result = {"ok": True, "message": status["message"], "ismBlocked": ism_blocked,
                      "appliedAt": status["appliedAt"]}
        write_json(os.path.join(RES_DIR, rid + ".json"), result)
        os.unlink(os.path.join(REQ_DIR, name))
        print(rid, result["ok"])


def main():
    if "--snapshot" in sys.argv:
        snapshot()
        return
    # --apply (default): take a simple lock so path-unit + manual runs don't collide
    os.makedirs(RETENTION_DIR, exist_ok=True)
    try:
        fd = os.open(LOCK_FILE, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        os.close(fd)
    except FileExistsError:
        print("another retention apply is already running — exiting")
        return
    try:
        try:
            status = apply_all()
            process_requests(status=status)
        except Exception as e:
            process_requests(error=e)
            raise
    finally:
        try:
            os.unlink(LOCK_FILE)
        except FileNotFoundError:
            pass


if __name__ == "__main__":
    main()
