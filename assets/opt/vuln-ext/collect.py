#!/usr/bin/env python3
"""CyberTitan XDR — external vulnerability source collector (OSV + CISA KEV).

Cross-checks agent package inventories (Wazuh API syscollector) against
OSV.dev (Debian/Ubuntu/GHSA data) and flags CISA Known Exploited
Vulnerabilities. Only findings NOT already reported by the primary Wazuh
vulnerability feed are kept — this source exists to fill the primary
feed's gaps (e.g. PHP on Kali, which the primary feed matches zero of).

Modes: (default) scheduled run, respects the enabled setting
       --force    run even if disabled
       --process  handle dashboard sync-request files (forced run)
Outputs under /var/lib/xdr/vuln-ext/: findings.json, kev.json, status.json
"""
import base64
import datetime as dt
import json
import os
import ssl
import sys
import time
import urllib.request

STATE_DIR = "/var/lib/xdr"
OUT_DIR = os.path.join(STATE_DIR, "vuln-ext")
REQ_DIR = os.path.join(STATE_DIR, "vuln-ext-requests")
RES_DIR = os.path.join(STATE_DIR, "vuln-ext-results")
SETTINGS_FILE = os.path.join(STATE_DIR, "vuln-ext-settings.json")
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
MAX_FINDINGS = 500
SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "moderate": 3, "low": 2,
            "unimportant": 1, "negligible": 1, "": 0, "unknown": 0}

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def load_env():
    env = {}
    for line in open("/etc/xdr.env"):
        line = line.strip()
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            env[k] = v.strip().strip('"')
    return env


ENV = load_env()


DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}),
                                     urllib.request.HTTPSHandler(context=CTX))


def http_json(url, payload=None, headers=None, timeout=60, direct=False, retries=1):
    data = json.dumps(payload).encode() if payload is not None else None
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, data=data, method="POST" if data else "GET",
                                         headers=headers or {"Content-Type": "application/json"})
            if direct:
                with DIRECT.open(req, timeout=timeout) as r:
                    return json.loads(r.read())
            with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
                return json.loads(r.read())
        except Exception as e:
            last = e
            if attempt < retries:
                time.sleep(5 * (attempt + 1))
    raise last


class WazuhApi:
    def __init__(self):
        self.base = ENV.get("WAZUH_API_URL", "").rstrip("/")
        req = urllib.request.Request(self.base + "/security/user/authenticate?raw=true",
                                     method="POST",
                                     headers={"Authorization": "Basic " + base64.b64encode(
                                         (ENV.get("WAZUH_USER", "") + ":" + ENV.get("WAZUH_PASS", "")).encode()).decode()})
        with urllib.request.urlopen(req, context=CTX, timeout=20) as r:
            self.tok = r.read().decode().strip()

    def get(self, path):
        req = urllib.request.Request(self.base + path, headers={"Authorization": "Bearer " + self.tok})
        with urllib.request.urlopen(req, context=CTX, timeout=60) as r:
            return json.loads(r.read())

    def agents(self):
        d = self.get("/agents?limit=50")
        return [a for a in (d.get("data") or {}).get("affected_items", []) if a["id"] != "000"]

    def packages(self, agent_id):
        out, offset = [], 0
        while True:
            d = self.get(f"/syscollector/{agent_id}/packages?limit=500&offset={offset}")
            items = (d.get("data") or {}).get("affected_items", [])
            out += items
            total = (d.get("data") or {}).get("total_affected_items", len(out))
            offset += len(items)
            if not items or offset >= total:
                return out


def ecosystems_for(agent):
    osinfo = agent.get("os") or {}
    name = (osinfo.get("name") or "").lower()
    platform = (osinfo.get("platform") or "").lower()
    version = (osinfo.get("version") or "").strip()
    if "ubuntu" in name or platform == "ubuntu":
        return [f"Ubuntu:{version}:LTS"] if version else ["Ubuntu:22.04:LTS"]
    # Debian family (Debian, Kali, Mint LMDE...): query both current trees —
    # version-based matching keeps cross-release false positives out.
    return ["Debian:12", "Debian:13"]


def primary_matches():
    """(agentId, cve, package) already reported by the Wazuh feed."""
    base = ENV.get("VULN_INDEXER_URL", "").rstrip("/")
    if not base:
        return set()
    auth = "Basic " + base64.b64encode(
        (ENV.get("VULN_INDEXER_USER", "") + ":" + ENV.get("VULN_INDEXER_PASS", "")).encode()).decode()
    found = set()
    try:
        after = None
        while True:
            payload = {"size": 1000, "_source": ["agent.id", "vulnerability.id", "package.name"],
                       "sort": [{"_id": "asc"}]}
            if after:
                payload["search_after"] = after
            r = http_json(base + "/wazuh-states-vulnerabilities-*/_search", payload,
                          {"Authorization": auth, "Content-Type": "application/json"})
            hits = (r.get("hits") or {}).get("hits", [])
            if not hits:
                break
            for h in hits:
                s = h.get("_source") or {}
                found.add(((s.get("agent") or {}).get("id", ""),
                           (s.get("vulnerability") or {}).get("id", ""),
                           (s.get("package") or {}).get("name", "")))
                after = h.get("sort")
            if len(hits) < 1000:
                break
    except Exception:
        return set()
    return found


def fetch_kev():
    d = http_json(KEV_URL, timeout=90, direct=True, retries=3)
    kev = {}
    for v in d.get("vulnerabilities", []):
        kev[v["cveID"]] = {"dateAdded": v.get("dateAdded", ""),
                           "dueDate": v.get("dueDate", ""),
                           "ransomware": v.get("knownRansomwareCampaignUse", "")}
    return kev


def normalize_cve(entry):
    for a in entry.get("aliases", []) or []:
        if a.startswith("CVE-"):
            return a
    eid = entry.get("id", "")
    for pref in ("DEBIAN-", "UBUNTU-"):
        if eid.startswith(pref):
            eid = eid[len(pref):]
    return eid if eid.startswith("CVE-") else entry.get("id", "")


def run(force=False):
    started = time.time()
    os.makedirs(OUT_DIR, exist_ok=True)
    settings = {"enabled": True}
    try:
        settings = {**settings, **json.load(open(SETTINGS_FILE))}
    except Exception:
        pass
    if not settings.get("enabled", True) and not force:
        status = {"lastRun": dt.datetime.now(dt.timezone.utc).isoformat(), "ok": True,
                  "message": "External sources disabled — skipped.", "findings": 0}
        json.dump(status, open(os.path.join(OUT_DIR, "status.json"), "w"), indent=1)
        print(status["message"])
        return status

    api = WazuhApi()
    agents = api.agents()
    kev = fetch_kev()
    json.dump(kev, open(os.path.join(OUT_DIR, "kev.json"), "w"))
    os.chmod(os.path.join(OUT_DIR, "kev.json"), 0o644)

    # build OSV queries: (agent, package, version, ecosystem)
    queries, owners = [], []
    for a in agents:
        ecos = ecosystems_for(a)
        seen = set()
        for pkg in api.packages(a["id"]):
            name = (pkg.get("name") or "").strip()
            version = (pkg.get("version") or "").strip()
            if not name or not version or (name, version) in seen:
                continue
            seen.add((name, version))
            for eco in ecos:
                queries.append({"package": {"name": name, "ecosystem": eco}, "version": version})
                owners.append((a["id"], a.get("name", ""), name, version))
    print(f"agents={len(agents)} osv-queries={len(queries)}", flush=True)

    # querybatch in chunks of 1000
    matched = {}  # (agentId, package, vulnId) -> owner tuple
    for i in range(0, len(queries), 1000):
        chunk = queries[i:i + 1000]
        r = http_json(OSV_BATCH, {"queries": chunk}, timeout=120, direct=True, retries=3)
        for idx, res in enumerate(r.get("results", [])):
            for v in res.get("vulns", []):
                aid, aname, pname, pver = owners[i + idx]
                matched[(aid, pname, v["id"])] = (aid, aname, pname, pver, v["id"])
    print(f"osv matches (pre-dedupe): {len(matched)}", flush=True)

    # fetch details for unique vuln ids, KEV + newest first (parallel:
    # sequential TLS-per-request fetches were far too slow)
    def detail_priority(vid):
        cve = vid.replace("DEBIAN-", "").replace("UBUNTU-", "")
        return (0 if cve in kev else 1, vid)
    unique_ids = sorted({m[4] for m in matched.values()}, key=detail_priority)
    details = {}

    def fetch_one(vid):
        try:
            return vid, http_json(OSV_VULN + vid, timeout=30, direct=True, retries=2)
        except Exception:
            return vid, {}

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=16) as pool:
        for vid, entry in pool.map(fetch_one, unique_ids[:900]):
            details[vid] = entry
    print(f"details fetched: {len(details)}", flush=True)

    primary = primary_matches()
    findings, seen_keys = [], set()
    for (aid, aname, pname, pver, vid) in matched.values():
        entry = details.get(vid, {})
        cve = normalize_cve(entry) if entry else vid.replace("DEBIAN-", "").replace("UBUNTU-", "")
        if not cve.startswith("CVE-"):
            continue  # advisory records (DSA/USN) duplicate the CVE findings
        key = (aid, cve, pname)
        if key in seen_keys or (aid, cve, pname) in primary:
            continue
        seen_keys.add(key)
        sev = ""
        if entry:
            sev = ((entry.get("database_specific") or {}).get("severity") or "").lower()
            if not sev:
                for s in entry.get("severity", []) or []:
                    if s.get("type", "").startswith("CVSS"):
                        sev = "scored"
                        break
        findings.append({
            "agentId": aid, "agentName": aname, "package": pname, "version": pver,
            "cve": cve, "severity": sev, "kev": cve in kev,
            "kevDate": (kev.get(cve) or {}).get("dateAdded", ""),
            "summary": (entry.get("summary") or (entry.get("details") or "")[:280]) if entry else "",
            "references": [r.get("url", "") for r in (entry.get("references", []) if entry else [])][:3],
            "source": "OSV",
        })
    findings.sort(key=lambda f: (0 if f["kev"] else 1,
                                 -SEV_RANK.get(f["severity"], 0),
                                 f["cve"]), reverse=False)
    # kev first, then severity desc, then newest cve first within band
    findings.sort(key=lambda f: (not f["kev"], -SEV_RANK.get(f["severity"], 0),
                                 [-ord(c) for c in f["cve"]]))
    findings = findings[:MAX_FINDINGS]
    out = {"generatedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
           "enabled": True,
           "counts": {"total": len(findings),
                      "kev": sum(1 for f in findings if f["kev"]),
                      "byAgent": {}},
           "findings": findings}
    for f in findings:
        out["counts"]["byAgent"][f["agentId"]] = out["counts"]["byAgent"].get(f["agentId"], 0) + 1
    json.dump(out, open(os.path.join(OUT_DIR, "findings.json"), "w"), indent=1)
    os.chmod(os.path.join(OUT_DIR, "findings.json"), 0o644)
    status = {"lastRun": out["generatedAt"], "ok": True,
              "message": f"Sync complete: {len(findings)} supplemental findings "
                         f"({out['counts']['kev']} KEV) across {len(agents)} endpoints.",
              "findings": len(findings), "durationS": round(time.time() - started)}
    json.dump(status, open(os.path.join(OUT_DIR, "status.json"), "w"), indent=1)
    os.chmod(os.path.join(OUT_DIR, "status.json"), 0o644)
    print(status["message"])
    return status


def process_requests():
    os.makedirs(REQ_DIR, exist_ok=True)
    os.makedirs(RES_DIR, exist_ok=True)
    for name in sorted(os.listdir(REQ_DIR)):
        if not name.endswith(".json"):
            continue
        rid = name[:-5]
        try:
            st = run(force=True)
            result = {"ok": True, "message": st["message"]}
        except Exception as e:
            result = {"ok": False, "message": f"Sync failed: {str(e)[:200]}"}
        json.dump(result, open(os.path.join(RES_DIR, rid + ".json"), "w"))
        os.unlink(os.path.join(REQ_DIR, name))
        print(rid, result["ok"])


if __name__ == "__main__":
    if "--process" in sys.argv:
        process_requests()
    else:
        try:
            run(force="--force" in sys.argv)
        except Exception as e:
            os.makedirs(OUT_DIR, exist_ok=True)
            json.dump({"lastRun": dt.datetime.now(dt.timezone.utc).isoformat(), "ok": False,
                       "message": f"Sync failed: {str(e)[:200]}", "findings": 0},
                      open(os.path.join(OUT_DIR, "status.json"), "w"), indent=1)
            print("FAILED:", e)
            sys.exit(1)
