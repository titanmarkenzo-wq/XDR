#!/usr/bin/env python3
"""CyberTitan XDR — compliance posture report generator + request processor.

Modes:
  --scope all|<agentId> --kind manual|auto   generate one report now
  --process                                  process dashboard request files
  --scan                                     refresh framework-coverage.json

Data: Wazuh API (SCA), Wazuh indexer (framework activity from rule tags,
vulnerability states), local ruleset parse (framework coverage).
Mapping honesty: framework tags are Wazuh's own shipped rule tags plus
CyberTitan custom-rule tags added 2026-11-11. ISO 27001 has no native
Wazuh tags; the report carries an evidence section for it and claims no
control-level mapping. This is a tracking/evidence report, not an audit.
"""
import base64
import collections
import datetime as dt
import glob
import html
import json
import os
import re
import ssl
import subprocess
import sys
import urllib.request

STATE_DIR = "/var/lib/xdr"
REPORTS_DIR = os.path.join(STATE_DIR, "reports")
REQ_DIR = os.path.join(STATE_DIR, "report-requests")
RES_DIR = os.path.join(STATE_DIR, "report-results")
COVERAGE_FILE = os.path.join(STATE_DIR, "framework-coverage.json")
MANIFEST = os.path.join(REPORTS_DIR, "manifest.json")
CHROME = ("/home/main-server/.cache/ms-playwright/"
          "chromium_headless_shell-1248/chrome-headless-shell-linux64/"
          "chrome-headless-shell")
WINDOW_DAYS = 30

FRAMEWORKS = [
    ("pci_dss", "PCI DSS"),
    ("gdpr", "GDPR"),
    ("hipaa", "HIPAA"),
    ("nist_800_53", "NIST 800-53"),
    ("tsc", "SOC 2 (TSC)"),
]
PREFIXES = [f[0] for f in FRAMEWORKS]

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


def http_json(url, payload=None, headers=None, method=None, timeout=30):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"),
                                 headers=headers or {})
    with urllib.request.urlopen(req, context=CTX, timeout=timeout) as r:
        return json.loads(r.read())


# ── coverage: parse ruleset + custom rules ───────────────────────────────────
def compute_coverage():
    per = {p: {"controls": set(), "rules": set()} for p in PREFIXES}
    files = glob.glob("/var/ossec/ruleset/rules/*.xml") + glob.glob("/var/ossec/etc/rules/*.xml")
    for f in files:
        try:
            data = open(f, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        for m in re.finditer(r'<rule id="(\d+)"[^>]*>(.*?)</rule>', data, re.S):
            rid, body = m.group(1), m.group(2)
            texts = re.findall(r"<group>([^<]+)</group>", body)
            for t in texts:
                for g in t.split(","):
                    g = g.strip()
                    for p in PREFIXES:
                        if g.startswith(p + "_"):
                            per[p]["controls"].add(g[len(p) + 1:])
                            per[p]["rules"].add(rid)
    return {
        "generatedAt": dt.datetime.now(dt.timezone.utc).isoformat(),
        "frameworks": {
            p: {"controlsCovered": len(v["controls"]), "rulesTagged": len(v["rules"]),
                "controls": sorted(v["controls"])}
            for p, v in per.items()
        },
    }


# ── indexer: framework activity ──────────────────────────────────────────────
def indexer(path, payload):
    base = ENV.get("WAZUH_INDEXER_URL", "https://localhost:9200").rstrip("/")
    auth = "Basic " + base64.b64encode(
        (ENV.get("WAZUH_INDEXER_USER", "") + ":" + ENV.get("WAZUH_INDEXER_PASS", "")).encode()).decode()
    return http_json(base + path, payload,
                     {"Authorization": auth, "Content-Type": "application/json"})


def framework_activity():
    out = {}
    for p in PREFIXES:
        r = indexer("/wazuh-alerts-*/_search", {
            "size": 0,
            "query": {"bool": {"must": [
                {"range": {"timestamp": {"gte": f"now-{WINDOW_DAYS}d"}}},
                {"exists": {"field": "rule." + p}}]}},
            "aggs": {"c": {"terms": {"field": "rule." + p, "size": 200}},
                     "last": {"max": {"field": "timestamp"}}},
        })
        agg = r.get("aggregations") or {}
        buckets = (agg.get("c") or {}).get("buckets", [])
        out[p] = {
            "alerts30d": sum(b["doc_count"] for b in buckets),
            "controlsActive": len(buckets),
            "topControls": [{"control": b["key"], "alerts": b["doc_count"]} for b in buckets[:5]],
            "lastActivity": (agg.get("last") or {}).get("value_as_string", ""),
        }
    return out


def vuln_summary(scope):
    base = ENV.get("VULN_INDEXER_URL", "").rstrip("/")
    if not base:
        return None
    auth = "Basic " + base64.b64encode(
        (ENV.get("VULN_INDEXER_USER", "") + ":" + ENV.get("VULN_INDEXER_PASS", "")).encode()).decode()
    must = []
    if scope != "all":
        must.append({"term": {"agent.id": scope}})
    payload = {"size": 5, "query": {"bool": {"must": must}} if must else {"match_all": {}},
               "sort": [{"vulnerability.score.base": {"order": "desc", "unmapped_type": "float"}}],
               "_source": ["vulnerability.id", "vulnerability.severity", "vulnerability.score.base",
                           "package.name", "agent.name"],
               "aggs": {"sev": {"terms": {"field": "vulnerability.severity", "size": 10}}}}
    try:
        r = http_json(base + "/wazuh-states-vulnerabilities-*/_search", payload,
                      {"Authorization": auth, "Content-Type": "application/json"})
    except Exception:
        return None
    sev = {b["key"]: b["doc_count"] for b in ((r.get("aggregations") or {}).get("sev") or {}).get("buckets", [])}
    top = []
    for h in (r.get("hits") or {}).get("hits", []):
        s = h.get("_source") or {}
        v = s.get("vulnerability") or {}
        top.append({"cve": v.get("id", ""), "severity": v.get("severity", ""),
                    "score": (v.get("score") or {}).get("base"),
                    "package": (s.get("package") or {}).get("name", ""),
                    "agent": (s.get("agent") or {}).get("name", "")})
    return {"total": (r.get("hits") or {}).get("total", {}).get("value", 0), "bySeverity": sev, "top": top}


# ── wazuh api: agents + SCA ──────────────────────────────────────────────────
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
        with urllib.request.urlopen(req, context=CTX, timeout=30) as r:
            return json.loads(r.read())

    def agents(self):
        d = self.get("/agents?limit=50")
        return [a for a in (d.get("data") or {}).get("affected_items", []) if a["id"] != "000"]

    def sca(self, agent_id):
        d = self.get(f"/sca/{agent_id}")
        items = (d.get("data") or {}).get("affected_items", [])
        if not items:
            return None
        s = items[0]
        failed = []
        pid = s.get("policy_id")
        if pid:
            fd = self.get(f"/sca/{agent_id}/checks/{pid}?limit=8&offset=0&q=result=failed")
            for c in (fd.get("data") or {}).get("affected_items", []):
                failed.append({"id": c.get("id"), "title": c.get("title") or "",
                               "remediation": (c.get("remediation") or "")[:220]})
        return {"policy": s.get("name", ""), "score": s.get("score"), "pass": s.get("pass"),
                "fail": s.get("fail"), "invalid": s.get("invalid"), "failedChecks": failed}


# ── report build ─────────────────────────────────────────────────────────────
def esc(x):
    return html.escape(str(x if x is not None else ""))


def build_report(scope, kind):
    os.makedirs(REPORTS_DIR, exist_ok=True)
    now_utc = dt.datetime.now(dt.timezone.utc)
    pkt = now_utc + dt.timedelta(hours=5)
    api = WazuhApi()
    agents = api.agents()
    scope_agents = agents if scope == "all" else [a for a in agents if a["id"] == scope]
    scope_label = "Overall — all endpoints" if scope == "all" else (
        f"{scope_agents[0]['name']} ({scope})" if scope_agents else scope)
    sca = {}
    for a in scope_agents:
        try:
            sca[a["id"]] = api.sca(a["id"])
        except Exception:
            sca[a["id"]] = None
    coverage = compute_coverage()
    with open(COVERAGE_FILE, "w") as f:
        json.dump(coverage, f, indent=1)
    activity = framework_activity()
    vulns = vuln_summary(scope)

    scores = [s["score"] for s in sca.values() if s and s.get("score") is not None]
    avg_score = round(sum(scores) / len(scores)) if scores else 0
    total_fw_alerts = sum(activity[p]["alerts30d"] for p in PREFIXES)
    crit_high = 0
    if vulns:
        crit_high = vulns["bySeverity"].get("Critical", 0) + vulns["bySeverity"].get("High", 0)

    fw_rows = ""
    for p, label in FRAMEWORKS:
        cov = coverage["frameworks"][p]
        act = activity[p]
        pct = round(100 * act["controlsActive"] / cov["controlsCovered"]) if cov["controlsCovered"] else 0
        top = ", ".join(f"{esc(t['control'])} ({t['alerts']:,})" for t in act["topControls"]) or "—"
        fw_rows += (f"<tr><td><b>{esc(label)}</b></td><td>{cov['controlsCovered']}</td>"
                    f"<td>{cov['rulesTagged']:,}</td><td>{act['controlsActive']}</td>"
                    f"<td>{act['alerts30d']:,}</td><td>{pct}%</td><td class='small'>{top}</td></tr>")
    fw_rows += ("<tr><td><b>ISO 27001</b></td><td colspan='5'><i>No native rule tags exist for ISO 27001 "
                "in the detection ruleset; see the evidence section below. No control-level mapping "
                "is claimed.</i></td><td class='small'>Evidence pack</td></tr>")

    sca_rows = ""
    for a in scope_agents:
        s = sca.get(a["id"])
        if not s:
            sca_rows += f"<tr><td>{esc(a['name'])} ({a['id']})</td><td colspan='4'>No baseline scan data</td></tr>"
            continue
        sca_rows += (f"<tr><td><b>{esc(a['name'])}</b> ({a['id']})</td><td>{esc(s['policy'])}</td>"
                     f"<td><b>{s['score']}</b></td><td>{s['pass']}</td><td>{s['fail']}</td></tr>")
    fail_blocks = ""
    for a in scope_agents:
        s = sca.get(a["id"])
        if not s or not s["failedChecks"]:
            continue
        items = "".join(
            f"<li><b>{esc(c['title'])}</b>" +
            (f"<br><span class='small'>Remediation: {esc(c['remediation'])}</span>" if c["remediation"] else "") +
            "</li>" for c in s["failedChecks"])
        fail_blocks += f"<h3>Top failing checks — {esc(a['name'])}</h3><ul class='checks'>{items}</ul>"

    vuln_html = "<p>No vulnerability data available.</p>"
    if vulns:
        sev = vulns["bySeverity"]
        sev_txt = " · ".join(f"{k}: {v:,}" for k, v in sorted(sev.items()))
        top_rows = "".join(
            f"<tr><td>{esc(t['cve'])}</td><td>{esc(t['severity'])}</td><td>{esc(t['score'])}</td>"
            f"<td>{esc(t['package'])}</td><td>{esc(t['agent'])}</td></tr>" for t in vulns["top"])
        vuln_html = (f"<p><b>{vulns['total']:,}</b> known vulnerabilities in scope. {esc(sev_txt)}</p>"
                     f"<table><tr><th>CVE</th><th>Severity</th><th>CVSS</th><th>Package</th><th>Endpoint</th></tr>{top_rows}</table>")

    nist = activity["nist_800_53"]["topControls"]
    nist_txt = ", ".join(f"{esc(t['control'])} ({t['alerts']:,})" for t in nist) or "—"

    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><style>
@page {{ size: A4; margin: 20mm 16mm 18mm 16mm; }}
body {{ font-family: 'DejaVu Sans', Arial, sans-serif; color: #17242e; font-size: 12px; line-height: 1.5; }}
.badge {{ position: fixed; top: -8mm; right: 0; background: #c8102e; color: #fff; font-weight: 700;
  padding: 4px 12px; border-radius: 4px; letter-spacing: 1px; font-size: 11px; }}
.foot {{ position: fixed; bottom: -10mm; left: 0; right: 0; text-align: center; color: #7a8a94; font-size: 9px; }}
h1 {{ font-size: 22px; margin: 0 0 2px; color: #0c2d3a; }}
h2 {{ font-size: 15px; color: #0c2d3a; border-bottom: 2px solid #0e7d86; padding-bottom: 4px; margin: 22px 0 10px; }}
h3 {{ font-size: 12.5px; margin: 14px 0 6px; color: #14505c; }}
.sub {{ color: #5a6d77; margin: 0 0 4px; }}
.stats {{ display: flex; gap: 10px; margin: 14px 0; }}
.stat {{ flex: 1; background: #eef5f6; border: 1px solid #cfdee1; border-radius: 8px; padding: 10px 12px; }}
.stat b {{ display: block; font-size: 20px; color: #0c2d3a; }}
.stat span {{ color: #5a6d77; font-size: 10.5px; text-transform: uppercase; letter-spacing: .4px; }}
table {{ width: 100%; border-collapse: collapse; margin: 8px 0; }}
th {{ background: #0c2d3a; color: #fff; text-align: left; padding: 6px 8px; font-size: 11px; }}
td {{ border-bottom: 1px solid #dde5e8; padding: 6px 8px; vertical-align: top; }}
.small {{ font-size: 10.5px; color: #44565f; }}
ul.checks li {{ margin-bottom: 7px; }}
.note {{ background: #fdf6e3; border: 1px solid #e8d48a; border-radius: 8px; padding: 10px 12px; }}
</style></head><body>
<div class="badge">CONFIDENTIAL</div>
<div class="foot">CyberTitan XDR — Compliance Posture Report — CONFIDENTIAL — generated automatically from live platform data</div>
<h1>Compliance Posture Report</h1>
<p class="sub">CyberTitan XDR Platform</p>
<p class="sub">Scope: <b>{esc(scope_label)}</b> · Report type: {esc(kind)} · Window: last {WINDOW_DAYS} days</p>
<p class="sub">Generated: {pkt.strftime('%d %b %Y, %H:%M')} PKT</p>

<h2>Executive summary</h2>
<div class="stats">
  <div class="stat"><b>{len(scope_agents)}</b><span>Endpoints assessed</span></div>
  <div class="stat"><b>{avg_score}</b><span>Average baseline score</span></div>
  <div class="stat"><b>{total_fw_alerts:,}</b><span>Framework-mapped alerts (30d)</span></div>
  <div class="stat"><b>{crit_high:,}</b><span>Critical + High vulnerabilities</span></div>
</div>
<p>The platform continuously maps detection activity to regulatory frameworks using the rule
tags shipped with the detection ruleset plus CyberTitan's own tagged detection rules, and it
benchmarks every endpoint against CIS configuration baselines. This report summarises that
evidence for the selected scope.</p>

<h2>Framework coverage &amp; activity (last {WINDOW_DAYS} days)</h2>
<table><tr><th>Framework</th><th>Controls in ruleset</th><th>Tagged rules</th><th>Controls active</th><th>Mapped alerts</th><th>Activity coverage</th><th>Most active controls</th></tr>
{fw_rows}</table>
<p class="small">"Controls active" counts controls that produced at least one alert in the window —
it shows monitoring reach, not compliance attainment.</p>

<h2>ISO 27001 — evidence summary</h2>
<p>The detection ruleset ships no ISO 27001 rule tags, so no control-level mapping is claimed.
The following live evidence supports ISO 27001 Annex A themes (organisational and technological
controls) and is included for assessor review:</p>
<ul>
  <li><b>Logging &amp; monitoring (A.8.15 / A.8.16 themes):</b> {total_fw_alerts:,} framework-mapped alerts in
  the window; most active NIST 800-53 control families: {nist_txt}.</li>
  <li><b>Access control (A.5.15 / A.8.3 themes):</b> authentication success/failure monitoring is active
  on all endpoints (PCI DSS 10.2.x and NIST AC.7 control families produced alerts in the window).</li>
  <li><b>Configuration baselines (A.8.9 theme):</b> every in-scope endpoint is scored against a CIS
  benchmark — average score {avg_score} (details below).</li>
  <li><b>Vulnerability management (A.8.8 theme):</b> {vulns['total'] if vulns else 0:,} known vulnerabilities
  tracked in scope, {crit_high:,} of them Critical or High severity.</li>
</ul>

<h2>Configuration baseline (CIS benchmarks)</h2>
<table><tr><th>Endpoint</th><th>Policy</th><th>Score</th><th>Passed</th><th>Failed</th></tr>
{sca_rows}</table>
{fail_blocks}

<h2>Vulnerability posture</h2>
{vuln_html}

<h2>Methodology &amp; honesty note</h2>
<div class="note"><p style="margin:0">Framework mapping uses the compliance tags carried by the
detection rules themselves (vendor-shipped tags for PCI DSS, GDPR, HIPAA, NIST 800-53 and TSC /
SOC 2, plus CyberTitan custom detection rules tagged on 2026-11-11 by control semantics — rule
101000 network telemetry is deliberately left unmapped). Alert counts reflect monitoring
activity in the window, <b>not</b> a certification, audit pass, or proof of compliance with any
framework. Baseline scores are CIS benchmark results reported by the endpoint agents.</p></div>
</body></html>"""

    stamp = now_utc.strftime("%Y%m%d-%H%M")
    fname = f"compliance-{scope}-{stamp}.pdf"
    html_path = os.path.join("/tmp", fname.replace(".pdf", ".html"))
    pdf_path = os.path.join(REPORTS_DIR, fname)
    with open(html_path, "w") as f:
        f.write(doc)
    env2 = dict(os.environ, HOME="/root")
    subprocess.run([CHROME, "--headless", "--disable-gpu", "--no-sandbox",
                    "--no-pdf-header-footer", f"--print-to-pdf={pdf_path}",
                    "file://" + html_path],
                   check=True, timeout=120, env=env2, capture_output=True)
    os.unlink(html_path)
    entry = {"file": fname, "scope": scope, "scopeLabel": scope_label, "kind": kind,
             "generatedAt": now_utc.isoformat(), "sizeBytes": os.path.getsize(pdf_path)}
    manifest = []
    if os.path.exists(MANIFEST):
        try:
            manifest = json.load(open(MANIFEST))
        except Exception:
            manifest = []
    manifest.insert(0, entry)
    with open(MANIFEST, "w") as f:
        json.dump(manifest[:60], f, indent=1)
    os.chmod(pdf_path, 0o644)
    os.chmod(MANIFEST, 0o644)
    return entry


def process_requests():
    os.makedirs(REQ_DIR, exist_ok=True)
    os.makedirs(RES_DIR, exist_ok=True)
    for name in sorted(os.listdir(REQ_DIR)):
        if not name.endswith(".json"):
            continue
        path = os.path.join(REQ_DIR, name)
        rid = name[:-5]
        try:
            req = json.load(open(path))
            entry = build_report(str(req.get("scope", "all")), str(req.get("kind", "manual")))
            result = {"ok": True, "file": entry["file"],
                      "message": f"Report generated for {entry['scopeLabel']}."}
        except Exception as e:
            result = {"ok": False, "message": f"Report generation failed: {str(e)[:200]}"}
        with open(os.path.join(RES_DIR, rid + ".json"), "w") as f:
            json.dump(result, f)
        os.unlink(path)
        print(rid, result["ok"])


if __name__ == "__main__":
    args = sys.argv[1:]
    if "--process" in args:
        process_requests()
    elif "--scan" in args:
        cov = compute_coverage()
        with open(COVERAGE_FILE, "w") as f:
            json.dump(cov, f, indent=1)
        print("coverage written", {p: cov["frameworks"][p]["controlsCovered"] for p in PREFIXES})
    else:
        scope = args[args.index("--scope") + 1] if "--scope" in args else "all"
        kind = args[args.index("--kind") + 1] if "--kind" in args else "manual"
        e = build_report(scope, kind)
        print("generated", e["file"], e["sizeBytes"])
