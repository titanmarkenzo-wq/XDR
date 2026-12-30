// CyberTitan Centralized AI SOC — Phase 1: AI Intelligence Reports.
// Aggregation engine over ACTUAL indexer data (alert index + event
// archive index) and the AI verdict gateway. Every figure comes from
// a query in this file; nothing is fabricated. The 8B model only
// narrates aggregates, is labelled AI-generated, and when the model
// host is unreachable the report still generates with real stats and
// an honest offline state + queued retry (worker tick hook).
// Generalized labels only in anything user-facing.
import { randomUUID } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { queryPostgres, postgresEnabled } from "../postgres.mjs";
import { registerExecutor, registerTickHook, ensureSocSchema } from "./scheduler.mjs";

const env = (n) => (process.env[n] || "").trim();

// ---------- schema ----------
let schemaReady = null;
export function ensureReportSchema() {
  if (!postgresEnabled) return Promise.reject(new Error("postgres_unavailable"));
  if (!schemaReady) {
    schemaReady = (async () => {
      await ensureSocSchema();
      await queryPostgres(`
        CREATE TABLE IF NOT EXISTS soc_reports (
          id uuid PRIMARY KEY,
          kind text NOT NULL DEFAULT 'custom',
          title text NOT NULL,
          period_start timestamptz NOT NULL,
          period_end timestamptz NOT NULL,
          generated_at timestamptz NOT NULL DEFAULT now(),
          stats jsonb NOT NULL,
          narrative text,
          narrative_status text NOT NULL DEFAULT 'pending',
          narrative_model text,
          narrative_at timestamptz,
          narrative_attempts int NOT NULL DEFAULT 0,
          narrative_next_retry_at timestamptz,
          narrative_error text,
          status text NOT NULL DEFAULT 'ready',
          schedule_key text,
          trigger text NOT NULL DEFAULT 'manual',
          created_by text
        );
        CREATE INDEX IF NOT EXISTS soc_reports_generated
          ON soc_reports(generated_at DESC);
        CREATE INDEX IF NOT EXISTS soc_reports_narrative_retry
          ON soc_reports(narrative_next_retry_at)
          WHERE narrative_status IN ('pending','offline');
        CREATE TABLE IF NOT EXISTS soc_report_settings (
          id int PRIMARY KEY,
          retention_days int NOT NULL DEFAULT 90,
          max_reports int NOT NULL DEFAULT 500,
          updated_by text,
          updated_at timestamptz NOT NULL DEFAULT now()
        );
        INSERT INTO soc_report_settings (id) VALUES (1)
          ON CONFLICT (id) DO NOTHING;
      `);
    })().catch((e) => { schemaReady = null; throw e; });
  }
  return schemaReady;
}

export async function getReportSettings() {
  await ensureReportSchema();
  const { rows } = await queryPostgres(
    "SELECT * FROM soc_report_settings WHERE id=1");
  const r = rows[0] || {};
  return { retentionDays: r.retention_days ?? 90,
           maxReports: r.max_reports ?? 500,
           updatedBy: r.updated_by || null, updatedAt: r.updated_at || null };
}

// Retention + disk guard: age cap and count cap, oldest first.
export async function purgeReports() {
  const s = await getReportSettings();
  const aged = await queryPostgres(
    `DELETE FROM soc_reports
      WHERE generated_at < now() - make_interval(days => $1)
      RETURNING id`, [s.retentionDays]);
  const over = await queryPostgres(
    `DELETE FROM soc_reports WHERE id IN (
       SELECT id FROM soc_reports ORDER BY generated_at DESC
       OFFSET $1) RETURNING id`, [s.maxReports]);
  return { purgedAged: aged.rows.length, purgedOverCap: over.rows.length,
           retentionDays: s.retentionDays, maxReports: s.maxReports };
}

function diskGuard() {
  try {
    const st = fs.statfsSync("/");
    const free = st.bavail * st.bsize;
    const total = st.blocks * st.bsize;
    return { freeBytes: free, totalBytes: total,
             freePct: total ? (free / total) * 100 : null,
             ok: free > 2 * 1024 ** 3 && free / total > 0.03 };
  } catch { return { ok: true, freeBytes: null, freePct: null }; }
}

// ---------- indexer client ----------
function rawRequest({ method = "POST", url, headers = {}, body = null,
                      insecure = false, timeoutMs = 30000 }) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request(
      { method, hostname: u.hostname,
        port: u.port || (u.protocol === "https:" ? 443 : 80),
        path: u.pathname + u.search, headers, timeout: timeoutMs,
        rejectUnauthorized: insecure ? false : true },
      (res) => { const c = [];
        res.on("data", (x) => c.push(x));
        res.on("end", () => resolve({ status: res.statusCode,
          text: Buffer.concat(c).toString("utf8") })); });
    req.on("timeout", () => req.destroy(new Error("indexer_timeout")));
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

async function indexerSearch(index, payload) {
  const base = env("WAZUH_INDEXER_URL");
  const user = env("WAZUH_INDEXER_USER");
  const pass = env("WAZUH_INDEXER_PASS");
  if (!base || !user || !pass)
    throw new Error("alert index is not configured on the server");
  const basic = Buffer.from(`${user}:${pass}`).toString("base64");
  const res = await rawRequest({
    url: `${base.replace(/\/$/, "")}/${index}/_search`,
    headers: { authorization: `Basic ${basic}`,
               "content-type": "application/json" },
    body: JSON.stringify(payload), insecure: true, timeoutMs: 60000,
  });
  let data = null;
  try { data = JSON.parse(res.text); } catch { /* handled below */ }
  if (res.status !== 200 || !data || data.error)
    throw new Error(`alert index query failed (http ${res.status})`);
  return data;
}

// NOTE (verified live 2026-12-22): aggregating plain text fields
// (rule.description, agent.name, ...) silently returns zero hits on
// this index; every string aggregation must use the .keyword field.
const SEVERITY_RANGES = [
  { key: "low", to: 7 }, { key: "medium", from: 7, to: 10 },
  { key: "high", from: 10, to: 12 }, { key: "critical", from: 12 },
];
export const SEVERITY_MAPPING =
  "Critical: rule level 12+, High: 10-11, Medium: 7-9, Low: 0-6";

const SOURCE_LABELS = {
  zeek: "Network Monitor", suricata: "Network IDS", sshd: "Secure Shell",
  pam: "Authentication", sudo: "Privilege Escalation", json: "Structured Log",
  kernel: "Kernel", docker: "Container Runtime", systemd: "System Service",
  syslog: "System Log", windows: "Windows Event", osquery: "Endpoint Query",
};
// Generalized display labels: detection descriptions in the data
// carry backend-tool prefixes; never render those in UI/reports.
// (Indicator values such as actual domains stay exact — data, not labels.)
const LABEL_REPLACEMENTS = [
  [/\bSuricata\b/gi, "Network IDS"], [/\bZeek\b/gi, "Network Monitor"],
  [/\bWazuh\b/gi, "SIEM"], [/\bShuffle\b/gi, "Automation Workflows"],
  [/\bVelociraptor\b/gi, "Forensics"], [/\bMISP\b/gi, "Intel Platform"],
  [/\bIRIS\b/gi, "Cases"], [/\bSigma\b/gi, "Community rule"],
  [/\bDocker\b/gi, "Container"], [/\bPAM\b/g, "Authentication"],
  [/\bsudo\b/gi, "privilege escalation"],
];
export const sanitizeLabel = (t) => LABEL_REPLACEMENTS
  .reduce((acc, [re, rep]) => acc.replace(re, rep), String(t ?? ""));
const sourceLabel = (d) => SOURCE_LABELS[String(d).toLowerCase()] ||
  String(d || "Unknown").replace(/[_-]+/g, " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());

const buckets = (agg) => (agg?.buckets || []).map((b) => ({
  key: String(b.key), count: b.doc_count,
  ...(b.first_seen?.value_as_string
    ? { firstSeen: b.first_seen.value_as_string } : {}),
}));
const pctDelta = (cur, prev) => prev === 0
  ? (cur === 0 ? 0 : null)
  : Math.round(((cur - prev) / prev) * 1000) / 10;

async function periodAggregates(startISO, endISO) {
  const range = { range: { timestamp: { gte: startISO, lt: endISO } } };
  const data = await indexerSearch("wazuh-alerts-*", {
    size: 0, track_total_hits: true, query: range,
    aggs: {
      severity: { range: { field: "rule.level", ranges: SEVERITY_RANGES } },
      topRules: { terms: { field: "rule.description.keyword", size: 10 } },
      ruleIds: { terms: { field: "rule.id.keyword", size: 100 },
        aggs: { first_seen: { min: { field: "timestamp" } },
                label: { terms: { field: "rule.description.keyword", size: 1 } } } },
      groups: { terms: { field: "rule.groups.keyword", size: 15 } },
      endpoints: { terms: { field: "agent.name.keyword", size: 10 } },
      srcIps: { terms: { field: "data.srcip.keyword", size: 10 } },
      dstUsers: { terms: { field: "data.dstuser.keyword", size: 8 } },
      sources: { terms: { field: "decoder.name.keyword", size: 10 } },
      tactics: { terms: { field: "rule.mitre.tactic.keyword", size: 12 } },
      hourly: { date_histogram: { field: "timestamp",
        fixed_interval: "1h", min_doc_count: 0 } },
      malwareExploit: { filter: { bool: { should: [
        { terms: { "rule.groups.keyword":
          ["malware", "exploit", "virus", "rootkit", "trojan", "ransomware"] } },
        { match_phrase: { "rule.description": "malware" } },
        { match_phrase: { "rule.description": "exploit" } },
        { match_phrase: { "rule.description": "ransomware" } },
      ], minimum_should_match: 1 } } },
      authFailures: { filter: { bool: { should: [
        { terms: { "rule.groups.keyword":
          ["authentication_failed", "authentication_failures"] } },
        { match_phrase: { "rule.description": "authentication failure" } },
        { match_phrase: { "rule.description": "failed login" } },
      ], minimum_should_match: 1 } } },
      distinctEndpoints: { cardinality: { field: "agent.name.keyword" } },
      distinctRules: { cardinality: { field: "rule.id.keyword" } },
      distinctSrcIps: { cardinality: { field: "data.srcip.keyword" } },
    },
  });
  const a = data.aggregations || {};
  const severity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const b of a.severity?.buckets || []) severity[b.key] = b.doc_count;
  const hourly = (a.hourly?.buckets || []).map((b) => ({
    hour: b.key_as_string, count: b.doc_count }));
  const peak = hourly.reduce((m, h) => (h.count > (m?.count || 0) ? h : m), null);
  return {
    totalAlerts: data.hits?.total?.value ?? 0,
    severity,
    topThreats: buckets(a.topRules).map((t) => ({ ...t, key: sanitizeLabel(t.key) })),
    ruleIds: (a.ruleIds?.buckets || []).map((b) => ({
      id: String(b.key), count: b.doc_count,
      label: sanitizeLabel(b.label?.buckets?.[0]?.key || ""),
      firstSeen: b.first_seen?.value_as_string || null })),
    groups: buckets(a.groups),
    endpoints: buckets(a.endpoints),
    srcIps: buckets(a.srcIps),
    dstUsers: buckets(a.dstUsers),
    sources: buckets(a.sources).map((s) => ({ ...s, key: sourceLabel(s.key) })),
    tactics: buckets(a.tactics),
    hourly, peakHour: peak,
    malwareExploit: a.malwareExploit?.doc_count ?? 0,
    authFailures: a.authFailures?.doc_count ?? 0,
    distinctEndpoints: a.distinctEndpoints?.value ?? 0,
    distinctRules: a.distinctRules?.value ?? 0,
    distinctSrcIps: a.distinctSrcIps?.value ?? 0,
  };
}

async function totalEvents(startISO, endISO) {
  try {
    const data = await indexerSearch("wazuh-archives-*", {
      size: 0, track_total_hits: true,
      query: { range: { timestamp: { gte: startISO, lt: endISO } } },
    });
    return data.hits?.total?.value ?? null;
  } catch { return null; }
}

// Domains/IPs inside network-monitor DNS logs are not indexed as
// fields (verified: data.* empty, full_log is TSV). Sample the most
// recent DNS events in-period and parse; labelled sample-based.
async function dnsSample(startISO, endISO, size = 1000) {
  try {
    const data = await indexerSearch("wazuh-alerts-*", {
      size, track_total_hits: true, _source: ["full_log", "location"],
      sort: [{ timestamp: { order: "desc" } }],
      query: { bool: { must: [
        { range: { timestamp: { gte: startISO, lt: endISO } } },
        { term: { "location.keyword": "/opt/zeek/logs/current/dns.log" } },
      ] } },
    });
    const domains = new Map(), responders = new Map();
    let parsed = 0;
    for (const h of data.hits?.hits || []) {
      if (!String(h._source?.location || "").endsWith("dns.log")) continue;
      const cols = String(h._source?.full_log || "").split("\t");
      if (cols.length < 10) continue;
      parsed += 1;
      const query = cols[9]?.trim();
      const responder = cols[4]?.trim();
      if (query && query !== "-")
        domains.set(query, (domains.get(query) || 0) + 1);
      if (responder && responder !== "-")
        responders.set(responder, (responders.get(responder) || 0) + 1);
    }
    const top = (m) => [...m.entries()]
      .sort((x, y) => y[1] - x[1]).slice(0, 10)
      .map(([key, count]) => ({ key, count }));
    return { sampled: parsed, totalDnsEvents: data.hits?.total?.value ?? 0,
             topDomains: top(domains), topResponders: top(responders),
             note: "Domain figures are parsed from a sample of the most " +
               "recent network DNS events in the period (domains are " +
               "not indexed as fields); counts are sample counts." };
  } catch (e) {
    return { sampled: 0, totalDnsEvents: 0, topDomains: [],
             topResponders: [], note: `DNS sample unavailable: ${e.message}` };
  }
}

async function verdictStats(startMs, endMs) {
  const url = (env("AISOC_GATEWAY_URL") || "http://127.0.0.1:8088")
    .replace(/\/+$/, "");
  const token = env("AISOC_GATEWAY_TOKEN");
  if (!token) return { configured: false };
  try {
    const res = await fetch(`${url}/v1/verdicts?limit=500`, {
      headers: { authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(10000) });
    if (!res.ok) return { configured: true, error: `gateway http ${res.status}` };
    const items = (await res.json()).items || [];
    const inPeriod = items.filter((v) => {
      const t = Number(v.created_at) * 1000;
      return t >= startMs && t < endMs;
    });
    const byVerdict = {};
    for (const v of inPeriod)
      byVerdict[v.verdict] = (byVerdict[v.verdict] || 0) + 1;
    const benign = inPeriod.filter((v) => v.verdict === "benign");
    const disputed = inPeriod.filter((v) =>
      v.analyst_verdict && v.analyst_verdict !== v.verdict);
    const lowConf = inPeriod.filter((v) =>
      v.verdict !== "benign" && Number(v.confidence) < 60);
    const fpRules = new Map();
    for (const v of [...benign, ...disputed]) {
      const k = `${v.rule_id || "?"}|${v.agent || "?"}`;
      fpRules.set(k, (fpRules.get(k) || 0) + 1);
    }
    return {
      configured: true, scanned: items.length, inPeriod: inPeriod.length,
      byVerdict, benign: benign.length, disputed: disputed.length,
      lowConfidence: lowConf.length,
      falsePositivePatterns: [...fpRules.entries()]
        .sort((x, y) => y[1] - x[1]).slice(0, 10)
        .map(([k, count]) => { const [ruleId, agent] = k.split("|");
          return { ruleId, agent, count }; }),
      note: "AI verdicts are read from the verdict gateway (latest 500 " +
        "scanned, filtered to the period). Benign or analyst-disputed " +
        "verdicts are the false-positive candidates.",
    };
  } catch (e) {
    return { configured: true, error: String(e?.message || e) };
  }
}

function recommendations(cur, prev, verdicts, emerging) {
  const out = [];
  const add = (priority, action, evidence) =>
    out.push({ priority, action, evidence });
  if (cur.severity.critical > 0)
    add("critical", "Investigate every critical alert in the period and " +
      "confirm containment on the affected endpoints.",
      `${cur.severity.critical} critical alerts (rule level 12+)`);
  if (cur.malwareExploit > 0)
    add("high", "Triage malware/exploit activity: isolate affected " +
      "endpoints if execution is confirmed and hunt for the same " +
      "indicators across the fleet.",
      `${cur.malwareExploit} malware/exploit-matching alerts`);
  if (cur.authFailures >= 20)
    add("high", "Review authentication failures for brute-force " +
      "patterns; enforce lockout/MFA on targeted accounts.",
      `${cur.authFailures} authentication-failure alerts` +
      (cur.dstUsers[0] ? `, most targeted account ${cur.dstUsers[0].key} (${cur.dstUsers[0].count})` : ""));
  const critDelta = pctDelta(cur.severity.critical, prev.severity.critical);
  if (critDelta !== null && critDelta >= 50 && cur.severity.critical >= 5)
    add("high", "Critical volume rose sharply versus the previous " +
      "period; identify the driving rule and source before the next cycle.",
      `critical ${prev.severity.critical} -> ${cur.severity.critical} (${critDelta}%)`);
  if (emerging.newRules.length)
    add("medium", "Review rules seen for the first time in this period " +
      "and confirm they are expected detections, not new attack surface.",
      emerging.newRules.slice(0, 3)
        .map((r) => `${r.label || r.id} (${r.count})`).join("; "));
  const top = cur.topThreats[0];
  if (top && cur.totalAlerts && top.count / cur.totalAlerts > 0.4)
    add("medium", "One detection dominates volume; tune or aggregate it " +
      "so higher-severity signals are not drowned out.",
      `"${top.key}" is ${Math.round(top.count / cur.totalAlerts * 100)}% of all alerts`);
  if (verdicts?.benign > 0 || verdicts?.disputed > 0)
    add("medium", "Tune the rules behind benign/disputed AI verdicts " +
      "to cut false positives.",
      `${verdicts.benign || 0} benign, ${verdicts.disputed || 0} disputed verdicts in period`);
  if (verdicts?.lowConfidence > 0)
    add("low", "Work the low-confidence AI verdict queue; these need " +
      "analyst confirmation before they can be trusted either way.",
      `${verdicts.lowConfidence} verdicts under 60% confidence`);
  if (!out.length)
    add("low", "No threshold-based action triggered. Keep monitoring " +
      "and review the top threats table for anything unexpected.",
      `${cur.totalAlerts} alerts, ${cur.severity.critical} critical in period`);
  return out;
}

export async function aggregateReport(start, end) {
  const startISO = start.toISOString(), endISO = end.toISOString();
  const spanMs = end - start;
  const prevStart = new Date(start.getTime() - spanMs);
  const [cur, prev, events, prevEvents, dns, verdicts] = await Promise.all([
    periodAggregates(startISO, endISO),
    periodAggregates(prevStart.toISOString(), startISO),
    totalEvents(startISO, endISO),
    totalEvents(prevStart.toISOString(), startISO),
    dnsSample(startISO, endISO),
    verdictStats(start.getTime(), end.getTime()),
  ]);
  const prevRuleIds = new Set(prev.ruleIds.map((r) => r.id));
  const prevSrcIps = new Set(prev.srcIps.map((r) => r.key));
  const emerging = {
    newRules: cur.ruleIds.filter((r) =>
      r.firstSeen && new Date(r.firstSeen) >= start),
    rulesAbsentPreviousPeriod: cur.ruleIds
      .filter((r) => !prevRuleIds.has(r.id)).slice(0, 10),
    newSrcIps: cur.srcIps.filter((r) => !prevSrcIps.has(r.key)),
    note: "New rules = first seen in the alert index inside this " +
      "period (min timestamp per rule, top 100 rules by volume). " +
      "Absent-previous and new-IP lists compare top lists of both periods.",
  };
  const trend = {
    previousPeriod: { start: prevStart.toISOString(), end: startISO },
    totalAlerts: { current: cur.totalAlerts, previous: prev.totalAlerts,
      deltaPct: pctDelta(cur.totalAlerts, prev.totalAlerts) },
    totalEvents: { current: events, previous: prevEvents,
      deltaPct: events !== null && prevEvents !== null
        ? pctDelta(events, prevEvents) : null },
    severity: Object.fromEntries(Object.keys(cur.severity).map((k) => [k, {
      current: cur.severity[k], previous: prev.severity[k],
      deltaPct: pctDelta(cur.severity[k], prev.severity[k]) }])),
    malwareExploit: { current: cur.malwareExploit,
      previous: prev.malwareExploit,
      deltaPct: pctDelta(cur.malwareExploit, prev.malwareExploit) },
    authFailures: { current: cur.authFailures, previous: prev.authFailures,
      deltaPct: pctDelta(cur.authFailures, prev.authFailures) },
  };
  const repeatedPatterns = {
    peakHour: cur.peakHour,
    topRuleSharePct: cur.totalAlerts && cur.topThreats[0]
      ? Math.round(cur.topThreats[0].count / cur.totalAlerts * 1000) / 10 : 0,
    authFailures: cur.authFailures,
    mostTargetedAccounts: cur.dstUsers,
    note: "Repeated-pattern signals: peak hour, dominant-rule share, " +
      "authentication-failure volume and most targeted accounts.",
  };
  return {
    meta: {
      generatedFrom: "Live aggregation queries over the alert index, " +
        "event archive index and AI verdict gateway at generation time.",
      severityMapping: SEVERITY_MAPPING,
      periodStart: startISO, periodEnd: endISO,
      previousPeriodStart: prevStart.toISOString(),
    },
    totalEvents: events, totalAlerts: cur.totalAlerts,
    severity: cur.severity,
    topThreats: cur.topThreats, groups: cur.groups,
    tactics: cur.tactics, sources: cur.sources,
    suspiciousIps: cur.srcIps, dns,
    malwareExploit: cur.malwareExploit,
    authFailures: cur.authFailures,
    affectedEndpoints: cur.endpoints,
    distinct: { endpoints: cur.distinctEndpoints,
      rules: cur.distinctRules, srcIps: cur.distinctSrcIps },
    hourly: cur.hourly,
    repeatedPatterns, emerging, trend,
    aiVerdicts: verdicts,
    recommendations: recommendations(cur, prev, verdicts, emerging),
  };
}

// ---------- AI narrative (8B, same config as copilot) ----------
const copilotUrl = () => env("COPILOT_API_URL").replace(/\/$/, "");
const copilotModel = () => env("COPILOT_MODEL");
const copilotStyle = () =>
  (env("COPILOT_API_STYLE") || "ollama").toLowerCase() === "openai"
    ? "openai" : "ollama";

export async function probeModel(timeoutMs = 4000) {
  if (!copilotUrl() || !copilotModel())
    return { status: "not_configured", model: copilotModel() || null };
  try {
    const path = copilotStyle() === "ollama" ? "/api/tags" : "/v1/models";
    const res = await fetch(copilotUrl() + path, {
      headers: env("COPILOT_API_KEY")
        ? { authorization: `Bearer ${env("COPILOT_API_KEY")}` } : {},
      signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) return { status: "offline", model: copilotModel(),
                          error: `model http ${res.status}` };
    if (copilotStyle() === "ollama") {
      const names = ((await res.json()).models || []).map((m) => m.name);
      if (!names.some((n) => n === copilotModel() ||
          n.startsWith(copilotModel())))
        return { status: "offline", model: copilotModel(),
                 error: `model ${copilotModel()} not found on host` };
    }
    return { status: "connected", model: copilotModel() };
  } catch (e) {
    return { status: "offline", model: copilotModel(),
             error: String(e?.cause?.code || e?.message || e) };
  }
}

async function callModel(prompt) {
  const messages = [
    { role: "system", content:
      "You are the AI analyst writing an intelligence report narrative " +
      "inside a security operations dashboard. Use ONLY the aggregate " +
      "figures provided. Never invent numbers, IPs, domains or events. " +
      "If a figure is null or zero, say so plainly. Write concise " +
      "sections: Executive summary, Key threats, Trend, Recommended " +
      "actions. Generalized terms only; never name backend tools." },
    { role: "user", content: prompt },
  ];
  if (copilotStyle() === "ollama") {
    const res = await fetch(`${copilotUrl()}/api/chat`, {
      method: "POST", headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: copilotModel(), messages,
        stream: false, options: { temperature: 0.2, num_predict: 800 } }),
      signal: AbortSignal.timeout(240000) });
    if (!res.ok) throw new Error(`model http ${res.status}`);
    return (await res.json()).message?.content || "";
  }
  const res = await fetch(`${copilotUrl()}/v1/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json",
      ...(env("COPILOT_API_KEY")
        ? { authorization: `Bearer ${env("COPILOT_API_KEY")}` } : {}) },
    body: JSON.stringify({ model: copilotModel(), messages,
      temperature: 0.2, max_tokens: 800 }),
    signal: AbortSignal.timeout(240000) });
  if (!res.ok) throw new Error(`model http ${res.status}`);
  return (await res.json()).choices?.[0]?.message?.content || "";
}

function narrativePrompt(report) {
  const s = report.stats;
  const slim = {
    period: [report.period_start, report.period_end],
    totalEvents: s.totalEvents, totalAlerts: s.totalAlerts,
    severity: s.severity, topThreats: s.topThreats.slice(0, 5),
    suspiciousIps: s.suspiciousIps.slice(0, 5),
    topDomainsSample: s.dns?.topDomains?.slice(0, 5),
    malwareExploit: s.malwareExploit, authFailures: s.authFailures,
    affectedEndpoints: s.affectedEndpoints.slice(0, 5),
    emergingNewRules: s.emerging?.newRules?.slice(0, 5),
    trend: s.trend, aiVerdicts: s.aiVerdicts?.byVerdict,
    recommendations: s.recommendations,
  };
  return "Write the narrative for this intelligence report from these " +
    "aggregates (all times PKT in the dashboard):\n" +
    JSON.stringify(slim, null, 1).slice(0, 9000);
}

// Worker tick hook: claim at most one due narrative and generate it
// without blocking the scheduler tick. Offline model => honest
// offline state with exponential retry; never fabricated text.
let narrativeInFlight = false;
export async function processNarrativeQueue() {
  if (narrativeInFlight) return;
  await ensureReportSchema();
  const { rows } = await queryPostgres(
    `UPDATE soc_reports SET narrative_status='generating',
       narrative_attempts=narrative_attempts+1
     WHERE id = (SELECT id FROM soc_reports
       WHERE narrative_status IN ('pending','offline')
         AND (narrative_next_retry_at IS NULL
              OR narrative_next_retry_at <= now())
       ORDER BY generated_at LIMIT 1 FOR UPDATE SKIP LOCKED)
     RETURNING *`);
  if (!rows.length) return;
  const report = rows[0];
  narrativeInFlight = true;
  (async () => {
    try {
      const probe = await probeModel(5000);
      if (probe.status !== "connected") throw new Error(
        probe.status === "not_configured"
          ? "AI model is not configured on the server"
          : `AI model host unreachable (${probe.error || "offline"})`);
      const text = (await callModel(narrativePrompt(report))).trim();
      if (!text) throw new Error("model returned an empty narrative");
      await queryPostgres(
        `UPDATE soc_reports SET narrative=$2, narrative_status='ready',
           narrative_model=$3, narrative_at=now(), narrative_error=NULL,
           narrative_next_retry_at=NULL WHERE id=$1`,
        [report.id, text.slice(0, 20000), copilotModel()]);
    } catch (e) {
      const attempts = report.narrative_attempts + 1;
      const delayMin = Math.min(30 * 2 ** Math.min(attempts - 1, 4), 360);
      await queryPostgres(
        `UPDATE soc_reports SET narrative_status='offline',
           narrative_error=$2,
           narrative_next_retry_at=now() + make_interval(mins => $3)
         WHERE id=$1`,
        [report.id, String(e?.message || e).slice(0, 500), delayMin])
        .catch(() => {});
    } finally { narrativeInFlight = false; }
  })();
}

// ---------- report CRUD ----------
const KINDS = ["daily", "weekly", "custom", "interval"];
const fmtPKT = (d) => new Date(d).toLocaleString("en-US", {
  timeZone: "Asia/Karachi", month: "short", day: "numeric",
  hour: "2-digit", minute: "2-digit", hour12: false }) + " PKT";

export async function generateReport({ kind = "custom", start, end,
  scheduleKey = null, trigger = "manual", actor = null }) {
  if (!KINDS.includes(kind)) {
    const e = new Error("invalid_kind"); e.statusCode = 400; throw e;
  }
  const s = new Date(start), en = new Date(end);
  if (isNaN(s) || isNaN(en) || en <= s) {
    const e = new Error("invalid_period"); e.statusCode = 400; throw e;
  }
  if (en - s > 92 * 86400e3) {
    const e = new Error("period_too_large_max_92_days");
    e.statusCode = 400; throw e;
  }
  const guard = diskGuard();
  if (!guard.ok) {
    const e = new Error("disk_guard_low_space_report_refused");
    e.statusCode = 507; throw e;
  }
  await ensureReportSchema();
  const stats = await aggregateReport(s, en);
  const probe = await probeModel(4000);
  const narrativeStatus = probe.status === "connected" ? "pending"
    : probe.status === "not_configured" ? "offline" : "offline";
  const title = `${kind === "daily" ? "Daily" : kind === "weekly"
    ? "Weekly" : kind === "interval" ? "Interval" : "Custom"} ` +
    `Intelligence Report — ${fmtPKT(s)} to ${fmtPKT(en)}`;
  const id = randomUUID();
  const { rows } = await queryPostgres(
    `INSERT INTO soc_reports (id,kind,title,period_start,period_end,stats,
       narrative_status,narrative_model,narrative_error,
       narrative_next_retry_at,schedule_key,trigger,created_by)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,
       CASE WHEN $7='pending' THEN now()
            ELSE now() + interval '30 minutes' END,$10,$11,$12)
     RETURNING *`,
    [id, kind, title, s.toISOString(), en.toISOString(),
     JSON.stringify(stats), narrativeStatus, probe.model,
     narrativeStatus === "offline"
       ? (probe.status === "not_configured"
           ? "AI model is not configured on the server"
           : `AI narrative offline — model host unreachable (${probe.error || "offline"}). Statistics are real; narrative will retry automatically.`)
       : null,
     scheduleKey, trigger, actor]);
  const purge = await purgeReports().catch(() => null);
  return { report: rowToReport(rows[0], true), purge,
           modelStatus: probe.status };
}

const rowToReport = (r, full = false) => ({
  id: r.id, kind: r.kind, title: r.title,
  periodStart: r.period_start, periodEnd: r.period_end,
  generatedAt: r.generated_at, status: r.status,
  scheduleKey: r.schedule_key, trigger: r.trigger, createdBy: r.created_by,
  narrativeStatus: r.narrative_status, narrativeModel: r.narrative_model,
  narrativeAt: r.narrative_at, narrativeAttempts: r.narrative_attempts,
  narrativeNextRetryAt: r.narrative_next_retry_at,
  narrativeError: r.narrative_error,
  summary: r.stats ? { totalAlerts: r.stats.totalAlerts,
    totalEvents: r.stats.totalEvents, severity: r.stats.severity } : null,
  ...(full ? { stats: r.stats, narrative: r.narrative } : {}),
});

export async function listReports({ kind = "", limit = 50 } = {}) {
  await ensureReportSchema();
  const { rows } = await queryPostgres(
    `SELECT * FROM soc_reports
      WHERE ($1='' OR kind=$1)
      ORDER BY generated_at DESC LIMIT $2`,
    [KINDS.includes(kind) ? kind : "",
     Math.min(Math.max(Number(limit) || 50, 1), 200)]);
  return rows.map((r) => rowToReport(r));
}

export async function getReport(id) {
  await ensureReportSchema();
  if (!/^[0-9a-f-]{36}$/i.test(String(id))) return null;
  const { rows } = await queryPostgres(
    "SELECT * FROM soc_reports WHERE id=$1", [id]);
  return rows[0] ? rowToReport(rows[0], true) : null;
}

export function compareReports(a, b) {
  const metric = (get) => {
    const av = get(a.stats), bv = get(b.stats);
    return { a: av, b: bv,
      delta: av !== null && bv !== null ? bv - av : null,
      deltaPct: av !== null && bv !== null ? pctDelta(bv, av) : null };
  };
  return {
    a: { id: a.id, title: a.title, periodStart: a.periodStart,
         periodEnd: a.periodEnd },
    b: { id: b.id, title: b.title, periodStart: b.periodStart,
         periodEnd: b.periodEnd },
    note: "Delta = B minus A; deltaPct = delta / A x 100 (null when A is 0 and B is not).",
    metrics: {
      totalAlerts: metric((s) => s.totalAlerts),
      totalEvents: metric((s) => s.totalEvents),
      critical: metric((s) => s.severity.critical),
      high: metric((s) => s.severity.high),
      medium: metric((s) => s.severity.medium),
      low: metric((s) => s.severity.low),
      malwareExploit: metric((s) => s.malwareExploit),
      authFailures: metric((s) => s.authFailures),
    },
  };
}

// ---------- downloads (Markdown / print HTML / PDF) ----------
const esc = (t) => String(t ?? "").replace(/[&<>"']/g,
  (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;",
            "'": "&#39;" }[c]));
const num = (n) => n === null || n === undefined ? "n/a"
  : Number(n).toLocaleString("en-US");

export function reportMarkdown(r) {
  const s = r.stats;
  const table = (rows) => rows.length
    ? rows.map((x) => `| ${String(x.key).replace(/\|/g, "/")} | ${num(x.count)} |`).join("\n")
    : "| (none in period) | 0 |";
  const trendRow = (label, t) =>
    `| ${label} | ${num(t.current)} | ${num(t.previous)} | ${t.deltaPct === null ? "n/a" : t.deltaPct + "%"} |`;
  return `# ${r.title}

Generated: ${fmtPKT(r.generatedAt)} | Kind: ${r.kind} | Trigger: ${r.trigger}${r.scheduleKey ? ` | Schedule: ${r.scheduleKey}` : ""}
Period: ${fmtPKT(r.periodStart)} to ${fmtPKT(r.periodEnd)} (previous period of equal length used for trend)
Severity mapping: ${s.meta.severityMapping}
Source: ${s.meta.generatedFrom}

## Totals
- Total events (archive index): ${num(s.totalEvents)}
- Total alerts: ${num(s.totalAlerts)}
- Distinct endpoints: ${num(s.distinct.endpoints)} | Distinct rules: ${num(s.distinct.rules)} | Distinct source IPs: ${num(s.distinct.srcIps)}

## Severity breakdown
| Severity | Alerts |
|---|---|
| Critical | ${num(s.severity.critical)} |
| High | ${num(s.severity.high)} |
| Medium | ${num(s.severity.medium)} |
| Low | ${num(s.severity.low)} |

## Trend vs previous period
| Metric | Current | Previous | Delta |
|---|---|---|---|
${trendRow("Total alerts", s.trend.totalAlerts)}
${trendRow("Total events", s.trend.totalEvents)}
${trendRow("Critical", s.trend.severity.critical)}
${trendRow("High", s.trend.severity.high)}
${trendRow("Medium", s.trend.severity.medium)}
${trendRow("Low", s.trend.severity.low)}
${trendRow("Malware/exploit", s.trend.malwareExploit)}
${trendRow("Authentication failures", s.trend.authFailures)}

## Most frequent threats
| Detection | Alerts |
|---|---|
${table(s.topThreats)}

## Suspicious source IPs
| Source IP | Alerts |
|---|---|
${table(s.suspiciousIps)}

## Most affected endpoints
| Endpoint | Alerts |
|---|---|
${table(s.affectedEndpoints)}

## Top domains (sampled DNS, ${num(s.dns.sampled)} of ${num(s.dns.totalDnsEvents)} DNS events)
| Domain | Sample count |
|---|---|
${table(s.dns.topDomains)}
${s.dns.note}

## Malware / exploit activity
${num(s.malwareExploit)} alerts matched malware/exploit groups or descriptions.
Authentication failures: ${num(s.authFailures)}.

## Emerging threats
New rules first seen in period: ${s.emerging.newRules.length
  ? s.emerging.newRules.map((x) => `${x.label || x.id} (${num(x.count)})`).join("; ")
  : "none among the top 100 rules by volume"}.
New source IPs vs previous period top list: ${s.emerging.newSrcIps.length
  ? s.emerging.newSrcIps.map((x) => `${x.key} (${num(x.count)})`).join("; ") : "none"}.

## Potential false positives (AI verdicts)
${s.aiVerdicts.configured
  ? `Scanned ${num(s.aiVerdicts.scanned)} latest verdicts, ${num(s.aiVerdicts.inPeriod)} in period. ` +
    `Benign: ${num(s.aiVerdicts.benign)}, analyst-disputed: ${num(s.aiVerdicts.disputed)}, ` +
    `low-confidence: ${num(s.aiVerdicts.lowConfidence)}.`
  : "AI verdict gateway is not configured."}

## Recommended actions
${s.recommendations.map((x) =>
  `- [${x.priority}] ${x.action} (Evidence: ${x.evidence})`).join("\n")}

## AI narrative
${r.narrativeStatus === "ready" && r.narrative
  ? `AI-generated by ${r.narrativeModel || "the configured 8B model"} at ${fmtPKT(r.narrativeAt)} from the aggregates above.\n\n${r.narrative}`
  : `AI narrative offline — statistics above are real query results; ` +
    `the narrative will retry automatically when the model host returns.` +
    (r.narrativeError ? ` Last error: ${r.narrativeError}` : "")}
`;
}

export function reportHtml(r) {
  const md = reportMarkdown(r);
  const body = esc(md)
    .replace(/^# (.*)$/m, "<h1>$1</h1>")
    .replace(/^## (.*)$/gm, "<h2>$1</h2>")
    .replace(/\n/g, "<br>\n");
  return `<!doctype html><html><head><meta charset="utf-8">
<title>${esc(r.title)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:860px;margin:32px auto;
padding:0 20px;line-height:1.55;color:#111}h1{font-size:22px}h2{font-size:16px;
margin-top:26px}@media print{body{margin:0}}</style></head>
<body>${body}</body></html>`;
}

// Minimal valid multi-page text PDF (no external deps), same
// download pattern as the compliance PDF route.
export function reportPdf(r) {
  const lines = [];
  for (const raw of reportMarkdown(r).split("\n")) {
    const clean = raw.replace(/[^\x20-\x7E]/g, "-");
    if (!clean) { lines.push(""); continue; }
    for (let i = 0; i < clean.length; i += 96)
      lines.push(clean.slice(i, i + 96));
  }
  const perPage = 52, pages = [];
  for (let i = 0; i < lines.length; i += perPage)
    pages.push(lines.slice(i, i + perPage));
  const escPdf = (t) => t.replace(/\\/g, "\\\\")
    .replace(/\(/g, "\\(").replace(/\)/g, "\\)");
  const objects = [];
  const add = (body) => { objects.push(body); return objects.length; };
  const fontId = add("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
  const pageIds = [];
  for (const page of pages) {
    const content = "BT /F1 9 Tf 42 800 Td 13 TL " +
      page.map((l) => `(${escPdf(l)}) Tj T*`).join(" ") + " ET";
    const contentId = add(`<< /Length ${Buffer.byteLength(content)} >>\n` +
      `stream\n${content}\nendstream`);
    pageIds.push(add(`<< /Type /Page /Parent PAGES_ID /MediaBox ` +
      `[0 0 595 842] /Contents ${contentId} 0 R /Resources ` +
      `<< /Font << /F1 ${fontId} 0 R >> >> >>`));
  }
  const pagesId = add(`<< /Type /Pages /Kids [` +
    pageIds.map((i) => `${i} 0 R`).join(" ") +
    `] /Count ${pageIds.length} >>`);
  const catalogId = add(`<< /Type /Catalog /Pages ${pagesId} 0 R >>`);
  let pdf = "%PDF-1.4\n";
  const offsets = [0];
  objects.forEach((body, i) => {
    offsets.push(Buffer.byteLength(pdf));
    pdf += `${i + 1} 0 obj\n${body.replace("PAGES_ID", pagesId)}\nendobj\n`;
  });
  const xrefAt = Buffer.byteLength(pdf);
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n` +
    offsets.slice(1).map((o) =>
      `${String(o).padStart(10, "0")} 00000 n \n`).join("") +
    `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\n` +
    `startxref\n${xrefAt}\n%%EOF\n`;
  return Buffer.from(pdf, "utf8");
}

// ---------- executors + tick hook ----------
export function registerReportExecutors() {
  const run = (kind, windowMs) => async (ctx) => {
    const end = new Date();
    const intervalMin = Number(ctx.job.interval_minutes) || 60;
    const span = windowMs || intervalMin * 60000;
    const { report, modelStatus } = await generateReport({
      kind, start: new Date(end.getTime() - span), end,
      scheduleKey: ctx.job.job_key, trigger: ctx.trigger,
      actor: ctx.actor || "scheduler" });
    return { reportId: report.id, kind,
      periodStart: report.periodStart, periodEnd: report.periodEnd,
      totalAlerts: report.summary.totalAlerts,
      totalEvents: report.summary.totalEvents,
      severity: report.summary.severity,
      narrativeStatus: report.narrativeStatus, modelStatus };
  };
  registerExecutor("ai-log-analysis", run("interval", null));
  registerExecutor("ai-daily-summary", run("daily", 24 * 3600e3));
  registerExecutor("ai-threat-reports", run("weekly", 7 * 24 * 3600e3));
  registerTickHook(async () => { await processNarrativeQueue(); });
}

// ---------- HTTP routes ----------
export async function handleReportRoute(request, response, url, helpers) {
  if (!url.pathname.startsWith("/api/soc/reports")) return false;
  const { json, body, requirePermission, audit } = helpers;
  try {
    await ensureReportSchema();
    const p = url.pathname;
    if (p === "/api/soc/reports" && request.method === "GET") {
      const actor = requirePermission(request, response, "report:read");
      if (!actor) return true;
      const [reports, settings, model] = await Promise.all([
        listReports({ kind: url.searchParams.get("kind") || "",
                      limit: url.searchParams.get("limit") }),
        getReportSettings(), probeModel(3000)]);
      return json(response, 200, { reports, settings,
        model: { status: model.status, name: model.model },
        timezone: "Asia/Karachi" }), true;
    }
    if (p === "/api/soc/reports/generate" && request.method === "POST") {
      const actor = requirePermission(request, response, "report:write");
      if (!actor) return true;
      const input = await body(request);
      const now = Date.now();
      const kind = input.kind || "custom";
      const start = input.from || (kind === "weekly"
        ? new Date(now - 7 * 86400e3).toISOString()
        : new Date(now - 86400e3).toISOString());
      const end = input.to || new Date(now).toISOString();
      const { report, modelStatus } = await generateReport({
        kind, start, end, trigger: "manual", actor: actor.email });
      audit(actor, "Generate intelligence report",
        `${report.id} kind=${kind} alerts=${report.summary.totalAlerts} narrative=${report.narrativeStatus}`);
      return json(response, 201, { report, modelStatus }), true;
    }
    if (p === "/api/soc/reports/settings" && request.method === "PATCH") {
      const actor = requirePermission(request, response, "report:write");
      if (!actor) return true;
      const input = await body(request);
      const cur = await getReportSettings();
      const retentionDays = input.retentionDays === undefined
        ? cur.retentionDays : Number(input.retentionDays);
      const maxReports = input.maxReports === undefined
        ? cur.maxReports : Number(input.maxReports);
      if (!Number.isInteger(retentionDays) || retentionDays < 1 ||
          retentionDays > 730)
        return json(response, 400, { error: "retention_days_1_to_730" }), true;
      if (!Number.isInteger(maxReports) || maxReports < 10 ||
          maxReports > 5000)
        return json(response, 400, { error: "max_reports_10_to_5000" }), true;
      await queryPostgres(
        `UPDATE soc_report_settings SET retention_days=$1, max_reports=$2,
           updated_by=$3, updated_at=now() WHERE id=1`,
        [retentionDays, maxReports, actor.email]);
      const purge = await purgeReports();
      audit(actor, "Update report retention",
        `retentionDays=${retentionDays} maxReports=${maxReports} purged=${purge.purgedAged + purge.purgedOverCap}`);
      return json(response, 200, { settings: await getReportSettings(),
                                   purge }), true;
    }
    if (p === "/api/soc/reports/purge" && request.method === "POST") {
      const actor = requirePermission(request, response, "report:write");
      if (!actor) return true;
      await body(request).catch(() => ({}));
      const purge = await purgeReports();
      audit(actor, "Purge intelligence reports",
        `purged=${purge.purgedAged + purge.purgedOverCap}`);
      return json(response, 200, { purge }), true;
    }
    if (p === "/api/soc/reports/compare" && request.method === "GET") {
      const actor = requirePermission(request, response, "report:read");
      if (!actor) return true;
      const [a, b] = await Promise.all([
        getReport(url.searchParams.get("a") || ""),
        getReport(url.searchParams.get("b") || "")]);
      if (!a || !b)
        return json(response, 404, { error: "report_not_found" }), true;
      return json(response, 200, { comparison: compareReports(a, b) }), true;
    }
    const m = p.match(/^\/api\/soc\/reports\/([0-9a-f-]{36})(\/download|\/retry-narrative)?$/i);
    if (m) {
      const [, id, sub] = m;
      if (!sub && request.method === "GET") {
        const actor = requirePermission(request, response, "report:read");
        if (!actor) return true;
        const report = await getReport(id);
        if (!report)
          return json(response, 404, { error: "report_not_found" }), true;
        return json(response, 200, { report }), true;
      }
      if (!sub && request.method === "DELETE") {
        const actor = requirePermission(request, response, "report:write");
        if (!actor) return true;
        const { rows } = await queryPostgres(
          "DELETE FROM soc_reports WHERE id=$1 RETURNING id", [id]);
        if (!rows.length)
          return json(response, 404, { error: "report_not_found" }), true;
        audit(actor, "Delete intelligence report", id);
        return json(response, 200, { deleted: true, id }), true;
      }
      if (sub === "/retry-narrative" && request.method === "POST") {
        const actor = requirePermission(request, response, "report:write");
        if (!actor) return true;
        await body(request).catch(() => ({}));
        const { rows } = await queryPostgres(
          `UPDATE soc_reports SET narrative_status='pending',
             narrative_next_retry_at=now()
           WHERE id=$1 AND narrative_status != 'ready' RETURNING id`, [id]);
        if (!rows.length) {
          const existing = await getReport(id);
          if (!existing)
            return json(response, 404, { error: "report_not_found" }), true;
          return json(response, 409,
            { error: "narrative_already_ready" }), true;
        }
        audit(actor, "Retry report AI narrative", id);
        return json(response, 202, { accepted: true, id,
          note: "Narrative generation queued for the scheduler worker." }), true;
      }
      if (sub === "/download" && request.method === "GET") {
        const actor = requirePermission(request, response, "report:read");
        if (!actor) return true;
        const report = await getReport(id);
        if (!report)
          return json(response, 404, { error: "report_not_found" }), true;
        const format = url.searchParams.get("format") || "md";
        const stamp = new Date(report.generatedAt).toISOString()
          .slice(0, 10);
        const name = `intelligence-report-${report.kind}-${stamp}`;
        if (format === "pdf") {
          const data = reportPdf(report);
          response.writeHead(200, { "content-type": "application/pdf",
            "content-disposition": `attachment; filename="${name}.pdf"`,
            "content-length": data.length });
          return response.end(data), true;
        }
        if (format === "html") {
          const data = Buffer.from(reportHtml(report), "utf8");
          response.writeHead(200,
            { "content-type": "text/html; charset=utf-8",
              "content-disposition": `attachment; filename="${name}.html"`,
              "content-length": data.length });
          return response.end(data), true;
        }
        const data = Buffer.from(reportMarkdown(report), "utf8");
        response.writeHead(200,
          { "content-type": "text/markdown; charset=utf-8",
            "content-disposition": `attachment; filename="${name}.md"`,
            "content-length": data.length });
        return response.end(data), true;
      }
    }
    return json(response, 404, { error: "not_found" }), true;
  } catch (e) {
    const status = Number.isInteger(e?.statusCode) ? e.statusCode : 500;
    if (status >= 500)
      console.error("report route failed:", url.pathname, e?.message);
    return json(response, status, {
      error: status >= 500 ? "internal_server_error" : e.message }), true;
  }
}
