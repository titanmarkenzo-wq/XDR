// views.mjs — data providers for the dashboard "views expansion" pages
// (Compliance, Threat Intel, Vulnerabilities, File Analysis, Network Sessions).
// Additive module: it is imported by server/index.mjs and exposed under
// /api/views/*. All credentials stay server-side (env file); the browser
// never sees them. Every provider returns the adapter-style envelope
// { configured, error, ... } and never throws to the route layer.

import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { createHash, randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { promisify } from "node:util";

const TIMEOUT_MS = Number(process.env.CONNECTOR_TIMEOUT_MS || 8000);

function env(name) {
  const v = process.env[name];
  return v && v.trim() ? v.trim() : "";
}

// ── tiny HTTP client (node:http/https; no external deps) ────────────────────
function rawRequest({ method = "GET", url, headers = {}, body = null, insecure = false, timeoutMs = TIMEOUT_MS }) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request(
      {
        method,
        hostname: u.hostname,
        port: u.port || (u.protocol === "https:" ? 443 : 80),
        path: u.pathname + u.search,
        headers,
        timeout: timeoutMs,
        rejectUnauthorized: insecure ? false : true,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({
            status: res.statusCode,
            headers: res.headers,
            text: Buffer.concat(chunks).toString("utf8"),
          }),
        );
      },
    );
    req.on("timeout", () => req.destroy(new Error("request_timeout")));
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

async function jsonRequest(opts) {
  const res = await rawRequest(opts);
  let data = null;
  try {
    data = JSON.parse(res.text);
  } catch {
    data = null;
  }
  return { ...res, data };
}

// ── per-provider SWR + single-flight micro-cache ─────────────────────────────
const cache = new Map();
async function cached(key, ttlMs, loader) {
  let entry = cache.get(key);
  const serve = (e) => (e.lastError && e.value && typeof e.value === "object"
    ? { ...e.value, error: e.lastError, stale: true } : e.value);
  if (entry && Date.now() - entry.at < ttlMs) return serve(entry);
  if (!entry) { entry = { at: 0, value: undefined, flight: null }; cache.set(key, entry); }
  if (!entry.flight) {
    entry.flight = (async () => {
      try {
        const value = await loader();
        if (value && typeof value === "object" && value.error && entry.value !== undefined) {
          entry.at = Date.now() - ttlMs + 5000;
          entry.lastError = value.error;
          return { ...entry.value, error: value.error, stale: true };
        }
        entry.value = value;
        entry.lastError = null;
        entry.at = Date.now();
        return value;
      } catch (error) {
        if (entry.value !== undefined) {
          entry.at = Date.now() - ttlMs + 5000;
          entry.lastError = error?.message || String(error);
          return { ...entry.value, error: error?.message || String(error), stale: true };
        }
        throw error;
      } finally { entry.flight = null; }
    })();
    entry.flight.catch(() => {});
  }
  if (entry.value !== undefined) return serve(entry);
  return entry.flight;
}
async function mapLimit(items, limit, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const i = next++;
      results[i] = await fn(items[i], i);
    }
  }));
  return results;
}

// ════════════════════════ A. Compliance (SCA via SIEM API) ══════════════════
let wazuhTokenCache = { token: "", exp: 0 };
let wazuhTokenFlight = null;
async function wazuhToken() {
  if (wazuhTokenCache.token && Date.now() < wazuhTokenCache.exp) return wazuhTokenCache.token;
  if (wazuhTokenFlight) return wazuhTokenFlight;
  wazuhTokenFlight = fetchWazuhToken().finally(() => { wazuhTokenFlight = null; });
  return wazuhTokenFlight;
}
async function fetchWazuhToken() {
  const base = env("WAZUH_API_URL");
  const user = env("WAZUH_USER");
  const pass = env("WAZUH_PASS");
  if (!base || !user || !pass) return "";
  const basic = Buffer.from(`${user}:${pass}`).toString("base64");
  const res = await jsonRequest({
    method: "POST",
    url: `${base.replace(/\/$/, "")}/security/user/authenticate`,
    headers: { authorization: `Basic ${basic}`, "content-type": "application/json" },
    insecure: true, // manager API is https with a private CA on the LAN/VPN side
    timeoutMs: 3000,
  });
  const token = res.data?.data?.token || "";
  if (token) wazuhTokenCache = { token, exp: Date.now() + 10 * 60 * 1000 };
  return token;
}

async function wazuhGet(route) {
  const base = env("WAZUH_API_URL");
  const token = await wazuhToken();
  if (!base || !token) return null;
  const res = await jsonRequest({
    url: `${base.replace(/\/$/, "")}${route}`,
    headers: { authorization: `Bearer ${token}` },
    insecure: true,
  });
  return res.status === 200 ? res.data : null;
}

function scaSummary(item) {
  if (!item) return null;
  const num = (v, d = 0) => (Number.isFinite(Number(v)) ? Number(v) : d);
  const passed = num(item.pass ?? item.passed);
  const failed = num(item.fail ?? item.failed);
  const invalid = num(item.invalid);
  return {
    policy: item.name || item.policy_id || "—",
    policyId: item.policy_id || "",
    score: num(item.score),
    totalScore: num(item.total_score, 100),
    passed,
    failed,
    invalid,
    totalChecks: num(item.total_checks, passed + failed + invalid),
    scanTime: item.end_scan || item.start_scan || item.end_scan_time || item.start_scan_time || "",
  };
}

export async function complianceData(agentId = "") {
  if (!env("WAZUH_API_URL")) return { configured: false, agents: [], checks: null, error: "SIEM API is not configured" };
  return cached(`compliance:${agentId}`, 30_000, async () => {
    let agentsPayload = null;
    try { agentsPayload = await wazuhGet("/agents?limit=200&offset=0"); } catch { agentsPayload = null; }
    if (!agentsPayload) return { configured: true, agents: [], checks: null, error: "SIEM API request failed" };
    const rawAgents = agentsPayload?.data?.affected_items || [];
    const agents = await mapLimit(rawAgents, 5, async (a) => {
      let scaPayload = null;
      try { scaPayload = await wazuhGet(`/sca/${a.id}`); } catch { scaPayload = null; }
      const scaItem = scaPayload?.data?.affected_items?.[0] || null;
      return {
        id: a.id,
        name: a.name || a.id,
        status: a.status || "",
        os: a.os?.name || "",
        sca: scaSummary(scaItem),
      };
    });
    let checks = null;
    if (agentId) {
      const polPayload = await wazuhGet(`/sca/${agentId}`);
      const policyId = polPayload?.data?.affected_items?.[0]?.policy_id || "";
      if (policyId) {
        const [all, failed] = await Promise.all([
          wazuhGet(`/sca/${agentId}/checks/${policyId}?limit=500&offset=0`),
          wazuhGet(`/sca/${agentId}/checks/${policyId}?limit=25&offset=0&q=result=failed`),
        ]);
        const mapCheck = (c) => ({
          id: c.id,
          title: c.title || (c.description ? String(c.description).slice(0, 140) : ""),
          result: c.result || "",
          rationale: c.rationale || "",
          description: c.description || "",
          remediation: c.remediation || "",
          references: c.references || "",
          reason: c.reason || "",
        });
        checks = {
          agentId,
          policyId,
          policyName: polPayload?.data?.affected_items?.[0]?.name || "",
          total: all?.data?.total_affected_items ?? (all?.data?.affected_items?.length || 0),
          items: (all?.data?.affected_items || []).slice(0, 100).map(mapCheck),
          failedItems: (failed?.data?.affected_items || []).map(mapCheck),
        };
      }
    }
    return { configured: true, agents, checks, error: null };
  });
}

// ════════════════════════ B. Threat Intel (MISP + ledger) ══════════════════
async function mispJson(method, route, payload) {
  const base = env("MISP_API_URL");
  const key = env("MISP_API_TOKEN");
  if (!base || !key) return null;
  const res = await jsonRequest({
    method,
    url: `${base.replace(/\/$/, "")}${route}`,
    headers: {
      authorization: key,
      accept: "application/json",
      "content-type": "application/json",
    },
    body: payload ? JSON.stringify(payload) : null,
  });
  return res.status === 200 ? res.data : null;
}

function readLedger() {
  try {
    const raw = fs.readFileSync("/opt/ct-intel/ledger.json", "utf8");
    const parsed = JSON.parse(raw);
    const entries = Object.entries(parsed).map(([ip, e]) => ({
      ip,
      source: e.source || "unknown",
      status: e.status || "unknown",
      firstSeen: e.first_seen || "",
      blockedAt: e.blocked_at || "",
      expiry: e.expiry || "",
      caseId: e.case_id ?? null,
      executionId: e.execution_id || "",
      permanent: Boolean(e.permanent),
    }));
    return entries;
  } catch {
    return null;
  }
}

function timerStates() {
  return new Promise((resolve) => {
    execFile(
      "systemctl",
      ["is-active", "ct-intel-pull.timer", "ct-intel-misp-pull.timer", "ct-intel-expiry.timer"],
      { timeout: 4000 },
      (_err, stdout) => {
        const lines = String(stdout || "").trim().split("\n");
        resolve({
          feedPull: lines[0] || "unknown",
          intelPull: lines[1] || "unknown",
          expiry: lines[2] || "unknown",
        });
      },
    );
  });
}

export async function threatIntelData(fresh = false) {
  if (fresh) cache.delete("threat-intel");
  return cached("threat-intel", 30_000, async () => {
    const ledger = readLedger();
    const bySource = {};
    const byStatus = {};
    for (const e of ledger || []) {
      bySource[e.source] = (bySource[e.source] || 0) + 1;
      byStatus[e.status] = (byStatus[e.status] || 0) + 1;
    }
    const recent = [...(ledger || [])]
      .sort((a, b) => String(b.firstSeen).localeCompare(String(a.firstSeen)))
      .slice(0, 250);

    let intel = null;
    if (env("MISP_API_URL") && env("MISP_API_TOKEN")) {
      const [events, attrs] = await Promise.all([
        mispJson("GET", "/events/index"),
        mispJson("POST", "/attributes/restSearch", {
          returnFormat: "json",
          limit: 25,
          page: 1,
          published: true,
          to_ids: true,
        }),
      ]);
      const attrList = attrs?.response?.Attribute || [];
      intel = {
        configured: true,
        eventsCount: Array.isArray(events) ? events.length : null,
        recentIndicators: attrList.map((a) => ({
          id: String(a.id ?? ""),
          eventId: String(a.event_id ?? ""),
          type: a.type || "",
          value: a.value || "",
          category: a.category || "",
          timestamp: a.timestamp ? new Date(Number(a.timestamp) * 1000).toISOString() : "",
          eventInfo: a.Event?.info || "",
          eventDate: a.Event?.date || "",
        })),
      };
    } else {
      intel = { configured: false, eventsCount: null, recentIndicators: [] };
    }

    const timers = await timerStates();
    const allowlistCustom = (() => {
      try {
        return fs
          .readFileSync("/opt/ct-intel/allowlist.txt", "utf8")
          .split("\n")
          .map((l) => l.split("#")[0].trim())
          .filter(Boolean);
      } catch {
        return [];
      }
    })();
    return {
      configured: Boolean(ledger) || intel.configured,
      allowlist: {
        builtin: ["127.0.0.0/8"],
        custom: allowlistCustom,
      },
      ledger: {
        available: Boolean(ledger),
        total: ledger ? ledger.length : 0,
        bySource,
        byStatus,
        recent,
      },
      intel,
      pipeline: {
        paused: timers.feedPull !== "active" && timers.intelPull !== "active",
        timers,
        ledgerUpdatedAt: (() => {
          try {
            return fs.statSync("/opt/ct-intel/ledger.json").mtime.toISOString();
          } catch {
            return "";
          }
        })(),
      },
    };
  });
}

// ════════════════════════ C. Vulnerabilities (indexer state) ════════════════
async function indexerSearch(payload) {
  const base = env("VULN_INDEXER_URL");
  const user = env("VULN_INDEXER_USER");
  const pass = env("VULN_INDEXER_PASS");
  if (!base || !user || !pass) return null;
  const basic = Buffer.from(`${user}:${pass}`).toString("base64");
  const res = await jsonRequest({
    method: "POST",
    url: `${base.replace(/\/$/, "")}/wazuh-states-vulnerabilities-*/_search`,
    headers: { authorization: `Basic ${basic}`, "content-type": "application/json" },
    body: JSON.stringify(payload),
    insecure: true, // indexer is reached on 127.0.0.1 only; its CA is not readable by the service user
  });
  return res.status === 200 ? res.data : null;
}

export async function vulnerabilitiesData(agentId = "003", severity = "") {
  if (!env("VULN_INDEXER_URL")) return { configured: false, byAgent: [], items: [], total: 0 };
  // Empty / "all" = All agents (merged). The route preserves the
  // legacy default agent only when the param is absent entirely.
  const allAgents = agentId === "" || String(agentId).toLowerCase() === "all";
  const scope = allAgents ? "" : String(agentId);
  const sev = ["Critical", "High", "Medium", "Low", "Unknown"].includes(severity) ? severity : "";
  return cached(`vuln:${scope || "all"}:${sev || "all"}`, 60_000, async () => {
    const agg = await indexerSearch({
      size: 0,
      aggs: {
        agents: {
          terms: { field: "agent.id", size: 50 },
          aggs: {
            sev: { terms: { field: "vulnerability.severity", size: 10 } },
            name: { terms: { field: "agent.name", size: 1 } },
          },
        },
      },
    });
    const byAgent = (agg?.aggregations?.agents?.buckets || []).map((b) => {
      const sev = {};
      for (const s of b.sev?.buckets || []) sev[s.key] = s.doc_count;
      return { agentId: b.key, agentName: b.name?.buckets?.[0]?.key || "", total: b.doc_count, bySeverity: sev };
    });
    let kevMap = {};
    try {
      kevMap = JSON.parse(fs.readFileSync("/var/lib/xdr/vuln-ext/kev.json", "utf8"));
    } catch {
      /* external source not synced yet */
    }
    const filters = [];
    if (!allAgents) filters.push({ term: { "agent.id": scope } });
    if (sev) filters.push({ term: { "vulnerability.severity": sev === "Unknown" ? "-" : sev } });
    const hits = await indexerSearch({
      size: 200,
      track_total_hits: true,
      query: filters.length ? { bool: { filter: filters } } : { match_all: {} },
      sort: [{ "vulnerability.score.base": { order: "desc", unmapped_type: "float" } }],
      _source: [
        "agent.id",
        "agent.name",
        "package.name",
        "package.version",
        "vulnerability.id",
        "vulnerability.severity",
        "vulnerability.score.base",
        "vulnerability.detected_at",
        "vulnerability.reference",
        "vulnerability.title",
        "vulnerability.description",
        "vulnerability.published_at",
        "vulnerability.status",
        "vulnerability.cwe",
        "vulnerability.category",
        "vulnerability.under_evaluation",
        "vulnerability.scanner.condition",
        "vulnerability.score.version",
      ],
    });
    const items = (hits?.hits?.hits || []).map((h) => ({
      agentId: h._source?.agent?.id || "",
      agentName: h._source?.agent?.name || "",
      cve: h._source?.vulnerability?.id || "",
      severity: h._source?.vulnerability?.severity || "",
      score: h._source?.vulnerability?.score?.base ?? null,
      packageName: h._source?.package?.name || "",
      packageVersion: h._source?.package?.version || "",
      detectedAt: h._source?.vulnerability?.detected_at || "",
      reference: h._source?.vulnerability?.reference || "",
      title: h._source?.vulnerability?.title || "",
      description: h._source?.vulnerability?.description || "",
      published: (h._source?.vulnerability?.published_at || h._source?.vulnerability?.published || "").slice(0, 10),
      status: h._source?.vulnerability?.status ||
        (h._source?.vulnerability?.under_evaluation === true ? "Under evaluation"
          : h._source?.vulnerability?.under_evaluation === false ? "Confirmed finding" : ""),
      cwe: h._source?.vulnerability?.cwe || "",
      category: h._source?.vulnerability?.category || "",
      scoreVersion: h._source?.vulnerability?.score?.version || "",
      fixedIn: String(h._source?.vulnerability?.scanner?.condition || "")
        .replace(/^Package less than\s+/i, "") || "",
      kev: Boolean(kevMap[h._source?.vulnerability?.id || ""]),
      kevDate: kevMap[h._source?.vulnerability?.id || ""]?.dateAdded || "",
    }));
    const filteredTotal = hits?.hits?.total?.value ?? items.length;
    const total = allAgents
      ? byAgent.reduce((n, a) => n + (a.total || 0), 0)
      : byAgent.find((a) => a.agentId === scope)?.total ?? filteredTotal;
    return { configured: true, byAgent, agentId: scope, allAgents, severity: sev, items, total, filteredTotal };
  });
}

// ════════════════════════ D. File Analysis (IntelOwl) ═══════════════════════
async function intelOwl(method, route, { json, form, timeoutMs } = {}) {
  const base = env("INTELOWL_API_URL");
  const token = env("INTELOWL_API_TOKEN");
  if (!base || !token) return null;
  const headers = { authorization: `Token ${token}` };
  let body = null;
  if (form) {
    body = form;
    // let fetch-less client set the multipart boundary manually:
    const boundary = `----xdr${Date.now().toString(16)}`;
    headers["content-type"] = `multipart/form-data; boundary=${boundary}`;
    body = form(boundary);
  } else if (json !== undefined) {
    headers["content-type"] = "application/json";
    body = JSON.stringify(json);
  }
  const res = await jsonRequest({
    method,
    url: `${base.replace(/\/$/, "")}${route}`,
    headers,
    body,
    ...(timeoutMs ? { timeoutMs } : {}),
  });
  return res;
}

function normalizeJob(j) {
  const reports = Array.isArray(j.analyzer_reports) ? j.analyzer_reports : [];
  const fromReports = reports
    .map((r) => (typeof r === "object" ? r.analyzer_name || r.name || "" : ""))
    .filter(Boolean);
  const analyzerNames =
    Array.isArray(j.analyzers_to_execute) && j.analyzers_to_execute.length
      ? j.analyzers_to_execute
      : fromReports;
  const failed = reports.filter(
    (r) => typeof r === "object" && (r.status === "FAIL" || r.success === false),
  ).length;
  // Stuck-job timeout: a job still "running" long past any sane
  // analysis window is reported failed (honestly, with the original
  // status kept) instead of spinning forever in the UI. This does
  // not mutate the provider record.
  const rawStatus = j.status || "";
  const receivedAt = j.received_request_time || "";
  const stuckHours = Number(process.env.FILE_ANALYSIS_STUCK_HOURS || 24);
  const ageMs = receivedAt ? Date.now() - Date.parse(receivedAt) : 0;
  const stuck =
    /running|pending|queued|analyzers/i.test(rawStatus) &&
    !j.finished_analysis_time &&
    ageMs > stuckHours * 3600_000;
  return {
    id: j.id,
    name: j.file_name || j.observable_name || j.md5 || `Job ${j.id}`,
    md5: j.md5 || "",
    source: j.source || "",
    status: stuck ? "failed" : rawStatus,
    originalStatus: rawStatus,
    stuck,
    error: stuck
      ? `Analysis timed out: job stuck in ${rawStatus} since ${receivedAt} (>${stuckHours}h); marked failed.`
      : "",
    receivedAt,
    finishedAt: j.finished_analysis_time || "",
    analyzers: analyzerNames,
    analyzerCount: reports.length,
    analyzerFailed: failed,
  };
}


// ── Framework compliance: activity (indexer rule tags) + coverage (scan file) ──
const FRAMEWORK_DEFS = [
  ["pci_dss", "PCI DSS"],
  ["gdpr", "GDPR"],
  ["hipaa", "HIPAA"],
  ["nist_800_53", "NIST 800-53"],
  ["tsc", "SOC 2 (TSC)"],
];

async function alertsIndexerSearch(payload) {
  const base = env("WAZUH_INDEXER_URL");
  const user = env("WAZUH_INDEXER_USER");
  const pass = env("WAZUH_INDEXER_PASS");
  if (!base || !user || !pass) return null;
  const basic = Buffer.from(`${user}:${pass}`).toString("base64");
  const res = await jsonRequest({
    method: "POST",
    url: `${base.replace(/\/$/, "")}/wazuh-alerts-*/_search`,
    headers: { authorization: `Basic ${basic}`, "content-type": "application/json" },
    body: JSON.stringify(payload),
    insecure: true,
  });
  return res && res.status === 200 ? res.data : null;
}

export async function frameworksData() {
  return cached("frameworks", 300_000, async () => {
    let coverage = null;
    try {
      coverage = JSON.parse(fs.readFileSync("/var/lib/xdr/framework-coverage.json", "utf8"));
    } catch {
      coverage = null;
    }
    const frameworks = [];
    for (const [id, label] of FRAMEWORK_DEFS) {
      // rule.<framework> is a text field: aggregating it directly
      // fails shards and silently returned 0 buckets/0 alerts. The
      // .keyword subfield is required (same as every other agg).
      const res = await alertsIndexerSearch({
        size: 0,
        track_total_hits: true,
        query: {
          bool: {
            must: [
              { range: { timestamp: { gte: "now-30d" } } },
              { exists: { field: `rule.${id}` } },
            ],
          },
        },
        aggs: {
          c: { terms: { field: `rule.${id}.keyword`, size: 500 } },
          last: { max: { field: "timestamp" } },
        },
      });
      const buckets = res?.aggregations?.c?.buckets || [];
      const cov = coverage?.frameworks?.[id] || null;
      const shardFailed = Number(res?._shards?.failed || 0);
      const hitsTotal = res?.hits?.total?.value ?? res?.hits?.total ?? null;
      frameworks.push({
        id,
        label,
        controlsCovered: cov ? cov.controlsCovered : null,
        rulesTagged: cov ? cov.rulesTagged : null,
        // Distinct alerts carrying the tag (bucket sums multi-count
        // alerts tagged with several controls of one framework).
        alerts30d: hitsTotal ?? buckets.reduce((a, b) => a + (b.doc_count || 0), 0),
        controlsActive: buckets.length,
        topControls: buckets.slice(0, 5).map((b) => ({ control: b.key, alerts: b.doc_count })),
        lastActivity: res?.aggregations?.last?.value_as_string || "",
        error: !res
          ? "indexer query failed"
          : shardFailed > 0
            ? `indexer aggregation failed on ${shardFailed} shard(s)`
            : null,
      });
    }
    return {
      windowDays: 30,
      coverageGeneratedAt: coverage?.generatedAt || "",
      frameworks,
      iso27001: {
        label: "ISO 27001",
        // Honest zero: no native ISO 27001 rule tags exist, so no
        // activity/coverage number is claimed for it.
        alerts30d: 0,
        controlsActive: 0,
        controlsCovered: null,
        rulesTagged: null,
        note: "No native rule tags exist for ISO 27001 in the detection ruleset. An evidence summary is included in the PDF report; no control-level mapping is claimed.",
      },
    };
  });
}

// ── Compliance reports: queue, status, list, download path, settings ──
const REPORTS_DIR = "/var/lib/xdr/reports";
const REPORT_REQ_DIR = "/var/lib/xdr/report-requests";
const REPORT_RES_DIR = "/var/lib/xdr/report-results";
const REPORT_SETTINGS_FILE = "/var/lib/xdr/compliance-settings.json";
const REPORT_AUTO_STATE_FILE = "/var/lib/xdr/compliance-auto-state.json";

export function complianceReports() {
  try {
    const items = JSON.parse(fs.readFileSync(`${REPORTS_DIR}/manifest.json`, "utf8"));
    return { items: Array.isArray(items) ? items : [] };
  } catch {
    return { items: [] };
  }
}

export function queueComplianceReport(scope) {
  const clean = scope === "all" || /^\d{3}$/.test(String(scope || "")) ? String(scope) : null;
  if (!clean) return { error: "invalid_scope" };
  const requestId = createHash("sha256")
    .update(`${Date.now()}-${Math.random()}`)
    .digest("hex")
    .slice(0, 32);
  fs.mkdirSync(REPORT_REQ_DIR, { recursive: true });
  fs.writeFileSync(
    `${REPORT_REQ_DIR}/${requestId}.json`,
    JSON.stringify({ scope: clean, kind: "manual", at: new Date().toISOString() }),
  );
  return { queued: true, requestId };
}

export function complianceReportStatus(id) {
  const clean = String(id || "").replace(/[^a-f0-9]/g, "");
  if (!clean) return { ok: false, message: "invalid id" };
  try {
    return JSON.parse(fs.readFileSync(`${REPORT_RES_DIR}/${clean}.json`, "utf8"));
  } catch {
    /* not ready */
  }
  try {
    fs.statSync(`${REPORT_REQ_DIR}/${clean}.json`);
    return { pending: true };
  } catch {
    return { ok: false, message: "Request expired or unknown." };
  }
}

export function complianceReportPath(name) {
  const clean = String(name || "");
  if (!/^compliance-(all|\d{3})-\d{8}-\d{4}\.pdf$/.test(clean)) return null;
  const filePath = `${REPORTS_DIR}/${clean}`;
  try {
    fs.statSync(filePath);
    return filePath;
  } catch {
    return null;
  }
}

// ════════════ External vulnerability sources (OSV + CISA KEV) ════════════
const VULN_EXT_DIR = "/var/lib/xdr/vuln-ext";
const VULN_EXT_REQ_DIR = "/var/lib/xdr/vuln-ext-requests";
const VULN_EXT_RES_DIR = "/var/lib/xdr/vuln-ext-results";
const VULN_EXT_SETTINGS_FILE = "/var/lib/xdr/vuln-ext-settings.json";

function readJsonFile(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch {
    return fallback;
  }
}

export function vulnExternalData() {
  const settings = { enabled: true, ...readJsonFile(VULN_EXT_SETTINGS_FILE, {}) };
  const data = readJsonFile(`${VULN_EXT_DIR}/findings.json`, null);
  const status = readJsonFile(`${VULN_EXT_DIR}/status.json`, null);
  if (!settings.enabled) {
    return { enabled: false, lastSync: status?.lastRun || "", counts: { total: 0, kev: 0, byAgent: {} }, findings: [], status };
  }
  if (!data) {
    return { enabled: true, lastSync: "", counts: { total: 0, kev: 0, byAgent: {} }, findings: [], status };
  }
  return {
    enabled: true,
    lastSync: data.generatedAt || status?.lastRun || "",
    counts: data.counts || { total: 0, kev: 0, byAgent: {} },
    findings: (data.findings || []).slice(0, 200),
    status,
  };
}

export function saveVulnExternalSettings(input) {
  if (typeof input?.enabled !== "boolean") return { error: "invalid_settings" };
  const settings = { enabled: input.enabled, updatedAt: new Date().toISOString() };
  fs.writeFileSync(VULN_EXT_SETTINGS_FILE, JSON.stringify(settings, null, 1));
  return { ok: true, ...settings };
}

export function queueVulnExternalSync() {
  fs.mkdirSync(VULN_EXT_REQ_DIR, { recursive: true });
  const requestId = `vx-${Date.now().toString(36)}${Math.floor(Math.random() * 1e4)}`;
  fs.writeFileSync(
    `${VULN_EXT_REQ_DIR}/${requestId}.json`,
    JSON.stringify({ requestedAt: new Date().toISOString() }),
  );
  return { ok: true, requestId };
}

export function vulnExternalSyncStatus(id) {
  const clean = String(id || "").replace(/[^a-zA-Z0-9-]/g, "");
  if (!clean) return { ok: false, message: "invalid id" };
  try {
    return JSON.parse(fs.readFileSync(`${VULN_EXT_RES_DIR}/${clean}.json`, "utf8"));
  } catch {
    /* not ready */
  }
  try {
    fs.statSync(`${VULN_EXT_REQ_DIR}/${clean}.json`);
    return { pending: true };
  } catch {
    return { ok: false, message: "Request expired or unknown." };
  }
}

// ════════════ Data retention (ISM policies + Arkime freeSpaceG) ════════════
const RETENTION_DIR = "/var/lib/xdr/retention";
const RETENTION_REQ_DIR = "/var/lib/xdr/retention-requests";
const RETENTION_RES_DIR = "/var/lib/xdr/retention-results";
const RETENTION_SETTINGS_FILE = "/var/lib/xdr/retention-settings.json";
const RETENTION_DEFAULTS = { alertsDays: 90, archivesDays: 30, pcapFreePercent: 25 };

export function retentionData() {
  const settings = { ...RETENTION_DEFAULTS, ...readJsonFile(RETENTION_SETTINGS_FILE, {}) };
  const status = readJsonFile(`${RETENTION_DIR}/status.json`, null);
  const disk = readJsonFile(`${RETENTION_DIR}/disk.json`, null);
  return { settings, status, disk };
}

export function saveRetentionSettings(input) {
  const ranges = { alertsDays: [7, 3650], archivesDays: [1, 365], pcapFreePercent: [10, 50] };
  const current = { ...RETENTION_DEFAULTS, ...readJsonFile(RETENTION_SETTINGS_FILE, {}) };
  const next = { ...current };
  for (const [key, [lo, hi]] of Object.entries(ranges)) {
    if (input?.[key] === undefined) continue;
    const val = input[key];
    if (!Number.isInteger(val) || val < lo || val > hi) return { error: "invalid_settings", field: key };
    next[key] = val;
  }
  const settings = { alertsDays: next.alertsDays, archivesDays: next.archivesDays,
                     pcapFreePercent: next.pcapFreePercent, updatedAt: new Date().toISOString() };
  fs.writeFileSync(RETENTION_SETTINGS_FILE, JSON.stringify(settings, null, 1));
  return { ok: true, ...settings };
}

export function queueRetentionApply() {
  fs.mkdirSync(RETENTION_REQ_DIR, { recursive: true });
  const requestId = `rt-${Date.now().toString(36)}${Math.floor(Math.random() * 1e4)}`;
  fs.writeFileSync(
    `${RETENTION_REQ_DIR}/${requestId}.json`,
    JSON.stringify({ requestedAt: new Date().toISOString() }),
  );
  return { ok: true, requestId };
}

export function retentionApplyStatus(id) {
  const clean = String(id || "").replace(/[^a-zA-Z0-9-]/g, "");
  if (!clean) return { ok: false, message: "invalid id" };
  try {
    return JSON.parse(fs.readFileSync(`${RETENTION_RES_DIR}/${clean}.json`, "utf8"));
  } catch {
    /* not ready */
  }
  try {
    fs.statSync(`${RETENTION_REQ_DIR}/${clean}.json`);
    return { pending: true };
  } catch {
    return { ok: false, message: "Request expired or unknown." };
  }
}

export function complianceReportSettings() {
  let settings = { autoInterval: "off", autoScope: "all" };
  try {
    settings = { ...settings, ...JSON.parse(fs.readFileSync(REPORT_SETTINGS_FILE, "utf8")) };
  } catch {
    /* defaults */
  }
  let lastAutoAt = "";
  try {
    lastAutoAt = JSON.parse(fs.readFileSync(REPORT_AUTO_STATE_FILE, "utf8")).lastAutoAt || "";
  } catch {
    /* none yet */
  }
  return { ...settings, lastAutoAt };
}

export function saveComplianceReportSettings(input) {
  const intervals = ["off", "daily", "weekly", "monthly"];
  const autoInterval = intervals.includes(input?.autoInterval) ? input.autoInterval : null;
  const autoScope =
    input?.autoScope === "all" || /^\d{3}$/.test(String(input?.autoScope || ""))
      ? String(input.autoScope)
      : null;
  if (!autoInterval || !autoScope) return { error: "invalid_settings" };
  const settings = { autoInterval, autoScope, updatedAt: new Date().toISOString() };
  fs.writeFileSync(REPORT_SETTINGS_FILE, JSON.stringify(settings, null, 1));
  return { ok: true, ...settings };
}

export async function fileAnalysisJobs() {
  if (!env("INTELOWL_API_URL") || !env("INTELOWL_API_TOKEN"))
    return { configured: false, items: [] };
  // The provider job list is slow (measured ~37s live); the default
  // 8s connector timeout turned it into a permanent provider_error.
  return cached("filejobs", 60_000, async () => {
    const res = await intelOwl("GET", "/api/jobs", { timeoutMs: 60_000 });
    if (!res || res.status !== 200) return { configured: true, items: [], error: "provider_error" };
    const payload = res.data;
    const list = Array.isArray(payload) ? payload : payload?.results || [];
    return { configured: true, items: list.map(normalizeJob) };
  });
}

export async function fileAnalysisJobDetail(id) {
  if (!env("INTELOWL_API_URL") || !env("INTELOWL_API_TOKEN"))
    return { configured: false, item: null };
  const numId = String(id || "").replace(/[^0-9]/g, "");
  if (!numId) return { configured: true, item: null, error: "invalid_id" };
  const res = await intelOwl("GET", `/api/jobs/${numId}`);
  if (!res || res.status !== 200) return { configured: true, item: null, error: "provider_error" };
  const j = res.data || {};
  const summarize = (report) => {
    if (report == null) return "";
    try {
      const s = typeof report === "string" ? report : JSON.stringify(report);
      return s.length > 900 ? s.slice(0, 900) + "…" : s;
    } catch {
      return "";
    }
  };
  const reports = (Array.isArray(j.analyzer_reports) ? j.analyzer_reports : []).map((r) => ({
    name: r.analyzer_name || r.name || "",
    status: r.status || "",
    error: r.error || "",
    startedAt: r.start_time || "",
    finishedAt: r.end_time || "",
    summary: summarize(r.report),
  }));
  return {
    configured: true,
    item: {
      ...normalizeJob(j),
      classification: j.observable_classification || (j.file_name ? "file" : ""),
      sha256: j.sha256 || "",
      sha1: j.sha1 || "",
      mimetype: j.file_mimetype || "",
      errors: Array.isArray(j.errors) ? j.errors.map((e) => String(e)) : [],
      reports,
    },
  };
}

export async function submitFileAnalysis(input) {
  if (!env("INTELOWL_API_URL") || !env("INTELOWL_API_TOKEN"))
    return { configured: false, error: "not_configured" };
  if (input?.kind === "hash") {
    const value = String(input.value || "").trim();
    if (!/^[a-fA-F0-9]{32,128}$/.test(value)) return { error: "invalid_hash" };
    const res = await intelOwl("POST", "/api/analyze_observable", {
      json: {
        observable_name: value,
        observable_classification: "hash",
        analyzers_requested: Array.isArray(input.analyzers) && input.analyzers.length
          ? input.analyzers
          : ["Cymru_Hash_Registry_Get_Observable", "HashLookupServer_Get_Observable"], // keyless hash lookups enabled on this instance
        connectors_requested: [],
        tags_labels: [],
      },
    });
    if (!res) return { error: "provider_error" };
    if (res.status >= 400) return { error: "provider_error", detail: res.data || res.text?.slice(0, 300) };
    cache.delete("filejobs");
    return { ok: true, job: { ...(res.data || {}), id: res.data?.job_id ?? res.data?.id } };
  }
  if (input?.kind === "file") {
    const name = String(input.fileName || "sample.bin").slice(0, 200);
    const b64 = String(input.contentBase64 || "");
    if (!b64 || b64.length > 900_000) return { error: "invalid_file" }; // dashboard API body limit is 1 MB
    const buf = Buffer.from(b64, "base64");
    const res = await intelOwl("POST", "/api/analyze_file", {
      form: (boundary) => {
        const parts = [];
        const field = (n, v) =>
          parts.push(Buffer.from(`--${boundary}\r\nContent-Disposition: form-data; name="${n}"\r\n\r\n${v}\r\n`));
        field("file_name", name);
        for (const a of ["File_Info", "Yara"]) field("analyzers_requested", a);
        parts.push(
          Buffer.from(
            `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="${name.replace(/"/g, "")}"\r\nContent-Type: application/octet-stream\r\n\r\n`,
          ),
        );
        parts.push(buf);
        parts.push(Buffer.from(`\r\n--${boundary}--\r\n`));
        return Buffer.concat(parts);
      },
    });
    if (!res) return { error: "provider_error" };
    if (res.status >= 400) return { error: "provider_error", detail: res.data || res.text?.slice(0, 300) };
    return { ok: true, job: { ...(res.data || {}), id: res.data?.job_id ?? res.data?.id } };
  }
  return { error: "invalid_kind" };
}

// ════════════════════════ E. Network Sessions (Arkime) ═══════════════════════
function md5(s) {
  return createHash("md5").update(s).digest("hex");
}

function rawRequestBuffer({ url, headers = {}, timeoutMs = 30000 }) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request(
      {
        method: "GET",
        hostname: u.hostname,
        port: u.port || (u.protocol === "https:" ? 443 : 80),
        path: u.pathname + u.search,
        headers,
        timeout: timeoutMs,
        rejectUnauthorized: true,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({ status: res.statusCode, headers: res.headers, buffer: Buffer.concat(chunks) }),
        );
      },
    );
    req.on("timeout", () => req.destroy(new Error("request_timeout")));
    req.on("error", reject);
    req.end();
  });
}

// Shared Arkime digest-auth request. Returns the raw response object
// ({status, headers, text} or {status, headers, buffer}) or null.
async function arkimeAuth(route, binary = false) {
  const base = env("ARKIME_API_URL");
  const user = env("ARKIME_USER");
  const pass = env("ARKIME_PASS");
  if (!base || !user || !pass) return null;
  const url = `${base.replace(/\/$/, "")}${route}`;
  const send = binary ? rawRequestBuffer : rawRequest;
  const first = await send({ url });
  if (first.status === 200) return first;
  if (first.status !== 401) return null;
  const auth = first.headers["www-authenticate"] || "";
  const get = (k) => (auth.match(new RegExp(`${k}="([^"]+)"`)) || [])[1] || "";
  const realm = get("realm");
  const nonce = get("nonce");
  const qop = get("qop");
  const uri = new URL(url).pathname + new URL(url).search;
  const nc = "00000001";
  const cnonce = md5(String(Date.now())).slice(0, 16);
  const ha1 = md5(`${user}:${realm}:${pass}`);
  const ha2 = md5(`GET:${uri}`);
  const response = qop
    ? md5(`${ha1}:${nonce}:${nc}:${cnonce}:${qop}:${ha2}`)
    : md5(`${ha1}:${nonce}:${ha2}`);
  const header =
    `Digest username="${user}", realm="${realm}", nonce="${nonce}", uri="${uri}", ` +
    (qop ? `qop=${qop}, nc=${nc}, cnonce="${cnonce}", ` : "") +
    `response="${response}"`;
  const second = await send({ url, headers: { authorization: header } });
  return second.status === 200 ? second : null;
}

async function arkimeGet(route) {
  const res = await arkimeAuth(route, false).catch(() => null);
  if (!res) return null;
  try {
    return JSON.parse(res.text);
  } catch {
    return null;
  }
}

const PROTO_NAMES = { 1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6" };

export async function networkSessionsList(params = {}) {
  const viewerUrl = env("ARKIME_API_URL");
  if (!viewerUrl || !env("ARKIME_USER") || !env("ARKIME_PASS"))
    return { configured: false, reachable: false, items: [], total: 0, grandTotal: null };
  const rangeSecs = { "1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400 };
  const stopTime = Math.floor(Date.now() / 1000);
  const startTime = stopTime - (rangeSecs[String(params.range || "7d")] || rangeSecs["7d"]);
  const length = Math.min(Math.max(parseInt(params.length || "50", 10) || 50, 1), 200);
  const start = Math.max(parseInt(params.start || "0", 10) || 0, 0);
  const parts = [];
  const ip = String(params.ip || "").trim();
  if (ip && /^[0-9a-fA-F.:]+$/.test(ip)) parts.push(`(ip.src == ${ip} || ip.dst == ${ip})`);
  const port = String(params.port || "").trim();
  if (/^\d{1,5}$/.test(port)) parts.push(`(port.src == ${port} || port.dst == ${port})`);
  const protoName = String(params.proto || "").toLowerCase();
  if (["tcp", "udp", "icmp"].includes(protoName)) parts.push(`protocols == ${protoName}`);
  const expr = parts.join(" && ");
  const route =
    `/api/sessions?startTime=${startTime}&stopTime=${stopTime}&start=${start}&length=${length}` +
    (expr ? `&expression=${encodeURIComponent(expr)}` : "");
  const data = await arkimeGet(route);
  if (!data) return { configured: true, reachable: false, items: [], total: 0, grandTotal: null };
  const items = (data.data || []).map((r) => ({
    id: r.id,
    node: r.node,
    firstPacket: r.firstPacket,
    lastPacket: r.lastPacket,
    protocol: PROTO_NAMES[r.ipProtocol] || (r.ipProtocol != null ? String(r.ipProtocol) : "\u2014"),
    protocolNum: r.ipProtocol ?? null,
    srcIp: r.source?.ip ?? "\u2014",
    srcPort: r.source?.port ?? null,
    srcPackets: r.source?.packets ?? null,
    srcBytes: r.source?.bytes ?? null,
    dstIp: r.destination?.ip ?? "\u2014",
    dstPort: r.destination?.port ?? null,
    dstPackets: r.destination?.packets ?? null,
    dstBytes: r.destination?.bytes ?? null,
    totPackets: r.network?.packets ?? null,
    totBytes: r.network?.bytes ?? null,
    totDataBytes: r.totDataBytes ?? null,
  }));
  return {
    configured: true,
    reachable: true,
    total: data.recordsFiltered ?? items.length,
    grandTotal: data.recordsTotal ?? null,
    items,
  };
}

export async function networkSessionPcap(node, id) {
  const ok = /^[A-Za-z0-9@._-]+$/;
  if (!ok.test(String(node || "")) || !ok.test(String(id || ""))) return null;
  const res = await arkimeAuth(
    `/api/session/${encodeURIComponent(node)}/${encodeURIComponent(id)}.pcap`,
    true,
  ).catch(() => null);
  if (!res || !res.buffer || res.buffer.length < 24) return null;
  return {
    buffer: res.buffer,
    contentType: res.headers["content-type"] || "application/vnd.tcpdump.pcap",
  };
}

export async function networkSessionsData() {
  const viewerUrl = env("ARKIME_API_URL");
  if (!viewerUrl || !env("ARKIME_USER") || !env("ARKIME_PASS"))
    return { configured: false, reachable: false, viewerUrl };
  return cached("arkime", 30_000, async () => {
    const stop = Math.floor(Date.now() / 1000);
    const [week, hour, capture, meta] = await Promise.all([
      arkimeGet(`/api/sessions?startTime=${stop - 7 * 86400}&stopTime=${stop}&length=1`),
      arkimeGet(`/api/sessions?startTime=${stop - 3600}&stopTime=${stop}&length=1`),
      packetCaptureStatus().catch(() => null),
      pcapMetadataSearch("arkime_sessions3-*", {
        size: 0,
        aggs: {
          firstPacket: { min: { field: "firstPacket" } },
          lastPacket: { max: { field: "firstPacket" } },
        },
      }).catch(() => null),
    ]);
    const captureState = capture?.captureState || "unknown";
    return {
      configured: true,
      reachable: Boolean(week),
      totalSessions7d: week?.recordsFiltered ?? null,
      sessionsLastHour: hour?.recordsFiltered ?? null,
      grandTotal: week?.recordsTotal ?? null,
      captureState,
      captureRunning: captureState === "active" || capture?.running === true,
      storedFileCount: capture?.fileCount ?? null,
      storedBytes: capture?.totalBytes ?? null,
      firstSessionAt: meta?.aggregations?.firstPacket?.value ?? null,
      lastSessionAt: meta?.aggregations?.lastPacket?.value ?? null,
      viewerUrl,
    };
  });
}

// ═══════════════ F. Stored packet captures (summary + exact delete) ═════════
// The API process cannot read the raw capture directory. A root-owned helper
// is the narrow privileged boundary: inventory returns exact stat identity;
// delete accepts only that server-issued manifest and re-verifies it.
const execFileAsync = promisify(execFile);
const PCAP_HELPER = env("PCAP_HELPER_PATH") || "/usr/local/sbin/xdr-pcap-helper";
const PCAP_RAW_DIR = env("PCAP_RAW_DIR") || "/opt/arkime/raw";
const PCAP_METADATA_URL = (env("PCAP_METADATA_URL") || "http://127.0.0.1:9201").replace(/\/$/, "");
const PCAP_REQUEST_DIR = env("PCAP_REQUEST_DIR") || "/var/lib/xdr/pcap-requests";
const PCAP_RESULT_DIR = env("PCAP_RESULT_DIR") || "/var/lib/xdr/pcap-results";

async function runPcapHelper(mode, manifest = null) {
  // Production uses a root systemd path/service pair because xdr-api runs
  // with NoNewPrivileges=true (sudo cannot work from that process). The API
  // writes one request JSON file and polls for the matching result file.
  // PCAP_HELPER_DIRECT=1 is only for local tests with a temp capture dir.
  if (env("PCAP_HELPER_DIRECT") === "1") {
    try {
      const child = execFileAsync(PCAP_HELPER, [mode], {
        timeout: mode === "delete" ? 180_000
          : mode.startsWith("capture-") && mode !== "capture-status" ? 170_000
          : 30_000,
        maxBuffer: 4 * 1024 * 1024,
        windowsHide: true,
      });
      if (manifest) child.child.stdin.end(JSON.stringify({ files: manifest }));
      const { stdout } = await child;
      return JSON.parse(stdout || "{}");
    } catch (error) {
      const stdout = String(error?.stdout || "").trim();
      if (stdout) {
        try {
          return JSON.parse(stdout);
        } catch {}
      }
      return {
        ok: false,
        error: "pcap_helper_unavailable",
        message: "Stored packet-capture helper is unavailable.",
      };
    }
  }

  const id = randomUUID();
  const requestPath = `${PCAP_REQUEST_DIR}/${id}.json`;
  const requestTmp = `${PCAP_REQUEST_DIR}/.${id}.tmp`;
  const resultPath = `${PCAP_RESULT_DIR}/${id}.json`;
  const timeoutMs = mode === "delete" ? 180_000
    : mode.startsWith("capture-") && mode !== "capture-status" ? 170_000
    : 30_000;
  try {
    await fs.promises.mkdir(PCAP_REQUEST_DIR, { recursive: true, mode: 0o750 });
    await fs.promises.mkdir(PCAP_RESULT_DIR, { recursive: true, mode: 0o750 });
    await fs.promises.writeFile(
      requestTmp,
      JSON.stringify({ id, mode, ...(manifest ? { files: manifest } : {}) }),
      { mode: 0o640 },
    );
    await fs.promises.rename(requestTmp, requestPath);
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      try {
        const text = await fs.promises.readFile(resultPath, "utf8");
        await fs.promises.unlink(resultPath).catch(() => {});
        return JSON.parse(text || "{}");
      } catch (error) {
        if (error?.code !== "ENOENT") throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    await fs.promises.unlink(requestPath).catch(() => {});
    return {
      ok: false,
      error: "pcap_helper_timeout",
      message: "Stored packet-capture helper did not respond in time.",
    };
  } catch {
    await fs.promises.unlink(requestTmp).catch(() => {});
    await fs.promises.unlink(requestPath).catch(() => {});
    return {
      ok: false,
      error: "pcap_helper_unavailable",
      message: "Stored packet-capture helper is unavailable.",
    };
  }
}

async function pcapMetadataSearch(index, body, timeoutMs = 20_000) {
  try {
    const res = await jsonRequest({
      method: "POST",
      url: `${PCAP_METADATA_URL}/${index}/_search`,
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
      timeoutMs,
    });
    return res.status === 200 ? res.data : null;
  } catch {
    return null;
  }
}

function pcapFileNum(name) {
  const match = String(name || "").match(/-(\d+)\.(?:pcap|pcapng)(?:\.(?:zst|gz|xz))?$/);
  return match ? Number(match[1]) : null;
}

export async function storedPcapInventory() {
  const result = await runPcapHelper("inventory");
  if (!result?.ok) return result;
  const files = Array.isArray(result.files) ? result.files : [];
  const fullNames = files.map((file) => `${PCAP_RAW_DIR}/${file.name}`);
  const metadata = fullNames.length
    ? await pcapMetadataSearch("arkime_files*", {
        size: Math.min(fullNames.length, 10000),
        query: { terms: { name: fullNames } },
        _source: ["num", "node", "name", "firstTimestamp", "lastTimestamp", "packets", "filesize"],
      })
    : null;
  const byName = new Map();
  for (const hit of metadata?.hits?.hits || []) {
    const source = hit?._source || {};
    const base = String(source.name || "").split("/").pop();
    if (base) byName.set(base, source);
  }
  const enriched = files.map((file) => {
    const meta = byName.get(file.name) || {};
    return {
      ...file,
      fileNum: Number.isFinite(Number(meta.num)) ? Number(meta.num) : pcapFileNum(file.name),
      node: meta.node || null,
      firstTimestamp: meta.firstTimestamp || null,
      lastTimestamp: meta.lastTimestamp || null,
      packets: meta.packets ?? null,
    };
  });
  return {
    ok: true,
    captureState: result.captureState || "unknown",
    files: enriched,
    fileCount: enriched.length,
    totalBytes: enriched.reduce((sum, file) => sum + Number(file.sizeBytes || 0), 0),
    metadataReachable: Boolean(metadata),
  };
}

export async function storedPcapSessionStats(files) {
  const fileNums = [...new Set((files || []).map((file) => file.fileNum).filter((num) => Number.isFinite(num)))];
  if (!fileNums.length) {
    return {
      reachable: false,
      sessions: null,
      packets: null,
      trafficBytes: null,
      dataBytes: null,
      firstPacket: null,
      lastPacket: null,
      protocols: [],
      topSources: [],
      topDestinations: [],
      topDestinationPorts: [],
    };
  }
  const data = await pcapMetadataSearch(
    "arkime_sessions3-*",
    {
      size: 0,
      query: { terms: { fileId: fileNums } },
      aggs: {
        packets: { sum: { field: "network.packets" } },
        trafficBytes: { sum: { field: "network.bytes" } },
        dataBytes: { sum: { field: "totDataBytes" } },
        firstPacket: { min: { field: "firstPacket" } },
        lastPacket: { max: { field: "lastPacket" } },
        protocols: { terms: { field: "ipProtocol", size: 10 } },
        topSources: { terms: { field: "source.ip", size: 5 } },
        topDestinations: { terms: { field: "destination.ip", size: 5 } },
        topDestinationPorts: { terms: { field: "destination.port", size: 5 } },
      },
    },
    30_000,
  );
  if (!data) {
    return {
      reachable: false,
      sessions: null,
      packets: null,
      trafficBytes: null,
      dataBytes: null,
      firstPacket: null,
      lastPacket: null,
      protocols: [],
      topSources: [],
      topDestinations: [],
      topDestinationPorts: [],
    };
  }
  const agg = data.aggregations || {};
  const buckets = (name, label) =>
    (agg[name]?.buckets || []).map((bucket) => ({
      label: label ? label(bucket.key) : String(bucket.key),
      count: bucket.doc_count,
    }));
  return {
    reachable: true,
    sessions: data.hits?.total?.value ?? null,
    packets: agg.packets?.value ?? null,
    trafficBytes: agg.trafficBytes?.value ?? null,
    dataBytes: agg.dataBytes?.value ?? null,
    firstPacket: agg.firstPacket?.value ?? null,
    lastPacket: agg.lastPacket?.value ?? null,
    protocols: buckets("protocols", (key) => PROTO_NAMES[key] || `Protocol ${key}`),
    topSources: buckets("topSources"),
    topDestinations: buckets("topDestinations"),
    topDestinationPorts: buckets("topDestinationPorts"),
  };
}

export async function deleteStoredPcapFiles(manifest) {
  return runPcapHelper("delete", manifest);
}

// Packet-capture control (Automation page). The helper owns the fixed
// systemctl enable/disable --now calls; the API only ever sends the
// mode enum, never a unit name or argument. Default state is OFF.
export async function packetCaptureStatus() {
  return runPcapHelper("capture-status");
}

export async function packetCaptureControl(action) {
  if (action !== "start" && action !== "stop") {
    return { ok: false, error: "invalid_action",
      message: "Action must be start or stop." };
  }
  return runPcapHelper(action === "start" ? "capture-start" : "capture-stop");
}
