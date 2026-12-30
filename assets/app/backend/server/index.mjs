import { createServer } from "node:http";
import {
  createHash,
  randomBytes,
  randomInt,
  randomUUID,
  scrypt,
  timingSafeEqual,
} from "node:crypto";
import { promisify } from "node:util";
import fs from "node:fs";
import path from "node:path";
import { sendResetEmail } from "./mailer.mjs";
import {
  dashboardTimeline,
  dashboardBreakdown,
  collectVelociraptorArtifact,
  exportWazuhRules,
  generateAgentCommand,
  importWazuhRules,
  iris,
  irisCatalog,
  irisCreateClassification,
  irisCaseDetail,
  irisAddNote,
  irisAddIOC,
  irisAddAsset,
  network as networkAdapter,
  pageWazuhAlerts,
  pageWazuhAlertsOffset,
  alertFacets,
  provisionAccounts,
  runShufflePlaybook,
  runVelociraptorHunt,
  getVelociraptorHuntStatus,
  shuffle,
  updateWazuhRule,
  velociraptor,
  virusTotal,
  // searchMispAttributes, // Deferred to the next release.
  wazuh,
  getVelociraptorFlowStatus,
  getVelociraptorFlowResults,
  searchIOC,
  huntIOC,
  deployVelociraptorClient,
  irisCreateCase,
  irisUpdateCase,
  collectTriagePackage,
  quarantineEndpoint,
  runVelociraptorVQL,
  retryProvisionAccount,
  deleteProvisionedAccounts,
  checkAllConnectorHealth,
  checkConnectorHealth,
  warmLocalTelemetry,
  runWazuhLogtest,
  ingestWazuhEvents,
} from "./adapters.mjs";
import {
  complianceData,
  frameworksData,
  complianceReports,
  queueComplianceReport,
  complianceReportStatus,
  complianceReportPath,
  complianceReportSettings,
  saveComplianceReportSettings,
  vulnExternalData,
  saveVulnExternalSettings,
  queueVulnExternalSync,
  vulnExternalSyncStatus,
  retentionData,
  saveRetentionSettings,
  queueRetentionApply,
  retentionApplyStatus,
  threatIntelData,
  vulnerabilitiesData,
  fileAnalysisJobs,
  fileAnalysisJobDetail,
  submitFileAnalysis,
  networkSessionsData,
  networkSessionsList,
  networkSessionPcap,
  storedPcapInventory,
  storedPcapSessionStats,
  deleteStoredPcapFiles,
  packetCaptureStatus,
  packetCaptureControl,
} from "./views.mjs";
import {
  closePostgres,
  flushPostgresWrites,
  loadPostgresState,
  postgresEnabled,
  savePostgresState,
} from "./postgres.mjs";
import { ingestTelemetryEvents, queryTelemetryEvents } from "./telemetry/eventStore.mjs";
import { handleSocRoute } from "./soc/scheduler.mjs";
import { handleReportRoute } from "./soc/reports.mjs";
import { handleRulesRoute } from "./soc/rules.mjs";
import { handleDiscoveryRoute } from "./soc/discovery.mjs";
import { handleIntelRoute } from "./soc/intel.mjs";
import { handleWorkflowRoute } from "./soc/workflows.mjs";
import { handleControlCenterRoute } from "./soc/control-center.mjs";
import "dotenv/config";

const scryptAsync = promisify(scrypt);
const port = Number(process.env.PORT || 8787);
const host = process.env.HOST || "127.0.0.1";
const isProduction = process.env.NODE_ENV === "production";
const maxBodyBytes = Number(process.env.MAX_BODY_BYTES || 1_048_576);
const loginWindowMs = Number(process.env.AUTH_RATE_WINDOW_MS || 900000);
const loginMaxAttempts = Number(process.env.AUTH_RATE_MAX_ATTEMPTS || 10);
const sessionTtlMs = Number(process.env.SESSION_TTL_MS || 8 * 60 * 60 * 1000);
const sessionCookieName = process.env.SESSION_COOKIE_NAME || "xdr_session";
const sessionCookieSecure =
  process.env.SESSION_COOKIE_SECURE !== undefined
    ? process.env.SESSION_COOKIE_SECURE === "true"
    : isProduction;
const storageDir = path.resolve(process.env.XDR_STORAGE_DIR || "./server-data");
const statePath = path.join(storageDir, "state.json");
const backupDir = path.join(storageDir, "backups");
const sessions = new Map();
const rateLimits = new Map();
const resetTokens = new Map();
const resetAttempts = new Map();

if (isProduction && !postgresEnabled) {
  console.error("Production startup blocked: DATABASE_URL is required; refusing JSON state fallback.");
  process.exit(1);
}
if (isProduction && !process.env.CORS_ORIGIN) {
  console.error("Production startup blocked: CORS_ORIGIN must equal the exact browser origin, including https:// and any port.");
  process.exit(1);
}

let auditLogs = [];
let users = [];
let workspaceName = process.env.WORKSPACE_NAME || "XDR";

// -- AiSOC verdict gateway (Phase 5): read-through proxy with a 60s cache ----
const aisocGatewayUrl = (process.env.AISOC_GATEWAY_URL || "http://127.0.0.1:8088").replace(/\/+$/, "");
const aisocGatewayToken = process.env.AISOC_GATEWAY_TOKEN || "";
let aisocVerdictCache = { at: 0, items: [] };
async function aisocFetchVerdicts() {
  if (!aisocGatewayToken) return { configured: false, items: [] };
  const now = Date.now();
  if (now - aisocVerdictCache.at < 60000 && aisocVerdictCache.items.length)
    return { configured: true, items: aisocVerdictCache.items };
  try {
    const res = await fetch(`${aisocGatewayUrl}/v1/verdicts?limit=500`, {
      headers: { authorization: `Bearer ${aisocGatewayToken}` },
      signal: AbortSignal.timeout(8000),
    });
    if (!res.ok) return { configured: true, items: aisocVerdictCache.items };
    const data = await res.json();
    const items = Array.isArray(data.items) ? data.items : [];
    aisocVerdictCache = { at: now, items };
    return { configured: true, items };
  } catch {
    return { configured: true, items: aisocVerdictCache.items };
  }
}
// --- AI Anomalies agent (Phase 7): thin proxy, no pipeline in the dashboard ---
const anomalyAgentUrl = (process.env.ANOMALY_AGENT_URL || "").replace(/\/$/, "");
const anomalyAgentToken = process.env.ANOMALY_AGENT_TOKEN || "";
// --- AI Copilot (Phase 8): model is config-only; everything else lives here ---
const copilotUrl = (process.env.COPILOT_API_URL || "").replace(/\/$/, "");
const copilotModel = process.env.COPILOT_MODEL || "";
const copilotKey = process.env.COPILOT_API_KEY || "";
const copilotStyle =
  (process.env.COPILOT_API_STYLE || "ollama").toLowerCase() === "openai" ? "openai" : "ollama";
let copilotProbe = { at: 0, status: "not_configured", message: "" };

async function copilotStatus() {
  if (!copilotUrl || !copilotModel)
    return {
      status: "not_configured",
      model: copilotModel || null,
      message:
        "No AI model is connected yet. Set COPILOT_API_URL and COPILOT_MODEL in the server env (see the Copilot connection note).",
    };
  if (Date.now() - copilotProbe.at < 30000 && copilotProbe.status !== "not_configured")
    return { status: copilotProbe.status, model: copilotModel, message: copilotProbe.message, configured: true, checkedAt: new Date(copilotProbe.at).toISOString() };
  let status = "offline";
  let message = "";
  try {
    if (copilotStyle === "ollama") {
      const res = await fetch(`${copilotUrl}/api/tags`, { signal: AbortSignal.timeout(4000) });
      if (!res.ok) throw new Error(`tags ${res.status}`);
      const data = await res.json();
      const names = (data.models || []).map((m) => m.name);
      if (names.some((n) => n === copilotModel || n.startsWith(copilotModel))) {
        status = "connected";
        message = `Connected to ${copilotModel}. Answers cite live console data.`;
      } else {
        message = `Model service reachable, but model "${copilotModel}" was not found. Available: ${names.slice(0, 5).join(", ") || "none"}.`;
      }
    } else {
      const res = await fetch(`${copilotUrl}/v1/models`, {
        headers: copilotKey ? { authorization: `Bearer ${copilotKey}` } : {},
        signal: AbortSignal.timeout(4000),
      });
      if (!res.ok) throw new Error(`models ${res.status}`);
      status = "connected";
      message = `Connected to ${copilotModel}. Answers cite live console data.`;
    }
  } catch {
    message = "The configured model service is unreachable from the server.";
  }
  copilotProbe = { at: Date.now(), status, message };
  return { status, model: copilotModel, message, configured: true, checkedAt: new Date(copilotProbe.at).toISOString() };
}

const COPILOT_TOOLS = [
  { type: "function", function: { name: "search_alerts", description: "Search recent SIEM alerts by free text and/or severity. Returns alert ids you can cite.", parameters: { type: "object", properties: { query: { type: "string" }, severity: { type: "string", enum: ["All", "Low", "Medium", "High", "Critical"] }, limit: { type: "integer" } } } } },
  { type: "function", function: { name: "alert_verdict", description: "Get the AiSOC AI verdict for one alert id: verdict, confidence, summary, findings, recommended actions.", parameters: { type: "object", properties: { alert_id: { type: "string" } }, required: ["alert_id"] } } },
  { type: "function", function: { name: "list_cases", description: "List recent incident cases from Case Management.", parameters: { type: "object", properties: {} } } },
  { type: "function", function: { name: "threat_lookup", description: "Look up an IP, domain or hash in threat intel (MISP).", parameters: { type: "object", properties: { indicator: { type: "string" } }, required: ["indicator"] } } },
  { type: "function", function: { name: "network_sessions", description: "Network sessions (recorded traffic) involving an IP in the last 7 days.", parameters: { type: "object", properties: { ip: { type: "string" } }, required: ["ip"] } } },
  { type: "function", function: { name: "anomalies", description: "Current AI anomalies from the connected anomaly agent, if one is connected.", parameters: { type: "object", properties: {} } } },
];

async function copilotTool(name, args) {
  try {
    if (name === "search_alerts") {
      const r = await pageWazuhAlerts({
        range: {},
        pageSize: Math.min(25, Math.max(1, Number(args.limit) || 10)),
        query: String(args.query || ""),
        severity: ["Low", "Medium", "High", "Critical"].includes(args.severity) ? args.severity : "All",
      });
      return {
        total: r.total ?? (r.items || []).length,
        items: (r.items || []).map((a) => ({ id: a.id, time: a.time, severity: a.severity, title: a.title, source: a.source, endpoint: a.endpoint })),
      };
    }
    if (name === "alert_verdict") {
      const { items } = await aisocFetchVerdicts();
      const v = items.find((x) => x.alert_id === String(args.alert_id));
      if (!v) return { found: false };
      return {
        found: true, verdict: v.verdict, confidence: v.confidence,
        summary: v.body?.summary, findings: (v.body?.findings || []).slice(0, 5),
        data_gaps: v.body?.data_gaps || [], recommended_actions: v.body?.recommended_actions || [],
      };
    }
    if (name === "list_cases") {
      const r = await iris({});
      return {
        configured: r.configured,
        cases: (r.cases || []).slice(0, 15).map((c) => ({ id: c.id, title: c.title, status: c.status, priority: c.priority, createdAt: c.createdAt })),
      };
    }
    if (name === "threat_lookup") {
      const mispUrl = (process.env.MISP_API_URL || "").replace(/\/$/, "");
      const mispTok = process.env.MISP_API_TOKEN || "";
      if (!mispUrl || !mispTok) return { configured: false };
      const res = await fetch(`${mispUrl}/attributes/restSearch`, {
        method: "POST",
        headers: { authorization: mispTok, "content-type": "application/json", accept: "application/json" },
        body: JSON.stringify({ returnFormat: "json", value: String(args.indicator), limit: 10 }),
        signal: AbortSignal.timeout(10000),
      });
      if (!res.ok) return { error: `misp ${res.status}` };
      const d = await res.json();
      const attrs = d.response?.Attribute || [];
      return { matches: attrs.length, items: attrs.slice(0, 5).map((a) => ({ type: a.type, category: a.category, event_id: a.event_id, comment: a.comment })) };
    }
    if (name === "network_sessions") {
      const r = await networkSessionsList({ list: "1", range: "7d", ip: String(args.ip), pageSize: "10" });
      return { total: r.total, items: (r.items || []).slice(0, 10) };
    }
    if (name === "anomalies") {
      if (!anomalyAgentUrl) return { configured: false };
      const d = await anomalyFetch("/v1/anomalies?range=24h&status=all");
      return { counts: d.counts, items: (d.items || []).slice(0, 10) };
    }
  } catch (e) {
    return { error: String(e?.message || e) };
  }
  return { error: "unknown tool" };
}

function copilotToWire(convo) {
  // Internal convo -> provider wire format.
  if (copilotStyle === "ollama")
    return convo.map((m) => {
      if (m.role === "tool") return { role: "tool", content: m.content };
      if (m.role === "assistant" && m.toolCalls?.length)
        return { role: "assistant", content: m.content || "", tool_calls: m.toolCalls.map((c) => ({ function: { name: c.name, arguments: c.args || {} } })) };
      return { role: m.role, content: m.content || "" };
    });
  return convo.map((m) => {
    if (m.role === "tool") return { role: "tool", tool_call_id: m.tool_call_id, content: m.content };
    if (m.role === "assistant" && m.toolCalls?.length)
      return { role: "assistant", content: m.content || "", tool_calls: m.toolCalls.map((c) => ({ id: c.id, type: "function", function: { name: c.name, arguments: JSON.stringify(c.args || {}) } })) };
    return { role: m.role, content: m.content || "" };
  });
}

async function copilotCall(convo, { tools = false, stream = false, onDelta = null, timeoutMs = 0 } = {}) {
  const wire = copilotToWire(convo);
  if (copilotStyle === "ollama") {
    const res = await fetch(`${copilotUrl}/api/chat`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: copilotModel, messages: wire, stream, ...(tools ? { tools: COPILOT_TOOLS } : {}) }),
      ...(timeoutMs ? { signal: AbortSignal.timeout(timeoutMs) } : {}),
    });
    if (!res.ok) throw new Error(`model http ${res.status}`);
    if (!stream) {
      const d = await res.json();
      return {
        content: d.message?.content || "",
        toolCalls: (d.message?.tool_calls || []).map((c) => ({ name: c.function?.name, args: c.function?.arguments || {} })),
      };
    }
    let content = "";
    const reader = res.body.getReader();
    const decoder = new TextDecoder();
    let buf = "";
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buf += decoder.decode(value, { stream: true });
      let idx;
      while ((idx = buf.indexOf("\n")) >= 0) {
        const line = buf.slice(0, idx).trim();
        buf = buf.slice(idx + 1);
        if (!line) continue;
        try {
          const j = JSON.parse(line);
          const delta = j.message?.content || "";
          if (delta) { content += delta; onDelta?.(delta); }
        } catch {}
      }
    }
    return { content };
  }
  const headers = { "content-type": "application/json", ...(copilotKey ? { authorization: `Bearer ${copilotKey}` } : {}) };
  const res = await fetch(`${copilotUrl}/v1/chat/completions`, {
    method: "POST",
    headers,
    body: JSON.stringify({ model: copilotModel, messages: wire, stream, ...(tools ? { tools: COPILOT_TOOLS } : {}) }),
    ...(timeoutMs ? { signal: AbortSignal.timeout(timeoutMs) } : {}),
  });
  if (!res.ok) throw new Error(`model http ${res.status}`);
  if (!stream) {
    const d = await res.json();
    const msg = d.choices?.[0]?.message || {};
    return {
      content: msg.content || "",
      toolCalls: (msg.tool_calls || []).map((c) => {
        let a = {};
        try { a = JSON.parse(c.function?.arguments || "{}"); } catch {}
        return { name: c.function?.name, args: a, id: c.id };
      }),
    };
  }
  let content = "";
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += decoder.decode(value, { stream: true });
    let idx;
    while ((idx = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, idx).trim();
      buf = buf.slice(idx + 1);
      if (!line.startsWith("data:")) continue;
      const payload = line.slice(5).trim();
      if (payload === "[DONE]") continue;
      try {
        const j = JSON.parse(payload);
        const delta = j.choices?.[0]?.delta?.content || "";
        if (delta) { content += delta; onDelta?.(delta); }
      } catch {}
    }
  }
  return { content };
}

const COPILOT_SYSTEM = `You are the AI Analyst copilot inside an XDR security console. You help the analyst understand alerts, cases, network activity and threat intel.
Rules:
1. Use the tools to fetch live data before making factual claims about alerts, cases, IPs or sessions. Never invent alert ids, counts or events.
2. Cite evidence in your answers with the alert id in brackets, e.g. [alert <id>], whenever you refer to a specific alert.
3. You are suggest-only: you may recommend actions and name the playbook that would perform them, but you never execute actions yourself and never claim an action was taken.
4. If data is missing or a tool reports it is not configured, say so plainly and explain what would be needed.
5. Keep answers concise, structured and factual. A context message (when present) describes the page and alert the analyst is currently looking at.`;

const copilotHistoryPath = path.join(storageDir, "copilot-history.json");
function copilotHistoryRead() {
  try { return JSON.parse(fs.readFileSync(copilotHistoryPath, "utf8")); } catch { return {}; }
}
function copilotHistoryAppend(user, userText, assistantText) {
  try {
    const all = copilotHistoryRead();
    const key = user.email || user.id || "unknown";
    const entry = all[key] || { messages: [] };
    entry.messages.push(
      { role: "user", content: String(userText).slice(0, 4000), at: Date.now() },
      { role: "assistant", content: String(assistantText).slice(0, 8000), at: Date.now() },
    );
    entry.messages = entry.messages.slice(-100);
    entry.updatedAt = Date.now();
    all[key] = entry;
    fs.writeFileSync(copilotHistoryPath, JSON.stringify(all));
  } catch {}
}

async function anomalyFetch(path, init = {}) {
  const res = await fetch(`${anomalyAgentUrl}${path}`, {
    ...init,
    headers: {
      ...(init.headers || {}),
      ...(anomalyAgentToken ? { authorization: `Bearer ${anomalyAgentToken}` } : {}),
      "content-type": "application/json",
    },
    signal: AbortSignal.timeout(10000),
  });
  if (!res.ok) throw new Error(`anomaly agent ${res.status}`);
  return res.json();
}

function aisocSummaryNote(body) {
  const text = String(body?.summary || "").trim();
  return text.length > 220 ? `${text.slice(0, 217)}\u2026` : text;
}
let localCases = [];
let socPhase0PermsApplied = false;
let socPhase5PermsApplied = false;
let localCaseNotes = {};
let jobs = [];
const alertOverrides = new Map();
const permissionCatalog = [
  { key: "dashboard:read", label: "View dashboard", group: "Visibility" },
  { key: "alert:read", label: "View alerts", group: "Visibility" },
  { key: "endpoint:read", label: "View endpoints", group: "Visibility" },
  { key: "case:read", label: "View cases", group: "Visibility" },
  { key: "network:read", label: "View network events", group: "Visibility" },
  { key: "network:manage", label: "Manage stored packet captures", group: "Administration" },
  { key: "rule:read", label: "View detection rules", group: "Visibility" },
  {
    key: "threat_intelligence:read",
    label: "Research threat intelligence",
    group: "Visibility",
  },
  { key: "alert:update", label: "Update alert status", group: "Investigation" },
  {
    key: "case:write",
    label: "Create and update cases",
    group: "Investigation",
  },
  {
    key: "investigation:run",
    label: "Run approved investigations",
    group: "Investigation",
  },
  {
    key: "endpoint:respond",
    label: "Execute endpoint response",
    group: "Response",
  },
  { key: "playbook:run", label: "Run SOAR playbooks", group: "Response" },
  {
    key: "rule:manage",
    label: "Create and change detection rules",
    group: "Administration",
  },
  { key: "user:manage", label: "Manage users", group: "Administration" },
  {
    key: "role:manage",
    label: "Manage roles and permissions",
    group: "Administration",
  },
  { key: "audit_log:read", label: "View audit logs", group: "Administration" },
  {
    key: "case:assign",
    label: "Assign cases and alerts to team members",
    group: "Investigation",
  },
  {
    key: "case:classification:manage",
    label: "Manage case classifications",
    group: "Administration",
  },
  // Centralized AI SOC Phase 0 permissions.
  { key: "schedule:read", label: "View automation schedules", group: "Automation" },
  { key: "schedule:manage", label: "Manage automation schedules", group: "Automation" },
  { key: "integration:read", label: "View integrations", group: "Administration" },
  { key: "integration:manage", label: "Manage integrations", group: "Administration" },
  { key: "rule:write", label: "Create and edit detection rules", group: "Detection Content" },
  { key: "rule:approve", label: "Approve detection rule deployment", group: "Detection Content" },
  { key: "workflow:read", label: "View automation workflows", group: "Automation" },
  { key: "workflow:write", label: "Create and edit automation workflows", group: "Automation" },
  { key: "workflow:execute", label: "Execute automation workflows", group: "Automation" },
  { key: "workflow:approve", label: "Approve workflow actions and autopilot policies", group: "Automation" },
  { key: "intel:write", label: "Manage threat intelligence", group: "Threat Intelligence" },
  { key: "report:read", label: "View intelligence reports", group: "Visibility" },
  { key: "report:write", label: "Generate and manage intelligence reports", group: "Investigation" },
];
const permissions = {
  Viewer: new Set([
    "dashboard:read",
    "alert:read",
    "endpoint:read",
    "case:read",
    "network:read",
    "rule:read",
    "threat_intelligence:read",
    "schedule:read",
    "report:read",
    "workflow:read",
  ]),
  Analyst: new Set([
    "dashboard:read",
    "alert:read",
    "alert:update",
    "endpoint:read",
    "endpoint:respond",
    "case:read",
    "case:write",
    "network:read",
    "rule:read",
    "threat_intelligence:read",
    "investigation:run",
    "playbook:run",
    "case:assign",
    "schedule:read",
    "workflow:read",
    "workflow:execute",
    "intel:write",
    "report:read",
    "report:write",
  ]),
  Responder: new Set([
    "dashboard:read",
    "alert:read",
    "alert:update",
    "endpoint:read",
    "endpoint:respond",
    "case:read",
    "case:write",
    "network:read",
    "rule:read",
    "threat_intelligence:read",
    "investigation:run",
    "playbook:run",
    "case:assign",
    "schedule:read",
    "workflow:read",
    "workflow:execute",
    "intel:write",
    "report:read",
    "report:write",
    "rule:write",
    "integration:read",
    "workflow:approve",
  ]),
  Administrator: new Set(["*"]),
};
const roleSettings = new Map(
  Object.entries(permissions).map(([role, values]) => [role, values]),
);
const builtinRoleNames = new Set(Object.keys(permissions));
const roleNamePattern = /^[A-Za-z0-9][A-Za-z0-9 _.\-]{0,63}$/;
// Phase 7: persisted custom roles must survive restart. Previously the
// load loops only applied roles already in roleSettings (the 4 builtin
// names), silently dropping custom roles and their permissions.
function applyPersistedRoles(list) {
  const valid = new Set(permissionCatalog.map((item) => item.key));
  for (const role of Array.isArray(list) ? list : []) {
    const name = typeof role?.name === "string" ? role.name.trim() : "";
    if (!roleNamePattern.test(name)) continue;
    const perms = [
      ...new Set(
        (Array.isArray(role.permissions) ? role.permissions : []).filter(
          (p) => valid.has(p) || (p === "*" && name === "Administrator"),
        ),
      ),
    ];
    if (name === "Administrator" && !perms.includes("*")) perms.push("*");
    roleSettings.set(name, new Set(perms));
    if (permissions[name]) permissions[name] = roleSettings.get(name);
  }
}

async function passwordHash(password, salt = randomUUID()) {
  const derived = await scryptAsync(String(password), salt, 32);
  return `${salt}:${derived.toString("hex")}`;
}
async function passwordMatches(password, storedHash) {
  const [salt, expected] = String(storedHash || "").split(":");
  if (!salt || !expected) return false;
  const actual = (await scryptAsync(String(password), salt, 32)).toString("hex");
  const actualBuffer = Buffer.from(actual);
  const expectedBuffer = Buffer.from(expected);
  return (
    actualBuffer.length === expectedBuffer.length &&
    timingSafeEqual(actualBuffer, expectedBuffer)
  );
}
// Verified against when the account does not exist so login timing does not
// reveal whether an email is registered. This is not a credential.
const dummyPasswordHash = `${randomUUID()}:${"0".repeat(64)}`;

function backupState(reason = "manual") {
  if (isProduction) return;
  fs.mkdirSync(backupDir, { recursive: true });
  const filename = `${new Date().toISOString().replaceAll(":", "-")}-${reason}.json`;
  fs.writeFileSync(
    path.join(backupDir, filename),
    JSON.stringify(
      {
        users,
        auditLogs,
        workspaceName,
        localCases,
        localCaseNotes,
        jobs,
        alertOverrides: Object.fromEntries(alertOverrides),
        roles: [...roleSettings].map(([name, values]) => ({
          name,
          permissions: [...values],
        })),
      },
      null,
      2,
    ),
  );
  const backups = fs.readdirSync(backupDir).sort().reverse();
  for (const oldBackup of backups.slice(20))
    fs.rmSync(path.join(backupDir, oldBackup), { force: true });
}
function restoreSessions(list) {
  sessions.clear();
  for (const s of Array.isArray(list) ? list : []) {
    if (s && typeof s.token === "string" && s.sessionExpiresAt > Date.now())
      sessions.set(s.token, {
        id: s.id,
        email: s.email,
        displayName: s.displayName,
        role: s.role,
        avatarUrl: s.avatarUrl,
        permissions: roleSettings.get(s.role) || new Set(),
        sessionExpiresAt: s.sessionExpiresAt,
      });
  }
}
function persistState(reason = "state-change") {
  const payload = {
    users,
    auditLogs,
    workspaceName,
    localCases,
    localCaseNotes,
    jobs,
    sessions: [...sessions.entries()].map(([token, s]) => ({
      token,
      id: s.id,
      email: s.email,
      displayName: s.displayName,
      role: s.role,
      avatarUrl: s.avatarUrl,
      sessionExpiresAt: s.sessionExpiresAt,
    })),
    alertOverrides: Object.fromEntries(alertOverrides),
    socPhase0PermsApplied,
    socPhase5PermsApplied,
    roles: [...roleSettings].map(([name, values]) => ({
      name,
      permissions: [...values],
    })),
  };

  if (isProduction) {
    savePostgresState(payload);
    return;
  }

  fs.mkdirSync(storageDir, { recursive: true });
  const temporaryPath = `${statePath}.tmp`;
  fs.writeFileSync(temporaryPath, JSON.stringify(payload, null, 2));
  fs.renameSync(temporaryPath, statePath);
  backupState(reason);
}

function resetCodeHash(code) {
  return createHash("sha256").update(code).digest("hex");
}
function resetCodeMatches(candidate, expectedHash) {
  if (!candidate || !expectedHash) return false;
  const actual = Buffer.from(resetCodeHash(candidate), "hex");
  const expected = Buffer.from(expectedHash, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}
function createRecoveryCode() {
  // Hex avoids '-' and '_' from base64url so formatting and normalization
  // remain reversible as XXXX-XXXX-XXXX.
  return randomBytes(6).toString("hex").toUpperCase();
}
function formatRecoveryCode(code) {
  return String(code).match(/.{1,4}/g)?.join("-") || String(code);
}
function normalizeRecoveryCode(code) {
  return String(code || "").replaceAll("-", "").replaceAll(" ", "").toUpperCase();
}

function loadState() {
  if (isProduction) return;
  fs.mkdirSync(storageDir, { recursive: true });
  fs.mkdirSync(backupDir, { recursive: true });
  let loaded;
  try {
    loaded = JSON.parse(fs.readFileSync(statePath, "utf8"));
  } catch {
    const backup = fs
      .readdirSync(backupDir)
      .filter((file) => file.endsWith(".json"))
      .sort()
      .reverse()[0];
    if (backup) {
      try {
        loaded = JSON.parse(
          fs.readFileSync(path.join(backupDir, backup), "utf8"),
        );
        fs.copyFileSync(path.join(backupDir, backup), statePath);
      } catch {
        loaded = undefined;
      }
    }
  }
  if (loaded) {
    users = Array.isArray(loaded.users) ? loaded.users : [];
    auditLogs = Array.isArray(loaded.auditLogs) ? loaded.auditLogs : [];
    localCases = Array.isArray(loaded.localCases) ? loaded.localCases : [];
    localCaseNotes =
      loaded.localCaseNotes && typeof loaded.localCaseNotes === "object"
        ? loaded.localCaseNotes
        : {};
    jobs = Array.isArray(loaded.jobs) ? loaded.jobs : [];
    for (const [id, override] of Object.entries(loaded.alertOverrides || {}))
      alertOverrides.set(id, override);
    if (typeof loaded.workspaceName === "string" && loaded.workspaceName.trim())
      workspaceName = loaded.workspaceName.trim();
    applyPersistedRoles(loaded.roles);
    restoreSessions(loaded.sessions);
  }
  backupState("startup");
}
loadState();
if (postgresEnabled) {
  try {
    const persisted = await loadPostgresState();
    if (persisted) {
      users = Array.isArray(persisted.users) ? persisted.users : [];
      auditLogs = Array.isArray(persisted.auditLogs) ? persisted.auditLogs : [];
      localCases = Array.isArray(persisted.localCases) ? persisted.localCases : [];
      localCaseNotes = persisted.localCaseNotes && typeof persisted.localCaseNotes === "object" ? persisted.localCaseNotes : {};
      jobs = Array.isArray(persisted.jobs) ? persisted.jobs : [];
      workspaceName = typeof persisted.workspaceName === "string" && persisted.workspaceName.trim() ? persisted.workspaceName.trim() : workspaceName;
      alertOverrides.clear();
      for (const [id, override] of Object.entries(persisted.alertOverrides || {})) alertOverrides.set(id, override);
      applyPersistedRoles(persisted.roles);
      if (!persisted.socPhase0PermsApplied) {
        for (const [role, defaults] of Object.entries(permissions)) {
          if (defaults.has("*")) continue;
          const current = roleSettings.get(role) || new Set();
          const NEW_KEYS = ["schedule:read","schedule:manage","integration:read","integration:manage","rule:write","rule:approve","workflow:read","workflow:write","workflow:execute","intel:write","report:read","report:write"];
          for (const key of defaults) if (NEW_KEYS.includes(key)) current.add(key);
          roleSettings.set(role, current);
        }
        socPhase0PermsApplied = true;
        setTimeout(() => persistState("soc-phase0-permissions"), 1000).unref();
      } else socPhase0PermsApplied = true;
      if (!persisted.socPhase5PermsApplied) {
        const add = { Viewer: ["workflow:read"], Responder: ["workflow:approve"] };
        for (const [role, keys] of Object.entries(add)) {
          const current = roleSettings.get(role) || new Set();
          if (!current.has("*")) for (const k of keys) current.add(k);
          roleSettings.set(role, current);
        }
        socPhase5PermsApplied = true;
        setTimeout(() => persistState("soc-phase5-permissions"), 1500).unref();
      } else socPhase5PermsApplied = true;
      restoreSessions(persisted.sessions);
      console.log("PostgreSQL runtime state loaded");
    } else {
      savePostgresState({ users, auditLogs, workspaceName, localCases, localCaseNotes, jobs, alertOverrides: Object.fromEntries(alertOverrides), roles: [...roleSettings].map(([name, values]) => ({ name, permissions: [...values] })) });
      console.log("PostgreSQL runtime state initialized");
    }
  } catch (error) {
    console.error("PostgreSQL unavailable in production; refusing to start:", error.message);
    process.exit(1);
  }
}
const integrationProviders = [
  "wazuh",
  "velociraptor",
  "iris",
  "shuffle",
  "zeek",
  "suricata",
  // "misp", // Deferred to the next release.
];
const integrations = integrationProviders.map((provider) => {
  // MISP configuration check is deferred to the next release:
  // provider === "misp"
  //   ? Boolean(
  //       process.env.MISP_API_URL &&
  //         (process.env.MISP_API_KEY || process.env.MISP_API_TOKEN),
  //     )
  //   : provider === "virustotal"
  const configured =
    provider === "virustotal"
      ? Boolean(process.env.VIRUSTOTAL_API_KEY)
      : provider === "velociraptor"
      ? Boolean(
            process.env.VELOCIRAPTOR_API_CONFIG ||
              process.env.VELOCIRAPTOR_API_URL,
          )
      : provider === "zeek"
        ? Boolean(process.env.ZEEK_API_URL || process.env.ZEEK_LOG_DIR)
        : provider === "suricata"
          ? Boolean(process.env.SURICATA_API_URL || process.env.SURICATA_EVE_PATH)
      : Boolean(process.env[`${provider.toUpperCase()}_API_URL`]);
  return {
    provider,
    configured,
    status: configured ? "Ready to connect" : "Not configured",
  };
});

async function integrationHealth(refresh = false) {
  const live = await checkAllConnectorHealth(integrationProviders, { refresh });
  return live.map(({ provider, status, configured, message }) => ({
    provider,
    status,
    configured,
    ...(message ? { message } : {}),
  }));
}


// ── Dashboard payload SWR cache (2026-12-22 smooth patch) ───────────────────
// 30s fresh, then stale-serve + background refresh; concurrent polls share
// one flight; cache key buckets from/to to 60s so exact-ms polls still hit.
const dashboardPayloadCache = new Map();
async function dashboardPayload(range) {
  const bucket = (v) => {
    const t = Date.parse(v || "");
    return Number.isFinite(t) ? Math.floor(t / 60000) : v || "";
  };
  const key = `${bucket(range.from)}|${bucket(range.to)}`;
  let entry = dashboardPayloadCache.get(key);
  if (entry && Date.now() - entry.at < 30000) return entry.data;
  if (!entry) {
    entry = { at: 0, data: undefined, flight: null };
    dashboardPayloadCache.set(key, entry);
    if (dashboardPayloadCache.size > 50) {
      for (const k of dashboardPayloadCache.keys()) { if (k !== key) { dashboardPayloadCache.delete(k); break; } }
    }
  }
  if (!entry.flight) {
    entry.flight = (async () => {
      try {
        const data = await computeDashboardPayload(range);
        if (data.error && entry.data !== undefined) {
          entry.at = Date.now() - 25000;
          return { ...entry.data, error: data.error, stale: true };
        }
        entry.data = data;
        entry.at = Date.now();
        return data;
      } catch (error) {
        if (entry.data !== undefined) {
          entry.at = Date.now() - 25000;
          return { ...entry.data, error: error?.message || String(error), stale: true };
        }
        throw error;
      } finally { entry.flight = null; }
    })();
    entry.flight.catch(() => {});
  }
  if (entry.data !== undefined) return entry.data;
  return entry.flight;
}
async function computeDashboardPayload(range) {
  const [wazuhData, irisData, networkData, health] = await Promise.all([
    wazuh(range, { alertLimit: 100 }),
    iris(range),
    networkAdapter(range, { limit: 100 }),
    integrationHealth(),
  ]);
  const alertItems = wazuhData.alerts;
  // Same dataset as the Overview donuts: indexed alerts in window.
  // Raw Suricata eve totals (all event types) used to be added here,
  // so the metric/center disagreed with both donuts.
  const totalAlerts = wazuhData.alertsTotal ?? alertItems.length;
  const networkRecords =
    (networkData.suricata.total ?? networkData.suricata.alerts.length) +
    (networkData.zeek.total ?? networkData.zeek.events.length);
  const recordsAnalyzed =
    alertItems.length + wazuhData.agents.length + irisData.cases.length + networkRecords;
  return {
    range,
    metrics: {
      endpoints: wazuhData.agents.length,
      onlineEndpoints: wazuhData.agents.filter(
        (item) => item.status === "Online" || item.status === "active",
      ).length,
      alerts: totalAlerts,
      criticalAlerts:
        wazuhData.alertsBySeverity?.Critical ??
        alertItems.filter((item) => item.severity === "Critical").length,
      incidents: irisData.cases.length,
      criticalIncidents: irisData.cases.filter(
        (item) => item.priority === "Critical",
      ).length,
      eventsAnalyzed: String(
        recordsAnalyzed - alertItems.length + (wazuhData.alertsTotal ?? alertItems.length),
      ),
    },
    alerts: alertItems.slice(0, 10),
    services: Object.fromEntries(health.map((item) => [item.provider, item.status])),
    error: wazuhData.error || irisData.error || networkData.error || null,
  };
}

function json(response, status, body) {
  const request = response.req;
  const origin = request?.headers.origin && originAllowed(request)
    ? request.headers.origin
    : process.env.CORS_ORIGIN || "http://localhost:5173";
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "x-xss-protection": "0",
    "permissions-policy": "camera=(), microphone=(), geolocation=()",
    "content-security-policy": "default-src 'none'; frame-ancestors 'none'",
    "referrer-policy": "no-referrer",
    "vary": "Origin",
    "access-control-allow-origin": origin,
    "access-control-allow-credentials": "true",
  });
  response.end(JSON.stringify(body));
}
function body(request) {
  return new Promise((resolve, reject) => {
    let raw = "";
    let size = 0;
    request.on("data", (chunk) => {
      size += chunk.length;
      if (size > maxBodyBytes) {
        reject(new Error("Request body too large"));
        request.destroy();
        return;
      }
      raw += chunk;
    });
    request.on("end", () => {
      try {
        resolve(raw ? JSON.parse(raw) : {});
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });
  });
}
function tokenFrom(request) {
  const escapedName = sessionCookieName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return request.headers.cookie?.match(
    new RegExp(`(?:^|;\\s*)${escapedName}=([^;]+)`),
  )?.[1];
}
function userFrom(request) {
  const session = sessions.get(tokenFrom(request));
  if (!session || session.sessionExpiresAt <= Date.now()) {
    if (session) {
      sessions.delete(tokenFrom(request));
      persistState("session-expired");
    }
    return undefined;
  }
  const { sessionExpiresAt: _sessionExpiresAt, ...sessionUser } = session;
  return {
    ...sessionUser,
    permissions: roleSettings.get(sessionUser.role) || new Set(),
  };
}
function allowed(user, permission) {
  return (
    user && (user.permissions.has("*") || user.permissions.has(permission))
  );
}
function requirePermission(request, response, permission) {
  const user = userFrom(request);
  if (!user) {
    json(response, 401, { error: "unauthenticated" });
    return null;
  }
  if (!allowed(user, permission)) {
    // Phase 7: denied mutations leave an audit row (reads do not, to
    // keep gated polling from flooding the log).
    if (request.method && !["GET", "HEAD"].includes(request.method)) {
      let pathname = request.url || "";
      try {
        pathname = new URL(request.url, "http://localhost").pathname;
      } catch {}
      audit(
        user,
        "Permission denied",
        `${request.method} ${pathname} requires ${permission}`,
        "Forbidden",
      );
    }
    json(response, 403, { error: "forbidden", required: permission });
    return null;
  }
  return user;
}
function audit(user, action, target, result = "Successful") {
  auditLogs.unshift({
    id: randomUUID(),
    user: user.email,
    role: user.role,
    action,
    target,
    time: new Date().toISOString(),
    result,
  });
  if (auditLogs.length > 10000) auditLogs.length = 10000;
  persistState("audit");
}

// Stored-PCAP summaries are short-lived, actor-bound manifests. The browser
// receives only an unguessable summary id; it never supplies file paths. A
// keep/delete choice consumes the summary exactly once.
const pcapSummaries = new Map();
const PCAP_SUMMARY_TTL_MS = 30 * 60 * 1000;

function prunePcapSummaries() {
  const now = Date.now();
  for (const [id, summary] of pcapSummaries) {
    if (summary.expiresAtMs <= now) pcapSummaries.delete(id);
  }
}

function pcapSummaryForActor(actor, summaryId) {
  prunePcapSummaries();
  const summary = pcapSummaries.get(String(summaryId || ""));
  if (!summary) return null;
  const actorKey = actor.email || actor.id || "";
  if (summary.actorKey !== actorKey) return null;
  return summary;
}

function formatPcapBytes(bytes) {
  const value = Number(bytes || 0);
  if (value >= 1024 ** 3) return `${(value / 1024 ** 3).toFixed(2)} GB`;
  if (value >= 1024 ** 2) return `${(value / 1024 ** 2).toFixed(1)} MB`;
  if (value >= 1024) return `${(value / 1024).toFixed(1)} KB`;
  return `${value} B`;
}

function deterministicPcapNarrative({ fileCount, totalBytes, timeRange, stats }) {
  if (!fileCount) return "No stored packet-capture files were found, so there is nothing to delete.";
  const parts = [
    `${fileCount} stored packet-capture file(s) totaling ${formatPcapBytes(totalBytes)} were summarized.`,
  ];
  if (timeRange?.from && timeRange?.to) {
    parts.push(`The summarized activity covers ${timeRange.from} to ${timeRange.to} (${timeRange.basis}).`);
  }
  if (stats?.sessions != null) {
    parts.push(
      `Packet-session metadata records ${Number(stats.sessions).toLocaleString("en-US")} session(s), ` +
        `${Number(stats.packets || 0).toLocaleString("en-US")} packet(s), and ` +
        `${formatPcapBytes(stats.bytes || 0)} of recorded traffic.`,
    );
  } else {
    parts.push("Packet-session metadata was unavailable, so this summary is based on the exact stored-file inventory.");
  }
  const protocol = stats?.protocols?.[0];
  const destination = stats?.topDestinations?.[0];
  const port = stats?.topDestinationPorts?.[0];
  if (protocol) parts.push(`${protocol.label} is the most common protocol by session count.`);
  if (destination) parts.push(`The most frequent destination is ${destination.label}.`);
  if (port) parts.push(`The most frequent destination port is ${port.label}.`);
  return parts.join(" ");
}

async function pcapSummaryNarrative(summary) {
  const fallback = deterministicPcapNarrative(summary);
  if (!summary.fileCount) {
    return { narrative: fallback, model: { status: "not-needed", model: copilotModel || null } };
  }
  if (!copilotUrl || !copilotModel) {
    return {
      narrative: fallback,
      model: { status: "offline", model: copilotModel || null },
      warning: "AI model is not configured; showing the real stored-file and session statistics without an AI narrative.",
    };
  }
  try {
    const prompt = {
      fileCount: summary.fileCount,
      totalStoredBytes: summary.totalBytes,
      timeRange: summary.timeRange,
      captureState: summary.stats.captureState,
      sessions: summary.stats.sessions,
      packets: summary.stats.packets,
      trafficBytes: summary.stats.bytes,
      dataBytes: summary.stats.dataBytes,
      protocols: summary.stats.protocols,
      topSources: summary.stats.topSources,
      topDestinations: summary.stats.topDestinations,
      topDestinationPorts: summary.stats.topDestinationPorts,
    };
    const result = await copilotCall(
      [
        {
          role: "system",
          content:
            "You summarize stored packet-capture metadata for a security operator. " +
            "Use only the supplied numbers. Do not invent threats, payload contents, or conclusions. " +
            "Write 3 to 5 concise sentences covering volume, time range, dominant protocols, " +
            "frequent destinations or ports, and whether deletion would remove the only stored copy. " +
            "Do not mention vendor or backend tool names.",
        },
        { role: "user", content: JSON.stringify(prompt) },
      ],
      { timeoutMs: 45_000 },
    );
    const narrative = String(result?.content || "").trim();
    if (!narrative) throw new Error("empty model response");
    return {
      narrative: narrative.slice(0, 4000),
      model: { status: "connected", model: copilotModel },
    };
  } catch {
    return {
      narrative: fallback,
      model: { status: "offline", model: copilotModel || null },
      warning: "AI model was unavailable; showing the real stored-file and session statistics without an AI narrative.",
    };
  }
}

function cookie(value, maxAge = 28800) {
  return `${sessionCookieName}=${value}; HttpOnly; SameSite=${isProduction ? "Strict" : "Lax"}; Path=/; Max-Age=${maxAge}${sessionCookieSecure ? "; Secure" : ""}`;
}
function rateLimit(
  request,
  key,
  maxAttempts = loginMaxAttempts,
  windowMs = loginWindowMs,
) {
  const now = Date.now();
  const forwardedFor = request.headers["x-forwarded-for"]?.split(",")[0]?.trim();
  const identity = `${key}:${forwardedFor || request.socket.remoteAddress || "unknown"}`;
  const current = rateLimits.get(identity);
  if (!current || now - current.startedAt >= windowMs) {
    rateLimits.set(identity, { startedAt: now, attempts: 1 });
    return true;
  }
  current.attempts += 1;
  return current.attempts <= maxAttempts;
}
function clearExpiredRateLimits() {
  const cutoff = Date.now() - loginWindowMs;
  for (const [key, value] of rateLimits)
    if (value.startedAt < cutoff) rateLimits.delete(key);
  let purgedSessions = 0;
  for (const [token, session] of sessions)
    if (session.sessionExpiresAt <= Date.now()) {
      sessions.delete(token);
      purgedSessions += 1;
    }
  if (purgedSessions) persistState("session-cleanup");
}
const rateLimitCleanup = setInterval(clearExpiredRateLimits, loginWindowMs);
rateLimitCleanup.unref();
function requestRange(url) {
  return {
    from: url.searchParams.get("from") || undefined,
    to: url.searchParams.get("to") || undefined,
  };
}

function buildEventFilter(opts = {}) {
  const structured =
    opts.structured && typeof opts.structured === "object" ? opts.structured : null;
  const severity = String(opts.severity || "").trim();
  const eventType = String(opts.eventType || "").trim();
  if (!structured && !severity && !eventType) return null;
  return { severity, eventType, structured };
}

async function unifiedEventItems(range, limit = 1000, opts = {}) {
  const singleSource =
    opts.source === "zeek" || opts.source === "suricata" ? opts.source : null;
  const [wazuhResult, networkResult] = await Promise.all([
    singleSource
      ? Promise.resolve({ alerts: [], configured: false, error: null })
      : wazuh(range),
    networkAdapter(range, { limit, q: opts.query || undefined, eventFilter: buildEventFilter(opts) }),
  ]);
  const wazuhItems = wazuhResult.alerts.map((item) => ({
    ...item,
    eventType: item.eventType || "alert",
  }));
  const suricataItems = (singleSource === "zeek"
    ? []
    : networkResult.suricata?.alerts || []).map((event) => ({
    id: event.id || `suricata-${event.time}-${event.flowId || event.eventType}`,
    title: event.signature || `Suricata ${event.eventType || "event"}`,
    severity: event.severity || "Info",
    source: "Suricata",
    endpoint: event.srcIp || "Unknown",
    time: event.time || new Date().toISOString(),
    status: "Open",
    description: `Protocol: ${event.protocol || "—"} | Category: ${event.category || "—"}`,
    eventType: event.eventType,
    srcIp: event.srcIp,
    dstIp: event.dstIp,
    srcPort: event.srcPort,
    dstPort: event.dstPort,
    protocol: event.protocol,
    action: event.action,
    flowId: event.flowId,
    signature: event.signature,
    category: event.category,
    domain: event.hostname || event.dnsQuery || event.tlsSni,
    raw: event.raw,
  }));
  const zeekItems = (singleSource === "suricata"
    ? []
    : networkResult.zeek?.events || []).map((event) => ({
    id: event.id || event.uid || `zeek-${event.time}-${event.srcIp}-${event.dstIp}`,
    title: `Zeek: ${event.service || event.protocol || "network event"} ${event.srcIp || ""} → ${event.dstIp || ""}`,
    severity: event.severity || "Low",
    source: "Zeek",
    endpoint: event.srcIp || "Unknown",
    time: event.time || new Date().toISOString(),
    status: "Open",
    description: `Protocol: ${event.protocol || "—"} | Service: ${event.service || "—"} | State: ${event.connState || "—"}`,
    eventType: event.eventType,
    srcIp: event.srcIp,
    dstIp: event.dstIp,
    srcPort: event.srcPort,
    dstPort: event.dstPort,
    protocol: event.protocol,
    domain: event.query,
    uid: event.uid,
    communityId: event.communityId,
    raw: event.raw || event,
  }));
  return {
    items: [...wazuhItems, ...suricataItems, ...zeekItems].sort((a, b) => Date.parse(b.time || "") - Date.parse(a.time || "")),
    configured: Boolean(wazuhResult.configured || networkResult.configured),
    error: wazuhResult.error || networkResult.error,
    sourceTotals: {
      Zeek: Number(networkResult.zeek?.total || 0),
      Suricata: Number(networkResult.suricata?.total || 0),
    },
    windowSaturated: {
      Zeek: (networkResult.zeek?.events || []).length >= limit,
      Suricata: (networkResult.suricata?.alerts || []).length >= limit,
    },
  };
}

function eventCorrelationMatches(target, candidate) {
  if (!target || !candidate || target.id === candidate.id) return false;
  const strongKeys = ["flowId", "uid", "communityId"];
  if (strongKeys.some((key) => target[key] && candidate[key] && String(target[key]) === String(candidate[key]))) return true;
  const sharedKeys = ["srcIp", "dstIp", "domain", "url", "endpoint", "agentId"];
  const shared = sharedKeys.filter((key) => target[key] && candidate[key] && String(target[key]).toLowerCase() === String(candidate[key]).toLowerCase());
  if (!shared.length) return false;
  const targetTime = Date.parse(target.time || "");
  const candidateTime = Date.parse(candidate.time || "");
  return !Number.isFinite(targetTime) || !Number.isFinite(candidateTime) || Math.abs(targetTime - candidateTime) <= 30 * 60 * 1000;
}

function originAllowed(request) {
  const origin = request.headers.origin;
  if (!origin) return true;

  const allowedOrigins = new Set(
    [
      ...(process.env.CORS_ORIGIN || "")
        .split(",")
        .map((origin) => origin.trim())
        .filter(Boolean),
      "http://localhost:5173",
      "http://127.0.0.1:5173",
      "http://localhost:4173",
      "http://127.0.0.1:4173",
    ].filter(Boolean),
  );

  if (!isProduction && ["GET", "HEAD", "OPTIONS"].includes(request.method))
    return true;

  return (
    allowedOrigins.has(origin) ||
    (!isProduction &&
      /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(origin))
  );
}

const server = createServer(async (request, response) => {
  response.req = request;
  if (request.method === "OPTIONS") {
    if (!originAllowed(request)) {
      response.writeHead(403);
      response.end();
      return;
    }
    response.writeHead(204, {
      "access-control-allow-origin":
        request.headers.origin ||
        process.env.CORS_ORIGIN ||
        "http://localhost:5173",
      "access-control-allow-credentials": "true",
      "access-control-allow-headers": "content-type",
      "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
    });
    response.end();
    return;
  }
  if (!originAllowed(request))
    return json(response, 403, { error: "origin_not_allowed" });
  const url = new URL(request.url, `http://${request.headers.host}`);
  try {
    if (url.pathname.startsWith("/api/soc/control-center")) {
      await handleControlCenterRoute(request, response, url,
        { json, body, requirePermission, audit,
          getAuditLogs: () => auditLogs, checkConnectorHealth });
      return;
    }
    if (url.pathname.startsWith("/api/soc/workflows")) {
      await handleWorkflowRoute(request, response, url,
        { json, body, requirePermission, audit });
      return;
    }
    if (url.pathname.startsWith("/api/soc/intel")) {
      await handleIntelRoute(request, response, url,
        { json, body, requirePermission, audit });
      return;
    }
    if (url.pathname.startsWith("/api/soc/discovery")) {
      await handleDiscoveryRoute(request, response, url,
        { json, body, requirePermission, audit });
      return;
    }
    if (url.pathname.startsWith("/api/soc/rules")) {
      await handleRulesRoute(request, response, url,
        { json, body, requirePermission, audit });
      return;
    }
    if (url.pathname.startsWith("/api/soc/reports")) {
      await handleReportRoute(request, response, url,
        { json, body, requirePermission, audit });
      return;
    }
    if (url.pathname.startsWith("/api/soc/")) {
      await handleSocRoute(request, response, url,
        { json, body, requirePermission, audit });
      return;
    }
    if (url.pathname === "/api/ai/analyst" && request.method === "GET") {
      if (!requirePermission(request, response, "dashboard:read")) return;
      return json(response, 200, await copilotStatus());
    }

    if (url.pathname === "/api/ai/copilot/history" && request.method === "GET") {
      const actor = requirePermission(request, response, "dashboard:read");
      if (!actor) return;
      const all = copilotHistoryRead();
      const entry = all[actor.email || actor.id || "unknown"] || { messages: [] };
      return json(response, 200, { messages: entry.messages || [] });
    }

    if (url.pathname === "/api/ai/copilot/history/clear" && request.method === "POST") {
      const actor = requirePermission(request, response, "dashboard:read");
      if (!actor) return;
      try {
        const all = copilotHistoryRead();
        delete all[actor.email || actor.id || "unknown"];
        fs.writeFileSync(copilotHistoryPath, JSON.stringify(all));
      } catch {}
      return json(response, 200, { ok: true });
    }

    if (url.pathname === "/api/ai/copilot/chat" && request.method === "POST") {
      const actor = requirePermission(request, response, "dashboard:read");
      if (!actor) return;
      const input = await body(request);
      const incoming = Array.isArray(input.messages) ? input.messages.slice(-20) : [];
      const context = input.context && typeof input.context === "object" ? input.context : {};
      response.writeHead(200, { "content-type": "text/event-stream", "cache-control": "no-cache", connection: "keep-alive" });
      const send = (obj) => { try { response.write(`data: ${JSON.stringify(obj)}\n\n`); } catch {} };
      try {
        const status = await copilotStatus();
        if (status.status !== "connected") {
          send({ type: "error", message: (status.status === "not_configured" ? "The AI model is not connected yet. " : "The AI model is offline. ") + status.message });
          send({ type: "done" });
          return response.end();
        }
        const convo = [{ role: "system", content: COPILOT_SYSTEM }];
        let contextText = "";
        if (context.page) contextText += `Current page: ${context.page}\n`;
        if (context.alertId) {
          contextText += `Selected alert id: ${context.alertId}\n`;
          try {
            const found = await pageWazuhAlerts({ range: {}, pageSize: 25, query: String(context.alertId), severity: "All" });
            const item = (found.items || []).find((a) => a.id === context.alertId);
            if (item) contextText += `Selected alert: ${JSON.stringify(item).slice(0, 1500)}\n`;
          } catch {}
          try {
            const { items } = await aisocFetchVerdicts();
            const v = items.find((x) => x.alert_id === context.alertId);
            if (v) contextText += `AiSOC verdict for the selected alert: ${v.verdict} (${v.confidence}%) — ${(v.body?.summary || "").slice(0, 500)}\n`;
          } catch {}
          try {
            const ev = await fetch(`${aisocGatewayUrl}/v1/evidence/${encodeURIComponent(context.alertId)}`, {
              headers: { authorization: `Bearer ${aisocGatewayToken}` },
              signal: AbortSignal.timeout(8000),
            });
            if (ev.ok) {
              const pkg = await ev.json();
              contextText += `AiSOC evidence checks: ${JSON.stringify(pkg.checks_run || [])}; prescore: ${JSON.stringify(pkg.prescore || {})}\n`;
            }
          } catch {}
        }
        if (context.endpoint) contextText += `Selected endpoint: ${context.endpoint}\n`;
        if (contextText) convo.push({ role: "system", content: "Console context (live data):\n" + contextText.slice(0, 4000) });
        for (const m of incoming) {
          if (m && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
            convo.push({ role: m.role, content: m.content.slice(0, 4000) });
        }
        let answer = "";
        let seq = 0;
        for (let round = 0; round < 3 && !answer; round++) {
          const r = await copilotCall(convo, { tools: true });
          if (!r.toolCalls?.length) {
            answer = r.content || "";
            if (answer) send({ type: "delta", text: answer });
            break;
          }
          const calls = r.toolCalls.map((c) => ({ name: c.name, args: c.args || {}, id: c.id || `call_${++seq}` }));
          convo.push({ role: "assistant", content: r.content || "", toolCalls: calls });
          for (const c of calls) {
            send({ type: "tool", name: c.name });
            const out = await copilotTool(c.name, c.args);
            convo.push({ role: "tool", name: c.name, tool_call_id: c.id, content: JSON.stringify(out).slice(0, 6000) });
          }
        }
        if (!answer) {
          const r = await copilotCall(convo, { stream: true, onDelta: (d) => send({ type: "delta", text: d }) });
          answer = r.content || "";
        }
        const lastUser = [...incoming].reverse().find((m) => m.role === "user");
        if (lastUser && answer) copilotHistoryAppend(actor, lastUser.content, answer);
        send({ type: "done" });
      } catch (e) {
        send({ type: "error", message: "Copilot error: " + String(e?.message || e) });
        send({ type: "done" });
      }
      return response.end();
    }
    if (url.pathname === "/api/health" && request.method === "GET") {
      const [services, ai] = await Promise.all([
        integrationHealth(),
        copilotStatus(),
      ]);
      return json(response, 200, {
        status: "ok",
        services: {
          ...Object.fromEntries(services.map((item) => [item.provider, item.status])),
          // Real model probe (host Ollama /api/tags, 30s cached);
          // Offline is reported honestly when the host is down.
          [`AI model (${ai.model || "not configured"})`]:
            ai.status === "connected"
              ? "Connected"
              : ai.status === "not_configured"
                ? "Not configured"
                : "Offline",
        },
        aiModel: {
          model: ai.model,
          status: ai.status,
          message: ai.message,
          checkedAt: new Date().toISOString(),
        },
      });
    }
    if (url.pathname === "/api/workspace" && request.method === "GET")
      return json(response, 200, { name: workspaceName });
    if (url.pathname === "/api/branding" && request.method === "GET") {
      const logoTypes = { ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".svg": "image/svg+xml", ".webp": "image/webp", ".gif": "image/gif", ".ico": "image/x-icon" };
      const usable = (p) => {
        if (!p) return null;
        try {
          return fs.statSync(p).isFile() && logoTypes[path.extname(p).toLowerCase()] ? p : null;
        } catch {
          return null;
        }
      };
      const themeIds = ["night", "day", "midnight", "abyss", "lavender", "sandstone"];
      return json(response, 200, {
        workspaceName,
        defaultTheme: themeIds.includes(process.env.DEFAULT_THEME) ? process.env.DEFAULT_THEME : null,
        logoDarkUrl: usable(process.env.LOGO_DARK_PATH) ? "/api/branding/logo-dark" : null,
        logoLightUrl: usable(process.env.LOGO_LIGHT_PATH) ? "/api/branding/logo-light" : null,
      });
    }
    if (
      (url.pathname === "/api/branding/logo-dark" || url.pathname === "/api/branding/logo-light") &&
      request.method === "GET"
    ) {
      const filePath = url.pathname.endsWith("logo-dark") ? process.env.LOGO_DARK_PATH : process.env.LOGO_LIGHT_PATH;
      const types = { ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".svg": "image/svg+xml", ".webp": "image/webp", ".gif": "image/gif", ".ico": "image/x-icon" };
      const type = filePath ? types[path.extname(filePath).toLowerCase()] : null;
      if (!filePath || !type) return json(response, 404, { error: "Logo not configured" });
      try {
        const data = fs.readFileSync(filePath);
        response.writeHead(200, { "content-type": type, "cache-control": "no-cache" });
        return response.end(data);
      } catch {
        return json(response, 404, { error: "Logo file not found" });
      }
    }
    if (url.pathname === "/api/ready" && request.method === "GET") {
      const ready = users.some(
        (user) => user.role === "Administrator" && user.isActive,
      );
      return json(response, ready ? 200 : 503, {
        status: ready ? "ready" : "not_ready",
        checks: { storage: true, administrator: ready },
      });
    }
    if (url.pathname === "/api/auth/setup-status" && request.method === "GET")
      return json(response, 200, {
        needsSetup: !users.some(
          (user) => user.role === "Administrator" && user.isActive,
        ),
      });
    if (url.pathname === "/api/auth/setup-admin" && request.method === "POST") {
      if (users.some((user) => user.role === "Administrator" && user.isActive))
        return json(response, 409, { error: "admin_already_exists" });
      const input = await body(request);
      if (
        !input.email ||
        !input.password ||
        input.password.length < 12 ||
        !input.displayName
      )
        return json(response, 400, {
          error: "name_email_and_12_character_password_required",
        });
      if (typeof input.workspaceName === "string" && input.workspaceName.trim())
        workspaceName = input.workspaceName.trim().slice(0, 80);
      const recoveryCode = createRecoveryCode();
      const user = {
        id: randomUUID(),
        email: input.email.toLowerCase(),
        displayName: input.displayName,
        role: "Administrator",
        isActive: true,
        passwordHash: await passwordHash(input.password),
        recoveryCodeHash: resetCodeHash(recoveryCode),
        createdAt: new Date().toISOString(),
      };
      users.push(user);
      persistState("admin-created");
      const sessionUser = {
        id: user.id,
        email: user.email,
        displayName: user.displayName,
        role: user.role,
        avatarUrl: user.avatarUrl,
        permissions: permissions.Administrator,
      };
      const token = randomUUID();
      sessions.set(token, {
        ...sessionUser,
        sessionExpiresAt: Date.now() + sessionTtlMs,
      });
      audit(sessionUser, "Initial administrator created", "system bootstrap");
      response.setHeader("set-cookie", cookie(token));
      return json(response, 201, {
        user: { ...sessionUser, permissions: [...sessionUser.permissions] },
        recoveryCode: formatRecoveryCode(recoveryCode),
      });
    }
    if (url.pathname === "/api/auth/login" && request.method === "POST") {
      if (!rateLimit(request, "login"))
        return json(response, 429, { error: "too_many_login_attempts" });
      const input = await body(request);
      const account = users.find(
        (candidate) =>
          candidate.email === String(input.email || "").toLowerCase() &&
          candidate.isActive,
      );
      const passwordOk = await passwordMatches(
        String(input.password || ""),
        account?.passwordHash || dummyPasswordHash,
      );
      if (!account || !passwordOk)
        return json(response, 401, { error: "invalid_credentials" });
      const sessionUser = {
        id: account.id,
        email: account.email,
        displayName: account.displayName,
        role: account.role,
        avatarUrl: account.avatarUrl,
        permissions: roleSettings.get(account.role) || new Set(),
      };
      const token = randomUUID();
      sessions.set(token, {
        ...sessionUser,
        sessionExpiresAt: Date.now() + sessionTtlMs,
      });
      audit(sessionUser, "Login", "session");
      response.setHeader("set-cookie", cookie(token));
      return json(response, 200, {
        user: { ...sessionUser, permissions: [...sessionUser.permissions] },
      });
    }
    if (
      url.pathname === "/api/auth/forgot-password" &&
      request.method === "POST"
    ) {
      if (!rateLimit(request, "password-reset", 5))
        return json(response, 429, { error: "too_many_reset_requests" });
      const input = await body(request);
      const email = String(input.email || "")
        .trim()
        .toLowerCase();
      if (!email) return json(response, 400, { error: "email_required" });
      const account = users.find((u) => u.email === email && u.isActive);
      if (account) {
        const code = String(randomInt(100000, 1000000));
        resetTokens.set(email, {
          codeHash: resetCodeHash(code),
          expiresAt: Date.now() + 15 * 60 * 1000,
        });
        resetAttempts.delete(email);
        try {
          await sendResetEmail(email, code, account.displayName);
        } catch (error) {
          resetTokens.delete(email);
          resetAttempts.delete(email);
          console.error("Password reset delivery failed:", error.message);
          return json(response, 503, { error: "reset_delivery_unavailable" });
        }
      }
      return json(response, 202, {
        ok: true,
        message: "If this email is registered, a reset code has been sent.",
      });
    }
    if (
      url.pathname === "/api/auth/reset-password" &&
      request.method === "POST"
    ) {
      const input = await body(request);
      const email = String(input.email || "")
        .trim()
        .toLowerCase();
      const code = String(input.code || "").trim();
      const newPassword = String(input.password || "");
      const recoveryCode = normalizeRecoveryCode(input.recoveryCode);
      const resetEntry = resetTokens.get(email);
      const attempts = resetAttempts.get(email) || 0;
      if (attempts >= 5) {
        resetTokens.delete(email);
        resetAttempts.delete(email);
        return json(response, 429, {
          error: "too_many_attempts_code_invalidated",
        });
      }
      const account = users.find((u) => u.email === email && u.isActive);
      const validRecovery = Boolean(account?.recoveryCodeHash && resetCodeMatches(recoveryCode, account.recoveryCodeHash));
      const validEmailCode = Boolean(resetEntry && Date.now() <= resetEntry.expiresAt && resetCodeMatches(code, resetEntry.codeHash));
      if (!validRecovery && !validEmailCode) {
        resetAttempts.set(email, attempts + 1);
        return json(response, 400, { error: "invalid_or_expired_code" });
      }
      if (newPassword.length < 12)
        return json(response, 400, { error: "password_too_short" });
      if (!account)
        return json(response, 400, { error: "invalid_or_expired_code" });
      account.passwordHash = await passwordHash(newPassword);
      if (validRecovery) account.recoveryCodeHash = undefined;
      resetTokens.delete(email);
      resetAttempts.delete(email);
      persistState("password-reset");
      audit(
        { email, role: account.role },
        "Password reset completed",
        "account",
      );
      return json(response, 200, { ok: true });
    }

    if (url.pathname === "/api/auth/logout" && request.method === "POST") {
      const user = userFrom(request);
      if (user) audit(user, "Logout", "session");
      sessions.delete(tokenFrom(request));
      persistState("logout");
      response.setHeader("set-cookie", cookie("", 0));
      return json(response, 200, { ok: true });
    }
    if (url.pathname === "/api/auth/me" && request.method === "GET") {
      const user = userFrom(request);
      if (!user) return json(response, 401, { error: "unauthenticated" });
      return json(response, 200, {
        user: { ...user, permissions: [...user.permissions] },
      });
    }
    if (url.pathname === "/api/auth/profile" && request.method === "PUT") {
      const session = userFrom(request);
      if (!session) return json(response, 401, { error: "unauthenticated" });
      const input = await body(request);
      const displayName = String(input.displayName || "").trim();
      const avatarUrl = typeof input.avatarUrl === "string" ? input.avatarUrl.trim() : "";
      if (displayName.length < 2 || displayName.length > 80)
        return json(response, 400, { error: "display_name_invalid" });
      if (avatarUrl && (!/^data:image\/(png|jpeg|webp);base64,/i.test(avatarUrl) || avatarUrl.length > 280000))
        return json(response, 400, { error: "avatar_invalid" });
      const account = users.find((candidate) => candidate.id === session.id && candidate.isActive);
      if (!account) return json(response, 401, { error: "unauthenticated" });
      account.displayName = displayName;
      account.avatarUrl = avatarUrl || undefined;
      for (const [token, activeSession] of sessions) {
        if (activeSession.id === account.id) sessions.set(token, { ...activeSession, displayName, avatarUrl: account.avatarUrl });
      }
      persistState("profile-updated");
      audit({ email: account.email, role: account.role }, "Profile updated", "account");
      const updated = userFrom(request);
      return json(response, 200, { user: { ...updated, permissions: [...updated.permissions] } });
    }
    if (url.pathname === "/api/auth/change-password" && request.method === "POST") {
      const session = userFrom(request);
      if (!session) return json(response, 401, { error: "unauthenticated" });
      const input = await body(request);
      const currentPassword = String(input.currentPassword || "");
      const newPassword = String(input.newPassword || "");
      const account = users.find((candidate) => candidate.id === session.id && candidate.isActive);
      if (!account || !(await passwordMatches(currentPassword, account.passwordHash)))
        return json(response, 400, { error: "current_password_invalid" });
      if (newPassword.length < 12)
        return json(response, 400, { error: "password_too_short" });
      account.passwordHash = await passwordHash(newPassword);
      const currentToken = tokenFrom(request);
      for (const [token, activeSession] of sessions)
        if (activeSession.id === account.id && token !== currentToken) sessions.delete(token);
      persistState("password-changed");
      audit({ email: account.email, role: account.role }, "Password changed", "account");
      return json(response, 200, { ok: true });
    }

    if (url.pathname === "/api/auth/recovery-code" && request.method === "POST") {
      const session = userFrom(request);
      if (!session) return json(response, 401, { error: "unauthenticated" });
      const input = await body(request);
      const account = users.find((candidate) => candidate.id === session.id && candidate.isActive);
      if (!account || !(await passwordMatches(String(input.currentPassword || ""), account.passwordHash)))
        return json(response, 400, { error: "current_password_invalid" });
      const recoveryCode = createRecoveryCode();
      account.recoveryCodeHash = resetCodeHash(recoveryCode);
      persistState("recovery-code-rotated");
      audit(session, "Offline recovery code rotated", "account");
      return json(response, 200, { recoveryCode: formatRecoveryCode(recoveryCode) });
    }
    if (
      url.pathname === "/api/endpoints" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      const [result, velo] = await Promise.all([
        wazuh({}, { alertLimit: 1 }),
        velociraptor(),
      ]);

      // Velociraptor clients ka hostname -> client_id lookup banayein

      const veloByHostname = new Map(
        (velo.clients || []).map((c) => [
          String(
            c.os_info?.hostname || c["os_info.hostname"] || c.hostname || "",
          ).toLowerCase(),
          c.client_id,
        ]),
      );

      const items = result.agents.map((agent) => ({
        ...agent,
        source: "Wazuh",
        veloClientId:
          veloByHostname.get(String(agent.name || "").toLowerCase()) || null,
      }));

      return json(response, 200, {
        items,
        velociraptor: velo.clients,
        velociraptorConfigured: velo.configured,
        velociraptorError: velo.error || null,
        configured: result.configured || velo.configured,
        error: result.error || velo.error || null,
      });
    }
    if (
      url.pathname === "/api/dashboard" &&
      request.method === "GET" &&
      requirePermission(request, response, "dashboard:read")
    ) {
      const range = requestRange(url);
      return json(response, 200, await dashboardPayload(range));
    }

    if (
      url.pathname === "/api/dashboard/timeline" &&
      request.method === "GET" &&
      requirePermission(request, response, "dashboard:read")
    ) {
      const DASHBOARD_RANGES = new Set([
        "15m",
        "1h",
        "24h",
        "7d",
        "30d",
        "all",
      ]);
      const r = url.searchParams.get("range") || "24h";
      const range = DASHBOARD_RANGES.has(r) ? r : "24h";
      const result = await dashboardTimeline(range, {
        refresh: url.searchParams.get("refresh") === "true",
      });
      return json(response, 200, result);
    }
    if (
      url.pathname === "/api/dashboard/breakdown" &&
      request.method === "GET" &&
      requirePermission(request, response, "dashboard:read")
    ) {
      const DASHBOARD_RANGES = new Set([
        "15m",
        "1h",
        "24h",
        "7d",
        "30d",
        "all",
      ]);
      const r = url.searchParams.get("range") || "24h";
      const range = DASHBOARD_RANGES.has(r) ? r : "24h";
      const result = await dashboardBreakdown(range, {
        users,
        localCases,
        refresh: url.searchParams.get("refresh") === "true",
      });
      return json(response, 200, result);
    }

    if (
      url.pathname === "/api/integrations" &&
      request.method === "GET" &&
      requirePermission(request, response, "dashboard:read")
    )
      return json(response, 200, { items: await integrationHealth() });
    if (
      url.pathname === "/api/velociraptor/dashboard" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    )
      return json(response, 200, await velociraptor());
    if (
      url.pathname === "/api/network/controls" &&
      request.method === "GET" &&
      requirePermission(request, response, "network:read")
    )
      return json(response, 200, {
        providers: integrations.filter((item) =>
          ["zeek", "suricata"].includes(item.provider),
        ),
        capabilities: [
          "events",
          "alerts",
          "connections",
          "signatures",
          "pcap references",
        ],
      });
    if (
      url.pathname === "/api/wazuh/controls" &&
      request.method === "GET" &&
      requirePermission(request, response, "rule:read")
    )
      return json(response, 200, {
        configured: integrations.find((item) => item.provider === "wazuh")
          .configured,
        capabilities: [
          "alerts",
          "agents",
          "rules",
          "decoders",
          "vulnerability inventory",
        ],
        message:
          "Configure WAZUH_API_URL and WAZUH_API_TOKEN to load live data.",
      });

    if (
      url.pathname === "/api/events/facets" &&
      request.method === "GET" &&
      requirePermission(request, response, "alert:read")
    ) {
      const range = requestRange(url);
      return json(response, 200, await alertFacets(range));
    }

    if (
      url.pathname === "/api/alerts/verdicts" &&
      request.method === "GET" &&
      requirePermission(request, response, "alert:read")
    ) {
      const { configured, items } = await aisocFetchVerdicts();
      const ids = String(url.searchParams.get("ids") || "")
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean)
        .slice(0, 200);
      const byId = new Map(items.map((v) => [v.alert_id, v]));
      const picked = ids.length
        ? ids.map((id) => byId.get(id)).filter(Boolean)
        : items.slice(0, 200);
      return json(response, 200, {
        configured,
        items: picked.map((v) => ({
          alertId: v.alert_id,
          verdict: v.verdict,
          confidence: v.confidence,
          note: aisocSummaryNote(v.body),
          summary: String(v.body?.summary || ""),
          model: v.body?.model || null,
          notes: v.notes || "",
          analystVerdict: v.analyst_verdict || null,
          createdAt: v.created_at || null,
        })),
      });
    }

    if (
      url.pathname === "/api/alerts/verdict" &&
      request.method === "GET" &&
      requirePermission(request, response, "alert:read")
    ) {
      const id = String(url.searchParams.get("alert_id") || "");
      const { configured, items } = await aisocFetchVerdicts();
      const v = items.find((x) => x.alert_id === id);
      if (!v) return json(response, 200, { configured, verdict: null });
      return json(response, 200, {
        configured,
        verdict: {
          alertId: v.alert_id,
          verdict: v.verdict,
          confidence: v.confidence,
          body: v.body || {},
          notes: v.notes || "",
          analystVerdict: v.analyst_verdict || null,
          createdAt: v.created_at || null,
        },
      });
    }


    // Needs Review queue (2026-11-11): pending AiSOC verdicts, gateway-driven.
    // Pending = verdict needs_review / needs_more_data OR confidence < 60
    // (same rule as the frontend isNeedsReview) AND no analyst feedback yet.
    if (
      url.pathname === "/api/alerts/needs-review" &&
      request.method === "GET" &&
      requirePermission(request, response, "alert:read")
    ) {
      const { configured, items } = await aisocFetchVerdicts();
      const pending = items.filter(
        (v) =>
          !v.analyst_verdict &&
          (v.verdict === "needs_review" ||
            v.verdict === "needs_more_data" ||
            (typeof v.confidence === "number" && v.confidence < 60)),
      );
      // needs-review count-only: overview needs one number, not 169KB of rows
      if (url.searchParams.get("count") === "1")
        return json(response, 200, { configured, total: pending.length, scanned: items.length });
      const sev = (lvl) => (lvl >= 12 ? "Critical" : lvl >= 8 ? "High" : lvl >= 4 ? "Medium" : "Low");
      const rows = pending.map((v) => {
        const summary = String(v.body?.summary || "");
        let title = summary
          .replace(/^A Wazuh alert \(rule level \d+\) detected\s*/i, "")
          .split(". ")[0]
          .trim();
        if (title) title = title.charAt(0).toUpperCase() + title.slice(1, 140);
        if (!title && v.notes === "engine/LLM failure")
          title = `AI analysis failed \u2014 manual review (rule ${v.rule_id || "\u2014"})`;
        const ts = Number(v.created_at || 0);
        const base = {
          id: v.alert_id,
          severity: sev(Number(v.level || 0)),
          title: title || `Rule ${v.rule_id || "\u2014"} alert`,
          source: "Wazuh",
          endpoint: v.agent || "Unknown",
          time: ts ? new Date(ts * 1000).toISOString() : "",
          status: "Open",
          assignee: "",
          description: summary,
          ruleId: String(v.rule_id || ""),
        };
        return { ...base, ...(alertOverrides.get(v.alert_id) || {}) };
      });
      const verdicts = {};
      for (const v of pending)
        verdicts[v.alert_id] = {
          alertId: v.alert_id,
          verdict: v.verdict,
          confidence: v.confidence,
          note: aisocSummaryNote(v.body) || (v.notes === "engine/LLM failure" ? "AI engine could not analyze this alert \u2014 manual review needed." : v.notes || ""),
          summary: String(v.body?.summary || ""),
          model: v.body?.model || null,
          notes: v.notes || "",
          analystVerdict: v.analyst_verdict || null,
          createdAt: v.created_at || null,
        };
      return json(response, 200, { configured, total: pending.length, scanned: items.length, rows, verdicts });
    }
    if (url.pathname === "/api/alerts/verdict-feedback" && request.method === "POST") {
      const actor = requirePermission(request, response, "alert:update");
      if (!actor) return;
      const input = await body(request);
      const alertId = String(input.alertId || "");
      const analystVerdict = String(input.analystVerdict || "");
      if (!alertId || !["confirmed", "disputed"].includes(analystVerdict))
        return json(response, 400, { error: "alertId and analystVerdict (confirmed|disputed) are required" });
      if (!aisocGatewayToken)
        return json(response, 200, { ok: false, configured: false });
      try {
        const res = await fetch(
          `${aisocGatewayUrl}/v1/verdicts/${encodeURIComponent(alertId)}/feedback`,
          {
            method: "POST",
            headers: {
              authorization: `Bearer ${aisocGatewayToken}`,
              "content-type": "application/json",
            },
            body: JSON.stringify({ analyst_verdict: analystVerdict, note: String(input.note || "") }),
            signal: AbortSignal.timeout(8000),
          },
        );
        if (!res.ok) return json(response, 502, { error: "AiSOC gateway rejected the feedback" });
        audit(actor, "AiSOC verdict feedback", alertId);
        return json(response, 200, { ok: true, configured: true });
      } catch {
        return json(response, 502, { error: "AiSOC gateway unreachable" });
      }
    }

    if (
      url.pathname === "/api/alerts/anomalies" &&
      request.method === "GET" &&
      requirePermission(request, response, "alert:read")
    ) {
      if (!anomalyAgentUrl)
        return json(response, 200, { configured: false, counts: { all: 0, needsReview: 0 }, items: [] });
      try {
        const range = url.searchParams.get("range") || "24h";
        const status = url.searchParams.get("status") || "all";
        const data = await anomalyFetch(
          `/v1/anomalies?range=${encodeURIComponent(range)}&status=${encodeURIComponent(status)}`,
        );
        return json(response, 200, {
          configured: true,
          counts: data.counts || { all: (data.items || []).length, needsReview: 0 },
          items: Array.isArray(data.items) ? data.items : [],
        });
      } catch {
        return json(response, 200, { configured: true, error: "anomaly agent unreachable", counts: { all: 0, needsReview: 0 }, items: [] });
      }
    }

    if (
      url.pathname === "/api/alerts/anomalies/detail" &&
      request.method === "GET" &&
      requirePermission(request, response, "alert:read")
    ) {
      if (!anomalyAgentUrl) return json(response, 200, { configured: false, item: null });
      try {
        const id = String(url.searchParams.get("id") || "");
        const data = await anomalyFetch(`/v1/anomalies/detail?id=${encodeURIComponent(id)}`);
        return json(response, 200, { configured: true, item: data.item || null });
      } catch {
        return json(response, 200, { configured: true, error: "anomaly agent unreachable", item: null });
      }
    }

    if (url.pathname === "/api/alerts/anomalies/feedback" && request.method === "POST") {
      const actor = requirePermission(request, response, "alert:update");
      if (!actor) return;
      const input = await body(request);
      const id = String(input.id || "");
      const action = String(input.action || "");
      if (!id || !["confirmed", "dismissed"].includes(action))
        return json(response, 400, { error: "id and action (confirmed|dismissed) are required" });
      if (!anomalyAgentUrl) return json(response, 200, { ok: false, configured: false });
      try {
        await anomalyFetch("/v1/anomalies/feedback", {
          method: "POST",
          body: JSON.stringify({ id, action, note: String(input.note || "") }),
        });
        audit(actor, "AI anomaly feedback", id);
        return json(response, 200, { ok: true, configured: true });
      } catch {
        return json(response, 502, { error: "anomaly agent unreachable" });
      }
    }

    if (
      url.pathname === "/api/events" &&
      request.method === "GET" &&
      requirePermission(request, response, "alert:read")
    ) {
      const range = requestRange(url);
      const page = Math.max(0, Number.parseInt(url.searchParams.get("page") || "0", 10) || 0);
      const pageSize = Math.min(200, Math.max(25, Number.parseInt(url.searchParams.get("pageSize") || "100", 10) || 100));
      const query = String(url.searchParams.get("q") || "").trim().toLowerCase();
      const source = String(url.searchParams.get("source") || "All").trim().toLowerCase();
      const severity = String(url.searchParams.get("severity") || "All").trim().toLowerCase();
      const eventType = String(url.searchParams.get("eventType") || "All").trim().toLowerCase();
      let structuredFilters = null;
      const rawFilters = url.searchParams.get("filters");
      if (rawFilters) {
        try {
          structuredFilters = JSON.parse(rawFilters);
        } catch {
          return json(response, 400, { error: "Invalid filters parameter." });
        }
      }
      if (process.env.TELEMETRY_STORE_READ === "true") {
        const stored = await queryTelemetryEvents({
          ...range,
          page,
          pageSize,
          query,
          source,
          severity,
          eventType,
        });
        if (stored) {
          return json(response, 200, {
            ...stored,
            hasMore: (page + 1) * pageSize < Number(stored.total || 0),
            sources: [],
            eventTypes: [],
          });
        }
      }
      if (
        (source === "all" || source === "wazuh") &&
        process.env.WAZUH_INDEXER_URL
      ) {
        if (eventType !== "all" && eventType !== "alert") {
          return json(response, 200, {
            items: [],
            total: 0,
            page,
            pageSize,
            hasMore: false,
            sources: ["Wazuh"],
            eventTypes: ["alert"],
            configured: true,
          });
        }
        const result = await pageWazuhAlerts({
          range,
          pageSize,
          cursor: url.searchParams.get("cursor") || undefined,
          query,
          severity:
            severity === "all"
              ? "All"
              : `${severity[0].toUpperCase()}${severity.slice(1)}`,
          filters: structuredFilters,
        });
        const items = result.items.map((item) => ({
          ...item,
          ...(alertOverrides.get(item.id) || {}),
        }));
        return json(response, 200, {
          ...result,
          items,
          page,
          hasMore: result.hasMore,
        });
      }
      const singleSourceName =
        source === "zeek" || source === "suricata" ? source : null;
      const deepScan =
        Boolean(query) ||
        severity !== "all" ||
        eventType !== "all" ||
        Boolean(structuredFilters);
      const fetchLimit =
        singleSourceName && !deepScan
          ? Math.min(10000, Math.max(1000, (page + 2) * pageSize))
          : Number(process.env.EVENT_QUERY_LIMIT || 100000);
      const result = await unifiedEventItems(range, fetchLimit, {
        source: singleSourceName,
        query,
        severity:
          severity === "all"
            ? ""
            : `${severity[0].toUpperCase()}${severity.slice(1)}`,
        eventType: eventType === "all" ? "" : eventType,
        structured: structuredFilters,
      });
      const filtered = result.items.filter((item) => {
        const haystack = [
          item.id,
          item.title,
          item.endpoint,
          item.source,
          item.eventType,
          item.srcIp,
          item.dstIp,
          item.domain,
          item.url,
          item.protocol,
          item.action,
          item.category,
          item.ruleId,
          Array.isArray(item.ruleGroups) ? item.ruleGroups.join(" ") : item.ruleGroups,
          item.signature,
          item.flowId,
          item.uid,
          item.communityId,
        ].join(" ").toLowerCase();
        return (!query || haystack.includes(query)) &&
          (source === "all" || String(item.source).toLowerCase() === source) &&
          (severity === "all" || String(item.severity).toLowerCase() === severity) &&
          (eventType === "all" || String(item.eventType).toLowerCase() === eventType);
      });
      const start = page * pageSize;
      const pageItems = filtered.slice(start, start + pageSize);
      let total = filtered.length;
      let hasMore = start + pageSize < filtered.length;
      if (singleSourceName && deepScan) {
        // The adapter applied q/severity/eventType/structured filters over
        // the full parsed set; its total is the true filtered count even
        // when the returned window is smaller.
        const title = singleSourceName === "zeek" ? "Zeek" : "Suricata";
        const adapterTotal = Number(result.sourceTotals?.[title] || 0);
        if (adapterTotal > total) {
          total = adapterTotal;
          hasMore = start + pageSize < total;
        }
      }
      if (singleSourceName && !deepScan) {
        const title =
          singleSourceName === "zeek" ? "Zeek" : "Suricata";
        const sourceTotal = Number(result.sourceTotals?.[title] || 0);
        const saturated = Boolean(result.windowSaturated?.[title]);
        if (!saturated || sourceTotal > filtered.length) {
          total = Math.max(sourceTotal, filtered.length);
          hasMore = start + pageSize < total;
        } else {
          // Window filled up and the source reported no larger total:
          // the true count is a lower bound; paging continues via hasMore.
          total = start + filtered.length;
          hasMore = pageItems.length === pageSize;
        }
      }
      return json(response, 200, {
        items: pageItems,
        total,
        page,
        pageSize,
        hasMore,
        sources: [...new Set(result.items.map((item) => item.source))],
        eventTypes: [...new Set(result.items.map((item) => item.eventType).filter(Boolean))].sort(),
        configured: result.configured,
        error: result.error,
      });
    }

    if (url.pathname === "/api/internal/telemetry/ingest" && request.method === "POST") {
      const expected = process.env.TELEMETRY_INGEST_TOKEN?.trim();
      const received = String(request.headers["x-telemetry-token"] || "");
      if (!expected || received !== expected) return json(response, 401, { error: "telemetry_ingest_unauthorized" });
      const input = await body(request);
      const events = Array.isArray(input?.events) ? input.events : [];
      if (events.length > 1000) return json(response, 413, { error: "telemetry_batch_too_large" });
      return json(response, 202, await ingestTelemetryEvents(events));
    }

    if (
      url.pathname === "/api/events/related" &&
      request.method === "GET" &&
      requirePermission(request, response, "alert:read")
    ) {
      const id = String(url.searchParams.get("id") || "");
      if (!id) return json(response, 400, { error: "event_id_required" });
      const result = await unifiedEventItems(requestRange(url), Number(process.env.EVENT_QUERY_LIMIT || 100000));
      const target = result.items.find((item) => String(item.id) === id);
      if (!target) return json(response, 404, { error: "event_not_found" });
      const items = result.items.filter((item) => eventCorrelationMatches(target, item)).slice(0, 50);
      return json(response, 200, {
        target: { id: target.id, source: target.source, title: target.title },
        items,
        total: items.length,
        correlationKeys: ["IP", "domain", "endpoint", "flow ID", "UID", "community ID", "30-minute window"],
      });
    }

    if (
      url.pathname.startsWith("/api/alerts/") &&
      request.method === "PUT"
    ) {
      const actor = requirePermission(request, response, "alert:update");
      if (!actor) return;
      const alertId = decodeURIComponent(
        url.pathname.slice("/api/alerts/".length),
      );
      if (!alertId) return json(response, 400, { error: "alert_id_required" });
      const input = await body(request);

      if (input.assignee !== undefined && !allowed(actor, "case:assign")) {
        return json(response, 403, {
          error: "forbidden",
          required: "case:assign",
        });
      }
      if (input.assignee) {
        const target = users.find(
          (u) => u.id === input.assignee && u.isActive,
        );
        if (!target)
          return json(response, 400, { error: "invalid_assignee" });
        const targetPerms = roleSettings.get(target.role);
        const targetCanWork =
          targetPerms &&
          (targetPerms.has("*") ||
            targetPerms.has("investigation:run") ||
            targetPerms.has("case:write"));
        if (!targetCanWork)
          return json(response, 400, {
            error: "assignee_role_not_permitted",
          });
      }

      const previous = alertOverrides.get(alertId) || {};
      const next = { ...previous };
      if (typeof input.status === "string") next.status = input.status;
      if (input.assignee !== undefined) next.assignee = input.assignee;
      if (Array.isArray(input.tags)) next.tags = input.tags;
      alertOverrides.set(alertId, next);
      persistState("alert-updated");

      if (input.assignee !== undefined)
        audit(
          actor,
          "Alert assigned",
          `${alertId} -> ${input.assignee || "Unassigned"}`,
        );
      else audit(actor, "Alert updated", alertId);

      return json(response, 200, { alert: { id: alertId, ...next } });
    }

    if (
      url.pathname === "/api/alerts" &&
      request.method === "GET" &&
      requirePermission(request, response, "alert:read")
    ) {
      // Server-side pagination (2026-11-11): the SIEM path pages at the
      // indexer (from/size + aggregations) instead of merging the whole
      // window in memory (~11 MB per call before). Item shape unchanged;
      // the response adds { total, page, pageSize, hasMore, bySeverity,
      // byAgent, statusCounts }.
      const range = requestRange(url);
      const page = Math.max(1, Number.parseInt(url.searchParams.get("page") || "1", 10) || 1);
      const pageSize = Math.min(500, Math.max(25, Number.parseInt(url.searchParams.get("pageSize") || "100", 10) || 100));
      const severityRaw = String(url.searchParams.get("severity") || "All").trim();
      const severity = ["Low", "Medium", "High", "Critical"].includes(severityRaw) ? severityRaw : "All";
      const sourceRaw = String(url.searchParams.get("source") || "All").trim();
      const source = sourceRaw === "SIEM" ? "Wazuh" : sourceRaw;
      const agent = String(url.searchParams.get("agent") || "").trim();
      const query = String(url.searchParams.get("q") || url.searchParams.get("search") || "").trim();
      let structuredFilters = null;
      const rawFilters = url.searchParams.get("filters");
      if (rawFilters) {
        try {
          structuredFilters = JSON.parse(rawFilters);
        } catch {
          return json(response, 400, { error: "Invalid filters parameter." });
        }
      }

      if (source === "Suricata" || source === "Zeek") {
        // Bridge-backed sources are not in the indexer; they stay bounded
        // samples (newest 10k from the bridge), filtered + paged in memory —
        // the same semantics as before, now with page/total.
        const networkResult = await networkAdapter(range, { limit: 10000 }).catch(() => null);
        const mapped =
          source === "Suricata"
            ? (networkResult?.suricata?.alerts || []).map((ev) => ({
                id:
                  ev.id ||
                  `suricata-${ev.time}-${Math.random().toString(36).slice(2)}`,
                title: ev.signature || "Suricata Alert",
                severity: ev.severity || "Medium",
                source: "Suricata",
                endpoint: ev.sourceDestination || "Unknown",
                time: ev.time || new Date().toISOString(),
                status: alertOverrides.get(ev.id)?.status || "Open",
                assignee: alertOverrides.get(ev.id)?.assignee || "",
                description: `Protocol: ${ev.protocol || "—"} | Category: ${ev.category || "—"}`,
                eventType: ev.eventType,
                srcIp: ev.srcIp,
                dstIp: ev.dstIp,
                srcPort: ev.srcPort,
                dstPort: ev.dstPort,
                protocol: ev.protocol,
                action: ev.action,
                flowId: ev.flowId,
                signature: ev.signature,
                category: ev.category,
                domain: ev.hostname || ev.dnsQuery || ev.tlsSni,
                raw: ev.raw,
              }))
            : (networkResult?.zeek?.events || []).map((ev) => ({
                id:
                  ev.uid ||
                  `zeek-${ev.ts}-${Math.random().toString(36).slice(2)}`,
                title: `Zeek: ${ev.service || ev.proto?.toUpperCase() || "Connection"} ${ev["id.orig_h"] || ""} → ${ev["id.resp_h"] || ""}`,
                severity: ev.severity || "Low",
                source: "Zeek",
                endpoint: ev["id.orig_h"] || "Unknown",
                time: ev.ts
                  ? new Date(parseFloat(ev.ts) * 1000).toISOString()
                  : new Date().toISOString(),
                status: alertOverrides.get(ev.uid)?.status || "Open",
                assignee: alertOverrides.get(ev.uid)?.assignee || "",
                description: `Proto: ${ev.proto || "—"} | Service: ${ev.service || "—"} | State: ${ev.conn_state || "—"}`,
                eventType: ev.eventType || "conn",
                srcIp: ev.srcIp || ev["id.orig_h"],
                dstIp: ev.dstIp || ev["id.resp_h"],
                srcPort: ev.srcPort || ev["id.orig_p"],
                dstPort: ev.dstPort || ev["id.resp_p"],
                protocol: ev.protocol || ev.proto,
                domain: ev.query,
                uid: ev.uid,
                communityId: ev.communityId,
                raw: ev.raw || ev,
              }));
        const needle = query.toLowerCase();
        const filtered = mapped.filter(
          (item) =>
            (severity === "All" || item.severity === severity) &&
            (!needle ||
              [item.title, item.endpoint, item.srcIp, item.dstIp, item.domain]
                .join(" ")
                .toLowerCase()
                .includes(needle)),
        );
        const start = (page - 1) * pageSize;
        return json(response, 200, {
          items: filtered.slice(start, start + pageSize),
          total: filtered.length,
          page,
          pageSize,
          hasMore: start + pageSize < filtered.length,
          configured: Boolean(networkResult),
          sources: [source],
        });
      }

      const statusById = {};
      for (const [id, override] of alertOverrides) {
        if (override && override.status) statusById[id] = override.status;
      }
      try {
        const result = await pageWazuhAlertsOffset({
          range,
          page,
          pageSize,
          query,
          severity,
          filters: structuredFilters,
          agent,
          statusById,
        });
        const items = result.items.map((item) => ({
          ...item,
          ...(alertOverrides.get(item.id) || {}),
        }));
        return json(response, 200, { ...result, items, sources: ["Wazuh"] });
      } catch (error) {
        return json(response, 200, {
          items: [],
          total: 0,
          page,
          pageSize,
          hasMore: false,
          bySeverity: { Critical: 0, High: 0, Medium: 0, Low: 0 },
          byAgent: [],
          statusCounts: {},
          configured: false,
          error: error?.message || "alerts unavailable",
        });
      }
    }

    if (
      url.pathname === "/api/response/velociraptor/flow-status" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "investigation:run");
      if (!actor) return;
      const result = await getVelociraptorFlowStatus(await body(request));
      return json(response, result.error ? 502 : 200, result);
    }
    if (
      url.pathname === "/api/response/velociraptor/flow-results" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "investigation:run");
      if (!actor) return;
      const result = await getVelociraptorFlowResults(await body(request));
      return json(response, result.error ? 502 : 200, result);
    }
    if (
      url.pathname === "/api/response/velociraptor/hunt-status" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "investigation:run");
      if (!actor) return;
      const result = await getVelociraptorHuntStatus(await body(request));
      return json(response, result.error ? 502 : 200, result);
    }

    if (
      url.pathname === "/api/response/velociraptor/ioc-search" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "investigation:run");
      if (!actor) return;
      const result = await searchIOC(await body(request));
      audit(actor, "IOC search", "velociraptor");
      return json(response, result.error ? 502 : 202, result);
    }
    if (
      url.pathname === "/api/response/velociraptor/ioc-hunt" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "investigation:run");
      if (!actor) return;
      const result = await huntIOC(await body(request));
      audit(actor, "IOC fleet hunt", "velociraptor");
      return json(response, result.error ? 502 : 202, result);
    }

    if (url.pathname === "/api/dashboard/stream" && request.method === "GET") {
      const actor = requirePermission(request, response, "dashboard:read");
      if (!actor) return;
      const r = url.searchParams.get("range") || "24h";
      const range = ["15m", "1h", "24h", "7d", "30d", "all"].includes(r)
        ? r
        : "24h";

      response.writeHead(200, {
        "content-type": "text/event-stream",
        "cache-control": "no-cache, no-transform",
        connection: "keep-alive",
        "x-accel-buffering": "no",
        "access-control-allow-origin":
          (request.headers.origin && originAllowed(request)
            ? request.headers.origin
            : (process.env.CORS_ORIGIN || "http://localhost:5173").split(",")[0].trim()),
        "access-control-allow-credentials": "true",
      });
      response.write("retry: 5000\n\n");

      const send = async () => {
        try {
          const [breakdown, timeline] = await Promise.all([
            dashboardBreakdown(range, { users, localCases }),
            dashboardTimeline(range),
          ]);
          const latestBucket =
            timeline.buckets[timeline.buckets.length - 1] || null;
          response.write(
            `event: summary\ndata: ${JSON.stringify({
              breakdown,
              timeline,
              latestBucket,
              generatedAt: new Date().toISOString(),
            })}\n\n`,
          );
        } catch (err) {
          console.log("SSE send error:", err.message);
        }
      };

      await send();
      const timer = setInterval(send, 15000);
      request.on("close", () => clearInterval(timer));
      return;
    }

    if (url.pathname === "/api/agents/manager-ip" && request.method === "GET") {
      const actor = requirePermission(request, response, "endpoint:read");
      if (!actor) return;
      return json(response, 200, { ip: process.env.WAZUH_MANAGER_IP || "" });
    }

    if (
      url.pathname === "/api/agents/deploy-command" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "endpoint:read");
      if (!actor) return;
      const input = await body(request);
      const { agentName, os, serverIp, agentGroup } = input;
      if (agentName && !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(agentName))
        return json(response, 400, { error: "invalid_agent_name" });
      if (agentGroup && !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(agentGroup))
        return json(response, 400, { error: "invalid_agent_group" });
      if (!agentName || !os)
        return json(response, 400, { error: "agent_name_and_os_required" });
      const wazuhManagerIp =
        serverIp?.trim() ||
        process.env.WAZUH_MANAGER_IP ||
        new URL(process.env.WAZUH_API_URL || "http://localhost").hostname;
      const result = await generateAgentCommand({
        agentName,
        os,
        wazuhManagerIp,
        agentGroup: agentGroup || "",
      });
      audit(actor, "Agent deploy command generated", `${os}:${agentName}`);
      return json(response, 200, result);
    }

    if (
      url.pathname === "/api/cases" &&
      request.method === "GET" &&
      requirePermission(request, response, "case:read")
    ) {
      const result = await iris(requestRange(url));
      const items = [...localCases, ...result.cases].sort(
        (a, b) =>
          (Date.parse(b.updatedAt || b.createdAt || b.openDate || "") || 0) -
          (Date.parse(a.updatedAt || a.createdAt || a.openDate || "") || 0),
      );
      return json(response, 200, {
        items,
        configured: result.configured,
        error: result.error,
      });
    }

    if (url.pathname === "/api/iris/catalog" && request.method === "GET") {
      const actor = requirePermission(request, response, "case:read");
      if (!actor) return;
      return json(response, 200, await irisCatalog());
    }

    if (
      url.pathname === "/api/iris/classifications" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(
        request,
        response,
        "case:classification:manage",
      );
      if (!actor) return;
      const input = await body(request);
      const name = String(input.name || "").trim();
      const nameExpanded = String(input.nameExpanded || "").trim();
      const description = String(input.description || "").trim();
      if (
        name.length < 2 ||
        name.length > 120 ||
        nameExpanded.length < 2 ||
        nameExpanded.length > 200 ||
        description.length < 2 ||
        description.length > 500
      ) {
        return json(response, 400, { error: "invalid_classification" });
      }
      const result = await irisCreateClassification({
        name,
        nameExpanded,
        description,
      });
      if (result.error) return json(response, 502, { error: result.error });
      audit(actor, "IRIS case classification created", result.classification.id);
      return json(response, 201, result);
    }

    if (url.pathname === "/api/cases" && request.method === "POST") {
      const actor = requirePermission(request, response, "case:write");
      if (!actor) return;
      const input = await body(request);
      const target = input.target || input;

      if (target.assignee && !allowed(actor, "case:assign")) {
        return json(response, 403, {
          error: "forbidden",
          required: "case:assign",
        });
      }
      if (target.assignee) {
        const targetUser = users.find(
          (u) => u.id === target.assignee && u.isActive,
        );
        if (!targetUser)
          return json(response, 400, { error: "invalid_assignee" });
        const targetPerms = roleSettings.get(targetUser.role);
        const targetCanWork =
          targetPerms &&
          (targetPerms.has("*") ||
            targetPerms.has("investigation:run") ||
            targetPerms.has("case:write"));
        if (!targetCanWork)
          return json(response, 400, { error: "assignee_role_not_permitted" });
      }

      const timestamp = new Date().toISOString();
      const irisResult = await irisCreateCase({
        title: String(target.title || "Untitled investigation"),
        description: target.notes || "",
        assignee: target.assignee || "",
        classificationId: target.classificationId || "",
        severityId: target.severityId || "",
      });

      if (irisResult.error) {
        const item = {
          id: `CASE-${Date.now()}`,
          title: String(target.title || "Untitled investigation"),
          priority: target.priority || "Medium",
          classification: target.classification || "Unclassified",
          severity: target.severity || target.priority || "Medium",
          assignee: target.assignee || "Unassigned",
          status: "Open",
          createdAt: timestamp,
          updatedAt: timestamp,
          alertIds: target.alertIds || [],
          notes: target.notes || "",
        };
        localCases.unshift(item);
        persistState("case-created");
        audit(
          actor,
          "Case created (local fallback — IRIS sync failed)",
          item.id,
          "Partial",
        );
        if (target.assignee)
          audit(actor, "Case assigned", `${item.id} -> ${target.assignee}`);
        return json(response, 201, {
          item,
          warning: `IRIS sync failed: ${irisResult.error}`,
        });
      }

      const item = {
        ...irisResult.case,
        priority: target.priority || "Medium",
        classification: target.classification || irisResult.case.classification || "Unclassified",
        severity: target.severity || irisResult.case.severity || target.priority || "Medium",
        alertIds: target.alertIds || [],
      };
      audit(actor, "Case created in IRIS", item.id);
      if (target.assignee)
        audit(actor, "Case assigned", `${item.id} -> ${target.assignee}`);
      return json(response, 201, { item });
    }

    if (
      url.pathname.startsWith("/api/cases/") &&
      request.method === "PUT"
    ) {
      const actor = requirePermission(request, response, "case:write");
      if (!actor) return;
      const caseId = decodeURIComponent(url.pathname.slice("/api/cases/".length));
      const input = await body(request);
      const allowedStatuses = new Set(["Open", "Investigating", "Resolved", "Closed"]);
      if (input.status && !allowedStatuses.has(input.status))
        return json(response, 400, { error: "invalid_case_status" });
      if (input.assignee && !allowed(actor, "case:assign"))
        return json(response, 403, { error: "forbidden", required: "case:assign" });

      const local = localCases.find((item) => item.id === caseId);
      if (local) {
        if (input.status) local.status = input.status;
        if (input.assignee !== undefined) local.assignee = input.assignee || "Unassigned";
        local.updatedAt = new Date().toISOString();
        persistState("case-updated");
        audit(actor, "Case updated", caseId);
        return json(response, 200, { item: local });
      }

      const result = await irisUpdateCase(caseId, input);
      if (result.error)
        return json(response, 502, { error: "iris_update_failed", detail: result.error });
      audit(actor, "IRIS case updated", caseId);
      return json(response, 200, {
        item: { id: caseId, ...input, updatedAt: new Date().toISOString() },
      });
    }

    if (
      url.pathname === "/api/network" &&
      request.method === "GET" &&
      requirePermission(request, response, "network:read")
    ) {
      const pageSize = Math.max(1, Math.min(100000, Number(url.searchParams.get("pageSize") || 200)));
      const page = Math.max(0, Number(url.searchParams.get("page") || 0));
      const result = await networkAdapter(requestRange(url), {
        limit: pageSize,
        offset: page * pageSize,
        q: url.searchParams.get("q") || "",
      });
      return json(response, 200, {
        items: [...result.suricata.alerts, ...result.zeek.events],
        zeek: result.zeek,
        suricata: result.suricata,
        intelligence: result.intelligence,
        error: result.error,
        page,
        pageSize,
      });
    }
    if (
      url.pathname === "/api/network/bridge-url" &&
      request.method === "GET" &&
      requirePermission(request, response, "network:read")
    ) {
      return json(response, 200, {
        zeek: process.env.ZEEK_API_URL || null,
        suricata: process.env.SURICATA_API_URL || null,
      });
    }

    if (
      url.pathname === "/api/rules" &&
      request.method === "GET" &&
      requirePermission(request, response, "rule:read")
    ) {
      const result = await wazuh();
      const query = (url.searchParams.get("q") || "").toLowerCase();
      const items = result.rules.filter(
        (item) =>
          !query ||
          `${item.id} ${item.description}`.toLowerCase().includes(query),
      );
      return json(response, 200, {
        items,
        decoders: result.decoders,
        configured: result.configured,
        error: result.error,
      });
    }
    if (
      url.pathname === "/api/playbooks" &&
      request.method === "GET" &&
      requirePermission(request, response, "playbook:run")
    ) {
      const [velo, shuffleData] = await Promise.all([
        velociraptor(),
        shuffle(),
      ]);
      return json(response, 200, {
        artifacts: velo.artifacts,
        hunts: velo.hunts,
        playbooks: shuffleData.playbooks,
        configured: velo.configured || shuffleData.configured,
        error: velo.error || shuffleData.error,
      });
    }
    if (url.pathname === "/api/jobs" && request.method === "GET") {
      const actor = requirePermission(request, response, "investigation:run");
      if (!actor) return;
      return json(response, 200, { items: jobs.slice(0, 50) });
    }
    // ── Views expansion (additive; see server/views.mjs + DASHBOARD_VIEWS_EXPANSION.md) ──
    if (
      url.pathname === "/api/views/compliance" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      const agent = url.searchParams.get("agent") || "";
      try {
        return json(response, 200, await complianceData(agent));
      } catch (error) {
        return json(response, 200, {
          configured: true, agents: [], checks: null,
          error: error?.message || String(error),
        });
      }
    }
    if (
      url.pathname === "/api/views/compliance/frameworks" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      return json(response, 200, await frameworksData());
    }
    if (
      url.pathname === "/api/views/compliance/reports" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      return json(response, 200, complianceReports());
    }
    if (url.pathname === "/api/views/compliance/report" && request.method === "POST") {
      const actor = requirePermission(request, response, "endpoint:read");
      if (!actor) return;
      const input = await body(request);
      const result = queueComplianceReport(input?.scope || "all");
      if (result.error) return json(response, 400, result);
      audit(actor, "compliance.report_requested", String(input?.scope || "all"));
      return json(response, 200, result);
    }
    if (
      url.pathname === "/api/views/compliance/report-status" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      return json(response, 200, complianceReportStatus(url.searchParams.get("id")));
    }
    if (
      url.pathname === "/api/views/compliance/report-file" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      const filePath = complianceReportPath(url.searchParams.get("name"));
      if (!filePath) return json(response, 404, { error: "Report not found" });
      try {
        const data = fs.readFileSync(filePath);
        response.writeHead(200, {
          "content-type": "application/pdf",
          "content-disposition": `attachment; filename="${path.basename(filePath)}"`,
        });
        return response.end(data);
      } catch {
        return json(response, 404, { error: "Report file not found" });
      }
    }
    if (
      url.pathname === "/api/views/compliance/report-settings" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      return json(response, 200, complianceReportSettings());
    }
    if (url.pathname === "/api/views/compliance/report-settings" && request.method === "POST") {
      const actor = requirePermission(request, response, "endpoint:read");
      if (!actor) return;
      const input = await body(request);
      const result = saveComplianceReportSettings(input || {});
      if (result.error) return json(response, 400, result);
      audit(actor, "compliance.report_settings", );
      return json(response, 200, result);
    }
    if (
      url.pathname === "/api/views/vuln-external" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      return json(response, 200, vulnExternalData());
    }
    if (url.pathname === "/api/views/vuln-external/settings" && request.method === "POST") {
      const actor = requirePermission(request, response, "endpoint:read");
      if (!actor) return;
      const input = await body(request);
      const result = saveVulnExternalSettings(input || {});
      if (result.error) return json(response, 400, result);
      audit(actor, "vuln_external.settings", input?.enabled ? "enabled" : "disabled");
      return json(response, 200, result);
    }
    if (url.pathname === "/api/views/vuln-external/sync" && request.method === "POST") {
      const actor = requirePermission(request, response, "endpoint:read");
      if (!actor) return;
      const result = queueVulnExternalSync();
      audit(actor, "vuln_external.sync_requested", result.requestId);
      return json(response, 200, result);
    }
    if (
      url.pathname === "/api/views/vuln-external/sync-status" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      return json(response, 200, vulnExternalSyncStatus(url.searchParams.get("id")));
    }
    if (
      url.pathname === "/api/views/retention" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      return json(response, 200, retentionData());
    }
    if (url.pathname === "/api/views/retention/settings" && request.method === "POST") {
      const actor = requirePermission(request, response, "endpoint:read");
      if (!actor) return;
      const input = await body(request);
      const result = saveRetentionSettings(input || {});
      if (result.error) return json(response, 400, result);
      audit(actor, "retention.settings",
            `alerts=${result.alertsDays}d archives=${result.archivesDays}d pcapFree=${result.pcapFreePercent}%`);
      const queued = queueRetentionApply();
      return json(response, 200, { ...result, requestId: queued.requestId });
    }
    if (url.pathname === "/api/views/retention/apply" && request.method === "POST") {
      const actor = requirePermission(request, response, "endpoint:read");
      if (!actor) return;
      const result = queueRetentionApply();
      audit(actor, "retention.apply_requested", result.requestId);
      return json(response, 200, result);
    }
    if (
      url.pathname === "/api/views/retention/apply-status" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      return json(response, 200, retentionApplyStatus(url.searchParams.get("id")));
    }
    if (
      url.pathname === "/api/views/threat-intel" &&
      request.method === "GET" &&
      requirePermission(request, response, "threat_intelligence:read")
    ) {
      return json(response, 200, await threatIntelData(url.searchParams.has("fresh")));
    }
    if (
      url.pathname === "/api/views/threat-intel/action-status" &&
      request.method === "GET"
    ) {
      const actor = requirePermission(request, response, "threat_intelligence:read");
      if (!actor) return;
      const id = String(url.searchParams.get("id") || "").replace(/[^a-zA-Z0-9-]/g, "");
      if (!id) return json(response, 400, { error: "missing_id" });
      try {
        const raw = fs.readFileSync(path.join(storageDir, "intel-results", `${id}.json`), "utf8");
        return json(response, 200, { done: true, ...JSON.parse(raw) });
      } catch {
        return json(response, 200, { done: false });
      }
    }
    if (url.pathname === "/api/views/threat-intel/action" && request.method === "POST") {
      const actor = requirePermission(request, response, "threat_intelligence:read");
      if (!actor) return;
      const input = await body(request);
      const action = String(input?.action || "");
      const allowed = ["block", "unblock", "extend", "pull", "pause", "allowlist_add", "allowlist_remove"];
      if (!allowed.includes(action)) return json(response, 400, { error: "unknown_action" });
      const requestId = crypto.randomUUID();
      const reqDir = path.join(storageDir, "intel-requests");
      const resDir = path.join(storageDir, "intel-results");
      fs.mkdirSync(reqDir, { recursive: true });
      fs.mkdirSync(resDir, { recursive: true });
      const payload = {
        id: requestId,
        action,
        ip: String(input?.ip || ""),
        entry: String(input?.entry || ""),
        paused: Boolean(input?.paused),
        by: actor.email || "dashboard",
        at: new Date().toISOString(),
      };
      fs.writeFileSync(path.join(reqDir, `${requestId}.json`), JSON.stringify(payload));
      audit(actor, `Threat intel ${action}`, payload.ip || payload.entry || "pipeline");
      return json(response, 202, { queued: true, requestId });
    }
    if (
      url.pathname === "/api/views/vulnerabilities" &&
      request.method === "GET" &&
      requirePermission(request, response, "endpoint:read")
    ) {
      // Absent param keeps the legacy default agent; an explicit
      // empty/all value means All agents (merged) — the 9090 UI
      // sends agent= for its All-agents view.
      const agentParam = url.searchParams.get("agent");
      const agent = agentParam === null ? "003" : agentParam;
      return json(response, 200, await vulnerabilitiesData(agent, url.searchParams.get("severity") || ""));
    }
    if (
      url.pathname === "/api/views/file-analysis" &&
      request.method === "GET" &&
      requirePermission(request, response, "threat_intelligence:read")
    ) {
      return json(response, 200, await fileAnalysisJobs());
    }
    if (
      url.pathname === "/api/views/file-analysis/job" &&
      request.method === "GET" &&
      requirePermission(request, response, "threat_intelligence:read")
    ) {
      return json(response, 200, await fileAnalysisJobDetail(url.searchParams.get("id")));
    }
    if (url.pathname === "/api/views/file-analysis/submit" && request.method === "POST") {
      const actor = requirePermission(request, response, "threat_intelligence:read");
      if (!actor) return;
      const input = await body(request);
      audit(actor, "File analysis submit", String(input?.kind || "unknown"));
      const result = await submitFileAnalysis(input);
      if (result.error) return json(response, 502, result);
      return json(response, 200, result);
    }
    if (
      url.pathname === "/api/views/network-sessions/pcap" &&
      request.method === "GET"
    ) {
      const actor = requirePermission(request, response, "network:read");
      if (!actor) return;
      const node = url.searchParams.get("node") || "";
      const sid = url.searchParams.get("id") || "";
      const file = await networkSessionPcap(node, sid);
      if (!file) return json(response, 502, { error: "provider_error" });
      audit(actor, "Network session PCAP download", `${node}/${sid}`);
      response.writeHead(200, {
        "content-type": file.contentType,
        "content-length": file.buffer.length,
        "content-disposition": `attachment; filename="session-${sid.replace(/[^A-Za-z0-9._-]/g, "_")}.pcap"`,
        "cache-control": "no-store",
        "x-content-type-options": "nosniff",
      });
      return response.end(file.buffer);
    }

    if (
      url.pathname === "/api/views/network-sessions/pcap-summary/preview" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "network:read");
      if (!actor) return;
      await body(request).catch(() => ({}));
      const inventory = await storedPcapInventory();
      if (!inventory?.ok) {
        return json(response, 502, {
          error: inventory?.error || "pcap_inventory_failed",
          message: inventory?.message || "Stored packet-capture inventory could not be read.",
        });
      }
      const allFiles = inventory.files || [];
      const fileTime = (file) =>
        Number(file.lastTimestamp) || Date.parse(file.modifiedAt) || 0;
      const ranges = [1, 7, 30, null].map((days) => {
        const cutoff = days ? Date.now() - days * 86400000 : 0;
        const inRange = allFiles.filter((file) => fileTime(file) >= cutoff);
        return {
          days,
          fileCount: inRange.length,
          totalBytes: inRange.reduce((sum, f) => sum + Number(f.sizeBytes || 0), 0),
        };
      });
      return json(response, 200, {
        captureState: inventory.captureState || "unknown",
        ranges,
      });
    }
    if (
      url.pathname === "/api/views/network-sessions/pcap-summary" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "network:read");
      if (!actor) return;
      const reqBody = await body(request).catch(() => ({}));
      const rangeDays = [1, 7, 30].includes(Number(reqBody?.days))
        ? Number(reqBody.days)
        : null;
      const inventory = await storedPcapInventory();
      if (!inventory?.ok) {
        audit(actor, "Stored PCAP summary", "inventory", "Failed");
        return json(response, 502, {
          error: inventory?.error || "pcap_inventory_failed",
          message: inventory?.message || "Stored packet-capture inventory could not be read.",
        });
      }
      const cutoffMs = rangeDays ? Date.now() - rangeDays * 86400000 : 0;
      const files = (inventory.files || []).filter((file) => {
        const t = Number(file.lastTimestamp) || Date.parse(file.modifiedAt) || 0;
        return t >= cutoffMs;
      });
      const totalBytes = files.reduce(
        (sum, file) => sum + Number(file.sizeBytes || 0), 0);
      const sessionStats = await storedPcapSessionStats(files);
      const captureState = ["active", "activating", "reloading"].includes(inventory.captureState)
        ? "running"
        : inventory.captureState || "unknown";
      let timeRange = { from: null, to: null, basis: "no stored files" };
      if (sessionStats.firstPacket && sessionStats.lastPacket) {
        timeRange = {
          from: new Date(sessionStats.firstPacket).toISOString(),
          to: new Date(sessionStats.lastPacket).toISOString(),
          basis: "packet-session metadata for the exact summarized files",
        };
      } else if (files.some((file) => file.firstTimestamp || file.lastTimestamp)) {
        const starts = files.map((file) => file.firstTimestamp).filter(Boolean);
        const ends = files.map((file) => file.lastTimestamp).filter(Boolean);
        timeRange = {
          from: starts.length ? new Date(Math.min(...starts)).toISOString() : null,
          to: ends.length ? new Date(Math.max(...ends)).toISOString() : null,
          basis: "packet-capture file metadata",
        };
      } else if (files.length) {
        const modified = files.map((file) => Date.parse(file.modifiedAt)).filter(Number.isFinite);
        timeRange = {
          from: modified.length ? new Date(Math.min(...modified)).toISOString() : null,
          to: modified.length ? new Date(Math.max(...modified)).toISOString() : null,
          basis: "stored-file modification times",
        };
      }
      const warnings = [];
      if (captureState === "running") {
        warnings.push("Packet capture is running. Deletion will be refused until capture is stopped; files created after this summary are not included.");
      }
      if (files.length && !sessionStats.reachable) {
        warnings.push("Packet-session metadata was unavailable; file count, exact manifest, and stored size are still real.");
      }
      const stats = {
        sessions: sessionStats.sessions,
        packets: sessionStats.packets,
        bytes: sessionStats.trafficBytes,
        dataBytes: sessionStats.dataBytes,
        captureState,
        metadataSource: sessionStats.reachable ? "packet-session metadata" : "stored-file inventory",
        protocols: sessionStats.protocols || [],
        topSources: sessionStats.topSources || [],
        topDestinations: sessionStats.topDestinations || [],
        topDestinationPorts: sessionStats.topDestinationPorts || [],
      };
      const summaryDraft = {
        fileCount: files.length,
        totalBytes: totalBytes,
        timeRange,
        stats,
      };
      const narrativeResult = await pcapSummaryNarrative(summaryDraft);
      if (narrativeResult.warning) warnings.push(narrativeResult.warning);
      stats.model = narrativeResult.model;
      const now = Date.now();
      const summaryId = randomBytes(32).toString("base64url");
      const expiresAtMs = now + PCAP_SUMMARY_TTL_MS;
      pcapSummaries.set(summaryId, {
        actorKey: actor.email || actor.id || "",
        createdAtMs: now,
        expiresAtMs,
        files: files.map((file) => ({
          name: file.name,
          sizeBytes: file.sizeBytes,
          mtimeMs: file.mtimeMs,
          dev: file.dev,
          ino: file.ino,
        })),
        fileCount: files.length,
        totalBytes: totalBytes,
      });
      audit(
        actor,
        "Stored PCAP summary generated",
        `${files.length} file(s), ${totalBytes} bytes`,
      );
      return json(response, 200, {
        summaryId,
        generatedAt: new Date(now).toISOString(),
        expiresAt: new Date(expiresAtMs).toISOString(),
        canDelete: allowed(actor, "network:manage"),
        rangeDays,
        fileCount: files.length,
        totalBytes: totalBytes,
        timeRange,
        files: files.map((file) => ({
          name: file.name,
          sizeBytes: file.sizeBytes,
          modifiedAt: file.modifiedAt,
        })),
        stats,
        narrative: narrativeResult.narrative,
        warnings,
      });
    }
    if (
      url.pathname === "/api/views/network-sessions/pcap-summary/keep" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "network:read");
      if (!actor) return;
      const input = await body(request).catch(() => ({}));
      const summary = pcapSummaryForActor(actor, input?.summaryId);
      if (!summary) {
        return json(response, 410, {
          error: "summary_expired",
          message: "This PCAP summary has expired or was already used. Generate a new summary.",
        });
      }
      pcapSummaries.delete(String(input.summaryId));
      audit(
        actor,
        "Stored PCAP files kept",
        `${summary.fileCount} summarized file(s), ${summary.totalBytes} bytes`,
      );
      return json(response, 200, {
        keptCount: summary.fileCount,
        keptBytes: summary.totalBytes,
        message: "Summarized files were kept unchanged.",
      });
    }
    if (
      url.pathname === "/api/views/network-sessions/pcap-summary/delete" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "network:manage");
      if (!actor) return;
      const input = await body(request).catch(() => ({}));
      if (input?.confirm !== true) {
        return json(response, 400, {
          error: "confirmation_required",
          message: "Explicit delete confirmation is required.",
        });
      }
      const summary = pcapSummaryForActor(actor, input?.summaryId);
      if (!summary) {
        return json(response, 410, {
          error: "summary_expired",
          message: "This PCAP summary has expired or was already used. Generate a new summary before deleting.",
        });
      }
      if (!summary.fileCount) {
        pcapSummaries.delete(String(input.summaryId));
        return json(response, 200, {
          deletedCount: 0,
          deletedBytes: 0,
          failed: [],
          metadataCleanup: { status: "skipped", message: "No summarized files to delete." },
        });
      }
      const result = await deleteStoredPcapFiles(summary.files);
      if (result?.error === "capture_running" || result?.error === "capture_state_unknown") {
        audit(
          actor,
          "Stored PCAP delete refused",
          `${summary.fileCount} summarized file(s): ${result.message || result.error}`,
          "Failed",
        );
        return json(response, 409, {
          error: result.error,
          message: result.message || "Packet capture state prevents deletion.",
          captureState: result.captureState || "unknown",
        });
      }
      if (!result || result.error === "pcap_helper_unavailable") {
        audit(actor, "Stored PCAP delete", `${summary.fileCount} summarized file(s)`, "Failed");
        return json(response, 502, {
          error: result?.error || "pcap_delete_failed",
          message: result?.message || "Stored packet-capture deletion failed.",
        });
      }
      // Consume the manifest once a real delete attempt has run. Changed or
      // failed files require a fresh summary so the user reviews current data.
      pcapSummaries.delete(String(input.summaryId));
      const failed = Array.isArray(result.failed) ? result.failed : [];
      const metadataFailed = result.metadataCleanup?.status === "failed";
      audit(
        actor,
        "Stored PCAP summarized files deleted",
        `${result.deletedCount || 0}/${summary.fileCount} file(s), ${result.deletedBytes || 0} bytes freed` +
          (failed.length ? `; failures: ${failed.map((item) => item.name).join(", ")}` : "") +
          (metadataFailed ? "; metadata cleanup failed" : ""),
        failed.length || metadataFailed ? "Partial" : "Successful",
      );
      return json(response, 200, {
        deletedCount: result.deletedCount || 0,
        deletedBytes: result.deletedBytes || 0,
        failed,
        metadataCleanup: result.metadataCleanup || {
          status: "unknown",
          message: "Metadata cleanup status was not reported.",
        },
        captureState: result.captureState || "unknown",
      });
    }
    // Packet-capture control (Automation page): status is a read,
    // start/stop needs network:manage + explicit confirm and is
    // audited. The privileged helper runs the fixed systemctl
    // enable/disable --now; default state stays OFF.
    if (
      url.pathname === "/api/views/packet-capture" &&
      request.method === "GET"
    ) {
      const actor = requirePermission(request, response, "network:read");
      if (!actor) return;
      const status = await packetCaptureStatus();
      if (!status?.ok) {
        return json(response, 502, {
          error: status?.error || "capture_status_failed",
          message: status?.message ||
            "Packet-capture status could not be read.",
        });
      }
      return json(response, 200, {
        running: Boolean(status.running),
        captureState: status.captureState || "unknown",
        serviceState: status.serviceState || "unknown",
        subState: status.subState || null,
        enabledState: status.enabledState || "unknown",
        since: status.since || null,
        fileCount: status.fileCount ?? null,
        totalBytes: status.totalBytes ?? null,
        oldestModifiedAt: status.oldestModifiedAt || null,
        newestModifiedAt: status.newestModifiedAt || null,
        diskFreeBytes: status.diskFreeBytes ?? null,
        diskTotalBytes: status.diskTotalBytes ?? null,
        canManage: allowed(actor, "network:manage"),
      });
    }
    if (
      url.pathname === "/api/views/packet-capture/control" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "network:manage");
      if (!actor) return;
      const input = await body(request).catch(() => ({}));
      const action = input?.action;
      if (action !== "start" && action !== "stop") {
        return json(response, 400, {
          error: "invalid_action",
          message: "Action must be \"start\" or \"stop\".",
        });
      }
      if (input?.confirm !== true) {
        return json(response, 400, {
          error: "confirmation_required",
          message: "Explicit confirmation is required to change packet capture.",
        });
      }
      const result = await packetCaptureControl(action);
      if (!result?.ok) {
        audit(actor, `Packet capture ${action}`,
          result?.message || result?.error || "helper failed", "Failed");
        return json(response, 502, {
          error: result?.error || "capture_control_failed",
          message: result?.message ||
            `Packet capture could not be ${action === "start" ? "started" : "stopped"}.`,
          running: Boolean(result?.running),
          captureState: result?.captureState || "unknown",
          enabledState: result?.enabledState || "unknown",
        });
      }
      audit(actor,
        action === "start" ? "Packet capture started" : "Packet capture stopped",
        `service ${result.captureState || "unknown"}, ` +
          `boot ${result.enabledState || "unknown"}, ` +
          `${result.fileCount ?? "?"} stored file(s), ` +
          `${result.totalBytes ?? "?"} bytes stored`);
      return json(response, 200, {
        action,
        running: Boolean(result.running),
        captureState: result.captureState || "unknown",
        serviceState: result.serviceState || "unknown",
        subState: result.subState || null,
        enabledState: result.enabledState || "unknown",
        since: result.since || null,
        fileCount: result.fileCount ?? null,
        totalBytes: result.totalBytes ?? null,
        oldestModifiedAt: result.oldestModifiedAt || null,
        newestModifiedAt: result.newestModifiedAt || null,
        diskFreeBytes: result.diskFreeBytes ?? null,
        diskTotalBytes: result.diskTotalBytes ?? null,
        canManage: true,
        message: action === "start"
          ? "Packet capture is ON and will also start on boot."
          : "Packet capture is OFF and will not start on boot.",
      });
    }
    if (
      url.pathname === "/api/views/network-sessions" &&
      request.method === "GET" &&
      requirePermission(request, response, "network:read")
    ) {
      if (url.searchParams.has("list")) {
        return json(response, 200, await networkSessionsList(Object.fromEntries(url.searchParams)));
      }
      return json(response, 200, await networkSessionsData());
    }
    /* MISP search API is deferred to the next release.
    if (
      url.pathname === "/api/threat-intelligence/misp" &&
      request.method === "GET" &&
      requirePermission(request, response, "threat_intelligence:read")
    ) {
      const actor = userFrom(request);
      const query = url.searchParams.get("q")?.trim();
      if (!query) return json(response, 400, { error: "query_required" });
      if (query.length > 512)
        return json(response, 400, { error: "query_too_long" });
      audit(actor, "MISP indicator search", query);
      const result = await searchMispAttributes(query);
      if (result.error && result.status === "provider_error")
        return json(response, 502, result);
      return json(response, 200, result);
    }
    */
    if (
      url.pathname === "/api/threat-intelligence/search" &&
      request.method === "GET" &&
      requirePermission(request, response, "threat_intelligence:read")
    ) {
      const actor = userFrom(request);
      const query = url.searchParams.get("q")?.trim();
      if (!query) return json(response, 400, { error: "query_required" });
      audit(actor, "Investigate IOC", query);
      return json(response, 200, await virusTotal(query));
    }
    if (
      url.pathname === "/api/admin/audit-logs" &&
      request.method === "GET" &&
      requirePermission(request, response, "audit_log:read")
    )
      return json(response, 200, { items: auditLogs });

    if (
      url.pathname === "/api/admin/users" &&
      request.method === "GET" &&
      requirePermission(request, response, "user:manage")
    ) {
      const assignableOnly = url.searchParams.get("assignable") === "true";
      const items = users
        .filter((u) => u.isActive)
        .filter((u) => {
          if (!assignableOnly) return true;
          const rolePerms = roleSettings.get(u.role);
          return (
            rolePerms &&
            (rolePerms.has("*") ||
              rolePerms.has("investigation:run") ||
              rolePerms.has("case:write"))
          );
        })
        .map((u) => ({
          id: u.id,
          email: u.email,
          displayName: u.displayName,
          role: u.role,
        }));
      return json(response, 200, { items });
    }

    if (
      url.pathname.startsWith("/api/admin/users/") &&
      url.pathname.includes("/retry/") &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "user:manage");
      if (!actor) return;
      const rest = url.pathname.slice("/api/admin/users/".length); // "<email>/retry/<provider>"
      const [emailPart, , providerPart] = rest.split("/");
      const email = decodeURIComponent(emailPart);
      const provider = decodeURIComponent(providerPart);
      const targetUser = users.find((u) => u.email === email);
      if (!targetUser) return json(response, 404, { error: "user_not_found" });
      const input = await body(request);
      // We never store the plaintext temp password, so retry requires the admin
      // to re-enter it for this one provider rather than us caching it client-side.
      if (!input.password || input.password.length < 12)
        return json(response, 400, { error: "password_required_to_retry" });
      const result = await retryProvisionAccount(provider, {
        email: targetUser.email,
        displayName: targetUser.displayName,
        role: targetUser.role,
        password: input.password,
      });
      audit(
        actor,
        `Retry provisioning (${provider})`,
        email,
        result.status === "created" ? "Successful" : "Failed",
      );
      return json(response, 200, { result });
    }

    if (
      url.pathname.startsWith("/api/admin/users/") &&
      url.pathname.endsWith("/delete") &&
      request.method === "DELETE"
    ) {
      const actor = requirePermission(request, response, "user:manage");
      if (!actor) return;
      const email = decodeURIComponent(
        url.pathname.slice("/api/admin/users/".length, -"/delete".length),
      ).toLowerCase();
      const input = await body(request);
      if (String(input.confirmation || "").trim().toLowerCase() !== email)
        return json(response, 400, { error: "confirmation_email_required" });
      if (actor.email === email)
        return json(response, 400, { error: "cannot_delete_current_account" });
      const targetUser = users.find((user) => user.email === email);
      if (!targetUser) return json(response, 404, { error: "user_not_found" });
      if (
        targetUser.role === "Administrator" &&
        users.filter((user) => user.isActive && user.role === "Administrator").length <= 1
      )
        return json(response, 400, { error: "cannot_delete_last_administrator" });

      const providerResults = await deleteProvisionedAccounts({
        email: targetUser.email,
        displayName: targetUser.displayName,
        role: targetUser.role,
      });
      const blocked = providerResults.filter((result) =>
        ["failed", "unsupported"].includes(result.status),
      );
      if (blocked.length > 0) {
        return json(response, 409, {
          error: "external_account_deletion_incomplete",
          providerResults,
        });
      }

      users = users.filter((user) => user.email !== email);
      for (const [sessionToken, session] of sessions) {
        if (session.id === targetUser.id) sessions.delete(sessionToken);
      }
      persistState("user-deleted");
      audit(actor, "User and provisioned accounts deleted", email);
      return json(response, 200, { email, providerResults });
    }

    if (
      url.pathname === "/api/admin/roles" &&
      request.method === "GET" &&
      requirePermission(request, response, "role:manage")
    )
      return json(response, 200, {
        permissions: permissionCatalog,
        roles: [...roleSettings].map(([name, values]) => ({
          name,
          permissions: [...values],
        })),
      });
    if (url.pathname === "/api/admin/roles" && request.method === "POST") {
      const actor = requirePermission(request, response, "role:manage");
      if (!actor) return;
      const input = await body(request);
      const name = String(input.name || "").trim();
      if (!roleNamePattern.test(name))
        return json(response, 400, { error: "role_name_invalid" });
      if (roleSettings.has(name))
        return json(response, 409, { error: "role_already_exists" });
      const valid = new Set(permissionCatalog.map((item) => item.key));
      const nextPermissions = [
        ...new Set((input.permissions || []).filter((item) => valid.has(item))),
      ];
      roleSettings.set(name, new Set(nextPermissions));
      persistState("role-created");
      audit(actor, "Role created", name);
      return json(response, 201, { role: name, permissions: nextPermissions });
    }
    if (
      url.pathname.startsWith("/api/admin/roles/") &&
      request.method === "DELETE"
    ) {
      const actor = requirePermission(request, response, "role:manage");
      if (!actor) return;
      const role = decodeURIComponent(
        url.pathname.slice("/api/admin/roles/".length),
      );
      if (!roleSettings.has(role))
        return json(response, 404, { error: "role_not_found" });
      if (builtinRoleNames.has(role))
        return json(response, 400, { error: "role_not_deletable" });
      const inUse = users.filter((user) => user.role === role).length;
      if (inUse > 0)
        return json(response, 409, { error: "role_in_use", users: inUse });
      roleSettings.delete(role);
      persistState("role-deleted");
      audit(actor, "Role deleted", role);
      return json(response, 200, { role, deleted: true });
    }
    if (url.pathname === "/api/admin/workspace" && request.method === "PUT") {
      const actor = requirePermission(request, response, "role:manage");
      if (!actor) return;
      const input = await body(request);
      const name = String(input.name || "").trim();
      if (!name || name.length > 80)
        return json(response, 400, { error: "workspace_name_required" });
      workspaceName = name;
      persistState("workspace-change");
      audit(actor, "Workspace name changed", name);
      return json(response, 200, { name: workspaceName });
    }
    if (url.pathname === "/api/admin/users" && request.method === "POST") {
      const actor = requirePermission(request, response, "user:manage");
      if (!actor) return;
      const input = await body(request);
      const role = input.role || "Viewer";
      const email = String(input.email || "")
        .trim()
        .toLowerCase();
      if (
        !email ||
        !input.displayName ||
        !input.password ||
        input.password.length < 12 ||
        !roleSettings.has(role)
      )
        return json(response, 400, {
          error: "name_email_password_role_required",
        });
      if (users.some((candidate) => candidate.email === email))
        return json(response, 409, { error: "user_already_exists" });
      const providerResults = await provisionAccounts({
        email,
        displayName: input.displayName,
        password: input.password,
        role,
      });
      const localUser = {
        id: randomUUID(),
        email,
        displayName: input.displayName,
        role,
        isActive: true,
        passwordHash: await passwordHash(input.password),
        createdAt: new Date().toISOString(),
      };
      users.push(localUser);
      persistState("user-created");
      audit(actor, "User created and provisioned", email);
      return json(response, 201, {
        user: {
          id: localUser.id,
          email,
          displayName: localUser.displayName,
          role,
          isActive: true,
        },
        providerResults,
      });
    }
    if (
      url.pathname.startsWith("/api/admin/roles/") &&
      request.method === "PUT"
    ) {
      const actor = requirePermission(request, response, "role:manage");
      if (!actor) return;
      const role = decodeURIComponent(
        url.pathname.slice("/api/admin/roles/".length),
      );
      const input = await body(request);
      if (!roleSettings.has(role) || role === "Administrator")
        return json(response, 400, { error: "role_not_editable" });
      const valid = new Set(permissionCatalog.map((item) => item.key));
      const nextPermissions = [
        ...new Set((input.permissions || []).filter((item) => valid.has(item))),
      ];
      roleSettings.set(role, new Set(nextPermissions));
      permissions[role] = roleSettings.get(role);
      persistState("role-change");
      audit(actor, "Role permissions changed", role);
      return json(response, 200, { role, permissions: nextPermissions });
    }
    if (
      url.pathname === "/api/admin/backups" &&
      request.method === "GET" &&
      requirePermission(request, response, "audit_log:read")
    )
      return json(response, 200, {
        storage: storageDir,
        backups: fs
          .readdirSync(backupDir)
          .sort()
          .reverse()
          .map((file) => ({
            file,
            size: fs.statSync(path.join(backupDir, file)).size,
          })),
      });
    if (url.pathname === "/api/admin/backups" && request.method === "POST") {
      const actor = requirePermission(request, response, "audit_log:read");
      if (!actor) return;
      backupState("manual");
      audit(actor, "Backup created", "audit logs and state");
      return json(response, 201, { created: true });
    }
    if (
      url.pathname === "/api/response/velociraptor/hunt" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "investigation:run");
      if (!actor) return;
      const result = await runVelociraptorHunt(await body(request));
      audit(actor, "Run Velociraptor hunt", "velociraptor");
      return json(response, result.error ? 502 : 202, result);
    }
    if (
      url.pathname.startsWith("/api/cases/") &&
      url.pathname.endsWith("/detail") &&
      request.method === "GET"
    ) {
      const actor = requirePermission(request, response, "case:read");
      if (!actor) return;
      const caseId = decodeURIComponent(
        url.pathname.slice("/api/cases/".length, -"/detail".length),
      );
      const isLocal = localCases.some((c) => c.id === caseId);
      if (isLocal) {
        const local = localCases.find((c) => c.id === caseId);
        return json(response, 200, {
          source: "local",
          detail: {
            description: local.notes || "",
            socId: local.socId || "",
            client: local.client || "",
            openDate: local.createdAt || "",
            closeDate: local.status === "Closed" ? local.updatedAt : "",
            notes: localCaseNotes[caseId] || [],
            iocs: [],
            assets: [],
            timeline: [],
          },
        });
      }
      const result = await irisCaseDetail(caseId);
      return json(response, result.error ? 502 : 200, {
        source: "iris",
        detail: result.detail,
        error: result.error,
      });
    }
    if (
      url.pathname.startsWith("/api/cases/") &&
      url.pathname.endsWith("/notes") &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "case:write");
      if (!actor) return;
      const caseId = decodeURIComponent(
        url.pathname.slice("/api/cases/".length, -"/notes".length),
      );
      const input = await body(request);
      const isLocal = localCases.some((c) => c.id === caseId);
      if (isLocal) {
        const note = {
          id: randomUUID(),
          title: String(input.title || "Untitled note"),
          content: String(input.content || ""),
          createdAt: new Date().toISOString(),
          author: actor.displayName,
        };
        localCaseNotes[caseId] = [...(localCaseNotes[caseId] || []), note];
        persistState("case-note-added");
        audit(actor, "Case note added", caseId);
        return json(response, 201, { note });
      }
      const result = await irisAddNote(caseId, input.title, input.content);
      if (!result.error) audit(actor, "Case note added", caseId);
      return json(response, result.error ? 502 : 201, result);
    }

    if (
      url.pathname.startsWith("/api/cases/") &&
      url.pathname.endsWith("/iocs") &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "case:write");
      if (!actor) return;
      const caseId = decodeURIComponent(
        url.pathname.slice("/api/cases/".length, -"/iocs".length),
      );
      if (localCases.some((c) => c.id === caseId))
        return json(response, 400, {
          error: "IOCs are only supported on Case-Management-backed cases.",
        });
      const input = await body(request);
      const result = await irisAddIOC(caseId, input);
      if (!result.error) audit(actor, "IOC added to case", caseId);
      return json(response, result.error ? 502 : 201, result);
    }
    if (
      url.pathname.startsWith("/api/cases/") &&
      url.pathname.endsWith("/assets") &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "case:write");
      if (!actor) return;
      const caseId = decodeURIComponent(
        url.pathname.slice("/api/cases/".length, -"/assets".length),
      );
      if (localCases.some((c) => c.id === caseId))
        return json(response, 400, {
          error: "Assets are only supported on Case-Management-backed cases.",
        });
      const input = await body(request);
      const result = await irisAddAsset(caseId, input);
      if (!result.error) audit(actor, "Asset added to case", caseId);
      return json(response, result.error ? 502 : 201, result);
    }
    if (
      url.pathname === "/api/agents/velociraptor-deploy" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "endpoint:respond");
      if (!actor) return;
      const input = await body(request);
      const { host, sshUser, sshPassword, sshKey, os } = input;
      if (!host || !sshUser)
        return json(response, 400, { error: "host_and_sshUser_required" });
      const result = await deployVelociraptorClient({
        host,
        sshUser,
        sshPassword,
        sshKey,
        os: os || "linux",
      });
      audit(
        actor,
        "Velociraptor client deployed",
        host,
        result.success ? "Successful" : "Failed",
      );
      return json(response, result.success ? 200 : 502, result);
    }

    // Artifact: remediation artifacts ke liye endpoint:respond zaroori
    if (
      url.pathname === "/api/response/velociraptor/artifact" &&
      request.method === "POST"
    ) {
      const input = await body(request);
      const needsRespond = /remediation|quarantine/i.test(
        String(input.artifactName || ""),
      );
      const actor = requirePermission(
        request,
        response,
        needsRespond ? "endpoint:respond" : "investigation:run",
      );
      if (!actor) return;
      const result = await collectVelociraptorArtifact(input);
      audit(
        actor,
        "Collect Velociraptor artifact",
        `${input.artifactName}@${input.clientId}`,
        result.error ? "Failed" : "Successful",
      );
      return json(response, result.error ? 502 : 202, result);
    }

    if (
      url.pathname === "/api/response/velociraptor/triage" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "investigation:run");
      if (!actor) return;
      const input = await body(request);
      const result = await collectTriagePackage(input);
      audit(
        actor,
        `Collect triage package (${input.triageType || "quick"})`,
        String(input.clientId),
        result.error ? "Failed" : "Successful",
      );
      return json(response, result.error ? 502 : 202, result);
    }

    if (
      url.pathname === "/api/response/velociraptor/quarantine" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "endpoint:respond");
      if (!actor) return;
      const input = await body(request);
      if (input.confirmed !== true)
        return json(response, 400, { error: "confirmation_required" });
      const result = await quarantineEndpoint(input);
      audit(
        actor,
        "Quarantine endpoint",
        `${input.clientId} | ${String(input.reason || "").slice(0, 120)}`,
        result.error ? "Failed" : "Successful",
      );
      return json(response, result.error ? 502 : 202, result);
    }

    if (
      url.pathname === "/api/response/velociraptor/vql" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "endpoint:respond");
      if (!actor) return;
      const input = await body(request);
      const result = await runVelociraptorVQL(input);
      audit(
        actor,
        "Run VQL investigation",
        String(input.vql || "").slice(0, 200),
        result.error ? "Failed" : "Successful",
      );
      return json(response, result.error ? 502 : 200, result);
    }

    if (
      url.pathname === "/api/response/shuffle/playbook" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "playbook:run");
      if (!actor) return;
      const input = await body(request);
      if (!input.dryRun && input.approved !== true)
        return json(response, 400, { error: "approval_required" });
      const result = await runShufflePlaybook({ ...input, actor: actor.email });
      audit(
        actor,
        input.dryRun ? "Shuffle playbook dry run" : "Run Shuffle playbook",
        String(input.playbook),
        result.error ? "Failed" : "Successful",
      );
      return json(response, result.error ? 502 : 202, result);
    }

    // Analyst (investigation:run) ko bhi artifact list chahiye
    if (url.pathname === "/api/playbooks" && request.method === "GET") {
      const u = userFrom(request);
      if (!u) return json(response, 401, { error: "unauthenticated" });
      if (!allowed(u, "playbook:run") && !allowed(u, "investigation:run"))
        return json(response, 403, { error: "forbidden" });
      const [velo, shuffleData] = await Promise.all([
        velociraptor(),
        shuffle(),
      ]);
      return json(response, 200, {
        artifacts: velo.artifacts,
        hunts: velo.hunts,
        playbooks: shuffleData.playbooks,
        configured: velo.configured || shuffleData.configured,
        error: velo.error || shuffleData.error,
      });
    }

    if (
      url.pathname === "/api/response/shuffle/playbook" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "playbook:run");
      if (!actor) return;
      const result = await runShufflePlaybook(await body(request));
      audit(actor, "Run Shuffle playbook", "shuffle");
      return json(response, result.error ? 502 : 202, result);
    }
    if (
      url.pathname.startsWith("/api/wazuh/rules/") &&
      request.method === "PUT"
    ) {
      const actor = requirePermission(request, response, "rule:manage");
      if (!actor) return;
      const ruleId = url.pathname.split("/").pop();
      const result = await updateWazuhRule(ruleId, await body(request));
      audit(actor, "Update Wazuh rule", ruleId);
      return json(response, result.error ? 502 : 202, result);
    }
    if (
      url.pathname === "/api/wazuh/rules/import" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "rule:manage");
      if (!actor) return;
      const result = await importWazuhRules(await body(request));
      audit(actor, "Import Wazuh rules and decoders", "wazuh");
      return json(response, result.error ? 502 : 202, result);
    }
    if (
      url.pathname === "/api/response/wazuh/event" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "endpoint:respond");
      if (!actor) return;
      const input = await body(request);
      const events = Array.isArray(input.events) ? input.events.filter((event) => typeof event === "string" && event.trim()).slice(0, 10) : [];
      if (!events.length) return json(response, 400, { error: "At least one event is required." });
      const result = await ingestWazuhEvents({ events });
      audit(actor, "Ingest Wazuh test alert", `${events.length} event(s)`);
      return json(response, result.error ? 502 : 202, result);
    }
    if (
      url.pathname === "/api/wazuh/logtest" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "rule:manage");
      if (!actor) return;
      const input = await body(request);
      const events = Array.isArray(input.events) ? input.events.slice(0, 10) : [input];
      if (!events.length || events.some((event) => !event?.event || !event?.log_format || !event?.location))
        return json(response, 400, { error: "Each logtest event requires event, log_format, and location." });
      const results = [];
      let token = typeof input.token === "string" ? input.token : undefined;
      for (const event of events) {
        const result = await runWazuhLogtest({ ...event, ...(token ? { token } : {}) });
        if (result.result?.token) token = result.result.token;
        results.push(result);
        if (result.error) break;
      }
      audit(actor, "Run Wazuh rule test", `${results.length} event(s)`);
      return json(response, results.some((result) => result.error) ? 502 : 200, { results, token });
    }
    if (
      url.pathname === "/api/wazuh/rules/export" &&
      request.method === "POST"
    ) {
      const actor = requirePermission(request, response, "rule:read");
      if (!actor) return;
      const result = await exportWazuhRules(await body(request));
      audit(actor, "Export Wazuh rules and decoders", "wazuh");
      return json(response, result.error ? 502 : 202, result);
    }
    if (url.pathname.startsWith("/api/") && request.method === "POST") {
      const permission = url.pathname.includes("playbook")
        ? "playbook:run"
        : url.pathname.includes("response")
          ? "endpoint:respond"
          : "case:write";
      const actor = requirePermission(request, response, permission);
      if (!actor) return;
      const input = await body(request);
      const job = {
        id: randomUUID(),
        action: input.action || "Mutation",
        target: input.target || url.pathname,
        status: "Queued",
        createdAt: new Date().toISOString(),
        updatedAt: new Date().toISOString(),
      };
      jobs.unshift(job);
      audit(actor, job.action, job.target);
      return json(response, 202, { accepted: true, job });
    }
    if (response.writableEnded) return;
    return json(response, 404, { error: "not_found" });
  } catch (error) {
    if (response.writableEnded) return;
    console.error("API request failed:", request.method, url.pathname, error?.message || error);
    const statusCode = Number.isInteger(error?.statusCode)
      ? error.statusCode
      : isProduction
        ? 500
        : 400;
    return json(response, statusCode, {
      error: isProduction && statusCode >= 500 ? "internal_server_error" : error.message,
    });
  }
});

server.listen(port, host, () => {
  console.log(`XDR API listening on http://${host}:${port}`);
  // Warm caches in the background, but never let cache maintenance compete
  // with authentication. The previous 20s health + 30s parallel warm timers
  // could continuously refresh several heavy dashboard aggregations on the
  // same event loop; an invalid login then waited behind that work and hit
  // the browser's 20s timeout. Warm work is now single-flight, sequential,
  // staggered, and scheduled only after the previous cycle has finished.
  const warmDelayMs = Math.max(
    30000,
    Number(process.env.DASHBOARD_WARM_INTERVAL_MS || 120000),
  );
  const healthDelayMs = Math.max(
    30000,
    Number(process.env.INTEGRATION_HEALTH_INTERVAL_MS || 60000),
  );
  const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  let warmFlight = null;
  let healthFlight = null;
  const runHealth = (refresh) => {
    if (!healthFlight) {
      healthFlight = integrationHealth(refresh)
        .catch(() => {})
        .finally(() => { healthFlight = null; });
    }
    return healthFlight;
  };
  const warm = (refreshHealth) => {
    if (warmFlight) return warmFlight;
    warmFlight = (async () => {
      const now = Date.now();
      const range = {
        from: new Date(now - 24 * 60 * 60 * 1000).toISOString(),
        to: new Date(now).toISOString(),
      };
      const jobs = [
        () => runHealth(refreshHealth),
        () => warmLocalTelemetry(),
        () => dashboardTimeline("24h"),
        () => dashboardBreakdown("24h", { users, localCases }),
        () => dashboardPayload(range),
      ];
      for (const job of jobs) {
        try { await job(); } catch { /* caches retain stale data */ }
        await pause(250);
      }
    })().finally(() => { warmFlight = null; });
    return warmFlight;
  };
  const scheduleWarm = (delay) => {
    const timer = setTimeout(async () => {
      await warm(false).catch(() => {});
      scheduleWarm(warmDelayMs);
    }, delay);
    timer.unref();
  };
  const scheduleHealth = (delay) => {
    const timer = setTimeout(async () => {
      // Dashboard warm already refreshes health; do not run a second probe
      // cycle while that heavier maintenance pass is active.
      if (!warmFlight) await runHealth(true).catch(() => {});
      scheduleHealth(healthDelayMs);
    }, delay);
    timer.unref();
  };
  setTimeout(() => { warm(true).catch(() => {}); }, 1000).unref();
  // Boot warm retries (2026-12-29): first warm can fail while indexer
  // security is still initializing; retry at 20s/50s/100s (single-flight
  // warm() makes overlaps harmless) instead of waiting a full interval.
  for (const d of [20000, 50000, 100000])
    setTimeout(() => { warm(false).catch(() => {}); }, d).unref();
  scheduleWarm(warmDelayMs);
  scheduleHealth(healthDelayMs);
});
function shutdown(signal) {
  console.log(`${signal}: shutting down`);
  clearInterval(rateLimitCleanup);
  void flushPostgresWrites()
    .catch(() => undefined)
    .then(() => closePostgres());
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10000).unref();
}
process.once("SIGTERM", () => shutdown("SIGTERM"));
process.once("SIGINT", () => shutdown("SIGINT"));
