// CyberTitan Centralized AI SOC — Phase 5 Automation Workflows.
// Server-side client for the internal automation (SOAR) engine:
// workflow CRUD/duplicate/import/export, visual-builder graph
// conversion + validation, app/action catalog, manual + scheduled
// execution, execution history/per-action results/retry/debug,
// Human Approval queue and per-workflow Autopilot policies.
// Credentials live only in the server environment (SHUFFLE_API_URL /
// SHUFFLE_API_TOKEN in /etc/xdr.env); never sent to the frontend,
// never logged, never in audit rows or error messages. UI labels are
// generalized server-side; vendor names stay internal.
//
// Safety: production response workflows (CT-*) are never modified by
// tests; dashboard mutations on them need explicit confirmation, and
// real execution of any workflow containing destructive actions is
// blocked pending Human Approval unless an Autopilot policy for that
// workflow explicitly allows destructive actions. Engine webhook
// triggers (full-auto severity>=10 path, dedup cache, allowlist
// guardrails) are untouched by this module.
import { createHash, randomUUID } from "node:crypto";
import { queryPostgres, postgresEnabled } from "../postgres.mjs";

const env = (k) => process.env[k]?.trim() || "";
const httpError = (status, error, extra = {}) => {
  const e = new Error(error); e.statusCode = status;
  Object.assign(e, extra); return e;
};
const str = (v, max = 500) =>
  v === undefined || v === null ? "" : String(v).slice(0, max);
const bool = (v) => v === true || v === 1 || v === "1" || v === "true";
const clampInt = (v, lo, hi, dflt) => {
  const n = Number(v);
  return Number.isInteger(n) ? Math.min(hi, Math.max(lo, n)) : dflt;
};

export const WF_CAPS = {
  nodesMax: 200, edgesMax: 400, argumentBytesMax: 16 * 1024,
  importBytesMax: 512 * 1024, executionsPerWorkflow: 50,
  executionsAggregateMax: 100, approvalsKeep: 500, auditKeep: 2000,
  responseBytesMax: 16 * 1024 * 1024, timeoutMs: 30000,
  catalogCacheMs: 10 * 60 * 1000, resultCharsMax: 4000,
};
export const WF_LIMITATIONS = [
  { area: "Engine trigger start/stop",
    reason: "The engine API does not expose a trigger start/stop route on this build (probed: trigger routes return 404 and saving trigger status is ignored). Enable/disable in this dashboard gates manual, scheduled and approved execution; already-running engine webhook triggers keep their engine-side state and are shown per workflow." },
  { area: "Workflow delete",
    reason: "Engine delete is asynchronous: the workflow can remain listed briefly after a successful delete request, and a second delete then returns 401. The dashboard reports delete as requested and the list reflects the engine state." },
  { area: "Secret parameter values",
    reason: "Parameter values that look like credentials are redacted before reaching the browser and in exports. Saving a workflow restores redacted values server-side; an imported workflow with redacted placeholders needs those values re-entered in the engine." },
  { area: "App authentication assignment",
    reason: "Builder actions use the app/action catalog only; assigning stored app credentials to a node is managed in the engine and shown as the authentication reference when present." },
];

// Generalized display labels (vendor names never rendered in UI).
const LABEL_MAP = [
  [/shuffle tools/gi, "Automation Tools"], [/shuffle/gi, "Automation"],
  [/wazuh/gi, "SIEM"], [/misp/gi, "Intel Platform"],
  [/velociraptor/gi, "Forensics"], [/iris/gi, "Cases"],
  [/zeek/gi, "Network Monitor"], [/suricata/gi, "Network IDS"],
];
export function sanitizeLabel(v, max = 300) {
  let s = str(v, max);
  for (const [re, rep] of LABEL_MAP) s = s.replace(re, rep);
  return s;
}
const SECRET_PARAM = /(api[_-]?key|token|secret|password|passwd|auth|credential|private[_-]?key)/i;
export const REDACTED = "__REDACTED__";
export function isSecretParam(name, value) {
  if (SECRET_PARAM.test(String(name || ""))) return true;
  const v = String(value || "");
  return /^Bearer\s+\S{16,}$/i.test(v);
}

// Destructive-capable action detection (name + label). Manual or
// scheduled execution of a workflow containing any of these needs
// Human Approval unless Autopilot policy explicitly allows it.
const DESTRUCTIVE = /(block|isolate|quarantine|kill|delete|disable|remove|revoke|firewall|drop|ban|shutdown|wipe|purge|execute_bash|execute_python|run_ssh|run_command)/i;
export function isDestructiveAction(action) {
  const name = String(action?.name || action?.actionName || "");
  const label = String(action?.label || "");
  if (DESTRUCTIVE.test(name) || DESTRUCTIVE.test(label)) return true;
  const app = String(action?.app_name || action?.appName || "");
  if (/^http$/i.test(app) && /^delete$/i.test(name)) return true;
  return false;
}
export function destructiveActions(workflow) {
  return (workflow?.actions || []).filter(isDestructiveAction)
    .map((a) => sanitizeLabel(a.label || a.name, 120));
}
export const isProductionWorkflow = (w) =>
  /^CT-/i.test(String(w?.name || ""));

// ---------- engine API client (credentials server-side only) ----------
export function workflowsConfigured() {
  return Boolean(env("SHUFFLE_API_URL") && env("SHUFFLE_API_TOKEN"));
}
export class WorkflowApiError extends Error {
  constructor(message, { status = 0, detail = "" } = {}) {
    super(message); this.status = status; this.detail = detail;
  }
}
export function mapWorkflowError(status, payload) {
  const detail = str(payload?.reason || payload?.message || "", 300);
  if (status === 401 || status === 403)
    return new WorkflowApiError(
      "Automation engine rejected the server credentials or permission",
      { status, detail });
  if (status === 404)
    return new WorkflowApiError("Automation engine resource not found",
      { status, detail });
  if (status === 400)
    return new WorkflowApiError(
      detail || "Automation engine rejected the request (validation)",
      { status, detail });
  if (status >= 500)
    return new WorkflowApiError(
      `Automation engine unavailable (HTTP ${status})`, { status, detail });
  return new WorkflowApiError(
    detail || `Automation engine request failed (HTTP ${status})`,
    { status, detail });
}
export async function engineCall(method, path, body, opts = {}) {
  const base = env("SHUFFLE_API_URL").replace(/\/+$/, "");
  const token = env("SHUFFLE_API_TOKEN");
  if (!base || !token)
    throw new WorkflowApiError("Automation engine is not configured on the server");
  let response;
  try {
    response = await fetch(base + path, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        "x-api-key": token,
        "Content-Type": "application/json",
        "User-Agent": "CyberTitan-SOC-Workflows",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(opts.timeoutMs || WF_CAPS.timeoutMs),
    });
  } catch (e) {
    const timedOut = e?.name === "TimeoutError" || e?.name === "AbortError";
    throw new WorkflowApiError(timedOut
      ? "Automation engine request timed out"
      : "Automation engine unreachable from the server",
      { status: 0, detail: str(e?.cause?.code || e?.message, 120) });
  }
  const text = await response.text().catch(() => "");
  if (text.length > WF_CAPS.responseBytesMax)
    throw new WorkflowApiError("Automation engine response too large",
      { status: response.status });
  let payload = null;
  try { payload = text ? JSON.parse(text) : null; } catch { /* non-JSON */ }
  if (!response.ok) throw mapWorkflowError(response.status, payload);
  if (payload && payload.success === false)
    throw mapWorkflowError(400, payload);
  return payload;
}
async function call(method, path, body, opts) {
  try { return await engineCall(method, path, body, opts); }
  catch (e) {
    if (e instanceof WorkflowApiError) {
      const status = e.status === 404 ? 404 : e.status === 400 ? 422 : 502;
      throw httpError(status, e.message,
        { detail: e.detail || undefined, engineStatus: e.status || undefined });
    }
    throw e;
  }
}
const listWorkflowsRaw = async () => {
  const r = await call("GET", "/api/v1/workflows");
  return Array.isArray(r) ? r : [];
};
const getWorkflowRaw = (id) =>
  call("GET", `/api/v1/workflows/${encodeURIComponent(id)}`);

// ---------- builder graph <-> engine workflow JSON ----------
// Graph: { nodes: [{id, kind:"trigger"|"action", label, triggerType,
//   triggerStatus, appName, appDisplay, appVersion, appId, actionName,
//   params:{name:value}, requiredParams:[names], x, y, destructive}],
//   edges: [{id, source, dest, label,
//   conditions:[{source, check, value}]}],
//   variables: [{name, value}] }
export const CONDITION_CHECKS = ["equals", "does not equal", "contains",
  "does not contain", "starts with", "ends with", "larger than",
  "smaller than", "is empty", "is not empty"];
const paramObj = (name, value, extra = {}) => ({
  description: "", id: "", name, example: "", value: str(value, 8000),
  multiline: false, multiselect: false, options: null, action_field: "",
  variant: "", required: false, configuration: false, tags: null,
  schema: { type: "string" }, skip_multicheck: false, custom_value: false,
  value_replace: null, unique_toggled: false, error: "", hidden: false,
  ...extra,
});

export function workflowToGraph(w) {
  const nodes = [];
  for (const t of w.triggers || []) nodes.push({
    id: t.id, kind: "trigger", label: sanitizeLabel(t.label || t.name || "Trigger", 120),
    triggerType: str(t.trigger_type, 40) || "WEBHOOK",
    triggerStatus: str(t.status, 40) || "stopped",
    x: Number(t.position?.x) || 120, y: Number(t.position?.y) || 200,
    params: {}, requiredParams: [],
  });
  for (const a of w.actions || []) {
    const params = {};
    for (const p of a.parameters || [])
      params[p.name] = isSecretParam(p.name, p.value) && p.value
        ? REDACTED : str(p.value, 8000);
    nodes.push({
      id: a.id, kind: "action",
      label: sanitizeLabel(a.label || a.name, 120),
      appName: str(a.app_name, 120),
      appDisplay: sanitizeLabel(a.app_name, 120),
      appVersion: str(a.app_version, 40), appId: str(a.app_id, 80),
      actionName: str(a.name, 160),
      actionDisplay: sanitizeLabel(String(a.name || "").replaceAll("_", " "), 160),
      params,
      requiredParams: (a.parameters || []).filter((p) => p.required)
        .map((p) => p.name),
      authenticationId: str(a.authentication_id, 80) || null,
      destructive: isDestructiveAction(a),
      isStart: a.id === w.start || Boolean(a.isStartNode),
      x: Number(a.position?.x) || 400, y: Number(a.position?.y) || 200,
    });
  }
  const edges = (w.branches || []).map((b) => ({
    id: b.id, source: b.source_id, dest: b.destination_id,
    label: sanitizeLabel(b.label || "", 120),
    conditions: (b.conditions || []).map((c) => ({
      source: str(c.source?.value ?? c.source, 500),
      check: str(c.condition?.value ?? c.check ?? "equals", 60),
      value: str(c.destination?.value ?? c.value, 500),
    })),
  }));
  return {
    nodes, edges,
    variables: (w.workflow_variables || []).map((v) => ({
      name: str(v.name, 120),
      value: isSecretParam(v.name, v.value) && v.value
        ? REDACTED : str(v.value, 2000),
    })),
    start: w.start || null,
  };
}

// Build engine workflow JSON from a builder graph. When `original` is
// given (edit), unknown engine fields and redacted secret values are
// preserved server-side; only graph-owned parts are replaced.
export function graphToWorkflow(graph, { name, description, original = null, orgId = "" } = {}) {
  const nodes = graph?.nodes || [];
  const edges = graph?.edges || [];
  const origActions = new Map((original?.actions || []).map((a) => [a.id, a]));
  const origTriggers = new Map((original?.triggers || []).map((t) => [t.id, t]));
  const actions = nodes.filter((n) => n.kind === "action").map((n) => {
    const orig = origActions.get(n.id) || {};
    const origParams = new Map((orig.parameters || []).map((p) => [p.name, p]));
    const parameters = Object.entries(n.params || {}).map(([pname, value]) => {
      const op = origParams.get(pname);
      const restored = value === REDACTED && op ? op.value : value;
      return paramObj(pname, restored, {
        required: (n.requiredParams || []).includes(pname) || Boolean(op?.required),
        description: str(op?.description, 300),
        multiline: Boolean(op?.multiline),
      });
    });
    return {
      ...orig,
      app_name: str(n.appName, 120), app_version: str(n.appVersion, 40),
      app_id: str(n.appId, 80), id: n.id,
      label: str(n.label, 120).replace(/\s+/g, "_"),
      name: str(n.actionName, 160), environment: orig.environment || "Shuffle",
      is_valid: true, isStartNode: Boolean(n.isStart),
      position: { x: Number(n.x) || 400, y: Number(n.y) || 200 },
      parameters, errors: [],
      sharing: orig.sharing ?? true, public: orig.public ?? true,
      generated: false,
      authentication_id: str(n.authenticationId || orig.authentication_id, 80),
    };
  });
  const triggers = nodes.filter((n) => n.kind === "trigger").map((n) => {
    const orig = origTriggers.get(n.id) || {};
    return {
      ...orig,
      id: n.id, label: str(n.label, 120) || "Webhook",
      name: orig.name || "Webhook",
      trigger_type: str(n.triggerType, 40) || "WEBHOOK",
      // Engine owns trigger runtime state; preserve it on edit.
      status: orig.status || "stopped",
      app_name: orig.app_name || "", app_version: orig.app_version || "",
      environment: orig.environment || "Shuffle", is_valid: true,
      parameters: orig.parameters || [],
      position: { x: Number(n.x) || 120, y: Number(n.y) || 200 },
      errors: [],
    };
  });
  const branches = edges.map((e) => ({
    id: e.id || randomUUID(), source_id: e.source, destination_id: e.dest,
    label: str(e.label, 120), has_errors: false,
    conditions: (e.conditions || []).map((c) => ({
      source: paramObj("source", c.source),
      condition: paramObj("condition", c.check || "equals"),
      destination: paramObj("destination", c.value),
    })),
    decorator: false, parent_controlled: false, source_parent: "",
  }));
  const startNode = actions.find((a) => a.isStartNode) || actions[0];
  const variables = (graph?.variables || [])
    .filter((v) => str(v.name, 120).trim())
    .map((v) => {
      const orig = (original?.workflow_variables || [])
        .find((x) => x.name === v.name);
      return { name: str(v.name, 120),
        value: v.value === REDACTED && orig ? orig.value : str(v.value, 2000),
        description: str(orig?.description, 300) };
    });
  const wf = {
    ...(original || {}),
    name: str(name, 200), description: str(description, 1000),
    actions, triggers, branches, visual_branches: [],
    workflow_variables: variables,
    start: startNode ? startNode.id : "",
    is_valid: true, status: original?.status || "test",
  };
  if (orgId && !wf.org_id) wf.org_id = orgId;
  if (!original) { delete wf.id; delete wf.owner; delete wf.execution_org; }
  return wf;
}

// Pure graph validation: orphans, cycles, missing required params,
// duplicate labels, dangling edges, condition checks, start node.
export function validateGraph(graph) {
  const issues = [];
  const nodes = graph?.nodes || [], edges = graph?.edges || [];
  if (nodes.length > WF_CAPS.nodesMax)
    issues.push({ level: "error", code: "too_many_nodes",
      message: `Too many nodes (max ${WF_CAPS.nodesMax})` });
  if (edges.length > WF_CAPS.edgesMax)
    issues.push({ level: "error", code: "too_many_edges",
      message: `Too many connections (max ${WF_CAPS.edgesMax})` });
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const actions = nodes.filter((n) => n.kind === "action");
  const triggers = nodes.filter((n) => n.kind === "trigger");
  if (!actions.length)
    issues.push({ level: "error", code: "no_actions",
      message: "Workflow has no action nodes" });
  if (!triggers.length)
    issues.push({ level: "warning", code: "no_trigger",
      message: "No trigger node; workflow can only run manually or on schedule" });
  const labels = new Map();
  for (const n of nodes) {
    const key = String(n.label || "").trim().toLowerCase();
    if (!key) issues.push({ level: "error", code: "missing_label",
      nodeId: n.id, message: "Node is missing a label" });
    else if (labels.has(key)) issues.push({ level: "error",
      code: "duplicate_label", nodeId: n.id,
      message: `Duplicate node label "${n.label}"` });
    else labels.set(key, n.id);
    if (n.kind === "action") {
      if (!n.appName || !n.actionName) issues.push({ level: "error",
        code: "missing_action", nodeId: n.id,
        message: `Node "${n.label}" has no app/action selected` });
      for (const req of n.requiredParams || [])
        if (!String(n.params?.[req] ?? "").trim())
          issues.push({ level: "error", code: "missing_param",
            nodeId: n.id,
            message: `Node "${n.label}" is missing required parameter "${req}"` });
    }
  }
  const adj = new Map(nodes.map((n) => [n.id, []]));
  const indeg = new Map(nodes.map((n) => [n.id, 0]));
  for (const e of edges) {
    if (!byId.has(e.source) || !byId.has(e.dest)) {
      issues.push({ level: "error", code: "dangling_edge", edgeId: e.id,
        message: "Connection points at a node that does not exist" });
      continue;
    }
    if (e.source === e.dest) issues.push({ level: "error",
      code: "self_loop", edgeId: e.id,
      message: `Node "${byId.get(e.source).label}" connects to itself` });
    adj.get(e.source).push(e.dest);
    indeg.set(e.dest, indeg.get(e.dest) + 1);
    for (const c of e.conditions || []) {
      if (!String(c.source || "").trim()) issues.push({ level: "error",
        code: "condition_source", edgeId: e.id,
        message: "Condition is missing its source value" });
      if (!CONDITION_CHECKS.includes(c.check)) issues.push({
        level: "error", code: "condition_check", edgeId: e.id,
        message: `Unknown condition check "${c.check}"` });
    }
  }
  // Cycle detection (iterative DFS).
  const state = new Map();
  let cycle = false;
  for (const n of nodes) {
    if (state.get(n.id)) continue;
    const stack = [[n.id, 0]];
    while (stack.length) {
      const [id, idx] = stack[stack.length - 1];
      if (idx === 0) {
        if (state.get(id) === 1) { cycle = true; stack.pop(); continue; }
        if (state.get(id) === 2) { stack.pop(); continue; }
        state.set(id, 1);
      }
      const next = adj.get(id) || [];
      if (idx < next.length) {
        stack[stack.length - 1][1] += 1;
        const dest = next[idx];
        if (state.get(dest) === 1) cycle = true;
        else if (!state.get(dest)) stack.push([dest, 0]);
      } else { state.set(id, 2); stack.pop(); }
    }
  }
  if (cycle) issues.push({ level: "error", code: "cycle",
    message: "Workflow graph contains a cycle" });
  // Reachability from triggers (or start action) -> orphans.
  const roots = triggers.length ? triggers.map((t) => t.id)
    : actions.filter((a) => a.isStart).map((a) => a.id);
  const seen = new Set(roots);
  const queue = [...roots];
  while (queue.length) {
    const id = queue.shift();
    for (const dest of adj.get(id) || [])
      if (!seen.has(dest)) { seen.add(dest); queue.push(dest); }
  }
  if (roots.length)
    for (const a of actions)
      if (!seen.has(a.id)) issues.push({ level: "error", code: "orphan",
        nodeId: a.id,
        message: `Action "${a.label}" is not connected to the trigger path` });
  const starts = actions.filter((a) => a.isStart);
  if (actions.length && !starts.length)
    issues.push({ level: "warning", code: "no_start",
      message: "No start node marked; first action will be used" });
  if (starts.length > 1)
    issues.push({ level: "error", code: "multiple_start",
      message: "More than one start node is marked" });
  return { valid: !issues.some((i) => i.level === "error"), issues };
}

// Import: fresh ids everywhere so an imported copy never collides.
export function remapWorkflowIds(w) {
  const idMap = new Map();
  const map = (id) => {
    if (!id) return id;
    if (!idMap.has(id)) idMap.set(id, randomUUID());
    return idMap.get(id);
  };
  const copy = JSON.parse(JSON.stringify(w || {}));
  for (const a of copy.actions || []) a.id = map(a.id);
  for (const t of copy.triggers || []) {
    t.id = map(t.id); t.status = "stopped";
    t.parameters = (t.parameters || []).filter((p) => p.name !== "url");
  }
  for (const b of copy.branches || []) {
    b.id = randomUUID();
    b.source_id = map(b.source_id); b.destination_id = map(b.destination_id);
  }
  if (copy.start) copy.start = map(copy.start);
  delete copy.id; delete copy.owner; delete copy.execution_org;
  delete copy.created; delete copy.edited; delete copy.last_runtime;
  copy.status = "test";
  return copy;
}
export function redactWorkflow(w) {
  const copy = JSON.parse(JSON.stringify(w || {}));
  for (const a of copy.actions || [])
    for (const p of a.parameters || [])
      if (isSecretParam(p.name, p.value) && p.value) p.value = REDACTED;
  for (const v of copy.workflow_variables || [])
    if (isSecretParam(v.name, v.value) && v.value) v.value = REDACTED;
  return copy;
}

// ---------- schema: policies, approvals, schedules, audit ----------
let schemaReady = null;
export function ensureWorkflowSchema() {
  if (!postgresEnabled) return Promise.reject(new Error("postgres_unavailable"));
  if (!schemaReady) {
    schemaReady = (async () => {
      await queryPostgres(`
        CREATE TABLE IF NOT EXISTS soc_workflow_policies (
          workflow_id text PRIMARY KEY, workflow_name text NOT NULL DEFAULT '',
          enabled boolean NOT NULL DEFAULT true,
          mode text NOT NULL DEFAULT 'manual',
          allow_destructive boolean NOT NULL DEFAULT false,
          updated_by text, updated_at timestamptz NOT NULL DEFAULT now());
        CREATE TABLE IF NOT EXISTS soc_workflow_approvals (
          id uuid PRIMARY KEY, workflow_id text NOT NULL,
          workflow_name text NOT NULL DEFAULT '',
          argument text NOT NULL DEFAULT '', argument_hash text NOT NULL DEFAULT '',
          reason text NOT NULL DEFAULT '', source text NOT NULL DEFAULT 'manual',
          destructive_actions jsonb NOT NULL DEFAULT '[]'::jsonb,
          status text NOT NULL DEFAULT 'pending',
          requested_by text, decided_by text, decided_at timestamptz,
          decision_reason text, execution_id text,
          created_at timestamptz NOT NULL DEFAULT now());
        CREATE INDEX IF NOT EXISTS soc_wf_approvals_status
          ON soc_workflow_approvals(status, created_at DESC);
        CREATE TABLE IF NOT EXISTS soc_workflow_schedules (
          workflow_id text PRIMARY KEY, workflow_name text NOT NULL DEFAULT '',
          enabled boolean NOT NULL DEFAULT false,
          interval_minutes int NOT NULL DEFAULT 60,
          argument text NOT NULL DEFAULT '',
          last_run_at timestamptz, next_run_at timestamptz,
          last_status text, last_error text, last_execution_id text,
          running boolean NOT NULL DEFAULT false,
          updated_by text, updated_at timestamptz NOT NULL DEFAULT now());
        CREATE TABLE IF NOT EXISTS soc_workflow_audit (
          id uuid PRIMARY KEY, actor text, action text NOT NULL,
          target text, result text NOT NULL DEFAULT 'Successful',
          detail jsonb, created_at timestamptz NOT NULL DEFAULT now());
        CREATE INDEX IF NOT EXISTS soc_wf_audit_time
          ON soc_workflow_audit(created_at DESC);
        CREATE TABLE IF NOT EXISTS soc_workflow_exec_meta (
          execution_id text PRIMARY KEY, workflow_id text NOT NULL,
          source text NOT NULL DEFAULT 'manual', actor text,
          retry_of text, approval_id uuid,
          created_at timestamptz NOT NULL DEFAULT now());`);
    })();
  }
  return schemaReady;
}
async function auditWf(helpers, actor, action, target, detail, result = "Successful") {
  await ensureWorkflowSchema().catch(() => {});
  await queryPostgres(
    `INSERT INTO soc_workflow_audit (id,actor,action,target,result,detail)
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [randomUUID(), actor?.email || actor || "system", action,
     str(target, 300), result,
     detail ? JSON.stringify(detail).slice(0, 4000) : null]).catch(() => {});
  try { helpers?.audit?.(actor, action, str(target, 300), result); } catch {}
}
const argHash = (a) => createHash("sha256").update(String(a || "")).digest("hex");

async function getPolicy(workflowId, workflowName = "") {
  await ensureWorkflowSchema();
  const { rows } = await queryPostgres(
    `SELECT * FROM soc_workflow_policies WHERE workflow_id=$1`, [workflowId]);
  const r = rows[0];
  return r ? { workflowId, workflowName: r.workflow_name || workflowName,
      enabled: r.enabled, mode: r.mode,
      allowDestructive: r.allow_destructive,
      updatedBy: r.updated_by, updatedAt: r.updated_at }
    : { workflowId, workflowName, enabled: true, mode: "manual",
        allowDestructive: false, updatedBy: null, updatedAt: null };
}
async function getSchedule(workflowId) {
  await ensureWorkflowSchema();
  const { rows } = await queryPostgres(
    `SELECT * FROM soc_workflow_schedules WHERE workflow_id=$1`, [workflowId]);
  return rows[0] ? normSchedule(rows[0]) : null;
}
const normSchedule = (r) => ({
  workflowId: r.workflow_id, workflowName: r.workflow_name,
  enabled: r.enabled, intervalMinutes: r.interval_minutes,
  argument: r.argument, lastRunAt: r.last_run_at,
  nextRunAt: r.next_run_at, lastStatus: r.last_status,
  lastError: r.last_error, lastExecutionId: r.last_execution_id,
  updatedBy: r.updated_by, updatedAt: r.updated_at,
});
const normApproval = (r) => ({
  id: r.id, workflowId: r.workflow_id,
  workflowName: sanitizeLabel(r.workflow_name, 200),
  argument: str(r.argument, 2000), reason: str(r.reason, 1000),
  source: r.source, destructiveActions: r.destructive_actions || [],
  status: r.status, requestedBy: r.requested_by,
  decidedBy: r.decided_by, decidedAt: r.decided_at,
  decisionReason: r.decision_reason, executionId: r.execution_id,
  createdAt: r.created_at,
});

// ---------- catalog (real installed apps/actions only) ----------
let catalogCache = { at: 0, data: null };
export async function getCatalog() {
  if (catalogCache.data && Date.now() - catalogCache.at < WF_CAPS.catalogCacheMs)
    return catalogCache.data;
  const apps = await call("GET", "/api/v1/apps", undefined,
    { timeoutMs: 60000 });
  const list = (Array.isArray(apps) ? apps : []).map((a) => ({
    appName: str(a.name, 120),
    displayName: sanitizeLabel(a.name, 120),
    appVersion: str(a.app_version, 40), appId: str(a.id, 80),
    description: sanitizeLabel(a.description, 300),
    categories: (a.categories || []).map((c) => sanitizeLabel(c, 60)),
    actions: (a.actions || []).map((act) => ({
      name: str(act.name, 160),
      displayName: sanitizeLabel(String(act.name || "").replaceAll("_", " "), 160),
      description: sanitizeLabel(act.description, 300),
      destructive: isDestructiveAction({ name: act.name, app_name: a.name }),
      parameters: (act.parameters || []).map((p) => ({
        name: str(p.name, 120), required: Boolean(p.required),
        description: sanitizeLabel(p.description, 240),
        example: isSecretParam(p.name, p.example) ? "" : str(p.example, 200),
        options: Array.isArray(p.options)
          ? p.options.map((o) => str(o, 120)).slice(0, 30) : null,
      })),
    })),
  })).filter((a) => a.actions.length)
    .sort((x, y) => x.displayName.localeCompare(y.displayName));
  const data = { apps: list, appCount: list.length,
    actionCount: list.reduce((n, a) => n + a.actions.length, 0),
    fetchedAt: new Date().toISOString() };
  catalogCache = { at: Date.now(), data };
  return data;
}

// ---------- summaries / detail ----------
function workflowSummary(w, policy, schedule) {
  const triggers = (w.triggers || []).map((t) => ({
    id: t.id, type: str(t.trigger_type, 40),
    label: sanitizeLabel(t.label || t.name, 120),
    status: str(t.status, 40) || "stopped",
  }));
  return {
    id: w.id, name: sanitizeLabel(w.name, 200),
    description: sanitizeLabel(w.description, 500),
    production: isProductionWorkflow(w),
    actionCount: (w.actions || []).length,
    triggerCount: triggers.length, triggers,
    destructiveActions: destructiveActions(w),
    variables: (w.workflow_variables || []).map((v) => str(v.name, 120)),
    editedAt: w.edited ? new Date(Number(w.edited) * 1000).toISOString() : null,
    createdAt: w.created ? new Date(Number(w.created) * 1000).toISOString() : null,
    lastRuntime: w.last_runtime
      ? new Date(Number(w.last_runtime) * 1000).toISOString() : null,
    policy, schedule,
  };
}
async function summariesWithMeta(workflows) {
  await ensureWorkflowSchema();
  const [pol, sch] = await Promise.all([
    queryPostgres(`SELECT * FROM soc_workflow_policies`),
    queryPostgres(`SELECT * FROM soc_workflow_schedules`),
  ]);
  const polMap = new Map(pol.rows.map((r) => [r.workflow_id, r]));
  const schMap = new Map(sch.rows.map((r) => [r.workflow_id, r]));
  return workflows.map((w) => {
    const p = polMap.get(w.id);
    const policy = p ? { workflowId: w.id, workflowName: p.workflow_name,
        enabled: p.enabled, mode: p.mode,
        allowDestructive: p.allow_destructive,
        updatedBy: p.updated_by, updatedAt: p.updated_at }
      : { workflowId: w.id, workflowName: w.name, enabled: true,
          mode: "manual", allowDestructive: false,
          updatedBy: null, updatedAt: null };
    const s = schMap.get(w.id);
    return workflowSummary(w, policy, s ? normSchedule(s) : null);
  });
}
function dependenciesOf(w, all) {
  const byId = new Map(all.map((x) => [x.id, x.name]));
  const deps = [];
  for (const a of w.actions || []) {
    for (const p of a.parameters || []) {
      const v = String(p.value || "");
      if (byId.has(v) && v !== w.id)
        deps.push({ actionLabel: sanitizeLabel(a.label || a.name, 120),
          workflowId: v, workflowName: sanitizeLabel(byId.get(v), 200) });
    }
    if (/subflow/i.test(a.app_name || ""))
      deps.push({ actionLabel: sanitizeLabel(a.label || a.name, 120),
        workflowId: null, workflowName: "Sub-workflow call" });
  }
  return deps;
}

// ---------- execution core (approval/autopilot gate) ----------
async function recordExecMeta(executionId, workflowId, source, actor,
    retryOf = null, approvalId = null) {
  if (!executionId) return;
  await ensureWorkflowSchema().catch(() => {});
  await queryPostgres(
    `INSERT INTO soc_workflow_exec_meta
       (execution_id,workflow_id,source,actor,retry_of,approval_id)
     VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (execution_id) DO NOTHING`,
    [executionId, workflowId, source, actor?.email || actor || "system",
     retryOf, approvalId]).catch(() => {});
}
async function createApproval({ workflow, argument, reason, source, actor }) {
  await ensureWorkflowSchema();
  const id = randomUUID();
  await queryPostgres(
    `INSERT INTO soc_workflow_approvals
       (id,workflow_id,workflow_name,argument,argument_hash,reason,source,
        destructive_actions,requested_by)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
    [id, workflow.id, str(workflow.name, 200), str(argument, WF_CAPS.argumentBytesMax),
     argHash(argument), str(reason, 1000), source,
     JSON.stringify(destructiveActions(workflow)),
     actor?.email || actor || "system"]);
  await queryPostgres(
    `DELETE FROM soc_workflow_approvals WHERE id IN
       (SELECT id FROM soc_workflow_approvals
        WHERE status != 'pending' ORDER BY created_at DESC
        OFFSET $1)`, [WF_CAPS.approvalsKeep]).catch(() => {});
  const { rows } = await queryPostgres(
    `SELECT * FROM soc_workflow_approvals WHERE id=$1`, [id]);
  return normApproval(rows[0]);
}
// Returns {executed, executionId} or {pendingApproval} or throws.
export async function executeWorkflowGated({ workflow, argument = "",
    source = "manual", actor = "system", approvalId = null,
    retryOf = null, helpers = null }) {
  const policy = await getPolicy(workflow.id, workflow.name);
  if (!policy.enabled)
    throw httpError(409, "workflow_disabled",
      { detail: "Workflow is disabled in the dashboard; enable it before executing." });
  const destructive = destructiveActions(workflow);
  const autopilotAllowed = policy.mode === "autopilot" && policy.allowDestructive;
  if (destructive.length && !autopilotAllowed && !approvalId) {
    const approval = await createApproval({
      workflow, argument, source, actor,
      reason: `Destructive actions require human approval: ${destructive.join(", ")}`,
    });
    await auditWf(helpers, actor, "Workflow execution pending approval",
      `${workflow.name} (${workflow.id})`,
      { approvalId: approval.id, destructive, source }, "Pending");
    return { executed: false, pendingApproval: approval, destructive };
  }
  const r = await call("POST",
    `/api/v1/workflows/${encodeURIComponent(workflow.id)}/execute`,
    { execution_argument: str(argument, WF_CAPS.argumentBytesMax), start: "" });
  const executionId = r?.execution_id || null;
  await recordExecMeta(executionId, workflow.id, source, actor, retryOf, approvalId);
  await auditWf(helpers, actor, "Execute workflow",
    `${workflow.name} (${workflow.id})`,
    { executionId, source, destructive, autopilotAllowed, approvalId });
  return { executed: true, executionId, destructive };
}

const normExecution = (e, meta) => ({
  executionId: e.execution_id, workflowId: e.workflow_id || e.workflow?.id,
  workflowName: sanitizeLabel(e.workflow?.name || "", 200),
  status: str(e.status, 40),
  startedAt: e.started_at ? new Date(Number(e.started_at) * 1000).toISOString() : null,
  completedAt: e.completed_at ? new Date(Number(e.completed_at) * 1000).toISOString() : null,
  source: meta?.source || str(e.execution_source, 60) || "engine",
  actor: meta?.actor || null, retryOf: meta?.retry_of || null,
  approvalId: meta?.approval_id || null,
  resultCount: (e.results || []).length,
  argument: str(e.execution_argument, 2000),
});
function normExecutionDetail(e, meta) {
  const base = normExecution(e, meta);
  base.results = (e.results || []).map((r) => ({
    actionId: r.action?.id || null,
    label: sanitizeLabel(r.action?.label || r.action?.name || "action", 160),
    appDisplay: sanitizeLabel(r.action?.app_name || "", 120),
    actionDisplay: sanitizeLabel(
      String(r.action?.name || "").replaceAll("_", " "), 160),
    status: str(r.status, 40),
    startedAt: r.started_at ? new Date(Number(r.started_at) * 1000).toISOString() : null,
    completedAt: r.completed_at ? new Date(Number(r.completed_at) * 1000).toISOString() : null,
    result: sanitizeLabel(
      typeof r.result === "string" ? r.result : JSON.stringify(r.result ?? ""),
      WF_CAPS.resultCharsMax),
    error: r.status && !/success|finished/i.test(r.status)
      ? sanitizeLabel(typeof r.result === "string" ? r.result
          : JSON.stringify(r.result ?? ""), 1000) : null,
  }));
  base.debug = {
    failedActions: base.results.filter((r) =>
      (r.status && !/success|finished|skipped/i.test(r.status)) ||
      /"success"\s*:\s*false|"error"\s*:\s*"(?!")/.test(r.result || ""))
      .map((r) => ({ label: r.label, status: r.status,
        error: r.error || r.result })),
    lastNode: str(e.last_node, 120) || null,
  };
  return base;
}
async function execMetaMap(ids) {
  if (!ids.length) return new Map();
  await ensureWorkflowSchema().catch(() => {});
  const { rows } = await queryPostgres(
    `SELECT * FROM soc_workflow_exec_meta WHERE execution_id = ANY($1)`,
    [ids]).catch(() => ({ rows: [] }));
  return new Map(rows.map((r) => [r.execution_id, r]));
}

// ---------- scheduled workflows (Phase 0 registry) ----------
async function masterScheduleEnabled() {
  try {
    const { rows } = await queryPostgres(
      `SELECT enabled FROM soc_schedules
       WHERE job_key = 'scheduled-workflows' LIMIT 1`);
    return rows[0]?.enabled === true;
  } catch { return false; }
}
export async function runScheduledWorkflows({ force = false, actor = "scheduler" } = {}) {
  await ensureWorkflowSchema();
  const { rows } = await queryPostgres(
    `SELECT * FROM soc_workflow_schedules
     WHERE enabled = true AND running = false
       AND ($1::boolean OR next_run_at IS NULL OR next_run_at <= now())
     ORDER BY next_run_at NULLS FIRST LIMIT 20`, [force]);
  const results = [];
  for (const row of rows) {
    const claim = await queryPostgres(
      `UPDATE soc_workflow_schedules SET running = true
       WHERE workflow_id = $1 AND running = false RETURNING workflow_id`,
      [row.workflow_id]);
    if (!claim.rows.length) continue;
    let status = "succeeded", error = null, executionId = null;
    try {
      const workflow = await getWorkflowRaw(row.workflow_id);
      const r = await executeWorkflowGated({
        workflow, argument: row.argument || "", source: "scheduled",
        actor });
      if (r.executed) executionId = r.executionId;
      else status = "pending-approval";
    } catch (e) {
      status = "failed"; error = str(e.message, 500);
    }
    await queryPostgres(
      `UPDATE soc_workflow_schedules SET running = false,
         last_run_at = now(),
         next_run_at = now() + ($2 || ' minutes')::interval,
         last_status = $3, last_error = $4, last_execution_id = $5
       WHERE workflow_id = $1`,
      [row.workflow_id, String(row.interval_minutes), status, error,
       executionId]).catch(() => {});
    results.push({ workflowId: row.workflow_id,
      workflowName: sanitizeLabel(row.workflow_name, 200),
      status, executionId, error });
  }
  return { checked: rows.length, results };
}
let tickBusy = false, lastTick = 0;
export function registerWorkflows(registerExecutor, registerTickHook) {
  registerExecutor("scheduled-workflows", async (ctx) =>
    runScheduledWorkflows({ force: ctx?.trigger === "manual",
      actor: ctx?.actor || "scheduler" }));
  registerTickHook(async () => {
    if (tickBusy || Date.now() - lastTick < 20000) return;
    lastTick = Date.now(); tickBusy = true;
    try {
      if (await masterScheduleEnabled())
        await runScheduledWorkflows({});
    } catch { /* honest failure recorded per schedule row */ }
    finally { tickBusy = false; }
  });
}
export async function workflowsOverview() {
  const [workflows, pending] = await Promise.all([
    listWorkflowsRaw().catch(() => null),
    (async () => {
      await ensureWorkflowSchema().catch(() => {});
      const { rows } = await queryPostgres(
        `SELECT count(*)::int AS n FROM soc_workflow_approvals
         WHERE status = 'pending'`).catch(() => ({ rows: [{ n: 0 }] }));
      return rows[0].n;
    })(),
  ]);
  return {
    configured: workflowsConfigured(),
    reachable: workflows !== null,
    workflowCount: workflows?.length ?? null,
    productionCount: workflows?.filter(isProductionWorkflow).length ?? null,
    pendingApprovals: pending,
    limitations: WF_LIMITATIONS,
  };
}

// ---------- routes ----------
const READ = "workflow:read", WRITE = "workflow:write",
  EXECUTE = "workflow:execute", APPROVE = "workflow:approve";
export async function handleWorkflowRoute(request, response, url, helpers) {
  if (!url.pathname.startsWith("/api/soc/workflows")) return false;
  const { json, body, requirePermission } = helpers;
  const p = url.pathname, method = request.method;
  const q = Object.fromEntries(url.searchParams.entries());
  const need = (perm) => requirePermission(request, response, perm);
  const audit = (actor, action, target, detail, result) =>
    auditWf(helpers, actor, action, target, detail, result);
  try {
    if (p === "/api/soc/workflows/overview" && method === "GET") {
      if (!need(READ)) return true;
      return json(response, 200, await workflowsOverview()), true;
    }
    if (p === "/api/soc/workflows/catalog" && method === "GET") {
      if (!need(READ)) return true;
      return json(response, 200, await getCatalog()), true;
    }
    if (p === "/api/soc/workflows/validate" && method === "POST") {
      if (!need(READ)) return true;
      const input = await body(request);
      return json(response, 200, validateGraph(input.graph || input)), true;
    }
    if (p === "/api/soc/workflows/audit" && method === "GET") {
      if (!need(READ)) return true;
      await ensureWorkflowSchema();
      const { rows } = await queryPostgres(
        `SELECT id,actor,action,target,result,detail,created_at
         FROM soc_workflow_audit ORDER BY created_at DESC LIMIT 100`);
      return json(response, 200, { audit: rows.map((r) => ({
        id: r.id, actor: r.actor, action: r.action,
        target: sanitizeLabel(r.target, 300), result: r.result,
        detail: r.detail, at: r.created_at })) }), true;
    }

    // ---- approvals queue ----
    if (p === "/api/soc/workflows/approvals" && method === "GET") {
      if (!need(READ)) return true;
      await ensureWorkflowSchema();
      const status = ["pending", "approved", "rejected", "executed"]
        .includes(q.status) ? q.status : null;
      const { rows } = await queryPostgres(
        `SELECT * FROM soc_workflow_approvals
         WHERE ($1::text IS NULL OR status = $1)
         ORDER BY created_at DESC LIMIT 100`, [status]);
      return json(response, 200,
        { approvals: rows.map(normApproval) }), true;
    }
    if (p === "/api/soc/workflows/approvals" && method === "POST") {
      const actor = need(EXECUTE); if (!actor) return true;
      const input = await body(request);
      if (!input.workflowId) throw httpError(400, "workflow_id_required");
      const workflow = await getWorkflowRaw(str(input.workflowId, 80));
      const approval = await createApproval({
        workflow, argument: str(input.argument, WF_CAPS.argumentBytesMax),
        reason: str(input.reason, 1000) || "Proposed action awaiting approval",
        source: ["ai", "manual"].includes(input.source) ? input.source : "manual",
        actor });
      await audit(actor, "Propose workflow action for approval",
        `${workflow.name} (${workflow.id})`, { approvalId: approval.id });
      return json(response, 201, { approval }), true;
    }
    const approvalAction = p.match(
      /^\/api\/soc\/workflows\/approvals\/([0-9a-f-]{36})\/(approve|reject)$/);
    if (approvalAction && method === "POST") {
      const actor = need(APPROVE); if (!actor) return true;
      const input = await body(request);
      await ensureWorkflowSchema();
      const { rows } = await queryPostgres(
        `SELECT * FROM soc_workflow_approvals WHERE id = $1`,
        [approvalAction[1]]);
      const row = rows[0];
      if (!row) throw httpError(404, "approval_not_found");
      if (row.status !== "pending")
        throw httpError(409, "approval_already_decided",
          { detail: `Approval is already ${row.status}` });
      if (approvalAction[2] === "reject") {
        const reason = str(input.reason, 1000);
        if (!reason) throw httpError(400, "rejection_reason_required");
        await queryPostgres(
          `UPDATE soc_workflow_approvals SET status = 'rejected',
             decided_by = $2, decided_at = now(), decision_reason = $3
           WHERE id = $1`, [row.id, actor.email, reason]);
        await audit(actor, "Reject workflow action",
          `${row.workflow_name} (${row.workflow_id})`,
          { approvalId: row.id, reason });
        const { rows: after } = await queryPostgres(
          `SELECT * FROM soc_workflow_approvals WHERE id = $1`, [row.id]);
        return json(response, 200, { approval: normApproval(after[0]) }), true;
      }
      const workflow = await getWorkflowRaw(row.workflow_id);
      const result = await executeWorkflowGated({
        workflow, argument: row.argument, source: "approved",
        actor, approvalId: row.id, helpers });
      await queryPostgres(
        `UPDATE soc_workflow_approvals SET status = 'executed',
           decided_by = $2, decided_at = now(),
           decision_reason = $3, execution_id = $4 WHERE id = $1`,
        [row.id, actor.email, str(input.reason, 1000) || null,
         result.executionId]);
      await audit(actor, "Approve workflow action",
        `${row.workflow_name} (${row.workflow_id})`,
        { approvalId: row.id, executionId: result.executionId });
      const { rows: after } = await queryPostgres(
        `SELECT * FROM soc_workflow_approvals WHERE id = $1`, [row.id]);
      return json(response, 200,
        { approval: normApproval(after[0]), ...result }), true;
    }

    // ---- policies ----
    if (p === "/api/soc/workflows/policies" && method === "GET") {
      if (!need(READ)) return true;
      const workflows = await listWorkflowsRaw();
      const sums = await summariesWithMeta(workflows);
      return json(response, 200, { policies: sums.map((s) => ({
        ...s.policy, workflowName: s.name, production: s.production,
        destructiveActions: s.destructiveActions,
        schedule: s.schedule })) }), true;
    }
    const policyPut = p.match(/^\/api\/soc\/workflows\/policies\/([^/]+)$/);
    if (policyPut && method === "PUT") {
      const actor = need(WRITE); if (!actor) return true;
      const input = await body(request);
      const workflow = await getWorkflowRaw(decodeURIComponent(policyPut[1]));
      const mode = input.mode === "autopilot" ? "autopilot" : "manual";
      const allowDestructive = bool(input.allowDestructive);
      if (mode === "autopilot" && allowDestructive && !need(APPROVE))
        return true;
      await ensureWorkflowSchema();
      await queryPostgres(
        `INSERT INTO soc_workflow_policies
           (workflow_id,workflow_name,enabled,mode,allow_destructive,updated_by)
         VALUES ($1,$2,$3,$4,$5,$6)
         ON CONFLICT (workflow_id) DO UPDATE SET
           workflow_name = EXCLUDED.workflow_name,
           enabled = EXCLUDED.enabled, mode = EXCLUDED.mode,
           allow_destructive = EXCLUDED.allow_destructive,
           updated_by = EXCLUDED.updated_by, updated_at = now()`,
        [workflow.id, str(workflow.name, 200),
         input.enabled === undefined ? true : bool(input.enabled),
         mode, allowDestructive, actor.email]);
      await audit(actor, "Update workflow autopilot policy",
        `${workflow.name} (${workflow.id})`,
        { mode, allowDestructive, enabled: input.enabled });
      return json(response, 200,
        { policy: await getPolicy(workflow.id, workflow.name) }), true;
    }

    // ---- per-workflow schedules ----
    if (p === "/api/soc/workflows/schedules" && method === "GET") {
      if (!need(READ)) return true;
      await ensureWorkflowSchema();
      const { rows } = await queryPostgres(
        `SELECT * FROM soc_workflow_schedules ORDER BY workflow_name`);
      return json(response, 200, {
        schedules: rows.map(normSchedule),
        masterEnabled: await masterScheduleEnabled() }), true;
    }
    const schedPut = p.match(/^\/api\/soc\/workflows\/schedules\/([^/]+)$/);
    if (schedPut && (method === "PUT" || method === "DELETE")) {
      const actor = need(WRITE); if (!actor) return true;
      const workflowId = decodeURIComponent(schedPut[1]);
      await ensureWorkflowSchema();
      if (method === "DELETE") {
        await queryPostgres(
          `DELETE FROM soc_workflow_schedules WHERE workflow_id = $1`,
          [workflowId]);
        await audit(actor, "Delete workflow schedule", workflowId, null);
        return json(response, 200, { ok: true }), true;
      }
      const input = await body(request);
      const workflow = await getWorkflowRaw(workflowId);
      const interval = clampInt(input.intervalMinutes, 1, 43200, 60);
      const enabled = bool(input.enabled);
      await queryPostgres(
        `INSERT INTO soc_workflow_schedules
           (workflow_id,workflow_name,enabled,interval_minutes,argument,
            next_run_at,updated_by)
         VALUES ($1,$2,$3,$4::int,$5, now() + make_interval(mins => $4::int), $6)
         ON CONFLICT (workflow_id) DO UPDATE SET
           workflow_name = EXCLUDED.workflow_name,
           enabled = EXCLUDED.enabled,
           interval_minutes = EXCLUDED.interval_minutes,
           argument = EXCLUDED.argument,
           next_run_at = CASE WHEN EXCLUDED.enabled
             THEN now() + make_interval(mins => EXCLUDED.interval_minutes)
             ELSE soc_workflow_schedules.next_run_at END,
           updated_by = EXCLUDED.updated_by, updated_at = now()`,
        [workflow.id, str(workflow.name, 200), enabled, interval,
         str(input.argument, WF_CAPS.argumentBytesMax), actor.email]);
      await audit(actor, "Update workflow schedule",
        `${workflow.name} (${workflow.id})`, { enabled, interval });
      return json(response, 200,
        { schedule: await getSchedule(workflow.id),
          masterEnabled: await masterScheduleEnabled() }), true;
    }

    // ---- executions ----
    if (p === "/api/soc/workflows/executions" && method === "GET") {
      if (!need(READ)) return true;
      const limit = clampInt(q.limit, 1, WF_CAPS.executionsPerWorkflow, 25);
      let raw = [];
      if (q.workflowId) {
        raw = await call("GET",
          `/api/v1/workflows/${encodeURIComponent(q.workflowId)}/executions?top=${limit}`);
        raw = Array.isArray(raw) ? raw : [];
      } else {
        const workflows = await listWorkflowsRaw();
        const per = await Promise.all(workflows.map((w) =>
          call("GET", `/api/v1/workflows/${encodeURIComponent(w.id)}/executions?top=10`)
            .catch(() => [])));
        raw = per.flat().filter(Array.isArray ? Boolean : Boolean)
          .sort((a, b) => Number(b.started_at || 0) - Number(a.started_at || 0))
          .slice(0, WF_CAPS.executionsAggregateMax);
      }
      const meta = await execMetaMap(raw.map((e) => e.execution_id));
      return json(response, 200, { executions: raw.map((e) =>
        normExecution(e, meta.get(e.execution_id))) }), true;
    }
    const execDetail = p.match(
      /^\/api\/soc\/workflows\/executions\/([^/]+)\/([^/]+)(\/retry)?$/);
    if (execDetail && method === "GET" && !execDetail[3]) {
      if (!need(READ)) return true;
      const [workflowId, executionId] =
        [decodeURIComponent(execDetail[1]), decodeURIComponent(execDetail[2])];
      const raw = await call("GET",
        `/api/v1/workflows/${encodeURIComponent(workflowId)}/executions?top=${WF_CAPS.executionsPerWorkflow}`);
      const found = (Array.isArray(raw) ? raw : [])
        .find((e) => e.execution_id === executionId);
      if (!found) throw httpError(404, "execution_not_found",
        { detail: "Execution not in the recent history window for this workflow" });
      const meta = await execMetaMap([executionId]);
      return json(response, 200,
        { execution: normExecutionDetail(found, meta.get(executionId)) }), true;
    }
    if (execDetail && method === "POST" && execDetail[3]) {
      const actor = need(EXECUTE); if (!actor) return true;
      const input = await body(request);
      if (!bool(input.confirm))
        throw httpError(400, "confirmation_required",
          { detail: "Retry requires explicit confirmation" });
      const [workflowId, executionId] =
        [decodeURIComponent(execDetail[1]), decodeURIComponent(execDetail[2])];
      const raw = await call("GET",
        `/api/v1/workflows/${encodeURIComponent(workflowId)}/executions?top=${WF_CAPS.executionsPerWorkflow}`);
      const found = (Array.isArray(raw) ? raw : [])
        .find((e) => e.execution_id === executionId);
      if (!found) throw httpError(404, "execution_not_found");
      const workflow = await getWorkflowRaw(workflowId);
      const result = await executeWorkflowGated({
        workflow, argument: found.execution_argument || "",
        source: "retry", actor, retryOf: executionId, helpers });
      await audit(actor, "Retry workflow execution",
        `${workflow.name} (${workflow.id})`,
        { retryOf: executionId, ...result });
      return json(response, result.executed ? 200 : 202, result), true;
    }

    // ---- import ----
    if (p === "/api/soc/workflows/import" && method === "POST") {
      const actor = need(WRITE); if (!actor) return true;
      const input = await body(request);
      const source = input.workflow || input;
      if (!source || !Array.isArray(source.actions))
        throw httpError(400, "invalid_workflow_json");
      if (JSON.stringify(source).length > WF_CAPS.importBytesMax)
        throw httpError(400, "workflow_json_too_large");
      const workflows = await listWorkflowsRaw();
      const copy = remapWorkflowIds(source);
      copy.name = str(input.name || source.name || "Imported workflow", 200);
      copy.org_id = workflows[0]?.org_id || copy.org_id || "";
      const created = await call("POST", "/api/v1/workflows", copy);
      await audit(actor, "Import workflow", `${copy.name} (${created?.id})`,
        { actions: copy.actions.length });
      return json(response, 201, { id: created?.id, name: copy.name }), true;
    }

    // ---- workflow collection ----
    if (p === "/api/soc/workflows" && method === "GET") {
      if (!need(READ)) return true;
      const workflows = await listWorkflowsRaw();
      return json(response, 200, {
        workflows: await summariesWithMeta(workflows),
        limitations: WF_LIMITATIONS }), true;
    }
    if (p === "/api/soc/workflows" && method === "POST") {
      const actor = need(WRITE); if (!actor) return true;
      const input = await body(request);
      const name = str(input.name, 200).trim();
      if (!name) throw httpError(400, "name_required");
      const graph = input.graph || { nodes: [], edges: [], variables: [] };
      const validation = validateGraph(graph);
      if (!validation.valid)
        throw httpError(422, "graph_invalid", { issues: validation.issues });
      const workflows = await listWorkflowsRaw();
      const wf = graphToWorkflow(graph, { name,
        description: input.description, orgId: workflows[0]?.org_id || "" });
      const created = await call("POST", "/api/v1/workflows", wf);
      await audit(actor, "Create workflow", `${name} (${created?.id})`,
        { actions: wf.actions.length, triggers: wf.triggers.length });
      return json(response, 201, { id: created?.id, name,
        validation }), true;
    }

    const wfMatch = p.match(/^\/api\/soc\/workflows\/([^/]+)(\/.*)?$/);
    if (wfMatch) {
      const id = decodeURIComponent(wfMatch[1]);
      const sub = wfMatch[2] || "";
      if (!sub && method === "GET") {
        if (!need(READ)) return true;
        const [workflow, all] = await Promise.all(
          [getWorkflowRaw(id), listWorkflowsRaw()]);
        const [summary] = await summariesWithMeta([workflow]);
        return json(response, 200, { workflow: summary,
          graph: workflowToGraph(workflow),
          dependencies: dependenciesOf(workflow, all) }), true;
      }
      if (!sub && method === "PUT") {
        const actor = need(WRITE); if (!actor) return true;
        const input = await body(request);
        const original = await getWorkflowRaw(id);
        if (isProductionWorkflow(original) && !bool(input.confirmProduction))
          throw httpError(409, "production_confirmation_required",
            { detail: "This is a production response workflow. Editing requires explicit production confirmation." });
        const graph = input.graph || { nodes: [], edges: [], variables: [] };
        const validation = validateGraph(graph);
        if (!validation.valid)
          throw httpError(422, "graph_invalid", { issues: validation.issues });
        const wf = graphToWorkflow(graph, {
          name: str(input.name || original.name, 200),
          description: input.description ?? original.description,
          original });
        wf.id = id;
        await call("PUT", `/api/v1/workflows/${encodeURIComponent(id)}`, wf);
        await audit(actor, "Edit workflow", `${wf.name} (${id})`,
          { actions: wf.actions.length, production: isProductionWorkflow(original) });
        return json(response, 200, { ok: true, validation }), true;
      }
      if (!sub && method === "DELETE") {
        const actor = need(WRITE); if (!actor) return true;
        const original = await getWorkflowRaw(id);
        if (isProductionWorkflow(original))
          throw httpError(409, "production_delete_blocked",
            { detail: "Production response workflows cannot be deleted from the dashboard." });
        if (q.confirm !== "true")
          throw httpError(400, "confirmation_required");
        await call("DELETE", `/api/v1/workflows/${encodeURIComponent(id)}`);
        await ensureWorkflowSchema();
        await queryPostgres(
          `DELETE FROM soc_workflow_policies WHERE workflow_id = $1`, [id])
          .catch(() => {});
        await queryPostgres(
          `DELETE FROM soc_workflow_schedules WHERE workflow_id = $1`, [id])
          .catch(() => {});
        await audit(actor, "Delete workflow",
          `${original.name} (${id})`, { async: true });
        return json(response, 200, { ok: true, async: true,
          note: "Delete requested; the engine removes it asynchronously." }), true;
      }
      if (sub === "/duplicate" && method === "POST") {
        const actor = need(WRITE); if (!actor) return true;
        const input = await body(request);
        const original = await getWorkflowRaw(id);
        const copy = remapWorkflowIds(original);
        copy.name = str(input.name || `${original.name} copy`, 200);
        copy.org_id = original.org_id || "";
        const created = await call("POST", "/api/v1/workflows", copy);
        await audit(actor, "Duplicate workflow",
          `${original.name} -> ${copy.name} (${created?.id})`, null);
        return json(response, 201, { id: created?.id, name: copy.name }), true;
      }
      if (sub === "/export" && method === "GET") {
        if (!need(READ)) return true;
        const original = await getWorkflowRaw(id);
        return json(response, 200, {
          filename: `${str(original.name, 120).replace(/[^\w-]+/g, "_")}.json`,
          workflow: redactWorkflow(original),
          note: "Credential-looking parameter values are redacted in exports." }), true;
      }
      if ((sub === "/enable" || sub === "/disable") && method === "POST") {
        const actor = need(WRITE); if (!actor) return true;
        const workflow = await getWorkflowRaw(id);
        const policy = await getPolicy(id, workflow.name);
        await ensureWorkflowSchema();
        await queryPostgres(
          `INSERT INTO soc_workflow_policies
             (workflow_id,workflow_name,enabled,mode,allow_destructive,updated_by)
           VALUES ($1,$2,$3,$4,$5,$6)
           ON CONFLICT (workflow_id) DO UPDATE SET
             enabled = EXCLUDED.enabled,
             updated_by = EXCLUDED.updated_by, updated_at = now()`,
          [id, str(workflow.name, 200), sub === "/enable",
           policy.mode, policy.allowDestructive, actor.email]);
        await audit(actor,
          sub === "/enable" ? "Enable workflow" : "Disable workflow",
          `${workflow.name} (${id})`,
          { scope: "dashboard manual/scheduled/approved execution" });
        return json(response, 200,
          { policy: await getPolicy(id, workflow.name) }), true;
      }
      if (sub === "/execute" && method === "POST") {
        const actor = need(EXECUTE); if (!actor) return true;
        const input = await body(request);
        const workflow = await getWorkflowRaw(id);
        const argument = str(input.argument, WF_CAPS.argumentBytesMax);
        if (input.dryRun !== false) {
          const graph = workflowToGraph(workflow);
          const validation = validateGraph(graph);
          await audit(actor, "Workflow dry run",
            `${workflow.name} (${id})`,
            { valid: validation.valid, destructive: destructiveActions(workflow) });
          return json(response, 200, { dryRun: true, executed: false,
            validation, destructiveActions: destructiveActions(workflow),
            actionCount: (workflow.actions || []).length,
            message: "Dry run only: graph validated, nothing executed." }), true;
        }
        if (!bool(input.confirm))
          throw httpError(400, "confirmation_required",
            { detail: "Real execution requires explicit confirmation; dry run is the default." });
        const result = await executeWorkflowGated({
          workflow, argument, source: "manual", actor, helpers });
        return json(response, result.executed ? 200 : 202,
          { dryRun: false, ...result }), true;
      }
      if (sub === "/test" && method === "POST") {
        const actor = need(EXECUTE); if (!actor) return true;
        const input = await body(request);
        const workflow = await getWorkflowRaw(id);
        const validation = validateGraph(workflowToGraph(workflow));
        if (!bool(input.run))
          return json(response, 200, { test: true, executed: false,
            validation,
            message: "Validation test only. Set run with confirmation for a real test execution." }), true;
        if (!bool(input.confirm))
          throw httpError(400, "confirmation_required");
        const result = await executeWorkflowGated({
          workflow,
          argument: str(input.argument, WF_CAPS.argumentBytesMax) ||
            JSON.stringify({ soc_test: true }),
          source: "test", actor, helpers });
        return json(response, result.executed ? 200 : 202,
          { test: true, validation, ...result }), true;
      }
    }
    throw httpError(404, "not_found");
  } catch (e) {
    const status = e.statusCode || 500;
    return json(response, status, {
      error: e.message || "workflow_error",
      ...(e.detail ? { detail: e.detail } : {}),
      ...(e.issues ? { issues: e.issues } : {}),
      ...(e.engineStatus ? { engineStatus: e.engineStatus } : {}),
    }), true;
  }
}
