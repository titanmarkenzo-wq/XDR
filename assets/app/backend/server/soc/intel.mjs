// CyberTitan Centralized AI SOC — Phase 4 Intel Platform management.
//
// Server-side API client for the internal intel platform (events,
// attributes/indicators, feeds, tags, taxonomies, galaxies, warning
// lists, organisations, users/roles, sharing groups, object
// templates, sync servers, server settings, activity logs). The API
// key lives only in the server environment (MISP_API_TOKEN in
// /etc/xdr.env); it is never sent to the frontend, never logged, and
// never included in error messages or audit rows. UI labels are
// generalized ("Intel Platform"); vendor names stay internal.
//
// Honest limitations: capabilities the platform API does not expose
// are returned in the `limitations` list with a reason and labelled
// in the UI, never simulated. Secret-valued server settings are
// redacted and cannot be edited from the dashboard.
import { randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { queryPostgres, postgresEnabled } from "../postgres.mjs";

const env = (k) => process.env[k]?.trim() || "";
const httpError = (status, error, extra = {}) => {
  const e = new Error(error); e.statusCode = status;
  Object.assign(e, extra); return e;
};
const nowIso = () => new Date().toISOString();
const clampInt = (v, lo, hi, dflt) => {
  const n = Number(v);
  return Number.isInteger(n) ? Math.min(hi, Math.max(lo, n)) : dflt;
};
const str = (v, max = 500) =>
  v === undefined || v === null ? "" : String(v).slice(0, max);
const bool = (v) => v === true || v === 1 || v === "1" || v === "true";

// Caps (disk 93% — imports/exports and correlation stay bounded).
export const INTEL_CAPS = {
  pageSizeMax: 100,
  importRowsMax: 500,
  importBytesMax: 512 * 1024,
  exportRowsMax: 2000,
  correlateValuesMax: 25,
  correlationKeep: 2000,
  responseBytesMax: 8 * 1024 * 1024,
  timeoutMs: 20000,
};

// Distribution / threat level / analysis vocabularies (platform ids).
export const DISTRIBUTIONS = [
  { id: 0, label: "Your organisation only" },
  { id: 1, label: "This community only" },
  { id: 2, label: "Connected communities" },
  { id: 3, label: "All communities" },
  { id: 4, label: "Sharing group" },
  { id: 5, label: "Inherit event" },
];
export const THREAT_LEVELS = [
  { id: 1, label: "High" }, { id: 2, label: "Medium" },
  { id: 3, label: "Low" }, { id: 4, label: "Undefined" },
];
export const ANALYSIS_STATES = [
  { id: 0, label: "Initial" }, { id: 1, label: "Ongoing" },
  { id: 2, label: "Completed" },
];
const distLabel = (id) =>
  DISTRIBUTIONS.find((d) => d.id === Number(id))?.label || `Level ${id}`;
const threatLabel = (id) =>
  THREAT_LEVELS.find((d) => d.id === Number(id))?.label || "Undefined";
const analysisLabel = (id) =>
  ANALYSIS_STATES.find((d) => d.id === Number(id))?.label || "Initial";

// Capabilities with no platform API — labelled, never simulated.
export const INTEL_LIMITATIONS = [
  { area: "Server configuration files",
    reason: "Not exposed by platform API: file-only settings (database, cache and worker configuration) must be edited on the server. Settings the API does expose are listed under Admin > Server settings." },
  { area: "Feed cache retention period",
    reason: "Not exposed by platform API: per-feed cache enable/disable is available, but cache expiry is a server configuration value." },
  { area: "Galaxy cluster editing",
    reason: "Not exposed by platform API for editing: clusters are read-only here; they are maintained by platform content updates." },
  { area: "Warning list entries editing",
    reason: "Not exposed by platform API for editing: lists can be enabled/disabled and refreshed from source, entries themselves are maintained upstream." },
  { area: "Object template editing",
    reason: "Not exposed by platform API for editing: templates are read-only here; they are maintained by platform content updates." },
  { area: "Secret server settings",
    reason: "Secret-valued settings are redacted and cannot be viewed or edited from the dashboard; change them on the server." },
];

// ---------- API client (key server-side only) ----------
export function intelConfigured() {
  return Boolean(env("MISP_API_URL") && env("MISP_API_TOKEN"));
}
export class IntelApiError extends Error {
  constructor(message, { status = 0, detail = "" } = {}) {
    super(message); this.status = status; this.detail = detail;
  }
}
// Pure error mapping (contract-tested): platform failures surface as
// honest, key-free messages with the platform status preserved.
export function mapIntelError(status, payload, path) {
  const raw = payload && typeof payload === "object"
    ? (payload.message || payload.name ||
       (Array.isArray(payload.errors) ? payload.errors.join("; ") : "") ||
       (payload.errors && typeof payload.errors === "object"
         ? Object.entries(payload.errors)
             .map(([k, v]) => `${k}: ${Array.isArray(v) ? v.join(", ") : v}`)
             .join("; ") : ""))
    : "";
  const detail = str(raw, 400);
  if (status === 401 || status === 403)
    return new IntelApiError(
      "Intel platform rejected the server credentials or permission",
      { status, detail });
  if (status === 404)
    return new IntelApiError("Intel platform resource not found",
      { status, detail });
  if (status === 400 || status === 405)
    return new IntelApiError(
      detail || "Intel platform rejected the request",
      { status, detail });
  if (status >= 500)
    return new IntelApiError(
      `Intel platform unavailable (HTTP ${status})`, { status, detail });
  return new IntelApiError(
    detail || `Intel platform request failed (HTTP ${status})`,
    { status, detail });
}

export async function intelCall(method, path, body, opts = {}) {
  const base = env("MISP_API_URL").replace(/\/+$/, "");
  const key = env("MISP_API_TOKEN");
  if (!base || !key)
    throw new IntelApiError("Intel platform is not configured on the server");
  const timeoutMs = opts.timeoutMs || INTEL_CAPS.timeoutMs;
  let response;
  try {
    response = await fetch(base + path, {
      method,
      headers: {
        Authorization: key,
        Accept: "application/json",
        "Content-Type": "application/json",
        "User-Agent": "CyberTitan-SOC-IntelPlatform",
      },
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(timeoutMs),
    });
  } catch (e) {
    const timedOut = e?.name === "TimeoutError" || e?.name === "AbortError";
    throw new IntelApiError(timedOut
      ? `Intel platform request timed out after ${Math.round(timeoutMs / 1000)}s`
      : "Intel platform unreachable from the server",
      { status: 0, detail: str(e?.cause?.code || e?.message, 120) });
  }
  const text = await response.text().catch(() => "");
  if (text.length > INTEL_CAPS.responseBytesMax)
    throw new IntelApiError("Intel platform response too large",
      { status: response.status });
  let payload = null;
  try { payload = text ? JSON.parse(text) : null; } catch { /* non-JSON */ }
  if (!response.ok) throw mapIntelError(response.status, payload, path);
  if (payload === null && text)
    throw new IntelApiError("Intel platform returned a non-JSON response",
      { status: response.status });
  return payload;
}
// Route-level wrapper: IntelApiError -> honest HTTP status for the UI.
async function call(method, path, body, opts) {
  try { return await intelCall(method, path, body, opts); }
  catch (e) {
    if (e instanceof IntelApiError) {
      const status = e.status === 404 ? 404
        : e.status === 400 || e.status === 405 ? 422
        : e.status === 401 || e.status === 403 ? 502 : 502;
      throw httpError(status, e.message,
        { detail: e.detail || undefined, platformStatus: e.status || undefined });
    }
    throw e;
  }
}

// ---------- normalization (generalized, secret-free shapes) ----------
const ts = (v) => {
  if (!v) return null;
  const n = Number(v);
  if (Number.isFinite(n) && n > 0) return new Date(n * 1000).toISOString();
  const d = new Date(v);
  return isNaN(d) ? null : d.toISOString();
};
export function normTag(t) {
  const x = t?.Tag || t || {};
  return { id: x.id != null ? Number(x.id) : null,
    name: str(x.name, 200), colour: str(x.colour, 32) || null,
    exportable: bool(x.exportable), local: bool(x.local),
    hideTag: bool(x.hide_tag) };
}
export function normAttribute(a) {
  const x = a?.Attribute || a || {};
  return {
    id: x.id != null ? Number(x.id) : null,
    uuid: str(x.uuid, 64) || null,
    eventId: x.event_id != null ? Number(x.event_id) : null,
    type: str(x.type, 80), category: str(x.category, 80),
    value: str(x.value, 1000), comment: str(x.comment, 1000),
    toIds: bool(x.to_ids), distribution: Number(x.distribution ?? 5),
    distributionLabel: distLabel(x.distribution ?? 5),
    sharingGroupId: x.sharing_group_id != null
      ? Number(x.sharing_group_id) : null,
    timestamp: ts(x.timestamp), firstSeen: ts(x.first_seen),
    lastSeen: ts(x.last_seen), deleted: bool(x.deleted),
    objectId: x.object_id && Number(x.object_id) ? Number(x.object_id) : null,
    objectRelation: str(x.object_relation, 120) || null,
    tags: (x.AttributeTag || []).map((t) => normTag(t.Tag || t)),
    eventInfo: str(x.Event?.info, 300) || null,
  };
}
export function normObject(o) {
  const x = o?.Object || o || {};
  return {
    id: x.id != null ? Number(x.id) : null,
    uuid: str(x.uuid, 64) || null,
    name: str(x.name, 200), metaCategory: str(x["meta-category"], 120),
    description: str(x.description, 500),
    templateUuid: str(x.template_uuid, 64) || null,
    templateVersion: x.template_version != null
      ? Number(x.template_version) : null,
    distribution: Number(x.distribution ?? 5),
    distributionLabel: distLabel(x.distribution ?? 5),
    comment: str(x.comment, 1000),
    attributes: (x.Attribute || []).map(normAttribute),
  };
}
export function normEvent(e, { detail = false } = {}) {
  const x = e?.Event || e || {};
  const org = e?.Org || x.Org || {};
  const orgc = e?.Orgc || x.Orgc || {};
  const tags = (x.EventTag || e?.EventTag || x.Tag || e?.Tag || [])
    .map((t) => ({ ...normTag(t.Tag || t), local: bool(t.local) }));
  const out = {
    id: x.id != null ? Number(x.id) : null,
    uuid: str(x.uuid, 64) || null,
    info: str(x.info, 500),
    date: str(x.date, 20) || null,
    published: bool(x.published),
    distribution: Number(x.distribution ?? 0),
    distributionLabel: distLabel(x.distribution ?? 0),
    sharingGroupId: x.sharing_group_id != null
      ? Number(x.sharing_group_id) : null,
    threatLevelId: Number(x.threat_level_id ?? 4),
    threatLevel: threatLabel(x.threat_level_id ?? 4),
    analysis: Number(x.analysis ?? 0),
    analysisLabel: analysisLabel(x.analysis ?? 0),
    attributeCount: x.attribute_count != null
      ? Number(x.attribute_count)
      : (x.Attribute ? x.Attribute.length : null),
    objectCount: x.Object ? x.Object.length : null,
    org: str(org.name, 200) || null,
    orgc: str(orgc.name, 200) || null,
    timestamp: ts(x.timestamp), publishTimestamp: ts(x.publish_timestamp),
    locked: bool(x.locked), tags,
  };
  if (detail) {
    out.attributes = (x.Attribute || []).map(normAttribute);
    out.objects = (x.Object || []).map(normObject);
    out.galaxies = (x.Galaxy || []).map((g) => ({
      id: g.id != null ? Number(g.id) : null, name: str(g.name, 200),
      type: str(g.type, 120),
      clusters: (g.GalaxyCluster || []).map((c) => ({
        id: c.id != null ? Number(c.id) : null,
        value: str(c.value, 300), description: str(c.description, 500),
        tagName: str(c.tag_name, 200) || null,
      })),
    }));
    out.relatedEvents = (x.RelatedEvent || []).map((r) => ({
      id: r.Event?.id != null ? Number(r.Event.id) : null,
      info: str(r.Event?.info, 300),
    })).filter((r) => r.id);
  }
  return out;
}
export function normFeed(f) {
  const x = f?.Feed || f || {};
  return {
    id: x.id != null ? Number(x.id) : null,
    name: str(x.name, 300), provider: str(x.provider, 200),
    url: str(x.url, 1000), enabled: bool(x.enabled),
    sourceFormat: str(x.source_format, 60),
    distribution: Number(x.distribution ?? 0),
    distributionLabel: distLabel(x.distribution ?? 0),
    sharingGroupId: x.sharing_group_id != null
      ? Number(x.sharing_group_id) : null,
    tagId: x.tag_id && Number(x.tag_id) ? Number(x.tag_id) : null,
    default: bool(x.default), cachingEnabled: bool(x.caching_enabled),
    deltaMerge: bool(x.delta_merge), deleteLocalFile: bool(x.delete_local_file),
    lookupVisible: bool(x.lookup_visible), eventId: x.event_id
      ? Number(x.event_id) : null,
    publish: bool(x.publish), overrideIds: bool(x.override_ids),
    inputSource: str(x.input_source, 60) || "network",
    headers: x.headers ? "(configured — hidden)" : null,
    rules: str(x.rules, 2000) || null,
    fixedEvent: bool(x.fixed_event), targetEvent: x.target_event
      ? Number(x.target_event) : null,
  };
}

// ---------- schema: feed sync config, correlation, audit ----------
let schemaReady = null;
export function ensureIntelSchema() {
  if (!postgresEnabled) return Promise.reject(new Error("postgres_unavailable"));
  if (!schemaReady) {
    schemaReady = (async () => {
      await queryPostgres(`
        CREATE TABLE IF NOT EXISTS soc_intel_feed_sync (
          feed_id int PRIMARY KEY,
          feed_name text NOT NULL DEFAULT '',
          enabled boolean NOT NULL DEFAULT false,
          interval_minutes int NOT NULL DEFAULT 720,
          last_sync_at timestamptz, next_sync_at timestamptz,
          last_status text, last_error text, last_detail jsonb,
          sync_requested boolean NOT NULL DEFAULT false,
          syncing boolean NOT NULL DEFAULT false,
          updated_by text, updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS soc_intel_correlations (
          id uuid PRIMARY KEY,
          value text NOT NULL, value_kind text NOT NULL DEFAULT 'ip',
          matched boolean NOT NULL DEFAULT false,
          matches jsonb NOT NULL DEFAULT '[]'::jsonb,
          source text NOT NULL DEFAULT 'manual',
          alert_ref text,
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX IF NOT EXISTS soc_intel_corr_time
          ON soc_intel_correlations(created_at DESC);
        CREATE TABLE IF NOT EXISTS soc_intel_audit (
          id uuid PRIMARY KEY,
          actor text, action text NOT NULL, target text,
          result text NOT NULL DEFAULT 'Successful',
          detail jsonb, created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX IF NOT EXISTS soc_intel_audit_time
          ON soc_intel_audit(created_at DESC);`);
    })();
  }
  return schemaReady;
}
async function auditIntel(helpers, actor, action, target, detail, result = "Successful") {
  await ensureIntelSchema().catch(() => {});
  await queryPostgres(
    `INSERT INTO soc_intel_audit (id,actor,action,target,result,detail)
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [randomUUID(), actor?.email || "system", action, str(target, 300),
     result, detail ? JSON.stringify(detail).slice(0, 4000) : null]
  ).catch(() => {});
  try { helpers?.audit?.(actor, action, str(target, 300), result); } catch {}
}

// ---------- events ----------
function eventPayload(input, { partial = false } = {}) {
  const e = {};
  if (input.info !== undefined) e.info = str(input.info, 500);
  else if (!partial) throw httpError(400, "info_required");
  if (!partial && !e.info.trim()) throw httpError(400, "info_required");
  if (input.date !== undefined) e.date = str(input.date, 20);
  if (input.distribution !== undefined) {
    const d = clampInt(input.distribution, 0, 4, null);
    if (d === null) throw httpError(400, "distribution_0_to_4");
    e.distribution = d;
  } else if (!partial) e.distribution = 0; // private by default
  if (e.distribution === 4) {
    const sg = Number(input.sharingGroupId);
    if (!Number.isInteger(sg) || sg <= 0)
      throw httpError(400, "sharing_group_required_for_distribution_4");
    e.sharing_group_id = sg;
  }
  if (input.threatLevelId !== undefined)
    e.threat_level_id = clampInt(input.threatLevelId, 1, 4, 4);
  else if (!partial) e.threat_level_id = 4;
  if (input.analysis !== undefined)
    e.analysis = clampInt(input.analysis, 0, 2, 0);
  else if (!partial) e.analysis = 0;
  if (input.published !== undefined) e.published = bool(input.published);
  return e;
}
async function listEvents(q) {
  const page = clampInt(q.page, 0, 10000, 0);
  const pageSize = clampInt(q.pageSize, 1, INTEL_CAPS.pageSizeMax, 25);
  // events/index carries EventTag and honours searchall/filters on
  // this platform build (restSearch searchall does not match titles).
  const body = { limit: pageSize, page: page + 1 };
  if (q.q) body.searchall = str(q.q, 200);
  if (q.published === "1" || q.published === "0")
    body.published = Number(q.published);
  if (q.threatLevel) body.threatlevel = clampInt(q.threatLevel, 1, 4, 4);
  if (q.analysis !== undefined && q.analysis !== "")
    body.analysis = clampInt(q.analysis, 0, 2, 0);
  if (q.distribution !== undefined && q.distribution !== "")
    body.distribution = clampInt(q.distribution, 0, 4, 0);
  if (q.tag) body.tags = str(q.tag, 200);
  if (q.org) body.org = str(q.org, 200);
  if (q.dateFrom) body.datefrom = str(q.dateFrom, 20);
  if (q.dateTo) body.dateto = str(q.dateTo, 20);
  const r = await call("POST", "/events/index", body);
  const rows = (Array.isArray(r) ? r : r?.response || [])
    .map((e) => normEvent(e));
  // restSearch metadata mode has no total; probe one extra page size
  // signal honestly via hasMore instead of inventing a count.
  return { events: rows, page, pageSize, hasMore: rows.length === pageSize };
}
async function getEvent(id) {
  const r = await call("GET", `/events/view/${id}`);
  const event = normEvent(r, { detail: true });
  if (!event.tags.length) {
    // events/view omits tags on this platform build; restSearch
    // metadata with includeEventTags carries them.
    try {
      const m = await call("POST", "/events/restSearch", {
        returnFormat: "json", metadata: 1, includeEventTags: 1,
        eventid: id, limit: 1, page: 1 });
      const meta = m?.response?.[0] ? normEvent(m.response[0]) : null;
      if (meta?.tags?.length) event.tags = meta.tags;
    } catch { /* tags stay empty, detail still returned */ }
  }
  return event;
}

// ---------- attributes / indicators ----------
function attributePayload(input, { partial = false } = {}) {
  const a = {};
  if (input.type !== undefined) a.type = str(input.type, 80);
  else if (!partial) throw httpError(400, "type_required");
  if (input.category !== undefined) a.category = str(input.category, 80);
  else if (!partial) a.category = "Network activity";
  if (input.value !== undefined) a.value = str(input.value, 1000);
  else if (!partial) throw httpError(400, "value_required");
  if (!partial && (!a.type.trim() || !a.value.trim()))
    throw httpError(400, "type_and_value_required");
  if (input.comment !== undefined) a.comment = str(input.comment, 1000);
  if (input.toIds !== undefined) a.to_ids = bool(input.toIds);
  else if (!partial) a.to_ids = false;
  if (input.distribution !== undefined)
    a.distribution = clampInt(input.distribution, 0, 5, 5);
  else if (!partial) a.distribution = 5;
  if (a.distribution === 4) {
    const sg = Number(input.sharingGroupId);
    if (!Number.isInteger(sg) || sg <= 0)
      throw httpError(400, "sharing_group_required_for_distribution_4");
    a.sharing_group_id = sg;
  }
  if (input.firstSeen) a.first_seen = str(input.firstSeen, 40);
  if (input.lastSeen) a.last_seen = str(input.lastSeen, 40);
  return a;
}
async function searchAttributes(q) {
  const page = clampInt(q.page, 0, 10000, 0);
  const pageSize = clampInt(q.pageSize, 1, INTEL_CAPS.pageSizeMax, 25);
  const body = { returnFormat: "json", limit: pageSize, page: page + 1,
    includeEventTags: 1, includeEventUuid: 1, includeContext: 1 };
  if (q.value) body.value = str(q.value, 500);
  if (q.type) body.type = str(q.type, 80);
  if (q.category) body.category = str(q.category, 80);
  if (q.eventId) body.eventid = clampInt(q.eventId, 1, 1e9, 0);
  if (q.tag) body.tags = str(q.tag, 200);
  if (q.toIds === "1" || q.toIds === "0") body.to_ids = Number(q.toIds);
  if (q.dateFrom) body.datefrom = str(q.dateFrom, 20);
  if (q.dateTo) body.dateto = str(q.dateTo, 20);
  const r = await call("POST", "/attributes/restSearch", body);
  const rows = (r?.response?.Attribute || r?.response || [])
    .map((a) => normAttribute(a));
  return { attributes: rows, page, pageSize,
    hasMore: rows.length === pageSize };
}
let describeCache = null;
async function describeTypes() {
  if (describeCache && Date.now() - describeCache.at < 10 * 60e3)
    return describeCache.data;
  const r = await call("GET", "/attributes/describeTypes");
  const res = r?.result || {};
  const data = { types: res.types || [], categories: res.categories || [],
    categoryTypeMappings: res.category_type_mappings || {},
    saneDefaults: res.sane_defaults || {} };
  describeCache = { at: Date.now(), data };
  return data;
}

// CSV helpers (bounded import/export, contract-tested).
export function parseCsv(text) {
  const rows = [];
  let row = [], field = "", quoted = false;
  const s = String(text || "");
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (quoted) {
      if (c === '"' && s[i + 1] === '"') { field += '"'; i++; }
      else if (c === '"') quoted = false;
      else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && s[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.some((f) => f.trim() !== "")) rows.push(row);
      row = [];
    } else field += c;
  }
  row.push(field);
  if (row.some((f) => f.trim() !== "")) rows.push(row);
  return rows;
}
export function toCsv(rows) {
  const esc = (v) => {
    const s = v === null || v === undefined ? "" : String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  return rows.map((r) => r.map(esc).join(",")).join("\r\n") + "\r\n";
}
export function importRowsFromCsv(text) {
  const rows = parseCsv(text);
  if (!rows.length) return [];
  const head = rows[0].map((h) => h.trim().toLowerCase());
  const hasHead = head.includes("value") || head.includes("type");
  const idx = (name, dflt) => {
    const i = head.indexOf(name);
    return hasHead && i >= 0 ? i : dflt;
  };
  const vi = idx("value", 0), ti = idx("type", 1), ci = idx("category", 2),
    cmi = idx("comment", 3), idi = idx("to_ids", 4);
  return rows.slice(hasHead ? 1 : 0).map((r) => ({
    value: (r[vi] || "").trim(), type: (r[ti] || "").trim(),
    category: (r[ci] || "").trim(), comment: (r[cmi] || "").trim(),
    toIds: /^(1|true|yes)$/i.test((r[idi] || "").trim()),
  })).filter((r) => r.value && r.type);
}

// ---------- feeds + sync ----------
async function listFeeds() {
  const r = await call("GET", "/feeds/index");
  const feeds = (Array.isArray(r) ? r : []).map(normFeed);
  await ensureIntelSchema().catch(() => {});
  let sync = {};
  try {
    const { rows } = await queryPostgres(
      `SELECT * FROM soc_intel_feed_sync`);
    sync = Object.fromEntries(rows.map((x) => [x.feed_id, {
      enabled: x.enabled, intervalMinutes: x.interval_minutes,
      lastSyncAt: x.last_sync_at, nextSyncAt: x.next_sync_at,
      lastStatus: x.last_status, lastError: x.last_error,
      lastDetail: x.last_detail, syncing: x.syncing || x.sync_requested,
      updatedBy: x.updated_by,
    }]));
  } catch { /* schema unavailable: feeds still listed */ }
  return feeds.map((f) => ({ ...f, sync: sync[f.id] || {
    enabled: false, intervalMinutes: 720, lastSyncAt: null,
    nextSyncAt: null, lastStatus: null, lastError: null,
    lastDetail: null, syncing: false } }));
}
function feedPayload(input, { partial = false } = {}) {
  const f = {};
  const set = (key, val) => { if (val !== undefined) f[key] = val; };
  set("name", input.name !== undefined ? str(input.name, 300) : undefined);
  set("provider", input.provider !== undefined ? str(input.provider, 200) : undefined);
  set("url", input.url !== undefined ? str(input.url, 1000) : undefined);
  set("source_format", input.sourceFormat !== undefined
    ? str(input.sourceFormat, 60) : undefined);
  if (input.enabled !== undefined) f.enabled = bool(input.enabled);
  if (input.cachingEnabled !== undefined)
    f.caching_enabled = bool(input.cachingEnabled);
  if (input.deltaMerge !== undefined) f.delta_merge = bool(input.deltaMerge);
  if (input.publish !== undefined) f.publish = bool(input.publish);
  if (input.overrideIds !== undefined) f.override_ids = bool(input.overrideIds);
  if (input.lookupVisible !== undefined)
    f.lookup_visible = bool(input.lookupVisible);
  if (input.deleteLocalFile !== undefined)
    f.delete_local_file = bool(input.deleteLocalFile);
  if (input.distribution !== undefined)
    f.distribution = clampInt(input.distribution, 0, 4, 0);
  if (f.distribution === 4) {
    const sg = Number(input.sharingGroupId);
    if (!Number.isInteger(sg) || sg <= 0)
      throw httpError(400, "sharing_group_required_for_distribution_4");
    f.sharing_group_id = sg;
  }
  if (input.tagId !== undefined)
    f.tag_id = input.tagId ? clampInt(input.tagId, 1, 1e9, 0) : 0;
  if (input.rules !== undefined) f.rules = str(input.rules, 2000);
  if (input.inputSource !== undefined)
    f.input_source = str(input.inputSource, 60);
  if (!partial) {
    if (!f.name?.trim() || !f.url?.trim())
      throw httpError(400, "feed_name_and_url_required");
    f.provider = f.provider || "CyberTitan";
    f.source_format = f.source_format || "misp";
    if (f.enabled === undefined) f.enabled = false;
    if (f.caching_enabled === undefined) f.caching_enabled = false;
    if (f.distribution === undefined) f.distribution = 0;
  }
  return f;
}
// One real feed sync: ask the platform to fetch the feed now. The
// platform queues background work; we record the honest response and
// re-read the feed afterwards. Never blocks on a full import.
export async function syncFeed(feedId, actorEmail = "system") {
  await ensureIntelSchema();
  const feeds = await listFeeds().catch(() => []);
  const feed = feeds.find((f) => f.id === Number(feedId));
  await queryPostgres(
    `INSERT INTO soc_intel_feed_sync (feed_id,feed_name,syncing,updated_by)
     VALUES ($1,$2,true,$3)
     ON CONFLICT (feed_id) DO UPDATE SET syncing=true,
       feed_name=EXCLUDED.feed_name, updated_by=EXCLUDED.updated_by,
       updated_at=now()`,
    [Number(feedId), feed?.name || "", actorEmail]);
  try {
    const r = await call("POST", `/feeds/fetchFromFeed/${Number(feedId)}`,
      {}, { timeoutMs: 60000 });
    const detail = { response: str(
      typeof r === "string" ? r : JSON.stringify(r), 500),
      feedEnabled: feed ? feed.enabled : null,
      note: feed && !feed.enabled
        ? "Feed is disabled on the platform; fetch was requested anyway and the platform decides whether to process it."
        : "Fetch requested from the platform; import runs as platform background work." };
    const notEnabled = /not enabled/i.test(detail.response);
    await queryPostgres(
      `UPDATE soc_intel_feed_sync SET syncing=false, sync_requested=false,
         last_sync_at=now(),
         last_status=$3, last_error=NULL,
         last_detail=$2,
         next_sync_at=CASE WHEN enabled
           THEN now() + make_interval(mins => interval_minutes)
           ELSE next_sync_at END, updated_at=now()
       WHERE feed_id=$1`,
      [Number(feedId), JSON.stringify(detail),
       notEnabled ? "not-enabled" : "fetch-requested"]);
    return { feedId: Number(feedId),
      status: notEnabled ? "not-enabled" : "fetch-requested", detail };
  } catch (e) {
    await queryPostgres(
      `UPDATE soc_intel_feed_sync SET syncing=false, sync_requested=false,
         last_sync_at=now(), last_status='failed', last_error=$2,
         next_sync_at=CASE WHEN enabled
           THEN now() + make_interval(mins => interval_minutes)
           ELSE next_sync_at END, updated_at=now()
       WHERE feed_id=$1`,
      [Number(feedId), str(e.message, 500)]).catch(() => {});
    throw e;
  }
}
// Scheduler executor: sync every feed whose dashboard sync schedule
// is enabled and due (or all enabled feeds on manual run), then the
// existing indicator pull unit is started by the caller composition
// in executors.mjs. Returns real per-feed results.
export async function syncDueFeeds({ force = false, actor = "scheduler" } = {}) {
  await ensureIntelSchema();
  const { rows } = await queryPostgres(
    `SELECT feed_id FROM soc_intel_feed_sync
     WHERE enabled AND ($1 OR next_sync_at IS NULL OR next_sync_at <= now())
       AND NOT syncing
     ORDER BY feed_id LIMIT 20`, [force]);
  const results = [];
  for (const row of rows) {
    try {
      const r = await syncFeed(row.feed_id, actor);
      results.push({ feedId: row.feed_id, status: r.status });
    } catch (e) {
      results.push({ feedId: row.feed_id, status: "failed",
        error: str(e.message, 300) });
    }
  }
  return { feedsDue: rows.length, results,
    note: rows.length ? undefined
      : "No feeds have an enabled dashboard sync schedule due. Enable per-feed sync in Intel Platform > Feeds." };
}
// Worker tick hook: per-feed due syncs run detached, one at a time.
let feedTickBusy = false;
export async function intelTickHook() {
  if (feedTickBusy || !postgresEnabled) return;
  feedTickBusy = true;
  try {
    await ensureIntelSchema();
    const { rows } = await queryPostgres(
      `SELECT feed_id FROM soc_intel_feed_sync
       WHERE (sync_requested OR (enabled AND next_sync_at IS NOT NULL
              AND next_sync_at <= now())) AND NOT syncing
       ORDER BY feed_id LIMIT 3`);
    for (const row of rows)
      await syncFeed(row.feed_id, "scheduler").catch(() => {});
  } catch { /* next tick retries */ }
  finally { feedTickBusy = false; }
}

// ---------- correlation ----------
export function classifyValue(v) {
  const s = String(v || "").trim();
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(s)) return "ip";
  if (/^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(s))
    return "hash";
  if (/^https?:\/\//i.test(s)) return "url";
  if (/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(s)) return "domain";
  return "other";
}
// Confidence is derived only from returned fields: IDS flag, event
// publication, threat level, tag context. Labelled as derived.
export function matchConfidence(attr, event) {
  let score = 40; const reasons = ["exact indicator value match"];
  if (attr.toIds) { score += 25; reasons.push("marked for detection (to_ids)"); }
  if (event?.published) { score += 15; reasons.push("published event"); }
  if (event?.threatLevelId === 1) { score += 15; reasons.push("high threat level event"); }
  else if (event?.threatLevelId === 2) { score += 8; reasons.push("medium threat level event"); }
  if ((attr.tags || []).length) { score += 5; reasons.push("tagged indicator"); }
  return { score: Math.min(100, score),
    label: score >= 80 ? "High" : score >= 60 ? "Medium" : "Low",
    basis: reasons.join("; ") };
}
export async function correlateValues(values, { source = "manual",
  alertRef = null, store = true } = {}) {
  const clean = [...new Set((values || [])
    .map((v) => String(v || "").trim()).filter(Boolean))]
    .slice(0, INTEL_CAPS.correlateValuesMax);
  if (!clean.length) throw httpError(400, "values_required");
  const results = [];
  for (const value of clean) {
    const r = await call("POST", "/attributes/restSearch", {
      returnFormat: "json", value, limit: 20, page: 1,
      includeEventTags: 1, includeContext: 1, includeEventUuid: 1 });
    const attrs = (r?.response?.Attribute || []).map(normAttribute)
      .filter((a) => a.value.toLowerCase() === value.toLowerCase() ||
        a.value.toLowerCase().endsWith("|" + value.toLowerCase()) ||
        a.value.toLowerCase().startsWith(value.toLowerCase() + "|"));
    const matches = [];
    for (const a of attrs.slice(0, 10)) {
      let event = null;
      if (a.eventId) {
        try {
          const er = await call("POST", "/events/restSearch", {
            returnFormat: "json", metadata: 1, eventid: a.eventId,
            limit: 1, page: 1 });
          event = er?.response?.[0] ? normEvent(er.response[0]) : null;
        } catch { event = null; }
      }
      const campaignTags = [...(a.tags || []), ...(event?.tags || [])]
        .map((t) => t.name)
        .filter((n) => /campaign|actor|threat-actor|intrusion-set|malware/i
          .test(n));
      matches.push({ attribute: a, event,
        confidence: matchConfidence(a, event),
        campaignOrActor: [...new Set(campaignTags)] });
    }
    results.push({ value, kind: classifyValue(value),
      matched: matches.length > 0, matches });
  }
  if (store && postgresEnabled) {
    try {
      await ensureIntelSchema();
      for (const r of results)
        await queryPostgres(
          `INSERT INTO soc_intel_correlations
             (id,value,value_kind,matched,matches,source,alert_ref)
           VALUES ($1,$2,$3,$4,$5,$6,$7)`,
          [randomUUID(), r.value, r.kind, r.matched,
           JSON.stringify(r.matches).slice(0, 20000), source, alertRef]);
      await queryPostgres(
        `DELETE FROM soc_intel_correlations WHERE id IN (
           SELECT id FROM soc_intel_correlations
           ORDER BY created_at DESC OFFSET $1)`,
        [INTEL_CAPS.correlationKeep]);
    } catch { /* correlation result still returned */ }
  }
  return { results, checkedAt: nowIso(), timezone: "Asia/Karachi" };
}
// Scheduler executor (ti-correlation): correlate the most recent
// distinct alert source IPs the dashboard already knows about via
// stored correlation candidates is not available, so the executor
// re-checks recently seen unmatched values + reports match counts.
// Real work: bounded re-correlation of the last 25 stored values.
export async function runTiCorrelation() {
  await ensureIntelSchema();
  const { rows } = await queryPostgres(
    `SELECT DISTINCT ON (value) value FROM soc_intel_correlations
     ORDER BY value, created_at DESC LIMIT 25`);
  if (!rows.length)
    return { checked: 0, matched: 0,
      note: "No indicator values have been correlated yet. Open an alert or use Intel Platform correlation to seed values; scheduled runs then re-check them." };
  const { results } = await correlateValues(rows.map((r) => r.value),
    { source: "scheduled" });
  return { checked: results.length,
    matched: results.filter((r) => r.matched).length,
    values: results.map((r) => ({ value: r.value, matched: r.matched,
      matches: r.matches.length })) };
}

// ---------- admin / health ----------
const SECRET_KEY = /pass|secret|token|authkey|api[_-]?key|salt|private|credential/i;
export function redactSetting(name, value) {
  if (SECRET_KEY.test(String(name || "")))
    return value ? "(set — hidden)" : "(not set)";
  return value === undefined ? null : value;
}
const asList = (r) => Array.isArray(r) ? r : (r?.response || []);
let settingsCache = null;
async function adminList(section) {
  switch (section) {
    case "organisations": {
      const r = asList(await call("GET", "/organisations/index"));
      return r.map((o) => { const x = o.Organisation || o; return {
        id: Number(x.id), name: str(x.name, 200), uuid: str(x.uuid, 64),
        description: str(x.description, 500), nationality: str(x.nationality, 80),
        sector: str(x.sector, 120), type: str(x.type, 80),
        local: bool(x.local), restrictedToDomain: str(x.restricted_to_domain, 200) || null,
        created: ts(x.date_created), modified: ts(x.date_modified) }; });
    }
    case "users": {
      const r = asList(await call("GET", "/admin/users/index"));
      return r.map((u) => { const x = u.User || u; return {
        id: Number(x.id), email: str(x.email, 200),
        orgId: x.org_id != null ? Number(x.org_id) : null,
        org: str(u.Organisation?.name || x.Organisation?.name, 200) || null,
        roleId: x.role_id != null ? Number(x.role_id) : null,
        role: str(u.Role?.name || x.Role?.name, 120) || null,
        disabled: bool(x.disabled), currentLogin: ts(x.current_login),
        lastLogin: ts(x.last_login), created: ts(x.date_created),
        // authkey/password are never returned.
      }; });
    }
    case "roles": {
      const r = asList(await call("GET", "/roles/index"));
      return r.map((u) => { const x = u.Role || u; return {
        id: Number(x.id), name: str(x.name, 120),
        permAdmin: bool(x.perm_admin), permAudit: bool(x.perm_audit),
        permAuth: bool(x.perm_auth), permSiteAdmin: bool(x.perm_site_admin),
        permRegexpAccess: bool(x.perm_regexp_access),
        permTmpl: bool(x.perm_tmpl), permSharingGroup: bool(x.perm_sharing_group),
        permTagEditor: bool(x.perm_tag_editor), permGalaxyEditor: bool(x.perm_galaxy_editor),
        permDecaying: bool(x.perm_decaying), permWarninglist: bool(x.perm_warninglist),
        permViewFeedCorrelations: bool(x.perm_view_feed_correlations),
        defaultRole: bool(x.default_role), readOnly: bool(x.read_only),
        created: ts(x.created), modified: ts(x.modified) }; });
    }
    case "sharing-groups": {
      const r = asList(await call("GET", "/sharingGroups/index"));
      return r.map((s) => { const x = s.SharingGroup || s; return {
        id: Number(x.id), name: str(x.name, 300), uuid: str(x.uuid, 64),
        description: str(x.description, 500), releasability: str(x.releasability, 300),
        active: bool(x.active), local: bool(x.local),
        orgCount: (s.SharingGroupOrg || x.SharingGroupOrg || []).length,
        serverCount: (s.SharingGroupServer || x.SharingGroupServer || []).length,
        created: ts(x.created), modified: ts(x.modified) }; });
    }
    case "tags": {
      const r = await call("GET", "/tags/index");
      return asList(r?.Tag || r).map((t) => normTag(t));
    }
    case "taxonomies": {
      const r = asList(await call("GET", "/taxonomies/index"));
      return r.map((t) => { const x = t.Taxonomy || t; return {
        id: Number(x.id), namespace: str(x.namespace, 200),
        description: str(x.description, 500), version: x.version,
        enabled: bool(x.enabled), exclusive: bool(x.exclusive),
        highlighted: bool(x.highlighted),
        predicateCount: t.total_count != null ? Number(t.total_count) : (t.TaxonomyPredicate || []).length,
        currentCount: t.current_count != null ? Number(t.current_count) : null }; });
    }
    case "galaxies": {
      const r = asList(await call("GET", "/galaxies/index"));
      return r.map((g) => { const x = g.Galaxy || g; return {
        id: Number(x.id), name: str(x.name, 300), type: str(x.type, 200),
        description: str(x.description, 500), namespace: str(x.namespace, 120),
        version: x.version, enabled: x.enabled === undefined
          ? null : bool(x.enabled), localOnly: bool(x.local_only),
        clusterCount: g.GalaxyClusterCount != null
          ? Number(g.GalaxyClusterCount) : null }; });
    }
    case "warninglists": {
      const raw = await call("GET", "/warninglists/index");
      const r = asList(raw?.Warninglists || raw);
      return r.map((w) => { const x = w.Warninglist || w; return {
        id: Number(x.id), name: str(x.name, 300), type: str(x.type, 80),
        description: str(x.description, 500), version: x.version,
        enabled: bool(x.enabled),
        entryCount: x.warninglist_entry_count != null
          ? Number(x.warninglist_entry_count)
          : (w.WarninglistEntry || []).length || null }; });
    }
    case "object-templates": {
      const r = asList(await call("GET", "/objectTemplates/index"));
      return r.map((t) => { const x = t.ObjectTemplate || t; return {
        id: Number(x.id), name: str(x.name, 200),
        metaCategory: str(x["meta-category"], 120),
        description: str(x.description, 500), version: x.version,
        uuid: str(x.uuid, 64), active: bool(x.active),
        elementCount: (t.ObjectTemplateElement || []).length || null }; });
    }
    case "sync-servers": {
      const r = asList(await call("GET", "/servers/index"));
      return r.map((s) => { const x = s.Server || s; return {
        id: Number(x.id), name: str(x.name, 300), url: str(x.url, 500),
        organisation: str(s.Organisation?.name, 200) || null,
        push: bool(x.push), pull: bool(x.pull), cachingEnabled: bool(x.caching_enabled),
        internal: bool(x.internal), skipProxy: bool(x.skip_proxy),
        selfSigned: bool(x.self_signed), unpublishEvent: bool(x.unpublish_event),
        publishWithoutEmail: bool(x.publish_without_email),
        // authkey is never returned.
        authkeySet: Boolean(x.authkey) }; });
    }
    case "settings": {
      if (settingsCache && Date.now() - settingsCache.at < 5 * 60e3)
        return settingsCache.rows;
      const r = await call("GET", "/servers/serverSettings",
        undefined, { timeoutMs: 60000 });
      const out = (r?.finalSettings || []).map((it) => ({
        group: str(it.tab, 80) || "General",
        name: str(it.setting, 200),
        value: redactSetting(it.setting, it.value),
        type: str(it.type, 60) || null,
        level: it.level != null ? Number(it.level) : null,
        fileOnly: bool(it.file_only),
        error: it.error ? str(it.errorMessage || "setting error", 300) : null,
        editable: !bool(it.file_only) &&
          !SECRET_KEY.test(String(it.setting || "")),
      }));
      settingsCache = { at: Date.now(), rows: out };
      return out;
    }
    case "activity": {
      // Platform audit/activity log; bounded to the latest 50 rows.
      const r = await call("GET", "/logs/index/limit:50");
      return asList(r).slice(0, 50).map((l) => {
        const x = l.AuditLog || l.Log || l;
        return { id: x.id != null ? Number(x.id) : null,
          created: ts(x.created), action: str(x.action, 120),
          model: str(x.model, 120), modelId: x.model_id ?? null,
          title: str(x.title || x.change, 500),
          user: str(x.User?.email || x.email, 200) || null,
          org: str(x.Organisation?.name || x.org, 200) || null,
          description: str(x.description, 300) || null };
      });
    }
    default: throw httpError(404, "admin_section_not_found");
  }
}
export const ADMIN_SECTIONS = ["organisations", "users", "roles",
  "sharing-groups", "tags", "taxonomies", "galaxies", "warninglists",
  "object-templates", "sync-servers", "settings", "activity"];

export async function intelHealth() {
  const started = Date.now();
  const base = { configured: intelConfigured(), timezone: "Asia/Karachi",
    checkedAt: nowIso(), limitations: INTEL_LIMITATIONS };
  if (!base.configured)
    return { ...base, reachable: false,
      error: "Intel platform API URL/key not configured on the server" };
  try {
    const version = await call("GET", "/servers/getVersion",
      undefined, { timeoutMs: 8000 });
    let me = null;
    try {
      const r = await call("GET", "/users/view/me", undefined,
        { timeoutMs: 8000 });
      me = { email: str(r?.User?.email, 200) || null,
        org: str(r?.Organisation?.name, 200) || null,
        role: str(r?.Role?.name, 120) || null,
        permAdmin: bool(r?.Role?.perm_admin) };
    } catch { /* version alone proves connectivity */ }
    return { ...base, reachable: true,
      version: str(version?.version, 40) || null,
      permissions: version ? {
        sync: bool(version.perm_sync), sighting: bool(version.perm_sighting),
        galaxyEditor: bool(version.perm_galaxy_editor),
        analyst: bool(version.perm_analyst),
        admin: bool(version.perm_admin), audit: bool(version.perm_audit),
      } : null,
      serviceAccount: me, latencyMs: Date.now() - started };
  } catch (e) {
    return { ...base, reachable: false, error: e.message,
      detail: e.detail || null, latencyMs: Date.now() - started };
  }
}
export async function intelOverview() {
  const health = await intelHealth();
  if (!health.reachable) return { health, counts: null };
  const count = async (fn) => { try { return await fn(); } catch { return null; } };
  const [events, attributes, feeds, tags] = await Promise.all([
    count(async () => {
      const r = await listEvents({ page: 0, pageSize: 1 });
      return { hasEvents: r.events.length > 0 };
    }),
    count(async () => {
      const r = await searchAttributes({ page: 0, pageSize: 1 });
      return { hasAttributes: r.attributes.length > 0 };
    }),
    count(async () => { const f = await listFeeds(); return {
      total: f.length, enabled: f.filter((x) => x.enabled).length,
      syncScheduled: f.filter((x) => x.sync.enabled).length }; }),
    count(async () => (await adminList("tags")).length),
  ]);
  let correlations = null;
  try {
    await ensureIntelSchema();
    const { rows } = await queryPostgres(
      `SELECT count(*)::int AS total,
              count(*) FILTER (WHERE matched)::int AS matched
       FROM soc_intel_correlations`);
    correlations = rows[0];
  } catch { /* optional */ }
  return { health, counts: { events, attributes, feeds, tags,
    correlations }, distributions: DISTRIBUTIONS,
    threatLevels: THREAT_LEVELS, analysisStates: ANALYSIS_STATES,
    caps: INTEL_CAPS, timezone: "Asia/Karachi" };
}

// ---------- HTTP routes ----------
const READ = "threat_intelligence:read";
const WRITE = "intel:write";
const MANAGE = "integration:manage";
async function findOrCreateTag(name) {
  const clean = str(name, 200).trim();
  if (!clean) throw httpError(400, "tag_name_required");
  const r = await call("GET", "/tags/index");
  const existing = asList(r?.Tag || r).map(normTag)
    .find((t) => t.name.toLowerCase() === clean.toLowerCase());
  if (existing) return existing;
  const created = await call("POST", "/tags/add",
    { Tag: { name: clean, exportable: true } });
  return normTag(created?.Tag || created);
}
async function attachTag(kind, id, tagName) {
  const tag = await findOrCreateTag(tagName);
  const base = kind === "event" ? "events" : "attributes";
  try {
    await call("POST", `/${base}/addTag/${id}/${tag.id}`, {});
  } catch (e) {
    // Older/newer platform builds expose attach-by-name instead.
    await call("POST", `/${base}/addTag/${id}`, { tag: tag.name });
  }
  return tag;
}
async function detachTag(kind, id, tagId) {
  const base = kind === "event" ? "events" : "attributes";
  try { await call("POST", `/${base}/removeTag/${id}/${tagId}`, {}); }
  catch { await call("POST", `/${base}/deleteTag/${id}/${tagId}`, {}); }
}

export async function handleIntelRoute(request, response, url, helpers) {
  if (!url.pathname.startsWith("/api/soc/intel")) return false;
  const { json, body, requirePermission } = helpers;
  const p = url.pathname, method = request.method;
  const q = Object.fromEntries(url.searchParams.entries());
  try {
    const need = (perm) => requirePermission(request, response, perm);
    const audit = (actor, action, target, detail, result) =>
      auditIntel(helpers, actor, action, target, detail, result);

    if (p === "/api/soc/intel/overview" && method === "GET") {
      if (!need(READ)) return true;
      return json(response, 200, await intelOverview()), true;
    }
    if (p === "/api/soc/intel/health" && method === "GET") {
      if (!need(READ)) return true;
      return json(response, 200, { health: await intelHealth() }), true;
    }
    if (p === "/api/soc/intel/describe-types" && method === "GET") {
      if (!need(READ)) return true;
      return json(response, 200, await describeTypes()), true;
    }
    if (p === "/api/soc/intel/audit" && method === "GET") {
      if (!need(READ)) return true;
      await ensureIntelSchema();
      const { rows } = await queryPostgres(
        `SELECT id,actor,action,target,result,detail,created_at
         FROM soc_intel_audit ORDER BY created_at DESC LIMIT 100`);
      return json(response, 200, { audit: rows.map((r) => ({
        id: r.id, actor: r.actor, action: r.action, target: r.target,
        result: r.result, detail: r.detail, at: r.created_at })) }), true;
    }

    // ---- correlation (alert popup + manual) ----
    if (p === "/api/soc/intel/correlate" && method === "POST") {
      if (!need("alert:read")) return true;
      const input = await body(request);
      const values = Array.isArray(input.values) ? input.values
        : [input.value].filter(Boolean);
      return json(response, 200, await correlateValues(values, {
        source: str(input.source, 40) || "manual",
        alertRef: str(input.alertRef, 200) || null })), true;
    }
    if (p === "/api/soc/intel/correlations" && method === "GET") {
      if (!need(READ)) return true;
      await ensureIntelSchema();
      const { rows } = await queryPostgres(
        `SELECT id,value,value_kind,matched,matches,source,alert_ref,created_at
         FROM soc_intel_correlations ORDER BY created_at DESC LIMIT 50`);
      return json(response, 200, { correlations: rows.map((r) => ({
        id: r.id, value: r.value, kind: r.value_kind, matched: r.matched,
        matches: r.matches, source: r.source, alertRef: r.alert_ref,
        at: r.created_at })) }), true;
    }

    // ---- events ----
    if (p === "/api/soc/intel/events" && method === "GET") {
      if (!need(READ)) return true;
      return json(response, 200, await listEvents(q)), true;
    }
    if (p === "/api/soc/intel/events" && method === "POST") {
      const actor = need(WRITE); if (!actor) return true;
      const input = await body(request);
      const payload = eventPayload(input);
      if (Array.isArray(input.attributes) && input.attributes.length) {
        if (input.attributes.length > INTEL_CAPS.importRowsMax)
          throw httpError(400, "too_many_attributes");
        payload.Attribute = input.attributes
          .map((a) => attributePayload(a));
      }
      const r = await call("POST", "/events/add", { Event: payload });
      const event = normEvent(r, { detail: true });
      if (Array.isArray(input.tags))
        for (const t of input.tags.slice(0, 20))
          await attachTag("event", event.id, t).catch(() => {});
      await audit(actor, "Create intel event",
        `event ${event.id}: ${event.info}`,
        { distribution: event.distribution, published: event.published });
      return json(response, 201, { event: await getEvent(event.id) }), true;
    }
    const ev = p.match(/^\/api\/soc\/intel\/events\/(\d+)(\/[a-z-]+(?:\/\d+)?)?$/);
    if (ev) {
      const id = Number(ev[1]), sub = ev[2] || "";
      if (!sub && method === "GET") {
        if (!need(READ)) return true;
        return json(response, 200, { event: await getEvent(id) }), true;
      }
      if (!sub && method === "PATCH") {
        const actor = need(WRITE); if (!actor) return true;
        const input = await body(request);
        const payload = eventPayload(input, { partial: true });
        await call("POST", `/events/edit/${id}`, { Event: payload });
        const event = await getEvent(id);
        await audit(actor, "Edit intel event", `event ${id}: ${event.info}`,
          { fields: Object.keys(payload) });
        return json(response, 200, { event }), true;
      }
      if (!sub && method === "DELETE") {
        const actor = need(WRITE); if (!actor) return true;
        const before = await getEvent(id).catch(() => null);
        await call("POST", `/events/delete/${id}`, {});
        await audit(actor, "Delete intel event",
          `event ${id}: ${before?.info || ""}`, null);
        return json(response, 200, { deleted: id }), true;
      }
      if ((sub === "/publish" || sub === "/unpublish") && method === "POST") {
        const actor = need(WRITE); if (!actor) return true;
        await body(request).catch(() => ({}));
        if (sub === "/publish")
          await call("POST", `/events/publish/${id}`, {});
        else {
          try { await call("POST", `/events/unpublish/${id}`, {}); }
          catch {
            await call("POST", `/events/edit/${id}`,
              { Event: { published: false } });
          }
        }
        // Publishing runs as platform background work; poll briefly
        // so the response reflects the real state, and say so if it
        // is still pending.
        let event = await getEvent(id);
        const want = sub === "/publish";
        for (let i = 0; i < 8 && event.published !== want; i++) {
          await new Promise((r) => setTimeout(r, 1500));
          event = await getEvent(id);
        }
        await audit(actor, sub === "/publish"
          ? "Publish intel event" : "Unpublish intel event",
          `event ${id}: ${event.info}`, { published: event.published });
        return json(response, 200, { event,
          publishPending: event.published !== want }), true;
      }
      if (sub === "/tags" && method === "POST") {
        const actor = need(WRITE); if (!actor) return true;
        const input = await body(request);
        const tag = await attachTag("event", id, input.name);
        await audit(actor, "Tag intel event", `event ${id}`,
          { tag: tag.name });
        return json(response, 200, { event: await getEvent(id), tag }), true;
      }
      const tagDel = sub.match(/^\/tags\/(\d+)$/);
      if (tagDel && method === "DELETE") {
        const actor = need(WRITE); if (!actor) return true;
        await detachTag("event", id, Number(tagDel[1]));
        await audit(actor, "Untag intel event", `event ${id}`,
          { tagId: Number(tagDel[1]) });
        return json(response, 200, { event: await getEvent(id) }), true;
      }
      if (sub === "/attributes" && method === "POST") {
        const actor = need(WRITE); if (!actor) return true;
        const input = await body(request);
        const r = await call("POST", `/attributes/add/${id}`,
          { Attribute: attributePayload(input) });
        const attribute = normAttribute(r?.Attribute || r);
        if (Array.isArray(input.tags))
          for (const t of input.tags.slice(0, 20))
            await attachTag("attribute", attribute.id, t).catch(() => {});
        await audit(actor, "Add intel indicator",
          `event ${id} indicator ${attribute.id}: ${attribute.type} ${attribute.value}`,
          { category: attribute.category, toIds: attribute.toIds });
        return json(response, 201, { attribute,
          event: await getEvent(id) }), true;
      }
      if (sub === "/objects" && method === "POST") {
        const actor = need(WRITE); if (!actor) return true;
        const input = await body(request);
        const templateId = Number(input.templateId);
        if (!Number.isInteger(templateId) || templateId <= 0)
          throw httpError(400, "template_id_required");
        const attrs = (input.attributes || []).slice(0, 50).map((a) => ({
          object_relation: str(a.objectRelation, 120),
          type: str(a.type, 80), value: str(a.value, 1000),
          category: str(a.category, 80) || undefined,
          comment: str(a.comment, 500) || undefined,
          to_ids: bool(a.toIds),
        })).filter((a) => a.object_relation && a.type && a.value);
        if (!attrs.length) throw httpError(400, "object_attributes_required");
        const r = await call("POST", `/objects/add/${id}/${templateId}`, {
          Object: { name: str(input.name, 200),
            "meta-category": str(input.metaCategory, 120),
            template_uuid: str(input.templateUuid, 64),
            template_version: Number(input.templateVersion) || 1,
            distribution: clampInt(input.distribution, 0, 5, 5),
            comment: str(input.comment, 1000), Attribute: attrs } });
        await audit(actor, "Add intel object",
          `event ${id} object ${str(input.name, 120)}`,
          { attributes: attrs.length });
        return json(response, 201, { object: normObject(r),
          event: await getEvent(id) }), true;
      }
      if (sub === "/import" && method === "POST") {
        const actor = need(WRITE); if (!actor) return true;
        const input = await body(request);
        const content = str(input.content, INTEL_CAPS.importBytesMax + 1);
        if (content.length > INTEL_CAPS.importBytesMax)
          throw httpError(400, "import_too_large_512kb");
        let rows;
        if (input.format === "json") {
          let parsed;
          try { parsed = JSON.parse(content); }
          catch { throw httpError(400, "invalid_json"); }
          rows = (Array.isArray(parsed) ? parsed : parsed.attributes || [])
            .map((a) => ({ value: a.value, type: a.type,
              category: a.category, comment: a.comment,
              toIds: a.toIds ?? a.to_ids }));
        } else rows = importRowsFromCsv(content);
        rows = rows.filter((r) => r.value && r.type)
          .slice(0, INTEL_CAPS.importRowsMax);
        if (!rows.length) throw httpError(400, "no_valid_indicator_rows");
        let added = 0; const errors = [];
        for (const row of rows) {
          try {
            await call("POST", `/attributes/add/${id}`, { Attribute:
              attributePayload({ ...row,
                category: row.category || "Network activity" }) });
            added++;
          } catch (e) {
            if (errors.length < 10)
              errors.push({ value: str(row.value, 120), error: e.message });
          }
        }
        await audit(actor, "Import intel indicators", `event ${id}`,
          { rows: rows.length, added, failed: rows.length - added });
        return json(response, 200, { added, failed: rows.length - added,
          errors, event: await getEvent(id) }), true;
      }
      throw httpError(404, "not_found");
    }

    // ---- attributes / indicators ----
    if (p === "/api/soc/intel/attributes" && method === "GET") {
      if (!need(READ)) return true;
      return json(response, 200, await searchAttributes(q)), true;
    }
    if (p === "/api/soc/intel/attributes/export" && method === "GET") {
      if (!need(READ)) return true;
      const format = q.format === "json" ? "json" : "csv";
      const rows = [];
      for (let page = 0; rows.length < INTEL_CAPS.exportRowsMax; page++) {
        const r = await searchAttributes({ ...q, page, pageSize: 100 });
        rows.push(...r.attributes);
        if (!r.hasMore) break;
      }
      const capped = rows.slice(0, INTEL_CAPS.exportRowsMax);
      const content = format === "json"
        ? JSON.stringify(capped, null, 2)
        : toCsv([["value", "type", "category", "comment", "to_ids",
            "event_id", "distribution"],
            ...capped.map((a) => [a.value, a.type, a.category, a.comment,
              a.toIds ? 1 : 0, a.eventId, a.distribution])]);
      return json(response, 200, { filename:
        `intel-indicators.${format}`, format, rows: capped.length,
        truncated: rows.length > capped.length, content }), true;
    }
    const at = p.match(/^\/api\/soc\/intel\/attributes\/(\d+)(\/[a-z-]+(?:\/\d+)?)?$/);
    if (at) {
      const id = Number(at[1]), sub = at[2] || "";
      if (!sub && method === "GET") {
        if (!need(READ)) return true;
        const r = await call("GET", `/attributes/view/${id}`);
        return json(response, 200,
          { attribute: normAttribute(r?.Attribute || r) }), true;
      }
      if (!sub && method === "PATCH") {
        const actor = need(WRITE); if (!actor) return true;
        const input = await body(request);
        const r = await call("POST", `/attributes/edit/${id}`,
          { Attribute: attributePayload(input, { partial: true }) });
        const attribute = normAttribute(r?.Attribute || r);
        await audit(actor, "Edit intel indicator",
          `indicator ${id}: ${attribute.type} ${attribute.value}`, null);
        return json(response, 200, { attribute }), true;
      }
      if (!sub && method === "DELETE") {
        const actor = need(WRITE); if (!actor) return true;
        await call("POST", `/attributes/delete/${id}`, {});
        await audit(actor, "Delete intel indicator", `indicator ${id}`, null);
        return json(response, 200, { deleted: id }), true;
      }
      if (sub === "/tags" && method === "POST") {
        const actor = need(WRITE); if (!actor) return true;
        const input = await body(request);
        const tag = await attachTag("attribute", id, input.name);
        await audit(actor, "Tag intel indicator", `indicator ${id}`,
          { tag: tag.name });
        const r = await call("GET", `/attributes/view/${id}`);
        return json(response, 200,
          { attribute: normAttribute(r?.Attribute || r), tag }), true;
      }
      const tagDel = sub.match(/^\/tags\/(\d+)$/);
      if (tagDel && method === "DELETE") {
        const actor = need(WRITE); if (!actor) return true;
        await detachTag("attribute", id, Number(tagDel[1]));
        await audit(actor, "Untag intel indicator", `indicator ${id}`,
          { tagId: Number(tagDel[1]) });
        return json(response, 200, { ok: true }), true;
      }
      if (sub === "/related" && method === "GET") {
        if (!need(READ)) return true;
        const r = await call("GET", `/attributes/view/${id}`);
        const self = normAttribute(r?.Attribute || r);
        const corr = await correlateValues([self.value],
          { source: "related", store: false });
        const related = (corr.results[0]?.matches || [])
          .filter((m) => m.attribute.id !== id);
        return json(response, 200, { attribute: self, related,
          note: "Relationships shown are exact-value correlations across events; object references are shown inside event detail." }), true;
      }
      throw httpError(404, "not_found");
    }
    const ob = p.match(/^\/api\/soc\/intel\/objects\/(\d+)$/);
    if (ob && method === "DELETE") {
      const actor = need(WRITE); if (!actor) return true;
      await call("POST", `/objects/delete/${Number(ob[1])}`, {});
      await audit(actor, "Delete intel object", `object ${ob[1]}`, null);
      return json(response, 200, { deleted: Number(ob[1]) }), true;
    }

    // ---- feeds ----
    if (p === "/api/soc/intel/feeds" && method === "GET") {
      if (!need(READ)) return true;
      return json(response, 200, { feeds: await listFeeds() }), true;
    }
    if (p === "/api/soc/intel/feeds" && method === "POST") {
      const actor = need(MANAGE); if (!actor) return true;
      const input = await body(request);
      const r = await call("POST", "/feeds/add",
        { Feed: feedPayload(input) });
      const feed = normFeed(r?.Feed || r);
      await audit(actor, "Create intel feed", `feed ${feed.id}: ${feed.name}`,
        { enabled: feed.enabled, sourceFormat: feed.sourceFormat });
      return json(response, 201, { feed,
        feeds: await listFeeds() }), true;
    }
    const fd = p.match(/^\/api\/soc\/intel\/feeds\/(\d+)(\/[a-z-]+)?$/);
    if (fd) {
      const id = Number(fd[1]), sub = fd[2] || "";
      if (!sub && method === "GET") {
        if (!need(READ)) return true;
        const r = await call("GET", `/feeds/view/${id}`);
        const feed = normFeed(r?.Feed || r);
        const all = await listFeeds();
        return json(response, 200,
          { feed: all.find((f) => f.id === id) || feed }), true;
      }
      if (!sub && method === "PATCH") {
        const actor = need(MANAGE); if (!actor) return true;
        const input = await body(request);
        await call("POST", `/feeds/edit/${id}`,
          { Feed: feedPayload(input, { partial: true }) });
        await audit(actor, "Edit intel feed", `feed ${id}`, null);
        return json(response, 200, { feeds: await listFeeds() }), true;
      }
      if (!sub && method === "DELETE") {
        const actor = need(MANAGE); if (!actor) return true;
        await call("POST", `/feeds/delete/${id}`, {});
        await ensureIntelSchema().catch(() => {});
        await queryPostgres(
          `DELETE FROM soc_intel_feed_sync WHERE feed_id=$1`, [id])
          .catch(() => {});
        await audit(actor, "Delete intel feed", `feed ${id}`, null);
        return json(response, 200, { deleted: id,
          feeds: await listFeeds() }), true;
      }
      if ((sub === "/enable" || sub === "/disable") && method === "POST") {
        const actor = need(MANAGE); if (!actor) return true;
        await body(request).catch(() => ({}));
        const enabled = sub === "/enable";
        try { await call("POST", `/feeds/${sub.slice(1)}/${id}`, {}); }
        catch {
          await call("POST", `/feeds/edit/${id}`, { Feed: { enabled } });
        }
        await audit(actor, enabled ? "Enable intel feed" : "Disable intel feed",
          `feed ${id}`, null);
        return json(response, 200, { feeds: await listFeeds() }), true;
      }
      if (sub === "/sync" && method === "POST") {
        const actor = need(MANAGE); if (!actor) return true;
        await body(request).catch(() => ({}));
        try {
          const result = await syncFeed(id, actor.email);
          await audit(actor, "Sync intel feed", `feed ${id}`,
            { status: result.status });
          return json(response, 200, { result,
            feeds: await listFeeds() }), true;
        } catch (e) {
          await audit(actor, "Sync intel feed", `feed ${id}`,
            { error: e.message }, "Failed");
          throw e;
        }
      }
      if (sub === "/cache" && method === "POST") {
        const actor = need(MANAGE); if (!actor) return true;
        await body(request).catch(() => ({}));
        let r;
        try { r = await call("GET", `/feeds/cacheFeeds/${id}`); }
        catch { r = await call("GET", `/feeds/cacheFeed/${id}`); }
        await audit(actor, "Cache intel feed", `feed ${id}`, null);
        return json(response, 200, { result: {
          status: "cache-requested",
          response: str(typeof r === "string" ? r : JSON.stringify(r), 500) },
          feeds: await listFeeds() }), true;
      }
      if (sub === "/sync-schedule" && method === "PATCH") {
        const actor = need(MANAGE); if (!actor) return true;
        const input = await body(request);
        const enabled = bool(input.enabled);
        const interval = clampInt(input.intervalMinutes, 15, 43200, 720);
        const feeds = await listFeeds();
        const feed = feeds.find((f) => f.id === id);
        if (!feed) throw httpError(404, "feed_not_found");
        await ensureIntelSchema();
        await queryPostgres(
          `INSERT INTO soc_intel_feed_sync
             (feed_id,feed_name,enabled,interval_minutes,next_sync_at,updated_by)
           VALUES ($1,$2,$3,$4,
             CASE WHEN $3 THEN now() + make_interval(mins => $4) END,$5)
           ON CONFLICT (feed_id) DO UPDATE SET
             feed_name=EXCLUDED.feed_name, enabled=EXCLUDED.enabled,
             interval_minutes=EXCLUDED.interval_minutes,
             next_sync_at=CASE WHEN EXCLUDED.enabled
               THEN now() + make_interval(mins => EXCLUDED.interval_minutes)
               ELSE NULL END,
             updated_by=EXCLUDED.updated_by, updated_at=now()`,
          [id, feed.name, enabled, interval, actor.email]);
        await audit(actor, "Update intel feed sync schedule",
          `feed ${id}: ${feed.name}`, { enabled, intervalMinutes: interval });
        return json(response, 200, { feeds: await listFeeds() }), true;
      }
      throw httpError(404, "not_found");
    }

    // ---- admin ----
    const adm = p.match(/^\/api\/soc\/intel\/admin\/([a-z-]+)(?:\/(\d+)(?:\/([a-z-]+))?)?$/);
    if (adm) {
      const [, section, idRaw, action] = adm;
      const id = idRaw ? Number(idRaw) : null;
      if (!ADMIN_SECTIONS.includes(section))
        throw httpError(404, "admin_section_not_found");
      if (!id && method === "GET") {
        if (!need(READ)) return true;
        const all = await adminList(section);
        const needle = str(q.q, 200).toLowerCase();
        const filtered = needle ? all.filter((r) =>
          JSON.stringify(r).toLowerCase().includes(needle)) : all;
        const page = clampInt(q.page, 0, 10000, 0);
        const pageSize = clampInt(q.pageSize, 1, 100, 25);
        return json(response, 200, { section,
          rows: filtered.slice(page * pageSize, (page + 1) * pageSize),
          total: filtered.length, totalAll: all.length,
          page, pageSize, limitations: INTEL_LIMITATIONS }), true;
      }
      // Galaxy clusters (read-only, labelled limitation for editing).
      if (section === "galaxies" && id && action === "clusters"
          && method === "GET") {
        if (!need(READ)) return true;
        const r = asList(await call("GET", `/galaxyClusters/index/${id}`));
        const clusters = r.slice(0, 200).map((c) => {
          const x = c.GalaxyCluster || c;
          return { id: Number(x.id), value: str(x.value, 300),
            description: str(x.description, 500),
            tagName: str(x.tag_name, 200) || null,
            authors: str(x.authors, 300) || null,
            distribution: Number(x.distribution ?? 0) };
        });
        return json(response, 200, { clusters,
          total: r.length, truncated: r.length > clusters.length }), true;
      }
      // All admin mutations require integration:manage.
      const actor = need(MANAGE); if (!actor) return true;
      const input = method === "DELETE" ? {}
        : await body(request).catch(() => ({}));
      const done = async (actionLabel, target, detail) => {
        await audit(actor, actionLabel, target, detail);
        return json(response, 200, { ok: true }), true;
      };
      if (section === "organisations") {
        const payload = { name: str(input.name, 200),
          description: str(input.description, 500),
          nationality: str(input.nationality, 80),
          sector: str(input.sector, 120), type: str(input.type, 80),
          local: input.local === undefined ? true : bool(input.local) };
        if (!id && method === "POST") {
          if (!payload.name.trim()) throw httpError(400, "name_required");
          const r = await call("POST", "/organisations/add",
            { Organisation: payload });
          return done("Create intel organisation",
            `org ${r?.Organisation?.id || ""}: ${payload.name}`, null);
        }
        if (id && method === "PATCH") {
          await call("POST", `/organisations/edit/${id}`,
            { Organisation: payload });
          return done("Edit intel organisation", `org ${id}`, null);
        }
        if (id && method === "DELETE") {
          await call("POST", `/organisations/delete/${id}`, {});
          return done("Delete intel organisation", `org ${id}`, null);
        }
      }
      if (section === "users") {
        const payload = { email: str(input.email, 200),
          org_id: Number(input.orgId) || undefined,
          role_id: Number(input.roleId) || undefined,
          disabled: input.disabled === undefined
            ? undefined : bool(input.disabled) };
        // Password is write-only: forwarded once, never audited/logged.
        if (input.password) payload.password = String(input.password);
        if (!id && method === "POST") {
          if (!payload.email.includes("@") || !payload.org_id
              || !payload.role_id)
            throw httpError(400, "email_org_role_required");
          const r = await call("POST", "/admin/users/add",
            { User: payload });
          return done("Create intel user",
            `user ${r?.User?.id || ""}: ${payload.email}`,
            { orgId: payload.org_id, roleId: payload.role_id });
        }
        if (id && method === "PATCH") {
          await call("POST", `/admin/users/edit/${id}`, { User: payload });
          return done("Edit intel user", `user ${id}`,
            { disabled: payload.disabled ?? null });
        }
        if (id && method === "DELETE") {
          await call("POST", `/admin/users/delete/${id}`, {});
          return done("Delete intel user", `user ${id}`, null);
        }
      }
      if (section === "sharing-groups") {
        const payload = { name: str(input.name, 300),
          description: str(input.description, 500),
          releasability: str(input.releasability, 300),
          active: input.active === undefined ? true : bool(input.active) };
        if (!id && method === "POST") {
          if (!payload.name.trim()) throw httpError(400, "name_required");
          const r = await call("POST", "/sharingGroups/add",
            { SharingGroup: payload });
          return done("Create intel sharing group",
            `sharing group ${r?.SharingGroup?.id || ""}: ${payload.name}`, null);
        }
        if (id && method === "PATCH") {
          await call("POST", `/sharingGroups/edit/${id}`,
            { SharingGroup: payload });
          return done("Edit intel sharing group", `sharing group ${id}`, null);
        }
        if (id && method === "DELETE") {
          await call("POST", `/sharingGroups/delete/${id}`, {});
          return done("Delete intel sharing group", `sharing group ${id}`, null);
        }
      }
      if (section === "tags") {
        const payload = { name: str(input.name, 200),
          colour: str(input.colour, 32) || undefined,
          exportable: input.exportable === undefined
            ? true : bool(input.exportable),
          hide_tag: bool(input.hideTag) };
        if (!id && method === "POST") {
          if (!payload.name.trim()) throw httpError(400, "name_required");
          await call("POST", "/tags/add", { Tag: payload });
          return done("Create intel tag", payload.name, null);
        }
        if (id && method === "PATCH") {
          await call("POST", `/tags/edit/${id}`, { Tag: payload });
          return done("Edit intel tag", `tag ${id}: ${payload.name}`, null);
        }
        if (id && method === "DELETE") {
          await call("POST", `/tags/delete/${id}`, {});
          return done("Delete intel tag", `tag ${id}`, null);
        }
      }
      if (section === "taxonomies" && id && method === "POST"
          && (action === "enable" || action === "disable")) {
        try { await call("POST", `/taxonomies/${action}/${id}`, {}); }
        catch {
          await call("POST", `/taxonomies/edit/${id}`,
            { Taxonomy: { enabled: action === "enable" } });
        }
        return done(action === "enable"
          ? "Enable intel taxonomy" : "Disable intel taxonomy",
          `taxonomy ${id}`, null);
      }
      if (section === "taxonomies" && !id && method === "POST"
          && action === undefined && input.update) {
        await call("GET", "/taxonomies/update");
        return done("Update intel taxonomies", "taxonomies", null);
      }
      if (section === "warninglists" && id && method === "POST"
          && (action === "enable" || action === "disable"
              || action === "update")) {
        if (action === "update")
          await call("GET", `/warninglists/update/${id}`);
        else {
          try {
            await call("POST", `/warninglists/toggleEnable/${id}`, {});
          } catch {
            await call("POST", `/warninglists/edit/${id}`,
              { Warninglist: { enabled: action === "enable" } });
          }
        }
        return done(`Intel warning list ${action}`,
          `warning list ${id}`, null);
      }
      if (section === "sync-servers") {
        const payload = { name: str(input.name, 300),
          url: str(input.url, 500),
          organisation_id: Number(input.organisationId) || undefined,
          push: bool(input.push), pull: bool(input.pull),
          internal: bool(input.internal),
          self_signed: bool(input.selfSigned),
          caching_enabled: bool(input.cachingEnabled) };
        // Auth key is write-only: forwarded once, never audited/logged.
        if (input.authkey) payload.authkey = String(input.authkey);
        if (!id && method === "POST") {
          if (!payload.name.trim() || !payload.url.trim())
            throw httpError(400, "name_and_url_required");
          await call("POST", "/servers/add", { Server: payload });
          return done("Create intel sync server", payload.name,
            { push: payload.push, pull: payload.pull });
        }
        if (id && method === "PATCH") {
          await call("POST", `/servers/edit/${id}`, { Server: payload });
          return done("Edit intel sync server", `sync server ${id}`, null);
        }
        if (id && method === "DELETE") {
          await call("POST", `/servers/delete/${id}`, {});
          return done("Delete intel sync server", `sync server ${id}`, null);
        }
      }
      if (section === "settings" && !id && method === "PATCH") {
        const name = str(input.name, 200);
        if (!name || input.value === undefined)
          throw httpError(400, "setting_name_and_value_required");
        if (SECRET_KEY.test(name))
          throw httpError(403,
            "secret_setting_not_editable_from_dashboard");
        const settings = await adminList("settings");
        const current = settings.find((s) => s.name === name);
        if (!current) throw httpError(404, "setting_not_found");
        if (current.fileOnly)
          throw httpError(403,
            "file_only_setting_not_exposed_by_platform_api");
        await call("POST",
          `/servers/serverSettingsEdit/${encodeURIComponent(name)}`,
          { value: input.value });
        settingsCache = null;
        return done("Update intel server setting", name,
          { value: redactSetting(name, input.value) });
      }
      throw httpError(404, "not_found");
    }

    return json(response, 404, { error: "not_found" }), true;
  } catch (e) {
    const status = Number.isInteger(e?.statusCode) ? e.statusCode : 500;
    if (status >= 500)
      console.error("intel route failed:", p, e?.message);
    return json(response, status, {
      error: status >= 500 ? "internal_server_error" : e.message,
      detail: e.detail || undefined,
      platformStatus: e.platformStatus || undefined,
    }), true;
  }
}

// Executor registration (worker process only, via executors.mjs).
export function registerIntel(registerExecutor, registerTickHook) {
  registerExecutor("ti-correlation", async () => runTiCorrelation());
  // Manual/scheduled feed sync: fetch enabled-schedule feeds from
  // their sources, then pull indicators into proactive blocking via
  // the existing timer unit (started by executors composition).
  registerExecutor("intel-feed-sync", async (ctx) => {
    const feeds = await syncDueFeeds({
      force: ctx?.trigger === "manual",
      actor: ctx?.actor || "scheduler" });
    // Preserve the existing behaviour: pull platform indicators into
    // proactive blocking via the established timer unit.
    const pull = await new Promise((resolve) => {
      execFile("systemctl", ["start", "ct-intel-misp-pull.service"],
        { timeout: 30 * 60 * 1000 }, (err) => resolve(err
          ? { unit: "ct-intel-misp-pull.service", status: "failed",
              error: str(err.message, 200) }
          : { unit: "ct-intel-misp-pull.service", status: "succeeded" }));
    });
    if (pull.status === "failed" && !feeds.results?.length)
      throw new Error(`indicator pull failed: ${pull.error}`);
    return { feeds, indicatorPull: pull };
  });
  registerTickHook(intelTickHook);
}
