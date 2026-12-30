// CyberTitan Centralized AI SOC — Phase 2 Rules & Decoders management.
// Model: detection content lives in three places and the UI labels each
// honestly — (1) loaded inventory from the SIEM manager API (stock =
// read-only, custom files = adoptable), (2) staged managed items in
// Postgres with full version history, (3) manager files written only
// by an approved deploy request, which then sits in pending-restart
// until a human restarts the SIEM manager and confirms. Nothing here
// restarts the SIEM, and no state claims "deployed" without inventory
// verification after that confirmation.
import { randomUUID } from "node:crypto";
import https from "node:https";
import fs from "node:fs";
import http from "node:http";
import { queryPostgres, postgresEnabled } from "../postgres.mjs";
import { sanitizeLabel } from "./reports.mjs";
import {
  parseXml, extractBlocks, validateRuleXml, validateDecoderXml,
  evaluateRuleXml, evaluateDecoderXml, convertSigma, FORMAT_SUPPORT,
  escapeXml, CUSTOM_RULE_ID_MIN, CUSTOM_RULE_ID_MAX,
} from "./rules-xml.mjs";

const env = (k) => process.env[k]?.trim() || "";
const httpError = (status, error, extra = {}) => {
  const e = new Error(error); e.statusCode = status; Object.assign(e, extra); return e;
};

// ---------- schema ----------
let schemaReady = null;
export function ensureRulesSchema() {
  if (!postgresEnabled) return Promise.reject(new Error("postgres_unavailable"));
  if (!schemaReady) {
    schemaReady = (async () => {
      await queryPostgres(`
        CREATE TABLE IF NOT EXISTS soc_content_items (
          id uuid PRIMARY KEY,
          kind text NOT NULL CHECK (kind IN ('rule','decoder')),
          item_key text NOT NULL,
          title text NOT NULL DEFAULT '',
          category text NOT NULL DEFAULT 'custom',
          format text NOT NULL DEFAULT 'native',
          xml text NOT NULL,
          enabled boolean NOT NULL DEFAULT true,
          source text NOT NULL DEFAULT 'managed',
          source_file text,
          source_dir text,
          version int NOT NULL DEFAULT 1,
          deploy_state text NOT NULL DEFAULT 'staged',
          deploy_error text,
          metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
          created_by text, updated_by text,
          created_at timestamptz NOT NULL DEFAULT now(),
          updated_at timestamptz NOT NULL DEFAULT now(),
          deleted_at timestamptz
        );
        CREATE UNIQUE INDEX IF NOT EXISTS soc_content_items_live_key
          ON soc_content_items(kind, item_key) WHERE deleted_at IS NULL;
        CREATE TABLE IF NOT EXISTS soc_content_versions (
          id uuid PRIMARY KEY,
          item_id uuid NOT NULL REFERENCES soc_content_items(id) ON DELETE CASCADE,
          version int NOT NULL,
          xml text NOT NULL,
          enabled boolean NOT NULL,
          action text NOT NULL,
          actor text,
          note text,
          created_at timestamptz NOT NULL DEFAULT now(),
          UNIQUE(item_id, version)
        );
        CREATE TABLE IF NOT EXISTS soc_deploy_requests (
          id uuid PRIMARY KEY,
          state text NOT NULL DEFAULT 'staged',
          items jsonb NOT NULL DEFAULT '[]'::jsonb,
          reason text,
          requested_by text, approved_by text,
          restart_required boolean NOT NULL DEFAULT true,
          detail jsonb NOT NULL DEFAULT '{}'::jsonb,
          created_at timestamptz NOT NULL DEFAULT now(),
          updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS soc_content_audit (
          id uuid PRIMARY KEY,
          actor text, action text NOT NULL,
          kind text, item_key text,
          before jsonb, after jsonb,
          result text NOT NULL DEFAULT 'Successful',
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX IF NOT EXISTS soc_content_audit_time
          ON soc_content_audit(created_at DESC);
      `);
    })().catch((e) => { schemaReady = null; throw e; });
  }
  return schemaReady;
}

// ---------- SIEM manager API client (server-side credentials only) ----------
let tokenCache = { token: null, expires: 0, flight: null };
function rawRequest({ method = "GET", url, headers = {}, body = null, timeoutMs = 30000 }) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const lib = u.protocol === "https:" ? https : http;
    const req = lib.request(
      { method, hostname: u.hostname,
        port: u.port || (u.protocol === "https:" ? 443 : 80),
        path: u.pathname + u.search, headers, timeout: timeoutMs,
        rejectUnauthorized: false },
      (res) => { const c = [];
        res.on("data", (x) => c.push(x));
        res.on("end", () => resolve({ status: res.statusCode,
          text: Buffer.concat(c).toString("utf8") })); });
    req.on("timeout", () => req.destroy(new Error("manager_api_timeout")));
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}
async function managerToken() {
  if (tokenCache.token && Date.now() < tokenCache.expires) return tokenCache.token;
  if (tokenCache.flight) return tokenCache.flight;
  tokenCache.flight = (async () => {
    const base = env("WAZUH_API_URL").replace(/\/$/, "");
    if (!base || !env("WAZUH_USER")) throw new Error("SIEM manager API is not configured on the server");
    const basic = Buffer.from(`${env("WAZUH_USER")}:${env("WAZUH_PASS")}`).toString("base64");
    const res = await rawRequest({ method: "POST",
      url: `${base}/security/user/authenticate`,
      headers: { authorization: `Basic ${basic}` } });
    const data = JSON.parse(res.text || "{}");
    const token = data?.data?.token;
    if (!token) throw new Error(`SIEM manager authentication failed (http ${res.status})`);
    tokenCache = { token, expires: Date.now() + 14 * 60 * 1000, flight: null };
    return token;
  })().catch((e) => { tokenCache.flight = null; throw e; });
  return tokenCache.flight;
}
async function managerApi(method, path, { body, raw = false } = {}) {
  const base = env("WAZUH_API_URL").replace(/\/$/, "");
  const token = await managerToken();
  const headers = { authorization: `Bearer ${token}`, accept: "application/json" };
  let payload = null;
  if (body !== undefined) {
    payload = raw ? String(body) : JSON.stringify(body);
    headers["content-type"] = raw ? "application/octet-stream" : "application/json";
    headers["content-length"] = Buffer.byteLength(payload);
  }
  const res = await rawRequest({ method, url: base + path, headers, body: payload });
  let data = null;
  try { data = JSON.parse(res.text); } catch { /* raw xml */ }
  return { status: res.status, data, text: res.text };
}


// SIEM analysis daemon start time from /proc (null when unreadable).
// The manager file API can list a rule before the daemon has loaded
// it, so inventory presence alone never proves a restart happened.
export function analysisdStartedAt() {
  try {
    const boot = Number(fs.readFileSync("/proc/stat", "utf8")
      .match(/^btime (\d+)$/m)?.[1]) * 1000;
    const hz = 100;
    for (const pid of fs.readdirSync("/proc")) {
      if (!/^\d+$/.test(pid)) continue;
      try {
        const comm = fs.readFileSync(`/proc/${pid}/comm`, "utf8").trim();
        if (comm !== "wazuh-analysisd") continue;
        const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8");
        const startTicks = Number(stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19]);
        return new Date(boot + (startTicks / hz) * 1000).toISOString();
      } catch { /* process vanished or unreadable */ }
    }
  } catch { /* /proc unavailable */ }
  return null;
}

// ---------- inventory (loaded content) ----------
let inventoryCache = { at: 0, data: null, flight: null };
export async function getInventory({ force = false } = {}) {
  if (!force && inventoryCache.data && Date.now() - inventoryCache.at < 60000)
    return inventoryCache.data;
  if (inventoryCache.flight) return inventoryCache.flight;
  inventoryCache.flight = (async () => {
    const [rulesRes, decRes] = await Promise.all([
      managerApi("GET", "/rules?limit=100000"),
      managerApi("GET", "/decoders?limit=100000"),
    ]);
    if (rulesRes.status !== 200 || decRes.status !== 200)
      throw new Error(`SIEM manager inventory failed (rules http ${rulesRes.status}, decoders http ${decRes.status})`);
    const rules = (rulesRes.data?.data?.affected_items || []).map((r) => ({
      kind: "rule", key: String(r.id), title: sanitizeLabel(r.description || ""),
      level: r.level, status: r.status, enabled: r.status !== "disabled",
      groups: (r.groups || []).map((g) => sanitizeLabel(g)), mitre: (r.mitre || []).map((m) => m?.id || m).flat().filter(Boolean),
      filename: r.filename, dir: r.relative_dirname,
      source: r.relative_dirname?.startsWith("etc/") ? "custom" : "stock",
      category: sanitizeLabel(typeof r.details?.category === "string"
        ? r.details.category : (r.groups || [])[0] || "general"),
      details: r.details || {},
    }));
    const decoders = (decRes.data?.data?.affected_items || []).map((d) => ({
      kind: "decoder", key: String(d.name), title: String(d.name),
      status: d.status, enabled: d.status !== "disabled",
      filename: d.filename, dir: d.relative_dirname,
      source: d.relative_dirname?.startsWith("etc/") ? "custom" : "stock",
      category: d.details?.parent?.pattern || "decoder",
      parent: d.details?.parent?.pattern || null,
      details: d.details || {},
    }));
    const data = { rules, decoders, fetchedAt: new Date().toISOString() };
    inventoryCache = { at: Date.now(), data, flight: null };
    return data;
  })().catch((e) => { inventoryCache.flight = null; throw e; });
  return inventoryCache.flight;
}

// ---------- indexer stats (hits per rule/decoder) ----------
let statsCache = { at: 0, days: 0, data: null };
export async function getContentStats(days = 7) {
  const d = [1, 7, 30].includes(Number(days)) ? Number(days) : 7;
  if (statsCache.data && statsCache.days === d && Date.now() - statsCache.at < 300000)
    return statsCache.data;
  const base = env("WAZUH_INDEXER_URL").replace(/\/$/, "");
  if (!base || !env("WAZUH_INDEXER_USER"))
    throw new Error("alert index is not configured on the server");
  const basic = Buffer.from(`${env("WAZUH_INDEXER_USER")}:${env("WAZUH_INDEXER_PASS")}`).toString("base64");
  const res = await rawRequest({ method: "POST",
    url: `${base}/wazuh-alerts-*/_search`,
    headers: { authorization: `Basic ${basic}`, "content-type": "application/json" },
    body: JSON.stringify({ size: 0, track_total_hits: true,
      query: { range: { timestamp: { gte: `now-${d}d` } } },
      aggs: {
        rules: { terms: { field: "rule.id.keyword", size: 2000 },
          aggs: { last_seen: { max: { field: "timestamp" } } } },
        decoders: { terms: { field: "decoder.name.keyword", size: 500 },
          aggs: { last_seen: { max: { field: "timestamp" } } } },
      } }), timeoutMs: 60000 });
  const data = JSON.parse(res.text || "{}");
  if (res.status !== 200) throw new Error(`alert index stats failed (http ${res.status})`);
  const map = (agg) => Object.fromEntries((agg?.buckets || []).map((b) => [
    String(b.key), { hits: b.doc_count, lastSeen: b.last_seen?.value_as_string || null }]));
  const out = { days: d, totalAlerts: data.hits?.total?.value ?? 0,
    rules: map(data.aggregations?.rules),
    decoders: map(data.aggregations?.decoders),
    generatedAt: new Date().toISOString(),
    note: `Real alert-index counts, last ${d} day(s). Rules with no alerts in the window show 0.` };
  statsCache = { at: Date.now(), days: d, data: out };
  return out;
}

// ---------- managed items ----------
const rowToItem = (r) => r && ({
  id: r.id, kind: r.kind, key: r.item_key, title: r.title,
  category: r.category, format: r.format, xml: r.xml,
  enabled: r.enabled, source: r.source,
  sourceFile: r.source_file, sourceDir: r.source_dir,
  version: r.version, deployState: r.deploy_state,
  deployError: r.deploy_error, metadata: r.metadata || {},
  createdBy: r.created_by, updatedBy: r.updated_by,
  createdAt: r.created_at, updatedAt: r.updated_at,
  deletedAt: r.deleted_at,
});
async function listManaged({ includeDeleted = false } = {}) {
  await ensureRulesSchema();
  const { rows } = await queryPostgres(
    `SELECT * FROM soc_content_items
     ${includeDeleted ? "" : "WHERE deleted_at IS NULL"}
     ORDER BY kind, item_key`);
  return rows.map(rowToItem);
}
async function getManaged(id) {
  await ensureRulesSchema();
  const { rows } = await queryPostgres(
    "SELECT * FROM soc_content_items WHERE id=$1", [id]);
  return rowToItem(rows[0]);
}
async function snapshot(item, action, actor, note = null) {
  await queryPostgres(
    `INSERT INTO soc_content_versions (id,item_id,version,xml,enabled,action,actor,note)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
     ON CONFLICT (item_id,version) DO NOTHING`,
    [randomUUID(), item.id, item.version, item.xml, item.enabled, action, actor, note]);
}
async function auditContent(helpers, actor, action, item, before, after, result = "Successful") {
  await ensureRulesSchema();
  await queryPostgres(
    `INSERT INTO soc_content_audit (id,actor,action,kind,item_key,before,after,result)
     VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8)`,
    [randomUUID(), actor?.email || "system", action, item?.kind || null,
     item?.key || null, before ? JSON.stringify(before) : null,
     after ? JSON.stringify(after) : null, result]);
  if (helpers?.audit && actor)
    helpers.audit(actor, action,
      `${item?.kind || "content"} ${item?.key || ""}`.trim(), result);
}
const brief = (item) => item && ({
  key: item.key, title: item.title, enabled: item.enabled,
  version: item.version, deployState: item.deployState,
  xmlSha: undefined, xmlLength: item.xml?.length ?? 0,
});

async function validationContext(selfItem = null) {
  const [inv, managed] = await Promise.all([getInventory(), listManaged()]);
  const ruleIds = new Set(inv.rules.map((r) => r.key));
  const decoderNames = new Set(inv.decoders.map((d) => d.key));
  const groups = new Set(inv.rules.flatMap((r) => r.groups));
  for (const m of managed) {
    if (selfItem && m.id === selfItem.id) continue;
    if (m.kind === "rule") ruleIds.add(m.key); else decoderNames.add(m.key);
  }
  return { existingRuleIds: ruleIds, existingDecoderNames: decoderNames,
           existingGroups: groups, inventory: inv, managed };
}
function validate(kind, xml, ctx, selfItem = null) {
  const opts = { ...ctx, selfKey: selfItem?.key || null,
                 adopted: selfItem?.source === "adopted" };
  return kind === "rule" ? validateRuleXml(xml, opts) : validateDecoderXml(xml, opts);
}

// ---------- CRUD ----------
async function createItem(helpers, actor, { kind, xml, category, metadata = {},
    source = "managed", sourceFile = null, sourceDir = null, format = "native" }) {
  if (!["rule", "decoder"].includes(kind)) throw httpError(400, "kind_must_be_rule_or_decoder");
  if (!String(xml || "").trim()) throw httpError(400, "xml_required");
  const ctx = await validationContext();
  const v = validate(kind, xml, ctx,
    source === "adopted" ? { key: null, source } : null);
  // Adopted items keep their existing key even outside the custom range
  // and even though the key exists in inventory (it IS that item).
  const filtered = source === "adopted"
    ? { ...v, errors: v.errors.filter((e) =>
        !/already exists/.test(e.message) && !/reserved custom range/.test(e.message)),
        valid: v.errors.every((e) =>
          /already exists/.test(e.message) || /reserved custom range/.test(e.message)) }
    : v;
  if (!filtered.valid)
    throw httpError(422, "validation_failed", { validation: filtered });
  const info = filtered.item;
  const dupe = ctx.managed.find((m) => m.kind === kind && m.key === info.key);
  if (dupe) throw httpError(409, "already_managed",
    { message: `${kind} ${info.key} is already managed (item ${dupe.id}) — edit it instead`, itemId: dupe.id });
  const item = {
    id: randomUUID(), kind, key: info.key,
    title: kind === "rule" ? info.description : info.key,
    category: category || info.category || "custom",
    format, xml: String(xml), enabled: true, source,
    sourceFile, sourceDir, version: 1, deployState: "staged",
    deployError: null,
    metadata: { ...metadata, level: info.level ?? null,
      groups: info.groups || [], mitre: info.mitre || [],
      dependencies: info.dependencies || {} },
    createdBy: actor.email, updatedBy: actor.email,
  };
  await queryPostgres(
    `INSERT INTO soc_content_items (id,kind,item_key,title,category,format,xml,
       enabled,source,source_file,source_dir,version,deploy_state,metadata,
       created_by,updated_by)
     VALUES ($1,$2,$3,$4,$5,$6,$7,true,$8,$9,$10,1,'staged',$11::jsonb,$12,$12)`,
    [item.id, kind, item.key, item.title, item.category, format, item.xml,
     source, sourceFile, sourceDir, JSON.stringify(item.metadata), actor.email]);
  await snapshot(item, "create", actor.email);
  await auditContent(helpers, actor, `Create ${kind}`, item, null, brief(item));
  return { item: await getManaged(item.id), validation: filtered };
}

async function mutateItem(helpers, actor, id, action, apply) {
  const before = await getManaged(id);
  if (!before || before.deletedAt) throw httpError(404, "item_not_found");
  const patch = await apply(before);
  const next = { ...before, ...patch, version: before.version + 1,
    deployState: patch.deployState || "staged",
    deployError: null, updatedBy: actor.email };
  const { rows } = await queryPostgres(
    `UPDATE soc_content_items SET xml=$2, enabled=$3, title=$4, category=$5,
       version=$6, deploy_state=$7, deploy_error=NULL, metadata=$8::jsonb,
       updated_by=$9, updated_at=now(),
       deleted_at = CASE WHEN $10 THEN now() ELSE deleted_at END
     WHERE id=$1 RETURNING *`,
    [id, next.xml, next.enabled, next.title, next.category, next.version,
     next.deployState, JSON.stringify(next.metadata || {}), actor.email,
     !!patch.deleted]);
  const saved = rowToItem(rows[0]);
  await snapshot(saved, action, actor.email, patch.note || null);
  await auditContent(helpers, actor, `${action} ${saved.kind}`, saved,
    brief(before), brief(saved));
  return saved;
}

async function updateItem(helpers, actor, id, { xml, category, metadata }) {
  const before = await getManaged(id);
  if (!before || before.deletedAt) throw httpError(404, "item_not_found");
  let info = null, validation = null;
  if (xml !== undefined && xml !== before.xml) {
    const ctx = await validationContext(before);
    validation = validate(before.kind, xml, ctx, before);
    if (!validation.valid)
      throw httpError(422, "validation_failed", { validation });
    info = validation.item;
    if (info.key !== before.key)
      throw httpError(422, "key_change_not_allowed",
        { message: `Changing the ${before.kind} ${before.kind === "rule" ? "id" : "name"} (${before.key} -> ${info.key}) is not an edit — create a new item and delete the old one, so versions stay traceable` });
  }
  const saved = await mutateItem(helpers, actor, id, "Edit", async (cur) => ({
    xml: xml ?? cur.xml,
    category: category || (info?.category) || cur.category,
    title: info ? (cur.kind === "rule" ? info.description : info.key) : cur.title,
    metadata: { ...cur.metadata, ...(metadata || {}),
      ...(info ? { level: info.level ?? cur.metadata.level,
        groups: info.groups || cur.metadata.groups,
        mitre: info.mitre || cur.metadata.mitre,
        dependencies: info.dependencies || {} } : {}) },
  }));
  return { item: saved, validation };
}

async function setEnabled(helpers, actor, id, enabled) {
  const saved = await mutateItem(helpers, actor, id,
    enabled ? "Enable" : "Disable", async () => ({ enabled }));
  return saved;
}

async function deleteItem(helpers, actor, id) {
  const before = await getManaged(id);
  if (!before || before.deletedAt) throw httpError(404, "item_not_found");
  // Never deployed (still staged, not in inventory): deleting the staged
  // item is complete. Anything that reached manager files needs a
  // deploy to remove it — tombstone stays visible until then.
  const inv = await getInventory();
  const loaded = (before.kind === "rule" ? inv.rules : inv.decoders)
    .some((x) => x.key === before.key);
  const needsDeploy = loaded || before.deployState === "pending-restart"
    || before.deployState === "deployed";
  const saved = await mutateItem(helpers, actor, id, "Delete", async () => ({
    enabled: false, deleted: !needsDeploy,
    deployState: needsDeploy ? "staged" : "deleted",
    metadata: { ...before.metadata, pendingDelete: needsDeploy },
    note: needsDeploy ? "tombstone — deploy removes it from manager files"
                      : "staged item removed before deploy",
  }));
  return { item: saved, needsDeploy };
}

async function rollbackItem(helpers, actor, id, version) {
  const before = await getManaged(id);
  if (!before || before.deletedAt) throw httpError(404, "item_not_found");
  const { rows } = await queryPostgres(
    "SELECT * FROM soc_content_versions WHERE item_id=$1 AND version=$2",
    [id, Number(version)]);
  if (!rows.length) throw httpError(404, "version_not_found");
  const target = rows[0];
  const ctx = await validationContext(before);
  const v = validate(before.kind, target.xml, ctx, before);
  if (!v.valid) throw httpError(422, "rollback_validation_failed", { validation: v });
  const saved = await mutateItem(helpers, actor, id, "Rollback", async (cur) => ({
    xml: target.xml, enabled: target.enabled,
    title: cur.kind === "rule" ? v.item.description : v.item.key,
    metadata: { ...cur.metadata, rolledBackFrom: before.version,
      rolledBackTo: target.version },
    note: `rolled back to version ${target.version}`,
  }));
  return saved;
}

// ---------- adopt / copy ----------
async function fetchFileRaw(kind, filename, dir) {
  const safe = String(filename || "");
  if (!/^[A-Za-z0-9._-]+\.xml$/.test(safe))
    throw httpError(400, "invalid_filename");
  const res = await managerApi("GET",
    `/${kind === "rule" ? "rules" : "decoders"}/files/${encodeURIComponent(safe)}?relative_dirname=${encodeURIComponent(dir)}&raw=true`);
  if (res.status !== 200)
    throw httpError(502, "manager_file_fetch_failed",
      { message: `Manager returned http ${res.status} for ${safe}` });
  return res.text;
}
async function extractInventoryBlock(kind, key) {
  const inv = await getInventory();
  const entry = (kind === "rule" ? inv.rules : inv.decoders)
    .find((x) => x.key === String(key));
  if (!entry) throw httpError(404, "inventory_item_not_found");
  const raw = await fetchFileRaw(kind, entry.filename, entry.dir);
  const { blocks } = extractBlocks(raw, kind);
  const block = blocks.find((b) => kind === "rule"
    ? String(b.node.attrs.id) === String(key)
    : b.node.attrs.name === String(key));
  if (!block) throw httpError(502, "block_not_found_in_file",
    { message: `${kind} ${key} not found inside ${entry.filename}` });
  return { entry, raw, blockXml: block.raw };
}
async function adoptItem(helpers, actor, kind, key) {
  const { entry, blockXml } = await extractInventoryBlock(kind, key);
  if (entry.source !== "custom")
    throw httpError(422, "stock_read_only",
      { message: `Stock ${kind} ${key} is read-only and cannot be edited or adopted. Copy it to a custom ${kind} instead.` });
  return createItem(helpers, actor, { kind, xml: blockXml, source: "adopted",
    sourceFile: entry.filename, sourceDir: entry.dir,
    metadata: { adoptedFrom: `${entry.dir}/${entry.filename}` } });
}
async function nextFreeRuleId(ctx) {
  for (let id = CUSTOM_RULE_ID_MIN; id <= CUSTOM_RULE_ID_MAX; id++)
    if (!ctx.existingRuleIds.has(String(id))) return id;
  throw httpError(409, "no_free_custom_rule_id");
}
async function copyItem(helpers, actor, kind, key) {
  const { entry, blockXml } = await extractInventoryBlock(kind, key);
  const ctx = await validationContext();
  let xml = blockXml, newKey;
  if (kind === "rule") {
    newKey = String(await nextFreeRuleId(ctx));
    xml = blockXml.replace(/<rule\s+([^>]*?)id="[^"]*"/, `<rule $1id="${newKey}"`);
    if (!xml.includes(`id="${newKey}"`))
      xml = blockXml.replace(/<rule\s+/, `<rule id="${newKey}" `);
  } else {
    newKey = `${key}-custom`;
    let n = 2;
    while (ctx.existingDecoderNames.has(newKey)) newKey = `${key}-custom${n++}`;
    xml = blockXml.replace(/<decoder\s+([^>]*?)name="[^"]*"/, `<decoder $1name="${newKey}"`);
    // A copied child decoder keeps its parent reference; a copied parent
    // becomes standalone (children still point at the stock parent).
  }
  const created = await createItem(helpers, actor, { kind, xml, source: "copy",
    metadata: { copiedFrom: `${entry.source} ${kind} ${key}`,
      originFile: `${entry.dir}/${entry.filename}` } });
  return { ...created, copiedFrom: key, newKey };
}

// ---------- import / export ----------
async function importContent(helpers, actor, { kind, format = "native", content, save = true }) {
  if (!String(content || "").trim()) throw httpError(400, "content_required");
  if (format === "yara" || format === "network-ids") {
    const f = FORMAT_SUPPORT.find((x) => x.format === format);
    throw httpError(422, "format_unavailable",
      { supported: false, format, routing: f.routing,
        message: `${f.label}: ${f.routing}` });
  }
  if (format === "sigma") {
    if (kind !== "rule") throw httpError(422, "sigma_rules_only");
    const ctx = await validationContext();
    const conv = convertSigma(content, { assignId: await nextFreeRuleId(ctx) });
    if (!save || !conv.supported) return { conversion: conv, imported: [] };
    const created = await createItem(helpers, actor,
      { kind: "rule", xml: conv.xml, format: "sigma",
        metadata: { convertedFrom: "sigma", sigmaTitle: conv.title } });
    return { conversion: conv, imported: [created.item] };
  }
  if (format !== "native") throw httpError(400, "unknown_format");
  if (!["rule", "decoder"].includes(kind)) throw httpError(400, "kind_must_be_rule_or_decoder");
  const { blocks, errors } = extractBlocks(content, kind);
  if (errors.length)
    throw httpError(422, "validation_failed",
      { validation: { valid: false, errors: errors.map((e) => ({ field: "xml", message: e.message })), warnings: [] } });
  if (!blocks.length)
    throw httpError(422, "validation_failed",
      { validation: { valid: false, errors: [{ field: "xml", message: `No <${kind}> elements found in the imported file` }], warnings: [] } });
  const imported = [], failed = [];
  for (const block of blocks) {
    try {
      const created = await createItem(helpers, actor,
        { kind, xml: block.raw, metadata: { imported: true } });
      imported.push(created.item);
    } catch (e) {
      failed.push({ key: kind === "rule" ? block.node.attrs.id : block.node.attrs.name,
        error: e.message, validation: e.validation || null });
    }
  }
  await auditContent(helpers, actor, `Import ${kind}s`, { kind, key: "import" },
    null, { imported: imported.map((i) => i.key), failed: failed.map((f) => f.key) },
    failed.length ? "Partial" : "Successful");
  return { imported, failed };
}

// ---------- deploy pipeline ----------
// validate -> stage (DB) -> deploy request (rule:approve) writes manager
// files -> pending-restart -> human restarts SIEM manager -> confirm
// verifies against loaded inventory -> deployed. A failed write or a
// failed verification is recorded with its reason, never hidden.
function managedFilename(item) {
  return item.kind === "rule"
    ? `soc_managed_rule_${item.key}.xml`
    : `soc_managed_decoder_${item.key.replace(/[^A-Za-z0-9_-]/g, "_")}.xml`;
}
function fileContentFor(item) {
  if (item.kind === "decoder") return `<!-- CyberTitan managed decoder ${item.key} v${item.version} -->\n${item.xml}\n`;
  let xml = item.xml;
  if (!item.enabled)
    xml = xml.replace(/<rule\s+([^>]*?)level="[^"]*"/, '<rule $1level="0"');
  return `<!-- CyberTitan managed rule ${item.key} v${item.version}${item.enabled ? "" : " (disabled: level 0)"} -->\n<group name="cybertitan_managed,">\n${xml}\n</group>\n`;
}
async function writeManagerFile(kind, filename, dir, content) {
  const res = await managerApi("PUT",
    `/${kind === "rule" ? "rules" : "decoders"}/files/${encodeURIComponent(filename)}?overwrite=true&relative_dirname=${encodeURIComponent(dir)}`,
    { body: content, raw: true });
  if (res.status !== 200)
    throw new Error(`manager rejected ${filename} (http ${res.status}): ${res.data?.message || res.text.slice(0, 200)}`);
  return res.data;
}
async function deleteManagerFile(kind, filename, dir) {
  const res = await managerApi("DELETE",
    `/${kind === "rule" ? "rules" : "decoders"}/files/${encodeURIComponent(filename)}?relative_dirname=${encodeURIComponent(dir)}`);
  if (res.status !== 200 && res.status !== 404)
    throw new Error(`manager could not delete ${filename} (http ${res.status}): ${res.data?.message || ""}`);
  return res.data;
}
// Rewrite an adopted item inside its original custom file, preserving
// every other block byte-for-byte.
async function deployAdopted(item) {
  const raw = await fetchFileRaw(item.kind, item.sourceFile, item.sourceDir);
  const { blocks } = extractBlocks(raw, item.kind);
  const block = blocks.find((b) => item.kind === "rule"
    ? String(b.node.attrs.id) === item.key : b.node.attrs.name === item.key);
  const pendingDelete = item.metadata?.pendingDelete;
  let next;
  if (!block) {
    if (pendingDelete) return { file: item.sourceFile, action: "already-absent" };
    next = `${raw.trimEnd()}\n${item.xml}\n`;
  } else if (pendingDelete || (item.kind === "decoder" && !item.enabled)) {
    next = raw.slice(0, block.node.start) + raw.slice(block.node.end);
  } else {
    let xml = item.xml;
    if (item.kind === "rule" && !item.enabled)
      xml = xml.replace(/<rule\s+([^>]*?)level="[^"]*"/, '<rule $1level="0"');
    next = raw.slice(0, block.node.start) + xml + raw.slice(block.node.end);
  }
  await writeManagerFile(item.kind, item.sourceFile, item.sourceDir, next);
  return { file: item.sourceFile, action: pendingDelete ? "block-removed" : "block-replaced" };
}
async function deployOne(item) {
  if (item.source === "adopted") return deployAdopted(item);
  const filename = managedFilename(item);
  const dir = item.kind === "rule" ? "etc/rules" : "etc/decoders";
  if (item.metadata?.pendingDelete || (item.kind === "decoder" && !item.enabled)) {
    await deleteManagerFile(item.kind, filename, dir);
    return { file: filename, action: "file-removed" };
  }
  await writeManagerFile(item.kind, filename, dir, fileContentFor(item));
  return { file: filename, action: "file-written" };
}

// Phase 3 discovery approval staging: same validation + staged-item
// pipeline as import/delete above, exported for soc/discovery.mjs.
export const stageContent = importContent;
export const removeContent = deleteItem;
export const getManagedItem = getManaged;

export async function requestDeploy(helpers, actor, { itemIds = null, note = "" } = {}) {
  await ensureRulesSchema();
  const all = await listManaged({ includeDeleted: true });
  let targets = all.filter((i) => !i.deletedAt
    && ["staged", "failed"].includes(i.deployState));
  if (Array.isArray(itemIds) && itemIds.length)
    targets = all.filter((i) => itemIds.includes(i.id) && !i.deletedAt);
  const deployId = randomUUID();
  if (!targets.length) {
    const empty = { id: deployId, state: "staged", items: [],
      reason: "No staged changes to deploy", restartRequired: false };
    await queryPostgres(
      `INSERT INTO soc_deploy_requests (id,state,items,reason,requested_by,approved_by,restart_required)
       VALUES ($1,'staged','[]'::jsonb,$2,$3,$3,false)`,
      [deployId, empty.reason, actor.email]);
    await auditContent(helpers, actor, "Deploy request (nothing staged)",
      { kind: "deploy", key: deployId }, null, empty);
    return empty;
  }
  // Validate everything before writing anything.
  const ctx = await validationContext();
  const failures = [];
  for (const item of targets) {
    if (item.metadata?.pendingDelete) continue;
    const v = validate(item.kind, item.xml, ctx, item);
    const errs = item.source === "adopted"
      ? v.errors.filter((e) => !/already exists/.test(e.message)
          && !/reserved custom range/.test(e.message))
      : v.errors;
    if (errs.length) failures.push({ key: item.key, errors: errs });
  }
  if (failures.length) {
    await queryPostgres(
      `INSERT INTO soc_deploy_requests (id,state,items,reason,requested_by,approved_by,detail)
       VALUES ($1,'failed',$2::jsonb,$3,$4,$4,$5::jsonb)`,
      [deployId, JSON.stringify(targets.map((t) => t.key)),
       "Validation failed — nothing was written to the manager",
       actor.email, JSON.stringify({ failures })]);
    await auditContent(helpers, actor, "Deploy request failed validation",
      { kind: "deploy", key: deployId }, null, { failures }, "Failed");
    throw httpError(422, "deploy_validation_failed", { failures, deployId });
  }
  const results = [];
  let state = "pending-restart", reason = null;
  for (const item of targets) {
    try {
      const r = await deployOne(item);
      results.push({ id: item.id, kind: item.kind, key: item.key,
        version: item.version, enabled: item.enabled,
        pendingDelete: !!item.metadata?.pendingDelete, ...r, ok: true });
      const isDelete = !!item.metadata?.pendingDelete;
      await queryPostgres(
        `UPDATE soc_content_items SET deploy_state=$2, deploy_error=NULL,
           deleted_at = CASE WHEN $3 THEN now() ELSE deleted_at END,
           metadata = metadata - 'pendingDelete', updated_at=now()
         WHERE id=$1`,
        [item.id, isDelete ? "deleted" : "pending-restart", isDelete]);
    } catch (e) {
      state = "failed"; reason = e.message;
      results.push({ id: item.id, kind: item.kind, key: item.key, ok: false, error: e.message });
      await queryPostgres(
        "UPDATE soc_content_items SET deploy_state='failed', deploy_error=$2, updated_at=now() WHERE id=$1",
        [item.id, e.message]);
    }
  }
  await queryPostgres(
    `INSERT INTO soc_deploy_requests (id,state,items,reason,requested_by,approved_by,restart_required,detail)
     VALUES ($1,$2,$3::jsonb,$4,$5,$5,true,$6::jsonb)`,
    [deployId, state, JSON.stringify(results), reason || note || null,
     actor.email, JSON.stringify({ note,
       analysisdStartedAtDeploy: analysisdStartedAt() })]);
  await auditContent(helpers, actor, "Deploy request", { kind: "deploy", key: deployId },
    { staged: targets.map((t) => `${t.kind}:${t.key}@v${t.version}`) },
    { state, results: results.map((r) => `${r.kind}:${r.key}:${r.ok ? r.action : "FAILED " + r.error}`) },
    state === "failed" ? "Failed" : "Successful");
  inventoryCache.at = 0;
  return { id: deployId, state, items: results, reason,
    restartRequired: true,
    message: state === "pending-restart"
      ? "Files written to the SIEM manager. Detection changes take effect only after a SIEM manager restart, which is a separate human-approved step and was NOT done here."
      : `Deploy partially failed: ${reason}` };
}

export async function confirmRestart(helpers, actor, deployId) {
  await ensureRulesSchema();
  const { rows } = await queryPostgres(
    "SELECT * FROM soc_deploy_requests WHERE id=$1", [deployId]);
  if (!rows.length) throw httpError(404, "deploy_not_found");
  const deploy = rows[0];
  if (deploy.state !== "pending-restart")
    throw httpError(409, "deploy_not_pending_restart",
      { message: `Deploy is in state "${deploy.state}", not pending-restart` });
  const inv = await getInventory({ force: true });
  const checks = [];
  let allOk = true;
  const startedNow = analysisdStartedAt();
  const startedAtDeploy = deploy.detail?.analysisdStartedAtDeploy || null;
  const restartEvidence = startedNow && startedAtDeploy
    ? Date.parse(startedNow) > Date.parse(startedAtDeploy)
    : null; // null = cannot read daemon start; inventory-only, labelled
  if (restartEvidence === false) allOk = false;
  checks.push({ kind: "manager", key: "restart", ok: restartEvidence !== false,
    detail: restartEvidence === true
      ? `SIEM analysis daemon restarted at ${startedNow}`
      : restartEvidence === false
        ? "SIEM analysis daemon has not restarted since the deploy files were written"
        : "Daemon start time unreadable — verification is inventory-only" });
  for (const entry of deploy.items || []) {
    if (!entry.ok) continue;
    const loaded = (entry.kind === "rule" ? inv.rules : inv.decoders)
      .find((x) => x.key === entry.key);
    let ok, detail;
    if (entry.pendingDelete || (entry.kind === "decoder" && !entry.enabled)) {
      ok = !loaded;
      detail = ok ? "absent from loaded inventory as expected"
                  : "still present in loaded inventory — restart may not have happened yet";
    } else if (!loaded) {
      ok = false; detail = "not present in loaded inventory — restart may not have happened yet";
    } else if (entry.kind === "rule" && !entry.enabled) {
      ok = loaded.level === 0;
      detail = ok ? "loaded at level 0 (disabled)" : `loaded at level ${loaded.level}, expected 0 (disabled)`;
    } else {
      ok = loaded.enabled;
      detail = ok ? "loaded and enabled" : "loaded but disabled in inventory";
    }
    if (!ok) allOk = false;
    checks.push({ kind: entry.kind, key: entry.key, ok, detail });
  }
  const state = allOk ? "deployed" : "pending-restart";
  await queryPostgres(
    `UPDATE soc_deploy_requests SET state=$2, reason=$3, updated_at=now(),
       detail = detail || $4::jsonb WHERE id=$1`,
    [deployId, state,
     allOk ? "Verified against loaded inventory after restart"
           : "Restart not verified yet — inventory does not reflect the deployed files",
     JSON.stringify({ confirmChecks: checks, confirmedBy: actor.email,
       confirmedAt: new Date().toISOString() })]);
  if (allOk)
    for (const entry of deploy.items || [])
      if (entry.ok && !entry.pendingDelete)
        await queryPostgres(
          "UPDATE soc_content_items SET deploy_state='deployed', updated_at=now() WHERE id=$1 AND deploy_state='pending-restart'",
          [entry.id]);
  await auditContent(helpers, actor, "Confirm SIEM restart for deploy",
    { kind: "deploy", key: deployId }, { state: "pending-restart" },
    { state, checks }, allOk ? "Successful" : "Not verified");
  return { id: deployId, state, checks,
    message: allOk ? "Deploy verified live in the loaded inventory."
      : "Not verified: the loaded inventory does not reflect these files yet. Restart the SIEM manager, then confirm again. State stays pending-restart." };
}

// ---------- test lab ----------
async function engineLogtest(event, logFormat, location) {
  const res = await managerApi("PUT", "/logtest",
    { body: { event, log_format: logFormat || "syslog",
              location: location || "master->/var/log/syslog" } });
  if (res.status !== 200)
    return { ok: false, error: `Engine logtest failed (http ${res.status}): ${res.data?.message || ""}` };
  const out = res.data?.data?.output || {};
  return { ok: true,
    rule: out.rule ? { id: String(out.rule.id), level: out.rule.level,
      description: sanitizeLabel(out.rule.description || ""),
      groups: out.rule.groups || [] } : null,
    decoder: out.decoder ? { name: out.decoder.name, parent: out.decoder.parent || null } : null,
    fields: out.data || {},
    note: "Engine logtest evaluates loaded content only; staged items are evaluated locally." };
}
async function testContent({ kind, xml, itemId, event, logFormat, location, runEngine = true }) {
  if (!String(event || "").trim()) throw httpError(400, "event_required");
  let contentXml = xml, item = null;
  if (itemId) {
    item = await getManaged(itemId);
    if (!item) throw httpError(404, "item_not_found");
    contentXml = item.xml; kind = item.kind;
  }
  const engine = runEngine ? await engineLogtest(event, logFormat, location) : null;
  let local = null;
  if (contentXml) {
    if (kind === "decoder") local = evaluateDecoderXml(contentXml, event);
    else {
      const fields = { ...(engine?.fields || {}),
        __decoder: engine?.decoder?.name || undefined };
      local = evaluateRuleXml(contentXml, event, fields);
    }
  }
  return { kind, item: item ? brief(item) : null, local, engine };
}

// ---------- decoder validation sweep (scheduled executor) ----------
export async function decoderValidationSweep() {
  await ensureRulesSchema();
  const [inv, managed] = await Promise.all([getInventory(), listManaged()]);
  const ctx = await validationContext();
  const errors = [];
  let checked = 0, valid = 0, parseTested = 0, parseMatched = 0;
  const checkOne = (name, xml, adopted, sampleLog) => {
    checked += 1;
    const v = validateDecoderXml(xml, { ...ctx, selfKey: name, adopted });
    const errs = adopted
      ? v.errors.filter((e) => !/already exists/.test(e.message)) : v.errors;
    if (errs.length) {
      if (errors.length < 20) errors.push({ decoder: name, errors: errs });
      return;
    }
    valid += 1;
    if (sampleLog) {
      parseTested += 1;
      if (evaluateDecoderXml(xml, sampleLog).matched) parseMatched += 1;
    }
  };
  for (const item of managed.filter((m) => m.kind === "decoder"))
    checkOne(item.key, item.xml, item.source === "adopted",
      item.metadata?.sampleLog || null);
  // Custom decoder files on the manager (not yet adopted) are swept too.
  const customFiles = [...new Map(inv.decoders
    .filter((d) => d.source === "custom")
    .map((d) => [`${d.dir}/${d.filename}`, d])).values()];
  const managedKeys = new Set(managed.filter((m) => m.kind === "decoder").map((m) => m.key));
  for (const f of customFiles) {
    try {
      const raw = await fetchFileRaw("decoder", f.filename, f.dir);
      for (const block of extractBlocks(raw, "decoder").blocks) {
        const name = block.node.attrs.name;
        if (managedKeys.has(name)) continue;
        checkOne(name, block.raw, true, null);
      }
    } catch (e) {
      if (errors.length < 20) errors.push({ file: f.filename, error: e.message });
    }
  }
  return {
    decodersChecked: checked, valid, invalid: checked - valid,
    parseTested, parseMatched,
    stockDecoders: inv.decoders.filter((d) => d.source === "stock").length,
    customDecodersLoaded: inv.decoders.filter((d) => d.source === "custom").length,
    managedDecoders: managed.filter((m) => m.kind === "decoder").length,
    errors,
    note: "Real sweep: every managed + custom decoder validated; sample-log parse tested where a sample is stored on the item.",
  };
}

// ---------- list / detail views ----------
async function listContent(kind, query) {
  const [inv, managed] = await Promise.all([getInventory(), listManaged()]);
  const loaded = kind === "rule" ? inv.rules : inv.decoders;
  const managedByKey = new Map(managed.filter((m) => m.kind === kind)
    .map((m) => [m.key, m]));
  let rows = loaded.map((entry) => {
    const m = managedByKey.get(entry.key);
    return { ...entry, filename: sanitizeLabel(entry.filename || ""),
      managed: !!m, itemId: m?.id || null,
      version: m?.version || null,
      deployState: m?.deployState || "deployed",
      editable: !!m || entry.source === "custom",
      readOnly: entry.source === "stock" && !m,
      stagedEnabled: m ? m.enabled : entry.enabled,
      details: undefined };
  });
  for (const m of managed.filter((x) => x.kind === kind)) {
    if (loaded.some((e) => e.key === m.key)) continue;
    rows.push({ kind, key: m.key, title: m.title,
      level: m.metadata?.level ?? null, status: m.enabled ? "enabled" : "disabled",
      enabled: m.enabled, stagedEnabled: m.enabled,
      groups: m.metadata?.groups || [], mitre: m.metadata?.mitre || [],
      filename: m.sourceFile, dir: m.sourceDir, source: m.source,
      category: m.category, managed: true, itemId: m.id,
      version: m.version, deployState: m.deployState,
      editable: true, readOnly: false });
  }
  const q = (query.get("q") || "").toLowerCase();
  const category = query.get("category") || "";
  const source = query.get("source") || "";
  const status = query.get("status") || "";
  const levelMin = query.get("levelMin");
  const facets = {
    categories: [...rows.reduce((acc, r) => {
        if (r.category) acc.set(r.category, (acc.get(r.category) || 0) + 1);
        return acc; }, new Map()).entries()]
      .sort((a, b) => b[1] - a[1]).slice(0, 60).map(([c]) => c).sort(),
    sources: [...new Set(rows.map((r) => r.source))].sort(),
    total: rows.length,
    stock: rows.filter((r) => r.source === "stock").length,
    custom: rows.filter((r) => r.source === "custom").length,
    managed: rows.filter((r) => r.managed).length,
    staged: rows.filter((r) => r.deployState === "staged").length,
    pendingRestart: rows.filter((r) => r.deployState === "pending-restart").length,
  };
  rows = rows.filter((r) =>
    (!q || `${r.key} ${r.title} ${(r.groups || []).join(" ")} ${r.filename || ""}`.toLowerCase().includes(q))
    && (!category || r.category === category)
    && (!source || r.source === source)
    && (!status || (status === "enabled" ? r.stagedEnabled : !r.stagedEnabled))
    && (levelMin === null || levelMin === "" || Number(r.level ?? -1) >= Number(levelMin)));
  rows.sort((a, b) => (b.managed - a.managed)
    || String(a.key).localeCompare(String(b.key), undefined, { numeric: true }));
  const total = rows.length;
  const pageSize = Math.min(200, Math.max(5, Number(query.get("pageSize")) || 25));
  const page = Math.max(0, Number(query.get("page")) || 0);
  let stats = null;
  if (query.get("stats")) {
    try { stats = await getContentStats(query.get("stats")); }
    catch (e) { stats = { error: e.message }; }
  }
  const pageRows = rows.slice(page * pageSize, page * pageSize + pageSize)
    .map((r) => ({ ...r,
      hits: stats && !stats.error
        ? (kind === "rule" ? stats.rules[r.key] : stats.decoders[r.key]) || { hits: 0, lastSeen: null }
        : null }));
  return { kind, rows: pageRows, total, page, pageSize,
    pages: Math.max(1, Math.ceil(total / pageSize)), facets,
    statsMeta: stats ? { days: stats.days, totalAlerts: stats.totalAlerts,
      generatedAt: stats.generatedAt, note: stats.note, error: stats.error || null } : null,
    inventoryFetchedAt: inv.fetchedAt };
}

async function itemDetail(id) {
  const item = await getManaged(id);
  if (!item) throw httpError(404, "item_not_found");
  const [inv, managed] = await Promise.all([getInventory(), listManaged()]);
  const deps = item.metadata?.dependencies || {};
  const dependents = managed.filter((m) => m.id !== id).filter((m) => {
    const d = m.metadata?.dependencies || {};
    return item.kind === "rule"
      ? [...(d.ifSid || []), ...(d.ifMatchedSid || [])].includes(item.key)
      : (d.decodedAs || []).includes(item.key) || d.parent === item.key;
  }).map((m) => ({ kind: m.kind, key: m.key, title: m.title, itemId: m.id }));
  const loaded = (item.kind === "rule" ? inv.rules : inv.decoders)
    .find((x) => x.key === item.key) || null;
  return { item, dependencies: deps, dependents, loaded };
}

// ---------- routes ----------
export async function handleRulesRoute(request, response, url, helpers) {
  if (!url.pathname.startsWith("/api/soc/rules")) return false;
  const { json, body, requirePermission } = helpers;
  const p = url.pathname;
  const method = request.method;
  try {
    await ensureRulesSchema();
    const need = (perm) => requirePermission(request, response, perm);

    if (p === "/api/soc/rules/formats" && method === "GET") {
      if (!need("rule:read")) return true;
      return json(response, 200, { formats: FORMAT_SUPPORT }), true;
    }
    if (p === "/api/soc/rules/list" && method === "GET") {
      if (!need("rule:read")) return true;
      const kind = url.searchParams.get("kind") === "decoder" ? "decoder" : "rule";
      return json(response, 200, await listContent(kind, url.searchParams)), true;
    }
    if (p === "/api/soc/rules/stats" && method === "GET") {
      if (!need("rule:read")) return true;
      return json(response, 200,
        await getContentStats(url.searchParams.get("days") || 7)), true;
    }
    if (p === "/api/soc/rules/validate" && method === "POST") {
      if (!need("rule:read")) return true;
      const input = await body(request);
      const kind = input.kind === "decoder" ? "decoder" : "rule";
      const self = input.itemId ? await getManaged(input.itemId) : null;
      const ctx = await validationContext(self);
      return json(response, 200,
        { validation: validate(kind, input.xml || "", ctx, self) }), true;
    }
    if (p === "/api/soc/rules/test" && method === "POST") {
      const actor = need("rule:read"); if (!actor) return true;
      const input = await body(request);
      const result = await testContent(input);
      await auditContent(helpers, actor, "Test detection content",
        { kind: result.kind, key: result.item?.key || "draft" }, null,
        { localMatched: result.local?.matched ?? null,
          engineRule: result.engine?.rule?.id || null });
      return json(response, 200, result), true;
    }
    if (p === "/api/soc/rules/items" && method === "POST") {
      const actor = need("rule:write"); if (!actor) return true;
      const input = await body(request);
      if (input.source === "stock")
        throw httpError(422, "stock_read_only",
          { message: "Stock content is read-only — copy it to a custom item instead" });
      const created = await createItem(helpers, actor, input);
      return json(response, 201, created), true;
    }
    if (p === "/api/soc/rules/adopt" && method === "POST") {
      const actor = need("rule:write"); if (!actor) return true;
      const input = await body(request);
      const created = await adoptItem(helpers, actor,
        input.kind === "decoder" ? "decoder" : "rule", input.key);
      return json(response, 201, created), true;
    }
    if (p === "/api/soc/rules/copy" && method === "POST") {
      const actor = need("rule:write"); if (!actor) return true;
      const input = await body(request);
      const created = await copyItem(helpers, actor,
        input.kind === "decoder" ? "decoder" : "rule", input.key);
      return json(response, 201, created), true;
    }
    if (p === "/api/soc/rules/import" && method === "POST") {
      const actor = need("rule:write"); if (!actor) return true;
      const input = await body(request);
      return json(response, 200, await importContent(helpers, actor, input)), true;
    }
    if (p === "/api/soc/rules/export" && method === "GET") {
      if (!need("rule:read")) return true;
      const kind = url.searchParams.get("kind") === "decoder" ? "decoder" : "rule";
      const ids = (url.searchParams.get("ids") || "").split(",").filter(Boolean);
      const managed = (await listManaged()).filter((m) => m.kind === kind
        && (!ids.length || ids.includes(m.id)));
      const xml = `<!-- CyberTitan managed ${kind}s export ${new Date().toISOString()} -->\n`
        + managed.map((m) => `<!-- ${kind} ${m.key} v${m.version} ${m.deployState} -->\n${m.xml}`).join("\n") + "\n";
      response.writeHead(200, { "content-type": "application/xml",
        "content-disposition": `attachment; filename="cybertitan-managed-${kind}s.xml"` });
      response.end(xml);
      return true;
    }
    if (p === "/api/soc/rules/bulk" && method === "POST") {
      const actor = need("rule:write"); if (!actor) return true;
      const input = await body(request);
      const ids = Array.isArray(input.ids) ? input.ids.slice(0, 100) : [];
      if (!ids.length) throw httpError(400, "ids_required");
      if (!["enable", "disable", "delete"].includes(input.action))
        throw httpError(400, "action_must_be_enable_disable_delete");
      const results = [];
      for (const id of ids) {
        try {
          const item = input.action === "delete"
            ? (await deleteItem(helpers, actor, id)).item
            : await setEnabled(helpers, actor, id, input.action === "enable");
          results.push({ id, key: item.key, ok: true, version: item.version });
        } catch (e) { results.push({ id, ok: false, error: e.message }); }
      }
      await auditContent(helpers, actor, `Bulk ${input.action}`,
        { kind: "bulk", key: input.action }, null, { results });
      return json(response, 200, { results,
        succeeded: results.filter((r) => r.ok).length,
        failed: results.filter((r) => !r.ok).length }), true;
    }
    if (p === "/api/soc/rules/deploy" && method === "GET") {
      if (!need("rule:read")) return true;
      const { rows } = await queryPostgres(
        "SELECT * FROM soc_deploy_requests ORDER BY created_at DESC LIMIT 25");
      const staged = (await listManaged())
        .filter((m) => ["staged", "failed"].includes(m.deployState));
      return json(response, 200, {
        deploys: rows.map((r) => ({ id: r.id, state: r.state, items: r.items,
          reason: r.reason, requestedBy: r.requested_by,
          restartRequired: r.restart_required, detail: r.detail,
          createdAt: r.created_at, updatedAt: r.updated_at })),
        staged: staged.map((m) => ({ id: m.id, kind: m.kind, key: m.key,
          title: m.title, version: m.version, enabled: m.enabled,
          deployState: m.deployState, deployError: m.deployError,
          pendingDelete: !!m.metadata?.pendingDelete })),
      }), true;
    }
    if (p === "/api/soc/rules/deploy" && method === "POST") {
      const actor = need("rule:approve"); if (!actor) return true;
      const input = await body(request);
      if (input.confirm !== true)
        throw httpError(400, "confirm_required",
          { message: "Deploy writes files to the SIEM manager and requires explicit confirmation (confirm: true). It does not restart the SIEM." });
      return json(response, 200, await requestDeploy(helpers, actor, input)), true;
    }
    const deployConfirm = /^\/api\/soc\/rules\/deploy\/([0-9a-f-]{36})\/confirm-restart$/.exec(p);
    if (deployConfirm && method === "POST") {
      const actor = need("rule:approve"); if (!actor) return true;
      const input = await body(request);
      if (input.confirm !== true) throw httpError(400, "confirm_required");
      return json(response, 200,
        await confirmRestart(helpers, actor, deployConfirm[1])), true;
    }
    if (p === "/api/soc/rules/audit" && method === "GET") {
      if (!need("rule:read")) return true;
      const { rows } = await queryPostgres(
        "SELECT * FROM soc_content_audit ORDER BY created_at DESC LIMIT 50");
      return json(response, 200, { audit: rows.map((r) => ({
        id: r.id, actor: r.actor, action: r.action, kind: r.kind,
        key: r.item_key, before: r.before, after: r.after,
        result: r.result, at: r.created_at })) }), true;
    }
    const itemMatch = /^\/api\/soc\/rules\/items\/([0-9a-f-]{36})(\/.*)?$/.exec(p);
    if (itemMatch) {
      const id = itemMatch[1], sub = itemMatch[2] || "";
      if (sub === "" && method === "GET") {
        if (!need("rule:read")) return true;
        return json(response, 200, await itemDetail(id)), true;
      }
      if (sub === "" && method === "PATCH") {
        const actor = need("rule:write"); if (!actor) return true;
        return json(response, 200,
          await updateItem(helpers, actor, id, await body(request))), true;
      }
      if (sub === "" && method === "DELETE") {
        const actor = need("rule:write"); if (!actor) return true;
        return json(response, 200, await deleteItem(helpers, actor, id)), true;
      }
      if ((sub === "/enable" || sub === "/disable") && method === "POST") {
        const actor = need("rule:write"); if (!actor) return true;
        const item = await setEnabled(helpers, actor, id, sub === "/enable");
        return json(response, 200, { item }), true;
      }
      if (sub === "/versions" && method === "GET") {
        if (!need("rule:read")) return true;
        const item = await getManaged(id);
        if (!item) throw httpError(404, "item_not_found");
        const { rows } = await queryPostgres(
          `SELECT version,xml,enabled,action,actor,note,created_at
           FROM soc_content_versions WHERE item_id=$1 ORDER BY version DESC`, [id]);
        return json(response, 200, { item: brief(item),
          versions: rows.map((r) => ({ version: r.version, xml: r.xml,
            enabled: r.enabled, action: r.action, actor: r.actor,
            note: r.note, at: r.created_at })) }), true;
      }
      if (sub === "/rollback" && method === "POST") {
        const actor = need("rule:approve"); if (!actor) return true;
        const input = await body(request);
        const item = await rollbackItem(helpers, actor, id, input.version);
        return json(response, 200, { item }), true;
      }
    }
    return json(response, 404, { error: "not_found" }), true;
  } catch (e) {
    const status = Number.isInteger(e.statusCode) ? e.statusCode : 500;
    if (status >= 500) console.error("rules route failed:", method, p, e.message);
    return json(response, status, { error: e.message,
      ...(e.validation ? { validation: e.validation } : {}),
      ...(e.message && e.statusCode ? { message: e.message } : {}),
      ...(e.failures ? { failures: e.failures, deployId: e.deployId } : {}),
      ...(e.supported !== undefined ? { supported: e.supported, routing: e.routing } : {}),
      ...(e.itemId ? { itemId: e.itemId } : {}) }), true;
  }
}
