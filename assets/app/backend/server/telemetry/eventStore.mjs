import { createHash } from "node:crypto";
import { postgresEnabled, queryPostgres } from "../postgres.mjs";

const MAX_BATCH = 1000;
const MAX_QUERY_PAGE = 200;
let initialized = false;
let initializing = null;

function safeTimestamp(value) {
  const parsed = new Date(value || 0);
  return Number.isFinite(parsed.getTime()) ? parsed.toISOString() : null;
}

function stableId(event) {
  if (event.id) return String(event.id);
  const identity = [event.source, event.time, event.eventType, event.title, event.endpoint, event.uid, event.flowId].join("|");
  return createHash("sha256").update(identity).digest("hex").slice(0, 40);
}

function normalizeEvent(event) {
  const occurredAt = safeTimestamp(event.time || event.occurredAt);
  if (!occurredAt) return null;
  const raw = event.raw && typeof event.raw === "object" ? event.raw : event;
  const text = [
    event.title,
    event.endpoint,
    event.source,
    event.eventType,
    event.ruleId,
    Array.isArray(event.ruleGroups) ? event.ruleGroups.join(" ") : event.ruleGroups,
    event.category,
    event.action,
    event.domain,
    event.srcIp,
    event.dstIp,
    event.protocol,
  ].filter(Boolean).join(" ");
  return {
    eventId: stableId(event), occurredAt, source: String(event.source || "Unknown"),
    severity: String(event.severity || "Info"), eventType: String(event.eventType || "event"),
    title: String(event.title || ""), endpoint: String(event.endpoint || ""), agentId: String(event.agentId || ""),
    srcIp: event.srcIp || null, dstIp: event.dstIp || null,
    srcPort: Number.isInteger(Number(event.srcPort)) ? Number(event.srcPort) : null,
    dstPort: Number.isInteger(Number(event.dstPort)) ? Number(event.dstPort) : null,
    protocol: String(event.protocol || ""), ruleId: String(event.ruleId || ""),
    flowId: String(event.flowId || ""), uid: String(event.uid || ""), domain: String(event.domain || ""),
    searchText: text, raw,
  };
}

export async function ensureTelemetryStore() {
  if (!postgresEnabled) return false;
  if (initialized) return true;
  if (!initializing) {
    initializing = queryPostgres(`
      CREATE TABLE IF NOT EXISTS telemetry_events (
        event_id text NOT NULL, occurred_at timestamptz NOT NULL, source text NOT NULL,
        severity text NOT NULL DEFAULT 'Info', event_type text NOT NULL DEFAULT 'event',
        title text NOT NULL DEFAULT '', endpoint text NOT NULL DEFAULT '', agent_id text NOT NULL DEFAULT '',
        src_ip inet, dst_ip inet, src_port integer, dst_port integer, protocol text NOT NULL DEFAULT '',
        rule_id text NOT NULL DEFAULT '', flow_id text NOT NULL DEFAULT '', uid text NOT NULL DEFAULT '',
        domain text NOT NULL DEFAULT '', search_text text NOT NULL DEFAULT '', raw jsonb NOT NULL DEFAULT '{}'::jsonb,
        ingested_at timestamptz NOT NULL DEFAULT now(), PRIMARY KEY (event_id, occurred_at)
      ) PARTITION BY RANGE (occurred_at);
      CREATE TABLE IF NOT EXISTS telemetry_events_default PARTITION OF telemetry_events DEFAULT;
      CREATE INDEX IF NOT EXISTS telemetry_events_time_idx ON telemetry_events (occurred_at DESC);
      CREATE INDEX IF NOT EXISTS telemetry_events_source_time_idx ON telemetry_events (source, occurred_at DESC);
      CREATE INDEX IF NOT EXISTS telemetry_events_severity_time_idx ON telemetry_events (severity, occurred_at DESC);
      CREATE INDEX IF NOT EXISTS telemetry_events_type_time_idx ON telemetry_events (event_type, occurred_at DESC);
      CREATE INDEX IF NOT EXISTS telemetry_events_agent_time_idx ON telemetry_events (agent_id, occurred_at DESC) WHERE agent_id <> '';
      CREATE INDEX IF NOT EXISTS telemetry_events_raw_gin_idx ON telemetry_events USING gin (raw);
    `).then(() => { initialized = true; return true; }).catch((error) => {
      console.error("Telemetry store initialization failed:", error.message);
      return false;
    }).finally(() => { initializing = null; });
  }
  return initializing;
}

export async function ingestTelemetryEvents(events = []) {
  if (!await ensureTelemetryStore()) return { stored: 0, enabled: false };
  const normalized = events.map(normalizeEvent).filter(Boolean).slice(0, MAX_BATCH);
  if (!normalized.length) return { stored: 0, enabled: true };
  const values = [];
  const rows = normalized.map((event, index) => {
    const base = index * 19;
    values.push(event.eventId, event.occurredAt, event.source, event.severity, event.eventType, event.title, event.endpoint, event.agentId, event.srcIp, event.dstIp, event.srcPort, event.dstPort, event.protocol, event.ruleId, event.flowId, event.uid, event.domain, event.searchText, JSON.stringify(event.raw));
    return `($${base + 1}, $${base + 2}::timestamptz, $${base + 3}, $${base + 4}, $${base + 5}, $${base + 6}, $${base + 7}, $${base + 8}, $${base + 9}::inet, $${base + 10}::inet, $${base + 11}, $${base + 12}, $${base + 13}, $${base + 14}, $${base + 15}, $${base + 16}, $${base + 17}, $${base + 18}, $${base + 19}::jsonb)`;
  });
  const result = await queryPostgres(`
    INSERT INTO telemetry_events
      (event_id, occurred_at, source, severity, event_type, title, endpoint, agent_id, src_ip, dst_ip, src_port, dst_port, protocol, rule_id, flow_id, uid, domain, search_text, raw)
    VALUES ${rows.join(",")}
    ON CONFLICT (event_id, occurred_at) DO NOTHING
  `, values);
  return { stored: result?.rowCount || 0, received: normalized.length, enabled: true };
}

export async function queryTelemetryEvents({ from, to, page = 0, pageSize = 100, query = "", source = "All", severity = "All", eventType = "All" } = {}) {
  if (!await ensureTelemetryStore()) return null;
  const safePageSize = Math.min(MAX_QUERY_PAGE, Math.max(1, Number(pageSize) || 100));
  const safePage = Math.max(0, Number(page) || 0);
  const values = [];
  const where = [];
  const add = (value) => { values.push(value); return `$${values.length}`; };
  if (from) where.push(`occurred_at >= ${add(from)}::timestamptz`);
  if (to) where.push(`occurred_at <= ${add(to)}::timestamptz`);
  if (source && source !== "All") where.push(`lower(source) = lower(${add(source)})`);
  if (severity && severity !== "All") where.push(`lower(severity) = lower(${add(severity)})`);
  if (eventType && eventType !== "All") where.push(`lower(event_type) = lower(${add(eventType)})`);
  if (query?.trim()) where.push(`search_text ILIKE ${add(`%${query.trim().slice(0, 120)}%`)}`);
  const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
  const count = await queryPostgres(`SELECT count(*)::int AS total FROM telemetry_events ${clause}`, values);
  const items = await queryPostgres(`SELECT event_id AS id, occurred_at AS time, source, severity, event_type AS "eventType", title, endpoint, agent_id AS "agentId", host(src_ip) AS "srcIp", host(dst_ip) AS "dstIp", src_port AS "srcPort", dst_port AS "dstPort", protocol, rule_id AS "ruleId", flow_id AS "flowId", uid, domain, raw FROM telemetry_events ${clause} ORDER BY occurred_at DESC LIMIT ${safePageSize} OFFSET ${safePage * safePageSize}`, values);
  return { items: items?.rows || [], total: count?.rows?.[0]?.total || 0, page: safePage, pageSize: safePageSize, configured: true };
}
