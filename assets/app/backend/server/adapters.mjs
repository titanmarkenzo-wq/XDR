
// Load the legacy project .env before this module reads connector settings.
// This keeps direct `node server/index.mjs` starts compatible with the old
// dashboard deployment, where Node was not always started with --env-file.
import "dotenv/config";
import fs from "node:fs/promises";
import { randomUUID } from "node:crypto";
import https from "node:https";
import http from "node:http";
import grpc from "@grpc/grpc-js";
import protoLoader from "@grpc/proto-loader";
import fsSync from "node:fs";
import { gunzip } from "node:zlib";
import { promisify } from "node:util";
import path from "node:path";
import { Client as SSHClient } from "ssh2";
import fsSync2 from "node:fs";

const gunzipAsync = promisify(gunzip);
const MAX_DASHBOARD_SAMPLE_SIZE = 10000;
const INDEXER_RESULT_BATCH_SIZE = 10000;

// Keep connector destinations in one place. Older .env files contain full
// provider URLs, so XDR_VM_IP deliberately overrides only their host while
// preserving each connector's scheme, port, and path.
const vmIp = process.env.XDR_VM_IP?.trim();
const endpointNames = [
  "WAZUH",
  "VELOCIRAPTOR",
  "IRIS",
  "SHUFFLE",
  "ZEEK",
  "SURICATA",
  // "MISP", // Deferred to the next release.
];
function applyVmIp(value) {
  if (!vmIp || !value?.trim()) return value;
  try {
    const url = new URL(value.trim());
    url.hostname = vmIp;
    return url.toString().replace(/\/$/, value.trim().endsWith("/") ? "/" : "");
  } catch {
    return value;
  }
}
for (const name of endpointNames) {
  const key = `${name}_API_URL`;
  if (process.env[key]) process.env[key] = applyVmIp(process.env[key]);
}
if (process.env.WAZUH_INDEXER_URL) {
  process.env.WAZUH_INDEXER_URL = applyVmIp(process.env.WAZUH_INDEXER_URL);
}
if (vmIp) process.env.WAZUH_MANAGER_IP = vmIp;

const timeoutMs = Number(process.env.CONNECTOR_TIMEOUT_MS || 8000);
const connectorTls = {
  // The original dashboard did not define CONNECTOR_TLS_REJECT_UNAUTHORIZED
  // and used private/self-signed HTTPS services. Preserve that behavior for
  // legacy .env files; newer deployments can explicitly set it to true.
  rejectUnauthorized:
    process.env.CONNECTOR_TLS_REJECT_UNAUTHORIZED === undefined
      ? false
      : process.env.CONNECTOR_TLS_REJECT_UNAUTHORIZED !== "false",
  ...(process.env.CONNECTOR_CA_FILE?.trim()
    ? { ca: fsSync.readFileSync(process.env.CONNECTOR_CA_FILE.trim()) }
    : {}),
};

let wazuhToken = null;
let wazuhTokenExpiry = 0;
let wazuhTokenInFlight = null;
let veloStub = null;

// ── SWR + single-flight cache (2026-12-22 smooth patch) ─────────────────────
// Fresh: serve. Stale: serve immediately, refresh once in background.
// Miss: await loader (concurrent callers share one flight). Loader failure
// with a stale entry serves stale + error field instead of throwing/500.
const swrStore = new Map(); // key -> { at, ttl, data, flight }
// Last-good persistence (2026-12-29 permanent fix): breakdown/timeline
// payloads survive xdr-api restart/reboot on disk, so first login after
// boot serves last-good instantly (stale-labelled) while refresh runs.
const LASTGOOD_DIR = "/var/lib/xdr/lastgood";
const lastGoodKey = (key) => /^(breakdown|timeline):/.test(key);
function lastGoodLoad(key) {
  if (!lastGoodKey(key)) return undefined;
  try {
    const raw = fsSync.readFileSync(`${LASTGOOD_DIR}/${key.replace(/[^a-z0-9]+/gi, "_")}.json`, "utf8");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : undefined;
  } catch { return undefined; }
}
function lastGoodSave(key, data) {
  if (!lastGoodKey(key) || !data || typeof data !== "object" || data.error) return;
  try {
    fsSync.mkdirSync(LASTGOOD_DIR, { recursive: true });
    const file = `${LASTGOOD_DIR}/${key.replace(/[^a-z0-9]+/gi, "_")}.json`;
    fsSync.writeFileSync(`${file}.tmp`, JSON.stringify(data));
    fsSync.renameSync(`${file}.tmp`, file);
  } catch { /* persistence is best-effort */ }
}
function bucketRangeKey(range = {}) {
  const b = (v) => {
    const t = Date.parse(v || "");
    return Number.isFinite(t) ? Math.floor(t / 60000) : v || "";
  };
  return `${b(range.from)}|${b(range.to)}`;
}
function swr(key, ttlMs, loader, { force = false } = {}) {
  const now = Date.now();
  let entry = swrStore.get(key);
  const serve = (e) => (e.lastError && e.data && typeof e.data === "object" && !Array.isArray(e.data)
    ? { ...e.data, error: e.lastError, stale: true } : e.data);
  if (entry && !force && now - entry.at < entry.ttl) return Promise.resolve(serve(entry));
  if (!entry) {
    const seeded = lastGoodLoad(key);
    entry = { at: 0, ttl: ttlMs, data: seeded, flight: null,
      lastError: seeded !== undefined ? "SIEM index is warming up, showing last good data" : null };
    swrStore.set(key, entry);
    if (swrStore.size > 300) {
      for (const k of swrStore.keys()) { if (k !== key) { swrStore.delete(k); break; } }
    }
  }
  if (!entry.flight) {
    entry.flight = (async () => {
      try {
        const data = await loader();
        if (data && typeof data === "object" && data.error && entry.data !== undefined && !Array.isArray(entry.data)) {
          // Upstream error but we hold a previous good payload: keep serving
          // it (marked stale) and retry soon instead of replacing with error.
          entry.at = Date.now() - entry.ttl + 5000;
          entry.lastError = data.error;
          return { ...entry.data, error: data.error, stale: true };
        }
        entry.data = data;
        entry.lastError = null;
        entry.at = Date.now();
        lastGoodSave(key, data);
        entry.ttl = data && typeof data === "object" && data.error ? Math.min(ttlMs, 5000) : ttlMs;
        return data;
      } catch (error) {
        if (entry.data !== undefined) {
          entry.at = Date.now() - entry.ttl + 5000;
          entry.lastError = error?.message || String(error);
          return Array.isArray(entry.data)
            ? entry.data
            : { ...entry.data, error: error?.message || String(error), stale: true };
        }
        throw error;
      } finally {
        entry.flight = null;
      }
    })();
    entry.flight.catch(() => {});
  }
  if (entry.data !== undefined && !force) return Promise.resolve(serve(entry));
  return entry.flight;
}

function configured(name) {
  return Boolean(process.env[`${name.toUpperCase()}_API_URL`]);
}
function localConfigured(name) {
  if (name === "zeek") return Boolean(process.env.ZEEK_LOG_DIR);
  if (name === "suricata") return Boolean(process.env.SURICATA_EVE_PATH);
  return false;
}
function baseUrl(name) {
  return process.env[`${name.toUpperCase()}_API_URL`]?.replace(/\/$/, "");
}
function token(name) {
  // if (name === "misp") return process.env.MISP_API_KEY || process.env.MISP_API_TOKEN; // Deferred to the next release.
  return process.env[`${name.toUpperCase()}_API_TOKEN`];
}
function withTimeRange(route, range = {}) {
  if (!range.from && !range.to) return route;
  const separator = route.includes("?") ? "&" : "?";
  const params = new URLSearchParams();
  if (range.from) params.set("from", range.from);
  if (range.to) params.set("to", range.to);
  return `${route}${separator}${params}`;
}

function withLimit(route, limit, offset) {
  const params = new URLSearchParams();
  if (Number.isFinite(limit))
    params.set("limit", String(Math.max(1, Math.min(MAX_DASHBOARD_SAMPLE_SIZE, Math.floor(limit)))));
  if (Number.isFinite(offset))
    params.set("offset", String(Math.max(0, Math.floor(offset))));
  if (!params.size) return route;
  const separator = route.includes("?") ? "&" : "?";
  return `${route}${separator}${params.toString()}`;
}

const localTelemetryMaxBytes = Number(process.env.LOCAL_TELEMETRY_MAX_BYTES || 50 * 1024 * 1024);
const localTelemetryCache = new Map();
let indexerInventoryCache = { at: 0, items: [] };

const localTelemetryCacheTtlMs = Number(
  process.env.LOCAL_TELEMETRY_CACHE_TTL_MS || 60000,
);

function cachedLocalTelemetry(key, loader) {
  const hit = localTelemetryCache.get(key);
  if (hit && Date.now() - hit.at < localTelemetryCacheTtlMs) return hit.items;
  if (hit) {
    // Stale-serve: never block a request on a multi-MB log re-parse.
    if (!hit.refreshing) {
      hit.refreshing = true;
      setImmediate(async () => {
        try { hit.items = await loader(); hit.at = Date.now(); }
        catch { /* keep stale */ } finally { hit.refreshing = false; }
      });
    }
    return hit.items;
  }
  const entry = { at: 0, items: [], refreshing: true };
  localTelemetryCache.set(key, entry);
  return (async () => {
    try { entry.items = await loader(); entry.at = Date.now(); }
    catch { /* empty until next refresh */ } finally { entry.refreshing = false; }
    return entry.items;
  })();
}
const yieldLoop = () => new Promise((resolve) => setImmediate(resolve));
async function readBoundedTextAsync(filePath) {
  try {
    const stats = await fs.stat(filePath);
    if (!stats.isFile()) return "";
    if (stats.size <= localTelemetryMaxBytes) return await fs.readFile(filePath, "utf8");
    const headBytes = Math.min(8192, localTelemetryMaxBytes);
    const tailBytes = Math.max(0, localTelemetryMaxBytes - headBytes);
    const handle = await fs.open(filePath, "r");
    try {
      const head = Buffer.alloc(headBytes);
      const tail = Buffer.alloc(tailBytes);
      await handle.read(head, 0, headBytes, 0);
      await handle.read(tail, 0, tailBytes, Math.max(0, stats.size - tailBytes));
      return `${head.toString("utf8")}\n${tail.toString("utf8")}`;
    } finally { await handle.close(); }
  } catch { return ""; }
}

function readBoundedText(filePath) {
  try {
    const stats = fsSync.statSync(filePath);
    if (!stats.isFile()) return "";
    if (stats.size <= localTelemetryMaxBytes) return fsSync.readFileSync(filePath, "utf8");
    const headBytes = Math.min(8192, localTelemetryMaxBytes);
    const tailBytes = Math.max(0, localTelemetryMaxBytes - headBytes);
    const fd = fsSync.openSync(filePath, "r");
    try {
      const head = Buffer.alloc(headBytes);
      const tail = Buffer.alloc(tailBytes);
      fsSync.readSync(fd, head, 0, headBytes, 0);
      fsSync.readSync(fd, tail, 0, tailBytes, Math.max(0, stats.size - tailBytes));
      return `${head.toString("utf8")}\n${tail.toString("utf8")}`;
    } finally {
      fsSync.closeSync(fd);
    }
  } catch {
    return "";
  }
}

async function parseZeekArchive(filePath, eventType) {
  try {
    const text = (await gunzipAsync(await fs.readFile(filePath))).toString("utf8");
    return parseZeekText(text, eventType);
  } catch {
    return [];
  }
}

async function parseZeekText(text, eventType) {
  if (!text) return [];
  const lines = text.split(/\r?\n/);
  const fields = lines.find((line) => line.startsWith("#fields"))?.split("\t").slice(1) || [];
  if (!fields.length) return [];
  const items = [];
  for (let i = 0; i < lines.length; i += 1000) {
    for (const line of lines.slice(i, i + 1000)) {
      if (!line || line.startsWith("#")) continue;
      const values = line.split("\t");
      const item = Object.fromEntries(
        fields.map((field, index) => [field, values[index] === "-" ? "" : values[index] || ""]),
      );
      items.push({ ...item, event_type: eventType, source: "Zeek", raw: { ...item, event_type: eventType, source: "Zeek" } });
    }
    await yieldLoop();
  }
  return items;
}

async function localZeekEvents() {
  const directory = process.env.ZEEK_LOG_DIR || "/opt/zeek/logs/current";
  const configuredNames = process.env.ZEEK_LOG_FILES || "all";
  let names;
  if (configuredNames.trim().toLowerCase() === "all") {
    try { names = (await fs.readdir(directory)).filter((name) => name.endsWith(".log")).map((name) => name.slice(0, -4)); }
    catch { names = []; }
  } else {
    names = configuredNames.split(",").map((name) => name.trim()).filter(Boolean);
  }
  return cachedLocalTelemetry(`zeek:${directory}:${names.join(",")}`, async () => {
    const current = [];
    for (const name of names) {
      current.push(...await parseZeekText(await readBoundedTextAsync(path.join(directory, `${name}.log`)), name));
      await yieldLoop();
    }
    const archived = [];
    try {
      const parent = path.dirname(directory);
      const days = [new Date(Date.now() - 86400000).toISOString().slice(0, 10), new Date().toISOString().slice(0, 10)];
      for (const day of days) {
        const dayDir = path.join(parent, day);
        let files = [];
        try { files = (await fs.readdir(dayDir)).filter((f) => f.endsWith(".log.gz")).sort(); } catch { continue; }
        for (const name of names) {
          for (const f of files) {
            if (f.startsWith(`${name}.`)) { archived.push(...await parseZeekArchive(path.join(dayDir, f), name)); await yieldLoop(); }
          }
        }
      }
    } catch { /* archives are optional */ }
    return [...archived, ...current];
  });
}

async function localSuricataEvents() {
  const filePath = process.env.SURICATA_EVE_PATH || "/var/log/suricata/eve.json";
  return cachedLocalTelemetry(`suricata:${filePath}`, async () => {
    const text = await readBoundedTextAsync(filePath);
    if (!text) return [];
    const lines = text.split(/\r?\n/).filter(Boolean);
    const items = [];
    for (let i = 0; i < lines.length; i += 1000) {
      for (const line of lines.slice(i, i + 1000)) {
        try {
          const item = JSON.parse(line);
          items.push({ ...item, source: "Suricata", raw: item });
        } catch { /* skip malformed line */ }
      }
      await yieldLoop(); // keep health/API responsive during a 50MB tail parse
    }
    return items;
  });
}
export async function warmLocalTelemetry() {
  // Sequential on purpose: parsing both local telemetry sources at once can
  // saturate the API event loop and delay authentication.
  if (localConfigured("zeek")) await localZeekEvents().catch(() => []);
  await yieldLoop();
  if (localConfigured("suricata")) await localSuricataEvents().catch(() => []);
}

function inRange(time, range = {}) {
  const timestamp = Date.parse(String(time || ""));
  if (!Number.isFinite(timestamp)) return true;
  if (range.from && timestamp < Date.parse(range.from)) return false;
  if (range.to && timestamp > Date.parse(range.to)) return false;
  return true;
}

function dedupeNetworkEvents(events, limit = MAX_DASHBOARD_SAMPLE_SIZE) {
  const seen = new Set();
  const output = [];
  for (const event of events) {
    const key = [event.source, event.uid, event.flowId, event.time, event.srcIp, event.srcPort, event.dstIp, event.dstPort, event.eventType, event.signature].join("|");
    if (seen.has(key)) continue;
    seen.add(key);
    output.push(event);
    if (output.length >= limit) break;
  }
  return output;
}

// Prepared local network events, keyed by the exact raw array returned from
// the telemetry cache. Timeline, breakdown, payload, and Network requests use
// different limits/ranges; without this cache each one re-normalized, sorted,
// and deduped the full local telemetry set (up to the 50MB bounded parse),
// which could monopolize the event loop during warm cycles. Preparation is
// chunked with yields so authentication remains responsive while it runs.
const preparedLocalNetworkEvents = new WeakMap();
function preparedLocalEvents(rawEvents, kind, normalize) {
  if (!Array.isArray(rawEvents) || !rawEvents.length) return Promise.resolve([]);
  let byKind = preparedLocalNetworkEvents.get(rawEvents);
  if (!byKind) {
    byKind = new Map();
    preparedLocalNetworkEvents.set(rawEvents, byKind);
  }
  if (!byKind.has(kind)) {
    byKind.set(kind, (async () => {
      const normalized = [];
      for (let i = 0; i < rawEvents.length; i += 1000) {
        for (const item of rawEvents.slice(i, i + 1000)) normalized.push(normalize(item));
        await yieldLoop();
      }
      normalized.sort((a, b) => String(b.time || "").localeCompare(String(a.time || "")));
      await yieldLoop();
      const seen = new Set();
      const deduped = [];
      for (let i = 0; i < normalized.length; i += 1000) {
        for (const event of normalized.slice(i, i + 1000)) {
          const key = [event.source, event.uid, event.flowId, event.time, event.srcIp, event.srcPort, event.dstIp, event.dstPort, event.eventType, event.signature].join("|");
          if (seen.has(key)) continue;
          seen.add(key);
          deduped.push(event);
        }
        await yieldLoop();
      }
      return deduped;
    })());
  }
  return byKind.get(kind);
}

async function filterNetworkEventsChunked(events, predicate) {
  const output = [];
  for (let i = 0; i < events.length; i += 1000) {
    for (const event of events.slice(i, i + 1000)) {
      if (predicate(event)) output.push(event);
    }
    await yieldLoop();
  }
  return output;
}

function queryVQL(stub, request) {
  return new Promise((resolve) => {
    const results = [];
    const call = stub.Query(request);

    call.on("data", (response) => {
      try {
        const rows = JSON.parse(response.Response || "[]");
        results.push(...rows);
      } catch (err) {
        console.log("VQL parse error:", err.message);
      }
    });

    call.on("end", () => resolve(results));
    call.on("error", (err) => {
      console.log("VQL query error:", err.message);
      resolve([]);
    });
  });
}

async function getJson(name, route, options = {}) {
  if (!configured(name))
    return {
      configured: false,
      items: [],
      message: `${name} connector is not configured.`,
    };

  let authHeaders = { accept: "application/json", ...options.headers };

  if (name === "wazuh") {
    try {
      const tok = await getWazuhToken();
      authHeaders = { ...authHeaders, authorization: `Bearer ${tok}` };
    } catch (error) {
      return { configured: true, items: [], error: error.message };
    }
  } else {
    const tok = token(name);
    if (tok)
      authHeaders = {
        ...authHeaders,
        authorization: `Bearer ${tok}`,
        "x-api-key": tok,
      };
  }

  return new Promise((resolve) => {
    const fullUrl = new URL(`${baseUrl(name)}${route}`);
    const isHttps = fullUrl.protocol === "https:";
    const transport = isHttps ? https : http;

    const reqOptions = {
      hostname: fullUrl.hostname,
      port: fullUrl.port || (isHttps ? 443 : 80),
      path: fullUrl.pathname + fullUrl.search,
      method: "GET",
      headers: authHeaders,
      ...connectorTls,
      timeout: Number(options.timeoutMs) || timeoutMs,
    };

    const req = transport.request(reqOptions, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        try {
          const payload = data ? JSON.parse(data) : {};
          if (res.statusCode >= 400) {
            resolve({
              configured: true,
              items: [],
              error: `${name} returned ${res.statusCode}`,
            });
          } else {
            resolve({ configured: true, payload });
          }
        } catch {
          resolve({
            configured: true,
            items: [],
            error: "Invalid JSON response",
          });
        }
      });
    });

    req.on("error", (err) => {
      resolve({ configured: true, items: [], error: err.message });
    });

    req.on("timeout", () => {
      req.destroy();
      resolve({
        configured: true,
        items: [],
        error: `${name} request timed out.`,
      });
    });

    req.end();
  });
}

async function authHeadersFor(name) {
  if (name === "wazuh")
    return { authorization: `Bearer ${await getWazuhToken()}` };
  const tok = token(name);
  // if (name === "misp") return tok ? { authorization: tok } : {}; // Deferred to the next release.
  return tok ? { authorization: `Bearer ${tok}`, "x-api-key": tok } : {};
}

async function postJson(name, route, payload, method = "POST") {
  if (!configured(name))
    return { configured: false, error: `${name} connector is not configured.` };
  let auth;
  try {
    auth = await authHeadersFor(name);
  } catch (e) {
    return { configured: true, error: e.message };
  }
  const bodyStr = JSON.stringify(payload ?? {});

  return new Promise((resolve) => {
    const url = new URL(`${baseUrl(name)}${route}`);
    const isHttps = url.protocol === "https:";
    const req = (isHttps ? https : http).request(
      {
        hostname: url.hostname,
        port: url.port || (isHttps ? 443 : 80),
        path: url.pathname + url.search,
          method,
        headers: {
          accept: "application/json",
          "content-type": "application/json",
          "content-length": Buffer.byteLength(bodyStr),
          ...auth,
        },
        ...connectorTls,
        timeout: timeoutMs,
      },
      (res) => {
        let data = "";
        res.on("data", (c) => (data += c));
        res.on("end", () => {
          let result = {};
          try {
            result = data ? JSON.parse(data) : {};
          } catch {
            result = { raw: data };
          }
          if (res.statusCode >= 400)
            resolve({
              configured: true,
              error: `${name} returned ${res.statusCode}: ${JSON.stringify(result).slice(0, 300)}`,
            });
          else resolve({ configured: true, result });
        });
      },
    );
    req.on("error", (err) => resolve({ configured: true, error: err.message }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ configured: true, error: `${name} request timed out.` });
    });
    req.write(bodyStr);
    req.end();
  });
}
async function provisionAccount(name, routeEnv, account) {
  const route = process.env[routeEnv];
  if (!configured(name))
    return {
      provider: name,
      status: "not_configured",
      message: `${name} connector is not configured.`,
    };
  if (!route)
    return {
      provider: name,
      status: "unsupported",
      message: `No account-provisioning route configured for ${name}.`,
    };
  const result = await postJson(name, route, account);
  return result.error
    ? { provider: name, status: "failed", message: result.error }
    : { provider: name, status: "created", result: result.result };
}
function array(payload, keys = []) {
  if (Array.isArray(payload)) return payload;
  for (const key of keys) {
    if (Array.isArray(payload?.[key])) return payload[key];
    if (payload?.[key] && typeof payload[key] === "object") {
      const nested = array(payload[key], keys.filter((item) => item !== key));
      if (nested.length) return nested;
    }
  }
  return [];
}

async function deleteProvisionedAccount(name, account) {
  const routeEnv = `${name.toUpperCase()}_USER_DELETE_PATH`;
  const route = process.env[routeEnv];
  if (!configured(name))
    return { provider: name, status: "not_configured", message: `${name} connector is not configured.` };
  if (!route)
    return { provider: name, status: "unsupported", message: `No account-deletion route configured for ${name}.` };
  const resolvedRoute = route
    .replaceAll("{email}", encodeURIComponent(account.email))
    .replaceAll("{username}", encodeURIComponent(account.email));
  const method = process.env[`${name.toUpperCase()}_USER_DELETE_METHOD`] || "DELETE";
  const result = await postJson(name, resolvedRoute, { email: account.email, username: account.email }, method);
  return result.error
    ? { provider: name, status: "failed", message: result.error }
    : { provider: name, status: "deleted", result: result.result };
}
function value(item, keys, fallback = "") {
  for (const key of keys) {
    // Zeek rows are flat objects with literal dotted keys ("id.orig_h").
    // Try the literal key first; fall back to the nested dotted path.
    if (item && typeof item === "object" && key in item) {
      const literal = item[key];
      if (literal !== undefined && literal !== null) return literal;
    }
    const result = key
      .split(".")
      .reduce((current, part) => current?.[part], item);
    if (result !== undefined && result !== null) return result;
  }
  return fallback;
}

function displayText(input, fallback = "") {
  if (typeof input === "string") return input;
  if (typeof input === "number" || typeof input === "boolean") {
    return String(input);
  }
  if (Array.isArray(input)) {
    return input.map((item) => displayText(item)).filter(Boolean).join(", ");
  }
  if (input && typeof input === "object") {
    return Object.entries(input)
      .map(([key, item]) => {
        const text = displayText(item);
        return text ? `${key}: ${text}` : "";
      })
      .filter(Boolean)
      .join(" · ");
  }
  return fallback;
}

function normalizeAlert(item, source) {
  const level = Number(
    value(item, ["rule.level", "severity", "level", "data.severity"], 0),
  );
  const severity =
    level >= 12
      ? "Critical"
      : level >= 8
        ? "High"
        : level >= 4
          ? "Medium"
          : "Low";
  // Display-layer titles for the locally authored network rules
  // (101000-101003): indexed history keeps its original wording;
  // the UI shows the generic platform wording. Data is not rewritten.
  const LOCAL_RULE_TITLES = {
    "101000": "Network monitor event",
    "101001": "Network monitor: DNS response NXDOMAIN",
    "101002": "Network monitor notice: scan activity detected",
    "101003": "Network monitor: invalid TLS server certificate observed",
  };
  return {
    id: String(
      value(item, ["_id", "id", "alert_id", "timestamp"], randomUUID()),
    ),
    severity,
    title:
      LOCAL_RULE_TITLES[String(value(item, ["rule.id", "rule_id"], ""))] ??
      String(
        value(
          item,
          ["rule.description", "title", "description", "event_type"],
          "Untitled alert",
        ),
      ),
    source,
    endpoint: String(
      value(
        item,
        ["agent.name", "endpoint", "agent_id", "host", "src_ip"],
        "Unknown",
      ),
    ),
    time: String(
      value(item, ["timestamp", "@timestamp", "time", "created_at"], ""),
    ),
    status: String(value(item, ["status", "state"], "Open")),
    ruleId: String(value(item, ["rule.id", "rule_id", "id"], "")),
    ruleGroups: (value(item, ["rule.groups", "rule_group"], []) || []).map(
      (g) => (String(g).toLowerCase() === "zeek" ? "network_monitor" : g),
    ),
    agentId: String(value(item, ["agent.id", "agent_id"], "")),
    agentIp: String(value(item, ["agent.ip", "agent_ip"], "")),
    srcIp: String(value(item, ["data.srcip", "data.src_ip", "srcip", "src_ip"], "")),
    dstIp: String(value(item, ["data.dstip", "data.dst_ip", "dstip", "dest_ip"], "")),
    srcPort: value(item, ["data.srcport", "data.src_port", "srcport", "src_port"], ""),
    dstPort: value(item, ["data.dstport", "data.dst_port", "dstport", "dest_port"], ""),
    protocol: String(value(item, ["data.protocol", "protocol", "proto"], "")),
    action: String(value(item, ["data.action", "action"], "")),
    user: String(value(item, ["data.srcuser", "data.user", "srcuser", "user"], "")),
    url: String(value(item, ["data.url", "url"], "")),
    location: String(value(item, ["location", "agent.location"], "")),
    decoder: String(value(item, ["decoder.name", "decoder"], "")),
    mitre: value(item, ["rule.mitre", "rule.mitre.id", "mitre"], []),
    raw: item,
  };
}

function networkValue(item, keys, fallback = "") {
  return value(item?.raw && typeof item.raw === "object" ? item.raw : item, keys, fallback);
}

function numberValue(item, keys, fallback = 0) {
  const candidate = Number(networkValue(item, keys, fallback));
  return Number.isFinite(candidate) ? candidate : fallback;
}

function networkTimestamp(input) {
  const numeric = Number(input);
  if (Number.isFinite(numeric) && numeric > 0)
    return new Date(numeric < 10_000_000_000 ? numeric * 1000 : numeric).toISOString();
  const parsed = Date.parse(String(input || ""));
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : String(input || "");
}

function networkSeverity(input) {
  // Suricata alert.severity bands, aligned with xdr-bridge.mjs
  // (1 Critical, 2 High, 3 Medium, 4+ Low). The previous mapping
  // (1 High, 2 Medium, 3+ Low) made Medium permanently 0 on this
  // deployment, whose IDS alerts are severity 1 and 3 only.
  const numeric = Number(input);
  if (Number.isFinite(numeric) && String(input).trim() !== "") {
    if (numeric <= 1) return "Critical";
    if (numeric === 2) return "High";
    if (numeric === 3) return "Medium";
    if (numeric >= 4) return "Low";
  }
  const normalized = String(input || "Info").toLowerCase();
  if (normalized.includes("critical")) return "Critical";
  if (normalized.includes("high")) return "High";
  if (normalized.includes("medium")) return "Medium";
  if (normalized.includes("low")) return "Low";
  return "Info";
}

function normalizeZeekEvent(item) {
  const sourceHint = String(networkValue(item, ["source"], ""));
  const eventType = String(networkValue(item, ["event_type", "log_type", "type"], sourceHint.replace(/^zeek-/, "") || "event")).toLowerCase();
  const time = networkTimestamp(networkValue(item, ["ts", "timestamp", "time"], ""));
  const uid = String(networkValue(item, ["uid", "id"], ""));
  const srcIp = String(networkValue(item, ["id.orig_h", "id_orig_h", "orig_h", "src_ip", "client_addr"], ""));
  const dstIp = String(networkValue(item, ["id.resp_h", "id_resp_h", "resp_h", "dest_ip", "dst_ip", "server_addr"], ""));
  return {
    ...item,
    source: "Zeek",
    eventType,
    // Mirror the indexed Zeek rule levels: NXDOMAIN responses are
    // level 5 (Medium); other Zeek log events are level 3 (Low).
    severity:
      eventType === "dns" &&
      String(networkValue(item, ["rcode_name", "rcode"], "")).toUpperCase() === "NXDOMAIN"
        ? "Medium"
        : "Low",
    time,
    uid,
    id: uid || `zeek-${eventType}-${time}-${srcIp}-${dstIp}`,
    communityId: String(networkValue(item, ["community_id"], "")),
    srcIp,
    srcPort: numberValue(item, ["id.orig_p", "id_orig_p", "orig_p", "src_port"]),
    dstIp,
    dstPort: numberValue(item, ["id.resp_p", "id_resp_p", "resp_p", "dest_port", "dst_port"]),
    protocol: String(networkValue(item, ["proto", "protocol"], "")),
    service: String(networkValue(item, ["service"], "")),
    duration: numberValue(item, ["duration"]),
    origBytes: numberValue(item, ["orig_bytes", "orig_ip_bytes"]),
    respBytes: numberValue(item, ["resp_bytes", "resp_ip_bytes"]),
    origPackets: numberValue(item, ["orig_pkts"]),
    respPackets: numberValue(item, ["resp_pkts"]),
    connState: String(networkValue(item, ["conn_state"], "")),
    query: String(networkValue(item, ["query", "qname", "host", "server_name", "sni"], "")),
    answers: networkValue(item, ["answers", "answer"], []),
    rcode: String(networkValue(item, ["rcode_name", "rcode"], "")),
    method: String(networkValue(item, ["method", "http_method"], "")),
    uri: String(networkValue(item, ["uri", "url"], "")),
    statusCode: numberValue(item, ["status_code", "status"]),
    userAgent: String(networkValue(item, ["user_agent"], "")),
    tlsVersion: String(networkValue(item, ["version", "tls_version"], "")),
    cipher: String(networkValue(item, ["cipher"], "")),
    ja3: String(networkValue(item, ["ja3", "ja3_hash"], "")),
    notice: String(networkValue(item, ["note", "notice", "msg"], "")),
  };
}

function normalizeSuricataEvent(item) {
  const raw = item?.raw && typeof item.raw === "object" ? item.raw : item;
  const eventType = String(networkValue(item, ["event_type", "eventType", "type"], "event")).toLowerCase();
  const alert = raw?.alert || item?.alert || {};
  const dns = raw?.dns || item?.dns || {};
  const http = raw?.http || item?.http || {};
  const tls = raw?.tls || item?.tls || {};
  const time = networkTimestamp(networkValue(item, ["timestamp", "time", "ts"], ""));
  const flowId = String(networkValue(item, ["flow_id", "flowId"], ""));
  const srcIp = String(networkValue(item, ["src_ip", "srcip"], ""));
  const dstIp = String(networkValue(item, ["dest_ip", "dst_ip", "dstip"], ""));
  return {
    ...item,
    source: "Suricata",
    raw,
    eventType,
    time,
    id: String(networkValue(item, ["id"], `suricata-${flowId || "event"}-${time}-${srcIp}-${dstIp}`)),
    flowId,
    srcIp,
    srcPort: numberValue(item, ["src_port", "srcport"]),
    dstIp,
    dstPort: numberValue(item, ["dest_port", "dst_port", "dstport"]),
    protocol: String(networkValue(item, ["proto", "protocol"], "")),
    appProtocol: String(networkValue(item, ["app_proto"], "")),
    action: String(networkValue(item, ["action", "alert.action"], alert.action || "")),
    severity: networkSeverity(networkValue(item, ["alert.severity", "severity"], alert.severity || "Info")),
    signature: String(networkValue(item, ["alert.signature", "signature"], alert.signature || "")),
    signatureId: String(networkValue(item, ["alert.signature_id", "signature_id"], alert.signature_id || "")),
    category: String(networkValue(item, ["alert.category", "category"], alert.category || "")),
    rev: numberValue(item, ["alert.rev", "rev"], alert.rev || 0),
    hostname: String(networkValue(item, ["http.hostname", "http.host", "hostname", "host"], http.hostname || http.host || "")),
    url: String(networkValue(item, ["http.url", "url"], http.url || "")),
    method: String(networkValue(item, ["http.http_method", "http.method", "method"], http.http_method || http.method || "")),
    httpStatus: numberValue(item, ["http.status", "http.status_code"], http.status || http.status_code || 0),
    dnsQuery: String(networkValue(item, ["dns.rrname", "dns.query", "rrname", "query"], dns.rrname || dns.query || "")),
    dnsType: String(networkValue(item, ["dns.type", "dns.rrtype", "rrtype"], dns.type || dns.rrtype || "")),
    tlsSni: String(networkValue(item, ["tls.sni", "tls.server_name", "sni"], tls.sni || tls.server_name || "")),
    tlsVersion: String(networkValue(item, ["tls.version"], tls.version || "")),
    ja3: String(networkValue(item, ["ja3.hash", "ja3.hash_string", "ja3"], "")),
    bytesToServer: numberValue(item, ["flow.bytes_toserver", "bytes_toserver"]),
    bytesToClient: numberValue(item, ["flow.bytes_toclient", "bytes_toclient"]),
    packetsToServer: numberValue(item, ["flow.pkts_toserver", "pkts_toserver"]),
    packetsToClient: numberValue(item, ["flow.pkts_toclient", "pkts_toclient"]),
  };
}

function addCount(map, input) {
  if (input === null || input === undefined || typeof input === "object") return;
  const label = String(input).trim();
  if (label && label !== "[object Object]") map.set(label, (map.get(label) || 0) + 1);
}

function topCounts(map, limit = 10) {
  return [...map.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, limit)
    .map(([label, count]) => ({ label, count }));
}

function networkIntelligence(zeekEvents, suricataEvents) {
  const maps = Object.fromEntries(["eventTypes", "protocols", "topTalkers", "topDestinations", "topDomains", "topSignatures", "actions", "categories"].map((key) => [key, new Map()]));
  const zeekTypes = new Map();
  const suricataTypes = new Map();
  const zeek = { dns: 0, nxdomain: 0, http: 0, tls: 0, notices: 0, weird: 0 };
  const suricata = { alerts: 0, flows: 0, dns: 0, http: 0, tls: 0, files: 0, blocked: 0 };
  for (const event of zeekEvents) {
    const type = String(event.eventType || "event").toLowerCase();
    addCount(maps.eventTypes, `Zeek:${type}`); addCount(zeekTypes, type); addCount(maps.protocols, String(event.protocol || "").toUpperCase());
    addCount(maps.topTalkers, event.srcIp); addCount(maps.topDestinations, event.dstIp); addCount(maps.topDomains, event.query);
    if (type === "dns") { zeek.dns += 1; if (String(event.rcode).toUpperCase() === "NXDOMAIN") zeek.nxdomain += 1; }
    if (type === "http") zeek.http += 1; if (["ssl", "tls"].includes(type)) zeek.tls += 1;
    if (type === "notice") zeek.notices += 1; if (type === "weird") zeek.weird += 1;
  }
  for (const event of suricataEvents) {
    const type = String(event.eventType || "event").toLowerCase();
    addCount(maps.eventTypes, `Suricata:${type}`); addCount(suricataTypes, type); addCount(maps.protocols, String(event.protocol || "").toUpperCase());
    addCount(maps.topTalkers, event.srcIp); addCount(maps.topDestinations, event.dstIp);
    addCount(maps.topDomains, event.hostname || event.dnsQuery || event.tlsSni);
    // Top IDS Signatures = real alert signatures only; dns/flow/tls/
    // stats event types live in eventTypes/suricata.types instead.
    if (type === "alert" && event.signature) addCount(maps.topSignatures, event.signature);
    addCount(maps.actions, event.action); addCount(maps.categories, event.category);
    if (type === "alert") suricata.alerts += 1; if (type === "flow") suricata.flows += 1; if (type === "dns") suricata.dns += 1;
    if (type === "http") suricata.http += 1; if (type === "tls") suricata.tls += 1; if (type === "fileinfo") suricata.files += 1;
    if (["blocked", "drop", "reject"].includes(String(event.action).toLowerCase())) suricata.blocked += 1;
  }
  return {
    eventTypes: topCounts(maps.eventTypes, 20), protocols: topCounts(maps.protocols, 12), topTalkers: topCounts(maps.topTalkers, 12),
    topDestinations: topCounts(maps.topDestinations, 12), topDomains: topCounts(maps.topDomains, 15), topSignatures: topCounts(maps.topSignatures, 12),
    actions: topCounts(maps.actions, 10), categories: topCounts(maps.categories, 12), zeek: { ...zeek, types: topCounts(zeekTypes, 12) },
    suricata: { ...suricata, types: topCounts(suricataTypes, 12), byAction: topCounts(maps.actions, 10), byCategory: topCounts(maps.categories, 12) },
  };
}

async function fetchWazuh(range = {}, options = {}) {
  const alertLimit = Math.max(
    1,
    Math.min(
      MAX_DASHBOARD_SAMPLE_SIZE,
      Number(options.alertLimit || process.env.INDEXER_ALERT_FETCH_LIMIT || MAX_DASHBOARD_SAMPLE_SIZE),
    ),
  );
  const [alertResult, agents, rules, decoders, inventory] = await Promise.all([
    getIndexerAlerts(range, alertLimit).catch((error) => ({
      items: [], total: 0,
      bySeverity: { Critical: 0, High: 0, Medium: 0, Low: 0 },
      error: error?.message || String(error),
    })),
    getJson("wazuh", process.env.WAZUH_AGENTS_PATH || "/agents?limit=1000"),
    getJson("wazuh", process.env.WAZUH_RULES_PATH || "/rules?limit=100"),
    getJson("wazuh", process.env.WAZUH_DECODERS_PATH || "/decoders?limit=100"),
    getIndexerInventory(),
  ]);
  const inventoryMap = inventoryByAgent(inventory);
  return {
    configured: configured("wazuh"),
    alerts: alertResult.items.map((item) => normalizeAlert(item, "Wazuh")),
    alertsTotal: alertResult.total,
    alertsBySeverity: alertResult.bySeverity,
    agents: (agents.payload?.data?.affected_items || []).map((item) => {
      const lastSeen = value(
        item,
        ["lastKeepAlive", "last_seen", "last_checkin", "timestamp"],
        "",
      );
      const rawStatus = String(
        value(item, ["status", "connection_status"], ""),
      ).toLowerCase();
      const online =
        rawStatus === "active" ||
        rawStatus === "online" ||
        rawStatus === "connected" ||
        (lastSeen &&
          Date.now() - Date.parse(lastSeen) <
            Number(process.env.ENDPOINT_ONLINE_WINDOW_MS || 900000));
      return {
        name: String(value(item, ["name", "hostname", "id"], "")),
        ip: String(value(item, ["ip", "ip_address"], "")),
        status: online ? "Online" : "Offline",
        lastSeen: String(lastSeen),
        lastCheckIn: String(
          value(item, ["lastKeepAlive", "last_checkin"], lastSeen),
        ),
        id: String(value(item, ["id", "agent_id"], "")),
        inventory: inventoryMap.get(String(value(item, ["id", "agent_id"], ""))) || null,
      };
    }),
    rules: (rules.payload?.data?.affected_items || []).map((item) => ({
      id: String(value(item, ["id", "rule_id"], "")),
      description: displayText(value(item, ["description", "details"], "")),
      level: Number(value(item, ["level", "severity"], 0)),
      enabled: value(item, ["enabled", "status"], true) !== false,
    })),

    decoders: (decoders.payload?.data?.affected_items || []).map((item) => ({
      id: String(value(item, ["id", "decoder_id", "file"], "—")),
      name: String(value(item, ["name"], "")),
      description: displayText(value(item, ["description", "details"], "")),
      enabled: value(item, ["enabled", "status"], true) !== false,
    })),
    error: alertResult.error || agents.error || rules.error || decoders.error,
  };
}

async function getWazuhToken() {
  const configuredToken = process.env.WAZUH_API_TOKEN?.trim();
  if (configuredToken) return configuredToken;
  if (wazuhToken && Date.now() < wazuhTokenExpiry) return wazuhToken;
  if (wazuhTokenInFlight) return wazuhTokenInFlight;

  const tokenPromise = new Promise((resolve, reject) => {
    const credentials = Buffer.from(
      `${process.env.WAZUH_USER}:${process.env.WAZUH_PASS}`,
    ).toString("base64");

    const url = new URL(`${baseUrl("wazuh")}/security/user/authenticate`);

    const options = {
      hostname: url.hostname,
      port: url.port || 55000,
      path: url.pathname,
      method: "POST",
      headers: { Authorization: `Basic ${credentials}` },
      ...connectorTls,
      timeout: 3000,
    };

    const req = https.request(options, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        try {
          const parsed = JSON.parse(data);
          console.log(
            "Wazuh auth:",
            parsed?.data?.token ? "Token received" : "No token",
          );
          wazuhToken = parsed.data.token;
          wazuhTokenExpiry = Date.now() + 14 * 60 * 1000;
          resolve(wazuhToken);
        } catch {
          reject(new Error("SIEM authentication failed"));
        }
      });
    });

    req.on("error", (err) => {
      console.log("Wazuh auth error:", err.message);
      wazuhToken = null;
      wazuhTokenExpiry = 0;
      reject(new Error("SIEM authentication failed"));
    });
    req.on("timeout", () => req.destroy(new Error("SIEM authentication timed out")));

    req.end();
  });
  wazuhTokenInFlight = tokenPromise;
  try {
    return await tokenPromise;
  } finally {
    wazuhTokenInFlight = null;
  }
}

const indexerAlertsCache = new Map();
const indexerAlertsInFlight = new Map();
const indexerAlertsCacheMs = Number(process.env.INDEXER_ALERT_CACHE_TTL_MS || 30000);
const indexerAlertFetchLimit = Number(process.env.INDEXER_ALERT_FETCH_LIMIT || MAX_DASHBOARD_SAMPLE_SIZE);
const indexerAlertScrolls = new Map();

async function fetchIndexerAlerts(range = {}, requestedLimit = indexerAlertFetchLimit) {
  const indexerUrl = process.env.WAZUH_INDEXER_URL;
  const indexerUser = process.env.WAZUH_INDEXER_USER;
  const indexerPass = process.env.WAZUH_INDEXER_PASS;

  if (!indexerUrl || !indexerUser || !indexerPass) {
    console.log("indexer not configured");
    return {
      items: [],
      total: 0,
      bySeverity: { Critical: 0, High: 0, Medium: 0, Low: 0 },
    };
  }
  const query = {
    // Never pull the entire alert corpus into Node. Pagination/search belongs
    // at the Indexer; this endpoint is an intentionally bounded dashboard sample.
    size: Math.min(
      INDEXER_RESULT_BATCH_SIZE,
      Math.max(1, Math.min(MAX_DASHBOARD_SAMPLE_SIZE, Number(requestedLimit) || indexerAlertFetchLimit)),
    ),
    track_total_hits: true,
    sort: [{ timestamp: { order: "desc" } }],
    query: range.from
      ? {
          range: { timestamp: { gte: range.from, lte: range.to || "now" } },
        }
      : { match_all: {} },
    aggs: {
      by_severity: {
        range: {
          field: "rule.level",
          ranges: [
            { key: "Critical", from: 12 },
            { key: "High", from: 8, to: 12 },
            { key: "Medium", from: 4, to: 8 },
            { key: "Low", to: 4 },
          ],
        },
      },
    },
  };

  const requestedSize = Math.max(
    1,
    Math.min(MAX_DASHBOARD_SAMPLE_SIZE, Number(requestedLimit) || indexerAlertFetchLimit),
  );
  const scrollEnabled = requestedSize > INDEXER_RESULT_BATCH_SIZE;
  const searchPath = `/wazuh-alerts-*/_search${scrollEnabled ? "?scroll=1m" : ""}`;
  const parsed = await indexerRequest(searchPath, query);
  const hits = [...(parsed?.hits?.hits || [])];
  const total = Number(
    (typeof parsed?.hits?.total === "number"
      ? parsed.hits.total
      : parsed?.hits?.total?.value) ?? hits.length,
  );
  let scrollId = parsed?._scroll_id;
  try {
    while (scrollEnabled && hits.length < requestedSize && scrollId) {
      const nextPage = await indexerRequest("/_search/scroll", {
        scroll: "1m",
        scroll_id: scrollId,
      });
      scrollId = nextPage?._scroll_id || scrollId;
      const nextHits = nextPage?.hits?.hits || [];
      if (!nextHits.length) break;
      hits.push(...nextHits.slice(0, requestedSize - hits.length));
    }
    if (hits.length < Math.min(requestedSize, total)) {
      throw new Error("SIEM index returned fewer results than the dashboard alert sample limit.");
    }
  } finally {
    if (scrollId) {
      try {
        await indexerRequest("/_search/scroll", { scroll_id: [scrollId] }, "DELETE");
      } catch (error) {
        console.warn("Unable to close dashboard alert search:", error.message);
      }
    }
  }
  const severityBuckets = parsed?.aggregations?.by_severity?.buckets || [];
  return {
    items: hits.map((hit) => hit._source || hit),
    total,
    bySeverity: Object.fromEntries(
      ["Critical", "High", "Medium", "Low"].map((severity) => [
        severity,
        Number(severityBuckets.find((bucket) => bucket.key === severity)?.doc_count || 0),
      ]),
    ),
  };
}

async function getIndexerAlerts(range = {}, requestedLimit = indexerAlertFetchLimit) {
  const limit = Math.max(1, Math.min(MAX_DASHBOARD_SAMPLE_SIZE, Number(requestedLimit) || indexerAlertFetchLimit));
  return swr(`indexer-alerts:${bucketRangeKey(range)}|${limit}`, indexerAlertsCacheMs,
    () => fetchIndexerAlerts(range, limit));
}

function indexerRequestOnce(pathname, payload, method = "POST") {
  const indexerUrl = process.env.WAZUH_INDEXER_URL;
  const indexerUser = process.env.WAZUH_INDEXER_USER;
  const indexerPass = process.env.WAZUH_INDEXER_PASS;
  if (!indexerUrl || !indexerUser || !indexerPass) {
    const error = new Error("SIEM index is not configured");
    error.statusCode = 503;
    return Promise.reject(error);
  }
  const fullUrl = new URL(pathname, `${indexerUrl.replace(/\/$/, "")}/`);
  const credentials = Buffer.from(`${indexerUser}:${indexerPass}`).toString("base64");
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: fullUrl.hostname,
        port: fullUrl.port || 9200,
        path: fullUrl.pathname + fullUrl.search,
        method,
        headers: {
          Authorization: `Basic ${credentials}`,
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        ...connectorTls,
      },
      (res) => {
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          let parsed = null;
          try { parsed = data ? JSON.parse(data) : {}; } catch { parsed = null; }
          if (res.statusCode < 200 || res.statusCode >= 300 || parsed === null) {
            const warming = res.statusCode === 503 || String(data).includes("not initialized");
            const error = new Error(warming
              ? `SIEM index is warming up, retry shortly (HTTP ${res.statusCode})`
              : `SIEM index returned HTTP ${res.statusCode}`);
            error.statusCode = warming ? 503 : 502;
            error.indexerStatus = res.statusCode;
            error.retryable = warming;
            reject(error);
            return;
          }
          resolve(parsed);
        });
      },
    );
    req.on("error", reject);
    req.setTimeout(20000, () => req.destroy(new Error("SIEM index request timed out")));
    req.write(JSON.stringify(payload));
    req.end();
  });
}


async function indexerRequest(pathname, payload, method = "POST") {
  let lastError;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return await indexerRequestOnce(pathname, payload, method);
    } catch (error) {
      lastError = error;
      const transient = error.retryable || error.code === "ECONNREFUSED" || error.code === "ECONNRESET" || String(error.message).includes("timed out");
      if (!transient || attempt === 2) throw error;
      await new Promise((r) => setTimeout(r, 1000 * (attempt + 1)));
    }
  }
  throw lastError;
}

/* ── Alerts filter system (SIEM path) ─────────────────────────────────────
   Structured filters + a safe query-syntax subset, compiled to OpenSearch
   DSL through an allowlist. User values are always clause *values*
   (term / range / match_phrase) — never interpolated query text, so
   query injection is structurally impossible. */

const SEVERITY_LEVEL_RANGES = {
  Critical: { gte: 12 },
  High: { gte: 8, lt: 12 },
  Medium: { gte: 4, lt: 8 },
  Low: { lt: 4 },
};

const ALERT_FILTER_FIELDS = {
  "agent.name": { field: "agent.name", kind: "keyword" },
  "agent.id": { field: "agent.id", kind: "keyword" },
  "rule.id": { field: "rule.id", kind: "keyword" },
  "rule.level": { field: "rule.level", kind: "number" },
  "rule.description": { field: "rule.description", kind: "text" },
  "rule.groups": { field: "rule.groups", kind: "keyword" },
  "rule.mitre.tactic": { field: "rule.mitre.tactic", kind: "keyword" },
  "rule.mitre.technique": { field: "rule.mitre.technique", kind: "keyword" },
  "rule.mitre.id": { field: "rule.mitre.id", kind: "keyword" },
  "decoder.name": { field: "decoder.name", kind: "keyword" },
  "data.srcip": { field: "data.srcip", kind: "keyword" },
  "data.dstip": { field: "data.dstip", kind: "keyword" },
  "data.srcport": { field: "data.srcport", kind: "keyword" },
  "data.dstport": { field: "data.dstport", kind: "keyword" },
  location: { field: "location", kind: "keyword" },
  "manager.name": { field: "manager.name", kind: "keyword" },
  "agent.ip": { field: "agent.ip", kind: "keyword" },
  "data.protocol": { field: "data.protocol", kind: "keyword" },
  "data.action": { field: "data.action", kind: "keyword" },
  "data.srcuser": { field: "data.srcuser", kind: "keyword" },
  "data.dstuser": { field: "data.dstuser", kind: "keyword" },
  "data.url": { field: "data.url", kind: "keyword" },
};

/* Natural field names (Titan 2026-12-22): "rule level=12" must work the
   same as "rule.level=12". Keys are normalized: lowercase, underscores
   and dots become spaces. Values are canonical fields, or the pseudo
   fields severity / source / event.type / user handled in the parser. */
const ALERT_FIELD_ALIASES = {
  "rule level": "rule.level",
  level: "rule.level",
  "rule id": "rule.id",
  "rule description": "rule.description",
  description: "rule.description",
  title: "rule.description",
  "rule group": "rule.groups",
  "rule groups": "rule.groups",
  group: "rule.groups",
  groups: "rule.groups",
  "mitre tactic": "rule.mitre.tactic",
  tactic: "rule.mitre.tactic",
  "mitre technique": "rule.mitre.technique",
  technique: "rule.mitre.technique",
  "mitre id": "rule.mitre.id",
  "source ip": "data.srcip",
  "src ip": "data.srcip",
  srcip: "data.srcip",
  "source address": "data.srcip",
  "destination ip": "data.dstip",
  "dest ip": "data.dstip",
  "dst ip": "data.dstip",
  dstip: "data.dstip",
  "destination address": "data.dstip",
  "source port": "data.srcport",
  "src port": "data.srcport",
  "destination port": "data.dstport",
  "dest port": "data.dstport",
  "dst port": "data.dstport",
  endpoint: "agent.name",
  "endpoint name": "agent.name",
  "agent name": "agent.name",
  agent: "agent.name",
  host: "agent.name",
  hostname: "agent.name",
  computer: "agent.name",
  "agent id": "agent.id",
  "endpoint id": "agent.id",
  "agent ip": "agent.ip",
  "endpoint ip": "agent.ip",
  decoder: "decoder.name",
  parser: "decoder.name",
  user: "user",
  username: "user",
  "source user": "data.srcuser",
  "destination user": "data.dstuser",
  protocol: "data.protocol",
  action: "data.action",
  url: "data.url",
  location: "location",
  manager: "manager.name",
  severity: "severity",
  source: "source",
  "event type": "event.type",
  eventtype: "event.type",
  type: "event.type",
};

const ALERT_SEARCH_EXAMPLES =
  'Try: rule level=12, severity=high, source ip=1.2.3.4, endpoint=name, or plain words.';

function badFilter(message) {
  const error = new Error(message);
  error.statusCode = 400;
  return error;
}

function wildcardContains(field, value) {
  const escaped = String(value)
    .replace(/\\/g, "\\\\")
    .replace(/\*/g, "\\*")
    .replace(/\?/g, "\\?");
  return {
    wildcard: { [field]: { value: `*${escaped}*`, case_insensitive: true } },
  };
}

/* Index generations differ: wazuh-alerts indices created up to
   2026-11-18 map string fields as keyword, while indices created from
   2026-11-19 onward map them as text with a .keyword subfield. A term
   clause must try both shapes or it silently matches nothing on one
   generation. A lookup on a field shape an index does not have simply
   matches nothing there, so the should-union is exact on both. */
function termAny(field, value) {
  return {
    bool: {
      should: [
        { term: { [field]: String(value) } },
        { term: { [`${field}.keyword`]: String(value) } },
      ],
      minimum_should_match: 1,
    },
  };
}

function termsAny(field, values) {
  return {
    bool: {
      should: [
        { terms: { [field]: values } },
        { terms: { [`${field}.keyword`]: values } },
      ],
      minimum_should_match: 1,
    },
  };
}

function termClause(def, value) {
  if (def.kind === "number") {
    const n = Number(value);
    if (!Number.isFinite(n))
      throw badFilter(`Value for ${def.field} must be a number.`);
    return { term: { [def.field]: n } };
  }
  // Text-kind fields (rule.description) are stored non-analyzed in this
  // index, so a phrase query cannot match a substring; use a contained
  // wildcard match instead (value is escaped above).
  if (def.kind === "text") return wildcardContains(def.field, value);
  return termAny(def.field, value);
}

function customClause({ field, op, value } = {}) {
  const def = ALERT_FILTER_FIELDS[field];
  if (!def) throw badFilter(`Unknown filter field: ${field}`);
  switch (op) {
    case "is":
      return { clause: termClause(def, value) };
    case "contains": {
      if (def.kind === "number")
        throw badFilter(`Operator 'contains' is not valid for ${field}.`);
      return {
        clause: {
          bool: {
            should: [
              wildcardContains(def.field, value),
              wildcardContains(`${def.field}.keyword`, value),
            ],
            minimum_should_match: 1,
          },
        },
      };
    }
    case "is_not":
      return { clause: termClause(def, value), negate: true };
    case "exists":
      return { clause: { exists: { field: def.field } } };
    case "not_exists":
      return { clause: { exists: { field: def.field } }, negate: true };
    default:
      throw badFilter(`Unknown filter operator: ${op}`);
  }
}

function structuredClauses(f) {
  const filter = [];
  const mustNot = [];
  if (!f || typeof f !== "object") return { filter, mustNot };
  const terms = (field, values) => {
    if (Array.isArray(values) && values.length)
      filter.push(termsAny(field, values.map(String).slice(0, 50)));
  };
  if (Array.isArray(f.severities) && f.severities.length) {
    const bands = f.severities.filter((x) => SEVERITY_LEVEL_RANGES[x]);
    if (bands.length)
      filter.push({
        bool: {
          should: bands.map((x) => ({
            range: { "rule.level": SEVERITY_LEVEL_RANGES[x] },
          })),
          minimum_should_match: 1,
        },
      });
  }
  terms("agent.name", f.agents);
  terms("rule.id", f.ruleIds);
  terms("rule.groups", f.groups);
  terms("rule.mitre.tactic", f.tactics);
  terms("decoder.name", f.decoders);
  if (Array.isArray(f.techniques) && f.techniques.length) {
    const vals = f.techniques.map(String).slice(0, 50);
    filter.push({
      bool: {
        should: [
          termsAny("rule.mitre.technique", vals),
          termsAny("rule.mitre.id", vals),
        ],
        minimum_should_match: 1,
      },
    });
  }
  terms("data.srcip", f.srcIps);
  terms("data.dstip", f.dstIps);
  terms("data.srcport", f.srcPorts);
  terms("data.dstport", f.dstPorts);
  if (f.ruleText)
    filter.push(wildcardContains("rule.description", String(f.ruleText).slice(0, 200)));
  if (Array.isArray(f.custom)) {
    for (const c of f.custom.slice(0, 25)) {
      const { clause, negate } = customClause(c || {});
      (negate ? mustNot : filter).push(clause);
    }
  }
  return { filter, mustNot };
}

function tokenizeAlertQuery(q) {
  const tokens = [];
  let cur = "";
  let inQuotes = false;
  for (const ch of q) {
    if (ch === '"') {
      inQuotes = !inQuotes;
      cur += ch;
      continue;
    }
    if (!inQuotes && /\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = "";
      }
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

const ALERT_QUERY_FIELD_RE =
  /^([A-Za-z0-9_.]+)(:>=|:<=|:>|:<|>=|<=|>|<|=|:)(.*)$/;

/* Rewrite natural field names to canonical form before tokenizing:
   "rule level = 12" / "source_ip:1.2.3.4" / "rule.level >= 10" all
   become "rule.level=12" style tokens. Only rewritten when an operator
   follows, so plain-word searches pass through untouched. */
function normalizeAlertQueryText(raw) {
  let text = ` ${raw} `;
  const aliases = Object.keys(ALERT_FIELD_ALIASES).sort(
    (a, b) => b.length - a.length,
  );
  for (const alias of aliases) {
    const pattern = alias
      .split(" ")
      .map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))
      .join("[\\s_]+");
    const re = new RegExp(
      `(^|[\\s(])${pattern}\\s*(:>=|:<=|:>|:<|>=|<=|>|<|=|:)\\s*`,
      "gi",
    );
    text = text.replace(
      re,
      (m, pre, op) => `${pre}${ALERT_FIELD_ALIASES[alias]}${op.replace(/^:/, "") || "="}`,
    );
  }
  // Canonical dotted/underscored fields with spaced operators.
  text = text.replace(
    /\b([A-Za-z]+(?:[._][A-Za-z0-9]+)+)\s*(:>=|:<=|:>|:<|>=|<=|>|<|=|:)\s*/g,
    (m, field, op) => `${field}${op.replace(/^:/, "") || "="}`,
  );
  return text.trim();
}

function resolveAlertField(fname) {
  const lower = String(fname || "").toLowerCase();
  if (ALERT_FILTER_FIELDS[lower]) return lower;
  const spaced = lower.replace(/[_.]+/g, " ").trim();
  if (ALERT_FIELD_ALIASES[spaced]) return ALERT_FIELD_ALIASES[spaced];
  const dotted = lower.replace(/_/g, ".");
  if (ALERT_FILTER_FIELDS[dotted]) return dotted;
  return null;
}

/* Parses the safe query subset. Returns { text, clauses } where text is the
   remaining plain-text part (legacy multi_match) and clauses are bool
   clauses for the top-level filter. Plain queries (no field syntax and
   no AND/OR/NOT keywords) pass through untouched. */
function parseAlertQuery(q) {
  const raw = normalizeAlertQueryText(String(q || "").trim());
  if (!raw) return { text: "", clauses: [] };
  const tokens = tokenizeAlertQuery(raw);
  const hasSyntax = tokens.some(
    (t) => ALERT_QUERY_FIELD_RE.test(t) || /^(AND|OR|NOT)$/i.test(t),
  );
  if (!hasSyntax) return { text: raw, clauses: [] };
  const groups = [[]];
  let negateNext = false;
  for (const tok of tokens) {
    if (/^OR$/i.test(tok)) {
      groups.push([]);
      continue;
    }
    if (/^AND$/i.test(tok)) continue;
    if (/^NOT$/i.test(tok)) {
      negateNext = true;
      continue;
    }
    let term = tok;
    let neg = negateNext;
    negateNext = false;
    if (term.startsWith("-") && term.length > 1) {
      neg = true;
      term = term.slice(1);
    }
    groups[groups.length - 1].push({ term, neg });
  }
  const plainWords = [];
  const groupClauses = [];
  for (const group of groups) {
    const gf = [];
    const gn = [];
    for (const { term, neg } of group) {
      const m = ALERT_QUERY_FIELD_RE.exec(term);
      if (!m) {
        plainWords.push(term.replace(/^"|"$/g, ""));
        continue;
      }
      const [, fname, rawOp, rawVal] = m;
      const op = rawOp.replace(/^:/, "") || "=";
      const value = rawVal.replace(/^"|"$/g, "");
      if (!value)
        throw badFilter(
          `Missing value after ${fname}${rawOp}. ${ALERT_SEARCH_EXAMPLES}`,
        );
      const canonical = resolveAlertField(fname);
      if (!canonical)
        throw badFilter(
          `Unknown search field: ${fname}. ${ALERT_SEARCH_EXAMPLES}`,
        );
      let clause;
      if (canonical === "severity") {
        const band = Object.keys(SEVERITY_LEVEL_RANGES).find(
          (k) => k.toLowerCase() === value.toLowerCase(),
        );
        if (band && op === "=") {
          clause = { range: { "rule.level": SEVERITY_LEVEL_RANGES[band] } };
        } else if (Number.isFinite(Number(value))) {
          clause =
            op === "="
              ? { term: { "rule.level": Number(value) } }
              : {
                  range: {
                    "rule.level": {
                      [{ ">": "gt", ">=": "gte", "<": "lt", "<=": "lte" }[op]]:
                        Number(value),
                    },
                  },
                };
        } else {
          throw badFilter(
            "Severity must be critical, high, medium, low, or a number. Example: severity=high",
          );
        }
      } else if (canonical === "source") {
        if (op !== "=")
          throw badFilter("Source only supports =. Example: source=siem");
        if (/^(siem|alert|alerts)$/i.test(value)) clause = { match_all: {} };
        else
          throw badFilter(
            "For Network Monitor or Network IDS, use the Source buttons above the search box.",
          );
      } else if (canonical === "event.type") {
        if (op !== "=")
          throw badFilter("Event type only supports =. Example: event type=alert");
        if (/^alerts?$/i.test(value)) clause = { match_all: {} };
        else
          throw badFilter(
            "For other event types, use the Event type buttons above the search box.",
          );
      } else if (canonical === "user") {
        if (op !== "=")
          throw badFilter("User only supports =. Example: user=admin");
        clause = {
          bool: {
            should: [
              termAny("data.srcuser", value),
              termAny("data.dstuser", value),
              termAny("data.user", value),
            ],
            minimum_should_match: 1,
          },
        };
      } else {
        const def = ALERT_FILTER_FIELDS[canonical];
        if (op === "=") {
          clause = termClause(def, value);
        } else {
          if (def.kind !== "number")
            throw badFilter(
              `Operator ${op} needs a numeric field like rule level. Example: rule level>=10`,
            );
          const n = Number(value);
          if (!Number.isFinite(n))
            throw badFilter(`Value for ${fname} must be a number.`);
          const key = { ">": "gt", ">=": "gte", "<": "lt", "<=": "lte" }[op];
          clause = { range: { [def.field]: { [key]: n } } };
        }
      }
      (neg ? gn : gf).push(clause);
    }
    const g = {};
    if (gf.length) g.filter = gf;
    if (gn.length) g.must_not = gn;
    if (Object.keys(g).length) groupClauses.push({ bool: g });
  }
  const clauses = [];
  if (groupClauses.length === 1) clauses.push(groupClauses[0]);
  else if (groupClauses.length > 1)
    clauses.push({
      bool: { should: groupClauses, minimum_should_match: 1 },
    });
  return { text: plainWords.join(" "), clauses };
}


const alertFacetsCache = new Map();

export async function alertFacets(range = {}) {
  const key = JSON.stringify(range);
  const hit = alertFacetsCache.get(key);
  if (hit && hit.expiresAt > Date.now()) return hit.value;
  const filter = [];
  if (range.from)
    filter.push({
      range: { timestamp: { gte: range.from, lte: range.to || "now" } },
    });
  // Two separate passes: a terms aggregation on a text-mapped field
  // fails the whole request (HTTP 400), so the bare-field pass and the
  // .keyword pass must not share a request. Each index generation
  // populates only one of them (see the termAny note); a failed pass
  // contributes nothing and the other still answers.
  const facetFields = {
    agents: ["agent.name", 25],
    groups: ["rule.groups", 40],
    tactics: ["rule.mitre.tactic", 20],
    techniques: ["rule.mitre.technique", 40],
    decoders: ["decoder.name", 25],
  };
  const runAggs = async (suffix) => {
    const aggs = {};
    for (const [name, [field, size]] of Object.entries(facetFields))
      aggs[name] = { terms: { field: field + suffix, size } };
    try {
      return await indexerRequest("/wazuh-alerts-*/_search", {
        size: 0,
        query: filter.length ? { bool: { filter } } : { match_all: {} },
        aggs,
      });
    } catch {
      return null;
    }
  };
  const bareResult = await runAggs("");
  const kwResult = await runAggs(".keyword");
  const bucketsOf = (res, name) =>
    (res?.aggregations?.[name]?.buckets || []).map((b) => ({
      value: String(b.key),
      count: b.doc_count,
    }));
  const mergedBuckets = (name) => {
    const byValue = new Map();
    for (const b of [...bucketsOf(bareResult, name), ...bucketsOf(kwResult, name)])
      byValue.set(b.value, (byValue.get(b.value) || 0) + b.count);
    return [...byValue.entries()]
      .map(([value, count]) => ({ value, count }))
      .sort((a, b) => b.count - a.count);
  };
  const value = {
    agents: mergedBuckets("agents"),
    groups: mergedBuckets("groups"),
    tactics: mergedBuckets("tactics"),
    techniques: mergedBuckets("techniques"),
    decoders: mergedBuckets("decoders"),
  };
  alertFacetsCache.set(key, { value, expiresAt: Date.now() + 60_000 });
  return value;
}

function alertQuery(range, { query = "", severity = "All", filters = null } = {}) {
  const filter = [];
  const must = [];
  const mustNot = [];
  if (range.from) {
    filter.push({
      range: { timestamp: { gte: range.from, lte: range.to || "now" } },
    });
  }
  if (SEVERITY_LEVEL_RANGES[severity]) {
    filter.push({ range: { "rule.level": SEVERITY_LEVEL_RANGES[severity] } });
  }
  const parsed = parseAlertQuery(query);
  if (parsed.text) {
    must.push({
      multi_match: {
        query: parsed.text.slice(0, 120),
        fields: [
          "rule.description",
          "rule.id",
          "agent.name",
          "agent.id",
          "agent.ip",
          "data.srcip",
          "data.dstip",
          "data.url",
          "decoder.name",
        ],
        type: "best_fields",
        operator: "and",
      },
    });
  }
  filter.push(...parsed.clauses);
  const structured = structuredClauses(filters);
  filter.push(...structured.filter);
  mustNot.push(...structured.mustNot);
  if (!filter.length && !must.length && !mustNot.length)
    return { match_all: {} };
  const bool = {};
  if (filter.length) bool.filter = filter;
  if (must.length) bool.must = must;
  if (mustNot.length) bool.must_not = mustNot;
  return { bool };
}

/* A rejected search must reach the user as a clear 400, never a bare
   502; an overloaded index is a retryable 503. */
function mapAlertSearchError(error) {
  if (error?.indexerStatus === 400) {
    const mapped = badFilter(
      `Search was rejected by the index. Check the field and value. ${ALERT_SEARCH_EXAMPLES}`,
    );
    return mapped;
  }
  if (error?.indexerStatus === 429) {
    const mapped = new Error(
      "Alert index is busy right now. Wait a few seconds and retry.",
    );
    mapped.statusCode = 503;
    return mapped;
  }
  return error;
}

export async function pageWazuhAlerts({
  range = {},
  pageSize = 100,
  cursor,
  query = "",
  severity = "All",
  filters = null,
} = {}) {
  const safePageSize = Math.min(200, Math.max(25, Number(pageSize) || 100));
  const filterKey = JSON.stringify({ range, query, severity, filters, pageSize: safePageSize });
  /* search_after paging, NOT scroll: every scroll search held an indexer
     scroll context for 5 minutes, polling tabs exhausted the context
     limit, and the indexer answered 429 -> dashboard 502 (2026-12-22).
     The cursor is stateless: last sort values + delivered count. */
  let searchAfter;
  let deliveredBefore = 0;
  if (cursor) {
    try {
      const decoded = JSON.parse(Buffer.from(String(cursor), "base64url").toString("utf8"));
      if (decoded.k !== filterKey || !Array.isArray(decoded.s)) throw new Error("stale");
      searchAfter = decoded.s;
      deliveredBefore = Number(decoded.d) || 0;
    } catch {
      const error = new Error("Alert results expired. Refresh the alert list to continue.");
      error.statusCode = 410;
      throw error;
    }
  }
  const body = {
    size: safePageSize,
    track_total_hits: true,
    sort: [{ timestamp: { order: "desc" } }, { _id: { order: "desc" } }],
    query: alertQuery(range, { query, severity, filters }),
  };
  if (searchAfter) body.search_after = searchAfter;
  const result = await indexerRequest("/wazuh-alerts-*/_search", body).catch(
    (error) => {
      throw mapAlertSearchError(error);
    },
  );
  const total = Number(
    (typeof result?.hits?.total === "number"
      ? result.hits.total
      : result?.hits?.total?.value) ?? 0,
  );
  const hits = result?.hits?.hits || [];
  const items = hits.map((hit) =>
    normalizeAlert({ ...(hit._source || hit), _id: hit._id }, "Wazuh"),
  );
  const delivered = deliveredBefore + items.length;
  const hasMore = items.length > 0 && delivered < total;
  let nextCursor;
  if (hasMore) {
    const lastSort = hits[hits.length - 1]?.sort;
    if (Array.isArray(lastSort) && lastSort.length) {
      nextCursor = Buffer.from(
        JSON.stringify({ k: filterKey, s: lastSort, d: delivered }),
        "utf8",
      ).toString("base64url");
    }
  }
  return {
    items,
    total,
    pageSize: safePageSize,
    hasMore: Boolean(nextCursor),
    nextCursor,
    sources: ["Wazuh"],
    eventTypes: ["alert"],
    configured: true,
  };
}

/* Offset-paginated SIEM alerts for /api/alerts (2026-11-11): one indexer
   search with from/size + track_total_hits; filters compile through the
   same alertQuery() DSL as the scroll path, facet counts come from
   aggregations, and per-status counts are resolved with bounded ids
   queries against the dashboard's own override statuses — the alert
   corpus is never pulled into Node. Pages beyond the indexer's 10k
   result window return empty items with the true total. */
export async function pageWazuhAlertsOffset({
  range = {},
  page = 1,
  pageSize = 100,
  query = "",
  severity = "All",
  filters = null,
  agent = "",
  statusById = null,
} = {}) {
  const safePage = Math.max(1, Number(page) || 1);
  const safePageSize = Math.min(500, Math.max(25, Number(pageSize) || 100));
  let mergedFilters =
    filters && typeof filters === "object" ? { ...filters } : null;
  if (agent) {
    mergedFilters = mergedFilters || {};
    if (/^\d+$/.test(agent)) {
      mergedFilters.custom = [
        ...(Array.isArray(mergedFilters.custom) ? mergedFilters.custom : []),
        { field: "agent.id", op: "is", value: agent },
      ];
    } else {
      mergedFilters.agents = [
        ...(Array.isArray(mergedFilters.agents) ? mergedFilters.agents : []),
        agent,
      ];
    }
  }
  const dsl = alertQuery(range, { query, severity, filters: mergedFilters });
  const from = (safePage - 1) * safePageSize;
  const inWindow = from < 10000;
  const result = await indexerRequest("/wazuh-alerts-*/_search", {
    from: inWindow ? from : 0,
    size: inWindow ? safePageSize : 0,
    track_total_hits: true,
    sort: [{ timestamp: { order: "desc" } }, { _id: { order: "desc" } }],
    query: dsl,
    aggs: {
      by_severity: {
        range: {
          field: "rule.level",
          ranges: [
            { key: "Critical", from: 12 },
            { key: "High", from: 8, to: 12 },
            { key: "Medium", from: 4, to: 8 },
            { key: "Low", to: 4 },
          ],
        },
      },
      // by_agent is computed separately below: a terms aggregation on
      // a text-mapped field would fail this whole search (HTTP 400)
      // whenever the window includes a 2026-11-19+ index.
    },
  }).catch((error) => {
    throw mapAlertSearchError(error);
  });
  const total = Number(
    (typeof result?.hits?.total === "number"
      ? result.hits.total
      : result?.hits?.total?.value) ?? 0,
  );
  const items = (result?.hits?.hits || []).map((hit) =>
    normalizeAlert({ ...(hit._source || hit), _id: hit._id }, "Wazuh"),
  );
  const severityBuckets = result?.aggregations?.by_severity?.buckets || [];
  const bySeverity = Object.fromEntries(
    ["Critical", "High", "Medium", "Low"].map((sev) => [
      sev,
      Number(severityBuckets.find((b) => b.key === sev)?.doc_count || 0),
    ]),
  );
  const byAgentMap = new Map();
  for (const field of ["agent.name", "agent.name.keyword"]) {
    let aggResult = null;
    try {
      aggResult = await indexerRequest("/wazuh-alerts-*/_search", {
        size: 0,
        query: dsl,
        aggs: { by_agent: { terms: { field, size: 25 } } },
      });
    } catch {
      aggResult = null; // text-mapped generation: the other pass covers it
    }
    for (const b of aggResult?.aggregations?.by_agent?.buckets || [])
      byAgentMap.set(String(b.key), (byAgentMap.get(String(b.key)) || 0) + b.doc_count);
  }
  const byAgent = [...byAgentMap.entries()]
    .map(([value, count]) => ({ value, count }))
    .sort((a, b) => b.count - a.count);

  let statusCounts = { Open: total };
  if (statusById && typeof statusById === "object") {
    const idsByStatus = new Map();
    for (const [id, st] of Object.entries(statusById)) {
      if (!st || st === "Open") continue;
      if (!idsByStatus.has(st)) idsByStatus.set(st, []);
      const list = idsByStatus.get(st);
      if (list.length < 5000) list.push(id);
    }
    statusCounts = {};
    let accounted = 0;
    for (const [st, ids] of idsByStatus) {
      let count = 0;
      for (let i = 0; i < ids.length; i += 500) {
        const idsClause = { ids: { values: ids.slice(i, i + 500) } };
        const scoped =
          dsl && dsl.bool
            ? {
                bool: {
                  ...dsl.bool,
                  filter: [...(dsl.bool.filter || []), idsClause],
                },
              }
            : dsl && dsl.match_all
              ? { bool: { filter: [idsClause] } }
              : { bool: { filter: [idsClause], must: [dsl] } };
        const r = await indexerRequest("/wazuh-alerts-*/_search", {
          size: 0,
          track_total_hits: true,
          query: scoped,
        });
        count += Number(
          (typeof r?.hits?.total === "number"
            ? r.hits.total
            : r?.hits?.total?.value) ?? 0,
        );
      }
      statusCounts[st] = count;
      accounted += count;
    }
    statusCounts.Open = Math.max(0, total - accounted);
  }

  return {
    items,
    total,
    page: safePage,
    pageSize: safePageSize,
    hasMore: safePage * safePageSize < total,
    bySeverity,
    byAgent,
    statusCounts,
    configured: true,
  };
}

async function getIndexerInventory() {
  const indexerUrl = process.env.WAZUH_INDEXER_URL;
  const indexerUser = process.env.WAZUH_INDEXER_USER;
  const indexerPass = process.env.WAZUH_INDEXER_PASS;
  if (!indexerUrl || !indexerUser || !indexerPass) return [];
  return swr("indexer-inventory", 45000, () => fetchIndexerInventory(indexerUrl, indexerUser, indexerPass));
}
async function fetchIndexerInventory(indexerUrl, indexerUser, indexerPass) {
  const credentials = Buffer.from(`${indexerUser}:${indexerPass}`).toString("base64");
  const query = { size: 5000, track_total_hits: false, _source: ["agent.id", "agent_id", "id"], sort: [{ "@timestamp": { order: "desc", unmapped_type: "date" } }], query: { match_all: {} } };
  return new Promise((resolve) => {
    let fullUrl;
    try { fullUrl = new URL(`${indexerUrl}/wazuh-states-inventory-*/_search`); } catch { resolve([]); return; }
    const req = https.request(fullUrl, {
      method: "POST",
      headers: { Authorization: `Basic ${credentials}`, "Content-Type": "application/json", Accept: "application/json" },
      ...connectorTls,
    }, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", () => {
        try {
          const parsed = JSON.parse(data);
          const items = (parsed?.hits?.hits || []).map((hit) => ({ index: String(hit._index || ""), source: hit._source || hit }));
          resolve(items);
        } catch { resolve([]); }
      });
    });
    req.on("error", () => resolve([]));
    req.setTimeout(30000, () => { req.destroy(); resolve([]); });
    req.write(JSON.stringify(query));
    req.end();
  });
}

function inventoryByAgent(records) {
  const result = new Map();
  for (const record of records) {
    const source = record?.source || {};
    const agentId = String(value(source, ["agent.id", "agent_id", "id"], ""));
    if (!agentId) continue;
    const entry = result.get(agentId) || { total: 0, packages: 0, vulnerabilities: 0, processes: 0, ports: 0, services: 0, users: 0, networks: 0, hardware: 0, os: 0, sca: 0 };
    entry.total += 1;
    const index = record.index.toLowerCase();
    if (index.includes("packages")) entry.packages += 1;
    else if (index.includes("vulnerab")) entry.vulnerabilities += 1;
    else if (index.includes("process")) entry.processes += 1;
    else if (index.includes("port")) entry.ports += 1;
    else if (index.includes("service")) entry.services += 1;
    else if (index.includes("user") || index.includes("group")) entry.users += 1;
    else if (index.includes("network")) entry.networks += 1;
    else if (index.includes("hardware")) entry.hardware += 1;
    else if (index.includes("os")) entry.os += 1;
    else if (index.includes("sca")) entry.sca += 1;
    result.set(agentId, entry);
  }
  return result;
}

export async function generateAgentCommand({ agentName, os, wazuhManagerIp, agentGroup }) {
  const groupEnv = agentGroup ? ` WAZUH_AGENT_GROUP='${agentGroup}'` : "";
  const groupMsi = agentGroup ? ` WAZUH_AGENT_GROUP='${agentGroup}'` : "";
  const groupMac = agentGroup ? ` && WAZUH_AGENT_GROUP='${agentGroup}'` : "";
  const commands = {
    "deb-amd64": [
      {
        title: "1. Download & Install agent",
        command: `wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.5-1_amd64.deb && sudo WAZUH_MANAGER='${wazuhManagerIp}' WAZUH_AGENT_NAME='${agentName}'${groupEnv} dpkg -i ./wazuh-agent_4.14.5-1_amd64.deb`,
      },
      {
        title: "2. Start agent",
        command: `sudo systemctl daemon-reload\nsudo systemctl enable wazuh-agent\nsudo systemctl start wazuh-agent`,
      },
    ],
    "deb-aarch64": [
      {
        title: "1. Download & Install agent",
        command: `wget https://packages.wazuh.com/4.x/apt/pool/main/w/wazuh-agent/wazuh-agent_4.14.5-1_arm64.deb && sudo WAZUH_MANAGER='${wazuhManagerIp}' WAZUH_AGENT_NAME='${agentName}'${groupEnv} dpkg -i ./wazuh-agent_4.14.5-1_arm64.deb`,
      },
      {
        title: "2. Start agent",
        command: `sudo systemctl daemon-reload\nsudo systemctl enable wazuh-agent\nsudo systemctl start wazuh-agent`,
      },
    ],
    "rpm-amd64": [
      {
        title: "1. Download & Install agent",
        command: `curl -o wazuh-agent-4.14.5-1.x86_64.rpm https://packages.wazuh.com/4.x/yum/wazuh-agent-4.14.5-1.x86_64.rpm && sudo WAZUH_MANAGER='${wazuhManagerIp}' WAZUH_AGENT_NAME='${agentName}'${groupEnv} rpm -ihv wazuh-agent-4.14.5-1.x86_64.rpm`,
      },
      {
        title: "2. Start agent",
        command: `sudo systemctl daemon-reload\nsudo systemctl enable wazuh-agent\nsudo systemctl start wazuh-agent`,
      },
    ],
    "rpm-aarch64": [
      {
        title: "1. Download & Install agent",
        command: `curl -o wazuh-agent-4.14.5-1.aarch64.rpm https://packages.wazuh.com/4.x/yum/wazuh-agent-4.14.5-1.aarch64.rpm && sudo WAZUH_MANAGER='${wazuhManagerIp}' WAZUH_AGENT_NAME='${agentName}'${groupEnv} rpm -ihv wazuh-agent-4.14.5-1.aarch64.rpm`,
      },
      {
        title: "2. Start agent",
        command: `sudo systemctl daemon-reload\nsudo systemctl enable wazuh-agent\nsudo systemctl start wazuh-agent`,
      },
    ],
    windows: [
      {
        title:
          "1. Download & Install agent (PowerShell - Run as Administrator)",
        command: `Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.5-1.msi -OutFile $env:tmp\\wazuh-agent.msi; msiexec.exe /i $env:tmp\\wazuh-agent.msi /q WAZUH_MANAGER='${wazuhManagerIp}' WAZUH_REGISTRATION_SERVER='${wazuhManagerIp}' WAZUH_AGENT_NAME='${agentName}'${groupMsi}`,
      },
      {
        title: "2. Start agent (PowerShell - Run as Administrator)",
        command: `NET START WazuhSvc`,
      },
    ],
    "macos-intel": [
      {
        title: "1. Download & Install agent",
        command: `curl -so wazuh-agent-4.14.5-1.intel64.pkg https://packages.wazuh.com/4.x/macos/wazuh-agent-4.14.5-1.intel64.pkg && echo "WAZUH_MANAGER='${wazuhManagerIp}' && WAZUH_AGENT_NAME='${agentName}'" > /tmp/wazuh_envs && sudo installer -pkg ./wazuh-agent-4.14.5-1.intel64.pkg -target /`,
      },
      {
        title: "2. Start agent",
        command: `sudo /Library/Ossec/bin/wazuh-control start`,
      },
    ],
    "macos-apple": [
      {
        title: "1. Download & Install agent",
        command: `curl -so wazuh-agent-4.14.5-1.arm64.pkg https://packages.wazuh.com/4.x/macos/wazuh-agent-4.14.5-1.arm64.pkg && echo "WAZUH_MANAGER='${wazuhManagerIp}' && WAZUH_AGENT_NAME='${agentName}'" > /tmp/wazuh_envs && sudo installer -pkg ./wazuh-agent-4.14.5-1.arm64.pkg -target /`,
      },
      {
        title: "2. Start agent",
        command: `sudo /Library/Ossec/bin/wazuh-control start`,
      },
    ],
  };
  return { os, agentName, wazuhManagerIp, steps: commands[os] || [] };
}

function getVeloStub() {
  if (veloStub) return veloStub;

  try {
    const configPath = path.resolve(
      process.env.VELOCIRAPTOR_API_CONFIG?.trim() || "./server/xdr-api-client.yaml",
    );
    const raw = fsSync.readFileSync(configPath, "utf8");

    // YAML se fields extract karo
    function extractField(key) {
      const idx = raw.indexOf(`${key}: |`);
      if (idx === -1) {
        const simpleIdx = raw.indexOf(`${key}:`);
        if (simpleIdx === -1) return null;
        return raw
          .slice(simpleIdx + key.length + 1)
          .split("\n")[0]
          .trim();
      }
      const afterKey = raw.slice(idx + key.length + 3);
      const lines = [];
      for (const line of afterKey.split("\n")) {
        if (line.startsWith("  ") || line.startsWith("\t")) {
          lines.push(line.trim());
        } else if (lines.length > 0) break;
      }
      return lines.join("\n");
    }

    const clientCert = Buffer.from(extractField("client_cert"));
    const clientKey = Buffer.from(extractField("client_private_key"));
    const caCert = Buffer.from(extractField("ca_certificate"));
    let apiConnection = extractField("api_connection_string");
    if (vmIp && apiConnection) {
      apiConnection = apiConnection.replace(/^[^:]+:/, `${vmIp}:`);
    }

    console.log("Cert lengths:", {
      clientCert: clientCert.length,
      clientKey: clientKey.length,
      caCert: caCert.length,
      apiConnection,
    });
    console.log("Velociraptor gRPC connecting to:", apiConnection);

    const protoPath = path.resolve(
      "./server/proto/velo-src/api/proto/api.proto",
    );
    const packageDef = protoLoader.loadSync(protoPath, {
      keepCase: true,
      longs: String,
      enums: String,
      defaults: true,
      oneofs: true,
      includeDirs: [
        path.resolve("./server/proto/velo-src"),
        path.resolve("./server/proto/velo-src/api/proto"),
      ],
    });

    const proto = grpc.loadPackageDefinition(packageDef);

    const credentials = grpc.credentials.createFromMetadataGenerator(
      (args, callback) => {
        callback(null, new grpc.Metadata());
      },
    );

    // SSL + auth combine karo
    //const sslCredentials = grpc.credentials.createSsl(caCert, clientKey, clientCert)
    const sslCredentials = grpc.credentials.createSsl(
      caCert,
      clientKey,
      clientCert,
      {
        checkServerIdentity: () => undefined,
      },
    );

    const combinedCredentials = grpc.credentials.combineChannelCredentials(
      sslCredentials,
      credentials,
    );

    veloStub = new proto.proto.API(apiConnection, combinedCredentials, {
      "grpc.ssl_target_name_override": "VelociraptorServer",
      "grpc.default_authority": "VelociraptorServer",
      "grpc.max_receive_message_length": 64 * 1024 * 1024,
      "grpc.max_send_message_length": 64 * 1024 * 1024,	
    });

    return veloStub;
  } catch (err) {
    console.log("Velociraptor gRPC init error:", err.message);
    return null;
  }
}

function grpcCall(stub, method, request = {}, timeoutMs = 10000) {
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      console.log(`Velociraptor ${method} TIMED OUT after ${timeoutMs}ms`);
      resolve(null);
    }, timeoutMs);

    stub[method](request, (err, response) => {
      clearTimeout(timer);
      if (err) {
        console.log(`Velociraptor ${method} error:`, err.code, err.message);
        resolve(null);
      } else {
        resolve(response);
      }
    });
  });
}

async function listVelociraptorClients(stub) {
  const pageSize = 1000;
  const maxClients = 100000;
  const clients = [];
  let offset = 0;
  let total = null;

  while (offset < maxClients) {
    const response = await grpcCall(stub, "ListClients", {
      offset,
      limit: pageSize,
    });
    if (!response || !Array.isArray(response.items)) return null;

    const page = response.items;
    const reportedTotal = Number(response.total);
    if (Number.isSafeInteger(reportedTotal) && reportedTotal > 0) {
      total = reportedTotal;
    }

    if (page.length === 0) {
      return total !== null && offset < total ? null : clients;
    }

    clients.push(...page);
    offset += page.length;

    if (total !== null && offset >= total) return clients;
    if (page.length < pageSize) {
      return total !== null && offset < total ? null : clients;
    }
  }

  return total !== null && offset < total ? null : clients;
}

export function velociraptor() {
  return swr("velociraptor", 45000, fetchVelociraptor);
}
async function velociraptorHealthProbe() {
  const configPath = path.resolve(
    process.env.VELOCIRAPTOR_API_CONFIG?.trim() || "./server/xdr-api-client.yaml",
  );
  if (!fsSync.existsSync(configPath)) return { configured: false, error: "Velociraptor API client config not found." };
  const stub = getVeloStub();
  if (!stub) return { configured: true, error: "Forensics engine connection failed" };
  const response = await grpcCall(stub, "ListClients", { offset: 0, limit: 1 }, 2000);
  return response ? { configured: true } : { configured: true, error: "Velociraptor health probe timed out or failed" };
}
async function fetchVelociraptor() {
  const configPath = path.resolve(
    process.env.VELOCIRAPTOR_API_CONFIG?.trim() || "./server/xdr-api-client.yaml",
  );
  if (!fsSync.existsSync(configPath)) {
    return {
      configured: false,
      clients: [],
      hunts: [],
      artifacts: [],
      error: `Velociraptor API client config not found. Set VELOCIRAPTOR_API_CONFIG to a client YAML file (expected: ${configPath}).`,
    };
  }

  const stub = getVeloStub();
  if (!stub) {
    return {
      configured: true,
      clients: [],
      hunts: [],
      artifacts: [],
      error: "Forensics engine connection failed",
    };
  }

  const [clients, huntsRes, artifactsRes] = await Promise.all([
    listVelociraptorClients(stub),
    grpcCall(stub, "ListHunts", { count: 1000 }),
    grpcCall(stub, "GetArtifacts", {}),
  ]);

  return {
    configured: true,
    clients: clients || [],
    hunts: huntsRes?.items || [],
    artifacts: artifactsRes?.items || [],
    error:
      !clients || !huntsRes || !artifactsRes
        ? "Velociraptor API returned an incomplete response"
        : undefined,
  };
}

export async function deployVelociraptorClient({
  host,
  sshUser,
  sshPassword,
  sshKey,
  sshPort = 22,
  os = "linux",
}) {
  if (!host || !sshUser)
    return { success: false, error: "host and sshUser are required" };
  if (!sshPassword && !sshKey)
    return { success: false, error: "sshPassword or sshKey is required" };

  const installerPath =
    os === "windows"
      ? path.resolve(
          process.env.VELO_INSTALLER_WINDOWS ||
            "./installers/velociraptor-windows-installer.exe",
        )
      : path.resolve(
          process.env.VELO_INSTALLER_LINUX ||
            "./installers/velociraptor-linux-installer",
        );

  if (!fsSync2.existsSync(installerPath)) {
    return {
      success: false,
      error: `Installer not found at ${installerPath}. Run 'velociraptor config repack' first.`,
    };
  }

  const remoteFilename = os === "windows" ? "velo-install.exe" : "velo-install";
  const remotePath =
    os === "windows"
      ? `C:\\Windows\\Temp\\${remoteFilename}`
      : `/tmp/${remoteFilename}`;

  return new Promise((resolve) => {
    const conn = new SSHClient();
    const timer = setTimeout(() => {
      conn.end();
      resolve({ success: false, error: "SSH connection timed out" });
    }, 30000);

    conn.on("ready", () => {
      conn.sftp((err, sftp) => {
        if (err) {
          clearTimeout(timer);
          conn.end();
          return resolve({
            success: false,
            error: `SFTP error: ${err.message}`,
          });
        }

        const readStream = fsSync2.createReadStream(installerPath);
        const writeStream = sftp.createWriteStream(remotePath);

        writeStream.on("close", () => {
          const runCmd =
            os === "windows"
              ? `${remotePath} --silent`
              : `chmod +x ${remotePath} && sudo ${remotePath} client --install`;

          conn.exec(runCmd, (execErr, stream) => {
            if (execErr) {
              clearTimeout(timer);
              conn.end();
              return resolve({
                success: false,
                error: `Exec error: ${execErr.message}`,
              });
            }

            let output = "";
            stream.on("close", (code) => {
              clearTimeout(timer);
              conn.end();
              resolve({
                success: code === 0,
                exitCode: code,
                output: output.slice(-2000), // last part only, avoid huge payloads
                error:
                  code === 0
                    ? undefined
                    : `Install script exited with code ${code}`,
              });
            });
            stream.on("data", (data) => {
              output += data.toString();
            });
            stream.stderr.on("data", (data) => {
              output += data.toString();
            });
          });
        });
        writeStream.on("error", (uploadErr) => {
          clearTimeout(timer);
          conn.end();
          resolve({
            success: false,
            error: `Upload failed: ${uploadErr.message}`,
          });
        });
        readStream.pipe(writeStream);
      });
    });

    conn.on("error", (connErr) => {
      clearTimeout(timer);
      resolve({
        success: false,
        error: `SSH connection failed: ${connErr.message}`,
      });
    });

    const authOptions = {
      host,
      port: sshPort,
      username: sshUser,
      readyTimeout: 15000,
    };
    if (sshKey) authOptions.privateKey = sshKey;
    else authOptions.password = sshPassword;

    conn.connect(authOptions);
  });
}

// IRIS dates arrive as MM/DD/YYYY (list) or ISO (export); normalize
// to ISO so the UI can format/sort. Empty/unparseable stays "".
function irisDate(value) {
  const raw = String(value || "").trim();
  if (!raw) return "";
  const m = raw.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})/);
  if (m) {
    const d = new Date(Date.UTC(Number(m[3]), Number(m[1]) - 1, Number(m[2])));
    return Number.isNaN(d.getTime()) ? "" : d.toISOString();
  }
  const t = Date.parse(raw);
  return Number.isFinite(t) ? new Date(t).toISOString() : "";
}

export function iris(_range = {}) {
  return swr("iris-cases", 30000, fetchIris);
}
async function fetchIris() {
  if (!configured("iris"))
    return { configured: false, cases: [], error: "Case Management not configured" };

  const irisUrl = baseUrl("iris");
  const irisToken = token("iris");
  const path = process.env.IRIS_CASES_PATH || "/manage/cases/list";

  return new Promise((resolve) => {
    const fullUrl = new URL(`${irisUrl}${path}`);
    const isHttps = fullUrl.protocol === "https:";
    const transport = isHttps ? https : http;

    const reqOptions = {
      hostname: fullUrl.hostname,
      port: fullUrl.port || (isHttps ? 443 : 80),
      path: fullUrl.pathname + fullUrl.search,
      method: "GET",
      headers: {
        accept: "application/json",
        Authorization: `Bearer ${irisToken}`,
      },
      ...connectorTls,
      timeout: timeoutMs,
    };

    const req = transport.request(reqOptions, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", async () => {
        try {
          const payload = JSON.parse(data);
          const items = array(payload, ["data", "cases", "items"]);
          resolve({
            configured: true,
            cases: items.map((item) => {
              const openDate = irisDate(item.case_open_date || item.open_date || item.created_at);
              const closeDate = irisDate(item.case_close_date || item.close_date || item.closed_at);
              return {
                id: String(item.case_id || item.id || ""),
                title: String(item.case_name || item.title || ""),
                classification: String(item.classification_name || item.classification?.name || item.classification || "Unclassified"),
                severity: String(item.severity_name || item.severity?.name || item.case_severity || item.priority || "Medium"),
                priority: String(item.severity_name || item.severity?.name || item.case_severity || item.priority || "Medium"),
                assignee: String(item.owner || item.assignee || "Unassigned"),
                status: String(item.state_name || item.status || "Open"),
                // IRIS list carries case_open_date (MM/DD/YYYY); the
                // list mapping used to drop it, so Incidents showed
                // Open Date "Unavailable" and Recent sort had no field.
                createdAt: openDate,
                openDate,
                closeDate,
                updatedAt: closeDate || openDate,
              };
            }).sort((a, b) => String(b.createdAt || "").localeCompare(String(a.createdAt || ""))),
            error: undefined,
          });
        } catch {
          resolve({
            configured: true,
            cases: [],
            error: "Case Management response parse failed",
          });
        }
      });
    });

    req.on("error", (err) =>
      resolve({ configured: true, cases: [], error: err.message }),
    );
    req.on("timeout", () => {
      req.destroy();
      resolve({ configured: true, cases: [], error: "Case Management request timed out" });
    });
    req.end();
  });
}

export async function irisCatalog() {
  if (!configured("iris")) return { configured: false, classifications: [], severities: [], error: "Case Management not configured" };
  const [classificationResult, severityResult] = await Promise.all([
    getJson("iris", process.env.IRIS_CLASSIFICATIONS_PATH || "/manage/case-classifications/list"),
    getJson("iris", process.env.IRIS_SEVERITIES_PATH || "/manage/severities/list"),
  ]);
  const pick = (result) => array(result.payload, ["data", "classifications", "severities", "items"]).map((item) => ({
    id: String(item.id || item.classification_id || item.severity_id || item.value || ""),
    label: String(item.name || item.label || item.classification_name || item.severity_name || item.title || ""),
  })).filter((item) => item.id && item.label);
  return {
    configured: true,
    classifications: pick(classificationResult),
    severities: pick(severityResult),
    error: classificationResult.error || severityResult.error,
  };
}

export async function irisCreateClassification({
  name,
  nameExpanded,
  description,
}) {
  if (!configured("iris"))
    return { configured: false, error: "Case Management not configured" };
  const result = await postJson(
    "iris",
    process.env.IRIS_CLASSIFICATIONS_CREATE_PATH ||
      "/manage/case-classifications/add",
    {
      name,
      name_expanded: nameExpanded,
      description,
    },
  );
  if (result.error) return result;

  const created =
    result.result?.data || result.result?.result?.data || result.result || {};
  const id = String(
    created.id || created.classification_id || created.case_classification_id || "",
  );
  if (!id) {
    const catalog = await irisCatalog();
    const match = catalog.classifications?.find(
      (item) => item.label.toLowerCase() === name.toLowerCase(),
    );
    if (match) {
      return { configured: true, classification: match };
    }
    return {
      configured: true,
      error:
        "IRIS accepted the classification, but its ID is not yet available in the classification catalog.",
    };
  }
  return {
    configured: true,
    classification: {
      id,
      label: String(created.name || name),
    },
  };
}

const wazuhResultCache = new Map();
const wazuhResultInFlight = new Map();
const wazuhResultCacheMs = Number(process.env.CONNECTOR_RESULT_CACHE_TTL_MS || 30000);

export function wazuh(range = {}, options = {}) {
  const alertLimit = Math.max(
    1,
    Math.min(MAX_DASHBOARD_SAMPLE_SIZE, Number(options.alertLimit || process.env.INDEXER_ALERT_FETCH_LIMIT || MAX_DASHBOARD_SAMPLE_SIZE)),
  );
  return swr(`wazuh:${bucketRangeKey(range)}|${alertLimit}`, wazuhResultCacheMs,
    () => fetchWazuh(range, { alertLimit }));
}

// Fetch full case detail from IRIS: description, SOC ID, customer, dates, notes, IOCs, assets, timeline.
// Uses /case/export which IRIS docs mark as "can take a very long time" for huge cases, so we only
// call it when a user opens a specific case detail dialog — never in the list view.
export async function irisCaseDetail(caseId) {
  if (!configured("iris"))
    return { configured: false, error: "Case Management not configured" };

  const irisUrl = baseUrl("iris");
  const irisToken = token("iris");
  const path = `/manage/cases/export?cid=${encodeURIComponent(caseId)}`;

  return new Promise((resolve) => {
    const fullUrl = new URL(`${irisUrl}${path}`);
    const isHttps = fullUrl.protocol === "https:";
    const transport = isHttps ? https : http;

    const reqOptions = {
      hostname: fullUrl.hostname,
      port: fullUrl.port || (isHttps ? 443 : 80),
      path: fullUrl.pathname + fullUrl.search,
      method: "GET",
      headers: {
        accept: "application/json",
        Authorization: `Bearer ${irisToken}`,
      },
      ...connectorTls,
      timeout: Math.max(timeoutMs, 20000), // export can be slow; give it more room than other calls
    };

    const req = transport.request(reqOptions, (res) => {
      let data = "";
      res.on("data", (chunk) => (data += chunk));
      res.on("end", async () => {
        try {
          const payload = JSON.parse(data);
          const c = payload.data?.case || {};
          const notes = Array.isArray(payload.data?.notes)
            ? payload.data.notes
            : [];
          const iocs = Array.isArray(payload.data?.iocs)
            ? payload.data.iocs
            : [];
          const assets = Array.isArray(payload.data?.assets)
            ? payload.data.assets
            : [];
          const timeline = Array.isArray(payload.data?.timeline)
            ? payload.data.timeline
            : [];
          resolve({
            configured: true,
            detail: {
              description: String(c.description || ""),
              socId: String(c.soc_id || ""),
              client: String(c.for_customer || ""),
              openDate: irisDate(c.case_open_date || c.open_date),
              closeDate: irisDate(c.case_close_date || c.close_date),
              notes: notes.map((n) => ({
                id: String(n.note_id || ""),
                title: String(n.note_title || ""),
                content: String(n.note_content || ""),
                createdAt: String(n.note_creationdate || ""),
                updatedAt: String(n.note_lastupdate || ""),
                group: String(n.group_title || ""),
              })),
              iocs: iocs.map((i) => ({
                id: String(i.ioc_id || ""),
                value: String(i.ioc_value || ""),
                type: String(i.type_name || ""),
                description: String(i.ioc_description || ""),
                tlp: String(i.tlp_name || ""),
              })),
              assets: assets.map((a) => ({
                id: String(a.asset_id || ""),
                name: String(a.asset_name || ""),
                type: String(a.type || ""),
                ip: String(a.asset_ip || ""),
                domain: String(a.asset_domain || ""),
                compromised: a.asset_compromise_status === "Compromised",
                status: String(a.asset_compromise_status || ""),
              })),
              timeline: timeline.map((t) => ({
                id: String(t.event_id || ""),
                title: String(t.event_title || ""),
                date: String(t.event_date_wtz || t.event_date || ""),
                category: String(t.category || ""),
                content: String(t.event_content || ""),
                source: String(t.event_source || ""),
              })),
            },
            error: undefined,
          });
        } catch {
          // IRIS v3 deployments may not expose the legacy export endpoint. Fall
          // back to the configured case list and the supported notes endpoint so
          // opening a case in the UI still works on those installations.
          const listResult = await getJson(
            "iris",
            process.env.IRIS_CASES_PATH || "/manage/cases/list",
          );
          const listedCases = array(listResult.payload, ["data", "cases"]);
          const listed = listedCases.find(
            (item) => String(item.case_id || item.id || "") === String(caseId),
          );
          const notesResult = await getJson(
            "iris",
            `/case/notes/directories/filter?cid=${encodeURIComponent(caseId)}`,
          );
          const directories = array(notesResult.payload, ["data", "directories"]);
          const notes = directories.flatMap((directory) =>
            array(directory, ["notes"]).map((note) => ({
              id: String(note.note_id || note.id || ""),
              title: String(note.note_title || note.title || ""),
              content: String(note.note_content || note.content || ""),
              createdAt: String(note.note_creationdate || note.created_at || ""),
              updatedAt: String(note.note_lastupdate || note.updated_at || ""),
              group: String(directory.name || directory.title || ""),
            })),
          );
          if (!listed && !notes.length) {
            resolve({ configured: true, error: "Case detail unavailable" });
            return;
          }
          resolve({
            configured: true,
            detail: {
              description: String(listed?.description || ""),
              socId: String(listed?.soc_id || ""),
              client: String(listed?.for_customer || listed?.customer || ""),
              openDate: irisDate(listed?.case_open_date || listed?.open_date || listed?.created_at),
              closeDate: irisDate(listed?.case_close_date || listed?.close_date || listed?.closed_at),
              notes,
              iocs: [],
              assets: [],
              timeline: [],
            },
            error: undefined,
          });
        }
      });
    });

    req.on("error", (err) => resolve({ configured: true, error: err.message }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ configured: true, error: "Case export timed out" });
    });
    req.end();
  });
}

// Adds a note to an IRIS case. IRIS requires notes to live in a directory; we reuse (or create) a
// directory named "XDR" per case so notes created from this app are grouped together
// (a legacy "Luckyone XDR" directory, when present, is reused instead of creating a new one).

export async function irisAddNote(caseId, noteTitle, noteContent) {
  if (!configured("iris"))
    return { configured: false, error: "Case Management not configured" };

  // 1. List existing note directories for this case; reuse an existing app directory if present.
  const dirList = await getJson(
    "iris",
    `/case/notes/directories/filter?cid=${encodeURIComponent(caseId)}`,
  );
  const dirs = array(dirList.payload, ["data"]);
  const existing = dirs.find((d) => d.name === "XDR") || dirs.find((d) => d.name === "Luckyone XDR");
  let directoryId = existing?.id || null;

  if (!directoryId) {
    const created = await postJson(
      "iris",
      `/case/notes/directories/add?cid=${encodeURIComponent(caseId)}`,
      { name: "XDR", parent_id: null },
    );
    if (created.error) return { configured: true, error: created.error };
    directoryId = created.result?.data?.id;
  }
  if (!directoryId)
    return {
      configured: true,
      error: "Could not resolve or create notes directory",
    };

  const noteResult = await postJson(
    "iris",
    `/case/notes/add?cid=${encodeURIComponent(caseId)}`,
    {
      note_title: noteTitle || "Untitled note",
      note_content: noteContent || "",
      directory_id: directoryId,
    },
  );
  if (noteResult.error) return { configured: true, error: noteResult.error };
  const n = noteResult.result?.data || {};
  return {
    configured: true,
    note: {
      id: String(n.note_id || ""),
      title: String(n.note_title || ""),
      content: String(n.note_content || ""),
      createdAt: String(n.note_creationdate || ""),
      updatedAt: String(n.note_lastupdate || ""),
      group: existing?.name || "XDR",
    },
  };
}
// Adds an IOC to an IRIS case. ioc_type_id and ioc_tlp_id are numeric IDs in IRIS — since we don't
// have a live type/TLP catalog wired up, we accept a type name and map common ones; unmapped types
// fall back to a safe default (id 91 = "other", tlp 1 = white) so the call doesn't hard-fail.
const IOC_TYPE_ID_MAP = {
  ip: 76,
  ipv4: 76,
  domain: 20,
  url: 141,
  md5: 90,
  sha1: 111,
  sha256: 113,
  email: 22,
  account: 4,
  filename: 143,
  process: 4,
  other: 91,
};
const IOC_TLP_ID_MAP = { white: 1, green: 4, amber: 2, red: 3 };

export async function irisAddIOC(
  caseId,
  { value, type = "other", description = "", tlp = "amber" },
) {
  if (!configured("iris"))
    return { configured: false, error: "Case Management not configured" };
  if (!value) return { configured: true, error: "IOC value is required" };

  const result = await postJson(
    "iris",
    `/manage/cases/ioc/add?cid=${encodeURIComponent(caseId)}`,
    {
      ioc_type_id: IOC_TYPE_ID_MAP[type.toLowerCase()] || IOC_TYPE_ID_MAP.other,
      ioc_tlp_id: IOC_TLP_ID_MAP[tlp.toLowerCase()] || IOC_TLP_ID_MAP.amber,
      ioc_value: value,
      ioc_description: description,
      ioc_tags: "",
      custom_attributes: {},
    },
  );
  if (result.error) return { configured: true, error: result.error };
  const i = result.result?.data || {};
  return {
    configured: true,
    ioc: {
      id: String(i.ioc_id || ""),
      value: String(i.ioc_value || ""),
      type: String(i.ioc_type?.type_name || type),
      description: String(i.ioc_description || ""),
      tlp: tlp,
    },
  };
}

// Creates a real case inside IRIS (not just local). IRIS's /case/add needs a numeric customer_id —
// since we don't have a live customer catalog wired up, we default to customer_id 1 (IRIS's default
// "Default Customer" in a fresh install) unless one is passed in.
export async function irisCreateCase({
  title,
  description = "",
  assignee = "",
  client = "",
  socId = "",
  customerId = null,
  classificationId = "",
  severityId = "",
}) {
  if (!configured("iris"))
    return { configured: false, error: "Case Management not configured" };
  if (!title) return { configured: true, error: "Case title is required" };

  const payload = {
    case_name: title,
    case_description: description || title,
    case_customer:
      customerId || Number(process.env.IRIS_DEFAULT_CUSTOMER_ID || 1),
    case_soc_id: socId || "",
    case_tags: "",
    ...(classificationId ? { classification_id: Number(classificationId) || classificationId } : {}),
    ...(severityId ? { case_severity_id: Number(severityId) || severityId } : {}),
  };
  const result = await postJson(
    "iris",
    process.env.IRIS_CASE_CREATE_PATH || "/manage/cases/add",
    payload,
  );
  if (result.error) return { configured: true, error: result.error };

  const c = result.result?.data || {};
  return {
    configured: true,
    case: {
      id: String(c.case_id || ""),
      title: String(c.case_name || title),
      priority: "Medium",
      classification: "Unclassified",
      severity: "Medium",
      assignee: assignee || "Unassigned",
      status: "Open",
      createdAt: String(c.open_date || new Date().toISOString()),
      updatedAt: String(c.open_date || new Date().toISOString()),
      client: client || "",
      socId: socId || "",
    },
  };
}

async function putRaw(name, route, content, contentType = "application/octet-stream") {
  if (!configured(name)) return { configured: false, error: `${name} connector is not configured.` };
  let auth;
  try {
    auth = await authHeadersFor(name);
  } catch (error) {
    return { configured: true, error: error.message };
  }
  const bodyBuffer = Buffer.from(String(content ?? ""), "utf8");
  return new Promise((resolve) => {
    const url = new URL(`${baseUrl(name)}${route}`);
    const isHttps = url.protocol === "https:";
    const req = (isHttps ? https : http).request(
      {
        hostname: url.hostname,
        port: url.port || (isHttps ? 443 : 80),
        path: url.pathname + url.search,
        method: "PUT",
        headers: {
          accept: "application/json",
          "content-type": contentType,
          "content-length": bodyBuffer.length,
          ...auth,
        },
        ...connectorTls,
        timeout: timeoutMs,
      },
      (res) => {
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => {
          let result = {};
          try { result = data ? JSON.parse(data) : {}; } catch { result = { raw: data }; }
          if (res.statusCode >= 400)
            resolve({ configured: true, error: `${name} returned ${res.statusCode}: ${JSON.stringify(result).slice(0, 400)}` });
          else resolve({ configured: true, result });
        });
      },
    );
    req.on("error", (error) => resolve({ configured: true, error: error.message }));
    req.on("timeout", () => {
      req.destroy();
      resolve({ configured: true, error: `${name} request timed out.` });
    });
    req.end(bodyBuffer);
  });
}

const healthCache = new Map();
const healthCacheMs = 15000;

/** Perform a lightweight authenticated GET so the UI can distinguish
 * "configured" from actually reachable. Results are cached briefly so a
 * dashboard refresh cannot overload provider APIs.
 */
export async function checkConnectorHealth(name) {
  const now = Date.now();
  const cached = healthCache.get(name);
  if (cached && now - cached.checkedAt < healthCacheMs) return cached;
  // MISP health probing is deferred to the next release.
  // if (name === "misp") {
  //   if (!configured(name) || !token(name)) {
  //     const result = { provider: name, status: "Not configured", configured: false, checkedAt: now };
  //     healthCache.set(name, result);
  //     return result;
  //   }
  //   const probe = await postJson(
  //     name,
  //     process.env.MISP_ATTRIBUTES_SEARCH_PATH || "/attributes/restSearch",
  //     { returnFormat: "json", value: "example.com", limit: 1 },
  //   );
  //   const result = probe.error
  //     ? { provider: name, status: "Error", configured: true, message: probe.error, checkedAt: now }
  //     : { provider: name, status: "Connected", configured: true, checkedAt: now };
  //   healthCache.set(name, result);
  //   return result;
  // }
  if (name === "virustotal") {
    if (!process.env.VIRUSTOTAL_API_KEY) {
      const result = { provider: name, status: "Not configured", configured: false, checkedAt: now };
      healthCache.set(name, result);
      return result;
    }
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 2000);
      const response = await fetch("https://www.virustotal.com/api/v3/domains/example.com", {
        headers: { accept: "application/json", "x-apikey": process.env.VIRUSTOTAL_API_KEY },
        signal: controller.signal,
      });
      clearTimeout(timer);
      const result = response.ok
        ? { provider: name, status: "Connected", configured: true, checkedAt: now }
        : { provider: name, status: "Error", configured: true, message: `VirusTotal returned ${response.status}`, checkedAt: now };
      healthCache.set(name, result);
      return result;
    } catch (error) {
      const result = { provider: name, status: "Error", configured: true, message: error instanceof Error ? error.message : String(error), checkedAt: now };
      healthCache.set(name, result);
      return result;
    }
  }
  if (name === "velociraptor") {
    const response = await velociraptorHealthProbe();
    const result = !response.configured
      ? { provider: name, status: "Not configured", configured: false, message: response.error, checkedAt: now }
      : response.error
        ? { provider: name, status: "Error", configured: true, message: response.error, checkedAt: now }
        : { provider: name, status: "Connected", configured: true, checkedAt: now };
    healthCache.set(name, result);
    return result;
  }
  if (localConfigured(name) && !configured(name)) {
    const paths = name === "zeek"
      ? [process.env.ZEEK_LOG_DIR || "/opt/zeek/logs/current"]
      : [process.env.SURICATA_EVE_PATH || "/var/log/suricata/eve.json"];
    const readable = paths.every((item) => {
      try { fsSync.accessSync(item, fsSync.constants.R_OK); return true; } catch { return false; }
    });
    const result = { provider: name, status: readable ? "Connected" : "Error", configured: true, ...(readable ? {} : { message: "Local telemetry path is not readable." }), checkedAt: now };
    healthCache.set(name, result);
    return result;
  }
  if (!configured(name)) {
    const result = { provider: name, status: "Not configured", configured: false, checkedAt: now };
    healthCache.set(name, result);
    return result;
  }
  const routes = {
    wazuh: process.env.WAZUH_AGENTS_PATH || "/agents?limit=1",
    velociraptor: process.env.VELOCIRAPTOR_CLIENTS_PATH || "/clients?limit=1",
    iris: process.env.IRIS_CASES_PATH || "/cases?limit=1",
    shuffle: process.env.SHUFFLE_WORKFLOWS_PATH || "/api/v1/workflows?limit=1",
    zeek: process.env.ZEEK_EVENTS_PATH || "/events?limit=1",
    suricata: process.env.SURICATA_ALERTS_PATH || "/alerts?limit=1",
  };
  const response = await getJson(name, routes[name] || "/", { timeoutMs: 2000 });
  const result = response.error
    ? { provider: name, status: "Error", configured: true, message: response.error, checkedAt: now }
    : { provider: name, status: "Connected", configured: true, checkedAt: now };
  healthCache.set(name, result);
  return result;
}


const HIDDEN_PROVIDERS = new Set (["zeek", "suricata"]);


let healthSnapshot = null; // { at, items }
let healthFlight = null;
export async function checkAllConnectorHealth(names, { refresh = false } = {}) {
  if (healthSnapshot && !refresh) {
    if (Date.now() - healthSnapshot.at >= 20000 && !healthFlight) {
      checkAllConnectorHealth(names, { refresh: true }).catch(() => {});
    }
    return healthSnapshot.items;
  }
  if (healthFlight) return refresh ? healthFlight : (healthSnapshot?.items ?? healthFlight);
  healthFlight = (async () => {
    const items = await probeAllConnectorHealth(names);
    healthSnapshot = { at: Date.now(), items };
    return items;
  })().finally(() => { healthFlight = null; });
  return healthFlight;
}
async function probeAllConnectorHealth(names) {
  return Promise.all(
    names
      .filter((name) => !HIDDEN_PROVIDERS.has(name))
      .map(async (name) => {
        try {
          return await checkConnectorHealth(name);
        } catch (error) {
          return {
            provider: name,
            status: "Error",
            configured: configured(name),
            message: error instanceof Error ? error.message : String(error),
            checkedAt: Date.now(),
          };
        }
      }),
  );
}

export async function irisUpdateCase(caseId, input = {}) {
  if (!configured("iris"))
    return { configured: false, error: "Case Management not configured" };
  if (!caseId) return { configured: true, error: "Case id is required" };

  const payload = {
    case_id: caseId,
    ...(input.status ? { case_status: input.status, status: input.status } : {}),
    ...(input.assignee ? { case_owner: input.assignee, owner: input.assignee } : {}),
  };
  const template = input.status === "Closed"
    ? process.env.IRIS_CASE_CLOSE_PATH || "/manage/cases/close/{case_id}"
    : process.env.IRIS_CASE_UPDATE_PATH || "/manage/cases/update/{case_id}";
  const route = template.includes("{case_id}")
    ? template.replace("{case_id}", encodeURIComponent(caseId))
    : `${template.replace(/\/$/, "")}/${encodeURIComponent(caseId)}`;
  const result = await postJson("iris", route, input.status === "Closed" ? {} : payload);
  if (result.error) return { configured: true, error: result.error };
  return { configured: true, result: result.result };
}

// Adds an asset to an IRIS case. asset_type_id is numeric in IRIS's asset-type catalog; we default
// to a generic "Other" style type since we don't have the live catalog. IRIS accepts the ID as a
// string in the payload per the API spec.
export async function irisAddAsset(
  caseId,
  { name, type = "", ip = "", domain = "", description = "" },
) {
  if (!configured("iris"))
    return { configured: false, error: "Case Management not configured" };
  if (!name) return { configured: true, error: "Asset name is required" };

  const result = await postJson(
    "iris",
    `/manage/cases/assets/add?cid=${encodeURIComponent(caseId)}`,
    {
      asset_name: name,
      asset_type_id: "9", // "Windows - Computer" in IRIS's default catalog; safest common default
      asset_domain: domain,
      asset_ip: ip,
      asset_info: "",
      asset_description: description,
      asset_tags: "",
      custom_attributes: {},
    },
  );
  if (result.error) return { configured: true, error: result.error };
  const a = result.result?.data || {};
  return {
    configured: true,
    asset: {
      id: String(a.asset_id || ""),
      name: String(a.asset_name || name),
      type: String(a.asset_type?.asset_name || type || "Unspecified"),
      ip: String(a.asset_ip || ip),
      domain: String(a.asset_domain || domain),
      compromised: false,
      status: "Not Compromised",
    },
  };
}

export function shuffle() {
  return swr("shuffle-workflows", 45000, fetchShuffle);
}
async function fetchShuffle() {
  const result = await getJson(
    "shuffle",
    process.env.SHUFFLE_WORKFLOWS_PATH || "/api/v1/workflows",
  );
  return {
    configured: configured("shuffle"),
    playbooks: array(result.payload, ["data", "workflows", "results"]).map(
      (item) => ({
        id: String(value(item, ["id", "workflow_id"], "")),
        name: String(value(item, ["name", "workflow_name"], "")),
        enabled: value(item, ["enabled", "active"], true) !== false,
      }),
    ),
    error: result.error,
  };
}

/* Structured event filter for the unified /api/events path (Alerts tab,
   network sources). Compiles the same filter object the SIEM path compiles
   to indexer DSL (AlertFilters.filtersToApi) into a predicate over
   normalized network events, so Zeek/Suricata items are filtered over the
   full parsed set instead of being silently ignored. Fields a network
   event does not carry (agent, MITRE, decoder) match nothing when a value
   filter is set, and satisfy not_exists / is_not — the same semantics the
   indexer gives documents that lack the field. */
function compileEventFilter(ef) {
  const s = ef.structured && typeof ef.structured === "object" ? ef.structured : {};
  const sev = String(ef.severity || "").trim().toLowerCase();
  const evt = String(ef.eventType || "").trim().toLowerCase();
  const inSet = (set, v) =>
    !Array.isArray(set) || !set.length ||
    (v !== undefined && v !== null && v !== "" && set.map(String).includes(String(v)));
  const anyInSet = (set, vals) =>
    !Array.isArray(set) || !set.length ||
    (vals || []).some((v) => set.map(String).includes(String(v)));
  const fieldVal = (e, field) => {
    switch (field) {
      case "data.srcip": return e.srcIp;
      case "data.dstip": return e.dstIp;
      case "data.srcport": return e.srcPort;
      case "data.dstport": return e.dstPort;
      case "rule.id": return e.raw?.alert?.signature_id;
      case "rule.description": return e.signature || e.service || "";
      case "rule.groups": return e.category ? [e.category] : [];
      default: return undefined;
    }
  };
  const customOk = (e, c) => {
    const v = fieldVal(e, c?.field);
    const val = c?.value;
    switch (c?.op) {
      case "exists":
        return v !== undefined && v !== null && v !== "" && (!Array.isArray(v) || v.length > 0);
      case "not_exists":
        return v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length);
      case "contains":
        return v !== undefined && v !== null &&
          String(Array.isArray(v) ? v.join(" ") : v).toLowerCase().includes(String(val || "").toLowerCase());
      case "is_not":
        return Array.isArray(v)
          ? !v.map(String).includes(String(val))
          : v === undefined || v === null || String(v).toLowerCase() !== String(val || "").toLowerCase();
      case "is":
      default: {
        if (Array.isArray(v)) return v.map(String).includes(String(val));
        if (v === undefined || v === null || v === "") return false;
        if (typeof v === "number" && /^-?\d+(\.\d+)?$/.test(String(val))) return Number(v) === Number(val);
        return String(v).toLowerCase() === String(val || "").toLowerCase();
      }
    }
  };
  return (e, kind) => {
    const band = String(e.severity || (kind === "zeek" ? "Low" : "Info"));
    if (sev && sev !== "all" && band.toLowerCase() !== sev) return false;
    if (evt && evt !== "all" && String(e.eventType || "").toLowerCase() !== evt) return false;
    if (!inSet(s.severities, band)) return false;
    if (Array.isArray(s.agents) && s.agents.length) return false;
    if (!inSet(s.ruleIds, fieldVal(e, "rule.id"))) return false;
    if (!anyInSet(s.groups, fieldVal(e, "rule.groups"))) return false;
    if (Array.isArray(s.tactics) && s.tactics.length) return false;
    if (Array.isArray(s.techniques) && s.techniques.length) return false;
    if (Array.isArray(s.decoders) && s.decoders.length) return false;
    if (!inSet(s.srcIps, e.srcIp)) return false;
    if (!inSet(s.dstIps, e.dstIp)) return false;
    if (!inSet(s.srcPorts, e.srcPort)) return false;
    if (!inSet(s.dstPorts, e.dstPort)) return false;
    if (s.ruleText) {
      const hay = [e.signature, e.category, e.service, e.protocol, e.query, e.uri, e.eventType]
        .filter(Boolean).join(" ").toLowerCase();
      if (!hay.includes(String(s.ruleText).toLowerCase())) return false;
    }
    if (Array.isArray(s.custom))
      for (const c of s.custom.slice(0, 25)) if (!customOk(e, c)) return false;
    return true;
  };
}

async function fetchNetwork(range = {}, options = {}) {
  const limit = options.limit;
  const offset = options.offset;
  // Full-window aggregation callers (Overview breakdown/timeline) must
  // count EVERY event in the window, not the returned page. Local
  // sources already hold the full filtered set in memory; API-only
  // sources are asked for the maximum page and flagged if truncated.
  const fullAggregates = Boolean(options.fullAggregates || options.bucketCounts);
  const apiLimit = fullAggregates ? MAX_DASHBOARD_SAMPLE_SIZE : limit;
  // Local logs configured => the bridge API URLs are redundant self-calls
  // (they 401 and add latency); only use the API when no local source exists.
  const [zeek, suricata, localZeekRaw, localSuricataRaw] = await Promise.all([
    configured("zeek") && !localConfigured("zeek")
      ? getJson("zeek", withLimit(withTimeRange(process.env.ZEEK_EVENTS_PATH || "/events", range), apiLimit, fullAggregates ? 0 : offset))
      : Promise.resolve({ configured: false, payload: {} }),
    configured("suricata") && !localConfigured("suricata")
      ? getJson("suricata", withLimit(withTimeRange(process.env.SURICATA_ALERTS_PATH || "/alerts", range), apiLimit, fullAggregates ? 0 : offset))
      : Promise.resolve({ configured: false, payload: {} }),
    localConfigured("zeek") ? localZeekEvents() : Promise.resolve([]),
    localConfigured("suricata") ? localSuricataEvents() : Promise.resolve([]),
  ]);
  const localZeekPrepared = await preparedLocalEvents(localZeekRaw, "zeek", normalizeZeekEvent);
  const localSuricataPrepared = await preparedLocalEvents(localSuricataRaw, "suricata", normalizeSuricataEvent);
  const apiZeek = array(zeek.payload, ["items", "data", "events", "results"]).map(normalizeZeekEvent).filter((event) => inRange(event.time, range));
  const apiSuricata = array(suricata.payload, ["items", "data", "alerts", "events"]).map(normalizeSuricataEvent).filter((event) => inRange(event.time, range));
  const eventLimit = Number.isFinite(limit) ? Math.max(1, Math.min(MAX_DASHBOARD_SAMPLE_SIZE, limit)) : MAX_DASHBOARD_SAMPLE_SIZE;
  const byTimeDesc = (a, b) => String(b.time || "").localeCompare(String(a.time || ""));
  const q = String(options.q || "").trim().toLowerCase();
  const matchEF = options.eventFilter && typeof options.eventFilter === "object" ? compileEventFilter(options.eventFilter) : null;
  const matchQ = (e) => !q || [e.srcIp, e.dstIp, e.srcPort, e.dstPort, e.protocol, e.service, e.connState, e.query, e.uri, e.method, e.userAgent, e.signature, e.category, e.eventType, e.severity, e.time, e["id.orig_h"], e["id.resp_h"], e["id.orig_p"], e["id.resp_p"], e.raw ? Object.values(e.raw).join(" ") : ""].join(" ").toLowerCase().includes(q);
  // API and local sources are mutually exclusive per source above. Local
  // events arrive prepared (normalized/sorted/deduped once per telemetry
  // refresh); API events retain the previous sort/dedupe behavior.
  const zeekAll = apiZeek.length
    ? dedupeNetworkEvents([...apiZeek, ...localZeekPrepared].sort(byTimeDesc), Number.MAX_SAFE_INTEGER)
    : localZeekPrepared;
  const suricataAll = apiSuricata.length
    ? dedupeNetworkEvents([...apiSuricata, ...localSuricataPrepared].sort(byTimeDesc), Number.MAX_SAFE_INTEGER)
    : localSuricataPrepared;
  const zeekFiltered = await filterNetworkEventsChunked(
    zeekAll,
    (e) => inRange(e.time, range) && matchQ(e) && (!matchEF || matchEF(e, "zeek")),
  );
  const suricataFiltered = await filterNetworkEventsChunked(
    suricataAll,
    (e) => inRange(e.time, range) && matchQ(e) && (!matchEF || matchEF(e, "suricata")),
  );
  const zeekEvents = zeekFiltered.slice(offset || 0, (offset || 0) + eventLimit);
  const suricataEvents = suricataFiltered.slice(offset || 0, (offset || 0) + eventLimit);
  // Aggregation inputs: the full filtered window when requested, else
  // the returned page (legacy behaviour for list-style callers).
  const aggZeek = fullAggregates ? zeekFiltered : zeekEvents;
  const aggSuricata = fullAggregates ? suricataFiltered : suricataEvents;
  const suricataBySeverity = {};
  for (const ev of aggSuricata) {
    const k = ev.severity || "Info";
    suricataBySeverity[k] = (suricataBySeverity[k] || 0) + 1;
  }
  let zeekNxdomain = 0;
  for (const e of aggZeek)
    if (String(e.rcode || "").toUpperCase() === "NXDOMAIN") zeekNxdomain += 1;
  // Per-bucket counts over the full window for the Overview timeline,
  // so network series are not capped at a sampled page either.
  let bucketCounts = null;
  if (options.bucketCounts) {
    const { startMs, endMs, bucketMs } = options.bucketCounts;
    const count = Math.max(1, Math.min(10000, Math.ceil((endMs - startMs) / bucketMs)));
    bucketCounts = Array.from({ length: count }, () => ({
      suricata: 0, zeek: 0, critical: 0, high: 0, medium: 0, low: 0,
    }));
    const tally = async (events, kind) => {
      for (let i = 0; i < events.length; i += 5000) {
        for (const event of events.slice(i, i + 5000)) {
          const t = Date.parse(event.time);
          if (!Number.isFinite(t) || t < startMs || t >= endMs) continue;
          const idx = Math.min(count - 1, Math.floor((t - startMs) / bucketMs));
          bucketCounts[idx][kind] += 1;
          const sev = String(event.severity || "").toLowerCase();
          if (bucketCounts[idx][sev] !== undefined) bucketCounts[idx][sev] += 1;
        }
        await yieldLoop();
      }
    };
    await tally(suricataFiltered, "suricata");
    await tally(zeekFiltered, "zeek");
  }
  const apiTruncated = fullAggregates && (
    (apiZeek.length && Number(zeek.payload?.total || 0) > zeekFiltered.length) ||
    (apiSuricata.length && Number(suricata.payload?.total || 0) > suricataFiltered.length));
  return {
    zeek: {
      configured: configured("zeek") || localConfigured("zeek") || localZeekPrepared.length > 0,
      events: zeekEvents,
      total: Math.max(Number(zeek.payload?.total || 0), zeekFiltered.length),
      hasMore: (offset || 0) + eventLimit < Math.max(Number(zeek.payload?.total || 0), zeekFiltered.length),
    },
    suricata: {
      configured: configured("suricata") || localConfigured("suricata") || localSuricataPrepared.length > 0,
      alerts: suricataEvents,
      total: Math.max(Number(suricata.payload?.total || 0), suricataFiltered.length),
      hasMore: (offset || 0) + eventLimit < Math.max(Number(suricata.payload?.total || 0), suricataFiltered.length),
    },
    intelligence: networkIntelligence(aggZeek, aggSuricata),
    aggregates: {
      complete: fullAggregates && !apiTruncated,
      zeekTotal: zeekFiltered.length,
      suricataTotal: suricataFiltered.length,
      suricataBySeverity,
      zeekNxdomain,
    },
    bucketCounts,
    error: (zeek.error && !localZeekPrepared.length ? zeek.error : null) || (suricata.error && !localSuricataPrepared.length ? suricata.error : null) ||
      (apiTruncated ? "Network aggregation source returned a truncated page; network charts may be incomplete." : null),
  };
}

const networkResultCache = new Map();
const networkResultInFlight = new Map();
const networkResultCacheMs = Number(process.env.CONNECTOR_RESULT_CACHE_TTL_MS || 30000);

export function network(range = {}, options = {}) {
  const limit = Number.isFinite(options.limit) ? Math.max(1, Math.min(MAX_DASHBOARD_SAMPLE_SIZE, options.limit)) : MAX_DASHBOARD_SAMPLE_SIZE;
  const offset = Number.isFinite(options.offset) ? Math.max(0, options.offset) : 0;
  const aggKey = options.fullAggregates ? "|fullagg" : options.bucketCounts
    ? `|buckets:${options.bucketCounts.startMs}:${options.bucketCounts.endMs}:${options.bucketCounts.bucketMs}` : "";
  const key = `network:${bucketRangeKey(range)}|${limit}|${offset}|${options.q || ""}|${JSON.stringify(options.eventFilter || "")}${aggKey}`;
  return swr(key, networkResultCacheMs,
    () => fetchNetwork(range, { limit, offset, q: options.q, eventFilter: options.eventFilter,
      fullAggregates: options.fullAggregates, bucketCounts: options.bucketCounts }));
}

// ── Dashboard aggregation cache (5-10s TTL per range) ───────────────────────
const dashboardCache = new Map(); // key: `${kind}:${range}` -> { data, expiresAt }
const DASHBOARD_CACHE_TTL_MS = Number(
  process.env.DASHBOARD_CACHE_TTL_MS || 30000,
);

function cacheGet(key) {
  const hit = dashboardCache.get(key);
  if (!hit || Date.now() > hit.expiresAt) return null;
  return hit.data;
}
function cacheSet(key, data) {
  dashboardCache.set(key, {
    data,
    expiresAt: Date.now() + DASHBOARD_CACHE_TTL_MS,
  });
  return data;
}

const RANGE_BUCKETS = {
  "15m": { minutes: 15, bucketMs: 60 * 1000 },
  "1h": { minutes: 60, bucketMs: 5 * 60 * 1000 },
  "24h": { minutes: 1440, bucketMs: 5 * 60 * 1000 },
  "7d": { minutes: 10080, bucketMs: 6 * 60 * 60 * 1000 },
  "30d": { minutes: 43200, bucketMs: 24 * 60 * 60 * 1000 },
  all: { minutes: 43200, bucketMs: 24 * 60 * 60 * 1000 }, // "all" reuses 30d window + 1-day buckets since we have no lower bound source
};

function rangeToFromTo(range) {
  const spec = RANGE_BUCKETS[range] || RANGE_BUCKETS["24h"];
  const to = new Date();
  const from =
    range === "all" ? undefined : new Date(to.getTime() - spec.minutes * 60000);
  return { from: from?.toISOString(), to: to.toISOString(), spec };
}

function severityOf(alert) {
  return alert.severity; // already normalized to Critical/High/Medium/Low by normalizeAlert
}








// Hourly (bucketed) Wazuh alert counts straight from the Indexer, no 2000-doc cap.
async function indexerAlertHistogram(startMs, endMs, bucketMs) {
  if (
    !process.env.WAZUH_INDEXER_URL ||
    !process.env.WAZUH_INDEXER_USER ||
    !process.env.WAZUH_INDEXER_PASS
  )
    return null;
  const parsed = await indexerRequest("/wazuh-alerts-*/_search", {
    size: 0,
    query: {
      range: {
        timestamp: {
          gte: new Date(startMs).toISOString(),
          lte: new Date(endMs).toISOString(),
        },
      },
    },
    aggs: {
      timeline: {
        date_histogram: {
          field: "timestamp",
          fixed_interval: `${Math.round(bucketMs / 1000)}s`,
          offset: `${startMs % bucketMs}ms`,
          min_doc_count: 0,
        },
        aggs: {
          by_severity: {
            range: {
              field: "rule.level",
              ranges: [
                { key: "Critical", from: 12 },
                { key: "High", from: 8, to: 12 },
                { key: "Medium", from: 4, to: 8 },
                { key: "Low", to: 4 },
              ],
            },
          },
        },
      },
    },
  });
  return parsed?.aggregations?.timeline?.buckets || [];
}











// Buckets alert timestamps into fixed-size buckets, filling gaps with zeros.
export function dashboardTimeline(range, { refresh = false } = {}) {
  return swr(`timeline:${range}`, DASHBOARD_CACHE_TTL_MS,
    () => computeDashboardTimeline(range), { force: refresh });
}
async function computeDashboardTimeline(range) {
  const { from, to, spec } = rangeToFromTo(range);
  const bucketMs = spec.bucketMs;
  const endMs = to ? Date.parse(to) : Date.now();
  // "all" uses the 30-day chart window (see RANGE_BUCKETS note).
  const requestedStartMs = from ? Date.parse(from) : endMs - spec.minutes * 60000;
  const startMs = Math.floor(requestedStartMs / bucketMs) * bucketMs;
  const rangeArg = { from: new Date(startMs).toISOString(), to };
  const bucketCount = Math.max(
    1,
    Math.min(10000, Math.ceil((endMs - startMs) / bucketMs)),
  );
  const buckets = Array.from({ length: bucketCount }, (_, i) => ({
    t: new Date(startMs + i * bucketMs).toISOString(),
    critical: 0, high: 0, medium: 0, low: 0,
    wazuh: 0, suricata: 0, zeek: 0,
  }));

  // Full-window counts only: SIEM via indexer date_histogram
  // aggregation, network via per-bucket counts over the complete
  // filtered event set. No sampled page feeds this chart.
  const [histogramResult, networkData] = await Promise.all([
    indexerAlertHistogram(startMs, endMs, bucketMs)
      .then((histogram) => ({ histogram }))
      .catch((error) => ({ error })),
    network(rangeArg, { limit: 1, bucketCounts: { startMs, endMs, bucketMs } }),
  ]);

  let timelineError = null;
  const histogram = histogramResult.histogram;
  if (Array.isArray(histogram)) {
    for (const hb of histogram) {
      const bucketKey = Number(hb.key);
      if (!Number.isFinite(bucketKey) || bucketKey < startMs || bucketKey >= endMs)
        continue;
      const idx = Math.floor((bucketKey - startMs) / bucketMs);
      if (idx < 0 || idx >= bucketCount) continue;
      for (const sb of hb.by_severity?.buckets || []) {
        const sev = String(sb.key).toLowerCase();
        if (buckets[idx][sev] !== undefined) buckets[idx][sev] += sb.doc_count;
      }
      buckets[idx].wazuh += hb.doc_count;
    }
  } else {
    // Precise source error only; never silently sample.
    timelineError = `SIEM timeline aggregation unavailable: ${histogramResult.error?.message || "indexer not configured"}`;
    console.error("indexer histogram failed:", timelineError);
  }

  const counts = networkData.bucketCounts || [];
  for (let i = 0; i < Math.min(bucketCount, counts.length); i += 1) {
    buckets[i].suricata += counts[i].suricata || 0;
    buckets[i].zeek += counts[i].zeek || 0;
    // Severity series stays indexed-alerts-only (same dataset as the
    // Overview donuts); raw network event counts are the separate
    // suricata/zeek series above and must not be added again here.
  }
  if (!timelineError && networkData.error) timelineError = networkData.error;

  return {
    buckets,
    bucketSize: bucketMs,
    range,
    generatedAt: new Date().toISOString(),
    aggregation: {
      complete: !timelineError,
      siemAlerts: buckets.reduce((n, b) => n + b.wazuh, 0),
      networkEvents: buckets.reduce((n, b) => n + b.suricata + b.zeek, 0),
    },
    error: timelineError || null,
  };
}

// Aggregated breakdown for donuts/bars/gauges. Reuses the same adapters as existing routes.

// Full-window SIEM breakdown in ONE size:0 indexer aggregation query.
// Every chart count below covers the complete selected window; no
// sampled alert page is counted in Node. Keyword subfields are
// required (the base fields are text and fail aggregation shards).
async function indexerBreakdownAggregations(rangeArg) {
  const terms = (field, size = 12) => ({ terms: { field, size } });
  const parsed = await indexerRequest("/wazuh-alerts-*/_search", {
    size: 0,
    track_total_hits: true,
    query: rangeArg.from
      ? { range: { timestamp: { gte: rangeArg.from, lte: rangeArg.to || "now" } } }
      : { match_all: {} },
    aggs: {
      by_severity: {
        range: {
          field: "rule.level",
          ranges: [
            { key: "Critical", from: 12 },
            { key: "High", from: 8, to: 12 },
            { key: "Medium", from: 4, to: 8 },
            { key: "Low", to: 4 },
          ],
        },
      },
      agents: terms("agent.name.keyword", 10),
      rules: {
        terms: { field: "rule.id.keyword", size: 10 },
        aggs: { desc: terms("rule.description.keyword", 1) },
      },
      groups: terms("rule.groups.keyword"),
      tactic: terms("rule.mitre.tactic.keyword"),
      technique: terms("rule.mitre.technique.keyword"),
      mitre_id: terms("rule.mitre.id.keyword"),
      decoder: terms("decoder.name.keyword"),
      srcip: terms("data.srcip.keyword", 200),
      dstip: terms("data.dstip.keyword", 200),
      proto: terms("data.protocol.keyword", 10),
      // Source partition of the SAME indexed-alert dataset the
      // severity agg counts: Zeek-decoded, Suricata-grouped (and not
      // Zeek-decoded), and everything else (SIEM native). The three
      // buckets are disjoint and sum to the severity total.
      by_source: {
        filters: {
          filters: {
            Zeek: { term: { "decoder.name.keyword": "zeek" } },
            Suricata: {
              bool: {
                must: [{ term: { "rule.groups.keyword": "suricata" } }],
                must_not: [{ term: { "decoder.name.keyword": "zeek" } }],
              },
            },
            Wazuh: {
              bool: {
                must_not: [
                  { term: { "decoder.name.keyword": "zeek" } },
                  { term: { "rule.groups.keyword": "suricata" } },
                ],
              },
            },
          },
        },
      },
      action: terms("data.action.keyword", 10),
      srcuser: terms("data.srcuser.keyword", 10),
      user: terms("data.user.keyword", 10),
      // Hour-of-day in fixed PKT, matching the dashboard display zone.
      hour: {
        terms: {
          script:
            "doc['timestamp'].value.withZoneSameInstant(ZoneId.of('Asia/Karachi')).getHour()",
          size: 24,
        },
      },
    },
  });
  const failed = Number(parsed?._shards?.failed || 0);
  if (failed > 0)
    throw new Error(`SIEM aggregation failed on ${failed} shard(s)`);
  const total = Number(
    (typeof parsed?.hits?.total === "number"
      ? parsed.hits.total
      : parsed?.hits?.total?.value) ?? 0,
  );
  return { total, aggs: parsed?.aggregations || {} };
}
const aggBuckets = (agg) =>
  (agg?.buckets || []).map((b) => ({ label: String(b.key), count: b.doc_count }));
const aggMap = (agg, rename) => {
  const map = new Map();
  for (const { label, count } of aggBuckets(agg)) {
    const key = rename ? rename(label) : label;
    if (key) map.set(key, (map.get(key) || 0) + count);
  }
  return map;
};

export function dashboardBreakdown(
  range,
  { users = [], localCases = [], refresh = false } = {},
) {
  return swr(`breakdown:${range}`, DASHBOARD_CACHE_TTL_MS,
    () => computeDashboardBreakdown(range, { users, localCases }), { force: refresh });
}
async function computeDashboardBreakdown(range, { users = [], localCases = [] } = {}) {

  const { from, to } = rangeToFromTo(range);
  const rangeArg = from ? { from, to } : {};

  // Full-window aggregation everywhere: SIEM counts come from one
  // indexer aggregation query, network counts from the complete
  // filtered event set. wazuh() is only asked for agent status
  // (alertLimit 1); its sampled alerts never feed a chart.
  const [wazuhData, networkData, irisData, aggResult] = await Promise.all([
    wazuh(rangeArg, { alertLimit: 1 }),
    network(rangeArg, { limit: 1, fullAggregates: true }),
    iris(rangeArg),
    indexerBreakdownAggregations(rangeArg)
      .then((agg) => ({ agg }))
      .catch((error) => ({ error })),
  ]);
  const agg = aggResult.agg || null;
  const aggs = agg?.aggs || {};
  const totalAlertCount = agg ? agg.total : Number(wazuhData.alertsTotal || 0);
  const breakdownError = aggResult.error
    ? `SIEM aggregation unavailable: ${aggResult.error.message}`
    : null;

  const bySeverity = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  for (const b of aggs.by_severity?.buckets || [])
    if (bySeverity[b.key] !== undefined) bySeverity[b.key] = b.doc_count;
  if (!agg && wazuhData.alertsBySeverity)
    Object.assign(bySeverity, wazuhData.alertsBySeverity);
  // Indexed docs without rule.level fall in no severity band; count
  // them as Low so the donut center (sum of parts) equals the total.
  const severitySum = Object.values(bySeverity).reduce((n, v) => n + v, 0);
  const unlevelled = agg ? Math.max(0, totalAlertCount - severitySum) : 0;
  if (unlevelled) bySeverity.Low += unlevelled;
  const totalAlerts = Object.values(bySeverity).reduce((n, v) => n + v, 0);

  const suricataTotal = Number(networkData.suricata.total || 0);
  const zeekTotal = Number(networkData.zeek.total || 0);
  // Alerts by source = partition of the same indexed dataset/window
  // as bySeverity (previously raw eve/Zeek-log event totals were
  // added on top, double-counting Zeek/Suricata and inflating the
  // source donut far beyond the severity donut). Raw network event
  // totals remain available in network/correlation fields.
  const sourceBuckets = aggs.by_source?.buckets || {};
  const bySource = agg
    ? {
        Wazuh: Number(sourceBuckets.Wazuh?.doc_count || 0),
        Suricata: Number(sourceBuckets.Suricata?.doc_count || 0),
        Zeek: Number(sourceBuckets.Zeek?.doc_count || 0),
      }
    : { Wazuh: totalAlerts };
  const bySourceTotal = Object.values(bySource).reduce((n, v) => n + v, 0);

  const alertsByHour = Array.from({ length: 24 }, (_, hour) => ({ hour, count: 0 }));
  for (const { label, count } of aggBuckets(aggs.hour)) {
    const hour = Number(label);
    if (hour >= 0 && hour < 24) alertsByHour[hour].count = count;
  }

  const topEndpoints = aggBuckets(aggs.agents)
    .filter((x) => x.label && x.label !== "Unknown")
    .slice(0, 5)
    .map((x) => ({ endpoint: x.label, count: x.count }));

  const LOCAL_RULE_TITLES = {
    "101000": "Network monitor event",
    "101001": "Network monitor: DNS response NXDOMAIN",
    "101002": "Network monitor notice: scan activity detected",
    "101003": "Network monitor: invalid TLS server certificate observed",
  };
  const topRules = (aggs.rules?.buckets || []).map((b) => ({
    rule: LOCAL_RULE_TITLES[String(b.key)]
      || b.desc?.buckets?.[0]?.key
      || `Rule ${b.key}`,
    count: b.doc_count,
  }));

  const onlineCount = wazuhData.agents.filter(
    (a) => a.status === "Online",
  ).length;
  const endpointsStatus = {
    online: onlineCount,
    offline: wazuhData.agents.length - onlineCount,
  };

  const casesByPriority = { Critical: 0, High: 0, Medium: 0, Low: 0 };
  const normalizePriority = (raw) => {
    const v = String(raw ?? "").trim().toLowerCase();
    if (!v) return "Medium";
    if (v.includes("crit") || v === "1" || v === "p1") return "Critical";
    if (v.includes("high") || v === "2" || v === "p2") return "High";
    if (v.includes("med") || v === "3" || v === "p3") return "Medium";
    if (v.includes("low") || v === "4" || v === "p4" || v.includes("info")) return "Low";
    return v.charAt(0).toUpperCase() + v.slice(1);
  };
  for (const c of [...(irisData.cases || []), ...(localCases || [])]) {
    const key = normalizePriority(c.priority ?? c.severity);
    casesByPriority[key] = (casesByPriority[key] || 0) + 1;
  }

  const suricataBySeverity = networkData.aggregates?.suricataBySeverity || {};
  const zeekDnsNxdomain = networkData.aggregates?.zeekNxdomain ?? 0;

  // ── Team workload (cases per assignee) ──────────────────────────────────
  // Cross-references active Analyst/Responder users (passed in from index.mjs,
  // since adapters.mjs doesn't own the in-memory `users`/`localCases` state)
  // against the `assignee` field on both IRIS-backed cases and local-fallback
  // cases. Local-fallback cases ARE included here — see the assignability
  // decision noted in index.mjs; if that decision changes, filter them out of
  // `allCases` here too.
  // Note: users/localCases come in per-call and are not part of cacheKey, so
  // within the 7s cache window a just-changed assignment may lag by up to one
  // cache TTL — acceptable for a workload chart.
  const allCases = [...(irisData.cases || []), ...(localCases || [])];
  const workloadByAssignee = users
    .filter(
      (u) => u.isActive && ["Analyst", "Responder", "Administrator"].includes(u.role),
    )
    .map((u) => {
      const identities = new Set(
        [u.id, u.email, u.displayName, String(u.email || "").split("@")[0]]
          .filter(Boolean).map((v) => String(v).trim().toLowerCase()),
      );
      const owned = allCases.filter(
        (c) => c.assignee && identities.has(String(c.assignee).trim().toLowerCase()),
      );
      return {
        userId: u.id,
        displayName: u.displayName,
        role: u.role,
        openCount: owned.filter((c) => c.status !== "Closed").length,
        criticalCount: owned.filter((c) => normalizePriority(c.priority ?? c.severity) === "Critical").length,
        totalCount: owned.length,
      };
    });
  const unassignedCount = allCases.filter(
    (c) => !c.assignee || c.assignee === "Unassigned",
  ).length;

  const networkIntel = networkData.intelligence || {};
  const networkIps = new Set([
    ...(networkIntel.topTalkers || []).map((item) => item.label),
    ...(networkIntel.topDestinations || []).map((item) => item.label),
  ]);
  const sharedIps = new Map();
  for (const { label, count } of [...aggBuckets(aggs.srcip), ...aggBuckets(aggs.dstip)])
    if (networkIps.has(label))
      sharedIps.set(label, (sharedIps.get(label) || 0) + count);
  const usersMap = aggMap(aggs.srcuser);
  for (const [label, count] of aggMap(aggs.user))
    usersMap.set(label, (usersMap.get(label) || 0) + count);
  const mitreMap = aggMap(aggs.tactic);
  for (const [label, count] of aggMap(aggs.technique))
    mitreMap.set(label, (mitreMap.get(label) || 0) + count);
  if (!mitreMap.size)
    for (const [label, count] of aggMap(aggs.mitre_id)) mitreMap.set(label, count);
  const wazuhMaps = {
    sourceIps: aggMap(aggs.srcip),
    destinationIps: aggMap(aggs.dstip),
    protocols: aggMap(aggs.proto, (p) => String(p).toUpperCase()),
    actions: aggMap(aggs.action),
    users: usersMap,
    decoders: aggMap(aggs.decoder),
    ruleGroups: aggMap(aggs.groups, (g) =>
      String(g).toLowerCase() === "zeek" ? "network_monitor" : g),
    mitre: mitreMap,
  };

  const result = {
    bySeverity,
    bySource,
    totalAlerts,
    bySeverityTotal: totalAlerts,
    bySourceTotal,
    topEndpoints,
    endpointsStatus,
    casesByPriority,
    network: {
      suricataBySeverity,
      suricataConfigured: networkData.suricata.configured,
      zeekDnsNxdomain,
      zeekConfigured: networkData.zeek.configured,
      ...(networkIntel || {}),
    },
    correlation: {
      sharedIps: topCounts(sharedIps, 12),
      wazuhAlerts: totalAlertCount,
      networkEvents: suricataTotal + zeekTotal,
    },
    wazuh: {
      topSourceIps: topCounts(wazuhMaps.sourceIps, 12),
      topDestinationIps: topCounts(wazuhMaps.destinationIps, 12),
      protocols: topCounts(wazuhMaps.protocols, 10),
      actions: topCounts(wazuhMaps.actions, 10),
      users: topCounts(wazuhMaps.users, 10),
      decoders: topCounts(wazuhMaps.decoders, 10),
      ruleGroups: topCounts(wazuhMaps.ruleGroups, 12),
      mitre: topCounts(wazuhMaps.mitre, 12),
    },
    alertsByHour,
    topRules,
    workloadByAssignee,
    unassignedCount,
    generatedAt: new Date().toISOString(),
    aggregation: {
      complete: Boolean(agg) && networkData.aggregates?.complete !== false,
      totalAlerts,
      indexedTotal: totalAlertCount,
      unlevelled,
      // Raw network-sensor event totals (all event types, bounded
      // local-log window) — not part of the alert donuts above.
      suricataTotal,
      zeekTotal,
      window: rangeArg,
    },
    // Precise source errors only. No sampled-data warning: charts
    // above are full-window aggregations when agg succeeded.
    error: breakdownError || irisData.error || networkData.error || null,
  };
  return result;
}

const OS_ARTIFACT_MAP = {
  windows: {
    netstat: "Windows.Network.Netstat",
    filefinder: "Windows.Search.FileFinder",
    pstree: "Generic.Client.Info",
  },
  linux: {
    netstat: "Linux.Network.Netstat",
    filefinder: "Linux.Search.FileFinder",
    pstree: "Generic.Client.Info",
  },
  macos: {
    netstat: "MacOS.Network.Netstat",
    filefinder: "MacOS.Search.FileFinder",
    pstree: "Generic.Client.Info",
  },
};

export async function searchIOC({
  clientId,
  iocType,
  iocValue,
  os = "linux",
  searchPath = "",
}) {
  const stub = getVeloStub();
  if (!stub)
    return { configured: true, error: "Forensics engine connection failed" };
  if (!clientId || !iocValue)
    return { configured: true, error: "clientId and iocValue are required" };

  const artifacts = OS_ARTIFACT_MAP[os] || OS_ARTIFACT_MAP.linux;
  let artifactName, env;

  if (iocType === "ip") {
    artifactName = artifacts.netstat;
    env = [];
  } else if (iocType === "hash") {
    artifactName = artifacts.filefinder;
    const glob = searchPath
      ? `${searchPath.replace(/\/$/, "")}/**`
      : os === "windows"
        ? "C:\\Users\\**"
        : "/home/**";
    env = [
      { key: "Glob", value: glob },
      { key: "Calculate_Hash", value: "Y" },
    ];
  } else if (iocType === "filename") {
    artifactName = artifacts.filefinder;
    env = [{ key: "Glob", value: iocValue }];
  } else if (iocType === "process") {
    artifactName = artifacts.pstree;
    env = [];
  } else {
    return { configured: true, error: `Unknown IOC type: ${iocType}` };
  }

  const request = {
    client_id: clientId,
    artifacts: [artifactName],
    specs: [{ artifact: artifactName, parameters: { env } }],
  };

  const response = await grpcCall(stub, "CollectArtifact", request);
  if (!response)
    return { configured: true, error: `IOC search failed for ${artifactName}` };
  return {
    configured: true,
    flowId: response.flowId,
    artifactName,
    iocType,
    iocValue,
  };
}

export async function huntIOC({
  iocType,
  iocValue,
  os = "ALL",
  searchPath = "",
}) {
  const stub = getVeloStub();
  if (!stub)
    return { configured: true, error: "Forensics engine connection failed" };
  if (!iocValue) return { configured: true, error: "iocValue is required" };

  // For a fleet-wide hunt we need one artifact; if OS is ALL, default to Windows+Linux via two separate hunts is complex.
  // Simplify: require the caller to pick a specific OS family for filefinder/pstree; netstat also OS-specific.
  const osKey = os === "ALL" ? "linux" : os.toLowerCase();
  const artifacts = OS_ARTIFACT_MAP[osKey] || OS_ARTIFACT_MAP.linux;
  let artifactName, env;

  if (iocType === "ip") {
    artifactName = artifacts.netstat;
    env = [];
  } else if (iocType === "hash") {
    artifactName = artifacts.filefinder;
    const glob = searchPath
      ? `${searchPath.replace(/\/$/, "")}/**`
      : osKey === "windows"
        ? "C:\\Users\\**"
        : "/home/**";
    env = [
      { key: "Glob", value: glob },
      { key: "Calculate_Hash", value: "Y" },
    ];
  } else if (iocType === "filename") {
    artifactName = artifacts.filefinder;
    env = [{ key: "Glob", value: iocValue }];
  } else if (iocType === "process") {
    artifactName = artifacts.pstree;
    env = [];
  } else {
    return { configured: true, error: `Unknown IOC type: ${iocType}` };
  }

  const createRequest = {
    hunt_description: `IOC hunt: ${iocType}=${iocValue}`,
    condition: { os: { os: os === "ALL" ? "ALL" : os.toUpperCase() } },
    start_request: {
      artifacts: [artifactName],
      specs: [{ artifact: artifactName, parameters: { env } }],
    },
  };

  const createResponse = await grpcCall(stub, "CreateHunt", createRequest);
  if (!createResponse) return { configured: true, error: "CreateHunt failed" };
  const huntId = createResponse.flowId;
  if (!huntId)
    return { configured: true, error: "CreateHunt did not return a hunt id" };

  const runResponse = await grpcCall(stub, "ModifyHunt", {
    hunt_id: huntId,
    state: "RUNNING",
  });
  return {
    configured: true,
    huntId,
    artifactName,
    iocType,
    iocValue,
    started: Boolean(runResponse),
  };
}

export async function virusTotal(query) {
  if (!process.env.VIRUSTOTAL_API_KEY)
    return { configured: false, status: "connector_not_configured", query };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const kind = /^[a-fA-F0-9]{32}$|^[a-fA-F0-9]{40}$|^[a-fA-F0-9]{64}$/.test(query)
      ? "files"
      : /^\d{1,3}(\.|$)/.test(query)
        ? "ip_addresses"
        : "domains";
    const response = await fetch(
      `https://www.virustotal.com/api/v3/${kind}/${encodeURIComponent(query)}`,
      {
        headers: {
          "x-apikey": process.env.VIRUSTOTAL_API_KEY,
          accept: "application/json",
        },
        signal: controller.signal,
      },
    );
    const payload = await response.json();
    return {
      configured: true,
      status: response.ok ? "ok" : "provider_error",
      query,
      data: payload.data || null,
    };
  } catch (error) {
    return {
      configured: true,
      status: "provider_error",
      query,
      error: error.message,
    };
  } finally {
    clearTimeout(timer);
  }
}

/* MISP attribute search is deferred to the next release.
export async function searchMispAttributes(query) {
  const value = String(query || "").trim();
  const mispUrl = baseUrl("misp");
  const apiKey = token("misp");
  if (!mispUrl || !apiKey)
    return {
      configured: false,
      status: "connector_not_configured",
      query: value,
      items: [],
    };
  if (!value || value.length > 512)
    return {
      configured: true,
      status: "invalid_query",
      query: value,
      items: [],
      error: "Indicator must be between 1 and 512 characters.",
    };

  const searchPath =
    process.env.MISP_ATTRIBUTES_SEARCH_PATH || "/attributes/restSearch";
  const route = searchPath.includes("/attributes/restSearch")
    ? searchPath
    : `${searchPath.replace(/\/$/, "")}/attributes/restSearch`;
  const result = await postJson("misp", route, {
    returnFormat: "json",
    value,
    limit: 100,
    includeEventTags: true,
  });
  if (result.error)
    return {
      configured: true,
      status: "provider_error",
      query: value,
      items: [],
      error: result.error,
    };

  const response = result.result?.response;
  if (response?.errors)
    return {
      configured: true,
      status: "provider_error",
      query: value,
      items: [],
      error: Array.isArray(response.errors)
        ? response.errors.join("; ")
        : String(response.errors),
    };

  const attributes = Array.isArray(response?.Attribute)
    ? response.Attribute
    : Array.isArray(response?.attributes)
      ? response.attributes
      : [];
  const items = attributes.slice(0, 100).map((attribute) => {
    const timestampValue = attribute.timestamp;
    const numericTimestamp = Number(timestampValue);
    const timestampDate = timestampValue
      ? new Date(
          Number.isFinite(numericTimestamp) && numericTimestamp > 0
            ? numericTimestamp * 1000
            : String(timestampValue),
        )
      : null;
    return {
      id: String(attribute.id || ""),
      eventId: String(attribute.event_id || ""),
      value: String(attribute.value || ""),
      type: String(attribute.type || ""),
      category: String(attribute.category || ""),
      comment: String(attribute.comment || ""),
      toIds: attribute.to_ids === true || attribute.to_ids === 1 || attribute.to_ids === "1",
      timestamp:
        timestampDate && Number.isFinite(timestampDate.getTime())
          ? timestampDate.toISOString()
          : "",
      tags: (Array.isArray(attribute.Tag) ? attribute.Tag : [])
        .map((tag) => String(tag.name || tag))
        .filter(Boolean)
        .slice(0, 20),
    };
  });
  return {
    configured: true,
    status: "ok",
    query: value,
    total: Number(response?.total || items.length),
    items,
  };
}
*/

export async function collectVelociraptorArtifact({
  clientId,
  artifactName,
  params = {},
}) {
  const stub = getVeloStub();
  if (!stub)
    return { configured: true, error: "Forensics engine connection failed" };
  if (!clientId || !artifactName)
    return {
      configured: true,
      error: "clientId and artifactName are required",
    };

  const env = Object.entries(params).map(([key, value]) => ({
    key,
    value: String(value),
  }));

  const request = {
    client_id: clientId,
    artifacts: [artifactName],
    specs: [{ artifact: artifactName, parameters: { env } }],
  };

  const response = await grpcCall(stub, "CollectArtifact", request);
  if (!response)
    return {
      configured: true,
      error: `CollectArtifact failed for ${artifactName}`,
    };
  return { configured: true, flowId: response.flowId, result: response };
}

export async function getVelociraptorFlowStatus({ clientId, flowId }) {
  const stub = getVeloStub();
  if (!stub)
    return { configured: true, error: "Forensics engine connection failed" };

  const response = await grpcCall(stub, "GetFlowDetails", {
    client_id: clientId,
    flow_id: flowId,
  });
  if (!response) return { configured: true, error: "GetFlowDetails failed" };

  const state = response.context?.state || "UNKNOWN";
  return {
    configured: true,
    state,
    finished: state === "FINISHED" || state === "ERROR" || state === "STOPPED",
    artifactsWithResults: response.context?.artifactsWithResults || [],
    totalRows: response.context?.totalCollectedRows || 0,
    raw: response,
  };
}

// Ek artifact collection multiple sub-sources return kar sakta hai
// (jaise Generic.Client.Info -> DetailedInfo, BasicInformation, LinuxInfo)
// Isliye har source ka data alag se fetch kar ke ek object mein combine karte hain.
export async function getVelociraptorFlowResults({ clientId, flowId }) {
  const stub = getVeloStub();
  if (!stub)
    return { configured: true, error: "Forensics engine connection failed" };

  // Pehle flow details se saare available sources nikalein
  const statusResp = await grpcCall(stub, "GetFlowDetails", {
    client_id: clientId,
    flow_id: flowId,
  });
  if (!statusResp) return { configured: true, error: "GetFlowDetails failed" };

  const sources = statusResp.context?.artifactsWithResults || [];
  if (sources.length === 0) return { configured: true, results: {} };

  const results = {};
  for (const source of sources) {
    const vql = `SELECT * FROM flow_results(client_id='${clientId}', flow_id='${flowId}', artifact='${source}')`;
    const rows = await queryVQL(stub, { Query: [{ VQL: vql }] });
    results[source] = rows;
  }

  return { configured: true, results };
}

const flowIdOf = (r) => r?.flow_id || r?.flowId; // keepCase:true => flow_id aata hai

async function getVeloClientOS(stub, clientId) {
  const info = await grpcCall(stub, "GetClient", { client_id: clientId });
  const sys = String(info?.os_info?.system || "").toLowerCase();
  if (sys.includes("windows")) return "windows";
  if (sys.includes("darwin") || sys.includes("mac")) return "macos";
  return sys ? "linux" : null;
}

// ── Hunt (expiry + rate + OS filter) ────────────────────────────────────────
export async function runVelociraptorHunt({
  artifactName,
  params = {},
  description = "",
  osFilter = "ALL",
  expiresInSeconds = 0,
  clientRate = 0,
}) {
  const stub = getVeloStub();
  if (!stub)
    return { configured: true, error: "Forensics engine connection failed" };
  if (!artifactName)
    return { configured: true, error: "artifactName is required" };
  if (!["ALL", "WINDOWS", "LINUX", "OSX"].includes(osFilter))
    return { configured: true, error: "invalid osFilter" };

  const env = Object.entries(params).map(([key, value]) => ({
    key,
    value: String(value),
  }));
  const createRequest = {
    hunt_description: description || `Hunt: ${artifactName}`,
    condition: { os: { os: osFilter } },
    start_request: {
      artifacts: [artifactName],
      specs: [{ artifact: artifactName, parameters: { env } }],
    },
    // Hunt.expires = absolute time in microseconds
    ...(expiresInSeconds > 0
      ? { expires: String((Date.now() + expiresInSeconds * 1000) * 1000) }
      : {}),
    ...(clientRate > 0
      ? { client_rate: Math.min(Number(clientRate), 1000) }
      : {}),
  };

  const createResponse = await grpcCall(stub, "CreateHunt", createRequest);
  const huntId = flowIdOf(createResponse);
  if (!huntId)
    return { configured: true, error: `CreateHunt failed for ${artifactName}` };

  const runResponse = await grpcCall(stub, "ModifyHunt", {
    hunt_id: huntId,
    state: "RUNNING",
  });
  if (!runResponse)
    return {
      configured: true,
      huntId,
      warning: "Hunt created but failed to start (still PAUSED)",
    };
  return { configured: true, huntId, started: true };
}

// ── Triage package ──────────────────────────────────────────────────────────
const TRIAGE_PROFILES = {
  quick: {
    windows: [
      "Generic.Client.Info",
      "Windows.System.Pslist",
      "Windows.Network.Netstat",
      "Windows.Sys.Users",
    ],
    linux: [
      "Generic.Client.Info",
      "Linux.Sys.Pslist",
      "Linux.Network.Netstat",
      "Linux.Sys.Users",
    ],
    macos: [
      "Generic.Client.Info",
      "Generic.System.Pstree",
      "MacOS.Network.Netstat",
    ],
  },
  full: {
    windows: [
      "Generic.Client.Info",
      "Windows.System.Pslist",
      "Windows.Network.Netstat",
      "Windows.Sys.Users",
      "Windows.System.Services",
      "Windows.Sysinternals.Autoruns",
      "Windows.Forensics.Prefetch",
      "Windows.Memory.Acquisition",
    ],
    linux: [
      "Generic.Client.Info",
      "Linux.Sys.Pslist",
      "Linux.Network.Netstat",
      "Linux.Sys.Users",
      "Linux.Sys.Crontab",
      "Linux.Sys.Services",
      "Linux.Ssh.AuthorizedKeys",
      "Linux.Memory.Acquisition",
    ],
    macos: [
      "Generic.Client.Info",
      "Generic.System.Pstree",
      "MacOS.Network.Netstat",
    ],
  },
};
const TRIAGE_COMPONENTS = {
  "Running Processes": {
    windows: "Windows.System.Pslist",
    linux: "Linux.Sys.Pslist",
    macos: "Generic.System.Pstree",
  },
  "Network Connections": {
    windows: "Windows.Network.Netstat",
    linux: "Linux.Network.Netstat",
    macos: "MacOS.Network.Netstat",
  },
  "Browser History": {
    windows: "Generic.Forensic.SQLiteHunter",
    linux: "Generic.Forensic.SQLiteHunter",
    macos: "Generic.Forensic.SQLiteHunter",
  },
  "Memory Dump": {
    windows: "Windows.Memory.Acquisition",
    linux: "Linux.Memory.Acquisition",
  },
  "Event Logs": { windows: "Windows.KapeFiles.Targets" },
  "Registry Autoruns": { windows: "Windows.Sysinternals.Autoruns" },
};
const ARTIFACT_ENV = {
  "Windows.KapeFiles.Targets": [{ key: "EventLogs", value: "Y" }],
};

export async function collectTriagePackage({
  clientId,
  triageType = "quick",
  components = [],
}) {
  const stub = getVeloStub();
  if (!stub)
    return { configured: true, error: "Forensics engine connection failed" };
  if (!clientId) return { configured: true, error: "clientId is required" };

  const os = await getVeloClientOS(stub, clientId);
  if (!os)
    return {
      configured: true,
      error: `Could not detect OS for client ${clientId}`,
    };

  let artifacts = [];
  const skipped = [];
  if (triageType === "custom") {
    for (const c of components) {
      const a = TRIAGE_COMPONENTS[c]?.[os];
      if (a) artifacts.push(a);
      else skipped.push(c);
    }
    artifacts = [...new Set(artifacts)];
  } else {
    artifacts = TRIAGE_PROFILES[triageType]?.[os] || [];
  }
  if (!artifacts.length)
    return {
      configured: true,
      error: `No triage artifacts available for ${triageType} on ${os}`,
      skipped,
    };

  const response = await grpcCall(stub, "CollectArtifact", {
    client_id: clientId,
    artifacts,
    specs: artifacts.map((artifact) => ({
      artifact,
      parameters: { env: ARTIFACT_ENV[artifact] || [] },
    })),
  });
  const flowId = flowIdOf(response);
  if (!flowId)
    return {
      configured: true,
      error: "CollectArtifact failed for triage package",
    };
  return { configured: true, flowId, os, artifacts, skipped };
}

// ── Quarantine (OS-aware) ───────────────────────────────────────────────────
const QUARANTINE_ARTIFACT = {
  windows: "Windows.Remediation.Quarantine",
  linux: "Linux.Remediation.Quarantine",
};

export async function quarantineEndpoint({ clientId }) {
  const stub = getVeloStub();
  if (!stub)
    return { configured: true, error: "Forensics engine connection failed" };
  if (!clientId) return { configured: true, error: "clientId is required" };

  const os = await getVeloClientOS(stub, clientId);
  const artifactName = QUARANTINE_ARTIFACT[os];
  if (!artifactName)
    return {
      configured: true,
      error: `Quarantine not supported for OS: ${os || "unknown"}`,
    };

  const response = await grpcCall(stub, "CollectArtifact", {
    client_id: clientId,
    artifacts: [artifactName],
    specs: [{ artifact: artifactName, parameters: { env: [] } }],
  });
  const flowId = flowIdOf(response);
  if (!flowId)
    return { configured: true, error: `Quarantine failed (${artifactName})` };
  return { configured: true, flowId, artifactName, os };
}

// ── VQL (server-side, read-only) ────────────────────────────────────────────
const VQL_DENY =
  /\b(execute|shell|http_client|http_upload|rm|killkillkill|collect_client|hunt|file_store_delete|user_create|user_delete|artifact_set|artifact_delete|add_client_monitoring|set_server_monitoring|delete_events)\s*\(/i;

function queryVQLStrict(stub, vql, maxRow = 1000) {
  return new Promise((resolve) => {
    const rows = [];
    let error = null;
    const call = stub.Query({ Query: [{ VQL: vql }], max_row: maxRow });
    call.on("data", (r) => {
      if (r.Response) {
        try {
          rows.push(...JSON.parse(r.Response));
        } catch {}
      }
      if (r.Log && /error|denied/i.test(r.Log)) error = r.Log.trim();
    });
    call.on("end", () =>
      resolve({
        rows: rows.slice(0, maxRow),
        truncated: rows.length >= maxRow,
        error,
      }),
    );
    call.on("error", (e) => resolve({ rows: [], error: e.message }));
  });
}

export async function runVelociraptorVQL({ vql }) {
  const stub = getVeloStub();
  if (!stub)
    return { configured: true, error: "Forensics engine connection failed" };
  const query = String(vql || "").trim();
  if (!query) return { configured: true, error: "vql is required" };
  if (query.length > 4000) return { configured: true, error: "vql too long" };
  if (!/^select\b/i.test(query))
    return { configured: true, error: "Only SELECT queries are allowed" };
  if (VQL_DENY.test(query))
    return { configured: true, error: "Query uses a blocked plugin/function" };

  const result = await queryVQLStrict(stub, query);
  return result.error
    ? { configured: true, rows: result.rows, error: result.error }
    : { configured: true, rows: result.rows, truncated: result.truncated };
}

export async function getVelociraptorHuntStatus({ huntId }) {
  const stub = getVeloStub();
  if (!stub)
    return { configured: true, error: "Forensics engine connection failed" };

  const response = await grpcCall(stub, "GetHunt", { hunt_id: huntId });
  if (!response) return { configured: true, error: "GetHunt failed" };

  return {
    configured: true,
    state: response.state,
    totalClientsScheduled: response.stats?.totalClientsScheduled || 0,
    artifactSources: response.artifactSources || [],
    raw: response,
  };
}

export async function runShufflePlaybook({
  playbook,
  target,
  action,
  reason,
  dryRun,
  actor,
}) {
  if (!playbook) return { configured: true, error: "playbook id is required" };
  if (dryRun)
    return {
      configured: true,
      dryRun: true,
      result: { message: "Dry run — playbook was not executed", playbook },
    };
  const configuredRoute = process.env.SHUFFLE_RUN_PATH || "/api/v1/workflows/{id}/execute";
  // Support both the recommended per-workflow route and the older template
  // value that was documented without {id}. Shuffle executes a specific
  // workflow, so never send the request to the workflow collection endpoint.
  const encodedPlaybook = encodeURIComponent(playbook);
  const route = configuredRoute.includes("{id}")
    ? configuredRoute.replaceAll("{id}", encodedPlaybook)
    : /\/workflows\/execute\/?$/.test(configuredRoute)
      ? configuredRoute.replace(/\/workflows\/execute\/?$/, `/workflows/${encodedPlaybook}/execute`)
      : configuredRoute.endsWith("/workflows")
        ? `${configuredRoute}/${encodedPlaybook}/execute`
        : configuredRoute;
  return postJson("shuffle", route, {
    execution_argument: JSON.stringify({
      target,
      action,
      reason,
      triggeredBy: actor,
    }),
    start: "",
  });
}

export const updateWazuhRule = (ruleId, payload) =>
  postJson(
    "wazuh",
    `${process.env.WAZUH_RULE_PATH || "/rules"}/${encodeURIComponent(ruleId)}`,
    payload,
  );
export const importWazuhRules = (payload = {}) => {
  const filename = String(payload.filename || "").trim();
  const content = String(payload.content || "");
  if (!filename || !/^[A-Za-z0-9._-]+\.(xml|json)$/i.test(filename))
    return Promise.resolve({ configured: true, error: "Only a safe .xml or .json rule filename is allowed." });
  if (!content.trim())
    return Promise.resolve({ configured: true, error: "Rule file is empty." });
  const template = process.env.WAZUH_RULES_IMPORT_PATH || "/rules/files/{filename}";
  const route = template.includes("{filename}")
    ? template.replace("{filename}", encodeURIComponent(filename))
    : `${template.replace(/\/$/, "")}/${encodeURIComponent(filename)}`;
  const separator = route.includes("?") ? "&" : "?";
  return putRaw("wazuh", `${route}${separator}overwrite=true`, content);
};
export const runWazuhLogtest = (payload) =>
  postJson("wazuh", process.env.WAZUH_LOGTEST_PATH || "/logtest", payload, "PUT");
export const ingestWazuhEvents = (payload) =>
  postJson("wazuh", process.env.WAZUH_EVENTS_PATH || "/events", payload);
export const exportWazuhRules = (payload) =>
  postJson(
    "wazuh",
    process.env.WAZUH_RULES_EXPORT_PATH || "/rules/export",
    payload,
  );
// Har provider ka apna request schema hai — ek generic object sab ko
// bhejna galat hai (Wazuh sirf username/password leta hai, IRIS ko
// user_name/user_login/user_email/user_password chahiye, etc).
function payloadFor(provider, account) {
  const username = account.email.split("@")[0];

  if (provider === "wazuh") {
    return { username, password: account.password };
  }
  if (provider === "iris") {
    return {
      user_name: account.displayName,
      user_login: username,
      user_email: account.email,
      user_password: account.password,
      user_is_service_account: false,
    };
  }
  if (provider === "shuffle") {
    return {
      username: account.email,
      password: account.password,
      role: account.role,
    };
  }
  // zeek/suricata: agar in ka koi user-management API nahi hai,
  // ye route configured hi nahi hoga to "unsupported" milega (safe default).
  return {
    email: account.email,
    displayName: account.displayName,
    role: account.role,
    password: account.password,
  };
}

export async function provisionAccounts(account) {
  if (account.role === "Viewer") {
    return ["wazuh", "iris", "shuffle", "zeek", "suricata"].map(
      (provider) => ({
        provider,
        status: "skipped",
        message: "Viewer uses XDR read-only service credentials.",
      }),
    );
  }
  return Promise.all([
    provisionAccount("wazuh", "WAZUH_USER_CREATE_PATH", payloadFor("wazuh", account)),
    provisionAccount("iris", "IRIS_USER_CREATE_PATH", payloadFor("iris", account)),
    provisionAccount("shuffle", "SHUFFLE_USER_CREATE_PATH", payloadFor("shuffle", account)),
  ]);
}

const PROVIDER_ROUTE_ENV = {
  wazuh: "WAZUH_USER_CREATE_PATH",
  iris: "IRIS_USER_CREATE_PATH",
  shuffle: "SHUFFLE_USER_CREATE_PATH",
};
export async function retryProvisionAccount(provider, account) {
  if (account.role === "Viewer")
    return {
      provider,
      status: "skipped",
      message: "Viewer external account provisioning is disabled.",
    };
  const routeEnv = PROVIDER_ROUTE_ENV[provider];
  if (!routeEnv)
    return { provider, status: "failed", message: "Unknown provider" };
  return provisionAccount(provider, routeEnv, payloadFor(provider, account));
}

export async function deleteProvisionedAccounts(account) {
  if (account.role === "Viewer") {
    return ["wazuh", "iris", "shuffle", "zeek", "suricata"].map((provider) => ({
      provider,
      status: "skipped",
      message: "Viewer accounts do not have external provider accounts.",
    }));
  }
  return Promise.all([
    deleteProvisionedAccount("wazuh", account),
    deleteProvisionedAccount("iris", account),
    deleteProvisionedAccount("shuffle", account),
  ]);
}

export async function loadFileEvents(filePath) {
  if (!filePath) return [];
  try {
    const text = await fs.readFile(filePath, "utf8");
    return text
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => {
        try {
          return JSON.parse(line);
        } catch {
          return { message: line };
        }
      });
  } catch {
    return [];
  }
}
