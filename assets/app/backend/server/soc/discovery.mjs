// CyberTitan Centralized AI SOC — Phase 3 community rule discovery,
// AI evaluation and human approval.
//
// Trusted public sources are fetched as UNTRUSTED text only: size
// caps, no code execution, no auto-activation ever. Every discovered
// item gets a deterministic evaluation (syntax/structure, duplicates
// vs loaded + managed content, engine routing, CVE/exploit class,
// false-positive risk, performance implication, priority score with
// reasoning). The 8B model adds a narrative only when reachable;
// offline is labelled honestly and retried, never fabricated.
// Approval stages through the Phase 2 pipeline (staged item ->
// deploy itemIds -> pending-restart -> confirm-restart). Rejected
// items never create a staged item. Formats with no dashboard deploy
// path (YARA endpoint, Network IDS, exploit intel) are labelled as
// such on approval — approval records the decision, it does not fake
// a deployment.
import { randomUUID, createHash } from "node:crypto";
import fs from "node:fs";
import dns from "node:dns/promises";
import net from "node:net";
import { queryPostgres, postgresEnabled } from "../postgres.mjs";
import { sanitizeLabel, probeModel } from "./reports.mjs";
import {
  getInventory, requestDeploy, stageContent, removeContent,
  getManagedItem,
} from "./rules.mjs";
import { convertSigma, validateRuleXml, extractBlocks } from "./rules-xml.mjs";

const env = (k) => process.env[k]?.trim() || "";
const httpError = (status, error, extra = {}) => {
  const e = new Error(error); e.statusCode = status;
  Object.assign(e, extra); return e;
};
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const sha256 = (s) => createHash("sha256").update(String(s)).digest("hex");
const nowIso = () => new Date().toISOString();

// Caps (disk is at 90% — discovery must stay small).
export const CAPS = {
  rawBytes: 64 * 1024,          // stored rule content per item
  fetchBytes: 4 * 1024 * 1024,  // any single upstream response
  ruleFileBytes: 256 * 1024,    // one community rule file
  newPerCheck: 15,              // new items ingested per source check
  maxItems: 2000,               // total discovered rows kept
  keepDecided: 500,             // rejected/rolled-back rows kept
  minFreeBytes: 2 * 1024 ** 3,  // disk guard
};

// category: "rules" runs under community-rule-discovery,
// "exploit" under exploit-intel-monitoring.
export const SOURCE_SEED = [
  { key: "sigma-community", category: "rules", format: "sigma",
    label: "Community Sigma rules (public repository)",
    description: "New and changed Sigma detection rules from the trusted public community repository. Human approval required before activation.",
    url: "https://api.github.com/repos/SigmaHQ/sigma/commits?path=rules",
    intervalMinutes: 360, enabled: true },
  { key: "yara-community", category: "rules", format: "yara",
    label: "Community YARA rules (public repository)",
    description: "New and changed YARA file-detection rules from the trusted public community repository. Endpoint routing — no dashboard deploy path yet.",
    url: "https://api.github.com/repos/Yara-Rules/rules/commits",
    intervalMinutes: 720, enabled: true },
  { key: "network-ids-open", category: "rules", format: "network-ids",
    label: "Network IDS open signatures feed",
    description: "Exploit signatures from the trusted public Network IDS open rules feed. IDS-engine routing — no dashboard deploy path yet.",
    url: "https://rules.emergingthreats.net/open/suricata-7.0/rules/emerging-exploit.rules",
    intervalMinutes: 720, enabled: true },
  { key: "known-exploited-catalog", category: "exploit", format: "exploit-intel",
    label: "Known exploited vulnerabilities catalog",
    description: "Actively exploited vulnerabilities from the trusted public catalog, with due dates and ransomware-use flags.",
    url: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    intervalMinutes: 360, enabled: true },
  { key: "public-advisories", category: "exploit", format: "exploit-intel",
    label: "Public security advisories feed",
    description: "Recent public vulnerability advisories with severity and affected packages.",
    url: "https://api.github.com/advisories",
    intervalMinutes: 360, enabled: true },
  { key: "manual", category: "rules", format: "native",
    label: "Manual submission",
    description: "Rules submitted by an operator for evaluation and approval. Not fetched from any feed.",
    url: "", intervalMinutes: 0, enabled: false },
];
const JOB_FOR_CATEGORY = { rules: "community-rule-discovery",
  exploit: "exploit-intel-monitoring" };

// ---------- schema ----------
let schemaReady = null;
export function ensureDiscoverySchema() {
  if (!postgresEnabled) return Promise.reject(new Error("postgres_unavailable"));
  if (!schemaReady) {
    schemaReady = (async () => {
      await queryPostgres(`
        CREATE TABLE IF NOT EXISTS soc_discovery_sources (
          source_key text PRIMARY KEY,
          label text NOT NULL, description text NOT NULL DEFAULT '',
          category text NOT NULL DEFAULT 'rules',
          format text NOT NULL DEFAULT 'sigma',
          url text NOT NULL DEFAULT '',
          enabled boolean NOT NULL DEFAULT false,
          interval_minutes int NOT NULL DEFAULT 360,
          last_check_at timestamptz, next_check_at timestamptz,
          last_status text, last_error text,
          failed_attempts int NOT NULL DEFAULT 0,
          total_checks int NOT NULL DEFAULT 0,
          total_found int NOT NULL DEFAULT 0,
          etag text, cursor text,
          check_requested boolean NOT NULL DEFAULT false,
          checking boolean NOT NULL DEFAULT false,
          updated_by text, updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS soc_discovered_items (
          id uuid PRIMARY KEY,
          source_key text NOT NULL,
          external_id text NOT NULL,
          dedupe_hash text NOT NULL,
          title text NOT NULL DEFAULT '',
          author text, format text NOT NULL,
          raw_content text NOT NULL,
          edited_content text,
          cve_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
          item_url text,
          status text NOT NULL DEFAULT 'pending',
          analysis jsonb,
          narrative text, narrative_status text NOT NULL DEFAULT 'queued',
          narrative_model text, narrative_at timestamptz,
          narrative_attempts int NOT NULL DEFAULT 0,
          narrative_next_retry_at timestamptz, narrative_error text,
          staged_item_id uuid, deploy_id uuid,
          decision_by text, decision_at timestamptz, decision_reason text,
          fetched_at timestamptz NOT NULL DEFAULT now(),
          updated_at timestamptz NOT NULL DEFAULT now(),
          UNIQUE(source_key, external_id)
        );
        CREATE INDEX IF NOT EXISTS soc_discovered_status
          ON soc_discovered_items(status, fetched_at DESC);
        CREATE INDEX IF NOT EXISTS soc_discovered_hash
          ON soc_discovered_items(dedupe_hash);
        CREATE TABLE IF NOT EXISTS soc_discovery_audit (
          id uuid PRIMARY KEY,
          item_id uuid, source_key text,
          actor text, action text NOT NULL,
          before jsonb, after jsonb,
          result text NOT NULL DEFAULT 'Successful',
          created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX IF NOT EXISTS soc_discovery_audit_item
          ON soc_discovery_audit(item_id, created_at);
        CREATE INDEX IF NOT EXISTS soc_discovery_audit_time
          ON soc_discovery_audit(created_at DESC);
        ALTER TABLE soc_discovery_sources
          ADD COLUMN IF NOT EXISTS custom boolean NOT NULL DEFAULT false;
        ALTER TABLE soc_discovery_sources
          ADD COLUMN IF NOT EXISTS created_by text;
        ALTER TABLE soc_discovery_sources
          ADD COLUMN IF NOT EXISTS created_at timestamptz
            NOT NULL DEFAULT now();
      `);
      for (const s of SOURCE_SEED) {
        // Seed once; never overwrite operator ON/OFF or interval.
        await queryPostgres(
          `INSERT INTO soc_discovery_sources
             (source_key,label,description,category,format,url,enabled,
              interval_minutes,next_check_at)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,
             CASE WHEN $8>0 THEN now() ELSE NULL END)
           ON CONFLICT (source_key) DO UPDATE SET
             label=EXCLUDED.label, description=EXCLUDED.description,
             category=EXCLUDED.category, format=EXCLUDED.format,
             url=EXCLUDED.url`,
          [s.key, s.label, s.description, s.category, s.format, s.url,
           s.enabled, s.intervalMinutes]);
      }
      // A worker that died mid-check must not lock a source forever.
      await queryPostgres(
        `UPDATE soc_discovery_sources SET checking=false
         WHERE checking AND updated_at < now() - interval '30 minutes'`);
    })().catch((e) => { schemaReady = null; throw e; });
  }
  return schemaReady;
}

async function auditDiscovery(helpers, actor, action, { itemId = null,
    sourceKey = null, before = null, after = null, result = "Successful" } = {}) {
  await ensureDiscoverySchema();
  await queryPostgres(
    `INSERT INTO soc_discovery_audit
       (id,item_id,source_key,actor,action,before,after,result)
     VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7::jsonb,$8)`,
    [randomUUID(), itemId, sourceKey, actor?.email || actor || "system",
     action, before ? JSON.stringify(before) : null,
     after ? JSON.stringify(after) : null, result]);
  if (helpers?.audit && actor && typeof actor === "object")
    helpers.audit(actor, action,
      `discovery ${sourceKey || ""} ${itemId || ""}`.trim(), result);
}

// ---------- row mappers ----------
const rowToSource = (r) => r && ({
  key: r.source_key, label: r.label, description: r.description,
  category: r.category, format: r.format, enabled: r.enabled,
  url: r.url || "", custom: !!r.custom,
  type: TYPE_FOR_FORMAT[r.format] || r.format,
  createdBy: r.created_by || null, createdAt: r.created_at || null,
  intervalMinutes: r.interval_minutes,
  lastCheckAt: r.last_check_at, nextCheckAt: r.next_check_at,
  lastStatus: r.last_status, lastError: r.last_error,
  failedAttempts: r.failed_attempts, totalChecks: r.total_checks,
  totalFound: r.total_found, checkRequested: r.check_requested,
  checking: r.checking, updatedBy: r.updated_by,
  health: r.source_key === "manual" ? "manual"
    : !r.enabled ? "disabled"
    : r.checking ? "checking"
    : r.last_status === "failed" ? "failing"
    : r.last_status === "ok" || r.last_status === "not-modified" ? "healthy"
    : "never-checked",
  pendingCount: Number(r.pending_count || 0),
});
const rowToItem = (r, { full = false } = {}) => r && ({
  id: r.id, sourceKey: r.source_key, externalId: r.external_id,
  title: r.title, author: r.author, format: r.format,
  ...(full ? { rawContent: r.raw_content,
               editedContent: r.edited_content } : {}),
  contentBytes: r.raw_content?.length ?? 0,
  cveRefs: r.cve_refs || [], status: r.status,
  analysis: r.analysis || null,
  narrative: full ? r.narrative : undefined,
  narrativeStatus: r.narrative_status,
  narrativeModel: r.narrative_model, narrativeAt: r.narrative_at,
  narrativeError: r.narrative_error,
  stagedItemId: r.staged_item_id, deployId: r.deploy_id,
  deployState: r.deploy_state || null,
  stagedDeployState: r.staged_deploy_state || null,
  stagedKey: r.staged_key || null,
  decisionBy: r.decision_by, decisionAt: r.decision_at,
  decisionReason: r.decision_reason,
  fetchedAt: r.fetched_at, updatedAt: r.updated_at,
});

async function listSources() {
  await ensureDiscoverySchema();
  const { rows } = await queryPostgres(`
    SELECT s.*,
      (SELECT count(*) FROM soc_discovered_items i
        WHERE i.source_key=s.source_key AND i.status='pending')
        AS pending_count
    FROM soc_discovery_sources s
    ORDER BY CASE s.source_key WHEN 'manual' THEN 1 ELSE 0 END,
      s.category, s.label`);
  return rows.map(rowToSource);
}
async function getSource(key) {
  await ensureDiscoverySchema();
  const { rows } = await queryPostgres(
    "SELECT * FROM soc_discovery_sources WHERE source_key=$1", [key]);
  return rows[0] || null;
}
async function getItem(id) {
  await ensureDiscoverySchema();
  const { rows } = await queryPostgres(
    `SELECT i.*, d.state AS deploy_state,
       c.deploy_state AS staged_deploy_state, c.item_key AS staged_key
     FROM soc_discovered_items i
     LEFT JOIN soc_deploy_requests d ON d.id=i.deploy_id
     LEFT JOIN soc_content_items c ON c.id=i.staged_item_id
     WHERE i.id=$1`, [id]);
  return rows[0] || null;
}

// ---------- untrusted-content parsers (text only, never executed) ----------
const cveRefsOf = (text) =>
  [...new Set((String(text).match(/CVE-\d{4}-\d{4,7}/gi) || [])
    .map((c) => c.toUpperCase()))].slice(0, 20);

export function parseSigmaMeta(text) {
  const get = (key) => {
    const m = new RegExp(`^${key}:\\s*(.+)$`, "m").exec(text);
    return m ? m[1].trim().replace(/^["']|["']$/g, "") : null;
  };
  const tags = [...String(text).matchAll(/^\s*-\s*(attack\.[\w.]+|cve\.[\w.-]+)\s*$/gim)]
    .map((m) => m[1].toLowerCase());
  const logsource = /logsource:\s*\n((?:[ ]{2,}.*\n?)+)/.exec(text)?.[1] || "";
  const field = (k) => new RegExp(`^\\s*${k}:\\s*(.+)$`, "m")
    .exec(logsource)?.[1]?.trim() || null;
  return { title: get("title"), id: get("id"), author: get("author"),
    status: get("status"), level: (get("level") || "").toLowerCase() || null,
    description: get("description"), date: get("date"),
    logsource: { product: field("product"), category: field("category"),
      service: field("service") },
    tags, hasDetection: /^\s*detection:/m.test(text),
    condition: get("condition") };
}

export function parseYara(text) {
  const rules = [...String(text).matchAll(
    /(?:^|\n)\s*(?:private\s+|global\s+)?rule\s+([A-Za-z_][\w]*)/g)]
    .map((m) => m[1]);
  const meta = {};
  const metaBlock = /meta:\s*\n([\s\S]*?)(?=\n\s*(?:strings|condition):)/.exec(text)?.[1] || "";
  for (const m of metaBlock.matchAll(/^\s*(\w+)\s*=\s*"?([^"\n]*)"?\s*$/gm))
    meta[m[1]] = m[2].trim();
  const stringsBlock = /strings:\s*\n([\s\S]*?)(?=\n\s*condition:)/.exec(text)?.[1] || "";
  const strings = [...stringsBlock.matchAll(/^\s*\$([\w*]+)\s*=\s*(.+)$/gm)]
    .map((m) => ({ name: m[1], value: m[2].trim().slice(0, 200) }));
  const condition = /condition:\s*\n?([\s\S]*?)\n?\}\s*$/.exec(text)?.[1]?.trim() || null;
  const braces = (String(text).match(/\{/g) || []).length
    - (String(text).match(/\}/g) || []).length;
  return { rules, meta, strings, condition, braceBalance: braces,
    hasMeta: /^\s*meta:/m.test(text),
    hasStrings: /^\s*strings:/m.test(text),
    hasCondition: /^\s*condition:/m.test(text) };
}

export function parseIdsRule(line) {
  const text = String(line || "").trim();
  const head = /^(alert|drop|reject|pass)\s+(\S+)\s+(\S+)\s+(\S+)\s+->\s+(\S+)\s+(\S+)\s*\((.*)\)\s*$/
    .exec(text);
  if (!head) return { valid: false, error: "Not a parseable Network IDS signature line" };
  const [, action, proto, src, sport, dst, dport, opts] = head;
  const opt = (k) => new RegExp(`(?:^|;)\\s*${k}:\\s*"?([^";]*)"?\\s*(?:;|$)`)
    .exec(opts)?.[1]?.trim() || null;
  const contents = [...opts.matchAll(/content:\s*"([^"]*)"/g)].map((m) => m[1]);
  const pcre = [...opts.matchAll(/pcre:\s*"([^"]*)"/g)].map((m) => m[1]);
  const refs = [...opts.matchAll(/reference:\s*([^;]+);/g)].map((m) => m[1].trim());
  return { valid: true, action, proto, src, sport, dst, dport,
    msg: opt("msg"), sid: opt("sid"), rev: opt("rev"),
    classtype: opt("classtype"), contents, pcre, refs,
    flow: opt("flow"), threshold: /threshold:/.test(opts) };
}

const STOP = new Set("the a an and or of to in for on with via by from is are rule rules detection detect detects suspicious possible potential activity attempt attempts".split(" "));
export const tokensOf = (s) => new Set(String(s || "").toLowerCase()
  .replace(/[^a-z0-9 ]/g, " ").split(/\s+/)
  .filter((t) => t.length > 2 && !STOP.has(t)));
export function tokenSimilarity(a, b) {
  const A = tokensOf(a), B = tokensOf(b);
  if (!A.size || !B.size) return 0;
  let hit = 0;
  for (const t of A) if (B.has(t)) hit += 1;
  return Math.round((hit / Math.min(A.size, B.size)) * 100) / 100;
}

const CLASS_RULES = [
  ["exploit", /exploit|vulnerab|cve-|rce|remote code|injection|overflow|traversal|deserial/i],
  ["malware", /malware|trojan|backdoor|ransom|stealer|loader|rat\b|beacon|c2|command.and.control/i],
  ["credential-access", /credential|password|brute|lsass|mimikatz|kerberoast|hash dump/i],
  ["persistence", /persistence|scheduled task|registry run|startup|service creation/i],
  ["defense-evasion", /evasion|obfuscat|amsi|disable.*defender|tamper/i],
  ["discovery", /discovery|enumeration|recon|whoami|net user/i],
  ["lateral-movement", /lateral|psexec|wmi|smb|rdp|winrm/i],
  ["exfiltration", /exfil|data theft|upload|dns tunnel/i],
];
const classify = (text, tags = []) => {
  const out = new Set();
  for (const [name, re] of CLASS_RULES) if (re.test(text)) out.add(name);
  for (const t of tags) if (t.startsWith("attack.")) out.add(t.slice(7));
  return [...out].slice(0, 8);
};

// Deterministic evaluation. `existing` = [{key,title,source,groups}]
// from loaded inventory + managed items; `discovered` = other
// discovered items for cross-source duplicate flags.
export function evaluateContent({ format, title, content, existing = [],
    discovered = [], meta = {} }) {
  const text = String(content || "");
  const errors = [], warnings = [], reasoning = [];
  let structure = {}, routing = {}, fpRisk = "medium", fpReasons = [];
  let perf = "low", perfReasons = [];
  let score = 30;
  const cves = cveRefsOf(text + " " + (meta.cveRefs || []).join(" "));

  if (format === "sigma") {
    const m = parseSigmaMeta(text);
    structure = m;
    if (!m.title) errors.push("Sigma document has no title");
    if (!m.hasDetection) errors.push("Sigma document has no detection block");
    if (!m.id) warnings.push("No Sigma rule id — duplicate tracking relies on title/content hash");
    if (!m.author) warnings.push("No author declared");
    const conv = convertSigma(text, { assignId: 119999 });
    routing = { engine: "sigma-convert", deployable: conv.supported,
      label: conv.supported
        ? "Converts to a native SIEM rule (preview below); approval stages it, deploy needs the restart gate"
        : `Conversion unsupported: ${conv.reason}`,
      conversion: { supported: conv.supported, reason: conv.reason,
        level: conv.level ?? null, conditions: conv.conditions || [],
        warnings: conv.warnings || [], unsupported: conv.unsupported || [],
        xmlPreview: conv.xml || null } };
    const condCount = conv.conditions?.length || 0;
    if (condCount <= 1) { fpRisk = "high";
      fpReasons.push("Single selection condition — broad match surface"); }
    else if (condCount >= 3) { fpRisk = "low";
      fpReasons.push(`${condCount} selection conditions narrow the match`); }
    if (["high", "critical"].includes(m.level)) { score += 20;
      reasoning.push(`Sigma level ${m.level} (+20)`); }
    else if (m.level === "medium") { score += 10;
      reasoning.push("Sigma level medium (+10)"); }
    if (conv.supported) { score += 10;
      reasoning.push("Convertible to native rule (+10)"); }
    else { score -= 15; reasoning.push("Not auto-convertible (-15)"); }
    perfReasons.push(`${condCount} converted condition(s); evaluated per event like other native rules`);
    if (condCount > 8) perf = "medium";
  } else if (format === "native") {
    const { blocks, errors: xmlErrors } = extractBlocks(text, "rule");
    structure = { blocks: blocks.length };
    for (const e of xmlErrors) errors.push(e.message);
    if (!blocks.length && !xmlErrors.length)
      errors.push("No <rule> element found");
    let validation = null;
    if (blocks.length) {
      validation = validateRuleXml(blocks[0].raw, {
        existingRuleIds: new Set(existing.map((x) => String(x.key))),
        existingGroups: new Set(existing.flatMap((x) => x.groups || [])),
      });
      structure.validation = { valid: validation.valid,
        errors: validation.errors, warnings: validation.warnings,
        item: validation.item || null };
      for (const e of validation.errors) errors.push(`${e.field}: ${e.message}`);
      for (const w of validation.warnings) warnings.push(`${w.field}: ${w.message}`);
      const level = validation.item?.level ?? null;
      if (level >= 10) { score += 20; reasoning.push(`Native level ${level} (+20)`); }
      else if (level >= 7) { score += 10; reasoning.push(`Native level ${level} (+10)`); }
    }
    routing = { engine: "native", deployable: errors.length === 0,
      label: "Native SIEM rule; approval stages it, deploy needs the restart gate" };
    const broad = /<match>\s*\*?\s*<\/match>|<regex>\s*\.\*\s*<\/regex>/i.test(text);
    if (broad) { fpRisk = "high"; fpReasons.push("Wildcard match pattern"); }
    else if (/<match>[^<]{12,}<\/match>/i.test(text)) { fpRisk = "low";
      fpReasons.push("Specific match string"); }
    const patterns = (text.match(/<(match|regex|field)\b/g) || []).length;
    perfReasons.push(`${patterns} pattern condition(s)`);
    if (patterns > 6) perf = "medium";
    if (/\(\.\*\)\+|\(\.\+\)\+/.test(text)) { perf = "high";
      perfReasons.push("Nested quantifier pattern — regex cost risk"); }
  } else if (format === "yara") {
    const y = parseYara(text);
    structure = { rules: y.rules, meta: y.meta,
      stringCount: y.strings.length,
      strings: y.strings.slice(0, 20), condition: y.condition };
    if (!y.rules.length) errors.push("No YARA rule declaration found");
    if (!y.hasCondition) errors.push("No condition block");
    if (y.braceBalance !== 0)
      errors.push(`Unbalanced braces (balance ${y.braceBalance})`);
    if (!y.hasStrings) warnings.push("No strings block — condition-only rule");
    if (!y.meta.author) warnings.push("No author in meta block");
    routing = { engine: "yara-endpoint", deployable: false,
      label: "Endpoint file rule — runs via the endpoint agent, not the SIEM manager. No dashboard deploy path exists yet; approval records the decision only." };
    const short = y.strings.filter((s) => s.value.replace(/["{} ]/g, "").length < 6);
    if (short.length) { fpRisk = "high";
      fpReasons.push(`${short.length} very short string(s) — likely false positives`); }
    else if (y.strings.length >= 3) { fpRisk = "low";
      fpReasons.push(`${y.strings.length} strings with a condition`); }
    if (/condition:\s*\n?\s*true\b/.test(text)) { fpRisk = "high";
      fpReasons.push("Condition is always true"); }
    perfReasons.push(`${y.strings.length} string pattern(s) scanned per file on endpoints`);
    if (y.strings.length > 40) perf = "medium";
    if (y.meta.severity && /high|critical/i.test(y.meta.severity)) {
      score += 15; reasoning.push("Declared severity high/critical (+15)"); }
  } else if (format === "network-ids") {
    const p = parseIdsRule(text);
    structure = p;
    if (!p.valid) errors.push(p.error);
    else {
      if (!p.sid) warnings.push("No sid — tracking relies on content hash");
      if (!p.msg) warnings.push("No msg description");
      routing = { engine: "network-ids", deployable: false,
        label: "Network IDS signature — deploys to the IDS engine separately. No dashboard deploy path exists yet; approval records the decision only." };
      if (p.contents.length <= 1 && !p.pcre.length) { fpRisk = "high";
        fpReasons.push("Single content match, no pcre narrowing"); }
      else if (p.contents.length >= 3) { fpRisk = "low";
        fpReasons.push(`${p.contents.length} content matches`); }
      if (p.threshold) fpReasons.push("Threshold configured — alert volume limited");
      perfReasons.push(`${p.contents.length} content + ${p.pcre.length} pcre pattern(s) per packet flow`);
      if (p.pcre.length > 2) perf = "medium";
      if (/exploit|attempted-admin|successful-admin/i.test(p.classtype || "")) {
        score += 15; reasoning.push(`Classtype ${p.classtype} (+15)`); }
    }
    if (!routing.engine) routing = { engine: "network-ids",
      deployable: false, label: "Network IDS signature (unparseable)" };
  } else if (format === "exploit-intel" || format === "vulnerability") {
    structure = { ...meta };
    routing = { engine: "intel-only", deployable: false,
      label: "Exploit/vulnerability intelligence — no rule to deploy. Approval marks it tracked; create a detection rule manually if coverage is needed." };
    fpRisk = "low";
    fpReasons.push("Intelligence record, not a detection rule — no alert false positives");
    perfReasons.push("No engine performance impact");
    if (meta.knownExploited) { score += 35;
      reasoning.push("Known actively exploited (+35)"); }
    if (meta.knownRansomwareUse) { score += 15;
      reasoning.push("Known ransomware campaign use (+15)"); }
    if (/critical/i.test(meta.severity || "")) { score += 20;
      reasoning.push("Severity critical (+20)"); }
    else if (/high/i.test(meta.severity || "")) { score += 12;
      reasoning.push("Severity high (+12)"); }
    if (meta.dueDate && Date.parse(meta.dueDate) < Date.now() + 14 * 86400e3) {
      score += 10; reasoning.push("Remediation due date within 14 days (+10)"); }
  } else {
    errors.push(`Unknown format ${format}`);
    routing = { engine: "unknown", deployable: false, label: "Unknown format" };
  }

  if (cves.length) { score += Math.min(20, cves.length * 8);
    reasoning.push(`${cves.length} CVE reference(s) (+${Math.min(20, cves.length * 8)})`); }
  if (errors.length) { score -= 25;
    reasoning.push(`Structure/syntax errors (${errors.length}) (-25)`); }
  if (fpRisk === "high") { score -= 10; reasoning.push("High false-positive risk (-10)"); }
  if (perf === "high") { score -= 5; reasoning.push("High performance implication (-5)"); }

  // Duplicate / similarity vs existing + other discovered.
  const similar = [];
  const titleText = `${title} ${structure.description || ""} ${structure.msg || ""}`;
  for (const x of existing) {
    const sim = tokenSimilarity(titleText, x.title);
    const exactId = structure.id && x.key === structure.id;
    if (exactId || sim >= 0.55)
      similar.push({ kind: "existing", key: x.key, title: x.title,
        source: x.source, similarity: exactId ? 1 : sim,
        reason: exactId ? "Same rule id already present"
          : `Title/logic token similarity ${sim}` });
  }
  for (const d of discovered) {
    const sim = tokenSimilarity(titleText, d.title);
    if (d.sameHash || sim >= 0.7)
      similar.push({ kind: "discovered", key: d.id, title: d.title,
        source: d.sourceKey, similarity: d.sameHash ? 1 : sim,
        reason: d.sameHash ? "Identical content hash already discovered"
          : `Similar discovered item (${sim})` });
  }
  similar.sort((a, b) => b.similarity - a.similarity);
  const topSimilar = similar.slice(0, 5);
  const duplicate = topSimilar.some((s) => s.similarity >= 0.9);
  if (duplicate) { score -= 20;
    reasoning.push("Likely duplicate of existing content (-20)"); }
  else if (topSimilar.length) { score -= 5;
    reasoning.push("Similar existing content exists (-5)"); }

  score = Math.max(0, Math.min(100, Math.round(score)));
  const priority = score >= 75 ? "critical" : score >= 55 ? "high"
    : score >= 35 ? "medium" : "low";
  return {
    evaluatedAt: nowIso(), deterministic: true,
    valid: errors.length === 0, errors, warnings, structure,
    routing, cveRefs: cves,
    classification: classify(`${title} ${text.slice(0, 4000)}`,
      structure.tags || []),
    duplicate, similar: topSimilar,
    falsePositiveRisk: fpRisk, falsePositiveReasons: fpReasons,
    performance: perf, performanceReasons: perfReasons,
    priorityScore: score, priority, reasoning,
    contentBytes: text.length,
  };
}

// ---------- fetcher (polite, capped, etag-aware, text only) ----------
async function fetchCapped(url, { cap = CAPS.fetchBytes, etag = null,
    accept = "application/json" } = {}) {
  const headers = { "user-agent": "CyberTitan-SOC-Discovery/1.0",
    accept };
  if (etag) headers["if-none-match"] = etag;
  const res = await fetch(url, { headers, redirect: "follow",
    signal: AbortSignal.timeout(45000) });
  if (res.status === 304)
    return { status: 304, text: "", etag: res.headers.get("etag") || etag,
      rateRemaining: res.headers.get("x-ratelimit-remaining") };
  if (!res.ok) {
    const err = new Error(`upstream http ${res.status} for ${new URL(url).host}`);
    err.status = res.status; throw err;
  }
  const reader = res.body.getReader();
  const chunks = []; let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > cap) {
      await reader.cancel().catch(() => {});
      throw new Error(`upstream response exceeds ${cap} byte cap — refused`);
    }
    chunks.push(value);
  }
  return { status: res.status,
    text: Buffer.concat(chunks).toString("utf8"),
    etag: res.headers.get("etag"),
    rateRemaining: res.headers.get("x-ratelimit-remaining") };
}

function diskGuard() {
  try {
    const st = fs.statfsSync("/");
    const free = st.bavail * st.bsize;
    if (free < CAPS.minFreeBytes)
      throw new Error(`disk guard: only ${Math.round(free / 1024 ** 3 * 10) / 10}GB free — discovery fetch refused`);
    return free;
  } catch (e) {
    if (/disk guard/.test(e.message)) throw e;
    return null; // statfs unavailable: proceed, caps still apply
  }
}

// Existing-content snapshot for duplicate detection (cached 5m).
let existingCache = { at: 0, data: null };
async function existingContent() {
  if (existingCache.data && Date.now() - existingCache.at < 300000)
    return existingCache.data;
  let inv = { rules: [] };
  try { inv = await getInventory(); } catch { /* manager down: managed only */ }
  const { rows } = await queryPostgres(
    `SELECT item_key,title,source,metadata FROM soc_content_items
     WHERE deleted_at IS NULL AND kind='rule'`).catch(() => ({ rows: [] }));
  const data = [
    ...inv.rules.map((r) => ({ key: r.key, title: r.title,
      source: r.source, groups: r.groups })),
    ...rows.map((r) => ({ key: r.item_key, title: r.title,
      source: "managed", groups: r.metadata?.groups || [] })),
  ];
  existingCache = { at: Date.now(), data };
  return data;
}

async function evaluateStored(item) {
  const content = item.edited_content || item.raw_content;
  const existing = await existingContent();
  const { rows: others } = await queryPostgres(
    `SELECT id,title,source_key,dedupe_hash FROM soc_discovered_items
     WHERE id<>$1 ORDER BY fetched_at DESC LIMIT 300`, [item.id]);
  const analysis = evaluateContent({ format: item.format,
    title: item.title, content, existing,
    discovered: others.map((o) => ({ id: o.id, title: o.title,
      sourceKey: o.source_key, sameHash: o.dedupe_hash === item.dedupe_hash })),
    meta: item.meta || {} });
  const probe = await probeModel(3000).catch(() => ({ status: "offline" }));
  const narrativeStatus = probe.status === "connected" ? "queued" : "offline";
  await queryPostgres(
    `UPDATE soc_discovered_items SET analysis=$2::jsonb,
       cve_refs=$3::jsonb, narrative_status=$4,
       narrative_error=$5, narrative_next_retry_at=$6, updated_at=now()
     WHERE id=$1`,
    [item.id, JSON.stringify(analysis), JSON.stringify(analysis.cveRefs),
     narrativeStatus,
     narrativeStatus === "offline"
       ? `AI model offline (${probe.error || probe.status}) — deterministic analysis only; narrative queued for retry`
       : null,
     narrativeStatus === "offline"
       ? new Date(Date.now() + 30 * 60000).toISOString() : null]);
  return analysis;
}

async function ingestItem(source, { externalId, title, author, format,
    content, url = null, meta = {} }) {
  const raw = String(content || "").slice(0, CAPS.rawBytes);
  if (!raw.trim()) return { created: false, reason: "empty" };
  const hash = sha256(raw.replace(/\s+/g, " ").trim());
  const id = randomUUID();
  const { rows } = await queryPostgres(
    `INSERT INTO soc_discovered_items
       (id,source_key,external_id,dedupe_hash,title,author,format,
        raw_content,cve_refs,item_url,status)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,'pending')
     ON CONFLICT (source_key,external_id) DO NOTHING RETURNING *`,
    [id, source.source_key, String(externalId).slice(0, 300), hash,
     sanitizeLabel(title || "Untitled").slice(0, 300),
     author ? sanitizeLabel(author).slice(0, 120) : null,
     format, raw, JSON.stringify(cveRefsOf(raw)), url]);
  if (!rows.length) return { created: false, reason: "duplicate-external-id" };
  const item = { ...rows[0], meta };
  const analysis = await evaluateStored(item);
  await auditDiscovery(null, "system", "Discovered item",
    { itemId: id, sourceKey: source.source_key,
      after: { title: item.title, format, priority: analysis.priority,
        score: analysis.priorityScore, duplicate: analysis.duplicate,
        valid: analysis.valid } });
  return { created: true, id, analysis };
}

async function purgeDiscovery() {
  // Retention: decided rows capped, total capped; pending never purged
  // by age (human queue), only the hard total cap trims oldest decided.
  await queryPostgres(
    `DELETE FROM soc_discovered_items WHERE id IN (
       SELECT id FROM soc_discovered_items
       WHERE status IN ('rejected','rolled-back')
       ORDER BY updated_at DESC OFFSET $1)`, [CAPS.keepDecided]);
  const { rows } = await queryPostgres(
    "SELECT count(*)::int AS n FROM soc_discovered_items");
  if (rows[0].n > CAPS.maxItems)
    await queryPostgres(
      `DELETE FROM soc_discovered_items WHERE id IN (
         SELECT id FROM soc_discovered_items
         WHERE status<>'pending' ORDER BY updated_at ASC LIMIT $1)`,
      [rows[0].n - CAPS.maxItems]);
}

// Per-format source fetchers. Each returns {found, created, cursor,
// etag, note}. All content is untrusted text; nothing is executed.
async function fetchGithubRules(source, { repo, path, exts, format }) {
  const since = source.cursor
    ? `&since=${encodeURIComponent(source.cursor)}` : "";
  const listUrl = `https://api.github.com/repos/${repo}/commits?per_page=20`
    + (path ? `&path=${encodeURIComponent(path)}` : "") + since;
  const list = await fetchCapped(listUrl, { etag: source.etag });
  if (list.status === 304)
    return { found: 0, created: 0, notModified: true, etag: list.etag };
  const commits = JSON.parse(list.text);
  if (!Array.isArray(commits)) throw new Error("unexpected commits payload");
  let created = 0, found = 0, newest = source.cursor;
  for (const commit of commits) {
    if (created >= CAPS.newPerCheck) break;
    const date = commit.commit?.author?.date;
    if (date && (!newest || date > newest)) newest = date;
    if (source.cursor && date && date <= source.cursor
        && commit.sha === source.cursorSha) continue;
    await sleep(400); // polite pacing
    const detail = await fetchCapped(
      `https://api.github.com/repos/${repo}/commits/${commit.sha}`);
    const files = (JSON.parse(detail.text).files || [])
      .filter((f) => ["added", "modified"].includes(f.status)
        && !/(^|\/)index[^/]*\.yar(a)?$/i.test(f.filename)
        && !/_index\.yar(a)?$/i.test(f.filename)
        && exts.some((e) => f.filename.toLowerCase().endsWith(e))
        && (!path || f.filename.startsWith(path + "/"))
        && f.raw_url);
    for (const f of files) {
      if (created >= CAPS.newPerCheck) break;
      found += 1;
      await sleep(300);
      const raw = await fetchCapped(f.raw_url,
        { cap: CAPS.ruleFileBytes, accept: "text/plain" });
      const meta = format === "sigma" ? parseSigmaMeta(raw.text)
        : parseYara(raw.text);
      const title = format === "sigma" ? (meta.title || f.filename)
        : (meta.meta?.description || meta.rules?.[0] || f.filename);
      const author = format === "sigma" ? meta.author
        : (meta.meta?.author || commit.commit?.author?.name);
      const r = await ingestItem(source, {
        externalId: `${f.filename}@${f.sha}`, title, author, format,
        content: raw.text,
        url: `https://github.com/${repo}/blob/${commit.sha}/${f.filename}` });
      if (r.created) created += 1;
      if (detail.rateRemaining !== null
          && Number(detail.rateRemaining) < 5)
        return { found, created, cursor: newest, etag: list.etag,
          note: "upstream rate limit low — stopped early, will resume next check" };
    }
  }
  return { found, created, cursor: newest, etag: list.etag };
}

async function fetchIdsFeed(source) {
  const res = await fetchCapped(source.url,
    { etag: source.etag, accept: "text/plain" });
  if (res.status === 304)
    return { found: 0, created: 0, notModified: true, etag: res.etag };
  const rules = res.text.split("\n")
    .filter((l) => /^(alert|drop)\s/.test(l.trim()))
    .map((l) => ({ line: l.trim(), parsed: parseIdsRule(l) }))
    .filter((r) => r.parsed.valid && r.parsed.sid);
  const maxSid = Math.max(0, ...rules.map((r) => Number(r.parsed.sid) || 0));
  const cursorSid = Number(source.cursor || 0);
  // First check: sample the newest signatures by sid (labelled in the
  // run note); later checks ingest only sids above the cursor plus
  // revision changes for already-discovered sids.
  const { rows: known } = await queryPostgres(
    `SELECT external_id FROM soc_discovered_items WHERE source_key=$1`,
    [source.source_key]);
  const knownIds = new Set(known.map((k) => k.external_id));
  let candidates = rules.filter((r) =>
    Number(r.parsed.sid) > cursorSid
    || (knownIds.has(`sid:${r.parsed.sid}:rev:${r.parsed.rev}`) === false
        && [...knownIds].some((k) => k.startsWith(`sid:${r.parsed.sid}:`))));
  candidates.sort((a, b) => Number(b.parsed.sid) - Number(a.parsed.sid));
  const firstRun = !source.cursor;
  candidates = candidates.slice(0, CAPS.newPerCheck);
  let created = 0;
  for (const r of candidates) {
    const out = await ingestItem(source, {
      externalId: `sid:${r.parsed.sid}:rev:${r.parsed.rev || 0}`,
      title: r.parsed.msg || `Network IDS signature ${r.parsed.sid}`,
      author: "Network IDS open feed", format: "network-ids",
      content: r.line });
    if (out.created) created += 1;
  }
  return { found: rules.length, created, cursor: String(maxSid),
    etag: res.etag,
    note: firstRun
      ? `first check: sampled newest ${candidates.length} of ${rules.length} exploit signatures by sid; later checks ingest new/revised only`
      : `${candidates.length} new/revised signature(s) above sid cursor ${cursorSid}` };
}

async function fetchKev(source) {
  const res = await fetchCapped(source.url, { etag: source.etag });
  if (res.status === 304)
    return { found: 0, created: 0, notModified: true, etag: res.etag };
  const data = JSON.parse(res.text);
  const vulns = (data.vulnerabilities || [])
    .sort((a, b) => String(b.dateAdded).localeCompare(String(a.dateAdded)));
  const cursor = source.cursor || "";
  const fresh = vulns.filter((v) => !cursor || v.dateAdded > cursor
    || (v.dateAdded === cursor));
  const batch = (cursor ? fresh : vulns).slice(0, CAPS.newPerCheck);
  let created = 0;
  for (const v of batch) {
    const content = [
      `CVE: ${v.cveID}`,
      `Vendor/Product: ${v.vendorProject} ${v.product}`,
      `Name: ${v.vulnerabilityName}`,
      `Date added: ${v.dateAdded}  Due date: ${v.dueDate}`,
      `Known ransomware campaign use: ${v.knownRansomwareCampaignUse}`,
      `Required action: ${v.requiredAction}`,
      `Notes: ${v.notes || ""}`,
    ].join("\n");
    const out = await ingestItem(source, {
      externalId: v.cveID,
      title: `${v.cveID} — ${v.vendorProject} ${v.product}: ${v.vulnerabilityName}`,
      author: "Known exploited catalog", format: "exploit-intel",
      content, meta: { knownExploited: true,
        knownRansomwareUse: /known/i.test(v.knownRansomwareCampaignUse || ""),
        dueDate: v.dueDate, dateAdded: v.dateAdded,
        cveRefs: [v.cveID] } });
    if (out.created) created += 1;
  }
  return { found: vulns.length, created,
    cursor: vulns[0]?.dateAdded || cursor, etag: res.etag,
    note: cursor ? `${batch.length} catalog entr(ies) since ${cursor}`
      : `first check: newest ${batch.length} of ${vulns.length} catalog entries` };
}

async function fetchAdvisories(source) {
  const res = await fetchCapped(
    "https://api.github.com/advisories?per_page=30&type=reviewed",
    { etag: source.etag });
  if (res.status === 304)
    return { found: 0, created: 0, notModified: true, etag: res.etag };
  const list = JSON.parse(res.text);
  if (!Array.isArray(list)) throw new Error("unexpected advisories payload");
  let created = 0;
  for (const a of list.slice(0, CAPS.newPerCheck)) {
    const content = [
      `Advisory: ${a.ghsa_id}${a.cve_id ? `  CVE: ${a.cve_id}` : ""}`,
      `Severity: ${a.severity}  Published: ${a.published_at}`,
      `Summary: ${a.summary}`,
      `Description: ${String(a.description || "").slice(0, 6000)}`,
      `Affected: ${(a.vulnerabilities || []).map((v) =>
        `${v.package?.ecosystem || ""}/${v.package?.name || ""} ${v.vulnerable_version_range || ""}`).join("; ")}`,
    ].join("\n");
    const out = await ingestItem(source, {
      externalId: a.ghsa_id,
      title: `${a.cve_id || a.ghsa_id} — ${a.summary}`,
      author: "Public advisories feed", format: "exploit-intel",
      content, url: a.html_url,
      meta: { severity: a.severity, publishedAt: a.published_at,
        cveRefs: a.cve_id ? [a.cve_id] : [] } });
    if (out.created) created += 1;
  }
  return { found: list.length, created, etag: res.etag,
    cursor: list[0]?.published_at || source.cursor };
}

const FETCHERS = {
  "sigma-community": (s) => fetchGithubRules(s,
    { repo: "SigmaHQ/sigma", path: "rules", exts: [".yml", ".yaml"],
      format: "sigma" }),
  "yara-community": (s) => fetchGithubRules(s,
    { repo: "Yara-Rules/rules", path: "", exts: [".yar", ".yara"],
      format: "yara" }),
  "network-ids-open": fetchIdsFeed,
  "known-exploited-catalog": fetchKev,
  "public-advisories": fetchAdvisories,
};


// ---------- custom (operator-added) sources ----------
// Types offered in the UI mapped to stored format/category. Exploit
// and Vulnerability both ingest as exploit-intel items (approval =
// tracked, no deploy path); the stored format keeps them distinct.
export const CUSTOM_SOURCE_TYPES = {
  sigma: { format: "sigma", category: "rules", label: "Sigma" },
  yara: { format: "yara", category: "rules", label: "YARA" },
  "network-ids": { format: "network-ids", category: "rules",
    label: "Network IDS" },
  exploit: { format: "exploit-intel", category: "exploit",
    label: "Exploit" },
  vulnerability: { format: "vulnerability", category: "exploit",
    label: "Vulnerability" },
};
const TYPE_FOR_FORMAT = { sigma: "sigma", yara: "yara",
  "network-ids": "network-ids", "exploit-intel": "exploit",
  vulnerability: "vulnerability", native: "native" };

function isBlockedIp(ip) {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    return a === 0 || a === 10 || a === 127
      || (a === 169 && b === 254)            // link-local / metadata
      || (a === 172 && b >= 16 && b <= 31)   // private
      || (a === 192 && b === 168)            // private
      || (a === 100 && b >= 64 && b <= 127)  // CGNAT shared space
      || (a === 192 && b === 0) || (a === 198 && (b === 18 || b === 51))
      || (a === 203 && b === 0)              // documentation/reserved
      || a >= 224;                           // multicast / reserved
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase().replace(/^\[|\]$/g, "");
    if (v === "::" || v === "::1") return true;
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(v);
    if (mapped) return isBlockedIp(mapped[1]);
    const head = v.split(":")[0];
    const first = parseInt(head || "0", 16);
    return (first & 0xfe00) === 0xfc00       // fc00::/7 unique-local
      || (first & 0xffc0) === 0xfe80         // fe80::/10 link-local
      || (first & 0xff00) === 0xff00         // multicast
      || v.startsWith("2001:db8");           // documentation
  }
  return true; // unparseable address: refuse
}

// SSRF guard for operator-supplied URLs: http/https only, no embedded
// credentials, standard ports only, no local/private/link-local/
// metadata targets — checked on the literal host AND on every DNS
// answer. Redirects are re-validated hop by hop in fetchSafe.
// Residual risk: DNS answers can change between check and connect
// (rebinding); the redirect re-check and public-IP requirement keep
// this to a narrow window, it is not a pinned-connection guarantee.
export async function validateSourceUrl(raw) {
  let u;
  try { u = new URL(String(raw || "").trim()); }
  catch { throw httpError(400, "invalid_url",
    { message: "URL is not a valid absolute URL" }); }
  if (!["http:", "https:"].includes(u.protocol))
    throw httpError(400, "url_scheme_not_allowed",
      { message: "Only http:// and https:// source URLs are allowed" });
  if (u.username || u.password)
    throw httpError(400, "url_credentials_not_allowed",
      { message: "URLs with embedded credentials are not allowed" });
  const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (!host || host === "localhost" || host.endsWith(".localhost")
      || host.endsWith(".local") || host.endsWith(".internal")
      || host === "metadata.google.internal")
    throw httpError(400, "url_host_not_allowed",
      { message: "Local/internal hostnames are not allowed as sources" });
  if (u.port && !["80", "443"].includes(u.port))
    throw httpError(400, "url_port_not_allowed",
      { message: "Only standard ports 80/443 are allowed for sources" });
  if (net.isIP(host)) {
    if (isBlockedIp(host))
      throw httpError(400, "url_private_address",
        { message: "Private, loopback, link-local and metadata addresses are not allowed as sources" });
  } else {
    let answers;
    try { answers = await dns.lookup(host, { all: true }); }
    catch { throw httpError(400, "url_dns_failed",
      { message: `Could not resolve host ${host} — check the URL` }); }
    if (!answers.length || answers.some((a) => isBlockedIp(a.address)))
      throw httpError(400, "url_resolves_private",
        { message: `Host ${host} resolves to a private/internal address — refused` });
  }
  u.hash = "";
  return u.toString();
}

// Fetch an operator URL with the SSRF guard applied to the initial
// URL and to every redirect hop; timeout + size cap; text only.
async function fetchSafe(rawUrl, { cap = CAPS.fetchBytes, etag = null,
    timeoutMs = 20000 } = {}) {
  let url = await validateSourceUrl(rawUrl);
  for (let hop = 0; hop <= 3; hop += 1) {
    const headers = { "user-agent": "CyberTitan-SOC-Discovery/1.0",
      accept: "text/plain, application/json, application/xml, */*" };
    if (etag && hop === 0) headers["if-none-match"] = etag;
    let res;
    try {
      res = await fetch(url, { headers, redirect: "manual",
        signal: AbortSignal.timeout(timeoutMs) });
    } catch (e) {
      throw new Error(e.name === "TimeoutError" || /timed? ?out/i.test(e.message)
        ? `fetch timed out after ${Math.round(timeoutMs / 1000)}s for ${new URL(url).host}`
        : `fetch failed for ${new URL(url).host}: ${e.cause?.message || e.message}`);
    }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get("location");
      await res.body?.cancel().catch(() => {});
      if (!loc) throw new Error(`upstream redirect without location (http ${res.status})`);
      if (hop === 3) throw new Error("too many redirects (max 3)");
      url = await validateSourceUrl(new URL(loc, url).toString());
      continue;
    }
    if (res.status === 304)
      return { status: 304, text: "", bytes: 0, finalUrl: url,
        contentType: res.headers.get("content-type") || "",
        etag: res.headers.get("etag") || etag };
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      const err = new Error(`upstream http ${res.status} for ${new URL(url).host}`);
      err.status = res.status; throw err;
    }
    const reader = res.body.getReader();
    const chunks = []; let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > cap) {
        await reader.cancel().catch(() => {});
        throw new Error(`upstream response exceeds ${cap} byte cap — refused`);
      }
      chunks.push(value);
    }
    return { status: res.status, bytes: total, finalUrl: url,
      contentType: res.headers.get("content-type") || "",
      text: Buffer.concat(chunks).toString("utf8"),
      etag: res.headers.get("etag") };
  }
  throw new Error("too many redirects (max 3)");
}

// Count rule-like entries in fetched text (test fetch + ingest share
// the parsers so the count matches what a check would ingest).
export function parseCustomItems(format, text) {
  const body = String(text || "");
  const items = [];
  if (format === "sigma") {
    const docs = body.split(/^---\s*$/m).map((d) => d.trim())
      .filter((d) => /^title:/m.test(d) && /^\s*detection:/m.test(d));
    for (const d of docs) {
      const m = parseSigmaMeta(d);
      items.push({ externalId: m.id ? `sigma:${m.id}`
          : `hash:${sha256(d).slice(0, 24)}`,
        title: m.title || "Untitled Sigma rule", author: m.author,
        content: d });
    }
  } else if (format === "yara") {
    const starts = [...body.matchAll(
      /(?:^|\n)\s*(?:private\s+|global\s+)?rule\s+([A-Za-z_][\w]*)/g)];
    starts.forEach((m, i) => {
      const chunk = body.slice(m.index,
        i + 1 < starts.length ? starts[i + 1].index : undefined).trim();
      const y = parseYara(chunk);
      items.push({ externalId: `yara:${m[1]}:${sha256(chunk).slice(0, 12)}`,
        title: y.meta.description || m[1],
        author: y.meta.author || null, content: chunk });
    });
  } else if (format === "network-ids") {
    for (const line of body.split("\n")) {
      const t = line.trim();
      if (!/^(alert|drop|reject|pass)\s/.test(t)) continue;
      const p = parseIdsRule(t);
      if (!p.valid) continue;
      items.push({ externalId: p.sid
          ? `sid:${p.sid}:rev:${p.rev || 0}`
          : `hash:${sha256(t).slice(0, 24)}`,
        title: p.msg || `Network IDS signature ${p.sid || ""}`.trim(),
        author: null, content: t });
    }
  } else { // exploit-intel / vulnerability feeds: JSON, RSS/XML, text
    let parsed = null;
    try { parsed = JSON.parse(body); } catch { /* not JSON */ }
    const list = Array.isArray(parsed) ? parsed
      : parsed?.vulnerabilities || parsed?.items || parsed?.data
        || parsed?.results || null;
    if (Array.isArray(list)) {
      for (const v of list) {
        if (!v || typeof v !== "object") continue;
        const cve = v.cveID || v.cve_id || v.cve || v.id || null;
        const content = JSON.stringify(v, null, 2);
        items.push({ externalId: cve ? String(cve).slice(0, 120)
            : `hash:${sha256(content).slice(0, 24)}`,
          title: [cve, v.vulnerabilityName || v.title || v.name
            || v.summary || v.description]
            .filter(Boolean).join(" — ").slice(0, 280)
            || "Feed entry",
          author: null, content,
          meta: { cveRefs: cveRefsOf(content) } });
      }
    } else if (/<(item|entry)[\s>]/i.test(body)) {
      const blocks = body.split(/<(?:item|entry)[\s>]/i).slice(1);
      for (const b of blocks) {
        const pick = (tag) => {
          const m = new RegExp(`<${tag}[^>]*>([\\s\\S]*?)</${tag}>`, "i")
            .exec(b);
          return m ? m[1].replace(/<!\[CDATA\[|\]\]>/g, "")
            .replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim() : "";
        };
        const title = pick("title");
        const content = [title, pick("link") || pick("guid"),
          pick("pubDate") || pick("published") || pick("updated"),
          pick("description") || pick("summary")].filter(Boolean).join("\n");
        if (!content.trim()) continue;
        items.push({ externalId: `hash:${sha256(content).slice(0, 24)}`,
          title: title || "Feed entry", author: null, content,
          meta: { cveRefs: cveRefsOf(content) } });
      }
    } else if (body.trim()) {
      const cves = cveRefsOf(body);
      items.push({ externalId: cves[0] || `hash:${sha256(body).slice(0, 24)}`,
        title: (body.split("\n").find((l) => l.trim()) || "Feed entry")
          .trim().slice(0, 280),
        author: null, content: body.slice(0, CAPS.rawBytes),
        meta: { cveRefs: cves } });
    }
  }
  return items;
}

// A public repository URL (host github.com, /owner/repo[/tree/branch/
// path]) for Sigma/YARA types is checked via the commits pipeline,
// like the built-in community sources; anything else is fetched as a
// feed/file and parsed per format. Either way items land in pending
// approvals only — the existing ingest pipeline.
function githubRepoOf(url) {
  try {
    const u = new URL(url);
    if (u.hostname !== "github.com") return null;
    const parts = u.pathname.split("/").filter(Boolean);
    if (parts.length < 2) return null;
    const repo = `${parts[0]}/${parts[1].replace(/\.git$/, "")}`;
    let path = "";
    if (parts[2] === "tree" && parts.length > 4)
      path = parts.slice(4).join("/");
    return { repo, path };
  } catch { return null; }
}

async function fetchCustomSource(source) {
  const gh = ["sigma", "yara"].includes(source.format)
    ? githubRepoOf(source.url) : null;
  if (gh)
    return fetchGithubRules(source, { repo: gh.repo, path: gh.path,
      exts: source.format === "sigma" ? [".yml", ".yaml"]
        : [".yar", ".yara"], format: source.format });
  const res = await fetchSafe(source.url, { etag: source.etag });
  if (res.status === 304)
    return { found: 0, created: 0, notModified: true, etag: res.etag };
  const candidates = parseCustomItems(source.format, res.text);
  if (!candidates.length)
    throw new Error("no rule-like items found in the fetched content — check the URL and source type");
  const { rows: known } = await queryPostgres(
    "SELECT external_id FROM soc_discovered_items WHERE source_key=$1",
    [source.source_key]);
  const knownIds = new Set(known.map((k) => k.external_id));
  const fresh = candidates.filter((c) => !knownIds.has(c.externalId));
  let created = 0;
  for (const c of fresh.slice(0, CAPS.newPerCheck)) {
    const out = await ingestItem(source, { externalId: c.externalId,
      title: c.title, author: c.author,
      format: source.format === "vulnerability"
        ? "exploit-intel" : source.format,
      content: c.content, url: res.finalUrl, meta: c.meta || {} });
    if (out.created) created += 1;
  }
  return { found: candidates.length, created, etag: res.etag,
    note: `${candidates.length} rule-like item(s) in feed, ${fresh.length} new; ingested ${created} into pending approvals` };
}

// Test fetch: validates + fetches with caps and reports what a check
// would see. Never ingests, never writes source state.
export async function testSourceFetch(rawUrl, type) {
  const spec = CUSTOM_SOURCE_TYPES[type];
  if (!spec) throw httpError(400, "unknown_type",
    { message: "Type must be Sigma, YARA, Network IDS, Exploit or Vulnerability" });
  const url = await validateSourceUrl(rawUrl);
  const gh = ["sigma", "yara"].includes(spec.format)
    ? githubRepoOf(url) : null;
  const target = gh
    ? `https://api.github.com/repos/${gh.repo}/commits?per_page=5`
      + (gh.path ? `&path=${encodeURIComponent(gh.path)}` : "")
    : url;
  const started = Date.now();
  const res = await fetchSafe(target, { timeoutMs: 15000 });
  let ruleLikeCount = null, note;
  if (gh) {
    let commits = [];
    try { commits = JSON.parse(res.text); } catch { /* counted below */ }
    ruleLikeCount = Array.isArray(commits) ? commits.length : 0;
    note = "Repository URL: checks follow new commits and ingest changed rule files into pending approvals. Count shown is recent commits visible.";
  } else {
    ruleLikeCount = parseCustomItems(spec.format, res.text).length;
    note = ruleLikeCount
      ? "Rule-like items found. A check would ingest new ones into pending approvals only — nothing was ingested by this test."
      : "Reachable, but no rule-like items were found for this type — check the URL and type before saving.";
  }
  return { ok: true, status: res.status, finalUrl: res.finalUrl,
    contentType: res.contentType || "unknown", bytes: res.bytes,
    ruleLikeCount, durationMs: Date.now() - started, note };
}

const normalizeUrlKey = (u) => String(u || "").trim().toLowerCase()
  .replace(/\/+$/, "");
async function assertNoDuplicateSource({ label, url, excludeKey = null }) {
  const { rows } = await queryPostgres(
    "SELECT source_key,label,url FROM soc_discovery_sources");
  for (const r of rows) {
    if (excludeKey && r.source_key === excludeKey) continue;
    if (label && r.label.trim().toLowerCase() === label.trim().toLowerCase())
      throw httpError(409, "duplicate_source_name",
        { message: `A source named "${r.label}" already exists` });
    if (url && r.url && normalizeUrlKey(r.url) === normalizeUrlKey(url))
      throw httpError(409, "duplicate_source_url",
        { message: `This URL is already used by source "${r.label}"` });
  }
}
function validateSourceInput(input, { partial = false } = {}) {
  const out = {};
  if (!partial || input.name !== undefined || input.label !== undefined) {
    const name = String(input.name ?? input.label ?? "").trim();
    if (name.length < 3 || name.length > 120)
      throw httpError(400, "name_3_to_120_chars",
        { message: "Source name must be 3–120 characters" });
    out.label = name;
  }
  if (input.description !== undefined)
    out.description = String(input.description || "").trim().slice(0, 500);
  if (!partial || input.type !== undefined) {
    const spec = CUSTOM_SOURCE_TYPES[input.type];
    if (!spec) throw httpError(400, "unknown_type",
      { message: "Type must be Sigma, YARA, Network IDS, Exploit or Vulnerability" });
    out.type = input.type; out.format = spec.format;
    out.category = spec.category;
  }
  if (!partial || input.intervalMinutes !== undefined) {
    const m = Number(input.intervalMinutes ?? 360);
    if (!Number.isInteger(m) || m < 15 || m > 43200)
      throw httpError(400, "interval_minutes_15_to_43200",
        { message: "Check interval must be between 15 minutes and 30 days" });
    out.intervalMinutes = m;
  }
  if (input.enabled !== undefined) {
    if (typeof input.enabled !== "boolean")
      throw httpError(400, "enabled_must_be_boolean",
        { message: "Enabled must be true or false" });
    out.enabled = input.enabled;
  }
  return out;
}

// One source check. Disabled sources never check (manual included —
// the operator re-enables first); failures are recorded honestly.
export async function checkSource(key, actor = "system") {
  await ensureDiscoverySchema();
  const source = await getSource(key);
  if (!source) throw httpError(404, "source_not_found");
  if (key === "manual")
    throw httpError(409, "manual_source_not_fetchable",
      { message: "Manual submission source is not fetched from a feed" });
  if (!source.enabled)
    throw httpError(409, "source_disabled",
      { message: `Source "${source.label}" is disabled — checks are stopped until it is re-enabled` });
  const claim = await queryPostgres(
    `UPDATE soc_discovery_sources SET checking=true, updated_at=now()
     WHERE source_key=$1 AND checking=false RETURNING *`, [key]);
  if (!claim.rows.length)
    throw httpError(409, "check_already_running");
  const started = Date.now();
  try {
    diskGuard();
    const fetcher = FETCHERS[key]
      || (source.custom ? fetchCustomSource : null);
    if (!fetcher) throw new Error(`no fetcher registered for ${key}`);
    const result = await fetcher(source);
    await queryPostgres(
      `UPDATE soc_discovery_sources SET checking=false,
         check_requested=false, last_check_at=now(),
         next_check_at=now() + make_interval(mins => interval_minutes),
         last_status=$2, last_error=NULL, failed_attempts=0,
         total_checks=total_checks+1, total_found=total_found+$3,
         etag=COALESCE($4,etag), cursor=COALESCE($5,cursor),
         updated_at=now()
       WHERE source_key=$1`,
      [key, result.notModified ? "not-modified" : "ok",
       result.created || 0, result.etag || null, result.cursor || null]);
    await purgeDiscovery();
    await auditDiscovery(null, actor, "Source check",
      { sourceKey: key, after: { found: result.found,
        created: result.created, notModified: !!result.notModified,
        note: result.note || null, durationMs: Date.now() - started } });
    return { key, ...result, durationMs: Date.now() - started };
  } catch (e) {
    await queryPostgres(
      `UPDATE soc_discovery_sources SET checking=false,
         check_requested=false, last_check_at=now(),
         next_check_at=now() + make_interval(mins =>
           LEAST(interval_minutes, 60)),
         last_status='failed', last_error=$2,
         failed_attempts=failed_attempts+1,
         total_checks=total_checks+1, updated_at=now()
       WHERE source_key=$1`,
      [key, String(e.message || e).slice(0, 500)]);
    await auditDiscovery(null, actor, "Source check failed",
      { sourceKey: key, after: { error: String(e.message || e) },
        result: "Failed" });
    throw e;
  }
}

// ---------- AI narrative (8B, only when reachable) ----------
async function callModelNarrative(item) {
  const base = env("COPILOT_API_URL").replace(/\/$/, "");
  const model = env("COPILOT_MODEL");
  const style = (env("COPILOT_API_STYLE") || "ollama").toLowerCase();
  const a = item.analysis || {};
  const prompt = "Evaluate this discovered detection/intelligence item "
    + "for a SOC approver in at most 180 words: what it detects, "
    + "likely false positives, and whether to approve. Use ONLY the "
    + "deterministic analysis provided; never invent CVEs, IPs or "
    + "facts. Generalized terms only; never name backend tools.\n"
    + JSON.stringify({ title: item.title, format: item.format,
      source: item.source_key, priority: a.priority,
      score: a.priorityScore, valid: a.valid, errors: a.errors,
      duplicate: a.duplicate, similar: a.similar,
      falsePositiveRisk: a.falsePositiveRisk,
      performance: a.performance, classification: a.classification,
      cveRefs: a.cveRefs, routing: a.routing?.label,
      reasoning: a.reasoning }).slice(0, 6000);
  const messages = [
    { role: "system", content: "You are the AI analyst inside a "
      + "security operations dashboard helping a human approver." },
    { role: "user", content: prompt }];
  if (style !== "openai") {
    const res = await fetch(`${base}/api/chat`, { method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model, messages, stream: false,
        options: { temperature: 0.2, num_predict: 400 } }),
      signal: AbortSignal.timeout(180000) });
    if (!res.ok) throw new Error(`model http ${res.status}`);
    return sanitizeLabel((await res.json()).message?.content || "");
  }
  const res = await fetch(`${base}/v1/chat/completions`, { method: "POST",
    headers: { "content-type": "application/json",
      ...(env("COPILOT_API_KEY")
        ? { authorization: `Bearer ${env("COPILOT_API_KEY")}` } : {}) },
    body: JSON.stringify({ model, messages, temperature: 0.2,
      max_tokens: 400 }),
    signal: AbortSignal.timeout(180000) });
  if (!res.ok) throw new Error(`model http ${res.status}`);
  return sanitizeLabel(
    (await res.json()).choices?.[0]?.message?.content || "");
}

let narrativeInFlight = false;
export async function processDiscoveryNarratives() {
  if (narrativeInFlight) return;
  narrativeInFlight = true;
  try {
    await ensureDiscoverySchema();
    const { rows } = await queryPostgres(
      `SELECT * FROM soc_discovered_items
       WHERE narrative_status IN ('queued','offline')
         AND (narrative_next_retry_at IS NULL
              OR narrative_next_retry_at <= now())
       ORDER BY fetched_at ASC LIMIT 1`);
    if (!rows.length) return;
    const item = rows[0];
    const probe = await probeModel(3000).catch(() => ({ status: "offline" }));
    if (probe.status !== "connected") {
      const attempts = (item.narrative_attempts || 0) + 1;
      const delayMin = Math.min(360, 30 * 2 ** Math.min(attempts - 1, 4));
      await queryPostgres(
        `UPDATE soc_discovered_items SET narrative_status='offline',
           narrative_attempts=$2, narrative_error=$3,
           narrative_next_retry_at=now() + make_interval(mins => $4),
           updated_at=now() WHERE id=$1`,
        [item.id, attempts,
         `AI model offline (${probe.error || probe.status}) — deterministic analysis only; narrative queued for retry`,
         delayMin]);
      return;
    }
    const text = await callModelNarrative(item);
    if (!text.trim()) throw new Error("model returned empty narrative");
    await queryPostgres(
      `UPDATE soc_discovered_items SET narrative=$2,
         narrative_status='ready', narrative_model=$3,
         narrative_at=now(), narrative_error=NULL, updated_at=now()
       WHERE id=$1`,
      [item.id, text.slice(0, 8000), env("COPILOT_MODEL")]);
    await auditDiscovery(null, "system", "AI narrative generated",
      { itemId: item.id, sourceKey: item.source_key,
        after: { model: env("COPILOT_MODEL") } });
  } catch (e) {
    console.error("discovery narrative failed:", e?.message);
  } finally { narrativeInFlight = false; }
}

// ---------- scheduler integration ----------
async function jobEnabled(key) {
  try {
    const { rows } = await queryPostgres(
      "SELECT enabled FROM soc_schedules WHERE job_key=$1", [key]);
    return rows[0]?.enabled ?? false;
  } catch { return false; }
}

let tickInFlight = false;
export async function discoveryTick() {
  if (tickInFlight) return;
  tickInFlight = true;
  try {
    await ensureDiscoverySchema();
    const { rows } = await queryPostgres(
      `SELECT * FROM soc_discovery_sources
       WHERE enabled AND source_key<>'manual' AND checking=false
         AND (check_requested
              OR (next_check_at IS NOT NULL AND next_check_at <= now()))
       ORDER BY check_requested DESC, next_check_at ASC NULLS FIRST
       LIMIT 4`);
    for (const source of rows) {
      // Scheduled checks respect the Automation master switch for the
      // category; an explicit manual check request always runs.
      if (!source.check_requested
          && !(await jobEnabled(JOB_FOR_CATEGORY[source.category])))
        continue;
      await checkSource(source.source_key, "scheduler")
        .catch((e) => console.error(
          `discovery check ${source.source_key} failed:`, e?.message));
      break; // one source per tick: polite + bounded
    }
    await processDiscoveryNarratives();
  } finally { tickInFlight = false; }
}

export async function runDiscoveryCategory(category, actor) {
  await ensureDiscoverySchema();
  const { rows } = await queryPostgres(
    `SELECT source_key FROM soc_discovery_sources
     WHERE category=$1 AND enabled AND source_key<>'manual'
     ORDER BY source_key`, [category]);
  const results = [];
  for (const { source_key } of rows) {
    try {
      const r = await checkSource(source_key, actor || "scheduler");
      results.push({ source: source_key, ok: true, found: r.found,
        created: r.created, notModified: !!r.notModified,
        note: r.note || null });
    } catch (e) {
      results.push({ source: source_key, ok: false,
        error: String(e.message || e).slice(0, 300) });
    }
  }
  if (rows.length && results.every((r) => !r.ok))
    throw new Error(`all ${category} discovery sources failed: `
      + results.map((r) => `${r.source}: ${r.error}`).join("; "));
  return { category, sources: results,
    totalCreated: results.reduce((n, r) => n + (r.created || 0), 0) };
}

export function registerDiscovery(registerExecutor, registerTickHook) {
  registerExecutor("community-rule-discovery",
    async (ctx) => runDiscoveryCategory("rules", ctx.actor));
  registerExecutor("exploit-intel-monitoring",
    async (ctx) => runDiscoveryCategory("exploit", ctx.actor));
  registerTickHook(discoveryTick);
}

// ---------- approval actions ----------
async function stageApproved(helpers, actor, item) {
  const content = item.edited_content || item.raw_content;
  const format = item.format === "sigma" ? "sigma" : "native";
  const result = await stageContent(helpers, actor,
    { kind: "rule", format, content, save: true });
  const staged = result.imported?.[0];
  if (!staged)
    throw httpError(422, "staging_failed",
      { message: result.conversion?.reason
        || "Content could not be staged — see conversion preview",
        conversion: result.conversion || null,
        failed: result.failed || [] });
  await queryPostgres(
    `UPDATE soc_content_items SET metadata = metadata || $2::jsonb
     WHERE id=$1`,
    [staged.id, JSON.stringify({ discoveredItemId: item.id,
      discoverySource: item.source_key, discoveryTitle: item.title })]);
  return staged;
}

export async function approveItem(helpers, actor, id, { deploy = false,
    confirm = false } = {}) {
  await ensureDiscoverySchema();
  const item = await getItem(id);
  if (!item) throw httpError(404, "item_not_found");
  if (item.status === "rejected")
    throw httpError(409, "already_rejected",
      { message: "Rejected items never activate. Re-submit as a new item if needed." });
  if (item.status === "rolled-back")
    throw httpError(409, "already_rolled_back");
  const analysis = item.analysis || await evaluateStored(item);
  let staged = item.staged_item_id
    ? await getManagedItem(item.staged_item_id) : null;
  if (item.status === "pending") {
    if (analysis.routing?.deployable) {
      if (!analysis.valid)
        throw httpError(422, "validation_failed",
          { message: "Evaluation found structure/syntax errors — edit the item before approval",
            errors: analysis.errors });
      staged = await stageApproved(helpers, actor, item);
    }
    await queryPostgres(
      `UPDATE soc_discovered_items SET status='approved',
         staged_item_id=$2, decision_by=$3, decision_at=now(),
         decision_reason=$4, updated_at=now() WHERE id=$1`,
      [id, staged?.id || null, actor.email,
       analysis.routing?.deployable
         ? "Approved and staged via Phase 2 pipeline"
         : `Approved (decision recorded). ${analysis.routing?.label || ""}`]);
    await auditDiscovery(helpers, actor, "Approve discovered item",
      { itemId: id, sourceKey: item.source_key,
        before: { status: "pending" },
        after: { status: "approved", stagedItemId: staged?.id || null,
          stagedKey: staged?.key || null,
          routing: analysis.routing?.engine } });
  }
  let deployResult = null;
  if (deploy) {
    if (!staged)
      throw httpError(422, "not_deployable",
        { message: analysis.routing?.label
          || "This format has no dashboard deploy path" });
    if (confirm !== true)
      throw httpError(400, "confirm_required",
        { message: "Approve+Deploy writes files to the SIEM manager and requires explicit confirmation (confirm: true). It does not restart the SIEM." });
    deployResult = await requestDeploy(helpers, actor,
      { itemIds: [staged.id],
        note: `Discovery approval: ${item.title}` });
    await queryPostgres(
      `UPDATE soc_discovered_items SET deploy_id=$2, updated_at=now()
       WHERE id=$1`, [id, deployResult.id]);
    await auditDiscovery(helpers, actor, "Deploy discovered item",
      { itemId: id, sourceKey: item.source_key,
        after: { deployId: deployResult.id, state: deployResult.state,
          stagedKey: staged.key } });
  }
  const fresh = await getItem(id);
  return { item: rowToItem(fresh, { full: true }),
    staged: staged ? { id: staged.id, key: staged.key,
      version: staged.version, deployState: staged.deployState } : null,
    deploy: deployResult };
}

export async function rejectItem(helpers, actor, id, reason) {
  await ensureDiscoverySchema();
  const item = await getItem(id);
  if (!item) throw httpError(404, "item_not_found");
  if (!String(reason || "").trim())
    throw httpError(400, "reason_required",
      { message: "Rejection requires a reason for the audit trail" });
  if (item.status !== "pending")
    throw httpError(409, "not_pending",
      { message: `Item is ${item.status}; only pending items can be rejected. Approved items use rollback.` });
  if (item.staged_item_id)
    throw httpError(409, "already_staged",
      { message: "Item already staged — use rollback instead of reject" });
  await queryPostgres(
    `UPDATE soc_discovered_items SET status='rejected',
       decision_by=$2, decision_at=now(), decision_reason=$3,
       updated_at=now() WHERE id=$1`,
    [id, actor.email, String(reason).slice(0, 1000)]);
  await auditDiscovery(helpers, actor, "Reject discovered item",
    { itemId: id, sourceKey: item.source_key,
      before: { status: "pending" },
      after: { status: "rejected", reason: String(reason).slice(0, 1000),
        stagedItemId: null } });
  return { item: rowToItem(await getItem(id), { full: true }) };
}

export async function rollbackItem(helpers, actor, id, { confirm } = {}) {
  await ensureDiscoverySchema();
  const item = await getItem(id);
  if (!item) throw httpError(404, "item_not_found");
  if (confirm !== true)
    throw httpError(400, "confirm_required",
      { message: "Rollback requires explicit confirmation (confirm: true)" });
  if (!["approved"].includes(item.status))
    throw httpError(409, "not_approved",
      { message: `Only approved items can be rolled back (status: ${item.status})` });
  let removal = null;
  if (item.staged_item_id) {
    const staged = await getManagedItem(item.staged_item_id);
    if (staged && !staged.deletedAt) {
      const removed = await removeContent(helpers, actor, staged.id);
      removal = { stagedKey: staged.key, needsDeploy: removed.needsDeploy,
        deployState: removed.item.deployState,
        version: removed.item.version };
      if (removed.needsDeploy) {
        const deployResult = await requestDeploy(helpers, actor,
          { itemIds: [staged.id],
            note: `Discovery rollback removal: ${item.title}` });
        removal.deploy = { id: deployResult.id,
          state: deployResult.state };
        await queryPostgres(
          `UPDATE soc_discovered_items SET deploy_id=$2 WHERE id=$1`,
          [id, deployResult.id]);
      }
    }
  }
  await queryPostgres(
    `UPDATE soc_discovered_items SET status='rolled-back',
       decision_by=$2, decision_at=now(),
       decision_reason='Rolled back by approver', updated_at=now()
     WHERE id=$1`, [id, actor.email]);
  await auditDiscovery(helpers, actor, "Rollback discovered item",
    { itemId: id, sourceKey: item.source_key,
      before: { status: item.status, stagedItemId: item.staged_item_id,
        deployId: item.deploy_id },
      after: { status: "rolled-back", removal } });
  return { item: rowToItem(await getItem(id), { full: true }), removal };
}

// ---------- HTTP routes ----------
export async function handleDiscoveryRoute(request, response, url, helpers) {
  if (!url.pathname.startsWith("/api/soc/discovery")) return false;
  const { json, body, requirePermission } = helpers;
  const p = url.pathname, method = request.method;
  try {
    await ensureDiscoverySchema();
    const need = (perm) => requirePermission(request, response, perm);

    if (p === "/api/soc/discovery/overview" && method === "GET") {
      if (!need("rule:read")) return true;
      const { rows } = await queryPostgres(
        `SELECT status, count(*)::int AS n FROM soc_discovered_items
         GROUP BY status`);
      const counts = Object.fromEntries(rows.map((r) => [r.status, r.n]));
      const probe = await probeModel(2500)
        .catch(() => ({ status: "offline" }));
      return json(response, 200, { counts,
        pending: counts.pending || 0,
        sources: await listSources(),
        model: { status: probe.status, name: probe.model || null,
          error: probe.error || null },
        caps: CAPS, timezone: "Asia/Karachi" }), true;
    }
    if (p === "/api/soc/discovery/sources" && method === "GET") {
      if (!need("rule:read")) return true;
      return json(response, 200, { sources: await listSources(),
        timezone: "Asia/Karachi" }), true;
    }
    if (p === "/api/soc/discovery/sources" && method === "POST") {
      const actor = need("schedule:manage"); if (!actor) return true;
      const input = await body(request);
      const v = validateSourceInput(input);
      const url = await validateSourceUrl(input.url);
      await assertNoDuplicateSource({ label: v.label, url });
      const slug = v.label.toLowerCase().replace(/[^a-z0-9]+/g, "-")
        .replace(/^-+|-+$/g, "").slice(0, 40) || "source";
      const key = `custom-${slug}-${randomUUID().slice(0, 6)}`;
      const enabled = v.enabled !== false;
      await queryPostgres(
        `INSERT INTO soc_discovery_sources
           (source_key,label,description,category,format,url,enabled,
            interval_minutes,next_check_at,custom,created_by,updated_by)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,
           CASE WHEN $7 THEN now() ELSE NULL END,true,$9,$9)`,
        [key, v.label, v.description || "", v.category, v.format, url,
         enabled, v.intervalMinutes, actor.email]);
      await auditDiscovery(helpers, actor, "Add discovery source",
        { sourceKey: key, after: { label: v.label, url, type: v.type,
          format: v.format, category: v.category, enabled,
          intervalMinutes: v.intervalMinutes } });
      return json(response, 201, { source: rowToSource(await getSource(key)),
        sources: await listSources(),
        message: enabled
          ? "Source added — first check is due now; discovered items go to pending approvals only"
          : "Source added disabled — enable it to start checks" }), true;
    }
    if (p === "/api/soc/discovery/sources/test" && method === "POST") {
      const actor = need("schedule:manage"); if (!actor) return true;
      const input = await body(request);
      const result = await testSourceFetch(input.url, input.type);
      await auditDiscovery(helpers, actor, "Test discovery source fetch",
        { after: { url: result.finalUrl, type: input.type,
          status: result.status, ruleLikeCount: result.ruleLikeCount } });
      return json(response, 200, result), true;
    }
    const srcMatch = /^\/api\/soc\/discovery\/sources\/([a-z0-9-]+)(\/check)?$/
      .exec(p);
    if (srcMatch) {
      const [, key, sub] = srcMatch;
      if (!sub && method === "PATCH") {
        const actor = need("schedule:manage"); if (!actor) return true;
        const input = await body(request);
        const before = await getSource(key);
        if (!before) throw httpError(404, "source_not_found");
        const editsIdentity = ["name", "label", "url", "type",
          "description"].some((f) => input[f] !== undefined);
        if (editsIdentity && !before.custom)
          throw httpError(403, "builtin_source_not_editable",
            { message: "Built-in sources cannot be renamed or repointed — only on/off and interval can change. Add a custom source instead." });
        let { enabled, interval_minutes } = before;
        if (input.enabled !== undefined) {
          if (typeof input.enabled !== "boolean")
            throw httpError(400, "enabled_must_be_boolean");
          enabled = input.enabled;
        }
        if (input.intervalMinutes !== undefined) {
          const m = Number(input.intervalMinutes);
          if (!Number.isInteger(m) || m < 15 || m > 43200)
            throw httpError(400, "interval_minutes_15_to_43200");
          interval_minutes = m;
        }
        let label = before.label, description = before.description,
          url = before.url, format = before.format,
          category = before.category, resetCursor = false;
        if (editsIdentity) {
          const v = validateSourceInput(
            { name: input.name ?? input.label ?? before.label,
              description: input.description ?? before.description,
              type: input.type ?? TYPE_FOR_FORMAT[before.format],
              intervalMinutes: interval_minutes }, { partial: false });
          label = v.label; description = v.description ?? "";
          format = v.format; category = v.category;
          if (input.url !== undefined) url = await validateSourceUrl(input.url);
          await assertNoDuplicateSource({ label, url, excludeKey: key });
          resetCursor = url !== before.url || format !== before.format;
        }
        await queryPostgres(
          `UPDATE soc_discovery_sources SET enabled=$2,
             interval_minutes=$3, updated_by=$4, updated_at=now(),
             label=$5, description=$6, url=$7, format=$8, category=$9,
             etag=CASE WHEN $10 THEN NULL ELSE etag END,
             cursor=CASE WHEN $10 THEN NULL ELSE cursor END,
             check_requested=CASE WHEN $2 THEN check_requested ELSE false END,
             next_check_at=CASE
               WHEN $2 AND source_key<>'manual'
                 THEN now() + make_interval(mins => $3)
               ELSE next_check_at END
           WHERE source_key=$1`,
          [key, enabled, interval_minutes, actor.email, label,
           description, url, format, category, resetCursor]);
        await auditDiscovery(helpers, actor, "Update discovery source",
          { sourceKey: key,
            before: { enabled: before.enabled,
              intervalMinutes: before.interval_minutes,
              label: before.label, url: before.url,
              format: before.format },
            after: { enabled, intervalMinutes: interval_minutes,
              label, url, format } });
        return json(response, 200, { sources: await listSources() }), true;
      }
      if (!sub && method === "DELETE") {
        const actor = need("schedule:manage"); if (!actor) return true;
        const input = await body(request).catch(() => ({}));
        const before = await getSource(key);
        if (!before) throw httpError(404, "source_not_found");
        if (!before.custom)
          throw httpError(403, "builtin_source_not_deletable",
            { message: "Built-in sources cannot be deleted — disable the source instead" });
        if (input.confirm !== true)
          throw httpError(400, "confirm_required",
            { message: "Deleting a source requires explicit confirmation (confirm: true)" });
        await auditDiscovery(helpers, actor, "Delete discovery source",
          { sourceKey: key, before: { label: before.label,
            url: before.url, format: before.format,
            enabled: before.enabled } });
        await queryPostgres(
          "DELETE FROM soc_discovery_sources WHERE source_key=$1", [key]);
        return json(response, 200, { deleted: key,
          sources: await listSources(),
          message: "Source deleted. Items it already discovered stay in the approval queue." }), true;
      }
      if (sub === "/check" && method === "POST") {
        const actor = need("schedule:manage"); if (!actor) return true;
        await body(request).catch(() => ({}));
        const source = await getSource(key);
        if (!source) throw httpError(404, "source_not_found");
        if (key === "manual")
          throw httpError(409, "manual_source_not_fetchable",
            { message: "Manual submission source is not fetched from a feed" });
        if (!source.enabled)
          throw httpError(409, "source_disabled",
            { message: `Source "${source.label}" is disabled — checks are stopped until it is re-enabled` });
        if (source.checking)
          throw httpError(409, "check_already_running");
        await queryPostgres(
          `UPDATE soc_discovery_sources SET check_requested=true,
             next_check_at=now(), updated_at=now() WHERE source_key=$1`,
          [key]);
        await auditDiscovery(helpers, actor, "Manual source check queued",
          { sourceKey: key });
        return json(response, 202, { accepted: true, key,
          message: "Check queued — the worker fetches within seconds; poll sources/items for results" }), true;
      }
    }
    if (p === "/api/soc/discovery/items" && method === "GET") {
      if (!need("rule:read")) return true;
      const status = url.searchParams.get("status") || "";
      const source = url.searchParams.get("source") || "";
      const q = (url.searchParams.get("q") || "").toLowerCase();
      const page = Math.max(0, Number(url.searchParams.get("page")) || 0);
      const pageSize = Math.min(100,
        Math.max(5, Number(url.searchParams.get("pageSize")) || 25));
      const where = [], params = [];
      if (status) { params.push(status); where.push(`i.status=$${params.length}`); }
      if (source) { params.push(source); where.push(`i.source_key=$${params.length}`); }
      if (q) { params.push(`%${q}%`);
        where.push(`(lower(i.title) LIKE $${params.length}
          OR lower(i.external_id) LIKE $${params.length})`); }
      const clause = where.length ? `WHERE ${where.join(" AND ")}` : "";
      const total = (await queryPostgres(
        `SELECT count(*)::int AS n FROM soc_discovered_items i ${clause}`,
        params)).rows[0].n;
      const { rows } = await queryPostgres(
        `SELECT i.*, d.state AS deploy_state,
           c.deploy_state AS staged_deploy_state, c.item_key AS staged_key
         FROM soc_discovered_items i
         LEFT JOIN soc_deploy_requests d ON d.id=i.deploy_id
         LEFT JOIN soc_content_items c ON c.id=i.staged_item_id
         ${clause}
         ORDER BY (i.analysis->>'priorityScore')::int DESC NULLS LAST,
           i.fetched_at DESC
         LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
        [...params, pageSize, page * pageSize]);
      return json(response, 200, { items: rows.map((r) => rowToItem(r)),
        total, page, pageSize,
        pages: Math.max(1, Math.ceil(total / pageSize)) }), true;
    }
    if (p === "/api/soc/discovery/items" && method === "POST") {
      const actor = need("rule:write"); if (!actor) return true;
      const input = await body(request);
      const format = ["sigma", "yara", "network-ids", "native",
        "exploit-intel"].includes(input.format) ? input.format : null;
      if (!format) throw httpError(400, "unknown_format");
      if (!String(input.content || "").trim())
        throw httpError(400, "content_required");
      if (String(input.content).length > CAPS.rawBytes)
        throw httpError(413, "content_too_large",
          { message: `Content exceeds ${CAPS.rawBytes} byte cap` });
      const source = await getSource("manual");
      const title = input.title || (format === "sigma"
        ? parseSigmaMeta(input.content).title : null)
        || "Manual submission";
      const out = await ingestItem(source, {
        externalId: `manual:${randomUUID()}`,
        title, author: actor.email, format,
        content: input.content });
      await auditDiscovery(helpers, actor, "Manual discovery submission",
        { itemId: out.id, sourceKey: "manual",
          after: { title, format } });
      const fresh = await getItem(out.id);
      return json(response, 201,
        { item: rowToItem(fresh, { full: true }) }), true;
    }
    if (p === "/api/soc/discovery/audit" && method === "GET") {
      if (!need("rule:read")) return true;
      const itemId = url.searchParams.get("itemId") || null;
      const { rows } = await queryPostgres(
        `SELECT * FROM soc_discovery_audit
         WHERE ($1::uuid IS NULL OR item_id=$1)
         ORDER BY created_at DESC LIMIT 100`, [itemId]);
      return json(response, 200, { audit: rows.map((r) => ({
        id: r.id, itemId: r.item_id, sourceKey: r.source_key,
        actor: r.actor, action: r.action, before: r.before,
        after: r.after, result: r.result, at: r.created_at })) }), true;
    }
    const itemMatch = /^\/api\/soc\/discovery\/items\/([0-9a-f-]{36})(\/.*)?$/
      .exec(p);
    if (itemMatch) {
      const id = itemMatch[1], sub = itemMatch[2] || "";
      if (sub === "" && method === "GET") {
        if (!need("rule:read")) return true;
        const item = await getItem(id);
        if (!item) throw httpError(404, "item_not_found");
        const { rows: auditRows } = await queryPostgres(
          `SELECT * FROM soc_discovery_audit WHERE item_id=$1
           ORDER BY created_at ASC LIMIT 100`, [id]);
        const source = await getSource(item.source_key);
        return json(response, 200, {
          item: rowToItem(item, { full: true }),
          source: source ? rowToSource(source) : null,
          audit: auditRows.map((r) => ({ id: r.id, actor: r.actor,
            action: r.action, before: r.before, after: r.after,
            result: r.result, at: r.created_at })) }), true;
      }
      if (sub === "" && method === "PATCH") {
        const actor = need("rule:approve"); if (!actor) return true;
        const input = await body(request);
        const item = await getItem(id);
        if (!item) throw httpError(404, "item_not_found");
        if (item.status !== "pending")
          throw httpError(409, "not_pending",
            { message: "Only pending items can be edited before approval" });
        const edited = String(input.editedContent ?? "");
        if (!edited.trim()) throw httpError(400, "edited_content_required");
        if (edited.length > CAPS.rawBytes)
          throw httpError(413, "content_too_large");
        await queryPostgres(
          `UPDATE soc_discovered_items SET edited_content=$2,
             updated_at=now() WHERE id=$1`, [id, edited]);
        const fresh = await getItem(id);
        const analysis = await evaluateStored(fresh);
        await auditDiscovery(helpers, actor,
          "Edit discovered item before approval",
          { itemId: id, sourceKey: item.source_key,
            before: { contentBytes: (item.edited_content
              || item.raw_content).length },
            after: { contentBytes: edited.length,
              valid: analysis.valid, score: analysis.priorityScore } });
        return json(response, 200,
          { item: rowToItem(await getItem(id), { full: true }) }), true;
      }
      if (sub === "/evaluate" && method === "POST") {
        const actor = need("rule:write"); if (!actor) return true;
        await body(request).catch(() => ({}));
        const item = await getItem(id);
        if (!item) throw httpError(404, "item_not_found");
        existingCache = { at: 0, data: null };
        const analysis = await evaluateStored(item);
        await auditDiscovery(helpers, actor, "Re-evaluate discovered item",
          { itemId: id, sourceKey: item.source_key,
            after: { valid: analysis.valid,
              score: analysis.priorityScore,
              duplicate: analysis.duplicate } });
        return json(response, 200,
          { item: rowToItem(await getItem(id), { full: true }) }), true;
      }
      if (sub === "/approve" && method === "POST") {
        const actor = need("rule:approve"); if (!actor) return true;
        await body(request).catch(() => ({}));
        return json(response, 200,
          await approveItem(helpers, actor, id)), true;
      }
      if (sub === "/approve-deploy" && method === "POST") {
        const actor = need("rule:approve"); if (!actor) return true;
        const input = await body(request);
        return json(response, 200, await approveItem(helpers, actor, id,
          { deploy: true, confirm: input.confirm })), true;
      }
      if (sub === "/deploy" && method === "POST") {
        const actor = need("rule:approve"); if (!actor) return true;
        const input = await body(request);
        const item = await getItem(id);
        if (!item) throw httpError(404, "item_not_found");
        if (item.status !== "approved" || !item.staged_item_id)
          throw httpError(409, "not_approved_staged",
            { message: "Deploy requires an approved item with a staged rule" });
        return json(response, 200, await approveItem(helpers, actor, id,
          { deploy: true, confirm: input.confirm })), true;
      }
      if (sub === "/reject" && method === "POST") {
        const actor = need("rule:approve"); if (!actor) return true;
        const input = await body(request);
        return json(response, 200,
          await rejectItem(helpers, actor, id, input.reason)), true;
      }
      if (sub === "/rollback" && method === "POST") {
        const actor = need("rule:approve"); if (!actor) return true;
        const input = await body(request);
        return json(response, 200, await rollbackItem(helpers, actor, id,
          { confirm: input.confirm })), true;
      }
    }
    return json(response, 404, { error: "not_found" }), true;
  } catch (e) {
    const status = Number.isInteger(e.statusCode) ? e.statusCode : 500;
    if (status >= 500)
      console.error("discovery route failed:", method, p, e.message);
    return json(response, status, { error: e.message,
      ...(e.message && e.statusCode ? { message: e.message } : {}),
      ...(e.errors ? { errors: e.errors } : {}),
      ...(e.conversion ? { conversion: e.conversion } : {}),
      ...(e.failed ? { failed: e.failed } : {}) }), true;
  }
}
