// CyberTitan Centralized AI SOC — Phase 2 detection-content XML toolkit.
// Pure functions (no I/O): tolerant XML parsing with source offsets,
// native rule/decoder validation, local sample-log evaluation for
// staged content (the engine logtest only sees loaded content, so a
// staged rule/decoder is evaluated here condition-by-condition and
// labelled as local evaluation), and a bounded community-format
// (Sigma) conversion preview. Unsupported constructs are reported,
// never silently dropped or faked.

// ---------- XML parsing ----------
const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'" };
export function decodeEntities(s) {
  return String(s ?? "").replace(/&(#x?[0-9a-fA-F]+|[a-zA-Z]+);/g, (m, e) => {
    if (e[0] === "#") {
      const n = e[1] === "x" || e[1] === "X"
        ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10);
      return Number.isFinite(n) ? String.fromCodePoint(n) : m;
    }
    return ENTITIES[e] ?? m;
  });
}
export const escapeXml = (s) => String(s ?? "")
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
  .replace(/"/g, "&quot;");

// Parse XML into {tag, attrs, children, text, start, end} nodes.
// Returns {root, errors:[{message, position}]} — collects the first
// structural error with a clear message instead of throwing.
export function parseXml(input) {
  const src = String(input ?? "");
  const errors = [];
  let i = 0;
  const fail = (message, position = i) => { errors.push({ message, position }); };
  function parseNodes(parentTag) {
    const nodes = [];
    let text = "";
    while (i < src.length) {
      if (src.startsWith("<!--", i)) {
        const end = src.indexOf("-->", i + 4);
        if (end < 0) { fail("Unterminated XML comment"); i = src.length; break; }
        i = end + 3; continue;
      }
      if (src.startsWith("<![CDATA[", i)) {
        const end = src.indexOf("]]>", i + 9);
        if (end < 0) { fail("Unterminated CDATA section"); i = src.length; break; }
        text += src.slice(i + 9, end); i = end + 3; continue;
      }
      if (src.startsWith("<?", i)) {
        const end = src.indexOf("?>", i + 2);
        if (end < 0) { fail("Unterminated processing instruction"); i = src.length; break; }
        i = end + 2; continue;
      }
      if (src.startsWith("</", i)) {
        const end = src.indexOf(">", i + 2);
        if (end < 0) { fail("Unterminated closing tag"); i = src.length; break; }
        const name = src.slice(i + 2, end).trim();
        if (!parentTag) { fail(`Unexpected closing tag </${name}>`); i = end + 1; continue; }
        if (name !== parentTag)
          fail(`Mismatched closing tag </${name}> — expected </${parentTag}>`);
        i = end + 1;
        return { nodes, text, closed: true };
      }
      if (src[i] === "<") {
        if (text.trim()) nodes.push({ tag: "#text", text: decodeEntities(text) });
        text = "";
        const node = parseElement();
        if (node) nodes.push(node);
        if (errors.length) return { nodes, text, closed: false };
        continue;
      }
      const next = src.indexOf("<", i);
      text += src.slice(i, next < 0 ? src.length : next);
      i = next < 0 ? src.length : next;
    }
    if (parentTag) fail(`Missing closing tag </${parentTag}>`);
    return { nodes, text, closed: !parentTag };
  }
  function parseElement() {
    const start = i;
    i += 1; // consume <
    const nameMatch = /^[A-Za-z_][\w.-]*/.exec(src.slice(i));
    if (!nameMatch) { fail("Invalid tag start — expected an element name after <", start); return null; }
    const tag = nameMatch[0];
    i += tag.length;
    const attrs = {};
    for (;;) {
      while (i < src.length && /\s/.test(src[i])) i += 1;
      if (src.startsWith("/>", i)) {
        i += 2;
        return { tag, attrs, children: [], text: "", start, end: i };
      }
      if (src[i] === ">") { i += 1; break; }
      if (i >= src.length) { fail(`Unterminated <${tag}> tag`, start); return null; }
      const attrMatch = /^[A-Za-z_][\w.-]*/.exec(src.slice(i));
      if (!attrMatch) { fail(`Invalid attribute in <${tag}> near "${src.slice(i, i + 16)}"`); return null; }
      const attr = attrMatch[0];
      i += attr.length;
      while (/\s/.test(src[i] || "")) i += 1;
      if (src[i] !== "=") { fail(`Attribute "${attr}" in <${tag}> has no = value`); return null; }
      i += 1;
      while (/\s/.test(src[i] || "")) i += 1;
      const quote = src[i];
      if (quote !== '"' && quote !== "'") {
        fail(`Attribute "${attr}" in <${tag}> must be quoted`); return null;
      }
      const endQ = src.indexOf(quote, i + 1);
      if (endQ < 0) { fail(`Unterminated value of attribute "${attr}" in <${tag}>`); return null; }
      attrs[attr] = decodeEntities(src.slice(i + 1, endQ));
      i = endQ + 1;
    }
    const inner = parseNodes(tag);
    const children = inner.nodes.filter((n) => n.tag !== "#text");
    const textParts = inner.nodes.filter((n) => n.tag === "#text").map((n) => n.text);
    if (inner.text.trim()) textParts.push(decodeEntities(inner.text));
    return { tag, attrs, children, text: textParts.join("").trim(), start, end: i };
  }
  const top = parseNodes(null);
  const roots = top.nodes.filter((n) => n.tag !== "#text");
  if (!errors.length && top.text.trim())
    fail("Text outside the root element is not valid detection-content XML");
  return { roots, errors };
}

export const childText = (node, tag) =>
  node?.children.find((c) => c.tag === tag)?.text ?? null;
export const childTexts = (node, tag) =>
  (node?.children || []).filter((c) => c.tag === tag).map((c) => c.text);

// Extract every <rule>/<decoder> block (with raw source slice) from a
// file that may wrap rules in <group> elements.
export function extractBlocks(xml, kind) {
  const { roots, errors } = parseXml(xml);
  const blocks = [];
  const walk = (node) => {
    if (node.tag === kind) {
      blocks.push({ node, raw: String(xml).slice(node.start, node.end) });
      return;
    }
    for (const c of node.children) walk(c);
  };
  roots.forEach(walk);
  return { blocks, errors };
}

// ---------- pattern translation (engine OSRegex/PCRE-ish -> JS) ----------
// Engine regex dialect notes: \d \w \s \S supported, \p = punctuation
// class, \. literal dot, (?i) inline flags in PCRE2 fields. Translation
// is for local validation/evaluation only and is labelled as such.
export function translatePattern(pattern) {
  let p = String(pattern ?? "");
  const notes = [];
  let flags = "";
  if (p.includes("(?i)")) { flags += "i"; p = p.replaceAll("(?i)", ""); notes.push("case-insensitive flag applied"); }
  if (p.includes("\\p")) { p = p.replaceAll("\\p", "[^\\w\\s]"); notes.push("\\p translated to punctuation class"); }
  p = p.replace(/\\A/g, "^").replace(/\\z/g, "$");
  return { source: p, flags, notes };
}
export function compilePattern(pattern) {
  const { source, flags, notes } = translatePattern(pattern);
  try {
    return { regex: new RegExp(source, flags), notes, error: null };
  } catch (e) {
    return { regex: null, notes, error: e.message };
  }
}
export function countCaptureGroups(pattern) {
  const { source } = translatePattern(pattern);
  let count = 0;
  for (let i = 0; i < source.length; i++) {
    if (source[i] === "\\") { i += 1; continue; }
    if (source[i] === "[") { while (i < source.length && source[i] !== "]") i += 1; continue; }
    if (source[i] === "(" && source.slice(i + 1, i + 3) !== "?:"
        && source.slice(i + 1, i + 3) !== "?=" && source.slice(i + 1, i + 3) !== "?!")
      count += 1;
  }
  return count;
}

// ---------- validation ----------
export const CUSTOM_RULE_ID_MIN = 100000;
export const CUSTOM_RULE_ID_MAX = 120000;
const RULE_CHILDREN = new Set([
  "match", "regex", "field", "decoded_as", "category", "if_sid", "if_group",
  "if_matched_sid", "if_matched_group", "if_fts", "srcip", "dstip", "srcport",
  "dstport", "user", "url", "hostname", "program_name", "protocol", "action",
  "status", "extra_data", "time", "weekday", "frequency", "timeframe",
  "same_source_ip", "same_user", "same_id", "same_agent", "different_url",
  "different_srcip", "different_dstip", "different_user", "not_same_agent",
  "options", "group", "mitre", "info", "list", "check_diff", "ignore",
  "noalert", "description", "alert_by_email", "overwrite", "compiled_rule",
  "if_level", "same_field", "not_same_field", "different_field", "var",
  "if_sid_negate", "if_group_negate", "if_matched_sid_negate",
]);
const DECODER_CHILDREN = new Set([
  "parent", "program_name", "prematch", "regex", "order", "fts", "ftscomment",
  "plugin_decoder", "use_own_name", "json_null_field", "json_array_structure",
  "accumulate", "type", "var",
]);

// context: { existingRuleIds:Set<string>, existingDecoderNames:Set<string>,
//            existingGroups:Set<string>, selfKey, adopted:boolean }
export function validateRuleXml(xml, context = {}) {
  const errors = [], warnings = [];
  const err = (field, message) => errors.push({ field, message });
  const warn = (field, message) => warnings.push({ field, message });
  const { blocks, errors: parseErrors } = extractBlocks(xml, "rule");
  for (const e of parseErrors) err("xml", e.message);
  if (parseErrors.length) return { valid: false, errors, warnings, item: null };
  if (!blocks.length) err("xml", "No <rule> element found");
  if (blocks.length > 1)
    err("xml", `Expected exactly one <rule> per managed item, found ${blocks.length} — use Import for multi-rule files`);
  if (errors.length) return { valid: false, errors, warnings, item: null };
  const node = blocks[0].node;
  const id = String(node.attrs.id ?? "").trim();
  const levelRaw = String(node.attrs.level ?? "").trim();
  const level = Number(levelRaw);
  if (!/^\d+$/.test(id)) err("id", `Rule id "${id || "(missing)"}" must be a positive integer`);
  else if (!context.adopted && (Number(id) < CUSTOM_RULE_ID_MIN || Number(id) > CUSTOM_RULE_ID_MAX))
    err("id", `Custom rule id must be in the reserved custom range ${CUSTOM_RULE_ID_MIN}-${CUSTOM_RULE_ID_MAX} (got ${id}). Stock ids are read-only — copy the stock rule to a custom id instead.`);
  if (levelRaw === "" || !Number.isInteger(level) || level < 0 || level > 15)
    err("level", `Rule level must be an integer 0-15 (got "${levelRaw || "missing"}")`);
  const description = childText(node, "description") || "";
  if (!description) err("description", "Rule requires a non-empty <description>");
  if (description.length > 512) warn("description", "Description is longer than 512 characters");
  for (const child of node.children) {
    if (!RULE_CHILDREN.has(child.tag))
      err(child.tag, `Unknown rule element <${child.tag}> — the engine would reject or ignore it`);
    if (["match", "regex"].includes(child.tag)) {
      if (!child.text) err(child.tag, `<${child.tag}> must not be empty`);
      else {
        const c = compilePattern(child.text);
        if (c.error) err(child.tag, `Invalid ${child.tag} pattern "${child.text}": ${c.error}`);
      }
    }
    if (child.tag === "field") {
      if (!child.attrs.name) err("field", '<field> requires a name attribute, e.g. <field name="srcip">');
      if (!child.text) err("field", "<field> pattern must not be empty");
      else {
        const c = compilePattern(child.text);
        if (c.error) err("field", `Invalid field pattern "${child.text}": ${c.error}`);
      }
    }
    if (child.tag === "list" && !child.attrs.field)
      warn("list", "<list> without a field attribute checks the whole event");
  }
  const groups = (childText(node, "group") || "")
    .split(",").map((g) => g.trim()).filter(Boolean);
  const dependencies = {
    ifSid: childTexts(node, "if_sid").flatMap((t) => t.split(",").map((x) => x.trim()).filter(Boolean)),
    ifGroup: childTexts(node, "if_group").flatMap((t) => t.split(",").map((x) => x.trim()).filter(Boolean)),
    ifMatchedSid: childTexts(node, "if_matched_sid").flatMap((t) => t.split(",").map((x) => x.trim()).filter(Boolean)),
    decodedAs: childTexts(node, "decoded_as").map((t) => t.trim()).filter(Boolean),
    category: childText(node, "category") || null,
  };
  if (context.existingRuleIds) {
    for (const dep of [...dependencies.ifSid, ...dependencies.ifMatchedSid])
      if (!context.existingRuleIds.has(dep) && dep !== id)
        err("if_sid", `Dependency rule id ${dep} does not exist in the loaded ruleset or staged items`);
    if (context.existingRuleIds.has(id) && context.selfKey !== id && !context.adopted)
      err("id", `Rule id ${id} already exists in the loaded ruleset — choose a free custom id or adopt/edit the existing custom rule`);
  }
  if (context.existingDecoderNames)
    for (const dec of dependencies.decodedAs)
      if (!context.existingDecoderNames.has(dec))
        err("decoded_as", `Decoder "${dec}" does not exist in the loaded decoders or staged items`);
  if (context.existingGroups)
    for (const g of dependencies.ifGroup)
      if (!context.existingGroups.has(g))
        warn("if_group", `Group "${g}" has no loaded rules — this rule can only fire after a rule in that group is deployed`);
  const hasCondition = node.children.some((c) =>
    ["match", "regex", "field", "decoded_as", "category", "if_sid", "if_group",
     "if_matched_sid", "if_matched_group", "srcip", "dstip", "user", "url",
     "hostname", "program_name", "action", "status", "extra_data", "list"].includes(c.tag));
  if (!hasCondition)
    warn("conditions", "Rule has no match condition — it would fire on every event that reaches it");
  const mitre = node.children.filter((c) => c.tag === "mitre")
    .flatMap((m) => childTexts(m, "id"));
  return {
    valid: errors.length === 0, errors, warnings,
    item: { key: id, level, description, groups, mitre, dependencies,
            category: dependencies.category || groups[0] || "custom" },
  };
}

export function validateDecoderXml(xml, context = {}) {
  const errors = [], warnings = [];
  const err = (field, message) => errors.push({ field, message });
  const warn = (field, message) => warnings.push({ field, message });
  const { blocks, errors: parseErrors } = extractBlocks(xml, "decoder");
  for (const e of parseErrors) err("xml", e.message);
  if (parseErrors.length) return { valid: false, errors, warnings, item: null };
  if (!blocks.length) err("xml", "No <decoder> element found");
  if (blocks.length > 1)
    err("xml", `Expected exactly one <decoder> per managed item, found ${blocks.length} — use Import for multi-decoder files`);
  if (errors.length) return { valid: false, errors, warnings, item: null };
  const node = blocks[0].node;
  const name = String(node.attrs.name ?? "").trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(name))
    err("name", `Decoder name "${name || "(missing)"}" must start alphanumeric and contain only letters, digits, "-" or "_"`);
  for (const child of node.children) {
    if (!DECODER_CHILDREN.has(child.tag))
      err(child.tag, `Unknown decoder element <${child.tag}> — the engine would reject or ignore it`);
    if (["prematch", "regex", "program_name"].includes(child.tag)) {
      if (!child.text) err(child.tag, `<${child.tag}> must not be empty`);
      else {
        const c = compilePattern(child.text);
        if (c.error) err(child.tag, `Invalid ${child.tag} pattern "${child.text}": ${c.error}`);
      }
    }
  }
  const regexText = childText(node, "regex");
  const orderText = childText(node, "order");
  const order = orderText ? orderText.split(",").map((x) => x.trim()).filter(Boolean) : [];
  if (regexText && order.length) {
    const groups = countCaptureGroups(regexText);
    if (groups !== order.length)
      err("order", `Decoder regex has ${groups} capture group(s) but <order> lists ${order.length} field(s) (${order.join(", ")}) — they must match`);
  }
  if (regexText && !order.length)
    warn("order", "Decoder regex has no <order> — captured fields will not be named");
  const parent = childText(node, "parent") || null;
  if (parent && context.existingDecoderNames
      && !context.existingDecoderNames.has(parent) && parent !== name)
    err("parent", `Parent decoder "${parent}" does not exist in the loaded decoders or staged items`);
  if (context.existingDecoderNames && context.existingDecoderNames.has(name)
      && context.selfKey !== name && !context.adopted)
    err("name", `Decoder "${name}" already exists in the loaded decoders — choose a new name or adopt/edit the existing custom decoder`);
  if (!childText(node, "prematch") && !childText(node, "program_name") && !parent)
    warn("prematch", "Decoder has no prematch, program_name or parent — it may be tried against every log line");
  return {
    valid: errors.length === 0, errors, warnings,
    item: { key: name, parent, order,
            prematch: childText(node, "prematch"),
            programName: childText(node, "program_name"),
            dependencies: { parent },
            category: parent || "custom" },
  };
}

// ---------- local evaluation (staged content) ----------
function condition(tag, label, status, detail) {
  return { tag, label, status, detail }; // status: pass|fail|engine
}
export function evaluateRuleXml(xml, sampleLog, fields = {}) {
  const { blocks } = extractBlocks(xml, "rule");
  if (!blocks.length) return { matched: false, indeterminate: true, conditions: [], error: "No <rule> element" };
  const node = blocks[0].node;
  const log = String(sampleLog ?? "");
  const conditions = [];
  for (const child of node.children) {
    const t = child.text;
    switch (child.tag) {
      case "match": {
        const c = compilePattern(t);
        const ok = c.regex ? c.regex.test(log) : log.includes(t);
        conditions.push(condition("match", `Log contains / matches "${t}"`, ok ? "pass" : "fail",
          ok ? "Pattern found in sample log" : "Pattern not found in sample log"));
        break;
      }
      case "regex": {
        const c = compilePattern(t);
        const ok = c.regex ? c.regex.test(log) : false;
        conditions.push(condition("regex", `Log matches regex "${t}"`, ok ? "pass" : "fail",
          c.error ? `Pattern error: ${c.error}` : ok ? "Regex matched" : "Regex did not match"));
        break;
      }
      case "field": {
        const name = child.attrs.name || "";
        const value = fields[name];
        if (value === undefined) {
          conditions.push(condition("field", `Field ${name} matches "${t}"`, "engine",
            `Field "${name}" was not in the parsed sample — needs decoder output or engine evaluation`));
        } else {
          const c = compilePattern(t);
          const ok = c.regex ? c.regex.test(String(value)) : String(value).includes(t);
          conditions.push(condition("field", `Field ${name}="${value}" matches "${t}"`, ok ? "pass" : "fail", ""));
        }
        break;
      }
      case "decoded_as":
        conditions.push(condition("decoded_as", `Decoded by "${t}"`,
          fields.__decoder === t ? "pass" : fields.__decoder ? "fail" : "engine",
          fields.__decoder ? `Sample decoded by "${fields.__decoder}"`
            : "Decoder for the sample is decided by the engine logtest"));
        break;
      case "if_sid": case "if_group": case "if_matched_sid": case "if_matched_group":
      case "category": case "frequency": case "timeframe": case "list": case "check_diff":
        conditions.push(condition(child.tag, `<${child.tag}>${t}</${child.tag}>`, "engine",
          "Parent-rule/group/correlation condition — only the engine can evaluate it after deploy"));
        break;
      case "srcip": case "dstip": case "user": case "url": case "hostname":
      case "program_name": case "action": case "status": case "extra_data": {
        const map = { srcip: "srcip", dstip: "dstip", user: "srcuser", url: "url",
          hostname: "hostname", program_name: "program_name", action: "action",
          status: "status", extra_data: "extra_data" };
        const value = fields[map[child.tag]];
        if (value === undefined)
          conditions.push(condition(child.tag, `<${child.tag}>${t}</${child.tag}>`, "engine",
            "Needs parsed field from decoder output"));
        else {
          const c = compilePattern(t);
          const ok = c.regex ? c.regex.test(String(value)) : String(value) === t;
          conditions.push(condition(child.tag, `${child.tag}="${value}" vs "${t}"`, ok ? "pass" : "fail", ""));
        }
        break;
      }
      default: break; // metadata elements are not conditions
    }
  }
  const failed = conditions.some((c) => c.status === "fail");
  const engineOnly = conditions.some((c) => c.status === "engine");
  return {
    matched: !failed && conditions.length > 0,
    indeterminate: !failed && engineOnly,
    conditions,
    note: "Local evaluation of staged content. Engine-only conditions are marked and can only be proven by engine logtest after deploy + restart.",
  };
}

export function evaluateDecoderXml(xml, sampleLog) {
  const { blocks } = extractBlocks(xml, "decoder");
  if (!blocks.length) return { matched: false, fields: {}, error: "No <decoder> element" };
  const node = blocks[0].node;
  const log = String(sampleLog ?? "");
  const steps = [];
  let matched = true;
  const programName = childText(node, "program_name");
  if (programName) {
    const c = compilePattern(programName);
    const ok = c.regex ? c.regex.test(log) : log.includes(programName);
    steps.push({ step: "program_name", pattern: programName, status: ok ? "pass" : "fail" });
    if (!ok) matched = false;
  }
  const prematch = childText(node, "prematch");
  if (prematch) {
    const c = compilePattern(prematch);
    const ok = c.regex ? c.regex.test(log) : log.includes(prematch);
    steps.push({ step: "prematch", pattern: prematch, status: ok ? "pass" : "fail" });
    if (!ok) matched = false;
  }
  const fields = {};
  const regexText = childText(node, "regex");
  if (regexText && matched) {
    const c = compilePattern(regexText);
    const m = c.regex ? c.regex.exec(log) : null;
    steps.push({ step: "regex", pattern: regexText, status: m ? "pass" : "fail" });
    if (!m) matched = false;
    else {
      const order = (childText(node, "order") || "")
        .split(",").map((x) => x.trim()).filter(Boolean);
      order.forEach((field, idx) => { fields[field] = m[idx + 1] ?? null; });
      if (!order.length) m.slice(1).forEach((v, idx) => { fields[`group_${idx + 1}`] = v; });
    }
  }
  return { matched, fields, steps,
    note: "Local parse preview of staged decoder. Engine logtest shows the loaded-decoder result." };
}

// ---------- community format (Sigma) conversion preview ----------
// Bounded subset: title/description/level/logsource + detection with a
// single selection of keyword list or field|contains/field equality and
// condition "selection". Anything else is reported unsupported with the
// exact construct — conversion is a preview for human review, saving
// still goes through native validation.
export function convertSigma(yamlText, { assignId } = {}) {
  const warnings = [], unsupported = [];
  const text = String(yamlText ?? "");
  const get = (key) => {
    const m = new RegExp(`^[ ]*${key}:\\s*(.+)$`, "m").exec(text);
    return m ? m[1].trim().replace(/^["']|["']$/g, "") : null;
  };
  const title = get("title");
  if (!title) return { supported: false, reason: "Sigma rule has no title — not a valid Sigma document", warnings, unsupported };
  const levelMap = { informational: 3, low: 5, medium: 7, high: 10, critical: 12 };
  const levelName = (get("level") || "medium").toLowerCase();
  const level = levelMap[levelName] ?? 7;
  if (!(levelName in levelMap)) warnings.push(`Unknown Sigma level "${levelName}" mapped to 7`);
  const condition = get("condition");
  if (condition && condition !== "selection")
    unsupported.push(`condition "${condition}" (only a single "selection" condition converts automatically)`);
  // selection block: lines indented under "selection:"
  const selMatch = /^[ ]*selection:\s*\n((?:[ ]{2,}.*\n?)+)/m.exec(text);
  const conditions = [];
  if (!selMatch) unsupported.push("detection.selection block not found in the supported shape");
  else {
    for (const rawLine of selMatch[1].split("\n")) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const kw = /^-\s*["']?(.+?)["']?$/.exec(line);
      const fieldMod = /^([\w.]+)\|(contains|startswith|endswith):\s*["']?(.+?)["']?$/.exec(line);
      const fieldEq = /^([\w.]+):\s*["']?(.+?)["']?$/.exec(line);
      if (fieldMod) {
        const [, field, mod, value] = fieldMod;
        const esc = value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const pattern = mod === "contains" ? esc : mod === "startswith" ? `^${esc}` : `${esc}$`;
        conditions.push({ type: "field", field, pattern });
      } else if (fieldEq && !line.startsWith("-")) {
        conditions.push({ type: "field", field: fieldEq[1],
          pattern: `^${fieldEq[2].replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$` });
      } else if (kw) {
        conditions.push({ type: "match", pattern: kw[1] });
      } else unsupported.push(`selection line "${line}"`);
    }
  }
  if (!conditions.length && !unsupported.length)
    unsupported.push("selection produced no convertible conditions");
  const id = assignId || CUSTOM_RULE_ID_MIN;
  const condXml = conditions.map((c) => c.type === "match"
    ? `    <match>${escapeXml(c.pattern)}</match>`
    : `    <field name="${escapeXml(c.field)}">${escapeXml(c.pattern)}</field>`).join("\n");
  const xml = `<group name="community,converted,">\n  <rule id="${id}" level="${level}">\n${condXml}\n    <description>${escapeXml(title)}</description>\n    <group>community_converted,</group>\n  </rule>\n</group>`;
  return {
    supported: unsupported.length === 0,
    reason: unsupported.length
      ? `Unsupported Sigma construct(s): ${unsupported.join("; ")}. Edit the preview XML manually or simplify the source rule.`
      : null,
    title, level, conditions, warnings, unsupported,
    xml, assignedId: id,
    note: "Conversion preview only — review conditions, then save as a staged custom rule. Nothing activates without deploy approval + engine restart.",
  };
}

export const FORMAT_SUPPORT = [
  { format: "native", label: "Native XML (SIEM rule/decoder)",
    supported: true, routing: "Staged here, deployed to the SIEM manager with restart gate." },
  { format: "sigma", label: "Community Sigma",
    supported: "preview", routing: "Converted to native XML preview (single-selection subset); human review, then staged as custom rule." },
  { format: "yara", label: "YARA (endpoint file rules)",
    supported: false, routing: "Runs on endpoints via the endpoint agent, not the SIEM manager. No dashboard deploy path exists yet — labelled unavailable, never simulated." },
  { format: "network-ids", label: "Network IDS signatures",
    supported: false, routing: "Deploys to the Network IDS engine separately from SIEM rules. No dashboard deploy path exists yet — labelled unavailable, never simulated." },
];
