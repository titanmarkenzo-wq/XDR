// ============================================================
// AREA B API — Alerts workflow + Cases (parity wave).
// Own fetch helper (credentials + 20s timeout) so live.js stays
// untouched. Every function maps a verified backend contract in
// server/index.mjs (VM .53, read 2026-12-21):
//   GET  /api/auth/me                     -> {user:{id,email,displayName,role,permissions[]}}
//   GET  /api/admin/users?assignable=true -> {items:[{id,email,displayName,role}]}
//        (requires user:manage; a 403 is surfaced, never hidden)
//   PUT  /api/alerts/:id {status?,assignee?,tags?}
//        -> {alert:{id,status?,assignee?,tags?}}
//        assignee present requires case:assign + a real user id
//   GET  /api/alerts/needs-review         -> {configured,total,scanned,rows,verdicts}
//        row: {id,severity,title,source,endpoint,time,status,assignee,
//              description,ruleId} + workflow overrides. NO mitre /
//        parser / group / IP fields exist in this payload.
//   GET  /api/events/related?id=&from=&to= -> {target,items,total,correlationKeys}
//   GET  /api/endpoints                   -> {items:[{name,ip,veloClientId}],velociraptor:[clients]}
//   POST /api/response/velociraptor/triage     {clientId,triageType:'quick'}
//   POST /api/response/velociraptor/quarantine {clientId,confirmed:true,reason}
//   POST /api/response/velociraptor/flow-status {clientId,flowId}
//   GET  /api/cases?from=&to=             -> {items,configured,error}
//        case-management items carry only id/title/classification/
//        severity/priority/assignee/status; local items also carry
//        createdAt/updatedAt/alertIds/notes. Missing fields stay
//        missing here - the UI labels them unavailable.
//   GET  /api/iris/catalog                -> {classifications:[{id,label}],severities:[{id,label}]}
//   POST /api/cases {action,target:{title,priority,classificationId?,
//        classification?,severityId?,severity,assignee?,alertIds?,notes?}}
//        -> 201 {item,warning?} (warning = saved locally only)
//   PUT  /api/cases/:id {status?,assignee?} -> {item}
//        (empty assignee clears local cases only; the case-
//        management adapter omits an empty owner)
//   GET  /api/cases/:id/detail            -> {source:'local'|'iris',detail:{...}}
//   POST /api/cases/:id/notes  {title,content}            -> 201 {note}
//   POST /api/cases/:id/iocs   {value,type,description,tlp} -> 201 {ioc}
//   POST /api/cases/:id/assets {name,ip,domain,description} -> 201 {asset}
//        IOC/asset adds return 400 on local-only cases.
// Display terms are generalized; raw source values below are
// lookup keys only and are never rendered.
// ============================================================

const SRC_LABELS = { Wazuh: 'SIEM', Zeek: 'Network Monitor', Suricata: 'Network IDS',
  wazuh: 'SIEM', zeek: 'Network Monitor', suricata: 'Network IDS' };
const labelOf = v => {
  if (v == null) return '';
  if (Array.isArray(v)) return v.map(labelOf).filter(Boolean).join(', ');
  if (typeof v === 'object') {
    for (const k of ['technique','tactic','name','label','id','title','value']) {
      const s = labelOf(v[k]); if (s) return s; }
    return ''; }
  const s = String(v).trim();
  return s === '[object Object]' ? '' : s;
};
export const srcLabel = s => {
  const v = labelOf(s);
  if (!v) return 'Unknown source';
  if (SRC_LABELS[v]) return SRC_LABELS[v];
  return v.replace(/\b(Wazuh|Zeek|Suricata|Shuffle|IRIS|Velociraptor|MISP|VirusTotal|AbuseIPDB|IntelOwl|Arkime)\b/gi,
    m => SRC_LABELS[m] || SRC_LABELS[m.toLowerCase()] || 'Platform');
};
// Server error/warning strings can carry backend tool names; the UI
// must not. Scrub before anything reaches a toast or banner.
export const sanitize = s => labelOf(s)
  .replace(/\b(Wazuh|Zeek|Suricata|Shuffle|IRIS|Velociraptor|MISP|VirusTotal|AbuseIPDB|IntelOwl|Arkime)\b/gi,
    m => SRC_LABELS[m] || SRC_LABELS[m.toLowerCase()] || 'Case Management')
  .replace(/velociraptor/gi, 'Endpoint Forensics');

const ERROR_TEXT = {
  unauthenticated: 'Session expired - sign in again',
  forbidden: 'Your role does not permit this action',
  invalid_assignee: 'That assignee is not an active user',
  assignee_role_not_permitted: 'That user role cannot work cases or alerts',
  alert_id_required: 'Alert id is required',
  event_id_required: 'Event id is required',
  event_not_found: 'Alert not found in the searched window, so related events are unavailable',
  confirmation_required: 'Confirmation is required for this action',
  invalid_case_status: 'That case status is not accepted by the backend',
  iris_update_failed: 'Case update failed in Case Management',
};
export const errorText = (data, status) => {
  const raw = data && (data.error || data.detail || data.message);
  if (raw && ERROR_TEXT[raw]) return ERROR_TEXT[raw];
  if (raw) return sanitize(raw);
  return `Request failed: ${status}`;
};

async function fetchJson(path, { method = 'GET', body, signal, timeoutMs = 20000 } = {}) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(new Error('Request timed out')), timeoutMs);
  const onAbort = () => ac.abort(signal.reason);
  if (signal) {
    if (signal.aborted) ac.abort(signal.reason);
    else signal.addEventListener('abort', onAbort, { once: true });
  }
  let r;
  try {
    r = await fetch(path, { method, credentials: 'include', signal: ac.signal,
      headers: { 'content-type': 'application/json' },
      body: body !== undefined ? JSON.stringify(body) : undefined });
  } catch (e) {
    if (ac.signal.aborted && !signal?.aborted)
      throw new Error('Request timed out - backend did not respond in 20s');
    throw e;
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onAbort);
  }
  let data = null;
  try { data = await r.json(); } catch { /* empty body */ }
  if (r.status === 401 && !path.startsWith('/api/auth/')) {
    if (typeof location !== 'undefined' && location.hash !== '#login') location.hash = 'login';
    throw new Error('Session expired - sign in again');
  }
  if (!r.ok) {
    const err = new Error(errorText(data, r.status));
    err.status = r.status;
    err.required = data?.required || null;
    throw err;
  }
  return data;
}
const get = (path, signal) => fetchJson(path, { signal });
const post = (path, body) => fetchJson(path, { method: 'POST', body: body ?? {} });
const put = (path, body) => fetchJson(path, { method: 'PUT', body });

// Fixed PKT display (Asia/Karachi) everywhere; wire stays ISO/UTC.
export const fmtPKT = t => {
  if (t == null || t === '') return null;
  const d = new Date(t);
  if (isNaN(d)) return null;
  return d.toLocaleString('en-US', { timeZone: 'Asia/Karachi', month: 'short',
    day: 'numeric', year: 'numeric', hour: '2-digit', minute: '2-digit',
    second: '2-digit', hour12: false });
};
// Demo rows carry only a PKT display string; parse it back as PKT
// (fixed UTC+5) so demo range filtering is real, not decorative.
export const parsePKTDisplay = s => {
  const m = String(s || '').match(/^([A-Z][a-z]{2}) (\d{1,2}), (\d{4}), (\d{2}):(\d{2}):(\d{2})$/);
  if (!m) return null;
  const months = { Jan: 0, Feb: 1, Mar: 2, Apr: 3, May: 4, Jun: 5, Jul: 6,
    Aug: 7, Sep: 8, Oct: 9, Nov: 10, Dec: 11 };
  if (!(m[1] in months)) return null;
  return Date.UTC(+m[3], months[m[1]], +m[2], +m[4] - 5, +m[5], +m[6]);
};
export const rowTimeMs = r => {
  if (r?.rawTime) { const t = Date.parse(r.rawTime); if (Number.isFinite(t)) return t; }
  return parsePKTDisplay(r?.time);
};

// ---------- identity / assignable users ----------
export const getMe = async () => (await get('/api/auth/me')).user || null;
export const hasPerm = (user, perm) =>
  !!user && Array.isArray(user.permissions) &&
  (user.permissions.includes('*') || user.permissions.includes(perm));

export const getAssignableUsers = async () => {
  try {
    const r = await get('/api/admin/users?assignable=true');
    return { users: (r.items || []).map(u => ({ id: String(u.id), email: u.email,
      displayName: u.displayName || u.email, role: u.role })), error: '' };
  } catch (e) {
    return { users: [], error: e.status === 403
      ? 'Assignable user list unavailable: it requires the user management permission.'
      : `Assignable user list unavailable: ${e.message}` };
  }
};
export const assigneeLabel = (value, users) => {
  if (!value || value === 'Unassigned') return 'Unassigned';
  const u = (users || []).find(x => x.id === String(value) || x.email === value);
  return u ? u.displayName : String(value);
};
export const isMine = (assignee, user) => {
  if (!assignee || assignee === 'Unassigned' || !user) return false;
  const ids = [user.id, user.email, user.displayName].filter(Boolean)
    .map(v => String(v).toLowerCase());
  return ids.includes(String(assignee).toLowerCase());
};

// ---------- alert workflow ----------
export const ALERT_STATUSES = ['Open', 'Acknowledged', 'Investigating', 'Resolved'];
// Only send fields the caller actually changed. In particular an
// unchanged assignee must be omitted: the backend requires the
// case:assign permission whenever assignee is present at all.
export function buildAlertUpdate(current, next) {
  const out = {};
  if (next.status !== undefined && next.status !== current.status) out.status = next.status;
  if (next.assignee !== undefined && String(next.assignee ?? '') !== String(current.assignee ?? ''))
    out.assignee = next.assignee || '';
  if (next.tags !== undefined &&
      JSON.stringify(next.tags) !== JSON.stringify(current.tags || [])) out.tags = next.tags;
  return out;
}
export const updateAlert = async (id, input) => {
  const r = await put(`/api/alerts/${encodeURIComponent(id)}`, input);
  return r.alert || { id, ...input };
};

const sevOf = s => ['Critical', 'High', 'Medium', 'Low'].includes(s) ? s : 'Low';
const verdictLabel = v => v ? String(v).replace(/_/g, ' ')
  .replace(/^./, c => c.toUpperCase()) : null;

export function mapQueueRow(a, v) {
  const fields = {
    'agent.name': a.endpoint || '', 'agent.id': '', 'rule.id': a.ruleId || '',
    'rule.level': '', 'rule.description': a.title || '', 'rule.groups': '',
    'rule.mitre.tactic': '', 'rule.mitre.technique': '', 'rule.mitre.id': '',
    'decoder.name': '', 'data.srcip': '', 'data.dstip': '',
    'data.srcport': '', 'data.dstport': '', 'location': '', 'manager.name': '',
  };
  return { sev: sevOf(a.severity), title: a.title || '(untitled alert)',
    id: a.id, i: a.id, src: srcLabel(a.source || 'SIEM'), rawSource: a.source || '',
    rule: a.ruleId || '-', ep: a.endpoint || 'Unknown',
    time: fmtPKT(a.time) || 'Time unavailable', rawTime: a.time || '',
    eventType: 'alert', fields, ruleGroups: [],
    srcIp: '', dstIp: '', srcPort: '', dstPort: '',
    verdict: verdictLabel(v?.verdict), conf: v ? v.confidence : null,
    note: v ? (v.note || v.summary || '') : '',
    mitre: null, // not present in the queue payload - never invented
    status: a.status || 'Open', workflowStatus: a.status || 'Open',
    assignee: a.assignee || '', tags: Array.isArray(a.tags) ? a.tags : [],
    reviewed: !!(v && v.analystVerdict),
    ev: [a.description || v?.summary || v?.note || 'No description in the queue record.'],
    gaps: ['MITRE, parser, group and IP fields are not included in the Needs Review queue record.'],
    act: ['Review the AI verdict evidence and confirm or dispute it below.'] };
}

// Structured filters the queue payload can actually answer.
const QUEUE_AVAILABLE = {
  agents: 'agent.name', ruleIds: 'rule.id',
};
const QUEUE_UNAVAILABLE = [
  ['groups', 'Rule group'], ['tactics', 'MITRE tactic'],
  ['techniques', 'MITRE technique'], ['decoders', 'Parser/Decoder'],
  ['srcIps', 'Source IP'], ['dstIps', 'Destination IP'],
  ['srcPorts', 'Source port'], ['dstPorts', 'Destination port'],
];
const QUEUE_CUSTOM_OK = new Set(['agent.name', 'rule.id', 'rule.description']);
export function unavailableQueueFilters(filters) {
  if (!filters) return [];
  const out = [];
  for (const [key, label] of QUEUE_UNAVAILABLE)
    if (filters[key]?.length) out.push(label);
  for (const c of filters.custom || [])
    if (!QUEUE_CUSTOM_OK.has(c.field)) out.push(c.field);
  return [...new Set(out)];
}

const RANGE_MS = { '15m': 15 * 60e3, '1h': 3600e3, '24h': 86400e3,
  '7d': 7 * 86400e3, '30d': 30 * 86400e3 };
export function rangeWindow({ range = '24h', rangeEnd, from, to } = {}) {
  let start = null, end = null;
  if (range !== 'all' && RANGE_MS[range]) {
    end = rangeEnd ? Date.parse(rangeEnd) : Date.now();
    start = end - RANGE_MS[range];
  }
  if (from) start = Date.parse(from);
  if (to) end = Date.parse(to);
  return { start: Number.isFinite(start) ? start : null,
    end: Number.isFinite(end) ? end : null };
}
export function inWindow(ms, { start, end }) {
  if (start == null && end == null) return true;
  if (ms == null || !Number.isFinite(ms)) return false;
  if (start != null && ms < start) return false;
  if (end != null && ms > end) return false;
  return true;
}

// Applies every filter the queue record supports, including the
// time range / custom range the old live layer ignored. Filters
// it cannot answer are reported via unavailableQueueFilters and
// are NOT applied (and never silently match nothing).
export function filterQueueRows(rows, { severity = 'All', source = 'All',
    eventType = 'All', q = '', filters = null, range, rangeEnd, from, to } = {}) {
  const win = rangeWindow({ range, rangeEnd, from, to });
  return rows.filter(r => {
    if (!inWindow(rowTimeMs(r), win)) return false;
    if (severity !== 'All' && r.sev !== severity) return false;
    if (source !== 'All' && r.src !== source) return false;
    if (eventType !== 'All' && r.eventType !== eventType) return false;
    if (q && !(r.title + r.ep + r.id + r.rule).toLowerCase().includes(q.toLowerCase()))
      return false;
    if (!filters) return true;
    const f = r.fields || {};
    for (const [key, field] of Object.entries(QUEUE_AVAILABLE)) {
      const set = filters[key];
      if (set?.length && !set.map(String).includes(String(f[field] ?? ''))) return false;
    }
    if (filters.ruleText && !String(f['rule.description'] || r.title)
      .toLowerCase().includes(filters.ruleText.toLowerCase())) return false;
    for (const c of filters.custom || []) {
      if (!QUEUE_CUSTOM_OK.has(c.field)) continue; // labelled, not applied
      const v = f[c.field] ?? '';
      if (c.op === 'exists' && !v) return false;
      if (c.op === 'not_exists' && v) return false;
      if (c.op === 'is' && String(v).toLowerCase() !== String(c.value).toLowerCase()) return false;
      if (c.op === 'is_not' && String(v).toLowerCase() === String(c.value).toLowerCase()) return false;
      if (c.op === 'contains' && !String(v).toLowerCase()
        .includes(String(c.value).toLowerCase())) return false;
    }
    return true;
  });
}

export const getNeedsReview = async (opts = {}) => {
  const r = await get('/api/alerts/needs-review', opts.signal);
  const all = (r.rows || []).map(a => mapQueueRow(a, (r.verdicts || {})[a.id]));
  const filtered = filterQueueRows(all, opts);
  const pageSize = Math.min(200, Math.max(25, opts.pageSize || 50));
  const page = opts.page || 0;
  return { rows: filtered.slice(page * pageSize, page * pageSize + pageSize),
    total: filtered.length, queueTotal: r.total ?? all.length,
    scanned: r.scanned, configured: r.configured, page, pageSize,
    hasMore: (page + 1) * pageSize < filtered.length,
    unavailableFilters: unavailableQueueFilters(opts.filters),
    eventTypes: ['alert'] };
};

// ---------- related events ----------
export const getRelatedEvents = async (alert) => {
  const t = rowTimeMs(alert);
  const p = new URLSearchParams({ id: String(alert.id) });
  if (t != null) {
    p.set('from', new Date(t - 86400e3).toISOString());
    p.set('to', new Date(t + 86400e3).toISOString());
  }
  const r = await get(`/api/events/related?${p}`);
  return { total: r.total ?? (r.items || []).length,
    correlationKeys: r.correlationKeys || [],
    items: (r.items || []).map(x => ({ id: x.id, title: x.title || '(untitled event)',
      severity: x.severity || 'Unknown', source: srcLabel(x.source),
      endpoint: x.endpoint || x.srcIp || 'Unknown',
      time: fmtPKT(x.time) || 'Time unavailable', eventType: x.eventType || '' })) };
};

// ---------- endpoint response (triage / quarantine) ----------
let endpointsCache = null;
export const resolveForensicsClient = async (endpoint) => {
  const name = String(endpoint || '').trim();
  if (!name || name === 'Unknown' || name === '-')
    return { clientId: null, matchedBy: '', error: 'No endpoint is associated with this alert.' };
  if (!endpointsCache || Date.now() - endpointsCache.at > 60000) {
    const r = await get('/api/endpoints');
    endpointsCache = { at: Date.now(), items: r.items || [], clients: r.velociraptor || [] };
  }
  const lower = name.toLowerCase();
  const byName = endpointsCache.items.find(e =>
    String(e.name || '').toLowerCase() === lower && e.veloClientId);
  if (byName) return { clientId: byName.veloClientId, matchedBy: 'endpoint name', error: '' };
  const byIp = endpointsCache.items.find(e =>
    String(e.ip || '') === name && e.veloClientId);
  if (byIp) return { clientId: byIp.veloClientId, matchedBy: 'endpoint IP', error: '' };
  const client = endpointsCache.clients.find(c =>
    String(c.os_info?.hostname || c.hostname || '').toLowerCase() === lower ||
    String(c.last_ip || '') === name);
  if (client?.client_id)
    return { clientId: client.client_id, matchedBy: 'forensics client record', error: '' };
  return { clientId: null, matchedBy: '',
    error: `No Endpoint Forensics client is enrolled for ${name}. Deploy one first.` };
};
export const collectTriage = clientId =>
  post('/api/response/velociraptor/triage', { clientId, triageType: 'quick' });
export const quarantine = (clientId, reason) =>
  post('/api/response/velociraptor/quarantine',
    { clientId, confirmed: true, reason: reason || '' });
export const flowStatus = (clientId, flowId) =>
  post('/api/response/velociraptor/flow-status', { clientId, flowId });

// ---------- cases ----------
const rangeQS30 = () => {
  const to = new Date(), from = new Date(Date.now() - 30 * 864e5);
  return `from=${encodeURIComponent(from.toISOString())}&to=${encodeURIComponent(to.toISOString())}`;
};
export function mapCaseRaw(c) {
  return { id: String(c.id), title: c.title || '(untitled case)',
    classification: c.classification || null,
    sev: sevOf(c.severity || c.priority), priority: c.priority || c.severity || null,
    status: c.status || 'Open', assignee: c.assignee || 'Unassigned',
    createdAt: c.createdAt || null, updatedAt: c.updatedAt || null,
    notes: c.notes || '', alertIds: Array.isArray(c.alertIds) ? c.alertIds : [],
    local: String(c.id).startsWith('CASE-') };
}
export const listCases = async (signal) => {
  const r = await get(`/api/cases?${rangeQS30()}`, signal);
  return { rows: (r.items || []).map(mapCaseRaw), configured: r.configured,
    error: r.error ? sanitize(r.error) : '' };
};
export function mapCaseDetail(r) {
  const d = r?.detail || {};
  return { source: r?.source || null,
    description: d.description || '', socId: d.socId || '', client: d.client || '',
    openDate: d.openDate || null, closeDate: d.closeDate || null,
    notes: (d.notes || []).map(n => ({ id: n.id || '', title: n.title || '',
      content: n.content || '', createdAt: n.createdAt || null,
      updatedAt: n.updatedAt || null, group: n.group || '',
      author: n.author || null })),
    iocs: (d.iocs || []).map(x => ({ id: x.id || '', value: x.value || '',
      type: x.type || '', description: x.description || '', tlp: x.tlp || '' })),
    assets: (d.assets || []).map(x => ({ id: x.id || '', name: x.name || '',
      type: x.type || '', ip: x.ip || '', domain: x.domain || '',
      compromised: !!x.compromised, status: x.status || '' })),
    timeline: (d.timeline || []).map(t => ({ id: t.id || '', title: t.title || '',
      date: t.date || null, category: t.category || '',
      content: t.content || '', source: t.source || '' })) };
}
export const getCaseDetail = async id =>
  mapCaseDetail(await get(`/api/cases/${encodeURIComponent(id)}/detail`));
export const getCaseCatalog = async () => {
  try {
    const r = await get('/api/iris/catalog');
    return { classifications: r.classifications || [],
      severities: r.severities || [],
      error: r.error ? sanitize(r.error) : '' };
  } catch (e) {
    return { classifications: [], severities: [], error: e.message };
  }
};
// Summary is part of the notes the backend stores; it is never
// collected and dropped.
export function buildCreateCasePayload({ title, summary, description, severity,
    severityId, classification, classificationId, assignee, alertIds }) {
  const notes = [summary?.trim(), description?.trim()].filter(Boolean).join('\n\n');
  const target = { title: title.trim(), priority: severity, severity,
    notes: notes || undefined };
  if (classificationId) target.classificationId = classificationId;
  if (classification) target.classification = classification;
  if (severityId) target.severityId = severityId;
  if (assignee) target.assignee = assignee;
  if (alertIds?.length) target.alertIds = alertIds;
  return { action: 'Create case', target };
}
export const createCase = async (input) => {
  const r = await post('/api/cases', buildCreateCasePayload(input));
  return { item: r.item ? mapCaseRaw(r.item) : null,
    warning: r.warning ? sanitize(r.warning) : '' };
};
export const updateCase = async (id, input) => {
  const r = await put(`/api/cases/${encodeURIComponent(id)}`, input);
  return r.item || null;
};
export const addCaseNote = (id, title, content) =>
  post(`/api/cases/${encodeURIComponent(id)}/notes`, { title, content });
export const addCaseIOC = (id, input) =>
  post(`/api/cases/${encodeURIComponent(id)}/iocs`, input);
export const addCaseAsset = (id, input) =>
  post(`/api/cases/${encodeURIComponent(id)}/assets`, input);
