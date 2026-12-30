// ============================================================
// AREA A API layer: Playbooks + Endpoints response actions.
// Own fetch helper (credentials, 20s default timeout, error
// surfacing) so this area does not edit live.js while parallel
// workers are in it. Endpoint contracts verified 2026-12-21
// against the old console (Frontend_Glimpse/src/api.ts +
// LegacyViews.tsx) and the backend (server/index.mjs routes +
// server/adapters.mjs implementations) on the .53 VM:
//
//   GET  /api/playbooks                     artifacts+hunts+playbooks
//   GET  /api/endpoints                     agents (veloClientId) + clients
//   POST /api/response/velociraptor/artifact   {clientId,artifactName,params}
//   POST /api/response/velociraptor/hunt       {artifactName,params,description,
//                                               osFilter,expiresInSeconds,clientRate}
//   POST /api/response/velociraptor/triage     {clientId,triageType,components}
//   POST /api/response/velociraptor/quarantine {clientId,confirmed:true,reason}
//   POST /api/response/velociraptor/vql        {vql}  (SELECT-only, server enforced)
//   POST /api/response/velociraptor/flow-status  {clientId,flowId}
//   POST /api/response/velociraptor/flow-results {clientId,flowId}
//   POST /api/response/velociraptor/hunt-status  {huntId}
//   POST /api/response/shuffle/playbook     {playbook,target,action,reason,
//                                            dryRun,approved}
//        dryRun returns server-side BEFORE any workflow execute call
//        (adapters.runShufflePlaybook), so a dry run cannot run actions.
//        A real run requires approved:true or the route returns
//        400 approval_required. Quarantine likewise requires
//        confirmed:true or 400 confirmation_required.
//   GET  /api/agents/manager-ip             {ip}
//   POST /api/agents/deploy-command         {agentName,os,serverIp} -> {steps}
//   POST /api/agents/velociraptor-deploy    {host,sshUser,sshPassword|sshKey,os}
//        -> {success,exitCode,output,error}; 502 when success is false.
//
// There is NO release/un-quarantine endpoint and /api/endpoints does
// not report isolation state, so the UI must not invent one.
//
// Backend/vendor tool names never render: server error strings are
// generalized here before they reach a page. The one exception is
// the server-generated agent install command text, which the user
// copies verbatim onto the target host; it is returned untouched.
// ============================================================

// Display-layer generalization (lookup keys are raw backend values,
// never shown). Same mapping as live.js srcLabel, kept local so this
// module stays importable standalone (contract tests run it in Node).
const SRC_LABELS = {Wazuh:'SIEM',Zeek:'Network Monitor',Suricata:'Network IDS',
  Shuffle:'SOAR',IRIS:'Case Management',Velociraptor:'Endpoint Forensics',
  MISP:'Intel Feeds',VirusTotal:'File Reputation',AbuseIPDB:'Abuse Reports',
  IntelOwl:'File Analysis',Arkime:'Packet Capture',wazuh:'SIEM',zeek:'Network Monitor',
  suricata:'Network IDS',shuffle:'SOAR',iris:'Case Management',
  velociraptor:'Endpoint Forensics',misp:'Intel Feeds',virustotal:'File Reputation',
  abuseipdb:'Abuse Reports',intelowl:'File Analysis',arkime:'Packet Capture'};
export const generalize = s => {
  if (s == null || s === '') return '';
  if (typeof s === 'object') {
    const v = s.technique || s.tactic || s.name || s.label || s.id || s.message || '';
    return v ? generalize(v) : ''; }
  if (String(s).trim() === '[object Object]') return '';
  return String(s).replace(
    /\b(Wazuh|Zeek|Suricata|Shuffle|IRIS|Velociraptor|MISP|VirusTotal|AbuseIPDB|IntelOwl|Arkime)\b/gi,
    m => SRC_LABELS[m] || SRC_LABELS[m.toLowerCase()] || 'Platform');
};

// Fixed display timezone PKT (Asia/Karachi), same as live.js.
export const fmtTime = t => {
  const d = new Date(t);
  return isNaN(d) ? String(t || '-') :
    d.toLocaleString('en-US', {timeZone:'Asia/Karachi', month:'short', day:'numeric',
      year:'numeric', hour:'2-digit', minute:'2-digit', second:'2-digit', hour12:false});
};

const ERROR_TEXT = {
  approval_required: 'Approval is required before a real playbook run. Tick the approval confirmation, or run a dry run first.',
  confirmation_required: 'Confirmation is required before this containment action.',
  agent_name_and_os_required: 'Agent name and package are required.',
  host_and_sshUser_required: 'Target host and SSH user are required.',
  unauthenticated: 'Session expired - sign in again.',
  forbidden: 'Your role does not have permission for this action.',
};
export const friendlyError = e => {
  const raw = (e && e.message) || String(e || 'Request failed');
  return ERROR_TEXT[raw] || generalize(raw);
};

// Own fetch helper: credentials included, 20s timeout by default
// (per-call override only where the backend legitimately runs long,
// i.e. SSH client deployment), JSON in/out, backend error surfaced.
// allowErrorBody returns the parsed body on HTTP errors too, for the
// two endpoints whose error body carries useful payload (deploy
// output, partial query rows); callers must check it themselves.
export async function fetchJson(path, {method = 'GET', body, signal,
    timeoutMs = 20000, allowErrorBody = false} = {}) {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(new Error('Request timed out')), timeoutMs);
  const onAbort = () => ac.abort(signal.reason);
  if (signal) {
    if (signal.aborted) ac.abort(signal.reason);
    else signal.addEventListener('abort', onAbort, {once: true});
  }
  let r;
  try {
    r = await fetch(path, {method, credentials: 'include', signal: ac.signal,
      headers: {'content-type': 'application/json'},
      body: body !== undefined ? JSON.stringify(body) : undefined});
  } catch (e) {
    if (ac.signal.aborted && !(signal && signal.aborted))
      throw new Error('Request timed out - backend did not respond in ' +
        Math.round(timeoutMs / 1000) + 's');
    throw e;
  } finally {
    clearTimeout(timer);
    if (signal) signal.removeEventListener('abort', onAbort);
  }
  let data = null;
  try { data = await r.json(); } catch {}
  if (r.status === 401 && !path.startsWith('/api/auth/')) {
    if (typeof location !== 'undefined' && location.hash !== '#login')
      location.hash = 'login';
    throw new Error('unauthenticated');
  }
  if (!r.ok) {
    if (allowErrorBody && data) return data;
    throw new Error((data && data.error) || ('Request failed: ' + r.status));
  }
  return data;
}
const get = (path, signal) => fetchJson(path, {signal});
const post = (path, body, opts) => fetchJson(path, {method: 'POST', body: body ?? {}, ...opts});

// ---------- catalog + targets (never hard-coded in pages) ----------

// GET /api/playbooks -> {artifacts, hunts, playbooks, configured, error}
// Artifacts are the raw forensics artifact definitions; playbooks are
// {id, name, enabled} from the SOAR workflow list.
export async function getPlaybookCatalog({signal} = {}) {
  const r = await get('/api/playbooks', signal);
  return {
    configured: r.configured !== false,
    error: r.error ? generalize(r.error) : null,
    artifacts: (r.artifacts || []).map(a => ({
      name: a.name,
      description: a.description || 'No description available.',
      category: a.type === 'client' ? 'Client'
        : a.type === 'server_event' ? 'Server Event' : 'Other',
      parameters: (a.parameters || []).map(p => ({
        name: p.name,
        placeholder: p.description || p.default || '',
        defaultValue: p.default ?? '',
      })),
    })).filter(a => a.name),
    hunts: r.hunts || [],
    playbooks: (r.playbooks || [])
      .map(p => ({id: String(p.id ?? ''), name: p.name || String(p.id ?? ''),
        enabled: p.enabled !== false}))
      .filter(p => p.id),
  };
}

const mapClient = c => ({
  name: c.os_info?.hostname || c['os_info.hostname'] || c.hostname || c.client_id,
  id: c.client_id,
  os: [c.os_info?.system, c.os_info?.release].filter(Boolean).join(' ') || '-',
  ip: c.last_ip || '-',
  seen: c.last_seen_at ? fmtTime(
    typeof c.last_seen_at === 'number' && c.last_seen_at < 1e12
      ? c.last_seen_at * 1000 : c.last_seen_at) : '-',
});

// GET /api/endpoints raw mapping. live.js getEndpoints drops
// veloClientId (the forensics client link every action needs), so
// Area A reads the endpoint directly. No isolation state exists in
// this payload and none is invented here.
export async function getEndpointsFleet({signal} = {}) {
  const r = await get('/api/endpoints', signal);
  const clients = (r.velociraptor || []).map(mapClient);
  const eps = (r.items || []).map(e => ({
    id: e.id, name: e.name, ip: e.ip || '-', status: e.status,
    // Manager/local host (agent 000, main-server): it IS the server,
    // so "Never checked in" would be misleading — flag it for the UI.
    manager: String(e.id) === '000' || e.name === 'main-server',
    lastSeenAt: (e.lastCheckIn && e.lastCheckIn !== 'Never'
      && !/^9999/.test(String(e.lastCheckIn))) ? e.lastCheckIn
      : (e.lastSeen && !/^9999/.test(String(e.lastSeen)) ? e.lastSeen : null),
    online: e.status === 'Online',
    clientId: e.veloClientId || null,
    forensics: !!e.veloClientId,
    inventory: e.inventory || null,
    invTotal: e.inventory?.total || 0,
    inv: (e.inventory?.total || 0).toLocaleString('en-US') + ' records',
    seen: e.lastCheckIn && e.lastCheckIn !== 'Never' && !/^9999/.test(String(e.lastCheckIn))
      ? fmtTime(e.lastCheckIn)
      : (e.lastSeen && !/^9999/.test(String(e.lastSeen)) ? fmtTime(e.lastSeen)
        : 'Never checked in'),
  }));
  return {eps, clients,
    error: r.error ? generalize(r.error) : null,
    configured: r.configured !== false,
    total: eps.length,
    online: eps.filter(e => e.online).length,
    forensics: eps.filter(e => e.forensics).length,
    invTotal: eps.reduce((n, e) => n + e.invTotal, 0),
    forensicsConfigured: r.velociraptorConfigured !== false,
    forensicsError: r.velociraptorError ? generalize(r.velociraptorError) : null};
}

// Action targets for the Playbooks modals: same fleet payload,
// reduced to what a target picker needs.
export async function getResponseTargets({signal} = {}) {
  const fleet = await getEndpointsFleet({signal});
  return {targets: fleet.eps, clients: fleet.clients,
    forensicsConfigured: fleet.forensicsConfigured,
    forensicsError: fleet.forensicsError};
}

// ---------- forensics actions ----------

const cleanParams = params => Object.fromEntries(
  Object.entries(params || {}).filter(([, v]) => v !== '' && v != null));

export const collectArtifact = ({clientId, artifactName, params = {}}) =>
  post('/api/response/velociraptor/artifact',
    {clientId, artifactName, params: cleanParams(params)});

export const createHunt = ({artifactName, params = {}, description,
    osFilter = 'ALL', expiresInSeconds = 86400, clientRate = 20}) =>
  post('/api/response/velociraptor/hunt',
    {artifactName, params: cleanParams(params),
     description: description || ('Hunt: ' + artifactName),
     osFilter, expiresInSeconds, clientRate});

export const collectTriage = ({clientId, triageType = 'quick', components = []}) =>
  post('/api/response/velociraptor/triage', {clientId, triageType, components});

// Destructive containment. confirmed:true is only ever sent from a
// confirm modal where the analyst ticked the approval checkbox;
// the backend rejects the call without it (400 confirmation_required).
export const quarantineEndpoint = ({clientId, reason = ''}) =>
  post('/api/response/velociraptor/quarantine',
    {clientId, confirmed: true, reason});

// Server-side read-only query: SELECT-only with a blocked-plugin
// denylist, enforced in adapters.runVelociraptorVQL. A 502 body can
// still carry partial rows, so it is returned for the page to show.
export const runForensicsQuery = ({vql}) =>
  post('/api/response/velociraptor/vql', {vql}, {allowErrorBody: true});

export const flowStatus = ({clientId, flowId}) =>
  post('/api/response/velociraptor/flow-status', {clientId, flowId});
export const flowResults = ({clientId, flowId}) =>
  post('/api/response/velociraptor/flow-results', {clientId, flowId});
export const huntStatus = ({huntId}) =>
  post('/api/response/velociraptor/hunt-status', {huntId});

// Poll a collection flow until it finishes (old console: 30 x 2s),
// then fetch its results. onStatus receives human status lines.
export async function pollFlow(clientId, flowId,
    {onStatus, tries = 30, intervalMs = 2000, sleep} = {}) {
  const wait = sleep || (ms => new Promise(res => setTimeout(res, ms)));
  onStatus && onStatus('Running - waiting for the endpoint to report back...');
  for (let i = 0; i < tries; i++) {
    await wait(intervalMs);
    let status;
    try { status = await flowStatus({clientId, flowId}); }
    catch (e) {
      onStatus && onStatus('Status check failed: ' + friendlyError(e));
      return {finished: false, error: friendlyError(e)};
    }
    if (status.finished) {
      onStatus && onStatus('Finished (' + generalize(status.state || 'done') + ')' +
        (status.totalRows != null ? ' - ' + status.totalRows + ' rows' : ''));
      let results = {};
      try { results = (await flowResults({clientId, flowId})).results || {}; }
      catch (e) { onStatus && onStatus('Finished, but results could not be loaded: ' + friendlyError(e)); }
      return {finished: true, state: status.state, results};
    }
    onStatus && onStatus('Running (' + generalize(status.state || 'in progress') + ')...');
  }
  onStatus && onStatus('Timed out waiting for completion. The job may still finish on the endpoint.');
  return {finished: false, timedOut: true};
}

// ---------- SOAR playbook run ----------

// dryRun:true is provably non-executing server-side (returns before
// the workflow execute call). A real run must carry approved:true
// from the confirm checkbox or the backend returns approval_required.
export const runPlaybook = ({playbook, target = '', action, reason = '',
    dryRun = true, approved = false}) =>
  post('/api/response/shuffle/playbook',
    {playbook, target, action, reason, dryRun, approved});

// ---------- deployment ----------

export const getManagerIp = async ({signal} = {}) =>
  (await get('/api/agents/manager-ip', signal)).ip || '';

// Generates install commands only; nothing is installed by this call.
// steps[].command is server-generated text the analyst runs on the
// target host, returned verbatim.
export const deployAgentCommand = ({agentName, os, serverIp, agentGroup}) =>
  post('/api/agents/deploy-command', {agentName, os, serverIp, agentGroup});

// Direct SSH deployment of the forensics client: the server connects
// to the target and installs. This legitimately takes longer than
// 20s, so this one call gets a 180s ceiling. The credential is sent
// once in the request body from the form, never stored or logged
// here. A 502 body carries {success:false,error,output} and is
// returned so the page can show the installer output.
export const deployForensicsClient = ({host, sshUser, sshPassword, sshKey, os = 'linux'}) =>
  post('/api/agents/velociraptor-deploy',
    {host, sshUser,
     ...(sshPassword ? {sshPassword} : {}),
     ...(sshKey ? {sshKey} : {}),
     os},
    {timeoutMs: 180000, allowErrorBody: true});
