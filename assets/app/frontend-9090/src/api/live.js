// ============================================================
// LIVE DATA LAYER — CyberTitan XDR redesign on :9090.
// Same export surface the pages were built against in the mock
// preview, but every function now calls the REAL xdr-api
// backend same-origin (/api/... proxied by nginx to :8797).
// Response-shape adaptation lives here only. SWR cache +
// pagination layer kept as designed. (mock.js re-exports this.)
//
// Endpoint map (verified against live frontend api.ts):
//   login/logout/me   -> /api/auth/login|logout|me
//   getOverview       -> /api/dashboard + /api/dashboard/breakdown
//                        + /api/dashboard/timeline + /api/health
//   getAlerts         -> /api/events (filters/q/source/severity/
//                        eventType, cursor paging) + verdicts?ids=
//   getAlertFacets    -> /api/events/facets
//   needs review      -> /api/alerts/needs-review
//   anomalies         -> /api/alerts/anomalies
//   reviewAlert       -> POST /api/alerts/verdict-feedback
//   getCases          -> /api/cases (+ /api/cases/:id detail)
//   createCase        -> POST /api/cases (case management)
//   getEndpoints      -> /api/endpoints (agents + forensics clients)
//   getRules          -> /api/rules (rules + decoders)
//   getVulnerabilities-> /api/views/vulnerabilities + vuln-external
//   getAdmin          -> /api/admin/users + roles + audit-logs
//   getJobs           -> /api/jobs
//   getConnections    -> /api/network
//   getBlocked        -> /api/views/threat-intel (ledger+allowlist)
//   analyzeIOC        -> /api/threat-intelligence/search
//   getCompliance     -> /api/views/compliance(+frameworks)
//                        + /api/views/vulnerabilities
//                        + /api/views/vuln-external
//                        + /api/views/retention
//   copilotChat       -> POST /api/ai/copilot/chat (SSE)
// ============================================================
import {cached,invalidate,clearCache} from './cache.js';

const RANGE_DAYS=30;
const rangeQS=()=>{const to=new Date(),from=new Date(Date.now()-RANGE_DAYS*864e5);
  return `from=${encodeURIComponent(from.toISOString())}&to=${encodeURIComponent(to.toISOString())}`;};
// Single fixed display timezone: PKT (Asia/Karachi) everywhere.
// Backend/wire timestamps stay ISO/UTC; only rendering is pinned,
// so attack/case correlation never depends on the viewer's browser.
const fmtTime=t=>{const d=new Date(t);return isNaN(d)?String(t||'—'):
  d.toLocaleString('en-US',{timeZone:'Asia/Karachi',month:'short',day:'numeric',year:'numeric',
    hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});};
const fmtNum=n=>Number(n||0).toLocaleString('en-US');

// Display-layer generalization (Titan's standing rule): backend/vendor
// tool names never render in the UI. The keys below are the raw source
// values the API returns; they are lookup keys only and are never shown.
// API field names and comparisons stay untouched.
const SRC_LABELS={Wazuh:'SIEM',Zeek:'Network Monitor',Suricata:'Network IDS',
  Shuffle:'SOAR',IRIS:'Case Management',Velociraptor:'Endpoint Forensics',
  MISP:'Intel Feeds',VirusTotal:'File Reputation',AbuseIPDB:'Abuse Reports',
  IntelOwl:'File Analysis',Arkime:'Packet Capture',wazuh:'SIEM',zeek:'Network Monitor',
  suricata:'Network IDS',shuffle:'SOAR',iris:'Case Management',
  velociraptor:'Endpoint Forensics',misp:'Intel Feeds',virustotal:'File Reputation',
  abuseipdb:'Abuse Reports',intelowl:'File Analysis',arkime:'Packet Capture'};
// Backend label fields are sometimes objects ({tactic,technique,id}
// for MITRE, {name}/{label} elsewhere) — String(obj) renders the
// literal "[object Object]" in the UI. Extract a human field or
// drop the value; never stringify an object.
export const labelOf=v=>{
  if(v==null)return '';
  if(Array.isArray(v))return v.map(labelOf).filter(Boolean).join(', ');
  if(typeof v==='object'){
    for(const k of ['technique','tactic','name','label','id','title','value']){
      const s=labelOf(v[k]); if(s)return s; }
    return ''; }
  const s=String(v).trim();
  return s==='[object Object]'?'':s;
};
export const srcLabel=s=>{
  const v=labelOf(s);
  if(!v)return '—';
  if(SRC_LABELS[v])return SRC_LABELS[v];
  // Compound backend labels (e.g. "misp_pull", "CT-Intel") stay readable:
  // only exact known tool tokens are swapped, the rest passes through.
  return v.replace(/\b(Wazuh|Zeek|Suricata|Shuffle|IRIS|Velociraptor|MISP|VirusTotal|AbuseIPDB|IntelOwl|Arkime)\b/gi,
    m=>SRC_LABELS[m]||SRC_LABELS[m.toLowerCase()]||'Platform');
};

async function fetchJson(path,{method='GET',body,signal,timeoutMs=20000}={}){
  // Per-request timeout: a hung endpoint (e.g. disk-full VM) must
  // fail into the caller's partial-render path, never spin forever.
  const ac=new AbortController();
  const timer=setTimeout(()=>ac.abort(new Error('Request timed out')),timeoutMs);
  const onAbort=()=>ac.abort(signal.reason);
  if(signal){ if(signal.aborted)ac.abort(signal.reason);
    else signal.addEventListener('abort',onAbort,{once:true}); }
  let r;
  try{ r=await fetch(path,{method,credentials:'include',signal:ac.signal,
    headers:{'content-type':'application/json'},
    body:body!==undefined?JSON.stringify(body):undefined});
  }catch(e){ if(ac.signal.aborted&&!signal?.aborted)
      throw new Error('Request timed out — backend did not respond in 20s');
    throw e;
  }finally{ clearTimeout(timer);
    if(signal)signal.removeEventListener('abort',onAbort); }
  let data=null; try{data=await r.json();}catch{}
  if(r.status===401&&!path.startsWith('/api/auth/')){
    // Only a real session expiry wipes the whole cache (last-good
    // page data included). A 401 from one data endpoint must not
    // blank every tab — confirm via /api/auth/me first.
    let sessionGone=false;
    try{ const me=await fetch('/api/auth/me',{credentials:'include'});
      sessionGone=me.status===401; }catch{ /* network: keep cache */ }
    if(sessionGone){ clearCache();
      if(typeof location!=='undefined'&&location.hash!=='#login')
        location.hash='login';
      throw new Error('Session expired — sign in again'); }
    throw new Error((data&&data.error)||'Request failed: 401');
  }
  if(!r.ok)throw new Error((data&&data.error)||`Request failed: ${r.status}`);
  return data;
}
const get=(path,signal)=>fetchJson(path,{signal});
const post=(path,body)=>fetchJson(path,{method:'POST',body:body??{}});
const put=(path,body)=>fetchJson(path,{method:'PUT',body});
const del=(path,body)=>fetchJson(path,{method:'DELETE',body});

// ---------- auth ----------
export const login=async(email,password)=>{
  const r=await post('/api/auth/login',{email,password});
  clearCache(); return r.user;};
export const logout=async()=>{try{await post('/api/auth/logout');}finally{clearCache();}};
export const me=async()=>{try{return (await get('/api/auth/me')).user;}catch{return null;}};
export const getBranding=()=>cached('branding',sig=>get('/api/branding',sig));

// ---------- alerts ----------
// Restored old-console filter system: main list pages through
// GET /api/events (server-side severity/source/eventType/q/filters,
// cursor pagination on the SIEM path, offset on network sources),
// facets from GET /api/events/facets, Needs Review queue from
// /api/alerts/needs-review, anomalies from /api/alerts/anomalies.
// Filters always apply to the whole backend dataset before paging.
const sevOf=s=>['Critical','High','Medium','Low'].includes(s)?s:'Low';
const joinVal=v=>labelOf(v);
function alertFields(a){
  const raw=(a.raw&&typeof a.raw==='object')?a.raw:{};
  const mitre=(a.mitre&&typeof a.mitre==='object'&&!Array.isArray(a.mitre))
    ?a.mitre:(Array.isArray(a.mitre)&&a.mitre[0])||raw.rule?.mitre||{};
  const num=v=>v==null||v===''?'':String(v);
  return {
    'agent.name':a.endpoint||raw.agent?.name||'',
    'agent.id':a.agentId||raw.agent?.id||'',
    'rule.id':a.ruleId||raw.rule?.id||'',
    'rule.level':num(raw.rule?.level),
    'rule.description':raw.rule?.description||a.title||'',
    'rule.groups':joinVal(a.ruleGroups??raw.rule?.groups),
    'rule.mitre.tactic':joinVal(mitre.tactic),
    'rule.mitre.technique':joinVal(mitre.technique),
    'rule.mitre.id':joinVal(mitre.id),
    'decoder.name':a.decoder||raw.decoder?.name||'',
    'data.srcip':a.srcIp||raw.data?.srcip||'',
    'data.dstip':a.dstIp||raw.data?.dstip||'',
    'data.srcport':num(a.srcPort)||num(raw.data?.srcport),
    'data.dstport':num(a.dstPort)||num(raw.data?.dstport),
    'location':joinVal(a.location||raw.location||''),
    'manager.name':raw.manager?.name||'',
  };
}
const mitreOf=a=>{const f=alertFields(a);
  return f['rule.mitre.technique']||f['rule.mitre.id']||f['rule.mitre.tactic']||'—';};
function mapAlert(a,v){
  const verdict=v?(v.verdict||'').replace(/_/g,' ')
    .replace(/^./,c=>c.toUpperCase()):null;
  const fields=alertFields(a);
  return {sev:sevOf(a.severity),title:a.title||'(untitled alert)',id:a.id,
    i:a.id,src:srcLabel(a.source||'SIEM'),rawSource:a.source||'',
    rule:a.ruleId||fields['rule.id']||'—',
    ep:a.endpoint||a.agentIp||a.srcIp||'—',time:fmtTime(a.time),rawTime:a.time,
    eventType:a.eventType||'alert',fields,
    ruleGroups:Array.isArray(a.ruleGroups)?a.ruleGroups
      :(a.ruleGroups?[a.ruleGroups]:fields['rule.groups']
        ?fields['rule.groups'].split(', ').filter(Boolean):[]),
    srcIp:a.srcIp||fields['data.srcip'],dstIp:a.dstIp||fields['data.dstip'],
    srcPort:a.srcPort??fields['data.srcport'],dstPort:a.dstPort??fields['data.dstport'],
    verdict,conf:v?v.confidence:null,note:v?(v.note||v.summary||''):'',
    mitre:mitreOf(a),
    status:(v&&v.analystVerdict)?'Reviewed':(a.status||'Open'),
    ev:[a.description||v?.summary||v?.note||'No description in the indexed event.',
        ...(a.srcIp?[`Source IP ${a.srcIp}${a.srcPort?':'+a.srcPort:''}`]:[]),
        ...(a.dstIp?[`Destination IP ${a.dstIp}${a.dstPort?':'+a.dstPort:''}`]:[]),
        ...(a.user?[`User: ${a.user}`]:[]),
        ...(a.signature?[`Signature: ${srcLabel(a.signature)}`]:[]),
        ...(a.domain?[`Domain: ${a.domain}`]:[])],
    gaps:['Full raw event fields are in the indexed event record.'],
    act:['Review the AI verdict evidence and confirm or dispute it below.']};
}
async function withVerdicts(items,signal){
  if(!items.length)return items.map(a=>mapAlert(a,null));
  try{
    const r=await get(`/api/alerts/verdicts?ids=${encodeURIComponent(items.map(a=>a.id).join(','))}`,signal);
    const byId={}; (r.items||[]).forEach(v=>byId[v.alertId]=v);
    return items.map(a=>mapAlert(a,byId[a.id]));
  }catch{return items.map(a=>mapAlert(a,null));}
}
let needsCountCache=0;
export const needsReviewCount=()=>needsCountCache;
export const fetchNeedsReviewCount=async()=>{
  try{const r=await get('/api/alerts/needs-review');
    needsCountCache=r.total??(r.rows||[]).length;}catch{}
  return needsCountCache;};

// Generic source label -> raw backend source value (never rendered).
const SRC_RAW={'SIEM':'Wazuh','Network Monitor':'Zeek','Network IDS':'Suricata'};
const RANGE_MS={'15m':15*60e3,'1h':3600e3,'24h':86400e3,'7d':7*86400e3,'30d':30*86400e3};
export function alertRangeParams({range='24h',rangeEnd,from,to}={}){
  const p=new URLSearchParams();
  if(range!=='all'&&RANGE_MS[range]){
    const end=rangeEnd?new Date(rangeEnd):new Date();
    p.set('from',new Date(end.getTime()-RANGE_MS[range]).toISOString());
    p.set('to',end.toISOString());
  }
  if(from)p.set('from',from);
  if(to)p.set('to',to);
  return p;
}

export const getAlertFacets=({range='24h',rangeEnd,from,to,signal}={})=>
  cached(`alert-facets:${range}:${from||''}:${to||''}`,async sig=>{
    const p=alertRangeParams({range,rangeEnd,from,to});
    const r=await get(`/api/events/facets?${p}`,sig||signal);
    const clean=xs=>(xs||[]).map(x=>({value:String(x.value),count:x.count||0}));
    return {agents:clean(r.agents),groups:clean(r.groups),
      tactics:clean(r.tactics),techniques:clean(r.techniques),
      decoders:clean(r.decoders)};
  },{signal});

// Client-side predicate for the Needs Review queue / anomalies, whose
// backend payloads carry only a subset of fields. Applies to the whole
// returned queue set before paging.
function matchesStructured(row,filters){
  if(!filters)return true;
  const f=row.fields||{};
  const inSet=(set,v)=>!set?.length||(v!==''&&v!=null&&set.map(String).includes(String(v)));
  if(!inSet(filters.agents,f['agent.name']))return false;
  if(!inSet(filters.ruleIds,f['rule.id']))return false;
  if(!inSet(filters.srcIps,f['data.srcip']))return false;
  if(!inSet(filters.dstIps,f['data.dstip']))return false;
  if(!inSet(filters.srcPorts,f['data.srcport']))return false;
  if(!inSet(filters.dstPorts,f['data.dstport']))return false;
  if(filters.groups?.length&&!row.ruleGroups?.some(g=>filters.groups.includes(g)))return false;
  if(filters.ruleText&&!String(f['rule.description']||row.title)
    .toLowerCase().includes(filters.ruleText.toLowerCase()))return false;
  for(const c of filters.custom||[]){
    const v=f[c.field]??'';
    if(c.op==='exists'&&!v)return false;
    if(c.op==='not_exists'&&v)return false;
    if(c.op==='is'&&String(v).toLowerCase()!==String(c.value).toLowerCase())return false;
    if(c.op==='is_not'&&String(v).toLowerCase()===String(c.value).toLowerCase())return false;
    if(c.op==='contains'&&!String(v).toLowerCase()
      .includes(String(c.value).toLowerCase()))return false;
  }
  return true;
}

export const getAlerts=(opts={})=>{
  const {tab='all',severity='All',source='All',eventType='All',
    aiReview='All',anomalyStatus='All',q='',filters=null,range='24h',
    rangeEnd,signal}=opts;
  const pageSize=Math.min(200,Math.max(25,opts.pageSize||opts.size||50));
  const page=opts.page!=null?opts.page:Math.floor((opts.from||0)/pageSize);
  const cursor=opts.cursor||'';
  const from=opts.customFrom||filters?.from||'';
  const to=opts.customTo||filters?.to||'';
  const key=`alerts:${JSON.stringify([tab,severity,source,eventType,aiReview,
    anomalyStatus,q,filters,range,rangeEnd||'',from,to,page,pageSize,cursor])}`;
  return cached(key,async sig=>{
    const s=sig||signal;
    if(tab==='anomalies'){
      const status=anomalyStatus==='All'?'all'
        :anomalyStatus==='Needs review'?'needs_review':anomalyStatus.toLowerCase();
      const r=await get(`/api/alerts/anomalies?range=${encodeURIComponent(range)}&status=${encodeURIComponent(status)}`,s);
      let rows=(r.items||[]).map(a=>{
        const base={severity:a.severity,title:a.detection,id:a.id,
          source:a.source,endpoint:a.endpoint,time:a.time,status:a.status,
          description:a.note};
        const m=mapAlert(base,{verdict:a.verdict,confidence:a.confidence,note:a.note});
        m.ev=[a.note||'Anomaly detection note unavailable.'];
        m.gaps=['Baseline detail is attached to the anomaly record.'];
        m.act=['Confirm or dispute the AI verdict below.'];
        return m;});
      if(severity!=='All')rows=rows.filter(a=>a.sev===severity);
      if(source!=='All')rows=rows.filter(a=>a.src===source);
      if(q)rows=rows.filter(a=>(a.title+a.ep+a.id).toLowerCase()
        .includes(q.toLowerCase()));
      return {rows:rows.slice(page*pageSize,page*pageSize+pageSize),
        total:rows.length,page,pageSize,hasMore:(page+1)*pageSize<rows.length,
        counts:r.counts||{},configured:r.configured,error:r.error||null,
        eventTypes:['alert']};
    }
    if(tab==='needs'||aiReview==='Needs review'){
      const r=await get('/api/alerts/needs-review',s);
      needsCountCache=r.total??(r.rows||[]).length;
      let rows=(r.rows||[]).map(a=>mapAlert(a,(r.verdicts||{})[a.id]));
      if(severity!=='All')rows=rows.filter(a=>a.sev===severity);
      if(source!=='All')rows=rows.filter(a=>a.src===source);
      if(eventType!=='All')rows=rows.filter(a=>a.eventType===eventType);
      if(q)rows=rows.filter(a=>(a.title+a.ep+a.id+a.rule).toLowerCase()
        .includes(q.toLowerCase()));
      rows=rows.filter(a=>matchesStructured(a,filters));
      return {rows:rows.slice(page*pageSize,page*pageSize+pageSize),
        total:rows.length,queueTotal:r.total??rows.length,scanned:r.scanned,
        page,pageSize,hasMore:(page+1)*pageSize<rows.length,
        configured:r.configured,eventTypes:['alert']};
    }
    const p=alertRangeParams({range,rangeEnd,from,to});
    p.set('page',page); p.set('pageSize',pageSize);
    if(cursor)p.set('cursor',cursor);
    if(q)p.set('q',q);
    if(source!=='All')p.set('source',SRC_RAW[source]||source);
    if(severity!=='All')p.set('severity',severity);
    if(eventType!=='All')p.set('eventType',eventType);
    if(filters&&Object.keys(filters).length)p.set('filters',JSON.stringify(filters));
    const r=await get(`/api/events?${p}`,s);
    const rows=await withVerdicts(r.items||[],s);
    return {rows,total:r.total??rows.length,page,pageSize,
      hasMore:!!r.hasMore,nextCursor:r.nextCursor||null,
      sources:(r.sources||[]).map(srcLabel),
      bySeverity:r.bySeverity||null,bySource:r.bySource||null,
      statusCounts:r.statusCounts||null,
      eventTypes:(r.eventTypes||[]).filter(Boolean),
      configured:r.configured,error:r.error||null};
  },{signal});
};

export const getAlertVerdict=async id=>{
  try{const r=await get(`/api/alerts/verdict?alert_id=${encodeURIComponent(id)}`);
    return r.verdict||null;}catch{return null;}};
export const anomalyFeedback=async(id,action)=>{
  const r=await post('/api/alerts/anomalies/feedback',{id,action});
  invalidate('alerts:'); return r;};
export const reviewAlert=async(id,how)=>{
  const r=await post('/api/alerts/verdict-feedback',
    {alertId:id,analystVerdict:how==='confirm'?'confirmed':'disputed'});
  invalidate('alerts:'); fetchNeedsReviewCount();
  return {ok:r.ok!==false,configured:r.configured};};

// casesByPriority keys arrive in mixed case / vocabularies
// (critical, P1, sev-high...). Normalize known priorities, keep
// every other entry under its own label — never drop a bucket.
export const normalizeCasesByPriority=raw=>{
  const out={};
  const canon=k=>{ const s=String(k).toLowerCase().trim();
    if(/crit|p1|sev[-_ ]?1/.test(s))return 'Critical';
    if(/high|p2|sev[-_ ]?2/.test(s))return 'High';
    if(/med|p3|sev[-_ ]?3/.test(s))return 'Medium';
    if(/low|p4|sev[-_ ]?4/.test(s))return 'Low';
    return labelOf(k)||'Other'; };
  const entries=Array.isArray(raw)
    ?raw.map(x=>[x.label??x.priority??x.name,x.count??x.value??0])
    :Object.entries(raw||{});
  for(const [k,v] of entries){ const key=canon(k);
    out[key]=(out[key]||0)+(Number(v)||0); }
  return out;
};
// Shared [label,count] pair mapping with object-label guard.
export const labelPairs=(arr,n=6)=>(arr||[]).slice(0,n)
  .map(x=>[srcLabel(x?.label??x?.endpoint??x?.rule??x?.name??x),x?.count||0])
  .filter(x=>x[1]>0&&x[0]!=='—'&&x[0]!=='[object Object]');

// ---------- overview ----------
export const getOverview=({signal}={})=>cached('overview',async sig=>{
  const s=sig||signal;
  const [dash,bd,tl,health,needs]=await Promise.all([
    get(`/api/dashboard?${rangeQS()}`,s).catch(()=>null),
    get(`/api/dashboard/breakdown?${rangeQS()}`,s).catch(()=>null),
    get(`/api/dashboard/timeline?${rangeQS()}`,s).catch(()=>null),
    get('/api/health',s).catch(()=>null),
    get('/api/alerts/needs-review',s).catch(()=>null)]);
  const m=dash?.metrics||{};
  const bySev=bd?.bySeverity||{};
  const critHigh=(bySev.Critical||0)+(bySev.High||0)||m.criticalAlerts||0;
  const needsTotal=needs?(needs.total??(needs.rows||[]).length):0;
  needsCountCache=needsTotal;
  const rawServices=health?.services||dash?.services||{};
  const services={};
  Object.entries(rawServices).forEach(([k,v])=>{services[srcLabel(k)]=v;});
  const pairs=labelPairs;
  const net=bd?.network||{};
  const det=bd?.wazuh||{}; // detection-engine breakdown block (API field name)
  return {
    metrics:[
      ['Total alerts',fmtNum(m.alerts),'Indexed across SIEM + network sensors','var(--cyan)','alerts'],
      ['Critical + High',fmtNum(critHigh),'Last 30 days','var(--red)','alerts'],
      ['Endpoints online',`${m.onlineEndpoints??'—'} / ${m.endpoints??'—'}`,'Agent check-in status','var(--green)','endpoints'],
      ['Open cases',fmtNum(m.incidents),'SOAR + analyst created','var(--amber)','incidents'],
      ['Critical incidents',fmtNum(m.criticalIncidents),'Need analyst attention','var(--orange)','incidents'],
      ['Needs Review',fmtNum(needsTotal),'AI verdicts awaiting analyst','var(--purple)','alerts']],
    feed:(dash?.alerts||[]).slice(0,8).map(a=>[sevOf(a.severity),a.title,
      a.endpoint||a.srcIp||'—',fmtTime(a.time).split(', ')[1]||'',srcLabel(a.source||'')]),
    bySeverity:bySev,
    // Donut center must agree with its legend: when the dashboard
    // endpoint is down/slow its total is 0 while breakdown has the
    // real severity counts — fall back to their sum.
    totalAlerts:m.alerts||Object.values(bySev)
      .reduce((n,v)=>n+(Number(v)||0),0),
    breakdownError:bd?.error?srcLabel(bd.error):null,
    eventsAnalyzed:m.eventsAnalyzed||null,
    timeline:(tl?.buckets||[]).map(b=>(b.critical||0)+(b.high||0)+(b.medium||0)+(b.low||0)),
    timelineBuckets:(tl?.buckets||[]).map(b=>({t:b.t,critical:b.critical||0,
      high:b.high||0,medium:b.medium||0,low:b.low||0})),
    mitre:pairs(det.mitre,8),
    // --- richer live panels (all from /api/dashboard/breakdown) ---
    bySource:Object.entries(bd?.bySource||{})
      .map(([k,v])=>[srcLabel(k),v||0]).filter(x=>x[1]>0)
      .sort((a,b)=>b[1]-a[1]),
    topRules:pairs(bd?.topRules,7),
    topEndpoints:pairs(bd?.topEndpoints,7),
    casesByPriority:normalizeCasesByPriority(bd?.casesByPriority),
    endpointsStatus:bd?.endpointsStatus||null,
    alertsByHour:(bd?.alertsByHour||[]).map(x=>({hour:x.hour,count:x.count||0})),
    topSourceIps:pairs(det.topSourceIps,6),
    ruleGroups:pairs(det.ruleGroups,6),
    decoders:pairs(det.decoders,6),
    topUsers:pairs(det.users,6),
    network:{dns:net.zeek?.dns??null,nxdomain:net.zeekDnsNxdomain??net.zeek?.nxdomain??null,
      tls:net.zeek?.tls??net.suricata?.tls??null,idsFlows:net.suricata?.flows??null,
      idsAlerts:net.suricata?.alerts??null,blocked:net.suricata?.blocked??null,
      protocols:pairs(net.protocols,5),signatures:pairs(net.topSignatures,5),
      domains:pairs(net.topDomains,5),talkers:pairs(net.topTalkers,5)},
    workload:(bd?.workloadByAssignee||[]).map(w=>({name:labelOf(w.displayName)||labelOf(w.userId)||'Unassigned',
      role:w.role,open:w.openCount||0,critical:w.criticalCount||0,total:w.totalCount||0})),
    unassigned:bd?.unassignedCount??null,
    correlation:bd?.correlation?{sharedIps:pairs(bd.correlation.sharedIps,5),
      siemAlerts:bd.correlation.wazuhAlerts??null,
      networkEvents:bd.correlation.networkEvents??null}:null,
    services};
},{signal});
export const FEED_POOL=[]; // live feed refreshes from /api/dashboard instead

// ---------- cases ----------
const mapCase=c=>({id:c.id,title:c.title,sub:c.classification||c.notes||'',
  sev:sevOf(c.severity||c.priority),status:c.status||'Open',
  assignee:c.assignee||'admin',owner:c.assignee||'Unassigned',
  created:fmtTime(c.createdAt),desc:c.notes||'',
  meta:'Source: Case Management (live)',notes:[],iocs:[],assets:[],
  tl:[`Case created ${fmtTime(c.createdAt)}`,
      ...(c.updatedAt&&c.updatedAt!==c.createdAt?[`Updated ${fmtTime(c.updatedAt)}`]:[])]});
export const getCases=({from=0,size=25,signal}={})=>
  cached(`cases:${from}:${size}`,async sig=>{
    const r=await get(`/api/cases?${rangeQS()}`,sig||signal);
    const all=(r.items||[]).map(mapCase);
    return {rows:all.slice(from,from+size),total:all.length,from,size};
  },{signal});
export const getCaseDetail=async id=>{
  const r=await get(`/api/cases/${encodeURIComponent(id)}`);
  const d=r.detail||{};
  return {desc:d.description||'',notes:(d.notes||[]).map(n=>n.content||n.title||''),
    iocs:(d.iocs||[]).map(x=>x.value),assets:(d.assets||[]).map(x=>x.name),
    tl:(d.timeline||[]).map(t=>`${t.title||''} ${t.content||''}`.trim()),
    closeDate:d.closeDate||null,classification:d.classification||null};};
export const createCase=async c=>{
  const r=await post('/api/cases',{action:'Create IRIS case',target:{
    title:c.title,priority:c.sev,severity:c.sev,notes:c.desc}});
  invalidate('cases:');
  return mapCase(r.item||{id:'new',title:c.title,priority:c.sev,status:'Open',
    assignee:'Titan',createdAt:new Date().toISOString(),notes:c.desc});};
export const updateCaseStatus=async(id,status)=>{
  const r=await put(`/api/cases/${encodeURIComponent(id)}`,{status});
  invalidate('cases:'); return r;};
export const addCaseNote=async(id,content)=>{
  const r=await post(`/api/cases/${encodeURIComponent(id)}/notes`,
    {title:'Analyst note',content});
  invalidate('cases:'); return r;};

// ---------- endpoints ----------
export const getEndpoints=({signal}={})=>cached('endpoints',async sig=>{
  const r=await get('/api/endpoints',sig||signal);
  const clients=(r.velociraptor||[]).map(c=>({
    name:c.os_info?.hostname||c.client_id,id:c.client_id,
    os:[c.os_info?.system,c.os_info?.release].filter(Boolean).join(' ')||'—',
    ip:c.last_ip||'—',seen:c.last_seen_at?fmtTime(
      typeof c.last_seen_at==='number'?c.last_seen_at*1000:c.last_seen_at):'—'}));
  const clientNames=new Set(clients.map(c=>c.name));
  const eps=(r.items||[]).map(e=>({id:e.id,name:e.name,ip:e.ip,status:e.status,
    inv:e.inventory?`${fmtNum(e.inventory.total)} records`:'0 records',
    inventory:e.inventory||null,
    seen:e.lastCheckIn&&e.lastCheckIn!=='Never'?fmtTime(e.lastCheckIn):(e.lastSeen||'Never checked in'),
    online:e.status==='Online',forensics:clientNames.has(e.name),isolated:false,
    invTotal:e.inventory?.total||0}));
  return {eps,clients,error:r.error?srcLabel(r.error):null,
    configured:r.configured!==false,
    total:eps.length,online:eps.filter(e=>e.online).length,
    forensics:eps.filter(e=>e.forensics).length,
    invTotal:eps.reduce((n,e)=>n+e.invTotal,0)};
},{signal});

// ---------- jobs / playbooks ----------
export const getJobs=({signal}={})=>cached('jobs',async sig=>{
  const r=await get('/api/jobs',sig||signal);
  const st=s=>({completed:'Completed',running:'Running',queued:'Queued',
    failed:'Failed',error:'Failed'}[String(s||'').toLowerCase()]||s||'Queued');
  return (r.items||[]).map(j=>[String(j.id).startsWith('#')?j.id:'#'+j.id,
    j.action,j.target,srcLabel(j.source||'SOAR'),st(j.status),
    fmtTime(j.createdAt)]);
},{signal});

// ---------- network ----------
export const getConnections=({from=0,size=50,signal}={})=>
  cached(`conns:${from}:${size}`,async sig=>{
    const r=await get(`/api/network?${rangeQS()}&page=0&pageSize=200`,sig||signal);
    const rows=(r.items||[]).map(x=>{
      const g=(...ks)=>{for(const k of ks)if(x[k]!=null)return x[k];return '—';};
      const act=g('actionLabel','verdict','disposition');
      return [fmtTime(g('time','timestamp','ts')),
        g('srcIp','src_ip','sourceIp','id.orig_h'),
        g('dstIp','dst_ip','destIp','id.resp_h'),
        g('protocol','proto'),g('duration','dur'),
        g('connState','conn_state','state','action'),
        act==='—'?(x.source==='Suricata'?'IDS alert':'Logged'):act];});
    return {rows:rows.slice(from,from+size),total:rows.length,from,size};
  },{signal});
export const getNetworkStats=({signal}={})=>cached('netstats',async sig=>{
  const bd=await get(`/api/dashboard/breakdown?${rangeQS()}`,sig||signal);
  const n=bd.network||{};
  return {dns:n.zeek?.dns??0,nxdomain:n.zeekDnsNxdomain??n.zeek?.nxdomain??0,
    tls:n.zeek?.tls??n.suricata?.tls??0,idsFlows:n.suricata?.flows??0,
    idsAlerts:n.suricata?.alerts??0,blocked:n.suricata?.blocked??0,
    talkers:n.topTalkers||[],destinations:n.topDestinations||[],
    protocols:n.protocols||[],signatures:n.topSignatures||[],
    domains:n.topDomains||[]};
},{signal});
export const getSessions=({q='',signal}={})=>cached(`sessions:${q}`,async sig=>{
  const p=new URLSearchParams({list:'1'}); if(q)p.set('q',q);
  const r=await get(`/api/views/network-sessions?${p}`,sig||signal);
  return {total:r.total||0,items:(r.items||[]).map(x=>({
    id:x.id,node:x.node,start:fmtTime(x.firstPacket*1000),
    src:`${x.srcIp}:${x.srcPort??''}`,dst:`${x.dstIp}:${x.dstPort??''}`,
    proto:x.protocol,bytes:x.totBytes,packets:x.totPackets}))};
},{signal});

// ---------- threat intel ----------
export const getBlocked=({signal}={})=>cached('blocked',async sig=>{
  const r=await get('/api/views/threat-intel',sig||signal);
  const rows=(r.ledger?.recent||[]).map(x=>[x.ip,srcLabel(x.source),
    fmtTime(x.blockedAt||x.firstSeen),
    x.permanent?'Permanent block':(x.status||'Blocked'),
    'p-med',x.status!=='expired'&&x.status!=='removed']);
  return {rows,total:r.ledger?.total??rows.length,
    allowlist:[...(r.allowlist?.builtin||[]),...(r.allowlist?.custom||[])],
    pipeline:r.pipeline||{},
    indicators:(r.intel?.recentIndicators||[]).map(x=>({...x,
      category:srcLabel(x.category||''),eventInfo:srcLabel(x.eventInfo||'')})),

    eventsCount:r.intel?.eventsCount??null};
},{signal});
export const intelAction=async payload=>{
  const r=await post('/api/views/threat-intel/action',payload);
  invalidate('blocked'); return r;};
export const analyzeIOC=async ioc=>{
  const r=await get(`/api/threat-intelligence/search?q=${encodeURIComponent(ioc)}`);
  return r;};
export const getFileAnalysis=({signal}={})=>cached('fileanalysis',async sig=>{
  const r=await get('/api/views/file-analysis',sig||signal);
  return r.items||[];},{signal});
export const submitFileHash=async hash=>{
  const r=await post('/api/views/file-analysis/submit',{kind:'hash',value:hash});
  invalidate('fileanalysis'); return r;};

// ---------- compliance ----------
export const getCompliance=({signal}={})=>cached('compliance',async sig=>{
  const s=sig||signal;
  // Per-section errors: one failing/hung endpoint must surface as a
  // clear section error, never as an endless Loading / empty page.
  const errors={};
  const grab=(key,path)=>get(path,s).catch(e=>{
    if(s?.aborted)throw e;
    errors[key]=e.message||'request failed'; return null;});
  const [fw,comp,vuln,ext,ret,sched]=await Promise.all([
    grab('frameworks','/api/views/compliance/frameworks'),
    grab('sca','/api/views/compliance'),
    grab('vuln','/api/views/vulnerabilities?agent='),
    grab('external','/api/views/vuln-external'),
    grab('retention','/api/views/retention'),
    grab('schedule','/api/views/compliance/report-settings')]);
  const scaAgents=(comp?.agents||[]).filter(a=>a.sca);
  const sca=scaAgents.length?{
    score:Math.round(scaAgents.reduce((n,a)=>n+a.sca.score,0)/scaAgents.length),
    passed:scaAgents.reduce((n,a)=>n+a.sca.passed,0),
    failed:scaAgents.reduce((n,a)=>n+a.sca.failed,0),
    policy:scaAgents[0].sca.policy,agents:scaAgents.length}:null;
  const bySev={};
  (vuln?.byAgent||[]).forEach(a=>Object.entries(a.bySeverity||{})
    .forEach(([k,v])=>bySev[k]=(bySev[k]||0)+v));
  return {frameworks:fw?.frameworks||[],isoNote:fw?.iso27001?.note||'',
    sca,scaAgents:comp?.agents||[],
    scaConfigured:comp?comp.configured!==false:null,
    bySev,vulnTotal:vuln?.total||0,
    external:ext,retention:ret?.settings||null,
    schedule:sched,errors};
},{signal});

export const invalidateCompliance=()=>invalidate('compliance');

// ---------- copilot (real SSE stream) ----------
export async function copilotChat(messages,onDelta){
  const r=await fetch('/api/ai/copilot/chat',{method:'POST',
    credentials:'include',headers:{'content-type':'application/json'},
    body:JSON.stringify({messages})});
  if(r.status===401){location.hash='login';throw new Error('Session expired');}
  if(!r.ok||!r.body)throw new Error(`Chat failed: ${r.status}`);
  const reader=r.body.getReader(),dec=new TextDecoder();let buf='';
  for(;;){const{done,value}=await reader.read();if(done)break;
    buf+=dec.decode(value,{stream:true});let idx;
    while((idx=buf.indexOf('\n\n'))>=0){const chunk=buf.slice(0,idx);
      buf=buf.slice(idx+2);
      const line=chunk.split('\n').find(l=>l.startsWith('data:'));
      if(line){try{const ev=JSON.parse(line.slice(5).trim());
        if(ev.type==='delta'&&ev.text)onDelta(ev.text);
        if(ev.type==='error')throw new Error(ev.message||'Copilot error');
      }catch(e){if(e.message&&!e.message.includes('JSON'))throw e;}}}}
}
export const getIntegrations=({signal}={})=>cached('integrations',async sig=>{
  const r=await get('/api/integrations',sig||signal);
  return (r.items||[]).map(x=>({...x,provider:srcLabel(x.provider)}));},{signal});

// ---------- rules & decoders ----------
const ruleText=v=>{
  if(v==null)return '';
  if(typeof v==='string')return v;
  if(Array.isArray(v))return v.map(ruleText).filter(Boolean).join(', ');
  if(typeof v==='object')return Object.entries(v)
    .map(([k,x])=>{const f=ruleText(x);return f?`${k}: ${f}`:'';})
    .filter(Boolean).join(' · ');
  return String(v);};
export const getRules=({q='',signal}={})=>cached(`rules:${q}`,async sig=>{
  const r=await get(`/api/rules${q?`?q=${encodeURIComponent(q)}`:''}`,sig||signal);
  return {configured:r.configured!==false,error:r.error||null,
    rules:(r.items||[]).map(x=>({id:String(x.id??''),desc:ruleText(x.description),
      level:x.level??'—',enabled:x.enabled!==false,
      groups:ruleText(x.groups),mitre:ruleText(x.mitre)})),
    decoders:(r.decoders||[]).map(x=>({id:String(x.id??''),name:x.name||'',
      desc:ruleText(x.description),enabled:x.enabled!==false}))};
},{signal});

// ---------- vulnerabilities (dedicated view) ----------
export const getVulnerabilities=({agent='',severity='',signal}={})=>
  cached(`vulns:${agent}:${severity}`,async sig=>{
    const s=sig||signal;
    const [vuln,ext]=await Promise.all([
      get(`/api/views/vulnerabilities?agent=${encodeURIComponent(agent)}&severity=${encodeURIComponent(severity)}`,s).catch(()=>null),
      get('/api/views/vuln-external',s).catch(()=>null)]);
    return {configured:vuln?.configured!==false,total:vuln?.total||0,
      filteredTotal:vuln?.filteredTotal??(vuln?.items||[]).length,
      agentId:vuln?.agentId||agent,
      byAgent:(vuln?.byAgent||[]).map(a=>({agentId:a.agentId,agentName:a.agentName||'',
        total:a.total||0,bySeverity:a.bySeverity||{}})),
      items:(vuln?.items||[]).map(x=>({cve:x.cve,severity:['Critical','High','Medium','Low'].includes(x.severity)?x.severity:'Unknown',
        score:x.score,scoreVersion:x.scoreVersion||'',
        packageName:x.packageName,packageVersion:x.packageVersion,
        agentId:x.agentId,agentName:x.agentName,detectedAt:x.detectedAt?fmtTime(x.detectedAt):'—',
        title:x.title||'',description:x.description||'',published:x.published||'',
        status:x.status||'',cwe:x.cwe||'',fixedIn:x.fixedIn||'',category:x.category||'',
        kev:!!x.kev,kevDate:x.kevDate||'',reference:x.reference||''})),
      external:ext?{lastSync:ext.lastSync||null,counts:ext.counts||{},
        findings:(ext.findings||[]).map(f=>({cve:f.cve,severity:f.severity,
          kev:!!f.kev,package:f.package,version:f.version,
          agentName:f.agentName||f.agentId,summary:f.summary||''}))}:null};
  },{signal});

// ---------- administration (users, roles, audit) ----------
// Backend contract (verified in server index.mjs 2026-12-21):
// POST /api/admin/users {email,displayName,password>=12,role}
//   -> 201 {user,providerResults} | 400 name_email_password_role_required
//   | 409 user_already_exists. Role must exist in role settings.
// DELETE /api/admin/users/<email>/delete {confirmation:<email>}
//   -> guards: cannot_delete_current_account,
//      cannot_delete_last_administrator, 409 external deletion incomplete.
const ADMIN_ERRORS={
  name_email_password_role_required:'Name, email, a password of at least 12 characters and a valid role are required.',
  user_already_exists:'A user with this email already exists.',
  confirmation_email_required:'Type the exact email to confirm deletion.',
  cannot_delete_current_account:'You cannot delete your own account.',
  cannot_delete_last_administrator:'The last Administrator account cannot be deleted.',
  user_not_found:'That user no longer exists.',
  external_account_deletion_incomplete:'Linked platform accounts could not all be removed, so the user was kept.',
};
const adminError=e=>new Error(ADMIN_ERRORS[e.message]||e.message);
export const createUser=async({email,displayName,password,role})=>{
  try{
    const r=await post('/api/admin/users',
      {email:email.trim().toLowerCase(),displayName:displayName.trim(),password,role});
    invalidate('admin'); return r;
  }catch(e){throw adminError(e);}
};
export const deleteUser=async email=>{
  const target=email.trim().toLowerCase();
  try{
    const r=await del(`/api/admin/users/${encodeURIComponent(target)}/delete`,
      {confirmation:target});
    invalidate('admin'); return r;
  }catch(e){throw adminError(e);}
};
export const getAdmin=({signal}={})=>cached('admin',async sig=>{
  const s=sig||signal;
  const [users,roles,audit]=await Promise.all([
    get('/api/admin/users',s).catch(e=>({error:e.message,items:[]})),
    get('/api/admin/roles',s).catch(e=>({error:e.message,permissions:[],roles:[]})),
    get('/api/admin/audit-logs',s).catch(e=>({error:e.message,items:[]}))]);
  return {users:users.items||[],usersError:users.error||null,
    permissions:roles.permissions||[],roles:roles.roles||[],
    rolesError:roles.error||null,
    audit:(audit.items||[]).map(a=>({id:a.id,user:a.user,role:a.role,
      action:srcLabel(a.action),target:srcLabel(a.target),
      time:a.time?fmtTime(a.time):'—',result:a.result})),
    auditError:audit.error||null};
},{signal});

// ---------- settings: retention + compliance schedule (real saves) ----------
export const getRetention=({signal}={})=>cached('retention',async sig=>{
  const r=await get('/api/views/retention',sig||signal);
  return r.settings||null;},{signal});
export const saveRetention=async settings=>{
  const r=await post('/api/views/retention/settings',settings);
  invalidate('retention'); invalidate('compliance'); return r;};
export const saveComplianceSchedule=async autoInterval=>{
  const r=await post('/api/views/compliance/report-settings',
    {autoInterval,autoScope:'all'});
  invalidate('compliance'); return r;};
