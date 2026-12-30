// ============================================================
// AREA D API — Auth/Account, Administration, Settings, Copilot,
// Overview + global shell. New calls live here only (live.js is
// owned by another worker and stays untouched).
//
// Backend contracts verified read-only in VM .53
// ~/Frontend_Glimpse/server/index.mjs (+ views.mjs) 2026-12-21:
//   GET  /api/auth/setup-status        -> {needsSetup}
//   POST /api/auth/setup-admin         {displayName,email,password>=12,
//                                       workspaceName}
//                                      -> 201 {user,recoveryCode}
//   POST /api/auth/forgot-password     {email} -> 202 {ok,message}
//                                      | 503 reset_delivery_unavailable
//   POST /api/auth/reset-password      {email,code,password>=12}
//                                      or {email,recoveryCode,password}
//   PUT  /api/auth/profile             {displayName,avatarUrl(data URL)}
//   POST /api/auth/change-password     {currentPassword,newPassword>=12}
//   POST /api/auth/recovery-code       {currentPassword} -> {recoveryCode}
//   GET  /api/branding                 -> {workspaceName,defaultTheme,
//                                          logoDarkUrl,logoLightUrl}
//   GET  /api/workspace                -> {name}
//   PUT  /api/admin/workspace          {name}            (role:manage)
//   PUT  /api/admin/roles/<role>       {permissions[]}   (role:manage,
//                                      Administrator not editable)
//   POST /api/admin/users/<email>/retry/<provider> {password>=12}
//                                                        (user:manage)
//   GET  /api/admin/backups            -> {storage,backups[{file,size}]}
//                                                        (audit_log:read)
//   POST /api/admin/backups            -> 201 {created:true}
//   GET  /api/health                   -> {status,services{provider:status}}
//   GET  /api/ai/analyst               -> {status,model,message}
//   GET  /api/ai/copilot/history       -> {messages[{role,content,at}]}
//   POST /api/ai/copilot/history/clear -> {ok}
//   POST /api/ai/copilot/chat          {messages,context{page,alertId,
//                                      endpoint}} -> SSE delta/tool/error
//   GET  /api/dashboard?from&to        (dashboard:read)
//   GET  /api/dashboard/breakdown?range=15m|1h|24h|7d|30d|all
//   GET  /api/dashboard/timeline?range=...
//   GET  /api/dashboard/stream?range=...  SSE event:summary
//                                      {breakdown,timeline,latestBucket,
//                                       generatedAt} every 15s
//   GET  /api/views/retention          -> {settings,status,disk}
//   POST /api/views/retention/settings {alertsDays,archivesDays,
//                                      pcapFreePercent} -> {..,requestId}
//   GET  /api/views/retention/apply-status?id=
//   GET  /api/views/compliance/report-settings
//                                      -> {autoInterval,autoScope,lastAutoAt}
//   POST /api/views/compliance/report-settings {autoInterval,autoScope}
//   GET  /api/cases                    -> {items[]} (whole returned set)
// Passwords/codes are passed straight to fetch and never stored,
// logged, or put in cache keys.
// ============================================================
import {cached,invalidate} from './cache.js';
import {srcLabel,labelOf,labelPairs,normalizeCasesByPriority} from './live.js';
import {isDemo} from './mock.js';

const ERRORS={
  invalid_credentials:'Invalid email or password.',
  too_many_login_attempts:'Too many sign-in attempts. Wait a few minutes and try again.',
  email_required:'Enter your email address first.',
  reset_delivery_unavailable:'Reset email could not be delivered. Use your offline recovery code, or contact your administrator.',
  too_many_reset_requests:'Too many reset requests. Wait a few minutes and try again.',
  invalid_or_expired_code:'Invalid or expired code.',
  password_too_short:'Password must be at least 12 characters.',
  too_many_attempts_code_invalidated:'Too many attempts — that code is no longer valid. Request a new one.',
  current_password_invalid:'Current password is incorrect.',
  display_name_invalid:'Display name must be 2–80 characters.',
  avatar_invalid:'That image could not be saved. Use a PNG, JPG or WebP under 500 KB.',
  name_email_and_12_character_password_required:'Name, email and a password of at least 12 characters are required.',
  admin_already_exists:'An administrator already exists — sign in instead.',
  workspace_name_required:'Workspace name is required (max 80 characters).',
  role_not_editable:'That role cannot be edited.',
  role_name_invalid:'Role name must be 1-64 characters (letters, numbers, spaces, dot, dash, underscore).',
  role_already_exists:'A role with that name already exists.',
  role_not_found:'That role no longer exists.',
  role_not_deletable:'Built-in roles cannot be deleted.',
  role_in_use:'That role is still assigned to a user. Reassign the user first.',
  user_not_found:'That user no longer exists.',
  password_required_to_retry:'Re-enter the temporary password (at least 12 characters) to retry provisioning.',
  invalid_settings:'Those settings are outside the allowed range.',
  forbidden:'Your role does not allow this action.',
  unauthenticated:'Session expired — sign in again.',
  origin_not_allowed:'This origin is not allowed by the server.',
};
export const friendlyError=e=>ERRORS[e?.message]||e?.message||'Request failed';

async function fetchJson(path,{method='GET',body,signal,timeoutMs=20000}={}){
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
  if(r.status===401&&!path.startsWith('/api/auth/')&&typeof location!=='undefined'){
    if(location.hash!=='#login')location.hash='login';
  }
  if(!r.ok){ const err=new Error((data&&data.error)||`Request failed: ${r.status}`);
    err.status=r.status; err.data=data; throw err; }
  return data;
}
const get=(path,signal)=>fetchJson(path,{signal});
const post=(path,body)=>fetchJson(path,{method:'POST',body:body??{}});
const put=(path,body)=>fetchJson(path,{method:'PUT',body});
const del=path=>fetchJson(path,{method:'DELETE'});

// ---------- RBAC (old console navigation.ts pagePermissions) ----------
// 18 permissions in the backend catalog; page gates below are the
// old console's exact mapping. Administration needs user:manage OR
// role:manage; Settings/Account is any signed-in user.
export const PAGE_PERMISSIONS={
  overview:'dashboard:read',
  alerts:'alert:read',
  endpoints:'endpoint:read',
  compliance:'endpoint:read',
  vulns:'endpoint:read',
  incidents:'case:read',
  network:'network:read',
  rules:'rule:read',
  playbooks:['investigation:run','playbook:run'],
  intel:'threat_intelligence:read',
  automation:'schedule:read',
  reports:'report:read',
  discovery:'rule:read',
  admin:['user:manage','role:manage'],
  settings:null, // account settings: any authenticated user
};
export const hasPerm=(user,perm)=>{
  if(!user)return false;
  const perms=user.permissions||[];
  if(perms.includes('*'))return true;
  const list=Array.isArray(perm)?perm:[perm];
  return list.some(p=>perms.includes(p));
};
export const canAccessPage=(page,user)=>{
  if(!user)return false;
  if(!(page in PAGE_PERMISSIONS))return false;
  const required=PAGE_PERMISSIONS[page];
  if(required===null)return true;
  return hasPerm(user,required);
};
export const firstAccessiblePage=(user,order)=>
  order.find(p=>canAccessPage(p,user))||'settings';

// ---------- auth / account ----------
export const setupStatus=()=>get('/api/auth/setup-status');
export const setupAdmin=async({displayName,email,password,workspaceName})=>{
  const r=await post('/api/auth/setup-admin',
    {displayName:displayName.trim(),email:email.trim().toLowerCase(),
     password,workspaceName:workspaceName.trim()});
  invalidate('branding'); invalidate('workspace');
  return r; // {user, recoveryCode}
};
export const forgotPassword=email=>
  post('/api/auth/forgot-password',{email:email.trim().toLowerCase()});
export const resetPassword=({email,code,recoveryCode,password})=>
  post('/api/auth/reset-password',
    {email:email.trim().toLowerCase(),
     code:code?String(code).trim():'',
     recoveryCode:recoveryCode?String(recoveryCode).trim():'',
     password});
export const updateProfile=async({displayName,avatarUrl})=>{
  const r=await put('/api/auth/profile',
    {displayName:displayName.trim(),avatarUrl:avatarUrl||''});
  return r.user;
};
export const changePassword=(currentPassword,newPassword)=>
  post('/api/auth/change-password',{currentPassword,newPassword});
export const rotateRecoveryCode=async currentPassword=>{
  const r=await post('/api/auth/recovery-code',{currentPassword});
  return r.recoveryCode;
};

// ---------- branding / workspace ----------
export const getBranding=({signal}={})=>
  cached('branding',sig=>get('/api/branding',sig||signal),{signal});
export const getWorkspace=({signal}={})=>
  cached('workspace',sig=>get('/api/workspace',sig||signal),{signal});
export const saveWorkspace=async name=>{
  const r=await put('/api/admin/workspace',{name:name.trim()});
  invalidate('workspace'); invalidate('branding');
  return r.name;
};

// ---------- administration ----------
export const saveRolePermissions=async(role,permissions)=>{
  if(isDemo())return {role,permissions,demo:true};
  const r=await put(`/api/admin/roles/${encodeURIComponent(role)}`,
    {permissions});
  invalidate('admin');
  return r; // {role, permissions}
};
// Custom roles (Phase 7): create/delete persist server-side across
// restarts; built-in roles cannot be deleted and a role still
// assigned to a user is refused with role_in_use.
export const createRole=async(name,permissions)=>{
  if(isDemo())return {role:name,permissions,demo:true};
  const r=await post('/api/admin/roles',{name,permissions});
  invalidate('admin');
  return r; // {role, permissions}
};
export const deleteRole=async role=>{
  if(isDemo())return {role,deleted:true,demo:true};
  const r=await del(`/api/admin/roles/${encodeURIComponent(role)}`);
  invalidate('admin');
  return r; // {role, deleted}
};
export const retryProvisioning=async(email,provider,password)=>{
  const r=await post(
    `/api/admin/users/${encodeURIComponent(email)}/retry/${encodeURIComponent(provider)}`,
    {password});
  invalidate('admin');
  return r.result; // {provider,status,message?}
};
export const getBackups=({signal}={})=>
  get('/api/admin/backups',signal).then(r=>({
    backups:(r.backups||[]).map(b=>({file:b.file,size:b.size})),
    // r.storage is a server filesystem path — deliberately not surfaced.
  }));
export const createBackup=()=>post('/api/admin/backups');

// ---------- settings ----------
export const getHealth=({signal}={})=>
  cached('health',sig=>get('/api/health',sig||signal).then(r=>({
    status:r.status||null,
    services:Object.fromEntries(Object.entries(r.services||{})
      .map(([k,v])=>[srcLabel(k),v])),
  })),{signal,freshMs:30000});
export const getRetentionFull=({signal}={})=>
  cached('retention-full',sig=>get('/api/views/retention',sig||signal),{signal});
export const saveRetentionFull=async settings=>{
  const r=await post('/api/views/retention/settings',settings);
  invalidate('retention'); invalidate('compliance');
  return r; // {ok,alertsDays,archivesDays,pcapFreePercent,requestId}
};
export const retentionApplyStatus=id=>
  get(`/api/views/retention/apply-status?id=${encodeURIComponent(id)}`);
export const getComplianceSchedule=({signal}={})=>
  cached('compliance-schedule',
    sig=>get('/api/views/compliance/report-settings',sig||signal),{signal});
export const saveComplianceSchedule=async(autoInterval,autoScope='all')=>{
  const r=await post('/api/views/compliance/report-settings',
    {autoInterval,autoScope});
  invalidate('compliance'); invalidate('compliance-schedule');
  return r;
};

// ---------- copilot ----------
export const copilotStatus=({signal}={})=>get('/api/ai/analyst',signal);
export const copilotHistory=({signal}={})=>
  get('/api/ai/copilot/history',signal).then(r=>
    (r.messages||[]).filter(m=>m.role==='user'||m.role==='assistant'));
export const copilotClearHistory=()=>
  post('/api/ai/copilot/history/clear');
// Streaming chat with console context. onEvent receives
// {type:'delta',text} | {type:'tool',name} | {type:'error',message}
// | {type:'done'} exactly as the backend emits them.
export async function copilotChat(messages,context,onEvent){
  const r=await fetch('/api/ai/copilot/chat',{method:'POST',
    credentials:'include',headers:{'content-type':'application/json'},
    body:JSON.stringify({messages,context:context||{}})});
  if(r.status===401){ if(typeof location!=='undefined')location.hash='login';
    throw new Error('unauthenticated'); }
  if(!r.ok||!r.body)throw new Error(`Chat failed: ${r.status}`);
  const reader=r.body.getReader(),dec=new TextDecoder();let buf='';
  for(;;){ const {done,value}=await reader.read(); if(done)break;
    buf+=dec.decode(value,{stream:true}); let idx;
    while((idx=buf.indexOf('\n\n'))>=0){ const chunk=buf.slice(0,idx);
      buf=buf.slice(idx+2);
      const line=chunk.split('\n').find(l=>l.startsWith('data:'));
      if(line){ try{ onEvent(JSON.parse(line.slice(5).trim())); }catch{} } } }
}

// ---------- global search: cases (whole returned set, not first 25) --
export async function searchCases(q){
  if(isDemo()){
    const demo=await import('./demo.js');
    const r=await demo.demoData.getCases({from:0,size:100000});
    const s=q.toLowerCase();
    return r.rows.filter(c=>(c.title+' '+(c.sub||'')).toLowerCase().includes(s));
  }
  const r=await get('/api/cases');
  const s=q.toLowerCase();
  return (r.items||[])
    .filter(c=>((c.title||'')+' '+(c.classification||'')+' '+(c.notes||''))
      .toLowerCase().includes(s))
    .map(c=>({id:c.id,title:c.title,status:c.status||'Open',
      assignee:c.assignee||'Unassigned'}));
}

// ---------- overview (range-aware) ----------
export const RANGES=['15m','1h','24h','7d','30d','all'];
export const RANGE_LABELS={'15m':'last 15 minutes','1h':'last hour',
  '24h':'last 24 hours','7d':'last 7 days','30d':'last 30 days',
  'all':'all time'};
const RANGE_MS={'15m':15*60e3,'1h':3600e3,'24h':86400e3,
  '7d':7*86400e3,'30d':30*86400e3};
export function dashboardRangeQS(range,now=new Date()){
  if(range==='all'||!RANGE_MS[range])return '';
  const to=now,from=new Date(now.getTime()-RANGE_MS[range]);
  return `?from=${encodeURIComponent(from.toISOString())}&to=${encodeURIComponent(to.toISOString())}`;
}
const fmtTimePKT=t=>{const d=new Date(t);return isNaN(d)?String(t||'—'):
  d.toLocaleString('en-US',{timeZone:'Asia/Karachi',month:'short',day:'numeric',
    year:'numeric',hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});};
const fmtNum=n=>Number(n||0).toLocaleString('en-US');
const sevOf=s=>['Critical','High','Medium','Low'].includes(s)?s:'Low';
const pairs=labelPairs; // object-label guard lives in live.js

// Breakdown+timeline mapping shared by the REST load and the SSE
// stream (stream payload carries exactly these two blocks).
export function mapBreakdown(bd,tl){
  const bySev=bd?.bySeverity||{};
  const net=bd?.network||{};
  const det=bd?.wazuh||{}; // detection-engine block (API field name)
  return {
    bySeverity:bySev,
    timeline:(tl?.buckets||[]).map(b=>(b.critical||0)+(b.high||0)+(b.medium||0)+(b.low||0)),
    timelineBuckets:(tl?.buckets||[]).map(b=>({t:b.t,critical:b.critical||0,
      high:b.high||0,medium:b.medium||0,low:b.low||0})),
    mitre:pairs(det.mitre,8),
    bySource:Object.entries(bd?.bySource||{})
      .map(([k,v])=>[srcLabel(k),v||0]).filter(x=>x[1]>0)
      .sort((a,b)=>b[1]-a[1]),
    topRules:pairs(bd?.topRules,7),
    topEndpoints:pairs(bd?.topEndpoints,7),
    casesByPriority:normalizeCasesByPriority(bd?.casesByPriority),
    breakdownError:bd?.error?srcLabel(bd.error):null,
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
  };
}

export function emptyOverview(range='24h'){
  const label=RANGE_LABELS[range]||range;
  return {range,errors:{},generatedAt:null,loading:true,
    metrics:[['Total alerts','—',`Indexed alerts, ${label}`,'var(--cyan)','alerts'],
      ['Critical + High','—',`Severity count, ${label}`,'var(--red)','alerts'],
      ['Endpoints online','—','Agent check-in status','var(--green)','endpoints'],
      ['Open cases','—','Case Management, current','var(--amber)','incidents'],
      ['Critical incidents','—','Need analyst attention','var(--orange)','incidents'],
      ['Needs Review','—','AI verdicts awaiting analyst','var(--purple)','alerts']],
    feed:[],totalAlerts:0,eventsAnalyzed:null,services:{},
    ...mapBreakdown(null,null)};
}
function buildOverview(range,parts,errors){
  const {dash,bd,tl,health,needs}=parts;
  const m=dash?.metrics||{};
  const mapped=mapBreakdown(bd,tl);
  const critHigh=(mapped.bySeverity.Critical||0)+(mapped.bySeverity.High||0)
    ||m.criticalAlerts||0;
  const needsTotal=needs?(needs.total??(needs.rows||[]).length):null;
  const rawServices=health?.services||dash?.services||{};
  const services={};
  Object.entries(rawServices).forEach(([k,v])=>{services[srcLabel(k)]=v;});
  const label=RANGE_LABELS[range]||range;
  const base=emptyOverview(range);
  const allErrors={...errors};
  if(mapped.breakdownError&&!allErrors.breakdown)
    allErrors.breakdown=mapped.breakdownError;
  return {...base,errors:allErrors,generatedAt:new Date().toISOString(),
    loading:false,
    metrics:[
      ['Total alerts',dash?fmtNum(m.alerts):'—',`Indexed alerts, ${label}`,'var(--cyan)','alerts'],
      ['Critical + High',(bd||dash)?fmtNum(critHigh):'—',`Severity count, ${label}`,'var(--red)','alerts'],
      ['Endpoints online',dash?`${m.onlineEndpoints??'—'} / ${m.endpoints??'—'}`:'—','Agent check-in status','var(--green)','endpoints'],
      ['Open cases',dash?fmtNum(m.incidents):'—','Case Management, current','var(--amber)','incidents'],
      ['Critical incidents',dash?fmtNum(m.criticalIncidents):'—','Need analyst attention','var(--orange)','incidents'],
      ['Needs Review',needsTotal==null?'—':fmtNum(needsTotal),'AI verdicts awaiting analyst','var(--purple)','alerts']],
    feed:(dash?.alerts||[]).slice(0,8).map(a=>[sevOf(a.severity),labelOf(a.title)||'(untitled alert)',
      a.endpoint||a.srcIp||'—',
      fmtTimePKT(a.time).split(', ')[1]||'',srcLabel(a.source||'')]),
    // Donut center must agree with its legend even when the
    // dashboard endpoint has not landed yet (partial render).
    totalAlerts:m.alerts||Object.values(mapped.bySeverity)
      .reduce((n,v)=>n+(Number(v)||0),0),
    eventsAnalyzed:m.eventsAnalyzed||null,
    services,
    ...mapped,
  };
}
export async function getOverviewRange(range='24h',{signal,onPartial,force}={}){
  if(isDemo()){
    const demo=await import('./demo.js');
    const d=await demo.demoData.getOverview();
    return {...d,range,demo:true,errors:{},generatedAt:new Date().toISOString()};
  }
  const run=async()=>{
    const errors={}; const parts={};
    const grab=(key,path)=>get(path).then(v=>{parts[key]=v;
        if(onPartial)onPartial(buildOverview(range,parts,errors));
        return v;})
      .catch(e=>{errors[key]=friendlyError(e); parts[key]=null;
        if(onPartial)onPartial(buildOverview(range,parts,errors));
        return null;});
    const [dash,bd,tl]=await Promise.all([
      grab('dash',`/api/dashboard${dashboardRangeQS(range)}`),
      grab('bd',`/api/dashboard/breakdown?range=${encodeURIComponent(range)}`),
      grab('tl',`/api/dashboard/timeline?range=${encodeURIComponent(range)}`),
      grab('health','/api/health'),
      // Count only: full queue was 169KB for one number.
      grab('needs','/api/alerts/needs-review?count=1')]);
    if(!dash&&!bd&&!tl)
      throw new Error(errors.dash||errors.bd||'Overview data unavailable');
    const named={}; const names={dash:'dashboard',bd:'breakdown',tl:'timeline',
      health:'health',needs:'needsReview'};
    Object.entries(errors).forEach(([k,v])=>named[names[k]||k]=v);
    return buildOverview(range,parts,named);
  };
  if(force){ invalidate('overview:'+range); return run(); }
  return cached('overview:'+range,run,{signal,freshMs:45000,staleMs:300000});
}
// Warm overview data + chunk during login so first paint after
// sign-in hits cache instead of starting the waterfall then.
export function warmOverview(range='24h'){
  if(isDemo())return;
  import('../pages/Overview.jsx').catch(()=>{});
  getOverviewRange(range).catch(()=>{});
}

// SSE live stream. Returns a close() function. onSummary receives
// the mapped breakdown/timeline plus generatedAt; onState receives
// 'open' | 'error' (EventSource auto-reconnects on error).
export function openDashboardStream(range,onSummary,onState){
  if(typeof EventSource==='undefined'){ onState&&onState('error'); return ()=>{}; }
  const es=new EventSource(
    `/api/dashboard/stream?range=${encodeURIComponent(range)}`,
    {withCredentials:true});
  es.addEventListener('open',()=>onState&&onState('open'));
  es.addEventListener('error',()=>onState&&onState('error'));
  es.addEventListener('summary',ev=>{
    try{ const payload=JSON.parse(ev.data);
      onSummary({...mapBreakdown(payload.breakdown,payload.timeline),
        generatedAt:payload.generatedAt||new Date().toISOString(),
        latestBucket:payload.latestBucket||null});
    }catch{} });
  return ()=>es.close();
}
