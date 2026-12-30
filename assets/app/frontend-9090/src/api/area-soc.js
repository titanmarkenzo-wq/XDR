// Centralized AI SOC API (Phase 0: automation schedules).
// Contracts (backend server/soc/scheduler.mjs):
//   GET   /api/soc/schedules                 (schedule:read)
//   PATCH /api/soc/schedules/<key>           (schedule:manage)
//   POST  /api/soc/schedules/<key>/run       (schedule:manage) 202|409
//   GET   /api/soc/schedules/<key>/runs      (schedule:read)
// Demo mode returns labelled dummy rows; mutations are local-only.
import {isDemo} from './mock.js';

async function fetchJson(path,{method='GET',body}={}){
  const ac=new AbortController();
  const timer=setTimeout(()=>ac.abort(new Error('Request timed out')),20000);
  let r;
  try{ r=await fetch(path,{method,credentials:'include',signal:ac.signal,
    headers:{'content-type':'application/json'},
    body:body!==undefined?JSON.stringify(body):undefined}); }
  finally{ clearTimeout(timer); }
  let data=null; try{data=await r.json();}catch{}
  if(r.status===401&&typeof location!=='undefined'&&location.hash!=='#login')
    location.hash='login';
  if(!r.ok){ const err=new Error((data&&data.error)||`Request failed: ${r.status}`);
    err.status=r.status; err.data=data; throw err; }
  return data;
}

const now=Date.now();
const demoSchedules=[
  {key:'ai-log-analysis',label:'AI Log Analysis',category:'AI',mode:'registry',
   enginePhase:null,enabled:true,intervalPreset:'1h',intervalMinutes:60,
   description:'Scheduled AI analysis of recent security logs (demo data).',
   lastRunAt:null,nextRunAt:new Date(now+3600e3).toISOString(),lastStatus:null,
   retryMax:0,retryDelayMinutes:5,retentionDays:90,activeRun:null,lastError:null},
  {key:'intel-feed-sync',label:'Threat Intelligence Feed Sync',category:'Threat Intelligence',
   mode:'timer',enginePhase:null,enabled:true,intervalPreset:'12h',intervalMinutes:720,
   description:'Pull indicators from the intel platform (demo data).',
   lastRunAt:new Date(now-3600e3).toISOString(),
   nextRunAt:new Date(now+11*3600e3).toISOString(),lastStatus:'succeeded',
   retryMax:1,retryDelayMinutes:5,retentionDays:90,activeRun:null,lastError:null},
  {key:'rule-update-checks',label:'Rule Update Checks',category:'Detection Content',
   mode:'registry',enginePhase:null,enabled:true,intervalPreset:'daily',intervalMinutes:1440,
   description:'Inventory detection rules and decoders (demo data).',
   lastRunAt:new Date(now-7200e3).toISOString(),
   nextRunAt:new Date(now+22*3600e3).toISOString(),lastStatus:'succeeded',
   retryMax:0,retryDelayMinutes:5,retentionDays:90,activeRun:null,lastError:null},
];
let demoState=null;

export async function getSchedules(){
  if(isDemo()){
    demoState=demoState||demoSchedules.map(s=>({...s}));
    return {schedules:demoState,timezone:'Asia/Karachi',
      presets:['15m','30m','1h','6h','12h','daily','weekly','custom'],demo:true};
  }
  return fetchJson('/api/soc/schedules');
}
export async function updateSchedule(key,patch){
  if(isDemo()){
    demoState=(demoState||demoSchedules).map(s=>s.key===key?{...s,...patch}:s);
    return {schedule:demoState.find(s=>s.key===key)};
  }
  return fetchJson(`/api/soc/schedules/${encodeURIComponent(key)}`,
    {method:'PATCH',body:patch});
}
export async function runSchedule(key){
  if(isDemo())return {accepted:true,demo:true,
    run:{id:'demo',key,status:'queued',trigger:'manual'}};
  return fetchJson(`/api/soc/schedules/${encodeURIComponent(key)}/run`,
    {method:'POST',body:{}});
}
export async function getScheduleRuns(key,limit=25){
  if(isDemo())return {runs:[{id:'demo-1',key,trigger:'manual',status:'succeeded',
    actor:'demo',attempt:1,queuedAt:new Date(now-3600e3).toISOString(),
    startedAt:new Date(now-3600e3).toISOString(),
    finishedAt:new Date(now-3590e3).toISOString(),durationMs:10000,
    error:null,detail:{note:'demo data'}}]};
  return fetchJson(`/api/soc/schedules/${encodeURIComponent(key)}/runs?limit=${limit}`);
}

// ---- Phase 1: AI Intelligence Reports ----
//   GET    /api/soc/reports                 (report:read)
//   POST   /api/soc/reports/generate        (report:write)
//   GET    /api/soc/reports/:id             (report:read)
//   DELETE /api/soc/reports/:id             (report:write)
//   GET    /api/soc/reports/compare?a=&b=   (report:read)
//   GET    /api/soc/reports/:id/download?format=md|pdf|html
//   POST   /api/soc/reports/:id/retry-narrative (report:write)
//   PATCH  /api/soc/reports/settings        (report:write)
const demoStats=(mult)=>({totalEvents:175285*mult,totalAlerts:50185*mult,
 severity:{critical:87*mult,high:1*mult,medium:1593*mult,low:48504*mult},
 topThreats:[{key:'Network monitor event (demo)',count:30820*mult},
  {key:'DNS response NXDOMAIN (demo)',count:14197*mult},
  {key:'Remote File Copy (demo)',count:1858*mult}],
 suspiciousIps:[{key:'203.0.113.9',count:42*mult}],
 affectedEndpoints:[{key:'main-server (demo)',count:50184*mult}],
 dns:{sampled:1000,totalDnsEvents:45127,topDomains:[{key:'example.test',count:120}],
  note:'Demo sample data.'},
 malwareExploit:3*mult,authFailures:134*mult,
 distinct:{endpoints:2,rules:38,srcIps:6},hourly:[],
 groups:[{key:'network',count:45127*mult}],tactics:[{key:'Initial Access',count:1548*mult}],
 sources:[{key:'Network Monitor',count:45017*mult}],
 emerging:{newRules:[],newSrcIps:[],note:'Demo data.'},
 trend:{totalAlerts:{current:50185*mult,previous:40000,deltaPct:25.5},
  totalEvents:{current:175285*mult,previous:150000,deltaPct:16.9},
  severity:{critical:{current:87*mult,previous:60,deltaPct:45},
   high:{current:1*mult,previous:2,deltaPct:-50},
   medium:{current:1593*mult,previous:1400,deltaPct:13.8},
   low:{current:48504*mult,previous:38538,deltaPct:25.9}},
  malwareExploit:{current:3*mult,previous:1,deltaPct:200},
  authFailures:{current:134*mult,previous:100,deltaPct:34}},
 aiVerdicts:{configured:true,scanned:500,inPeriod:12,benign:0,disputed:0,lowConfidence:5},
 recommendations:[{priority:'critical',action:'Investigate critical alerts (demo).',evidence:'87 critical'}],
 meta:{severityMapping:'Critical: rule level 12+, High: 8-11, Medium: 5-7, Low: 0-4',
  generatedFrom:'Demo data — not live.'}});
const demoReport=(id,kind,mult,daysAgo)=>({id,kind,
 title:(kind==='daily'?'Daily':kind==='weekly'?'Weekly':'Custom')+' Intelligence Report (demo)',
 periodStart:new Date(now-(daysAgo+1)*86400e3).toISOString(),
 periodEnd:new Date(now-daysAgo*86400e3).toISOString(),
 generatedAt:new Date(now-daysAgo*86400e3+3600e3).toISOString(),
 status:'ready',scheduleKey:kind==='daily'?'ai-daily-summary':null,
 trigger:kind==='daily'?'scheduled':'manual',createdBy:'demo',
 narrativeStatus:'offline',narrativeModel:'soc-qwen-8b',narrativeAt:null,
 narrativeAttempts:1,narrativeNextRetryAt:new Date(now+1800e3).toISOString(),
 narrativeError:'AI narrative offline — demo data.',
 summary:{totalAlerts:50185*mult,totalEvents:175285*mult,
  severity:demoStats(mult).severity},stats:demoStats(mult),narrative:null});
let demoReports=null;
const getDemoReports=()=>{ demoReports=demoReports||
  [demoReport('demo-daily-1','daily',1,0),demoReport('demo-daily-2','daily',2,1),
   demoReport('demo-weekly-1','weekly',3,2)]; return demoReports; };

export async function getReports(kind=''){
  if(isDemo())return {reports:getDemoReports()
    .filter(r=>!kind||r.kind===kind)
    .map(({stats,narrative,...r})=>r),
    settings:{retentionDays:90,maxReports:500},
    model:{status:'offline',name:'soc-qwen-8b'},timezone:'Asia/Karachi',demo:true};
  return fetchJson('/api/soc/reports'+(kind?`?kind=${kind}`:''));
}
export async function getReport(id){
  if(isDemo())return {report:getDemoReports().find(r=>r.id===id)};
  return fetchJson(`/api/soc/reports/${encodeURIComponent(id)}`);
}
export async function generateReport(payload){
  if(isDemo()){ const r=demoReport('demo-'+Date.now(),payload.kind||'custom',1,0);
    getDemoReports().unshift(r); return {report:r,modelStatus:'offline'}; }
  return fetchJson('/api/soc/reports/generate',{method:'POST',body:payload});
}
export async function deleteReport(id){
  if(isDemo()){ demoReports=getDemoReports().filter(r=>r.id!==id);
    return {deleted:true,id}; }
  return fetchJson(`/api/soc/reports/${encodeURIComponent(id)}`,{method:'DELETE'});
}
export async function compareReports(a,b){
  if(isDemo()){ const ra=getDemoReports().find(r=>r.id===a);
    const rb=getDemoReports().find(r=>r.id===b);
    const m=get=>{const av=get(ra.stats),bv=get(rb.stats);
      return {a:av,b:bv,delta:bv-av,
        deltaPct:av===0?(bv===0?0:null):Math.round((bv-av)/av*1000)/10};};
    return {comparison:{a:{id:ra.id,title:ra.title},b:{id:rb.id,title:rb.title},
      metrics:{totalAlerts:m(s=>s.totalAlerts),totalEvents:m(s=>s.totalEvents),
        critical:m(s=>s.severity.critical),high:m(s=>s.severity.high),
        medium:m(s=>s.severity.medium),low:m(s=>s.severity.low),
        malwareExploit:m(s=>s.malwareExploit),authFailures:m(s=>s.authFailures)}}}; }
  return fetchJson(`/api/soc/reports/compare?a=${encodeURIComponent(a)}&b=${encodeURIComponent(b)}`);
}
export async function retryNarrative(id){
  if(isDemo())return {accepted:true,id};
  return fetchJson(`/api/soc/reports/${encodeURIComponent(id)}/retry-narrative`,
    {method:'POST',body:{}});
}
export async function updateReportSettings(patch){
  if(isDemo())return {settings:{retentionDays:patch.retentionDays??90,
    maxReports:patch.maxReports??500},purge:{purgedAged:0,purgedOverCap:0}};
  return fetchJson('/api/soc/reports/settings',{method:'PATCH',body:patch});
}
export async function downloadReport(id,format='md'){
  if(isDemo()){ const r=getDemoReports().find(x=>x.id===id);
    const blob=new Blob([JSON.stringify(r,null,2)],{type:'text/plain'});
    const a=document.createElement('a');a.href=URL.createObjectURL(blob);
    a.download='intelligence-report-demo.'+format;a.click();
    return {name:a.download}; }
  const r=await fetch(`/api/soc/reports/${encodeURIComponent(id)}/download?format=${format}`,
    {credentials:'include'});
  if(!r.ok)throw new Error('Download failed: '+r.status);
  const blob=await r.blob();
  const cd=r.headers.get('content-disposition')||'';
  const name=(cd.match(/filename="([^"]+)"/)||[])[1]||
    `intelligence-report.${format}`;
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);
  a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),4000);
  return {name,size:blob.size};
}

// ---- Phase 2: Rules & Decoders management ----
//   GET    /api/soc/rules/list?kind=&q=&category=&source=&status=&page=&stats=7
//   GET    /api/soc/rules/formats|stats|deploy|audit|export
//   POST   /api/soc/rules/validate|test            (rule:read)
//   POST   /api/soc/rules/items|adopt|copy|import|bulk (rule:write)
//   PATCH/DELETE /api/soc/rules/items/:id, POST :id/enable|disable
//   GET    /api/soc/rules/items/:id/versions       (rule:read)
//   POST   /api/soc/rules/items/:id/rollback       (rule:approve)
//   POST   /api/soc/rules/deploy, deploy/:id/confirm-restart (rule:approve)
// Demo mode: labelled in-memory sample content, mutations local-only.
let demoContent=null;
const demoItem=(kind,key,title,level,source,deployState,extra={})=>({
  kind,key,title,level:level??null,status:'enabled',enabled:true,
  stagedEnabled:true,groups:extra.groups||['demo'],mitre:[],
  filename:extra.filename||(source==='stock'?'stock_rules.xml':'local_rules.xml'),
  dir:source==='stock'?'ruleset/rules':'etc/rules',source,
  category:extra.category||'demo',managed:!!extra.itemId,
  itemId:extra.itemId||null,version:extra.version||null,
  deployState:deployState||'deployed',editable:source!=='stock'||!!extra.itemId,
  readOnly:source==='stock'&&!extra.itemId,
  hits:{hits:extra.hits??0,lastSeen:null}});
const getDemoContent=()=>{ if(!demoContent) demoContent={
  rule:[demoItem('rule','5716','Secure Shell authentication failure (demo)',5,'stock','deployed',{hits:4210,category:'authentication'}),
    demoItem('rule','100501','Multiple Secure Shell authentication failures (demo)',10,'custom','deployed',{hits:312,category:'authentication'}),
    demoItem('rule','100900','Demo managed rule — staged edit (demo)',7,'managed','staged',{itemId:'demo-rule-1',version:2,hits:0,category:'custom'})],
  decoder:[demoItem('decoder','sshd','sshd',null,'stock','deployed',{hits:8420,category:'decoder'}),
    demoItem('decoder','demo-dec','demo-dec',null,'managed','staged',{itemId:'demo-dec-1',version:1,hits:0,category:'custom'})],
  versions:{'demo-rule-1':[
    {version:2,xml:'<rule id="100900" level="7"><match>DEMO-MARKER-V2</match><description>Demo managed rule — staged edit (demo)</description></rule>',enabled:true,action:'Edit',actor:'demo',note:null,at:new Date(now-3600e3).toISOString()},
    {version:1,xml:'<rule id="100900" level="7"><match>DEMO-MARKER</match><description>Demo managed rule (demo)</description></rule>',enabled:true,action:'create',actor:'demo',note:null,at:new Date(now-86400e3).toISOString()}]},
  deploys:[{id:'demo-deploy-1',state:'pending-restart',items:[{kind:'rule',key:'100900',ok:true,action:'file-written'}],
    reason:null,requestedBy:'demo',restartRequired:true,detail:{},
    createdAt:new Date(now-1800e3).toISOString(),updatedAt:new Date(now-1800e3).toISOString()}],
}; return demoContent; };

export async function getContentList({kind='rule',q='',category='',source='',
    status='',page=0,pageSize=25,stats=7}={}){
  if(isDemo()){
    const all=getDemoContent()[kind].filter(r=>
      (!q||(r.key+r.title).toLowerCase().includes(q.toLowerCase()))
      &&(!category||r.category===category)&&(!source||r.source===source)
      &&(!status||(status==='enabled'?r.stagedEnabled:!r.stagedEnabled)));
    return {kind,rows:all.slice(page*pageSize,page*pageSize+pageSize),
      total:all.length,page,pageSize,pages:Math.max(1,Math.ceil(all.length/pageSize)),
      facets:{categories:[...new Set(getDemoContent()[kind].map(r=>r.category))],
        sources:['stock','custom','managed'],total:getDemoContent()[kind].length,
        stock:1,custom:1,managed:1,staged:1,pendingRestart:1},
      statsMeta:{days:stats,totalAlerts:50185,generatedAt:new Date().toISOString(),
        note:'Demo sample data — not live counts.'},demo:true};
  }
  const params=new URLSearchParams({kind,q,category,source,status,
    page:String(page),pageSize:String(pageSize),stats:String(stats)});
  return fetchJson(`/api/soc/rules/list?${params}`);
}
export async function getContentFormats(){
  if(isDemo())return {formats:[
    {format:'native',label:'Native XML (SIEM rule/decoder)',supported:true,routing:'Staged here, deployed with restart gate (demo).'},
    {format:'sigma',label:'Community Sigma',supported:'preview',routing:'Conversion preview, human review (demo).'},
    {format:'yara',label:'YARA (endpoint file rules)',supported:false,routing:'Endpoint agent only — no dashboard deploy path (demo).'},
    {format:'network-ids',label:'Network IDS signatures',supported:false,routing:'Separate IDS engine — no dashboard deploy path (demo).'}],demo:true};
  return fetchJson('/api/soc/rules/formats');
}
export const validateContent=(payload)=>isDemo()
  ? Promise.resolve({validation:{valid:!/<\/description><\/rule>/.test(payload.xml||'')
      &&!(payload.xml||'').includes('broken'),
      errors:(payload.xml||'').includes('broken')?[{field:'xml',message:'Demo validation: broken marker found'}]:[],
      warnings:[],item:null},demo:true})
  : fetchJson('/api/soc/rules/validate',{method:'POST',body:payload});
export const testContent=(payload)=>isDemo()
  ? Promise.resolve({kind:payload.kind,local:{matched:(payload.event||'').includes('DEMO'),
      indeterminate:false,conditions:[{tag:'match',label:'Demo local evaluation',status:(payload.event||'').includes('DEMO')?'pass':'fail',detail:'Demo data'}],
      fields:{},note:'Demo local evaluation.'},
    engine:{ok:true,rule:null,decoder:{name:'sshd'},fields:{},note:'Demo engine result.'},demo:true})
  : fetchJson('/api/soc/rules/test',{method:'POST',body:payload});
export const createContentItem=(payload)=>isDemo()
  ? Promise.resolve({item:{id:'demo-new-'+Date.now(),kind:payload.kind,key:'100901',
      title:'Demo created item',version:1,deployState:'staged',enabled:true},demo:true})
  : fetchJson('/api/soc/rules/items',{method:'POST',body:payload});
export const updateContentItem=(id,payload)=>isDemo()
  ? Promise.resolve({item:{id,version:3,deployState:'staged'},demo:true})
  : fetchJson(`/api/soc/rules/items/${id}`,{method:'PATCH',body:payload});
export const deleteContentItem=(id)=>isDemo()
  ? Promise.resolve({item:{id,deployState:'deleted'},needsDeploy:false,demo:true})
  : fetchJson(`/api/soc/rules/items/${id}`,{method:'DELETE'});
export const setContentEnabled=(id,enabled)=>isDemo()
  ? Promise.resolve({item:{id,enabled,deployState:'staged'},demo:true})
  : fetchJson(`/api/soc/rules/items/${id}/${enabled?'enable':'disable'}`,{method:'POST',body:{}});
export const bulkContent=(payload)=>isDemo()
  ? Promise.resolve({results:payload.ids.map(id=>({id,ok:true})),succeeded:payload.ids.length,failed:0,demo:true})
  : fetchJson('/api/soc/rules/bulk',{method:'POST',body:payload});
export const adoptContent=(payload)=>isDemo()
  ? Promise.resolve({item:{id:'demo-adopt',kind:payload.kind,key:payload.key,version:1,deployState:'staged'},demo:true})
  : fetchJson('/api/soc/rules/adopt',{method:'POST',body:payload});
export const copyContent=(payload)=>isDemo()
  ? Promise.resolve({item:{id:'demo-copy',kind:payload.kind,key:'100902',version:1,deployState:'staged'},copiedFrom:payload.key,newKey:'100902',demo:true})
  : fetchJson('/api/soc/rules/copy',{method:'POST',body:payload});
export const importContent=(payload)=>isDemo()
  ? Promise.resolve(payload.format==='yara'||payload.format==='network-ids'
      ? Promise.reject(Object.assign(new Error('Format unavailable in demo'),{data:{supported:false}}))
      : {imported:[{id:'demo-import',key:'100903'}],failed:[],demo:true})
  : fetchJson('/api/soc/rules/import',{method:'POST',body:payload});
export const getContentItem=(id)=>isDemo()
  ? Promise.resolve({item:{id,kind:'rule',key:'100900',title:'Demo managed rule',
      xml:getDemoContent().versions['demo-rule-1'][0].xml,enabled:true,version:2,
      deployState:'staged',source:'managed',category:'custom',metadata:{}},
      dependencies:{},dependents:[],loaded:null,demo:true})
  : fetchJson(`/api/soc/rules/items/${id}`);
export const getContentVersions=(id)=>isDemo()
  ? Promise.resolve({item:{key:'100900',version:2},
      versions:getDemoContent().versions[id]||getDemoContent().versions['demo-rule-1'],demo:true})
  : fetchJson(`/api/soc/rules/items/${id}/versions`);
export const rollbackContent=(id,version)=>isDemo()
  ? Promise.resolve({item:{id,version:3,deployState:'staged'},demo:true})
  : fetchJson(`/api/soc/rules/items/${id}/rollback`,{method:'POST',body:{version}});
export const getDeploys=()=>isDemo()
  ? Promise.resolve({deploys:getDemoContent().deploys,
      staged:[{id:'demo-rule-1',kind:'rule',key:'100900',title:'Demo managed rule',version:2,enabled:true,deployState:'staged'}],demo:true})
  : fetchJson('/api/soc/rules/deploy');
export const requestDeploy=(payload)=>isDemo()
  ? Promise.resolve({id:'demo-deploy-2',state:'pending-restart',items:[],restartRequired:true,
      message:'Demo deploy — files would be written; restart still required.',demo:true})
  : fetchJson('/api/soc/rules/deploy',{method:'POST',body:payload});
export const confirmDeployRestart=(id)=>isDemo()
  ? Promise.resolve({id,state:'pending-restart',checks:[],
      message:'Demo: restart not verified.',demo:true})
  : fetchJson(`/api/soc/rules/deploy/${id}/confirm-restart`,{method:'POST',body:{confirm:true}});
export async function exportContent(kind){
  if(isDemo())return {name:'demo-export.xml'};
  const r=await fetch(`/api/soc/rules/export?kind=${kind}`,{credentials:'include'});
  if(!r.ok)throw new Error('Export failed: '+r.status);
  const blob=await r.blob();
  const a=document.createElement('a');a.href=URL.createObjectURL(blob);
  a.download=`cybertitan-managed-${kind}s.xml`;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),4000);
  return {name:a.download};
}

// ---- Phase 3: Community discovery + approval ----
//   GET   /api/soc/discovery/overview|sources|items|audit (rule:read)
//   PATCH /api/soc/discovery/sources/:key, POST :key/check (schedule:manage)
//   POST  /api/soc/discovery/sources (schedule:manage, add custom source)
//   POST  /api/soc/discovery/sources/test (schedule:manage, test fetch, no ingest)
//   DELETE /api/soc/discovery/sources/:key (schedule:manage, custom only)
//   POST  /api/soc/discovery/items (rule:write, manual submission)
//   GET   /api/soc/discovery/items/:id (rule:read)
//   PATCH /api/soc/discovery/items/:id (rule:approve, edit pre-approval)
//   POST  items/:id/approve|approve-deploy|deploy|reject|rollback (rule:approve)
//   POST  items/:id/evaluate (rule:write)
// Demo mode: labelled in-memory sample queue, mutations local-only.
const demoDiscoveryItem=(id,title,format,status,score,extra={})=>({
  id,sourceKey:extra.sourceKey||'sigma-community',externalId:'demo-'+id,
  title,author:extra.author||'Demo Author',format,status,
  contentBytes:420,cveRefs:extra.cveRefs||[],
  analysis:{valid:true,errors:[],warnings:[],duplicate:!!extra.duplicate,
    similar:extra.similar||[],priority:score>=75?'critical':score>=55?'high':score>=35?'medium':'low',
    priorityScore:score,reasoning:['Demo deterministic analysis'],
    falsePositiveRisk:extra.fp||'medium',falsePositiveReasons:['Demo assessment'],
    performance:'low',performanceReasons:['Demo assessment'],
    classification:extra.classification||['execution'],
    routing:{engine:extra.engine||'sigma-convert',deployable:extra.deployable!==false,
      label:extra.routing||'Converts to a native SIEM rule; approval stages it, deploy needs the restart gate (demo).',
      conversion:format==='sigma'?{supported:true,level:10,conditions:[{type:'match',pattern:'DownloadString'}],
        xmlPreview:'<rule id="119999" level="10"><match>DownloadString</match><description>Demo</description></rule>'}:undefined},
    structure:{},cveRefs:extra.cveRefs||[]},
  narrative:null,narrativeStatus:'offline',narrativeModel:'soc-qwen-8b',
  narrativeError:'AI model offline — deterministic analysis only (demo).',
  stagedItemId:null,deployId:null,deployState:null,stagedDeployState:null,
  decisionBy:null,decisionAt:null,decisionReason:null,
  fetchedAt:new Date(now-3600e3).toISOString(),
  rawContent:extra.raw||'title: Demo rule\ndetection:\n    selection:\n        - DownloadString\n    condition: selection\nlevel: high',
  editedContent:null});
let demoDiscovery=null;
const getDemoDiscovery=()=>{ if(!demoDiscovery) demoDiscovery={
  sources:[
    {key:'sigma-community',label:'Community Sigma rules (public repository)',category:'rules',format:'sigma',enabled:true,intervalMinutes:360,lastCheckAt:new Date(now-3600e3).toISOString(),nextCheckAt:new Date(now+5*3600e3).toISOString(),lastStatus:'ok',lastError:null,failedAttempts:0,totalChecks:4,totalFound:9,health:'healthy',pendingCount:2,description:'Demo source.',url:'https://example.org/sigma-feed',custom:false},
    {key:'known-exploited-catalog',label:'Known exploited vulnerabilities catalog',category:'exploit',format:'exploit-intel',enabled:true,intervalMinutes:360,lastCheckAt:new Date(now-7200e3).toISOString(),nextCheckAt:new Date(now+4*3600e3).toISOString(),lastStatus:'ok',lastError:null,failedAttempts:0,totalChecks:4,totalFound:15,health:'healthy',pendingCount:1,description:'Demo source.',url:'https://example.org/exploited-catalog.json',custom:false},
    {key:'yara-community',label:'Community YARA rules (public repository)',category:'rules',format:'yara',enabled:false,intervalMinutes:720,lastCheckAt:null,nextCheckAt:null,lastStatus:null,lastError:null,failedAttempts:0,totalChecks:0,totalFound:0,health:'disabled',pendingCount:0,description:'Demo source (disabled).',url:'https://example.org/yara-feed',custom:false}],
  items:[
    demoDiscoveryItem('demo-disc-1','Suspicious PowerShell Download (demo)','sigma','pending',78,{duplicate:true,
      similar:[{kind:'existing',key:'100501',title:'Suspicious PowerShell download activity',source:'custom',similarity:0.92,reason:'Title/logic token similarity 0.92'}]}),
    demoDiscoveryItem('demo-disc-2','CVE-2026-1111 — Acme Widget remote code execution (demo)','exploit-intel','pending',95,
      {sourceKey:'known-exploited-catalog',cveRefs:['CVE-2026-1111'],engine:'intel-only',deployable:false,fp:'low',
       routing:'Exploit intelligence — approval marks it tracked; no rule to deploy (demo).',
       raw:'CVE: CVE-2026-1111\nVendor/Product: Acme Widget\nKnown ransomware campaign use: Known'}),
    demoDiscoveryItem('demo-disc-3','Evil loader file rule (demo)','yara','pending',52,
      {sourceKey:'yara-community',engine:'yara-endpoint',deployable:false,fp:'low',
       routing:'Endpoint file rule — no dashboard deploy path yet; approval records the decision only (demo).',
       raw:'rule Evil_Loader {\n    strings:\n        $a = "evil-loader-marker"\n    condition:\n        $a\n}'})],
}; return demoDiscovery; };

export async function getDiscoveryOverview(){
  if(isDemo()){ const d=getDemoDiscovery();
    return {counts:{pending:d.items.filter(i=>i.status==='pending').length},
      pending:d.items.filter(i=>i.status==='pending').length,
      sources:d.sources,model:{status:'offline',name:'soc-qwen-8b'},
      timezone:'Asia/Karachi',demo:true}; }
  return fetchJson('/api/soc/discovery/overview');
}
export async function updateDiscoverySource(key,patch){
  if(isDemo()){ const d=getDemoDiscovery();
    d.sources=d.sources.map(s=>s.key===key?{...s,...patch,
      label:patch.name??patch.label??s.label,
      format:patch.type?(DEMO_TYPE_FORMAT[patch.type]||s.format):s.format,
      health:patch.enabled===false?'disabled'
        :patch.enabled===true&&s.health==='disabled'?'never-checked':s.health}:s);
    return {sources:d.sources,demo:true}; }
  return fetchJson(`/api/soc/discovery/sources/${encodeURIComponent(key)}`,
    {method:'PATCH',body:patch});
}
const DEMO_TYPE_FORMAT={sigma:'sigma',yara:'yara','network-ids':'network-ids',
  exploit:'exploit-intel',vulnerability:'vulnerability'};
export async function addDiscoverySource(payload){
  if(isDemo()){ const d=getDemoDiscovery();
    if(d.sources.some(x=>x.label.toLowerCase()===payload.name.trim().toLowerCase()))
      throw new Error('A source with this name already exists (demo)');
    if(d.sources.some(x=>(x.url||'').toLowerCase()===payload.url.trim().toLowerCase()))
      throw new Error('This URL is already used by another source (demo)');
    const src={key:'custom-demo-'+Date.now(),label:payload.name.trim(),
      description:payload.description||'',url:payload.url.trim(),custom:true,
      type:payload.type,format:DEMO_TYPE_FORMAT[payload.type]||'sigma',
      category:['exploit','vulnerability'].includes(payload.type)?'exploit':'rules',
      enabled:payload.enabled!==false,intervalMinutes:payload.intervalMinutes,
      lastCheckAt:null,nextCheckAt:null,lastStatus:null,lastError:null,
      failedAttempts:0,totalChecks:0,totalFound:0,
      health:payload.enabled===false?'disabled':'never-checked',pendingCount:0};
    d.sources=[...d.sources,src];
    return {source:src,sources:d.sources,demo:true,
      message:'Demo mode: sample source shown locally only — nothing was saved or fetched.'}; }
  return fetchJson('/api/soc/discovery/sources',{method:'POST',body:payload});
}
export async function testDiscoverySource(payload){
  if(isDemo())return {ok:true,demo:true,status:200,
    finalUrl:payload.url,contentType:'text/plain (sample)',bytes:4096,
    ruleLikeCount:3,durationMs:120,
    note:'Demo mode: sample result only — no real fetch was made and nothing was ingested.'};
  return fetchJson('/api/soc/discovery/sources/test',
    {method:'POST',body:payload});
}
export async function deleteDiscoverySource(key){
  if(isDemo()){ const d=getDemoDiscovery();
    d.sources=d.sources.filter(x=>x.key!==key);
    return {deleted:key,sources:d.sources,demo:true,
      message:'Demo mode: sample source removed locally only.'}; }
  return fetchJson(`/api/soc/discovery/sources/${encodeURIComponent(key)}`,
    {method:'DELETE',body:{confirm:true}});
}
export async function checkDiscoverySource(key){
  if(isDemo())return {accepted:true,key,demo:true,
    message:'Demo check queued.'};
  return fetchJson(`/api/soc/discovery/sources/${encodeURIComponent(key)}/check`,
    {method:'POST',body:{}});
}
export async function getDiscoveryItems({status='',source='',q='',page=0,pageSize=25}={}){
  if(isDemo()){ const d=getDemoDiscovery();
    const rows=d.items.filter(i=>(!status||i.status===status)
      &&(!source||i.sourceKey===source)
      &&(!q||i.title.toLowerCase().includes(q.toLowerCase())));
    return {items:rows.slice(page*pageSize,page*pageSize+pageSize),
      total:rows.length,page,pageSize,pages:1,demo:true}; }
  const params=new URLSearchParams({status,source,q,
    page:String(page),pageSize:String(pageSize)});
  return fetchJson(`/api/soc/discovery/items?${params}`);
}
export async function getDiscoveryItem(id){
  if(isDemo()){ const d=getDemoDiscovery();
    return {item:d.items.find(i=>i.id===id),
      source:d.sources[0],
      audit:[{id:'demo-a1',actor:'system',action:'Discovered item',
        at:new Date(now-3600e3).toISOString(),result:'Successful',
        after:{priority:'high'}}],demo:true}; }
  return fetchJson(`/api/soc/discovery/items/${encodeURIComponent(id)}`);
}
export const submitDiscoveryItem=(payload)=>isDemo()
  ? Promise.resolve({item:demoDiscoveryItem('demo-disc-'+Date.now(),
      payload.title||'Manual submission (demo)',payload.format,'pending',50,
      {sourceKey:'manual',raw:payload.content}),demo:true})
  : fetchJson('/api/soc/discovery/items',{method:'POST',body:payload});
const discoveryAction=(id,action,body={})=>isDemo()
  ? Promise.resolve({item:{...getDemoDiscovery().items.find(i=>i.id===id),
      status:action==='reject'?'rejected':action==='rollback'?'rolled-back':'approved',
      decisionReason:body.reason||null,
      stagedItemId:action.startsWith('approve')?'demo-staged':null,
      stagedKey:'119999',stagedDeployState:'staged'},
      staged:action.startsWith('approve')?{id:'demo-staged',key:'119999',version:1,deployState:'staged'}:null,
      deploy:action==='approve-deploy'||action==='deploy'
        ? {id:'demo-deploy',state:'pending-restart',
           message:'Demo: files would be written; SIEM restart still required.'}:null,
      demo:true})
  : fetchJson(`/api/soc/discovery/items/${encodeURIComponent(id)}/${action}`,
      {method:'POST',body});
export const approveDiscoveryItem=(id)=>discoveryAction(id,'approve');
export const approveDeployDiscoveryItem=(id)=>discoveryAction(id,'approve-deploy',{confirm:true});
export const deployDiscoveryItem=(id)=>discoveryAction(id,'deploy',{confirm:true});
export const rejectDiscoveryItem=(id,reason)=>discoveryAction(id,'reject',{reason});
export const rollbackDiscoveryItem=(id)=>discoveryAction(id,'rollback',{confirm:true});
export const evaluateDiscoveryItem=(id)=>isDemo()
  ? Promise.resolve({item:getDemoDiscovery().items.find(i=>i.id===id),demo:true})
  : fetchJson(`/api/soc/discovery/items/${encodeURIComponent(id)}/evaluate`,
      {method:'POST',body:{}});
export const editDiscoveryItem=(id,editedContent)=>isDemo()
  ? Promise.resolve({item:{...getDemoDiscovery().items.find(i=>i.id===id),
      editedContent},demo:true})
  : fetchJson(`/api/soc/discovery/items/${encodeURIComponent(id)}`,
      {method:'PATCH',body:{editedContent}});
export async function getDiscoveryAudit(itemId=''){
  if(isDemo())return {audit:[],demo:true};
  return fetchJson('/api/soc/discovery/audit'
    +(itemId?`?itemId=${encodeURIComponent(itemId)}`:''));
}

// ---- Phase 4: Intel Platform management ----
//   GET /api/soc/intel/overview|health|describe-types|audit (intel read)
//   Events/indicators CRUD + publish/tags/import/export (intel:write)
//   Feeds + admin mutations (integration:manage)
//   POST /api/soc/intel/correlate (alert:read)
// Demo mode: labelled in-memory sample platform, mutations local-only.
const demoIntelEvent=(id,info,published,attrs)=>({id,uuid:'demo-uuid-'+id,
  info,date:'2026-12-20',published,distribution:0,
  distributionLabel:'Your organisation only',sharingGroupId:null,
  threatLevelId:2,threatLevel:'Medium',analysis:1,analysisLabel:'Ongoing',
  attributeCount:attrs.length,objectCount:0,org:'CyberTitan (demo)',
  orgc:'CyberTitan (demo)',timestamp:new Date(now-86400e3).toISOString(),
  publishTimestamp:published?new Date(now-43200e3).toISOString():null,
  locked:false,tags:[{id:1,name:'demo',colour:'#14b8a6',exportable:true,local:false}],
  attributes:attrs,objects:[],galaxies:[],relatedEvents:[]});
const demoAttr=(id,eventId,type,value)=>({id,uuid:'demo-attr-'+id,eventId,
  type,category:'Network activity',value,comment:'Demo indicator',
  toIds:true,distribution:5,distributionLabel:'Inherit event',
  sharingGroupId:null,timestamp:new Date(now-86400e3).toISOString(),
  firstSeen:null,lastSeen:null,deleted:false,objectId:null,
  objectRelation:null,tags:[],eventInfo:null});
let demoIntel=null;
const getDemoIntel=()=>{ if(!demoIntel) demoIntel={
  events:[demoIntelEvent(101,'Demo phishing campaign indicators',true,
      [demoAttr(1001,101,'ip-dst','203.0.113.44'),
       demoAttr(1002,101,'domain','demo-phish.example')]),
    demoIntelEvent(102,'Demo malware hash set',false,
      [demoAttr(1003,102,'sha256','b'.repeat(64))])],
  feeds:[{id:1,name:'Demo OSINT feed',provider:'Demo provider',
    url:'https://example.invalid/feed',enabled:true,sourceFormat:'misp',
    distribution:0,distributionLabel:'Your organisation only',
    sharingGroupId:null,tagId:null,default:true,cachingEnabled:false,
    deltaMerge:false,deleteLocalFile:false,lookupVisible:true,eventId:null,
    publish:false,overrideIds:false,inputSource:'network',headers:null,
    rules:null,fixedEvent:false,targetEvent:null,
    sync:{enabled:true,intervalMinutes:720,
      lastSyncAt:new Date(now-3600e3).toISOString(),
      nextSyncAt:new Date(now+11*3600e3).toISOString(),
      lastStatus:'fetch-requested',lastError:null,lastDetail:null,syncing:false}}],
  admin:{organisations:[{id:1,name:'CyberTitan (demo)',local:true}],
    users:[{id:1,email:'admin@demo.local',org:'CyberTitan (demo)',role:'admin',disabled:false}],
    roles:[{id:1,name:'admin',permAdmin:true,permAudit:true}],
    'sharing-groups':[],tags:[{id:1,name:'demo',colour:'#14b8a6',exportable:true}],
    taxonomies:[{id:1,namespace:'demo',description:'Demo taxonomy',enabled:true,predicateCount:4}],
    galaxies:[{id:1,name:'Demo threat actor galaxy',type:'threat-actor',clusterCount:12}],
    warninglists:[{id:1,name:'Demo warning list',type:'string',enabled:true,entryCount:100}],
    'object-templates':[{id:1,name:'file',metaCategory:'file',version:1,active:true}],
    'sync-servers':[],
    settings:[{group:'Platform',name:'Platform.org',value:'CyberTitan (demo)',type:'string',fileOnly:false,editable:true},
      {group:'Security',name:'Security.salt',value:'(set — hidden)',type:'string',fileOnly:true,editable:false}],
    activity:[{id:1,created:new Date(now-3600e3).toISOString(),action:'add',model:'Event',title:'Demo activity'}]},
}; return demoIntel; };
const intelFetch=(path,opts)=>fetchJson('/api/soc/intel'+path,opts);
export async function getIntelOverview(){
  if(isDemo()){ const d=getDemoIntel();
    return {health:{configured:true,reachable:true,version:'demo',
      serviceAccount:{email:'admin@demo.local',org:'CyberTitan (demo)',role:'admin'},
      latencyMs:12,limitations:[{area:'Demo mode',reason:'Sample data — not the live platform.'}]},
      counts:{feeds:{total:d.feeds.length,enabled:1,syncScheduled:1},
        tags:1,correlations:{total:2,matched:1}},
      distributions:[{id:0,label:'Your organisation only'},{id:1,label:'This community only'},
        {id:2,label:'Connected communities'},{id:3,label:'All communities'},{id:4,label:'Sharing group'}],
      threatLevels:[{id:1,label:'High'},{id:2,label:'Medium'},{id:3,label:'Low'},{id:4,label:'Undefined'}],
      analysisStates:[{id:0,label:'Initial'},{id:1,label:'Ongoing'},{id:2,label:'Completed'}],
      demo:true}; }
  return intelFetch('/overview');
}
export const getIntelHealth=()=>isDemo()
  ? getIntelOverview().then(r=>({health:r.health,demo:true}))
  : intelFetch('/health');
export const getIntelDescribeTypes=()=>isDemo()
  ? Promise.resolve({types:['ip-dst','ip-src','domain','url','md5','sha1','sha256','filename','email-src'],
      categories:['Network activity','Payload delivery','Payload installation','Artifacts dropped','Other'],
      categoryTypeMappings:{'Network activity':['ip-dst','ip-src','domain','url'],
        'Payload delivery':['md5','sha1','sha256','filename','email-src']},
      saneDefaults:{},demo:true})
  : intelFetch('/describe-types');
export async function getIntelEvents(q={}){
  if(isDemo()){ const d=getDemoIntel();
    const rows=d.events.filter(e=>(!q.q||e.info.toLowerCase().includes(q.q.toLowerCase()))
      &&(q.published===''||q.published===undefined||String(e.published?1:0)===String(q.published)));
    return {events:rows,page:0,pageSize:25,hasMore:false,demo:true}; }
  const params=new URLSearchParams(Object.entries(q)
    .filter(([,v])=>v!==''&&v!==undefined&&v!==null));
  return intelFetch('/events?'+params);
}
export const getIntelEvent=(id)=>isDemo()
  ? Promise.resolve({event:getDemoIntel().events.find(e=>e.id===Number(id)),demo:true})
  : intelFetch('/events/'+id);
export async function createIntelEvent(payload){
  if(isDemo()){ const d=getDemoIntel();
    const ev=demoIntelEvent(100+d.events.length+1,payload.info,false,[]);
    d.events.unshift(ev); return {event:ev,demo:true}; }
  return intelFetch('/events',{method:'POST',body:payload});
}
export async function updateIntelEvent(id,payload){
  if(isDemo()){ const d=getDemoIntel();
    const ev=d.events.find(e=>e.id===Number(id));
    if(ev)Object.assign(ev,payload.info?{info:payload.info}:{},
      payload.distribution!==undefined?{distribution:payload.distribution}:{} );
    return {event:ev,demo:true}; }
  return intelFetch('/events/'+id,{method:'PATCH',body:payload});
}
export async function deleteIntelEvent(id){
  if(isDemo()){ const d=getDemoIntel();
    d.events=d.events.filter(e=>e.id!==Number(id));
    return {deleted:Number(id),demo:true}; }
  return intelFetch('/events/'+id,{method:'DELETE'});
}
export async function setIntelEventPublished(id,published){
  if(isDemo()){ const ev=getDemoIntel().events.find(e=>e.id===Number(id));
    if(ev)ev.published=published; return {event:ev,demo:true}; }
  return intelFetch(`/events/${id}/${published?'publish':'unpublish'}`,
    {method:'POST',body:{}});
}
export async function tagIntelEvent(id,name){
  if(isDemo()){ const ev=getDemoIntel().events.find(e=>e.id===Number(id));
    if(ev&&!ev.tags.some(t=>t.name===name))
      ev.tags.push({id:Date.now()%100000,name,colour:null,exportable:true,local:false});
    return {event:ev,demo:true}; }
  return intelFetch(`/events/${id}/tags`,{method:'POST',body:{name}});
}
export async function untagIntelEvent(id,tagId){
  if(isDemo()){ const ev=getDemoIntel().events.find(e=>e.id===Number(id));
    if(ev)ev.tags=ev.tags.filter(t=>t.id!==Number(tagId));
    return {event:ev,demo:true}; }
  return intelFetch(`/events/${id}/tags/${tagId}`,{method:'DELETE'});
}
export async function addIntelAttribute(eventId,payload){
  if(isDemo()){ const ev=getDemoIntel().events.find(e=>e.id===Number(eventId));
    const a=demoAttr(Date.now()%100000,Number(eventId),payload.type,payload.value);
    if(ev){ev.attributes.push(a);ev.attributeCount=ev.attributes.length;}
    return {attribute:a,event:ev,demo:true}; }
  return intelFetch(`/events/${eventId}/attributes`,{method:'POST',body:payload});
}
export async function addIntelObject(eventId,payload){
  if(isDemo())return {object:{id:1,name:payload.name,attributes:payload.attributes},
    event:getDemoIntel().events.find(e=>e.id===Number(eventId)),demo:true};
  return intelFetch(`/events/${eventId}/objects`,{method:'POST',body:payload});
}
export async function importIntelIndicators(eventId,payload){
  if(isDemo())return {added:0,failed:0,errors:[],
    event:getDemoIntel().events.find(e=>e.id===Number(eventId)),demo:true,
    message:'Demo import is local-only; no indicators were added.'};
  return intelFetch(`/events/${eventId}/import`,{method:'POST',body:payload});
}
export async function getIntelAttributes(q={}){
  if(isDemo()){ const d=getDemoIntel();
    const all=d.events.flatMap(e=>e.attributes.map(a=>({...a,eventInfo:e.info})));
    const rows=all.filter(a=>(!q.value||a.value.includes(q.value))
      &&(!q.type||a.type===q.type));
    return {attributes:rows,page:0,pageSize:25,hasMore:false,demo:true}; }
  const params=new URLSearchParams(Object.entries(q)
    .filter(([,v])=>v!==''&&v!==undefined&&v!==null));
  return intelFetch('/attributes?'+params);
}
export const updateIntelAttribute=(id,payload)=>isDemo()
  ? Promise.resolve({attribute:{id:Number(id),...payload},demo:true})
  : intelFetch('/attributes/'+id,{method:'PATCH',body:payload});
export async function deleteIntelAttribute(id){
  if(isDemo()){ const d=getDemoIntel();
    d.events.forEach(e=>{e.attributes=e.attributes.filter(a=>a.id!==Number(id));
      e.attributeCount=e.attributes.length;});
    return {deleted:Number(id),demo:true}; }
  return intelFetch('/attributes/'+id,{method:'DELETE'});
}
export const tagIntelAttribute=(id,name)=>isDemo()
  ? Promise.resolve({attribute:{id:Number(id),tags:[{name}]},demo:true})
  : intelFetch(`/attributes/${id}/tags`,{method:'POST',body:{name}});
export const exportIntelAttributes=(q={})=>isDemo()
  ? Promise.resolve({filename:'intel-indicators.csv',format:'csv',rows:0,
      content:'value,type\n',demo:true})
  : intelFetch('/attributes/export?'+new URLSearchParams(
      Object.entries(q).filter(([,v])=>v!==''&&v!==undefined)));
export const getIntelAttributeRelated=(id)=>isDemo()
  ? Promise.resolve({attribute:{id:Number(id)},related:[],demo:true,
      note:'Demo mode.'})
  : intelFetch(`/attributes/${id}/related`);
export const deleteIntelObject=(id)=>isDemo()
  ? Promise.resolve({deleted:Number(id),demo:true})
  : intelFetch('/objects/'+id,{method:'DELETE'});
export const getIntelFeeds=()=>isDemo()
  ? Promise.resolve({feeds:getDemoIntel().feeds,demo:true})
  : intelFetch('/feeds');
export async function createIntelFeed(payload){
  if(isDemo()){ const d=getDemoIntel();
    const f={id:d.feeds.length+1,...payload,distributionLabel:'Your organisation only',
      sync:{enabled:false,intervalMinutes:720,lastStatus:null,syncing:false}};
    d.feeds.push(f); return {feed:f,feeds:d.feeds,demo:true}; }
  return intelFetch('/feeds',{method:'POST',body:payload});
}
export const updateIntelFeed=(id,payload)=>isDemo()
  ? Promise.resolve({feeds:getDemoIntel().feeds,demo:true})
  : intelFetch('/feeds/'+id,{method:'PATCH',body:payload});
export async function deleteIntelFeed(id){
  if(isDemo()){ const d=getDemoIntel();
    d.feeds=d.feeds.filter(f=>f.id!==Number(id));
    return {deleted:Number(id),feeds:d.feeds,demo:true}; }
  return intelFetch('/feeds/'+id,{method:'DELETE'});
}
export const setIntelFeedEnabled=(id,enabled)=>isDemo()
  ? Promise.resolve({feeds:getDemoIntel().feeds.map(f=>
      f.id===Number(id)?{...f,enabled}:f),demo:true})
  : intelFetch(`/feeds/${id}/${enabled?'enable':'disable'}`,
      {method:'POST',body:{}});
export const syncIntelFeed=(id)=>isDemo()
  ? Promise.resolve({result:{feedId:Number(id),status:'fetch-requested',
      detail:{note:'Demo sync is local-only.'}},
      feeds:getDemoIntel().feeds,demo:true})
  : intelFetch(`/feeds/${id}/sync`,{method:'POST',body:{}});
export const cacheIntelFeed=(id)=>isDemo()
  ? Promise.resolve({result:{status:'cache-requested'},feeds:getDemoIntel().feeds,demo:true})
  : intelFetch(`/feeds/${id}/cache`,{method:'POST',body:{}});
export const setIntelFeedSyncSchedule=(id,payload)=>isDemo()
  ? Promise.resolve({feeds:getDemoIntel().feeds.map(f=>f.id===Number(id)
      ?{...f,sync:{...f.sync,...payload}}:f),demo:true})
  : intelFetch(`/feeds/${id}/sync-schedule`,{method:'PATCH',body:payload});
export async function correlateIntel(values,opts={}){
  if(isDemo()){
    const d=getDemoIntel();
    const all=d.events.flatMap(e=>e.attributes.map(a=>({a,e})));
    return {results:values.map(v=>{ const hit=all.find(({a})=>a.value===v);
      return {value:v,kind:'ip',matched:!!hit,matches:hit?[{attribute:hit.a,
        event:hit.e,confidence:{score:85,label:'High',basis:'exact indicator value match (demo)'},
        campaignOrActor:[]}]:[]}; }),
      checkedAt:new Date().toISOString(),demo:true}; }
  return intelFetch('/correlate',{method:'POST',
    body:{values,source:opts.source||'manual',alertRef:opts.alertRef||null}});
}
export const getIntelCorrelations=()=>isDemo()
  ? Promise.resolve({correlations:[],demo:true})
  : intelFetch('/correlations');
export async function getIntelAdmin(section,q={}){
  if(isDemo()){ const rows=getDemoIntel().admin[section]||[];
    return {section,rows,total:rows.length,totalAll:rows.length,page:0,
      pageSize:25,limitations:[],demo:true}; }
  const params=new URLSearchParams(Object.entries(q)
    .filter(([,v])=>v!==''&&v!==undefined&&v!==null));
  return intelFetch(`/admin/${section}?`+params);
}
export const intelAdminAction=(section,id,action,method='POST',body={})=>isDemo()
  ? Promise.resolve({ok:true,demo:true})
  : intelFetch(`/admin/${section}${id?'/'+id:''}${action?'/'+action:''}`,
      {method,body:method==='DELETE'?undefined:body});
export const getIntelGalaxyClusters=(id)=>isDemo()
  ? Promise.resolve({clusters:[{id:1,value:'Demo actor',description:'Demo cluster'}],
      total:1,demo:true})
  : intelFetch(`/admin/galaxies/${id}/clusters`);
export const getIntelAudit=()=>isDemo()
  ? Promise.resolve({audit:[],demo:true})
  : intelFetch('/audit');

// ---- Phase 5: Automation Workflows + visual builder ----
//   GET    /api/soc/workflows                 (workflow:read)
//   POST   /api/soc/workflows                 (workflow:write)
//   GET/PUT/DELETE /api/soc/workflows/:id
//   POST   /:id/duplicate|enable|disable|execute|test
//   GET    /:id/export   POST /import   GET /catalog   POST /validate
//   GET    /executions   GET /executions/:wf/:exec  POST .../retry
//   GET/POST /approvals  POST /approvals/:id/approve|reject
//   GET /policies  PUT /policies/:id  GET /schedules PUT /schedules/:id
// Demo mode: labelled sample data, mutations local-only.
const wfBase='/api/soc/workflows';
const demoWfGraph={nodes:[
  {id:'t1',kind:'trigger',label:'Webhook',triggerType:'WEBHOOK',
   triggerStatus:'running',x:60,y:160,params:{},requiredParams:[]},
  {id:'a1',kind:'action',label:'echo_test',appName:'Automation Tools',
   appDisplay:'Automation Tools',appVersion:'1.2.0',appId:'demo',
   actionName:'repeat_back_to_me',actionDisplay:'repeat back to me',
   params:{call:'demo hello'},requiredParams:['call'],isStart:true,
   destructive:false,x:320,y:160}],
  edges:[{id:'e1',source:'t1',dest:'a1',label:'Webhook',conditions:[]}],
  variables:[{name:'greeting',value:'hello'}],start:'a1'};
let demoWfState=null;
function demoWfs(){
  if(!demoWfState)demoWfState={
    workflows:[{id:'demo-wf-1',name:'SOC-TEST-demo-workflow (demo)',
      description:'Sample workflow shown in demo mode only.',
      production:false,actionCount:1,triggerCount:1,
      triggers:[{id:'t1',type:'WEBHOOK',label:'Webhook',status:'running'}],
      destructiveActions:[],variables:['greeting'],
      editedAt:new Date(now-3600e3).toISOString(),createdAt:null,
      lastRuntime:null,
      policy:{workflowId:'demo-wf-1',enabled:true,mode:'manual',
        allowDestructive:false},
      schedule:null}],
    approvals:[],executions:[]};
  return demoWfState;
}
export const getWorkflows=()=>isDemo()
  ?Promise.resolve({workflows:demoWfs().workflows,limitations:[],demo:true})
  :fetchJson(wfBase);
export const getWorkflow=id=>isDemo()
  ?Promise.resolve({workflow:demoWfs().workflows[0],graph:demoWfGraph,
      dependencies:[],demo:true})
  :fetchJson(`${wfBase}/${encodeURIComponent(id)}`);
export const createWorkflow=payload=>isDemo()
  ?Promise.resolve({id:'demo-wf-new',name:payload.name,demo:true})
  :fetchJson(wfBase,{method:'POST',body:payload});
export const saveWorkflow=(id,payload)=>isDemo()
  ?Promise.resolve({ok:true,demo:true})
  :fetchJson(`${wfBase}/${encodeURIComponent(id)}`,{method:'PUT',body:payload});
export const deleteWorkflow=id=>isDemo()
  ?Promise.resolve({ok:true,demo:true})
  :fetchJson(`${wfBase}/${encodeURIComponent(id)}?confirm=true`,{method:'DELETE'});
export const duplicateWorkflow=(id,name)=>isDemo()
  ?Promise.resolve({id:'demo-wf-copy',name:name||'copy',demo:true})
  :fetchJson(`${wfBase}/${encodeURIComponent(id)}/duplicate`,
      {method:'POST',body:{name}});
export const exportWorkflow=id=>isDemo()
  ?Promise.resolve({filename:'demo-workflow.json',
      workflow:{name:'SOC-TEST-demo-workflow',actions:[]},demo:true})
  :fetchJson(`${wfBase}/${encodeURIComponent(id)}/export`);
export const importWorkflow=(workflow,name)=>isDemo()
  ?Promise.resolve({id:'demo-wf-import',name,demo:true})
  :fetchJson(`${wfBase}/import`,{method:'POST',body:{workflow,name}});
export const setWorkflowEnabled=(id,enabled)=>isDemo()
  ?Promise.resolve({policy:{workflowId:id,enabled},demo:true})
  :fetchJson(`${wfBase}/${encodeURIComponent(id)}/${enabled?'enable':'disable'}`,
      {method:'POST',body:{}});
export const executeWorkflow=(id,payload)=>isDemo()
  ?Promise.resolve({dryRun:payload.dryRun!==false,executed:false,demo:true,
      message:'Demo mode: nothing was executed.'})
  :fetchJson(`${wfBase}/${encodeURIComponent(id)}/execute`,
      {method:'POST',body:payload});
export const testWorkflow=(id,payload)=>isDemo()
  ?Promise.resolve({test:true,executed:false,demo:true,
      validation:{valid:true,issues:[]}})
  :fetchJson(`${wfBase}/${encodeURIComponent(id)}/test`,
      {method:'POST',body:payload});
export const getWorkflowCatalog=()=>isDemo()
  ?Promise.resolve({apps:[{appName:'Automation Tools',
      displayName:'Automation Tools',appVersion:'1.2.0',appId:'demo',
      description:'Demo catalog',categories:[],
      actions:[{name:'repeat_back_to_me',displayName:'repeat back to me',
        description:'Echo a message (demo)',destructive:false,
        parameters:[{name:'call',required:true,
          description:'The message to repeat'}]}]}],
      appCount:1,actionCount:1,demo:true})
  :fetchJson(`${wfBase}/catalog`);
export const validateWorkflowGraph=graph=>isDemo()
  ?Promise.resolve({valid:true,issues:[],demo:true})
  :fetchJson(`${wfBase}/validate`,{method:'POST',body:{graph}});
export const getWorkflowExecutions=(workflowId,limit=25)=>isDemo()
  ?Promise.resolve({executions:demoWfs().executions,demo:true})
  :fetchJson(`${wfBase}/executions?limit=${limit}`+
      (workflowId?`&workflowId=${encodeURIComponent(workflowId)}`:''));
export const getWorkflowExecution=(workflowId,executionId)=>isDemo()
  ?Promise.resolve({execution:null,demo:true})
  :fetchJson(`${wfBase}/executions/${encodeURIComponent(workflowId)}/`+
      encodeURIComponent(executionId));
export const retryWorkflowExecution=(workflowId,executionId)=>isDemo()
  ?Promise.resolve({executed:false,demo:true})
  :fetchJson(`${wfBase}/executions/${encodeURIComponent(workflowId)}/`+
      `${encodeURIComponent(executionId)}/retry`,
      {method:'POST',body:{confirm:true}});
export const getWorkflowApprovals=status=>isDemo()
  ?Promise.resolve({approvals:demoWfs().approvals,demo:true})
  :fetchJson(`${wfBase}/approvals`+(status?`?status=${status}`:''));
export const proposeWorkflowAction=payload=>isDemo()
  ?Promise.resolve({approval:{id:'demo-approval',status:'pending'},demo:true})
  :fetchJson(`${wfBase}/approvals`,{method:'POST',body:payload});
export const decideWorkflowApproval=(id,decision,reason)=>isDemo()
  ?Promise.resolve({approval:{id,status:decision},demo:true})
  :fetchJson(`${wfBase}/approvals/${id}/${decision}`,
      {method:'POST',body:{reason}});
export const getWorkflowPolicies=()=>isDemo()
  ?Promise.resolve({policies:demoWfs().workflows.map(w=>({
      ...w.policy,workflowName:w.name,production:false,
      destructiveActions:[],schedule:null})),demo:true})
  :fetchJson(`${wfBase}/policies`);
export const saveWorkflowPolicy=(id,payload)=>isDemo()
  ?Promise.resolve({policy:{workflowId:id,...payload},demo:true})
  :fetchJson(`${wfBase}/policies/${encodeURIComponent(id)}`,
      {method:'PUT',body:payload});
export const getWorkflowSchedules=()=>isDemo()
  ?Promise.resolve({schedules:[],masterEnabled:false,demo:true})
  :fetchJson(`${wfBase}/schedules`);
export const saveWorkflowSchedule=(id,payload)=>isDemo()
  ?Promise.resolve({schedule:{workflowId:id,...payload},demo:true})
  :fetchJson(`${wfBase}/schedules/${encodeURIComponent(id)}`,
      {method:'PUT',body:payload});
export const getWorkflowOverview=()=>isDemo()
  ?Promise.resolve({configured:true,reachable:true,workflowCount:1,
      productionCount:0,pendingApprovals:0,limitations:[],demo:true})
  :fetchJson(`${wfBase}/overview`);

