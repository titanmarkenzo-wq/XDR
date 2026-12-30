// ============================================================
// AREA C views API — Compliance, Network, Threat Intel,
// Vulnerabilities, Rules parity wave.
//
// Own fetch helper (credentials + 20s timeout) so this area does
// not depend on live.js internals. Every endpoint below was read
// from the backend contract on the .53 VM (server/index.mjs +
// server/views.mjs + server/adapters.mjs) and the old console
// (src/api.ts, ExpansionViews.tsx, LegacyViews.tsx).
//
// Demo mode: reads return clearly-labelled sample shapes and
// writes/downloads are refused locally — demo IDs must never hit
// live endpoints (the old demo PCAP button did exactly that).
// ============================================================
import {srcLabel} from './live.js';

// Compound backend labels (misp_pull, VirusTotal_Get_Observable)
// must not leak tool names into the UI either.
const scrubLabel=v=>srcLabel(String(v||'')
  .replace(/virustotal/gi,'File Reputation')
  .replace(/abuseipdb/gi,'Abuse Reports')
  .replace(/intelowl/gi,'File Analysis')
  .replace(/velociraptor/gi,'Endpoint Forensics')
  .replace(/suricata/gi,'Network IDS')
  .replace(/wazuh/gi,'SIEM')
  .replace(/zeek/gi,'Network Monitor')
  .replace(/shuffle/gi,'SOAR')
  .replace(/arkime/gi,'Packet Capture')
  .replace(/misp/gi,'Intel Feeds')
  .replace(/\biris\b/gi,'Case Management')
  .replace(/_/g,' '));

export const isDemoMode=()=>{
  try{return globalThis.localStorage?.getItem('xdr-demo-mode')==='1';}
  catch{return false;}};

export const fmtPKT=t=>{
  if(t==null||t==='')return '—';
  const d=typeof t==='number'?new Date(t<1e12?t*1000:t):new Date(t);
  return isNaN(d)?String(t):d.toLocaleString('en-US',{timeZone:'Asia/Karachi',
    month:'short',day:'numeric',year:'numeric',hour:'2-digit',
    minute:'2-digit',second:'2-digit',hour12:false});};
export const fmtBytes=n=>{
  if(n==null||!Number.isFinite(Number(n)))return '—';
  const v=Number(n);
  if(v<1024)return v+' B';
  if(v<1024**2)return (v/1024).toFixed(1)+' KB';
  if(v<1024**3)return (v/1024**2).toFixed(1)+' MB';
  return (v/1024**3).toFixed(2)+' GB';};

const DEMO_MSG='Demo mode: sample data only, nothing was sent to the live backend.';
const demoWrite=extra=>({demo:true,ok:true,done:true,message:DEMO_MSG,...extra});

async function fetchRaw(path,{method='GET',body,signal,timeoutMs=20000}={}){
  const ac=new AbortController();
  const timer=setTimeout(()=>ac.abort(new Error('Request timed out')),timeoutMs);
  const onAbort=()=>ac.abort(signal.reason);
  if(signal){if(signal.aborted)ac.abort(signal.reason);
    else signal.addEventListener('abort',onAbort,{once:true});}
  let r;
  try{
    r=await fetch(path,{method,credentials:'include',signal:ac.signal,
      headers:body!==undefined?{'content-type':'application/json'}:undefined,
      body:body!==undefined?JSON.stringify(body):undefined});
  }catch(e){
    if(ac.signal.aborted&&!signal?.aborted)
      throw new Error(`Request timed out — backend did not respond in ${Math.round(timeoutMs/1000)}s`);
    throw e;
  }finally{clearTimeout(timer);
    if(signal)signal.removeEventListener('abort',onAbort);}
  if(r.status===401&&!path.startsWith('/api/auth/')){
    try{if(globalThis.location&&globalThis.location.hash!=='#login')
      globalThis.location.hash='login';}catch{}
    throw new Error('Session expired — sign in again');
  }
  return r;
}
async function fetchJson(path,opts={}){
  const r=await fetchRaw(path,opts);
  let data=null; try{data=await r.json();}catch{}
  if(!r.ok){
    const detail=data&&(data.error||data.message||data.detail);
    throw new Error(typeof detail==='string'?detail
      :detail?JSON.stringify(detail).slice(0,300)
      :`Request failed: ${r.status}`);
  }
  return data;
}
const get=(path,signal)=>fetchJson(path,{signal});
const post=(path,body,timeoutMs)=>fetchJson(path,
  {method:'POST',body:body??{},timeoutMs});
const sleep=ms=>new Promise(res=>setTimeout(res,ms));

// Blob download through the authenticated API (PDF reports, PCAP).
// Never window.open with a bare URL: credentials + error handling
// stay in one place, and demo mode is refused before any request.
async function downloadBlob(path,fallbackName){
  if(isDemoMode())throw new Error(DEMO_MSG);
  const r=await fetchRaw(path,{timeoutMs:60000});
  if(!r.ok){
    let msg=`Download failed: ${r.status}`;
    try{const d=await r.json(); if(d?.error)msg=d.error;}catch{}
    throw new Error(msg);
  }
  const blob=await r.blob();
  const disp=r.headers.get('content-disposition')||'';
  const m=disp.match(/filename="?([^";]+)"?/);
  const name=m?m[1]:fallbackName;
  const url=URL.createObjectURL(blob);
  const a=document.createElement('a');
  a.href=url; a.download=name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(()=>URL.revokeObjectURL(url),4000);
  return {name,size:blob.size};
}

const range30=()=>{
  const to=new Date(),from=new Date(Date.now()-30*864e5);
  return {from:from.toISOString(),to:to.toISOString()};};

// ============================================================
// Compliance
// GET  /api/views/compliance?agent=<id>      agents[] + checks
// GET  /api/views/compliance/reports         {items:[{file,...}]}
// POST /api/views/compliance/report {scope}  {queued,requestId}
// GET  /api/views/compliance/report-status?id=
// GET  /api/views/compliance/report-file?name=  (PDF blob)
// POST /api/views/compliance/report-settings {autoInterval,autoScope}
//      autoInterval: off|daily|weekly|monthly (backend whitelist)
//      autoScope: "all" or a 3-digit agent id
// ============================================================
export async function getScaDetail(agent='',signal){
  if(isDemoMode())return {configured:true,demo:true,
    agents:[
      {id:'001',name:'demo-host-01',status:'active',os:'Demo OS',
        sca:{policy:'Demo benchmark policy',policyId:'demo',score:72,
          totalScore:100,passed:137,failed:53,invalid:2,totalChecks:192,
          scanTime:new Date().toISOString()}},
      {id:'002',name:'demo-host-02',status:'active',os:'Demo OS',
        sca:{policy:'Demo benchmark policy',policyId:'demo',score:64,
          totalScore:100,passed:120,failed:68,invalid:4,totalChecks:192,
          scanTime:new Date().toISOString()}}],
    checks:agent?{agentId:agent,policyId:'demo',
      policyName:'Demo benchmark policy',total:192,items:[],
      failedItems:[{id:'demo-1',title:'Demo failing check (sample)',
        result:'failed',description:'Sample check description.',
        rationale:'Sample rationale.',remediation:'Sample remediation.',
        references:'',reason:''}]}:null};
  return get(`/api/views/compliance?agent=${encodeURIComponent(agent)}`,signal);
}

export async function getComplianceReports(signal){
  if(isDemoMode())return {demo:true,items:[{file:'demo-report.pdf',
    scope:'all',scopeLabel:'Overall — all endpoints (demo)',kind:'manual',
    generatedAt:new Date().toISOString(),sizeBytes:123456}]};
  const r=await get('/api/views/compliance/reports',signal);
  return {items:Array.isArray(r?.items)?r.items:[]};
}

export async function generateComplianceReport(scope){
  if(isDemoMode())return demoWrite({queued:true,requestId:'demo'});
  const clean=scope==='all'||/^\d{3}$/.test(String(scope||''))?String(scope):null;
  if(!clean)throw new Error('Report scope must be all endpoints or one endpoint.');
  return post('/api/views/compliance/report',{scope:clean});
}
export const getComplianceReportStatus=id=>
  isDemoMode()?Promise.resolve({ok:true,demo:true,message:DEMO_MSG})
    :get(`/api/views/compliance/report-status?id=${encodeURIComponent(id)}`);

// Queue + poll like the old console (2.5s, up to ~3 minutes).
export async function generateComplianceReportAndWait(scope,onTick){
  const r=await generateComplianceReport(scope);
  if(r.demo)return r;
  if(!r.requestId)throw new Error(r.error||'Report request returned no id.');
  const started=Date.now();
  for(;;){
    await sleep(2500);
    const st=await getComplianceReportStatus(r.requestId);
    if(st.ok)return {...st,requestId:r.requestId};
    if(!st.pending)
      throw new Error(st.message||'Report generation failed.');
    if(onTick)onTick(st);
    if(Date.now()-started>180000)
      return {pending:true,requestId:r.requestId,
        message:'Still generating — refresh the report list in a moment.'};
  }
}
export const downloadComplianceReport=name=>
  downloadBlob(`/api/views/compliance/report-file?name=${encodeURIComponent(name)}`,
    name||'compliance-report.pdf');

export async function saveComplianceScheduleFull(autoInterval,autoScope){
  if(isDemoMode())return demoWrite();
  if(!['off','daily','weekly','monthly'].includes(autoInterval))
    throw new Error('Schedule interval must be off, daily, weekly or monthly.');
  if(!(autoScope==='all'||/^\d{3}$/.test(String(autoScope||''))))
    throw new Error('Schedule scope must be all endpoints or one endpoint.');
  return post('/api/views/compliance/report-settings',
    {autoInterval,autoScope:String(autoScope)});
}

// ============================================================
// Network
// GET /api/network?from&to&page&pageSize
//   -> {items, zeek:{events,total,hasMore},
//       suricata:{alerts,total,hasMore}, intelligence, error}
//   page/pageSize are applied per source on the backend
//   (offset = page*pageSize for each source separately).
// GET /api/events?source=Zeek&eventType=dns&page&pageSize&q
//   -> per-query DNS rows (raw dns.log fields in item.raw).
//   The old console fetched the bridge /events/dns directly from
//   the browser; the bridge now requires a token the browser must
//   not hold, so the authenticated events API is the real path.
// GET /api/views/network-sessions            summary + viewerUrl
// GET /api/views/network-sessions?list=1&range&ip&port&proto&start&length
// GET /api/views/network-sessions/pcap?node&id  (blob)
// ============================================================
const mapNetEvent=x=>({
  id:String(x.id||x.uid||x.flowId||''),
  source:scrubLabel(x.source||''),
  rawSource:x.source||'',
  eventType:String(x.eventType||'event').toLowerCase(),
  time:x.time||'', timeLabel:fmtPKT(x.time),
  srcIp:x.srcIp||'', srcPort:x.srcPort??null,
  dstIp:x.dstIp||'', dstPort:x.dstPort??null,
  protocol:String(x.protocol||'').toUpperCase(),
  service:x.service||x.appProtocol||'',
  duration:x.duration??null,
  connState:x.connState||'',
  action:x.action||'',
  severity:x.severity||'',
  signature:x.signature?scrubLabel(x.signature):'',
  category:x.category?scrubLabel(x.category):'',
  domain:x.hostname||x.dnsQuery||x.tlsSni||x.query||'',
  origBytes:x.origBytes??x.bytesToServer??null,
  respBytes:x.respBytes??x.bytesToClient??null,
});

export async function getNetworkPage({page=0,pageSize=50,signal}={}){
  if(isDemoMode()){
    const rows=Array.from({length:18},(_,i)=>mapNetEvent({
      id:'demo-net-'+i,source:i%3?'Zeek':'Suricata',
      eventType:i%3?'conn':'alert',
      time:new Date(Date.now()-i*23*60000).toISOString(),
      srcIp:'192.0.2.'+(10+i),srcPort:40000+i,
      dstIp:'198.51.100.'+(20+i),dstPort:443,
      protocol:i%3?'tcp':'udp',service:i%3?'ssl':'',
      duration:1.2+i/10,connState:i%5?'SF':'REJ',
      action:i%7?'':'blocked',severity:i%3?'':'High',
      signature:i%3?'':'Demo IDS signature (sample)'}));
    return {demo:true,rows,page,pageSize,
      monitorTotal:rows.length,idsTotal:6,hasMore:false,error:null};
  }
  const {from,to}=range30();
  const p=new URLSearchParams({from,to,page:String(page),
    pageSize:String(pageSize)});
  const r=await get(`/api/network?${p}`,signal);
  const monitor=(r.zeek?.events||[]).map(mapNetEvent);
  const ids=(r.suricata?.alerts||[]).map(mapNetEvent);
  const rows=[...ids,...monitor]
    .sort((a,b)=>Date.parse(b.time||0)-Date.parse(a.time||0));
  return {rows,page:r.page??page,pageSize:r.pageSize??pageSize,
    monitorTotal:r.zeek?.total??monitor.length,
    idsTotal:r.suricata?.total??ids.length,
    hasMore:!!(r.zeek?.hasMore||r.suricata?.hasMore),
    error:r.error||null};
}

export async function getDnsLog({page=0,pageSize=25,q='',signal}={}){
  if(isDemoMode()){
    const rows=[
      {id:'demo-dns-1',timeLabel:fmtPKT(Date.now()-30*60000),
        client:'192.0.2.10',server:'198.51.100.53',query:'example.com',
        qtype:'A',rcode:'NOERROR',answers:'93.184.216.34'},
      {id:'demo-dns-2',timeLabel:fmtPKT(Date.now()-75*60000),
        client:'192.0.2.12',server:'198.51.100.53',query:'demo.invalid',
        qtype:'A',rcode:'NXDOMAIN',answers:''}];
    return {demo:true,rows,total:rows.length,page,pageSize,hasMore:false};
  }
  const {from,to}=range30();
  const p=new URLSearchParams({from,to,source:'Zeek',eventType:'dns',
    page:String(page),pageSize:String(Math.max(25,pageSize))});
  if(q)p.set('q',q);
  const r=await get(`/api/events?${p}`,signal);
  const rows=(r.items||[]).map(x=>{
    const raw=(x.raw&&typeof x.raw==='object')?x.raw:{};
    const answers=Array.isArray(raw.answers)?raw.answers.join(', ')
      :(raw.answers||'');
    return {id:String(x.id||raw.uid||''),
      timeLabel:fmtPKT(x.time),
      client:x.srcIp||raw['id.orig_h']||'',
      server:x.dstIp||raw['id.resp_h']||'',
      query:x.domain||raw.query||'',
      qtype:raw.qtype_name||raw.qtype||'',
      rcode:raw.rcode_name||raw.rcode||'',
      answers:String(answers||'')};});
  return {rows,total:r.total??rows.length,page:r.page??page,
    pageSize:r.pageSize??pageSize,hasMore:!!r.hasMore,
    error:r.error||null,configured:r.configured};
}

export async function getSessionsSummary(signal){
  if(isDemoMode())return {demo:true,configured:true,reachable:true,
    totalSessions7d:2,sessionsLastHour:1,grandTotal:2,
    captureState:'active',captureRunning:true,storedFileCount:2,
    storedBytes:56320,firstSessionAt:Date.now()-75*60000,
    lastSessionAt:Date.now()-30*60000,viewerUrl:''};
  return get('/api/views/network-sessions',signal);
}
export async function getSessionsList(
  {range='7d',ip='',port='',proto='',start=0,length=25,signal}={}){
  if(isDemoMode()){
    const now=Date.now();
    const items=[
      {id:'demo-s1',node:'demo-node',firstPacket:now-30*60000,
        lastPacket:now-29*60000,protocol:'TCP',srcIp:'192.0.2.10',
        srcPort:44321,srcPackets:180,srcBytes:30110,dstIp:'198.51.100.7',
        dstPort:443,dstPackets:132,dstBytes:18100,totPackets:312,
        totBytes:48210,totDataBytes:42000},
      {id:'demo-s2',node:'demo-node',firstPacket:now-75*60000,
        lastPacket:now-75*60000+4000,protocol:'UDP',srcIp:'192.0.2.12',
        srcPort:51002,srcPackets:48,srcBytes:4100,dstIp:'203.0.113.44',
        dstPort:53,dstPackets:48,dstBytes:4110,totPackets:96,
        totBytes:8210,totDataBytes:7000}].filter(s=>
        (!ip||s.srcIp.includes(ip)||s.dstIp.includes(ip))&&
        (!port||String(s.srcPort)===String(port)||
          String(s.dstPort)===String(port))&&
        (!proto||s.protocol.toLowerCase()===proto));
    return {demo:true,configured:true,reachable:true,
      total:items.length,grandTotal:2,
      items:items.slice(start,start+length)};
  }
  const p=new URLSearchParams({list:'1',range,start:String(start),
    length:String(length)});
  if(ip)p.set('ip',ip);
  if(port)p.set('port',port);
  if(proto)p.set('proto',proto);
  return get(`/api/views/network-sessions?${p}`,signal);
}
export const downloadSessionPcap=(node,id)=>
  downloadBlob(`/api/views/network-sessions/pcap?node=${encodeURIComponent(node)}&id=${encodeURIComponent(id)}`,
    `session-${String(id).replace(/[^A-Za-z0-9._-]/g,'_')}.pcap`);

// Stored PCAP summary -> explicit keep/delete choice.
// POST /api/views/network-sessions/pcap-summary
//   -> {summaryId,generatedAt,expiresAt,canDelete,fileCount,totalBytes,
//       timeRange:{from,to,basis},files:[{name,sizeBytes,modifiedAt}],
//       stats,narrative,warnings[]}
// POST /api/views/network-sessions/pcap-summary/delete
//   {summaryId,confirm:true} -> {deletedCount,deletedBytes,failed[]}
// POST /api/views/network-sessions/pcap-summary/keep {summaryId}
// The browser never sends file paths: the server-issued summaryId binds the
// exact summarized manifest, so deletion cannot be redirected to other files.
const scrubPcapSummary=data=>{
  if(!data||typeof data!=='object')return data;
  const scrubRows=rows=>(Array.isArray(rows)?rows:[]).map(row=>({
    ...row,label:scrubLabel(row?.label||'')}));
  return {...data,
    narrative:data.narrative?scrubLabel(data.narrative):data.narrative,
    warnings:(Array.isArray(data.warnings)?data.warnings:[])
      .map(w=>scrubLabel(w)),
    stats:data.stats?{...data.stats,
      protocols:scrubRows(data.stats.protocols),
      topSources:scrubRows(data.stats.topSources),
      topDestinations:scrubRows(data.stats.topDestinations),
      topDestinationPorts:scrubRows(data.stats.topDestinationPorts)}:data.stats};
};
export async function pcapInventoryPreview(){
  if(isDemoMode())return {demo:true,captureState:'stopped',ranges:[
    {days:1,fileCount:0,totalBytes:0},{days:7,fileCount:2,totalBytes:56342000},
    {days:30,fileCount:2,totalBytes:56342000},
    {days:null,fileCount:2,totalBytes:56342000}]};
  return post('/api/views/network-sessions/pcap-summary/preview',{},30000);
}
export async function summarizeStoredPcap(days){
  if(isDemoMode()){
    const now=Date.now();
    return {demo:true,summaryId:'demo-pcap-summary',
      generatedAt:new Date(now).toISOString(),
      expiresAt:new Date(now+30*60000).toISOString(),canDelete:true,
      fileCount:2,totalBytes:56342000,
      timeRange:{from:new Date(now-75*60000).toISOString(),
        to:new Date(now-29*60000).toISOString(),
        basis:'sample session time range'},
      files:[
        {name:'demo-capture-01.pcap',sizeBytes:48210000,
          modifiedAt:new Date(now-29*60000).toISOString()},
        {name:'demo-capture-02.pcap',sizeBytes:8132000,
          modifiedAt:new Date(now-75*60000).toISOString()}],
      stats:{sessions:2,packets:408,bytes:56420000,dataBytes:49000000,
        captureState:'stopped',metadataSource:'sample data',
        model:{status:'sample',model:null},
        protocols:[{label:'TCP',count:1},{label:'UDP',count:1}],
        topSources:[{label:'192.0.2.10',count:1},{label:'192.0.2.12',count:1}],
        topDestinations:[{label:'198.51.100.7',count:1},
          {label:'203.0.113.44',count:1}],
        topDestinationPorts:[{label:'443',count:1},{label:'53',count:1}]},
      narrative:'Sample summary only: two stored capture files contain two recorded sessions, mostly TCP web traffic with one UDP DNS session. No live files were read.',
      warnings:['Demo mode: sample data only. Delete and keep choices do not touch live files.']};
  }
  return scrubPcapSummary(await post(
    '/api/views/network-sessions/pcap-summary',
    {days:[1,7,30].includes(days)?days:null},120000));
}
export async function deleteSummarizedPcap(summaryId){
  if(isDemoMode())return demoWrite({deletedCount:0,deletedBytes:0,failed:[],
    message:'Demo mode: sample summary only, no live files were deleted.'});
  return post('/api/views/network-sessions/pcap-summary/delete',
    {summaryId,confirm:true},120000);
}
export async function keepSummarizedPcap(summaryId){
  if(isDemoMode())return demoWrite({keptCount:2,keptBytes:56342000,
    message:'Demo mode: sample files kept; no live files were touched.'});
  return post('/api/views/network-sessions/pcap-summary/keep',
    {summaryId},30000);
}

// Packet-capture control (Automation page). Default state is OFF.
// GET  /api/views/packet-capture           (network:read)
//   -> {running,captureState,enabledState,since,fileCount,totalBytes,
//       oldestModifiedAt,newestModifiedAt,diskFreeBytes,diskTotalBytes,
//       canManage}
// POST /api/views/packet-capture/control   (network:manage, audited)
//   {action:'start'|'stop',confirm:true} -> same status shape + message
// Demo mode: labelled sample state; control is refused locally and the
// Automation toggle is disabled, so demo can never start live capture.
const scrubCapture=data=>data&&typeof data==='object'?{
  ...data,
  captureState:scrubLabel(data.captureState||'unknown'),
  serviceState:scrubLabel(data.serviceState||data.captureState||'unknown'),
  message:data.message?scrubLabel(data.message):data.message}:data;
export async function getPacketCaptureStatus(signal){
  if(isDemoMode())return {demo:true,running:false,
    captureState:'inactive',serviceState:'inactive',subState:'dead',
    enabledState:'disabled',since:null,fileCount:2,totalBytes:56342000,
    oldestModifiedAt:new Date(Date.now()-86400e3).toISOString(),
    newestModifiedAt:new Date(Date.now()-3600e3).toISOString(),
    diskFreeBytes:28*1024**3,diskTotalBytes:98*1024**3,canManage:false};
  return scrubCapture(await get('/api/views/packet-capture',signal));
}
export async function controlPacketCapture(action){
  if(action!=='start'&&action!=='stop')
    throw new Error('Action must be start or stop.');
  if(isDemoMode())return demoWrite({running:false,
    message:'Demo mode: sample state only, live packet capture was not changed.'});
  return scrubCapture(await post('/api/views/packet-capture/control',
    {action,confirm:true},180000));
}

// ============================================================
// Threat Intel
// GET  /api/views/threat-intel[?fresh=1]
//   -> {configured, ledger:{available,total,bySource,byStatus,recent[]},
//       allowlist:{builtin[],custom[]},
//       intel:{configured,eventsCount,recentIndicators[]},
//       pipeline:{paused,timers{feedPull,intelPull,expiry},ledgerUpdatedAt}}
// POST /api/views/threat-intel/action
//   {action:block|unblock|extend|pull|pause|allowlist_add|allowlist_remove,
//    ip, entry, paused} -> 202 {queued,requestId}
// GET  /api/views/threat-intel/action-status?id= -> {done,ok,message,...}
// GET  /api/threat-intelligence/search?q=
//   -> {configured,status,query,data} reputation lookup (IP/domain).
//      No abuse-report or geo fields exist unless the provider
//      attributes carry them; nothing is estimated client-side.
// POST /api/response/velociraptor/ioc-hunt
//   {iocType:ip|hash|filename|process,iocValue,os,searchPath}
// GET  /api/views/file-analysis            {configured,items,error?}
// GET  /api/views/file-analysis/job?id=    {configured,item,error?}
// POST /api/views/file-analysis/submit
//   {kind:'hash',value} | {kind:'file',fileName,contentBase64}
//   file cap: 650,000 bytes in the old console (backend body limit).
// Shared-intel indicator search: backend route is commented out
// (deferred); the panel shows real published indicators from
// /api/views/threat-intel and labels search unavailable.
// ============================================================
export async function getThreatIntelFull(fresh=false,signal){
  if(isDemoMode())return {demo:true,configured:true,
    ledger:{available:true,total:2,bySource:{demo:2},
      byStatus:{blocked:2},recent:[
        {ip:'192.0.2.10',source:'demo',status:'blocked',
          firstSeen:new Date(Date.now()-120*60000).toISOString(),
          blockedAt:new Date(Date.now()-120*60000).toISOString(),
          expiry:'',caseId:null,executionId:'',permanent:true},
        {ip:'198.51.100.7',source:'demo',status:'blocked',
          firstSeen:new Date(Date.now()-300*60000).toISOString(),
          blockedAt:new Date(Date.now()-300*60000).toISOString(),
          expiry:new Date(Date.now()+20*3600000).toISOString(),
          caseId:null,executionId:'',permanent:false}]},
    allowlist:{builtin:['127.0.0.0/8'],custom:[]},
    intel:{configured:true,eventsCount:124,recentIndicators:[
      {id:'demo-i1',eventId:'demo-e1',type:'ip-dst',value:'192.0.2.10',
        category:'demo',timestamp:new Date().toISOString(),
        eventInfo:'Demo indicator (sample)',eventDate:''}]},
    pipeline:{paused:false,
      timers:{feedPull:'demo',intelPull:'demo',expiry:'demo'},
      ledgerUpdatedAt:''}};
  const r=await get(`/api/views/threat-intel${fresh?'?fresh=1':''}`,signal);
  // Generalize any backend tool names in ledger/indicator labels.
  if(r?.ledger?.recent)r.ledger.recent=r.ledger.recent.map(x=>
    ({...x,source:scrubLabel(x.source||'')}));
  if(r?.ledger?.bySource){
    const by={};
    Object.entries(r.ledger.bySource).forEach(([k,v])=>{
      const label=scrubLabel(k); by[label]=(by[label]||0)+v;});
    r.ledger.bySource=by;
  }
  if(r?.intel?.recentIndicators)r.intel.recentIndicators=
    r.intel.recentIndicators.map(x=>({...x,
      category:scrubLabel(x.category||''),
      eventInfo:scrubLabel(x.eventInfo||'')}));
  return r;
}

export async function runIntelAction(payload,{pollMs=2000,maxPolls=90}={}){
  if(isDemoMode())return demoWrite();
  const r=await post('/api/views/threat-intel/action',payload);
  if(!r.requestId)return {...r,done:true,ok:r.ok!==false};
  for(let i=0;i<maxPolls;i++){
    await sleep(pollMs);
    const st=await get(
      `/api/views/threat-intel/action-status?id=${encodeURIComponent(r.requestId)}`);
    if(st.done)return {...st,requestId:r.requestId};
  }
  return {done:false,pending:true,requestId:r.requestId,
    message:'Action is still running in the background — refresh shortly.'};
}

export async function lookupIOC(query){
  if(isDemoMode())return {demo:true,configured:true,status:'demo',
    query,message:DEMO_MSG,data:null};
  return get(`/api/threat-intelligence/search?q=${encodeURIComponent(query)}`);
}

// Parse only fields the reputation provider actually returned.
export function parseLookup(result){
  const attrs=result?.data?.attributes||null;
  if(!attrs)return null;
  const stats=attrs.last_analysis_stats||null;
  const engines=stats?Object.values(stats)
    .reduce((n,v)=>n+(Number(v)||0),0):null;
  return {
    stats,engines,
    malicious:stats?Number(stats.malicious||0):null,
    suspicious:stats?Number(stats.suspicious||0):null,
    reputation:attrs.reputation??null,
    votes:attrs.total_votes||null,
    lastAnalysis:attrs.last_analysis_date
      ?fmtPKT(attrs.last_analysis_date*1000):'',
    country:attrs.country||'',
    asOwner:attrs.as_owner||'',
    asn:attrs.asn??null,
    network:attrs.network||'',
    registrar:attrs.registrar||'',
    creationDate:attrs.creation_date?fmtPKT(attrs.creation_date*1000):'',
    tags:Array.isArray(attrs.tags)?attrs.tags:[],
    categories:attrs.categories&&typeof attrs.categories==='object'
      ?Object.values(attrs.categories).filter(Boolean):[],
  };
}

export async function huntIOC({iocType,iocValue,os='linux',searchPath=''}){
  if(isDemoMode())return demoWrite({started:false});
  if(!['ip','hash','filename','process'].includes(iocType))
    throw new Error('Endpoint hunt supports IP, hash, filename or process indicators.');
  if(!String(iocValue||'').trim())throw new Error('Enter an indicator to hunt.');
  return post('/api/response/velociraptor/ioc-hunt',
    {iocType,iocValue:String(iocValue).trim(),os,
      ...(searchPath?{searchPath}:{})});
}

export async function getFileJobs(signal){
  if(isDemoMode())return {demo:true,configured:true,items:[
    {id:'demo-f1',name:'demo-sample.bin',md5:'',source:'demo',
      status:'finished',receivedAt:new Date(Date.now()-180*60000).toISOString(),
      finishedAt:new Date(Date.now()-175*60000).toISOString(),
      analyzers:['Demo analyzer'],analyzerCount:1,analyzerFailed:0}]};
  const r=await get('/api/views/file-analysis',signal);
  return {configured:r.configured!==false,error:r.error||null,
    items:(r.items||[]).map(j=>({...j,
      analyzers:(j.analyzers||[]).map(scrubLabel)}))};
}
export async function getFileJob(id){
  if(isDemoMode())return {demo:true,configured:true,item:{
    id,name:'demo-sample.bin',md5:'',source:'demo',status:'finished',
    receivedAt:new Date(Date.now()-180*60000).toISOString(),
    finishedAt:new Date(Date.now()-175*60000).toISOString(),
    analyzers:['Demo analyzer'],analyzerCount:1,analyzerFailed:0,
    classification:'file',sha256:'',sha1:'',mimetype:'',errors:[],
    reports:[{name:'Demo analyzer',status:'SUCCESS',error:'',
      startedAt:'',finishedAt:'',summary:'Sample report (demo).'}]}};
  const r=await get(`/api/views/file-analysis/job?id=${encodeURIComponent(id)}`);
  if(r.item){
    r.item.analyzers=(r.item.analyzers||[]).map(scrubLabel);
    r.item.reports=(r.item.reports||[]).map(x=>
      ({...x,name:scrubLabel(x.name||'')}));
  }
  return r;
}
export async function submitFileHashFull(hash){
  if(isDemoMode())return demoWrite({job:{id:'demo'}});
  const value=String(hash||'').trim();
  if(!/^[a-fA-F0-9]{32,128}$/.test(value))
    throw new Error('Enter a valid MD5, SHA1 or SHA256 hash.');
  return post('/api/views/file-analysis/submit',{kind:'hash',value});
}
export const FILE_UPLOAD_LIMIT=650000;
export async function submitFileUpload(file){
  if(isDemoMode())return demoWrite({job:{id:'demo'}});
  if(!file)throw new Error('Choose a file to analyze.');
  if(file.size>FILE_UPLOAD_LIMIT)
    throw new Error('That file is too large for dashboard submission (650 KB limit).');
  const buf=await file.arrayBuffer();
  const bytes=new Uint8Array(buf);
  let binary='';
  for(let i=0;i<bytes.length;i+=0x8000)
    binary+=String.fromCharCode(...bytes.subarray(i,i+0x8000));
  return post('/api/views/file-analysis/submit',
    {kind:'file',fileName:file.name,contentBase64:btoa(binary)});
}

// ============================================================
// Vulnerabilities — public database cross-check controls
// GET  /api/views/vuln-external
//   -> {enabled,lastSync,counts{total,kev,byAgent},findings[],status}
// POST /api/views/vuln-external/settings {enabled}
// POST /api/views/vuln-external/sync {} -> {ok,requestId}
// GET  /api/views/vuln-external/sync-status?id=
// ============================================================
export async function getVulnExternal(signal){
  if(isDemoMode())return {demo:true,enabled:true,lastSync:'',
    counts:{total:1,kev:1,byAgent:{}},
    findings:[{agentId:'001',agentName:'demo-host-01',
      package:'demo-package',version:'1.0',cve:'CVE-2026-00001',
      severity:'High',kev:true,kevDate:'',summary:'Demo external finding (sample).',
      references:[],source:'demo'}],
    status:null};
  return get('/api/views/vuln-external',signal);
}
export async function setVulnExternalEnabled(enabled){
  if(isDemoMode())return demoWrite({enabled});
  return post('/api/views/vuln-external/settings',{enabled:!!enabled});
}
export async function syncVulnExternalAndWait(onTick){
  if(isDemoMode())return demoWrite();
  const r=await post('/api/views/vuln-external/sync',{});
  if(!r.requestId)return r;
  const started=Date.now();
  for(;;){
    await sleep(4000);
    const st=await get(
      `/api/views/vuln-external/sync-status?id=${encodeURIComponent(r.requestId)}`);
    if(!st.pending)return {...st,requestId:r.requestId};
    if(onTick)onTick(st);
    if(Date.now()-started>420000)
      return {pending:true,requestId:r.requestId,
        message:'Sync is still running — refresh in a bit.'};
  }
}

// ============================================================
// Rules lab
// POST /api/wazuh/rules/import {filename,content}
//   filename must be a safe .xml/.json name; backend writes the
//   rule file with overwrite. A Detection Engine restart is a
//   separate gated step — importing here does not restart it.
// POST /api/wazuh/rules/export {query} -> provider response as-is.
// POST /api/wazuh/logtest {events:[{event,log_format,location}]}
//   up to 10 events -> {results,token}; validates matches
//   without creating production alerts.
// POST /api/response/wazuh/event {events:[string]}
//   up to 10 events; creates real alert candidates.
// Endpoint paths keep backend names; UI copy stays generalized.
// ============================================================
export async function importRulesFile(file){
  if(isDemoMode())return demoWrite();
  if(!file)throw new Error('Choose a rule file to import.');
  if(!/^[A-Za-z0-9._-]+\.(xml|json)$/i.test(file.name))
    throw new Error('Only a safe .xml or .json rule filename is allowed.');
  const content=await file.text();
  if(!content.trim())throw new Error('Rule file is empty.');
  const r=await post('/api/wazuh/rules/import',
    {filename:file.name,content});
  if(r.error)throw new Error(r.error);
  return r;
}
export async function exportRules(query=''){
  if(isDemoMode())return demoWrite();
  const r=await post('/api/wazuh/rules/export',{query});
  if(r?.error)throw new Error(r.error);
  return r;
}
export async function runLogtest(events){
  if(isDemoMode())return demoWrite({results:[]});
  const clean=(events||[]).filter(e=>e.event?.trim()).slice(0,10)
    .map(e=>({event:e.event.trim(),log_format:e.logFormat||'syslog',
      location:(e.location||'').trim()}));
  if(!clean.length)throw new Error('Add at least one log event to test.');
  if(clean.some(e=>!e.location))
    throw new Error('Each test event needs a location.');
  return post('/api/wazuh/logtest',{events:clean});
}
export async function sendTestEvents(events){
  if(isDemoMode())return demoWrite();
  const clean=(events||[]).map(e=>String(e.event??e).trim())
    .filter(Boolean).slice(0,10);
  if(!clean.length)throw new Error('Add at least one log event first.');
  const r=await post('/api/response/wazuh/event',{events:clean});
  if(r?.error)throw new Error(r.error);
  return r;
}
