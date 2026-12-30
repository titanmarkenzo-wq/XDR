// ============================================================
// DEMO (dummy data) MODE — hidden toggle, Titan 2026-10-16/11-11.
// Alt+Shift+D or 5 quick clicks on the sidebar logo. Persisted in
// localStorage 'xdr-demo-mode'. Every value here is SAMPLE data and
// the DEMO DATA badge is shown while it is active; nothing here is
// ever presented as live. Generic terms only, same as the live UI.
// ============================================================
const now=new Date();
const t=(minsAgo)=>new Date(now.getTime()-minsAgo*60000)
  .toLocaleString('en-US',{timeZone:'Asia/Karachi',month:'short',day:'numeric',year:'numeric',
    hour:'2-digit',minute:'2-digit',second:'2-digit',hour12:false});
const wave=(n,base,amp,seed)=>Array.from({length:n},(_,i)=>
  Math.max(0,Math.round(base+Math.sin(i/3.1+seed)*amp+((i*37+seed*13)%17))));

const ALERTS=[
 ['Critical','Multiple SSH authentication failures followed by success','SIEM','demo-host-01','Malicious',92,'T1110'],
 ['High','Suspicious outbound connection to rare external host','Network IDS','demo-host-02','Suspicious',78,'T1071'],
 ['High','Possible credential dumping behaviour on endpoint','SIEM','demo-host-03','Suspicious',74,'T1003'],
 ['Medium','Port scan pattern across internal subnet','Network Monitor','demo-gateway','Suspicious',63,'T1046'],
 ['Medium','Unusual DNS query volume from workstation','Network Monitor','demo-host-02',null,null,'T1071'],
 ['Low','New service installed on server','SIEM','demo-host-01',null,null,'T1543'],
 ['High','Malware signature match quarantined on endpoint','SIEM','demo-host-04','Malicious',88,'T1204'],
 ['Medium','Repeated failed logins for admin account','SIEM','demo-host-03','Suspicious',69,'T1110'],
].map((a,i)=>({sev:a[0],title:a[1],id:'demo-alert-'+(1001+i),i:'demo-alert-'+(1001+i),
  src:a[2],rule:String(100500+i),ep:a[3],time:t(12+i*47),verdict:a[4],conf:a[5],
  mitre:a[6],status:i===0?'Reviewed':'Open',eventType:'alert',
  note:a[4]?'Demo AI note (sample)':'',rawSource:a[2],
  ruleGroups:i%2?['authentication']:['network'],
  srcIp:'192.0.2.'+(10+i),dstIp:'198.51.100.'+(20+i),srcPort:String(40000+i),dstPort:'443',
  fields:{'agent.name':a[3],'agent.id':'demo-00'+i,'rule.id':String(100500+i),
    'rule.level':String(12-i),'rule.description':a[1],
    'rule.groups':i%2?'authentication':'network','rule.mitre.tactic':'Credential Access',
    'rule.mitre.technique':a[6],'rule.mitre.id':a[6],'decoder.name':'sshd',
    'data.srcip':'192.0.2.'+(10+i),'data.dstip':'198.51.100.'+(20+i),
    'data.srcport':String(40000+i),'data.dstport':'443',
    'location':'demo','manager.name':'demo-manager'},
  ev:['Demo evidence line — sample data only.','Source IP 192.0.2.10 (documentation range)'],
  gaps:['Demo mode: no live evidence is loaded.'],
  act:['Demo mode: confirm/dispute is disabled for sample data.']}));

const CASES=[
 [101,'SSH brute force against demo-host-01','Critical','Open','Titan'],
 [102,'Suspicious outbound traffic review','High','Investigating','admin'],
 [103,'Quarantined malware follow-up','High','Open','Titan'],
 [104,'Port scan from internal host','Medium','Resolved','admin'],
 [105,'DNS anomaly investigation','Medium','Open','Unassigned'],
].map((c,i)=>({id:c[0],title:c[1],sub:'Demo case (sample data)',sev:c[2],
  status:c[3],assignee:c[4],owner:c[4],created:t(60*(i+2)),
  desc:'Demo case description — sample data only.',
  meta:'Source: Case Management (demo)',notes:[],iocs:[],assets:[],
  tl:['Case created '+t(60*(i+2))+' (demo)']}));

export const demoData={
  getOverview:async()=>({
    metrics:[
      ['Total alerts','12,480','Demo data — sample only','var(--cyan)','alerts'],
      ['Critical + High','386','Last 30 days (demo)','var(--red)','alerts'],
      ['Endpoints online','4 / 5','Agent check-in status (demo)','var(--green)','endpoints'],
      ['Open cases','5','SOAR + analyst created (demo)','var(--amber)','incidents'],
      ['Critical incidents','1','Need analyst attention (demo)','var(--orange)','incidents'],
      ['Needs Review','9','AI verdicts awaiting analyst (demo)','var(--purple)','alerts']],
    feed:ALERTS.slice(0,8).map(a=>[a.sev,a.title,a.ep,a.time.split(', ')[1]||'',a.src]),
    bySeverity:{Critical:42,High:344,Medium:3120,Low:8974},totalAlerts:12480,
    eventsAnalyzed:'1.2M',
    timeline:wave(30,320,180,3),
    timelineBuckets:wave(30,320,180,3).map((v,i)=>({t:'demo-'+i,
      critical:Math.round(v*0.01),high:Math.round(v*0.05),
      medium:Math.round(v*0.28),low:Math.round(v*0.66)})),
    mitre:[['Credential Access',412],['Discovery',358],['Execution',301],
      ['Persistence',204],['Command and Control',167],['Defense Evasion',121]],
    bySource:[['SIEM',8210],['Network Monitor',2890],['Network IDS',1380]],
    topRules:[['100501',1240],['100502',860],['101002',640],['100610',410],['100700',260]],
    topEndpoints:[['demo-host-01',3210],['demo-host-02',2140],['demo-gateway',1870],['demo-host-03',990]],
    casesByPriority:{Critical:1,High:2,Medium:2,Low:0},
    endpointsStatus:{online:4,offline:1},
    alertsByHour:Array.from({length:24},(_,h)=>({hour:h,
      count:Math.round(120+Math.sin((h-6)/3.8)*260+((h*53)%90))})),
    topSourceIps:[['192.0.2.10',1240],['198.51.100.7',640],['203.0.113.44',410]],
    ruleGroups:[['authentication',2210],['network',1640],['malware',720],['fim',380]],
    decoders:[['sshd',1980],['windows-event',1240],['dns',860]],
    topUsers:[['admin',540],['svc-backup',210],['analyst',140]],
    network:{dns:48210,nxdomain:3120,tls:8940,idsFlows:22140,idsAlerts:1380,blocked:96,
      protocols:[['tcp',18240],['udp',6210],['icmp',340]],
      signatures:[['ET SCAN demo signature',420],['ET POLICY demo signature',260]],
      domains:[['example.com',1240],['demo.invalid',860]],
      talkers:[['192.0.2.10',4210],['198.51.100.7',2980]]},
    workload:[{name:'Titan',role:'admin',open:2,critical:1,total:14},
      {name:'admin',role:'analyst',open:2,critical:0,total:11}],
    unassigned:1,
    correlation:{sharedIps:[['192.0.2.10',38],['198.51.100.7',17]],
      siemAlerts:8210,networkEvents:4270},
    services:{'Detection Engine':'Healthy','Network Monitor':'Healthy',
      'Network IDS':'Healthy','Case Management':'Healthy','AI Analyst':'Healthy'}}),
  getAlerts:async({tab='all',severity='All',source='All',eventType='All',
      aiReview='All',anomalyStatus='All',q='',filters=null,page=0,
      pageSize,size,from=0}={})=>{
    const ps=pageSize||size||50;
    const pg=page||Math.floor(from/ps);
    let rows=(tab==='needs'||aiReview==='Needs review')
      ?ALERTS.filter(a=>a.verdict&&a.status!=='Reviewed')
      :tab==='anomalies'?ALERTS.filter(a=>a.sev==='High'||a.sev==='Critical')
      :ALERTS;
    if(tab==='anomalies'&&anomalyStatus==='Needs review')
      rows=rows.filter(a=>a.status!=='Reviewed');
    if(severity!=='All')rows=rows.filter(a=>a.sev===severity);
    if(source!=='All')rows=rows.filter(a=>a.src===source);
    if(eventType!=='All')rows=rows.filter(a=>a.eventType===eventType);
    if(q)rows=rows.filter(a=>(a.title+a.ep+a.id+a.rule).toLowerCase()
      .includes(q.toLowerCase()));
    if(filters){
      const inSet=(set,v)=>!set?.length||set.map(String).includes(String(v));
      rows=rows.filter(a=>{
        const f=a.fields;
        if(!inSet(filters.agents,f['agent.name']))return false;
        if(!inSet(filters.ruleIds,f['rule.id']))return false;
        if(!inSet(filters.groups,f['rule.groups']))return false;
        if(!inSet(filters.tactics,f['rule.mitre.tactic']))return false;
        if(!inSet(filters.techniques,f['rule.mitre.technique']))return false;
        if(!inSet(filters.decoders,f['decoder.name']))return false;
        if(!inSet(filters.srcIps,f['data.srcip']))return false;
        if(!inSet(filters.dstIps,f['data.dstip']))return false;
        if(!inSet(filters.srcPorts,f['data.srcport']))return false;
        if(!inSet(filters.dstPorts,f['data.dstport']))return false;
        if(filters.ruleText&&!a.title.toLowerCase()
          .includes(filters.ruleText.toLowerCase()))return false;
        for(const c of filters.custom||[]){
          const v=f[c.field]??'';
          if(c.op==='exists'&&!v)return false;
          if(c.op==='not_exists'&&v)return false;
          if(c.op==='is'&&String(v).toLowerCase()!==String(c.value).toLowerCase())return false;
          if(c.op==='is_not'&&String(v).toLowerCase()===String(c.value).toLowerCase())return false;
          if(c.op==='contains'&&!String(v).toLowerCase()
            .includes(String(c.value).toLowerCase()))return false;
        }
        return true;});
    }
    return {rows:rows.slice(pg*ps,pg*ps+ps),total:rows.length,page:pg,
      pageSize:ps,hasMore:(pg+1)*ps<rows.length,nextCursor:null,
      eventTypes:['alert'],sources:['SIEM','Network Monitor','Network IDS'],
      counts:{all:5,needsReview:3},configured:true,
      bySeverity:Object.fromEntries(['Critical','High','Medium','Low']
        .map(k=>[k,ALERTS.filter(a=>a.sev===k).length]))};},
  getAlertFacets:async()=>({
    agents:[{value:'demo-host-01',count:2},{value:'demo-host-02',count:2},
      {value:'demo-host-03',count:2},{value:'demo-gateway',count:1}],
    groups:[{value:'authentication',count:4},{value:'network',count:4}],
    tactics:[{value:'Credential Access',count:8}],
    techniques:[{value:'T1110',count:2},{value:'T1071',count:2}],
    decoders:[{value:'sshd',count:8}]}),
  fetchNeedsReviewCount:async()=>9,
  needsReviewCount:()=>9,
  getAlertVerdict:async()=>({body:{summary:'Demo AI verdict — sample data only.',
    findings:[{claim:'Demo finding (sample)'}],data_gaps:[],recommended_actions:[]}}),
  reviewAlert:async()=>({ok:true,demo:true}),
  anomalyFeedback:async()=>({ok:true,demo:true}),
  getCases:async({from=0,size=25}={})=>({rows:CASES.slice(from,from+size),
    total:CASES.length,from,size}),
  getCaseDetail:async()=>({desc:'Demo case detail — sample data only.',notes:[],
    iocs:[],assets:[],tl:['Demo timeline entry'],closeDate:null,classification:null}),
  createCase:async c=>({id:106,title:c.title,sub:'Demo case',sev:c.sev,status:'Open',
    assignee:'Titan',owner:'Titan',created:t(0),desc:c.desc||'',
    meta:'Source: Case Management (demo)',notes:[],iocs:[],assets:[],tl:['Case created (demo)']}),
  updateCaseStatus:async()=>({ok:true,demo:true}),
  addCaseNote:async()=>({ok:true,demo:true}),
  getEndpoints:async()=>{
    const eps=[['demo-host-01','192.0.2.11',true,true,4210],['demo-host-02','192.0.2.12',true,false,2980],
      ['demo-host-03','192.0.2.13',true,true,1870],['demo-host-04','192.0.2.14',true,false,1240],
      ['demo-host-05','192.0.2.15',false,false,640]]
      .map((e,i)=>({id:'demo-ep-'+i,name:e[0],ip:e[1],status:e[2]?'Online':'Offline',
        inv:e[4].toLocaleString('en-US')+' records',
        inventory:{total:e[4],packages:Math.round(e[4]*0.4),vulnerabilities:12-i,
          processes:Math.round(e[4]*0.2),ports:24,services:38,users:6,networks:3,
          hardware:14,os:9,sca:190},
        seen:t(5+i*31),online:e[2],forensics:e[3],isolated:false,invTotal:e[4]}));
    return {eps,clients:eps.filter(e=>e.forensics).map(e=>({name:e.name,
      id:'demo-client-'+e.name,os:'Demo OS 1.0',ip:e.ip,seen:e.seen})),
      total:eps.length,online:eps.filter(e=>e.online).length,
      forensics:eps.filter(e=>e.forensics).length,
      invTotal:eps.reduce((n,e)=>n+e.invTotal,0)};},
  getJobs:async()=>[
    ['#demo-1','Block indicator (demo)','192.0.2.10','SOAR','Completed',t(40)],
    ['#demo-2','Create case (demo)','demo-host-01','SOAR','Completed',t(95)],
    ['#demo-3','Endpoint hunt (demo)','demo-host-03','Analyst','Running',t(6)]],
  getConnections:async({from=0,size=50}={})=>{
    const rows=Array.from({length:18},(_,i)=>[t(i*23),'192.0.2.'+(10+i),
      '198.51.100.'+(20+i),i%3?'TCP':'UDP',(1.2+i/10).toFixed(1)+'s',
      i%5?'SF':'REJ',i%7?'Logged':'IDS alert']);
    return {rows:rows.slice(from,from+size),total:rows.length,from,size};},
  getNetworkStats:async()=>({dns:48210,nxdomain:3120,tls:8940,idsFlows:22140,
    idsAlerts:1380,blocked:96,
    talkers:[{label:'192.0.2.10',count:4210},{label:'198.51.100.7',count:2980}],
    destinations:[{label:'203.0.113.44',count:1870},{label:'198.51.100.9',count:1240}],
    protocols:[{label:'tcp',count:18240},{label:'udp',count:6210}],
    signatures:[{label:'ET SCAN demo',count:420},{label:'ET POLICY demo',count:260}],
    domains:[{label:'example.com',count:1240},{label:'demo.invalid',count:860}]}),
  getSessions:async()=>({total:2,items:[
    {id:'demo-s1',node:'demo-node',start:t(30),src:'192.0.2.10:44321',
     dst:'198.51.100.7:443',proto:'tcp',bytes:48210,packets:312},
    {id:'demo-s2',node:'demo-node',start:t(75),src:'192.0.2.12:51002',
     dst:'203.0.113.44:53',proto:'udp',bytes:8210,packets:96}]}),
  getBlocked:async()=>({rows:[
      ['192.0.2.10','Intel Feeds',t(120),'Permanent block','p-med',true],
      ['198.51.100.7','SOAR',t(300),'Blocked','p-med',true]],
    total:2,allowlist:['127.0.0.0/8'],
    pipeline:{paused:false,timers:{feedPull:'demo',intelPull:'demo',expiry:'demo'},
      ledgerUpdatedAt:'demo'},
    indicators:[{value:'192.0.2.10',type:'ip',category:'demo',eventInfo:'Demo indicator'}],
    eventsCount:124}),
  intelAction:async()=>({ok:true,demo:true}),
  analyzeIOC:async ioc=>({provider:'Threat Intelligence',status:'demo',
    message:'Demo lookup for '+ioc+' — sample data only, no live feeds queried.'}),
  getFileAnalysis:async()=>[{id:'demo-f1',name:'demo-sample.bin',status:'finished',
    analyzerCount:6,analyzerFailed:0,receivedAt:t(180)}],
  submitFileHash:async()=>({ok:true,demo:true}),
  getCompliance:async()=>({frameworks:[
      {label:'PCI DSS',controlsCovered:10,controlsActive:8,rulesTagged:12,alerts30d:1240,
       topControls:[{control:'Req 10',alerts:640},{control:'Req 11',alerts:310}]},
      {label:'GDPR',controlsCovered:8,controlsActive:6,rulesTagged:9,alerts30d:860,
       topControls:[{control:'Art. 32',alerts:420}]},
      {label:'HIPAA',controlsCovered:7,controlsActive:5,rulesTagged:8,alerts30d:640,
       topControls:[{control:'Audit controls',alerts:310}]},
      {label:'NIST 800-53',controlsCovered:14,controlsActive:11,rulesTagged:16,alerts30d:1870,
       topControls:[{control:'AU-6',alerts:720},{control:'IR-4',alerts:410}]}],
    isoNote:'',sca:{score:72,passed:137,failed:53,policy:'Demo benchmark policy',agents:2},
    bySev:{Critical:3,High:18,Medium:64,Low:121},vulnTotal:206,
    external:{lastSync:'demo',counts:{total:4,kev:1},findings:[
      {cve:'CVE-2026-00001',severity:'High',kev:true,package:'demo-package',
       version:'1.0',agentName:'demo-host-01',summary:'Demo external finding (sample)'}]},
    retention:{alertsDays:90,archivesDays:30},
    schedule:{autoInterval:'off'}}),
  getRules:async({q=''}={})=>{
    const rules=[['100501','Multiple SSH authentication failures',10],
      ['100502','SSH success after failures',12],['101002','Port scan detected',10],
      ['100610','Reverse shell pattern',13],['100700','Malware signature match',12]]
      .map(r=>({id:r[0],desc:r[1]+' (demo)',level:r[2],enabled:true,groups:'demo',mitre:''}))
      .filter(r=>!q||(r.id+r.desc).toLowerCase().includes(q.toLowerCase()));
    return {configured:true,error:null,rules,
      decoders:[{id:'demo-d1',name:'sshd',desc:'SSH daemon decoder (demo)',enabled:true},
        {id:'demo-d2',name:'dns',desc:'DNS decoder (demo)',enabled:true}]};},
  getVulnerabilities:async({agent='',severity=''}={})=>{const all=[{cve:'CVE-2026-00001',severity:'Critical',score:9.1,packageName:'demo-package',packageVersion:'1.0',agentId:'demo-001',agentName:'demo-host-01',detectedAt:t(600),title:'Demo critical vulnerability',description:'Sample data only.',published:'2026-01-01',status:'Open',cwe:'CWE-79',fixedIn:'1.1',category:'Packages',kev:true,kevDate:'2026-01-02',reference:''},{cve:'CVE-2026-00002',severity:'High',score:7.8,packageName:'demo-lib',packageVersion:'2.3',agentId:'demo-001',agentName:'demo-host-01',detectedAt:t(900),title:'Demo high vulnerability',description:'Sample data only.',published:'2026-01-03',status:'Open',cwe:'CWE-89',fixedIn:'2.4',category:'Packages',kev:false,kevDate:'',reference:''}];const items=all.filter(v=>(!agent||v.agentId===agent)&&(!severity||v.severity===severity));return {configured:true,total:206,filteredTotal:items.length,
    agentId:agent||'demo-001',
    byAgent:[{agentId:'demo-001',agentName:'demo-host-01',total:124,bySeverity:{Critical:2,High:11,Medium:40,Low:71}},
      {agentId:'demo-002',agentName:'demo-host-02',total:82,bySeverity:{Critical:1,High:7,Medium:24,Low:50}}],
    items,
    external:{lastSync:'demo',counts:{total:4,kev:1},findings:[
      {cve:'CVE-2026-00001',severity:'Critical',kev:true,package:'demo-package',
       version:'1.0',agentName:'demo-host-01',summary:'Demo external finding (sample)'}]}};},
  getAdmin:async()=>({users:[
      {id:'demo-u1',email:'admin@xdr.local',displayName:'Titan Administrator',role:'admin'},
      {id:'demo-u2',email:'analyst@example.invalid',displayName:'Demo Analyst',role:'analyst'}],
    usersError:null,
    permissions:[{key:'dashboard:read',label:'View dashboard',group:'Dashboard'},
      {key:'alert:read',label:'View alerts',group:'Alerts'},
      {key:'case:read',label:'View cases',group:'Cases'},
      {key:'user:manage',label:'Manage users',group:'Administration'}],
    roles:[{name:'admin',permissions:['dashboard:read','alert:read','case:read','user:manage']},
      {name:'analyst',permissions:['dashboard:read','alert:read','case:read']}],
    rolesError:null,
    audit:[{id:'demo-a1',user:'admin@xdr.local',role:'admin',action:'Sign in (demo)',
      target:'Console',time:t(20),result:'Success'}],
    auditError:null}),
  createUser:async({email,displayName,role})=>({demo:true,
    user:{id:'demo-'+Date.now(),email,displayName,role,isActive:true},
    providerResults:[]}),
  deleteUser:async email=>({demo:true,email,providerResults:[]}),
  getIntegrations:async()=>[
    {provider:'Detection Engine',status:'Connected',configured:true},
    {provider:'Network Monitor',status:'Connected',configured:true},
    {provider:'AI Analyst',status:'Connected',configured:true}],
  getRetention:async()=>({alertsDays:90,archivesDays:30}),
  saveRetention:async()=>({ok:true,demo:true}),
  saveComplianceSchedule:async()=>({ok:true,demo:true}),
  copilotChat:async(messages,onDelta)=>{
    onDelta('Demo mode hai — ye sample jawab hai, live telemetry query nahi hui. '
      +'Demo band karne ke liye Alt+Shift+D dabao ya logo par 5 quick clicks karo.');},
};
