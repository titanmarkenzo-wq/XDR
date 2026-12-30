import React,{useState,useEffect,useMemo,useRef,useCallback} from 'react';
import {Card,Chip,Pill,Btn,PageHead,Modal,Icon,Tabs} from '../components/ui.jsx';
import WorkflowManager from './WorkflowManager.jsx';
import {useApp} from '../App.jsx';
import * as api from '../api/mock.js';
import {debounce,invalidate} from '../api/cache.js';
import {peek,remember} from '../api/cache.js';
import * as resp from '../api/area-response.js';
import {runIntelAction} from '../api/area-views.js';

// All six action cards are wired to the real backend through
// src/api/area-response.js (contracts verified against the old
// console and server code). Targets, artifacts and playbooks come
// from the API, never hard-coded. Destructive actions need the
// approval checkbox; playbook runs default to a server-side dry run
// (provably non-executing) before any real run. In demo mode no
// action request is ever sent.
// A10 labelling: every card here is a MANUAL run (approval + dry-run
// default for response actions). The FULL-AUTO auto-response path is
// separate — it fires on its own at the severity gate and its cases
// land in Incidents, not in the manual jobs list below.
const MANUAL='Manual run: approval + dry-run default';
const ACTS=[
 {key:'block',icon:'intel',title:'Block IP',kind:MANUAL,
  desc:'Block a source IP through the blocking pipeline / ledger'},
 {key:'quarantine',icon:'compliance',title:'Isolate Endpoint',kind:MANUAL,
  desc:'Isolate (quarantine) a compromised host from the network'},
 {key:'playbook',icon:'playbooks',title:'Launch Approved Playbook',kind:MANUAL,
  desc:'Execute an automated response workflow by hand'},
 {key:'browse',icon:'rules',title:'Browse Artifacts',kind:'Manual forensics operation',
  desc:'Collect a forensic artifact from one endpoint'},
 {key:'hunt',icon:'intel',title:'Create Endpoint Hunt',kind:'Manual forensics operation',
  desc:'Query a forensic artifact across the fleet'},
 {key:'triage',icon:'playbooks',title:'Collect Triage Package',kind:'Manual forensics operation',
  desc:'Gather triage logs and system state from an endpoint'},
 {key:'query',icon:'network',title:'Run Forensics Query',kind:'Manual forensics operation',
  desc:'Run a read-only forensics query (SELECT only)'}];
const ipLike=v=>/^\d{1,3}(\.\d{1,3}){3}$/.test(String(v||'').trim());
// Backend triage component keys (adapters TRIAGE_COMPONENTS).
const TRIAGE_COMPONENTS=['Running Processes','Network Connections','Browser History',
  'Memory Dump','Event Logs','Registry Autoruns'];
const stPill=s=><Pill cls={{Completed:'p-ok',Running:'p-low',Queued:'p-med',Failed:'p-crit'}[s]||'p-mut'}>{s}</Pill>;
const label={fontWeight:600,display:'block',marginBottom:7};
const field={marginBottom:14,width:'100%'};
const REFRESH_MS={'30s':30000,'1m':60000,'5m':300000};

export default function Playbooks(){
  const {toast,demo,refresh,paused}=useApp();
  const [mainTab,setMainTab]=useState('actions');
  const [jobs,setJobs]=useState(()=>peek('page:jobs')||[]);
  const [jobsError,setJobsError]=useState('');
  const [filter,setFilter]=useState('All');
  const [q,setQ]=useState(''); const [dq,setDq]=useState('');
  const [logs,setLogs]=useState(null);
  const deb=useMemo(()=>debounce(setDq,250),[]);

  const loadJobs=useCallback(()=>{
    return api.getJobs().then(r=>{setJobs(r);remember('page:jobs',r);setJobsError('');})
      .catch(e=>setJobsError(resp.friendlyError(e)));
  },[]);
  useEffect(()=>{loadJobs();},[loadJobs,demo]);
  useEffect(()=>{
    const ms=REFRESH_MS[refresh]; if(!ms||paused)return;
    const t=setInterval(()=>{invalidate('jobs');loadJobs();},ms);
    return ()=>clearInterval(t);
  },[refresh,paused,loadJobs]);

  // ---- action modal state ----
  const [act,setAct]=useState(null);
  const [catalog,setCatalog]=useState(null);
  const [targets,setTargets]=useState([]);
  const [loadError,setLoadError]=useState('');
  const [target,setTarget]=useState('');           // forensics clientId
  const [artifact,setArtifact]=useState('');
  const [artifactSearch,setArtifactSearch]=useState('');
  const [artifactParams,setArtifactParams]=useState({});
  const [scope,setScope]=useState('specific');     // hunt: all | specific
  const [huntExpiry,setHuntExpiry]=useState('24h');
  const [huntRate,setHuntRate]=useState(20);
  const [triageType,setTriageType]=useState('quick');
  const [triageCustom,setTriageCustom]=useState([]);
  const [query,setQuery]=useState('SELECT * FROM info()');
  const [playbook,setPlaybook]=useState('');
  const [playbookSearch,setPlaybookSearch]=useState('');
  const [playbookTarget,setPlaybookTarget]=useState('');
  const [blockIp,setBlockIp]=useState('');
  const [reason,setReason]=useState('');
  const [dryRun,setDryRun]=useState(true);
  const [approved,setApproved]=useState(false);
  const [busy,setBusy]=useState(false);
  const [message,setMessage]=useState('');
  const [jobStatus,setJobStatus]=useState('');
  const [jobResults,setJobResults]=useState(null);
  const alive=useRef(true);
  useEffect(()=>{alive.current=true;return ()=>{alive.current=false;};},[]);

  const openAct=a=>{
    setAct(a); setTarget(''); setArtifact(''); setArtifactSearch('');
    setArtifactParams({}); setScope('specific'); setHuntExpiry('24h');
    setHuntRate(20); setTriageType('quick'); setTriageCustom([]);
    setQuery('SELECT * FROM info()'); setPlaybook(''); setPlaybookSearch(''); setBlockIp('');
    setPlaybookTarget(''); setReason(''); setApproved(false);
    setDryRun(['playbook','block','quarantine'].includes(a.key));
    setMessage(''); setJobStatus('');
    setJobResults(null); setLoadError('');
    if(demo){ setCatalog(null); setTargets([]);
      setMessage('Demo mode: actions are disabled and no request will be sent. Turn demo mode off to run this against live endpoints.');
      return; }
    setCatalog(null); setTargets([]);
    resp.getPlaybookCatalog().then(c=>{if(alive.current)setCatalog(c);})
      .catch(e=>{if(alive.current)setLoadError(resp.friendlyError(e));});
    resp.getResponseTargets().then(r=>{if(alive.current)setTargets(r.targets);})
      .catch(e=>{if(alive.current)setLoadError(resp.friendlyError(e));});
  };

  const artifacts=(catalog?.artifacts||[]).filter(a=>
    !artifactSearch||a.name.toLowerCase().includes(artifactSearch.toLowerCase())
    ||a.category.toLowerCase().includes(artifactSearch.toLowerCase()));
  const artifactInfo=(catalog?.artifacts||[]).find(a=>a.name===artifact);
  const playbooks=(catalog?.playbooks||[]).filter(p=>
    !playbookSearch||p.name.toLowerCase().includes(playbookSearch.toLowerCase()));
  const targetName=targets.find(t=>t.clientId===target)?.name||'';

  const afterAction=()=>{invalidate('jobs');loadJobs();};
  const poll=(clientId,flowId)=>{
    resp.pollFlow(clientId,flowId,{onStatus:s=>{if(alive.current)setJobStatus(s);}})
      .then(r=>{if(alive.current&&r.results)setJobResults(r.results);afterAction();});
  };

  const submit=async()=>{
    if(demo){setMessage('Demo mode: no request was sent.');return;}
    const needsTarget=['browse','triage','quarantine'].includes(act.key)
      ||(act.key==='hunt'&&scope==='specific');
    if(needsTarget&&!target){setMessage('Select a target endpoint with a forensics client.');return;}
    if((act.key==='browse'||act.key==='hunt')&&!artifact){
      setMessage('Select an artifact from the live catalog.');return;}
    if(act.key==='triage'&&triageType==='custom'&&!triageCustom.length){
      setMessage('Select at least one triage component.');return;}
    if(act.key==='quarantine'&&!dryRun&&!approved){
      setMessage('Tick the approval confirmation before isolating an endpoint, or keep dry run on.');return;}
    if(act.key==='block'&&!ipLike(blockIp)){
      setMessage('Enter a valid IPv4 address to block.');return;}
    if(act.key==='block'&&!dryRun&&!approved){
      setMessage('Tick the approval confirmation for a real block, or keep dry run on.');return;}
    if(act.key==='playbook'&&!playbook){setMessage('Select a playbook to run.');return;}
    if(act.key==='playbook'&&!dryRun&&!approved){
      setMessage('Tick the approval confirmation for a real run, or keep dry run on.');return;}
    if(act.key==='query'&&!query.trim()){setMessage('Enter a forensics query.');return;}
    // Client-side dry run for collection actions (old console behaviour):
    // validates the form only, sends nothing, and says so plainly.
    if(dryRun&&['browse','hunt','triage','block','quarantine'].includes(act.key)){
      setMessage(act.key==='block'
        ?'Dry run complete - '+blockIp.trim()+' was NOT blocked. Untick dry run and approve to block it for real.'
        :act.key==='quarantine'
        ?'Dry run complete - form validated, no request was sent and the endpoint was NOT isolated.'
        :'Dry run complete - form validated, no request was sent and nothing was collected.');
      return;
    }
    setBusy(true); setMessage(''); setJobStatus(''); setJobResults(null);
    try{
      if(act.key==='browse'){
        const r=await resp.collectArtifact({clientId:target,artifactName:artifact,params:artifactParams});
        if(!r.flowId)throw new Error(r.error||'no flow id returned');
        setMessage('Collection started on '+targetName+' (flow '+r.flowId+').');
        poll(target,r.flowId);
      }else if(act.key==='hunt'&&scope==='specific'){
        const r=await resp.collectArtifact({clientId:target,artifactName:artifact,params:artifactParams});
        if(!r.flowId)throw new Error(r.error||'no flow id returned');
        setMessage('Collection started on '+targetName+' (flow '+r.flowId+').');
        poll(target,r.flowId);
      }else if(act.key==='hunt'){
        const expiresInSeconds={'1h':3600,'24h':86400,'7d':604800,never:0}[huntExpiry]??0;
        const r=await resp.createHunt({artifactName:artifact,params:artifactParams,
          description:reason||undefined,osFilter:'ALL',expiresInSeconds,clientRate:huntRate});
        if(!r.huntId)throw new Error(r.error||'no hunt id returned');
        setMessage('Hunt created ('+r.huntId+') and '+(r.started?'started.':'PAUSED - it could not auto-start.'));
        try{const hs=await resp.huntStatus({huntId:r.huntId});
          setJobStatus('Hunt state: '+resp.generalize(hs.state||'unknown')
            +' - '+hs.totalClientsScheduled+' clients scheduled');}catch{}
        afterAction();
      }else if(act.key==='triage'){
        const r=await resp.collectTriage({clientId:target,triageType,components:triageCustom});
        if(!r.flowId)throw new Error(r.error||'no flow id returned');
        setMessage('Triage started on '+targetName+' (flow '+r.flowId+')'
          +(r.skipped?.length?' - skipped on this OS: '+r.skipped.join(', '):'')+'.');
        poll(target,r.flowId);
      }else if(act.key==='quarantine'){
        const r=await resp.quarantineEndpoint({clientId:target,reason});
        if(!r.flowId)throw new Error(r.error||'no flow id returned');
        setMessage('Quarantine started for '+targetName+' (flow '+r.flowId+'). '
          +'The backend does not report isolation state, so this console does not claim the host is isolated until the flow finishes.');
        toast('Quarantine started for '+targetName);
        poll(target,r.flowId);
      }else if(act.key==='block'){
        const ip=blockIp.trim();
        const r=await runIntelAction({action:'block',ip});
        if(r&&r.done&&r.ok===false)throw new Error(r.message||'block failed');
        setMessage(r?.message||('Block queued for '+ip
          +' - it appears in Threat Intelligence > Blocked & pipeline.'));
        toast('Block queued for '+ip);
        afterAction();
      }else if(act.key==='query'){
        const r=await resp.runForensicsQuery({vql:query});
        const rows=r.rows||[];
        setJobResults({'Query result':rows});
        setMessage(r.error?('Query error: '+resp.generalize(r.error))
          :(rows.length+' rows returned'+(r.truncated?' (truncated at 1000)':'')+'.'));
        afterAction();
      }else if(act.key==='playbook'){
        const name=playbooks.find(p=>p.id===playbook)?.name||playbook;
        const r=await resp.runPlaybook({playbook,target:playbookTarget,
          action:act.title,reason,dryRun,approved});
        if(r&&r.error)throw new Error(r.error);
        setMessage(dryRun
          ?'Dry run complete - "'+name+'" was NOT executed. Untick dry run and approve to run it for real.'
          :'Playbook "'+name+'" execution started and audit logged.');
        toast(dryRun?'Dry run complete - nothing executed':'Playbook execution started');
        afterAction();
      }
    }catch(e){
      setMessage('Failed: '+resp.friendlyError(e));
    }finally{ if(alive.current)setBusy(false); }
  };

  const rows=jobs.filter(j=>(filter==='All'||j[4]===filter)
    &&(!dq||j.join(' ').toLowerCase().includes(dq.toLowerCase())));
  const counts=s=>jobs.filter(j=>j[4]===s).length;
  const needsTargetField=act&&(['browse','triage','quarantine'].includes(act.key)
    ||(act.key==='hunt'&&scope==='specific'));

  return <>
    <PageHead title="Playbooks and Automation Workflows"
      sub="Manual response actions (approval + dry-run default), forensics, and automation workflow management. Auto-response runs FULL-AUTO on its own — see below."/>
    <Tabs tabs={[{key:'actions',label:'Response Actions'},
      {key:'workflows',label:'Automation Workflows'}]}
      active={mainTab} onChange={setMainTab}/>
    {mainTab==='workflows'&&<WorkflowManager/>}
    {mainTab==='actions'&&<>
    <div className="grid" style={{gridTemplateColumns:'1fr 1fr',marginBottom:16}}>
      <Card style={{padding:'14px 18px',borderColor:'rgba(248,113,113,.45)'}}>
        <div style={{fontWeight:750}}>Auto-response: FULL-AUTO</div>
        <div className="small mut" style={{lineHeight:1.6,marginTop:5}}>
          Fires on its own, no approval click: severity 10+ gate,
          allowlisted addresses never blocked, deduplication cache
          prevents repeats. Its cases appear in <b>Incidents</b> —
          not in the manual jobs list below.</div></Card>
      <Card style={{padding:'14px 18px',borderColor:'rgba(45,212,191,.45)'}}>
        <div style={{fontWeight:750}}>Manual run: approval + dry-run default</div>
        <div className="small mut" style={{lineHeight:1.6,marginTop:5}}>
          Everything on this tab is started by you. Response actions
          (Block IP, Isolate, playbook) open with dry-run ON and need
          the approval tick for a real run. Manual jobs are listed
          below and audit logged.</div></Card>
    </div>
    <div className="grid" style={{gridTemplateColumns:'repeat(3,1fr)',marginBottom:16}}>
      {ACTS.map(a=>
        <Card key={a.key} className="clickable" style={{display:'flex',gap:15,alignItems:'flex-start',padding:19}}
          onClick={()=>openAct(a)}>
          <span style={{width:44,height:44,flex:'0 0 44px',borderRadius:11,background:'var(--panel3)',
            border:'1px solid var(--border2)',display:'flex',alignItems:'center',justifyContent:'center',
            color:'var(--cyan)'}}><span style={{width:22,height:22,display:'block'}}><Icon name={a.icon}/></span></span>
          <div style={{flex:1}}><div style={{fontWeight:700,fontSize:15}}>{a.title}</div>
            <div className="small mut" style={{margin:'3px 0 7px'}}>{a.kind}</div>
            <div className="small" style={{color:'#a9b8cf'}}>{a.desc}</div></div>
        </Card>)}
    </div>
    <Card style={{padding:'16px 6px 4px'}}>
      <div style={{padding:'0 12px'}}><h3>Manual Jobs and Execution History</h3>
        <div className="hint" style={{marginTop:4}}>Manual jobs only — runs you started here.
          FULL-AUTO auto-response actions create cases in Incidents instead.</div>
        <div style={{display:'flex',gap:9,alignItems:'center',margin:'13px 0 6px',flexWrap:'wrap'}}>
          <span className="input" style={{width:380,padding:'8px 13px'}}>
            <input className="realinput" style={{flex:1,minWidth:0}}
              placeholder="Search manual jobs, actions, targets, or triggers..."
              value={q} onChange={e=>{setQ(e.target.value);deb(e.target.value);}}/></span>
          <span style={{marginLeft:'auto',display:'flex',gap:8}}>
            {[['All','All Jobs ('+jobs.length+')'],['Completed','Completed ('+counts('Completed')+')'],
              ['Running','Running ('+counts('Running')+')'],['Queued','Queued ('+counts('Queued')+')'],
              ['Failed','Failed ('+counts('Failed')+')']]
              .map(([k,l])=><Chip key={k} on={filter===k} onClick={()=>setFilter(k)}>{l}</Chip>)}
          </span></div>
        {jobsError&&<div className="small" style={{color:'var(--red)',margin:'6px 0'}}>
          Execution history could not be loaded: {jobsError}</div>}
      </div>
      <table><thead><tr><th>Job ID</th><th>Action</th><th>Target Host</th><th>Trigger Source</th>
        <th>Status</th><th>Timestamp (PKT)</th><th style={{textAlign:'right'}}>Detail</th></tr></thead>
      <tbody>{rows.length?rows.map(j=>
        <tr key={j[0]} className="rowh"><td className="mono mut">{j[0]}</td>
          <td style={{fontWeight:550}}>{j[1]}</td><td className="mono small">{j[2]}</td>
          <td className="mut">{j[3]}</td><td>{stPill(j[4])}</td><td className="mono mut small">{j[5]}</td>
          <td style={{textAlign:'right'}}><a className="small" href="#"
            onClick={e=>{e.preventDefault();setLogs(j);}}>View detail</a></td></tr>)
        :<tr><td colSpan="7" className="mut" style={{textAlign:'center',padding:24}}>No jobs match.</td></tr>}
      </tbody></table>
    </Card>
    <div className="small mut" style={{marginTop:13}}>
      Guardrails: the FULL-AUTO auto-response gate is severity 10 and above,
      allowlisted addresses are never blocked, and a deduplication cache
      prevents repeat actions for the same source IP or file hash. Manual
      actions here need approval + dry-run default and are audit logged
      with the analyst identity.</div>
    </>}

    {act&&<Modal title={act.title} sub={act.kind+' - '+act.desc} onClose={()=>setAct(null)}>
      <div style={{marginTop:16,maxHeight:'68vh',overflowY:'auto',paddingRight:4}}>
        {loadError&&<p className="small" style={{color:'var(--red)',lineHeight:1.6}}>
          Live catalog/targets could not be loaded: {loadError}</p>}
        {catalog?.error&&<p className="small mut" style={{lineHeight:1.6}}>
          Catalog note: {catalog.error}</p>}

        {act.key==='playbook'&&<>
          <label className="small mut" style={label}>Search approved playbooks (live list)</label>
          <input className="input realinput" style={field} placeholder="Search by name..."
            value={playbookSearch} onChange={e=>setPlaybookSearch(e.target.value)}/>
          {!catalog&&!demo?<p className="small mut">Loading playbooks from the SOAR engine...</p>
          :playbooks.length===0?<p className="small mut" style={{lineHeight:1.6}}>
            {demo?'Demo mode: the live playbook list is not loaded.'
              :'No playbooks returned. The SOAR engine may be unconfigured or empty - create or publish a playbook there, then reopen this dialog.'}</p>
          :<div style={{maxHeight:170,overflowY:'auto',border:'1px solid var(--border2)',
              borderRadius:8,marginBottom:14}}>
            {playbooks.map(p=>
              <button key={p.id} type="button" onClick={()=>setPlaybook(p.id)}
                style={{display:'block',width:'100%',textAlign:'left',padding:'9px 13px',
                  border:'none',cursor:'pointer',color:'inherit',
                  background:playbook===p.id?'var(--panel3)':'transparent',
                  borderBottom:'1px solid var(--border)'}}>
                <b>{p.name}</b>
                <span className="small mut" style={{display:'block'}}>
                  {p.enabled?'Enabled':'Disabled'}</span>
              </button>)}
          </div>}
          <label className="small mut" style={label}>Target (host, IP, or indicator the playbook acts on)</label>
          <input className="input realinput" style={field} list="pb-targets"
            placeholder="e.g. endpoint hostname or source IP"
            value={playbookTarget} onChange={e=>setPlaybookTarget(e.target.value)}/>
          <datalist id="pb-targets">
            {targets.map(t=><option key={t.id} value={t.name}>{t.ip}</option>)}
          </datalist>
          <p className="small mut" style={{lineHeight:1.6,marginBottom:14}}>
            Guardrails still apply inside the playbook: allowlisted addresses are
            never blocked and repeat actions for the same source IP or file hash
            are deduplicated. Dry run is on by default and executes nothing.</p>
        </>}

        {act.key==='block'&&<>
          <label className="small mut" style={label}>IP address to block</label>
          <input className="input realinput mono" style={field}
            placeholder="e.g. 203.0.113.10" value={blockIp}
            onChange={e=>setBlockIp(e.target.value)}/>
          <p className="small mut" style={{lineHeight:1.6,marginBottom:14}}>
            Manual block through the same blocking pipeline as Threat
            Intelligence. Allowlisted addresses are never blocked.
            Dry run is on by default and blocks nothing.</p>
        </>}

        {act.key==='hunt'&&<>
          <label className="small mut" style={label}>Target scope</label>
          <div style={{display:'flex',gap:18,marginBottom:14}}>
            {[['all','All connected endpoints'],['specific','Specific endpoint']].map(([v,l])=>
              <label key={v} className="small" style={{display:'flex',gap:7,alignItems:'center',cursor:'pointer'}}>
                <input type="radio" name="hunt-scope" checked={scope===v}
                  onChange={()=>setScope(v)}/>{l}</label>)}
          </div>
        </>}

        {needsTargetField&&<>
          <label className="small mut" style={label}>Target endpoint (live fleet)</label>
          <select className="input realinput" style={field} value={target}
            onChange={e=>setTarget(e.target.value)}>
            <option value="">Select endpoint...</option>
            {targets.map(t=>
              <option key={t.id} value={t.clientId||''} disabled={!t.clientId}>
                {t.name} - {t.status}{t.clientId?'':' (no forensics client)'}
              </option>)}
          </select>
          {!targets.length&&!demo&&<p className="small mut" style={{marginTop:-8,marginBottom:14}}>
            No endpoints returned yet, or the fleet list is still loading.</p>}
        </>}

        {(act.key==='browse'||act.key==='hunt')&&<>
          <label className="small mut" style={label}>Artifact (live catalog)</label>
          <input className="input realinput" style={{...field,marginBottom:8}}
            placeholder="Search artifacts by name or category..."
            value={artifactSearch}
            onChange={e=>{setArtifactSearch(e.target.value);setArtifact('');}}/>
          {!catalog&&!demo?<p className="small mut">Loading artifact catalog...</p>
          :<div style={{maxHeight:180,overflowY:'auto',border:'1px solid var(--border2)',
              borderRadius:8,marginBottom:14}}>
            {artifacts.slice(0,200).map(a=>
              <button key={a.name} type="button"
                onClick={()=>{setArtifact(a.name);setArtifactParams({});}}
                style={{display:'block',width:'100%',textAlign:'left',padding:'8px 13px',
                  border:'none',cursor:'pointer',color:'inherit',fontSize:13,
                  background:artifact===a.name?'var(--panel3)':'transparent',
                  borderBottom:'1px solid var(--border)'}}>
                {a.name} <span className="mut">({a.category})</span>
              </button>)}
            {!artifacts.length&&<div className="small mut" style={{padding:12}}>
              {demo?'Demo mode: the live artifact catalog is not loaded.'
                :'No artifacts match. The forensics engine may be unconfigured.'}</div>}
          </div>}
          {artifactInfo&&<p className="small mut" style={{lineHeight:1.6,marginBottom:14}}>
            {artifactInfo.description}</p>}
          {artifactInfo?.parameters?.map(p=>
            <div key={p.name}>
              <label className="small mut" style={label}>{p.name}</label>
              <input className="input realinput" style={field}
                placeholder={p.placeholder}
                value={artifactParams[p.name]||''}
                onChange={e=>setArtifactParams(prev=>({...prev,[p.name]:e.target.value}))}/>
            </div>)}
        </>}

        {act.key==='hunt'&&scope==='all'&&
          <div style={{display:'grid',gridTemplateColumns:'1fr 1fr',gap:12}}>
            <div><label className="small mut" style={label}>Hunt expires after</label>
              <select className="input realinput" style={field} value={huntExpiry}
                onChange={e=>setHuntExpiry(e.target.value)}>
                <option value="1h">1 hour</option>
                <option value="24h">24 hours</option>
                <option value="7d">7 days</option>
                <option value="never">Never (manual stop)</option>
              </select></div>
            <div><label className="small mut" style={label}>Endpoints per minute</label>
              <input className="input realinput" style={field} type="number" min="1" max="100"
                value={huntRate}
                onChange={e=>setHuntRate(Math.min(100,Math.max(1,Number(e.target.value)||1)))}/></div>
          </div>}

        {act.key==='triage'&&<>
          <label className="small mut" style={label}>Triage package type</label>
          <select className="input realinput" style={field} value={triageType}
            onChange={e=>{setTriageType(e.target.value);setTriageCustom([]);}}>
            <option value="quick">Quick triage (processes, network, logged-in users)</option>
            <option value="full">Full forensic package (memory, disk artifacts, full logs)</option>
            <option value="custom">Custom selection</option>
          </select>
          {triageType==='custom'&&<div style={{border:'1px solid var(--border2)',
              borderRadius:8,padding:12,marginBottom:14}}>
            {TRIAGE_COMPONENTS.map(item=>
              <label key={item} className="small"
                style={{display:'flex',gap:8,alignItems:'center',cursor:'pointer',marginBottom:6}}>
                <input type="checkbox" checked={triageCustom.includes(item)}
                  onChange={e=>setTriageCustom(prev=>e.target.checked
                    ?[...prev,item]:prev.filter(i=>i!==item))}/>{item}
              </label>)}
            <p className="small mut">Components not supported on the endpoint OS are skipped and reported back.</p>
          </div>}
        </>}

        {act.key==='query'&&<>
          <label className="small mut" style={label}>Forensics query (read-only, SELECT only - enforced server-side)</label>
          <textarea className="input mono" rows="4" style={field}
            value={query} onChange={e=>setQuery(e.target.value)}/>
        </>}

        {act.key==='quarantine'&&
          <div style={{background:'rgba(248,113,113,.12)',border:'1px solid rgba(248,113,113,.45)',
              borderRadius:8,padding:'10px 14px',marginBottom:14}} className="small">
            Destructive action: this isolates the endpoint from the network.
            Allowlisted management access is preserved by the containment
            artifact, and the action is audit logged. There is no release
            action in this console - release is handled by an administrator
            on the endpoint.</div>}

        <label className="small mut" style={label}>Reason / trigger context</label>
        <input className="input realinput" style={field}
          placeholder="e.g. alert ID, incident reference, or reason for this action"
          value={reason} onChange={e=>setReason(e.target.value)}/>

        {['browse','hunt','triage','playbook','block','quarantine'].includes(act.key)&&
          <label className="small" style={{display:'flex',gap:8,alignItems:'flex-start',
              cursor:'pointer',marginBottom:12,lineHeight:1.5}}>
            <input type="checkbox" checked={dryRun} style={{marginTop:2}}
              onChange={e=>setDryRun(e.target.checked)}/>
            <span>{act.key==='playbook'
              ?'Dry run first - the server validates and returns without executing the playbook'
              :act.key==='block'
              ?'Dry run - validate only, the IP is NOT blocked'
              :act.key==='quarantine'
              ?'Dry run - validate only, the endpoint is NOT isolated'
              :'Dry run - validate this form only, send no request and collect nothing'}</span>
          </label>}

        {((act.key==='quarantine'||act.key==='block'||act.key==='playbook')&&!dryRun)&&
          <label className="small" style={{display:'flex',gap:8,alignItems:'flex-start',
              cursor:'pointer',marginBottom:12,lineHeight:1.5}}>
            <input type="checkbox" checked={approved} style={{marginTop:2}}
              onChange={e=>setApproved(e.target.checked)}/>
            <span>{act.key==='playbook'
              ?'I confirm I have reviewed and approved the automated actions in this playbook'
              :act.key==='block'
              ?'I confirm this approved manual IP block'
              :'I confirm this approved containment action'}</span>
          </label>}

        {message&&<p className="small" role="status" style={{lineHeight:1.6,marginBottom:10}}>{message}</p>}
        {jobStatus&&<p className="small mut" role="status" style={{lineHeight:1.6,marginBottom:10}}>
          Status: {jobStatus}</p>}
        {jobResults&&Object.entries(jobResults).map(([source,rows])=>
          <div key={source} style={{marginBottom:12}}>
            <div className="small mut" style={{fontWeight:700,marginBottom:5}}>
              {resp.generalize(source)} ({Array.isArray(rows)?rows.length:0} rows)</div>
            <pre className="mono" style={{background:'var(--panel3)',padding:10,borderRadius:8,
                fontSize:11.5,overflowX:'auto',maxHeight:220,whiteSpace:'pre-wrap'}}>
              {JSON.stringify(rows,null,2).slice(0,20000)}</pre>
          </div>)}

        <div style={{display:'flex',gap:10,justifyContent:'flex-end',marginTop:8}}>
          <Btn ghost onClick={()=>setAct(null)}>Close</Btn>
          <Btn grad disabled={busy||demo} onClick={submit}>
            {demo?'Disabled in demo mode':busy?'Working...':dryRun&&act.key!=='query'
              ?'Run dry run':'Submit action'}</Btn>
        </div>
      </div></Modal>}

    {logs&&<aside id="gdrawer" className="show">
      <div style={{display:'flex',alignItems:'center',gap:11,padding:'16px 18px',borderBottom:'1px solid var(--border)'}}>
        <div><b>{logs[0]} - job detail</b><div className="small mut">{logs[1]}</div></div>
        <Btn sm ghost style={{marginLeft:'auto'}} onClick={()=>setLogs(null)}>Close</Btn></div>
      <div style={{flex:1,overflowY:'auto',padding:18}}>
        {[['Job',logs[0]],['Action',logs[1]],['Target',logs[2]],
          ['Trigger source',logs[3]],['Status',logs[4]],['Timestamp (PKT)',logs[5]]]
          .map(r=><div key={r[0]} className="kv"><span className="k">{r[0]}</span>
            <span style={{textAlign:'right'}}>{r[1]}</span></div>)}
        <p className="small mut" style={{lineHeight:1.65,marginTop:14}}>
          Detailed step logs live with the automation engine audit trail and the
          linked case timeline. Guardrails: severity 10 and above gate,
          allowlisted addresses never blocked, deduplication cache prevents
          repeat actions for the same source IP or file hash.</p>
      </div></aside>}
  </>;
}
