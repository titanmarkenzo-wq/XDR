import React,{useState,useEffect,useMemo,useRef,useCallback} from 'react';
import {debounce} from '../api/cache.js';
import {peek,remember} from '../api/cache.js';
import {Card,Chip,Pill,Btn,PageHead,Modal,BarList} from '../components/ui.jsx';
import {useApp} from '../App.jsx';
import * as api from '../api/mock.js';
import * as resp from '../api/area-response.js';

// Fleet data and every action are live through src/api/area-response.js
// (live.js getEndpoints drops the forensics client link, so this page
// reads /api/endpoints directly; demo mode still serves sample data
// and sends no action requests). The backend reports no isolation
// state and has no release endpoint, so no isolated/released state is
// invented here: Isolate starts a quarantine flow and reports its
// real progress.
const label={fontWeight:600,display:'block',marginBottom:7};
const field={marginBottom:14,width:'100%'};
const REFRESH_MS={'30s':30000,'1m':60000,'5m':300000};
// A21 labels: manager/local host vs stale offline agents.
const isManager=e=>!!e&&(e.manager||String(e.id)==='000'||e.name==='main-server');
const staleBadge=e=>{
  if(!e||e.online||isManager(e))return null;
  const since=e.seen&&e.seen!=='Never checked in'?e.seen:null;
  return <Pill cls="p-med" style={{marginLeft:7}}
    title="This agent is offline, so its inventory and CVE data may be stale">
    Stale data{since?' — offline since '+since:' — never checked in'}</Pill>;};
// Package values the backend deploy-command generator supports.
const PACKAGES=[['deb-amd64','Linux DEB amd64'],['deb-aarch64','Linux DEB arm64'],
  ['rpm-amd64','Linux RPM amd64'],['rpm-aarch64','Linux RPM arm64'],
  ['windows','Windows'],['macos-intel','macOS Intel'],['macos-apple','macOS Apple silicon']];

export default function Endpoints(){
  const {toast,demo,refresh,paused}=useApp();
  const [eps,setEps]=useState(()=>peek('page:endpoints')?.eps||[]);
  const [meta,setMeta]=useState(()=>peek('page:endpoints')||{total:0,online:0,forensics:0,invTotal:0,clients:[],forensicsConfigured:true,forensicsError:null});
  const [loadError,setLoadError]=useState('');
  // Loading vs empty are different states: initial zeros must
  // never render as an empty fleet while the first load runs.
  const [loading,setLoading]=useState(()=>!peek('page:endpoints'));
  const [loaded,setLoaded]=useState(()=>!!peek('page:endpoints'));
  const [filter,setFilter]=useState('All');
  const [q,setQ]=useState(''); const [dq,setDq]=useState('');
  const deb=useMemo(()=>debounce(setDq,250),[]);
  const [detail,setDetail]=useState(null);       // endpoint or client drawer
  const [confirm,setConfirm]=useState(null);     // {name,clientId} isolate confirm
  const [isoReason,setIsoReason]=useState('');
  const [isoApproved,setIsoApproved]=useState(false);
  const [busyKey,setBusyKey]=useState('');
  const [actionMsg,setActionMsg]=useState('');
  const [actionResults,setActionResults]=useState(null);
  const alive=useRef(true);
  useEffect(()=>{alive.current=true;return ()=>{alive.current=false;};},[]);

  const load=useCallback(()=>{
    if(!peek('page:endpoints'))setLoading(true);
    const done=()=>{if(alive.current){setLoading(false);setLoaded(true);}};
    if(demo){
      return api.getEndpoints().then(r=>{
        if(!alive.current)return;
        setEps(r.eps.map(e=>({...e,clientId:null})));
        setMeta({...r,forensicsConfigured:true,forensicsError:null});
        setLoadError(''); done();
      }).catch(e=>{if(alive.current){setLoadError(resp.friendlyError(e));done();}});
    }
    return resp.getEndpointsFleet().then(r=>{
      if(!alive.current)return;
      setEps(r.eps); setMeta(r); remember('page:endpoints',r); setLoadError('');
      done();
    }).catch(e=>{if(alive.current){setLoadError(resp.friendlyError(e));done();}});
  },[demo]);
  useEffect(()=>{load();},[load]);
  useEffect(()=>{
    const ms=REFRESH_MS[refresh]; if(!ms||paused)return;
    const t=setInterval(load,ms);
    return ()=>clearInterval(t);
  },[refresh,paused,load]);

  const rows=eps.filter(e=>(filter==='All'||(filter==='Online'&&e.online)
    ||(filter==='Offline'&&!e.online)||(filter==='Forensics'&&e.forensics))
    &&(!dq||(e.name+e.ip).toLowerCase().includes(dq.toLowerCase())));

  // ---- endpoint actions (collect status / triage / isolate) ----
  const runFlowAction=async(kind,name,clientId)=>{
    if(demo){toast('Demo mode: no request was sent.','err');return;}
    if(!clientId){toast(name+' has no forensics client. Deploy one first.','err');return;}
    const actionLabel=kind==='status'?'Collect status':kind==='triage'?'Run triage':'Quarantine';
    setBusyKey(kind+':'+clientId); setActionResults(null);
    try{
      const r=kind==='status'
        ?await resp.collectArtifact({clientId,artifactName:'Generic.Client.Info',params:{}})
        :kind==='triage'
        ?await resp.collectTriage({clientId,triageType:'quick'})
        :await resp.quarantineEndpoint({clientId,reason:isoReason||'Endpoints page action'});
      if(!r.flowId)throw new Error(r.error||'no flow id returned');
      setActionMsg(actionLabel+' started for '+name+' (flow '+r.flowId+').');
      toast(actionLabel+' started for '+name);
      const done=await resp.pollFlow(clientId,r.flowId,{
        onStatus:s=>{if(alive.current)setActionMsg(actionLabel+' for '+name+': '+s);}});
      if(alive.current&&done.results&&Object.keys(done.results).length)
        setActionResults({title:actionLabel+' - '+name,results:done.results});
      if(done.finished)load();
    }catch(e){
      const m=actionLabel+' failed for '+name+': '+resp.friendlyError(e);
      setActionMsg(m); toast(m,'err');
    }finally{ if(alive.current)setBusyKey(''); }
  };
  const submitIsolate=()=>{
    if(!isoApproved){toast('Tick the approval confirmation first.','err');return;}
    const c=confirm; setConfirm(null); setIsoApproved(false);
    runFlowAction('quarantine',c.name,c.clientId);
    setIsoReason('');
  };
  const actionBtns=(name,clientId,small)=> <>
    <Btn sm={small} ghost disabled={!clientId||!!busyKey}
      title={clientId?'Collect client status artifact':'No forensics client linked - deploy one first'}
      onClick={()=>runFlowAction('status',name,clientId)}>Collect status</Btn>{' '}
    <Btn sm={small} ghost disabled={!clientId||!!busyKey}
      title={clientId?'Quick triage package':'No forensics client linked - deploy one first'}
      onClick={()=>runFlowAction('triage',name,clientId)}>Run triage</Btn>{' '}
    <Btn sm={small} disabled={!clientId||!!busyKey}
      title={clientId?'Isolate this host from the network':'No forensics client linked - deploy one first'}
      onClick={()=>{setConfirm({name,clientId});setIsoApproved(false);setIsoReason('');}}>Isolate</Btn>
  </>;

  // ---- deploy SIEM agent (command generation only) ----
  const [deployOpen,setDeployOpen]=useState(false);
  const [deployName,setDeployName]=useState('web-server-01');
  const [deployOs,setDeployOs]=useState('deb-amd64');
  const [deployServerIp,setDeployServerIp]=useState('10.0.2.53');
  const [deployGroup,setDeployGroup]=useState('default');
  const [deploySteps,setDeploySteps]=useState([]);
  const [deployBusy,setDeployBusy]=useState(false);
  const [deployMsg,setDeployMsg]=useState('');
  const nameValid=/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(deployName.trim());
  const openDeploy=()=>{
    setDeployOpen(true); setDeployMsg('');
    if(demo){setDeploySteps([]);setDeployMsg('Demo mode: commands are not generated and no request is sent.');return;}
    resp.getManagerIp().then(ip=>{if(alive.current&&ip)setDeployServerIp(ip);}).catch(()=>{});
  };
  const generateCommand=useCallback(async()=>{
    if(demo)return;
    if(!nameValid){setDeploySteps([]);setDeployMsg('Agent name: letters, numbers, dot, dash or underscore only - no spaces.');return;}
    if(!deployServerIp.trim()){setDeploySteps([]);setDeployMsg('Enter the server IP or hostname.');return;}
    setDeployBusy(true); setDeployMsg('');
    try{
      const r=await resp.deployAgentCommand({agentName:deployName.trim(),
        os:deployOs,serverIp:deployServerIp.trim(),agentGroup:deployGroup});
      if(!alive.current)return;
      setDeploySteps(r.steps||[]);
      if(!(r.steps||[]).length)setDeployMsg('The server returned no install steps for this package.');
    }catch(e){ if(alive.current)setDeployMsg('Command could not be generated: '+resp.friendlyError(e)); }
    finally{ if(alive.current)setDeployBusy(false); }
  },[demo,nameValid,deployName,deployOs,deployServerIp,deployGroup]);
  // Like the vendor wizard: the deployment command is shown live and
  // updates as fields change - no extra click needed.
  useEffect(()=>{
    if(!deployOpen||demo)return;
    const t=setTimeout(generateCommand,350);
    return ()=>clearTimeout(t);
  },[deployOpen,demo,generateCommand]);
  const copyText=async text=>{
    try{ await navigator.clipboard.writeText(text); toast('Copied to clipboard'); }
    catch{ toast('Copy failed - select the text manually','err'); }
  };

  // ---- deploy forensics client (direct SSH install) ----
  const [clientOpen,setClientOpen]=useState(false);
  const [clientOs,setClientOs]=useState('linux');
  const [clientHost,setClientHost]=useState('');
  const [clientUser,setClientUser]=useState('root');
  const [authMode,setAuthMode]=useState('password');
  const [clientPassword,setClientPassword]=useState('');
  const [clientKey,setClientKey]=useState('');
  const [clientApproved,setClientApproved]=useState(false);
  const [clientBusy,setClientBusy]=useState(false);
  const [clientResult,setClientResult]=useState(null);
  const closeClient=()=>{
    setClientOpen(false); setClientPassword(''); setClientKey('');
    setClientResult(null); setClientApproved(false);
  };
  const openClient=()=>{
    setClientOpen(true); setClientHost(''); setClientUser('root');
    setClientPassword(''); setClientKey(''); setAuthMode('password');
    setClientOs('linux'); setClientResult(null); setClientApproved(false);
    if(demo)setClientResult({success:false,
      error:'Demo mode: deployment is disabled and no request will be sent.'});
  };
  const submitClient=async()=>{
    if(demo){setClientResult({success:false,error:'Demo mode: no request was sent.'});return;}
    if(!clientHost.trim()){setClientResult({success:false,error:'Target host or IP is required.'});return;}
    if(!clientUser.trim()){setClientResult({success:false,error:'SSH user is required.'});return;}
    if(authMode==='password'&&!clientPassword){setClientResult({success:false,error:'SSH password is required.'});return;}
    if(authMode==='key'&&!clientKey.trim()){setClientResult({success:false,error:'SSH private key is required.'});return;}
    if(!clientApproved){setClientResult({success:false,
      error:'Tick the confirmation - this installs software on the target over SSH.'});return;}
    setClientBusy(true); setClientResult(null);
    try{
      const r=await resp.deployForensicsClient({host:clientHost.trim(),
        sshUser:clientUser.trim(),
        sshPassword:authMode==='password'?clientPassword:undefined,
        sshKey:authMode==='key'?clientKey:undefined,
        os:clientOs});
      setClientResult(r);
      if(r.success){toast('Forensics client deployed to '+clientHost.trim());load();}
    }catch(e){
      setClientResult({success:false,
        error:'Deployment request failed: '+resp.friendlyError(e)});
    }finally{
      if(alive.current){setClientBusy(false);setClientPassword('');setClientKey('');}
    }
  };

  const pct=meta.total?Math.round(meta.online/meta.total*100):0;
  const covPct=meta.total?Math.round(meta.forensics/meta.total*100):0;

  return <>
    <PageHead title="Endpoints and Fleet Telemetry"
      sub="SIEM agents correlated with forensics clients - live data"/>
    {loadError&&<Card style={{marginBottom:14,padding:'13px 18px'}}>
      <span className="small" style={{color:'var(--red)'}}>
        Endpoint fleet could not be loaded: {loadError}</span>{' '}
      <Btn sm ghost onClick={load}>Retry</Btn></Card>}
    {!loadError&&meta.error&&<Card style={{marginBottom:14,padding:'13px 18px',
        borderColor:'rgba(251,191,36,.45)'}}>
      <span className="small" style={{color:'var(--amber)',fontWeight:650}}>
        Partial data — </span>
      <span className="small mut">fleet source reported: {meta.error}</span>{' '}
      <Btn sm ghost onClick={load}>Retry</Btn></Card>}
    {!loadError&&meta.configured===false&&<Card style={{marginBottom:14,
        padding:'13px 18px',borderColor:'rgba(251,191,36,.45)'}}>
      <span className="small mut">Endpoint fleet is not configured on the
        server yet — no agents can be listed until it is.</span></Card>}
    {loading&&!loaded&&<Card style={{marginBottom:14,padding:'13px 18px'}}>
      <span className="spin" style={{marginRight:9}}/>
      <span className="small mut">Loading fleet…</span></Card>}
    <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
      <Card className="metric"><div className="lab">Total Endpoints</div><div className="val">{loading&&!loaded?'—':meta.total}</div>
        <div className="foot">{loading&&!loaded?'Loading fleet…':meta.total+' SIEM agents enrolled'}</div></Card>
      <Card className="metric"><div className="lab">Online</div><div className="val">{loading&&!loaded?'—':meta.online}</div>
        <div className="foot">{loading&&!loaded?'Loading fleet…':pct+'% healthy check-in'}</div></Card>
      <Card className="metric"><div className="lab">Forensics Coverage</div><div className="val">{loading&&!loaded?'—':meta.forensics}</div>
        <div className="foot">{loading&&!loaded?'Loading fleet…':<><Pill cls="p-med">{covPct}%</Pill>&nbsp; agents linked to a forensics client</>}</div></Card>
      <Card className="metric"><div className="lab">Inventory Records</div><div className="val">{loading&&!loaded?'—':Number(meta.invTotal||0).toLocaleString('en-US')}</div>
        <div className="foot">Indexer inventory correlation</div></Card>
    </div>
    <Card style={{marginBottom:14,padding:'15px 18px'}}>
      <div style={{display:'flex',justifyContent:'space-between',flexWrap:'wrap',gap:8}}>
        <b>Fleet Health: {loading&&!loaded?'loading…':pct+'% Online - live SIEM check-in distribution'}</b>
        <span className="small mut">{loading&&!loaded?'Loading fleet…'
          :<>Online: {meta.online}&nbsp;&nbsp;
          Offline: {meta.total-meta.online}&nbsp;&nbsp;
          Forensics linked: {meta.forensics}</>}</span></div>
      <div className="bar" style={{height:9,margin:'13px 0 10px'}}>
        <i style={{width:pct+'%',background:'linear-gradient(90deg,#10b981,#34d399)'}}/></div>
      <span className="small">{loading&&!loaded?'Loading fleet…'
        :<>Online&nbsp; <b>{meta.online}</b> of {meta.total}</>}</span>
    </Card>
    {actionMsg&&<Card style={{marginBottom:14,padding:'13px 18px'}}>
      <span className="small" role="status">{actionMsg}</span>
      {actionResults&&<div style={{marginTop:10}}>
        <div className="small mut" style={{fontWeight:700,marginBottom:5}}>{actionResults.title}</div>
        {Object.entries(actionResults.results).map(([source,rows])=>
          <div key={source} style={{marginBottom:10}}>
            <div className="small mut">{resp.generalize(source)} ({Array.isArray(rows)?rows.length:0} rows)</div>
            <pre className="mono" style={{background:'var(--panel3)',padding:10,borderRadius:8,
                fontSize:11.5,overflowX:'auto',maxHeight:200,whiteSpace:'pre-wrap'}}>
              {JSON.stringify(rows,null,2).slice(0,20000)}</pre>
          </div>)}
      </div>}
    </Card>}
    <div style={{display:'flex',gap:9,alignItems:'center',marginBottom:12,flexWrap:'wrap'}}>
      <span className="input" style={{width:290}}>
        <input className="realinput" style={{flex:1}} placeholder="Search live endpoints..."
          value={q} onChange={e=>{setQ(e.target.value);deb(e.target.value);}}/></span>
      {[['All','All ('+(loading&&!loaded?'—':meta.total)+')'],['Online','Online ('+(loading&&!loaded?'—':meta.online)+')'],
        ['Offline','Offline ('+(loading&&!loaded?'—':meta.total-meta.online)+')'],['Forensics','Forensics ('+(loading&&!loaded?'—':meta.forensics)+')']]
        .map(([k,l])=><Chip key={k} on={filter===k} onClick={()=>setFilter(k)}>{l}</Chip>)}
      <span style={{marginLeft:'auto',display:'flex',gap:9}}>
        <Btn sm onClick={openDeploy}>+ Deploy SIEM Agent</Btn>
        <Btn sm onClick={openClient}>+ Deploy Forensics Client</Btn></span>
    </div>
    <Card style={{padding:'4px 6px',marginBottom:14}}>
      <table><thead><tr><th>Name</th><th>IP</th><th>Status</th><th>Inventory</th><th>Last seen (PKT)</th>
        <th style={{textAlign:'right'}}>Actions</th></tr></thead>
      <tbody>{rows.length?rows.map(e=>
        <tr key={e.id||e.name} className="rowh">
          <td style={{fontWeight:600}}>{e.name}
            {isManager(e)&&<>{' '}<Pill cls="p-teal">Manager / local</Pill></>}
            {staleBadge(e)}
            <div className="small mut mono">{e.id}
              {isManager(e)?' · this server (manager)':''}</div></td>
          <td className="mono">{e.ip}</td>
          <td>{isManager(e)?<Pill cls="p-teal">Manager / local</Pill>
            :e.online?<Pill cls="p-ok">Online</Pill>
            :<Pill cls="p-mut">Offline</Pill>}</td>
          <td className="mut">{e.inv}</td>
          <td className="mut">{isManager(e)
            ?'Local manager — no agent check-in expected':e.seen}</td>
          <td style={{textAlign:'right',whiteSpace:'nowrap'}}>
            <Btn sm ghost onClick={()=>setDetail({kind:'endpoint',...e})}>View</Btn>{' '}
            {e.forensics&&<><Pill cls="p-teal">Forensics linked</Pill>{' '}</>}
            {actionBtns(e.name,e.clientId,true)}</td></tr>)
        :<tr><td colSpan="6" className="mut" style={{textAlign:'center',padding:24}}>
          {loading&&!loaded?'Loading fleet…'
            :loadError?'Fleet unavailable - see the error above.'
            :meta.configured===false?'Endpoint fleet is not configured on the server.'
            :meta.error?'No endpoints returned — fleet source reported: '+meta.error
            :!meta.total?'No endpoints enrolled yet — deploy an agent to see it here.'
            :'No endpoints match the current filter.'}</td></tr>}
      </tbody></table>
    </Card>
    <Card style={{padding:'14px 6px 4px'}}>
      <div style={{padding:'0 12px'}}><h3>Forensics Clients</h3>
        <div className="hint">Clients enrolled in forensics, including hosts without a SIEM agent - {meta.clients.length} clients</div>
        {meta.forensicsConfigured===false&&<div className="small" style={{color:'var(--red)',marginTop:6}}>
          Forensics engine is not configured on the server{meta.forensicsError?': '+meta.forensicsError:'.'}</div>}
        {meta.forensicsConfigured!==false&&meta.forensicsError&&<div className="small mut" style={{marginTop:6}}>
          Forensics note: {meta.forensicsError}</div>}
      </div>
      <table style={{marginTop:8}}><thead><tr><th>Hostname</th><th>Client ID</th><th>Operating system</th>
        <th>Last IP</th><th>Last seen (PKT)</th><th style={{textAlign:'right'}}>Actions</th></tr></thead>
      <tbody>
        {meta.clients.length?meta.clients.map(c=>
          <tr key={c.id} className="rowh"><td style={{fontWeight:600}}>{c.name}</td>
            <td className="mono mut">{c.id}</td><td className="mut">{c.os}</td><td className="mono">{c.ip}</td>
            <td className="mut">{c.seen}</td>
            <td style={{textAlign:'right',whiteSpace:'nowrap'}}>
              <Btn sm ghost onClick={()=>setDetail({kind:'client',...c,clientId:c.id})}>Inspect</Btn>{' '}
              {actionBtns(c.name,c.id,true)}</td></tr>)
        :<tr><td colSpan="6" className="mut" style={{textAlign:'center',padding:24}}>
          {loading&&!loaded?'Loading fleet…'
            :'No forensics clients returned by the server.'}</td></tr>}
      </tbody></table>
    </Card>

    {detail&&<aside id="gdrawer" className="show">
      <div style={{display:'flex',alignItems:'center',gap:11,padding:'16px 18px',borderBottom:'1px solid var(--border)'}}>
        <div><b>{detail.name}</b><div className="small mut">{detail.ip}
          {detail.kind==='endpoint'?' - '+(isManager(detail)
              ?'Manager / local (this server)'
              :detail.online?'Online':'Offline')
            +(detail.forensics?' - forensics linked':' - no forensics client')
            :' - forensics client'}</div></div>
        <Btn sm ghost style={{marginLeft:'auto'}} onClick={()=>setDetail(null)}>Close</Btn></div>
      <div style={{flex:1,overflowY:'auto',padding:18}}>
        <div className="kv"><span className="k">{detail.kind==='endpoint'?'Agent ID':'Client ID'}</span>
          <span className="mono">{detail.id||'-'}</span></div>
        {detail.kind==='endpoint'&&<div className="kv"><span className="k">Forensics client</span>
          <span className="mono">{detail.clientId||'not linked'}</span></div>}
        {detail.os&&<div className="kv"><span className="k">Operating system</span><span>{detail.os}</span></div>}
        <div className="kv"><span className="k">Last seen (PKT)</span>
          <span>{isManager(detail)
            ?'Local manager — no agent check-in expected':detail.seen}
            {detail.kind==='endpoint'&&staleBadge(detail)}</span></div>
        {detail.kind==='endpoint'&&!detail.online&&!isManager(detail)&&
          <p className="small" style={{color:'var(--amber)',lineHeight:1.6,marginTop:8}}>
            Stale-data warning: this agent is offline
            {detail.seen&&detail.seen!=='Never checked in'
              ?' since '+detail.seen:''}, so its inventory and CVE
            data may be out of date until it checks in again.</p>}
        {detail.kind==='endpoint'&&<>
          <div className="kv"><span className="k">Inventory records</span><b>{detail.inv}</b></div>
          <div className="sect">Inventory breakdown</div>
          {detail.inventory
            ?<BarList w="130px" rows={Object.entries(detail.inventory)
                .filter(([k,v])=>k!=='total'&&typeof v==='number')
                .map(([k,v])=>[k[0].toUpperCase()+k.slice(1),v])
                .sort((a,b)=>b[1]-a[1])}/>
            :<div className="small mut">No inventory returned for this endpoint yet.</div>}
        </>}
        <div className="sect">Actions</div>
        {detail.clientId
          ?<div style={{display:'flex',gap:8,flexWrap:'wrap'}}>
             {actionBtns(detail.name,detail.clientId,false)}</div>
          :<p className="small mut" style={{lineHeight:1.65}}>
             No forensics client is linked to this host, so collect, triage and
             isolate are unavailable. Deploy a forensics client first.</p>}
        <p className="small mut" style={{lineHeight:1.65,marginTop:14}}>
          Vulnerability detail for this host is on the Vulnerabilities page;
          artifact hunts run from Playbooks. Isolation state is not reported
          by the backend, so it is not shown here.</p>
      </div></aside>}

    {confirm&&<Modal title="Isolate endpoint?"
      sub={confirm.name+' - network quarantine'} onClose={()=>setConfirm(null)}>
      <div style={{marginTop:14}}>
        <div style={{background:'rgba(248,113,113,.12)',border:'1px solid rgba(248,113,113,.45)',
            borderRadius:8,padding:'10px 14px',marginBottom:14}} className="small">
          Destructive action: this isolates {confirm.name} from the network.
          Allowlisted addresses are never blocked by automated response, the
          containment artifact preserves management access, and the action is
          audit logged. There is no release action in this console - release
          is handled by an administrator on the endpoint.</div>
        <label className="small mut" style={label}>Reason</label>
        <input className="input realinput" style={field}
          placeholder="e.g. incident reference or detection that triggered this"
          value={isoReason} onChange={e=>setIsoReason(e.target.value)}/>
        <label className="small" style={{display:'flex',gap:8,alignItems:'flex-start',
            cursor:'pointer',marginBottom:16,lineHeight:1.5}}>
          <input type="checkbox" checked={isoApproved} style={{marginTop:2}}
            onChange={e=>setIsoApproved(e.target.checked)}/>
          <span>I confirm this approved containment action</span>
        </label>
        <div style={{display:'flex',gap:10,justifyContent:'flex-end'}}>
          <Btn ghost onClick={()=>setConfirm(null)}>Cancel</Btn>
          <Btn grad disabled={!isoApproved||demo} onClick={submitIsolate}>
            {demo?'Disabled in demo mode':'Isolate endpoint'}</Btn>
        </div></div></Modal>}

    {deployOpen&&<Modal title="Deploy SIEM Agent"
      sub="Generates install commands to run on the target host - nothing is installed from here"
      onClose={()=>setDeployOpen(false)}>
      <div style={{marginTop:14,maxHeight:'68vh',overflowY:'auto',paddingRight:4}}>
        <label className="small mut" style={label}>Agent name</label>
        <input className="input realinput" style={field} placeholder="web-server-01"
          value={deployName} onChange={e=>setDeployName(e.target.value)}/>
        <label className="small mut" style={label}>Server IP / hostname</label>
        <input className="input realinput" style={field} placeholder="Manager address agents report to"
          value={deployServerIp} onChange={e=>setDeployServerIp(e.target.value)}/>
        <label className="small mut" style={label}>Package</label>
        <select className="input realinput" style={field} value={deployOs}
          onChange={e=>setDeployOs(e.target.value)}>
          {PACKAGES.map(([v,l])=><option key={v} value={v}>{l}</option>)}
        </select>
        <label className="small mut" style={label}>Agent group</label>
        <select className="input realinput" style={field} value={deployGroup}
          onChange={e=>setDeployGroup(e.target.value)}>
          <option value="default">default</option>
          <option value="soar-endpoints">soar-endpoints</option>
          <option value="yara-dropwatch">yara-dropwatch</option>
          <option value="">No group</option>
        </select>
        <p className="small mut" style={{lineHeight:1.6,marginBottom:12}}>
          Deployment command - run it on the target host
          {deployOs==='windows'?' in PowerShell as Administrator':' with sudo/root'}.
          Nothing is installed from this dashboard; the agent enrolls to
          {' '}{deployServerIp||'the server'} and appears here after it starts.</p>
        {deploySteps.length>0&&<div style={{display:'flex',justifyContent:'flex-end',marginBottom:10}}>
          <Btn sm onClick={()=>copyText(deploySteps.map(s=>s.command).join('\n'))}>
            Copy full deployment command</Btn></div>}
        {deploySteps.map(step=>
          <div key={step.title} style={{marginBottom:12}}>
            <div style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}>
              <b className="small">{step.title}</b>
              <Btn sm ghost onClick={()=>copyText(step.command)}>Copy</Btn></div>
            <pre className="mono" style={{background:'var(--panel3)',padding:10,borderRadius:8,
                fontSize:11.5,overflowX:'auto',whiteSpace:'pre-wrap',marginTop:6}}>{step.command}</pre>
          </div>)}
        {deployMsg&&<p className="small" role="status" style={{lineHeight:1.6,marginBottom:10}}>{deployMsg}</p>}
        <div style={{display:'flex',gap:10,justifyContent:'flex-end'}}>
          <Btn ghost onClick={()=>setDeployOpen(false)}>Close</Btn>
          <Btn grad disabled={deployBusy||demo} onClick={generateCommand}>
            {demo?'Disabled in demo mode':deployBusy?'Generating...':'Generate commands'}</Btn>
        </div></div></Modal>}

    {clientOpen&&<Modal title="Deploy Forensics Client"
      sub="The server connects over SSH and installs the client on the target"
      onClose={closeClient}>
      <div style={{marginTop:14,maxHeight:'68vh',overflowY:'auto',paddingRight:4}}>
        <label className="small mut" style={label}>Operating system</label>
        <select className="input realinput" style={field} value={clientOs}
          onChange={e=>setClientOs(e.target.value)}>
          <option value="linux">Linux</option>
          <option value="windows">Windows</option>
        </select>
        <label className="small mut" style={label}>Target host / IP</label>
        <input className="input realinput" style={field} placeholder="e.g. 192.168.1.55"
          value={clientHost} onChange={e=>setClientHost(e.target.value)}/>
        <label className="small mut" style={label}>SSH user</label>
        <input className="input realinput" style={field} placeholder="e.g. root"
          value={clientUser} onChange={e=>setClientUser(e.target.value)}/>
        <div style={{display:'flex',gap:8,marginBottom:14}}>
          {[['password','Password'],['key','SSH key']].map(([v,l])=>
            <Btn key={v} sm ghost={authMode!==v} style={{flex:1}}
              onClick={()=>setAuthMode(v)}>{l}</Btn>)}
        </div>
        {authMode==='password'
          ?<><label className="small mut" style={label}>SSH password</label>
            <input className="input realinput" style={field} type="password"
              placeholder="Sent once for this deployment, never stored"
              value={clientPassword} onChange={e=>setClientPassword(e.target.value)}/></>
          :<><label className="small mut" style={label}>SSH private key</label>
            <textarea className="input mono" rows="4" style={field}
              placeholder="Paste the private key - sent once, never stored"
              value={clientKey} onChange={e=>setClientKey(e.target.value)}/></>}
        <p className="small mut" style={{lineHeight:1.6,marginBottom:14}}>
          The installer package must already be prepared on the server. This
          button connects and runs the deployment; credentials are used for
          this request only and cleared from the form afterwards.</p>
        <label className="small" style={{display:'flex',gap:8,alignItems:'flex-start',
            cursor:'pointer',marginBottom:16,lineHeight:1.5}}>
          <input type="checkbox" checked={clientApproved} style={{marginTop:2}}
            onChange={e=>setClientApproved(e.target.checked)}/>
          <span>I confirm installing the forensics client on this host over SSH</span>
        </label>
        {clientResult&&<div style={{marginBottom:12}}>
          <p className="small" role="status" style={{lineHeight:1.6,
              color:clientResult.success?'var(--green)':'var(--red)'}}>
            {clientResult.success?'Forensics client deployed successfully.'
              :resp.generalize(clientResult.error||'Deployment failed.')}</p>
          {clientResult.output&&<pre className="mono" style={{background:'var(--panel3)',
              padding:10,borderRadius:8,fontSize:11,overflowX:'auto',maxHeight:180,
              whiteSpace:'pre-wrap',marginTop:8}}>{resp.generalize(clientResult.output)}</pre>}
        </div>}
        <div style={{display:'flex',gap:10,justifyContent:'flex-end'}}>
          <Btn ghost onClick={closeClient}>Close</Btn>
          <Btn grad disabled={clientBusy||demo} onClick={submitClient}>
            {demo?'Disabled in demo mode':clientBusy?'Deploying...':'Deploy client'}</Btn>
        </div></div></Modal>}
  </>;
}
