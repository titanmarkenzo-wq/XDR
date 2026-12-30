import React,{useState,useEffect,useCallback,useRef} from 'react';
import * as api from '../api/mock.js';
import * as area from '../api/area-views.js';
import {Card,Pill,Btn,PageHead,Ring,Modal} from '../components/ui.jsx';
import {useApp} from '../App.jsx';
import {peek,remember} from '../api/cache.js';

export default function Compliance(){
  const {toast,demo,refresh,paused}=useApp();
  const [fw,setFw]=useState(null);
  const [live,setLive]=useState(()=>peek('page:compliance'));
  const [loadErr,setLoadErr]=useState(null);
  const [nonce,setNonce]=useState(0);
  // SCA per-endpoint + failing checks
  const [scaData,setScaData]=useState(null);
  const [scaErr,setScaErr]=useState('');
  const [agent,setAgent]=useState('');
  const [check,setCheck]=useState(null);
  // PDF reports
  const [reports,setReports]=useState([]);
  const [reportsErr,setReportsErr]=useState('');
  const [reportsLoaded,setReportsLoaded]=useState(false);
  const scaSeeded=useRef(-1);
  // Loading (nothing yet) vs empty (loaded, backend returned
  // nothing) vs error are three different states everywhere.
  const loading=!live&&!loadErr;
  const [genScope,setGenScope]=useState('all');
  const [generating,setGenerating]=useState(false);
  const [genStatus,setGenStatus]=useState('');

  useEffect(()=>{ const ms={'30s':30000,'1m':60000,'5m':300000,'15m':900000}[refresh]; if(paused)return;
    if(!ms)return; const i=setInterval(()=>{api.invalidateCompliance();setNonce(n=>n+1);},ms);
    return ()=>clearInterval(i); },[refresh,paused]);
  useEffect(()=>{ const ac=new AbortController();
    api.getCompliance({signal:ac.signal}).then(d=>{setLive(d);remember('page:compliance',d);})
      .catch(e=>{if(!ac.signal.aborted)setLoadErr(e.message||'load failed');});
    return ()=>ac.abort(); },[nonce]);

  const loadSca=useCallback(async(agentId)=>{
    try{ const r=await area.getScaDetail(agentId);
      setScaData(r); setScaErr('');
      if(!agentId&&r.agents?.length){
        const first=r.agents.find(a=>a.sca)||r.agents[0];
        if(first&&/^\d{3}$/.test(String(first.id))){
          setAgent(String(first.id));
          const detail=await area.getScaDetail(String(first.id));
          setScaData(detail);
        }
      }
    }catch(e){ setScaErr(e.message||'SCA load failed'); }
  },[]);
  // One shared fetch: getCompliance already carries the SCA agent
  // list (score card + table) — seed the table from it and only
  // fetch the selected agent's failing-check detail. Demo sample
  // has no agent list, so it keeps the labelled demo detail call.
  useEffect(()=>{
    if(!live||scaSeeded.current===nonce)return;
    if(demo||live.scaAgents===undefined){ scaSeeded.current=nonce; loadSca(''); return; }
    scaSeeded.current=nonce;
    if(live.errors?.sca){ setScaErr(live.errors.sca); return; }
    setScaErr('');
    setScaData(prev=>({agents:live.scaAgents||[],
      configured:live.scaConfigured!==false,checks:prev?.checks||null}));
    const first=(live.scaAgents||[]).find(a=>a.sca)||(live.scaAgents||[])[0];
    if(first&&/^\d{3}$/.test(String(first.id))){
      setAgent(String(first.id));
      area.getScaDetail(String(first.id))
        .then(r=>setScaData(r)).catch(e=>setScaErr(e.message||'SCA load failed'));
    }
  },[live,nonce,demo,loadSca]);

  const loadReports=useCallback(async()=>{
    try{ const r=await area.getComplianceReports();
      setReports(r.items||[]); setReportsErr('');
    }catch(e){ setReportsErr(e.message||'Report list failed'); }
    finally{ setReportsLoaded(true); }
  },[]);
  useEffect(()=>{ loadReports(); },[loadReports,nonce]);

  const agents=scaData?.agents||[];
  const selectedAgent=agents.find(a=>String(a.id)===agent)||agents[0]||null;
  const checks=scaData?.checks||null;

  const pickAgent=async(id)=>{
    setAgent(id); setCheck(null);
    try{ setScaData(await area.getScaDetail(id)); setScaErr(''); }
    catch(e){ setScaErr(e.message||'SCA load failed'); }
  };

  const generate=async()=>{
    setGenerating(true);
    setGenStatus('Queuing report...');
    try{
      const st=await area.generateComplianceReportAndWait(genScope,
        ()=>setGenStatus('Generating from live data...'));
      setGenStatus(st.message||(st.demo?'Demo mode: no report was generated.':'Report generated.'));
      if(!st.demo)await loadReports();
    }catch(e){ setGenStatus('Report request failed: '+e.message); }
    setGenerating(false);
  };

  const download=async(name)=>{
    try{ const r=await area.downloadComplianceReport(name);
      toast('Downloaded '+r.name);
    }catch(e){ toast(e.message,'err'); }
  };

  // Coverage % only when the backend returns both control counts —
  // never an invented percentage, and never a 0% ring for unknown.
  const FWX=(live?.frameworks||[]).map((f,i)=>{
    const pct=(f.controlsCovered!=null&&f.controlsCovered>0&&f.controlsActive!=null)
      ?Math.min(100,Math.round(f.controlsActive/f.controlsCovered*100)):null;
    // ISO 27001 has no native rule tags in the backend: label it
    // honestly instead of implying 0% coverage.
    const isoNoTags=/iso/i.test(f.label||'')&&!f.rulesTagged;
    return {label:f.label,pct,isoNoTags,
      color:['#2dd4bf','#60a5fa','#a855f7','#34d399','#fbbf24'][i%5],
      sub:isoNoTags?'No native ISO 27001 rule tags returned'
        :`${Number(f.alerts30d||0).toLocaleString('en-US')} alerts · ${f.rulesTagged??'—'} tagged rules`,
      raw:f};});
  const isoFw=(live?.frameworks||[]).find(f=>/iso/i.test(f.label||''));
  const isoNoTags=!!live&&(!isoFw||!isoFw.rulesTagged);

  return <>
    <PageHead title="Compliance &amp; Security Posture"
      sub="Framework coverage from native alert tags and SCA benchmarks"
      tools={<span style={{display:'flex',gap:10,alignItems:'center',flexWrap:'wrap'}}>
        <Btn grad sm style={{padding:'8px 16px',fontWeight:700}}
          onClick={()=>document.getElementById('compliance-report')
            ?.scrollIntoView({behavior:'smooth',block:'start'})}>
          Generate report</Btn>
      </span>}/>
    {live?.errors&&Object.keys(live.errors).length>0&&
      <Card style={{marginBottom:14,borderColor:'rgba(251,191,36,.5)'}}>
        <div style={{display:'flex',alignItems:'center',gap:12,flexWrap:'wrap'}}>
          <Pill cls="p-med">Partial data</Pill>
          <span className="small mut">{Object.entries(live.errors)
            .map(([k,v])=>k+': '+v).join(' · ')}</span>
          <button type="button" className="btn sm" style={{marginLeft:'auto'}}
            onClick={()=>{api.invalidateCompliance();setLive(null);setLoadErr(null);setNonce(n=>n+1);}}>
            Retry</button>
        </div></Card>}
    <div className="grid" style={{gridTemplateColumns:'repeat(5,1fr)',marginBottom:14}}>
      {!FWX.length&&<Card style={{gridColumn:'1/-1'}}><div className="small mut">
        {loadErr?('Framework coverage failed to load: '+loadErr):live?.errors?.frameworks?('Framework coverage failed: '+live.errors.frameworks):live?'No framework coverage returned by the backend.':'Loading framework coverage...'}</div></Card>}
      {FWX.map(f=>
        <Card key={f.label} className="clickable" style={{textAlign:'center',padding:'17px 12px 14px'}}
          onClick={()=>setFw(f)}>
          <div style={{display:'flex',justifyContent:'center'}}>
            {f.pct!=null?<Ring pct={f.pct} color={f.color}/>
            :<svg width="78" height="78" viewBox="0 0 78 78" role="img"
                aria-label="Coverage unknown">
              <circle cx="39" cy="39" r="30" fill="none" stroke="#1a2742" strokeWidth="8"/>
              <text x="39" y="44" textAnchor="middle" fill="#8a97ad"
                fontSize="15" fontWeight="750">—</text></svg>}
          </div>
          <div style={{fontWeight:700,marginTop:9}}>{f.label}</div>
          <div className="small mut" style={{marginTop:3}}>{f.sub}</div>
          <div className="small mut" style={{marginTop:3}}>
            {f.pct!=null?f.pct+'% of covered controls active in 30d'
              :f.isoNoTags?'Coverage not computable from alert tags — not 0%'
              :'Coverage unknown — control counts not returned'}</div>
          <div className="small" style={{color:'var(--cyan)',marginTop:7}}>View controls</div>
        </Card>)}
    </div>

    <Card style={{padding:'14px 6px 4px',marginBottom:14}}>
      <div style={{display:'flex',alignItems:'center',gap:9,padding:'0 12px 10px',flexWrap:'wrap'}}>
        <div><h3>Configuration Assessment by Endpoint</h3>
          <div className="hint">Benchmark scan results reported by the endpoint agents</div></div>
        <label className="small mut" style={{marginLeft:'auto'}}>Endpoint{' '}
          <select className="input" style={{width:'auto',display:'inline-block'}}
            value={agent} onChange={e=>pickAgent(e.target.value)}>
            {!agents.length&&<option value="">No endpoints returned</option>}
            {agents.map(a=><option key={a.id} value={a.id}>{a.name} ({a.id})</option>)}
          </select></label>
      </div>
      {scaErr?<div className="small mut" style={{padding:'0 12px 14px'}}>
          SCA data could not be loaded: {scaErr}</div>
      :!scaData?<div className="small mut" style={{padding:'0 12px 14px'}}>
          <span className="spin" style={{marginRight:9}}/>Loading SCA results…</div>
      :scaData.configured===false?<div className="small mut" style={{padding:'0 12px 14px'}}>
          Configuration assessment is not configured on the backend.</div>
      :<table><thead><tr><th>Endpoint</th><th>Policy</th><th>Score</th>
          <th>Pass</th><th>Fail</th><th>Invalid</th><th>Last scan (PKT)</th></tr></thead>
        <tbody>{agents.length?agents.map(a=>
          <tr key={a.id} className={`rowh${String(a.id)===agent?' sel':''}`}
            style={{cursor:'pointer'}} onClick={()=>pickAgent(String(a.id))}>
            <td style={{fontWeight:600}}>{a.name} <span className="mut mono small">({a.id})</span>
              {a.os&&<div className="small mut">{a.os}{a.status?' · '+a.status:''}</div>}</td>
            <td className="mut">{a.sca?.policy||'—'}</td>
            <td className="mono">{a.sca?a.sca.score+' / '+(a.sca.totalScore??100):'—'}</td>
            <td className="mono" style={{color:'var(--green)'}}>{a.sca?a.sca.passed:'—'}</td>
            <td className="mono" style={{color:'var(--red)'}}>{a.sca?a.sca.failed:'—'}</td>
            <td className="mono mut">{a.sca?a.sca.invalid:'—'}</td>
            <td className="mut small">{a.sca?area.fmtPKT(a.sca.scanTime):'—'}</td></tr>)
          :<tr><td colSpan="7" className="mut" style={{textAlign:'center',padding:24}}>
            No endpoints reported — no SCA policy has been reported yet.</td></tr>}
        </tbody></table>}
      {checks&&<div style={{padding:'12px'}}>
        <h3 style={{fontSize:14}}>Top Failing Checks — {selectedAgent?.name||checks.agentId}</h3>
        <div className="hint" style={{marginBottom:8}}>
          {checks.total} checks evaluated in the latest scan
          {checks.policyName?' · '+checks.policyName:''}; showing the first failing items returned by the backend.</div>
        {checks.failedItems?.length?checks.failedItems.map(c=>
          <div key={c.id} className="kv" style={{cursor:'pointer',padding:'8px 0',
            borderBottom:'1px solid rgba(30,42,68,.6)'}}
            onClick={()=>setCheck(c)} title="View check details">
            <span><span className="mono mut" style={{marginRight:10}}>{c.id}</span>{c.title}</span>
            <Pill cls="p-crit">{c.result||'failed'}</Pill></div>)
        :<div className="small mut">No failing checks reported for this endpoint.</div>}
      </div>}
      {scaData&&agent&&!checks&&!scaErr&&
        <div className="small mut" style={{padding:'0 12px 14px'}}>
          Failing-check detail is unavailable for this endpoint (no benchmark policy returned).</div>}
    </Card>

    <div className="grid" style={{gridTemplateColumns:'1fr 1fr',marginBottom:14}}>
        <Card style={{flex:1}}>
          <div style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}>
            <h3>SCA Benchmark Score</h3><Pill cls="p-mut">{live?.sca?.policy||'SCA policy'}</Pill></div>
          {loading
            ?<div className="small mut" style={{marginTop:14}}>
               <span className="spin" style={{marginRight:9}}/>Loading SCA score…</div>
            :live?.sca
            ?<><div style={{display:'flex',alignItems:'baseline',gap:10,marginTop:12}}>
                <span style={{fontSize:38,fontWeight:800}}>{live.sca.score}<span className="mut" style={{fontSize:19}}>/100</span></span>
                <span className="small mut">{live.sca.agents+' agent(s) scanned, average score'}</span></div>
              <div className="bar" style={{margin:'12px 0 10px'}}>
                <i style={{width:(live.sca.score||0)+'%',background:'linear-gradient(90deg,#14b8a6,#6366f1)'}}/></div>
              <div className="small mut">{live.sca.passed} passed · {live.sca.failed} failed across {live.sca.agents} agent(s)</div></>
            :<div className="small mut" style={{marginTop:14,lineHeight:1.6}}>
               {live?.errors?.sca?('SCA score unavailable: '+live.errors.sca)
                 :loadErr?('SCA score unavailable: '+loadErr)
                 :'No SCA policy reported by any endpoint yet — once an agent runs a benchmark scan, its score appears here.'}</div>}
        </Card>
        <Card style={{flex:1}}>
          <h3>ISO 27001</h3>
          <div className="small mut" style={{lineHeight:1.6,marginTop:7}}>
            {live?.isoNote||(live
              ?(isoNoTags
                ?'No native ISO 27001 rule tags are returned by the backend, so ISO 27001 coverage cannot be computed from alert tags. It is shown as unknown — not 0% — and needs a manual control mapping / evidence summary (see the PDF report).'
                :'ISO 27001 note was not returned by the backend.')
              :'Loading ISO 27001 note...')}</div>
        </Card>
    </div>

    <Card id="compliance-report" style={{marginBottom:14,scrollMarginTop:72}}>
      <div style={{display:'flex',gap:10,flexWrap:'wrap',alignItems:'center'}}>
        <h3>Compliance Report (PDF)</h3>
        <span style={{marginLeft:'auto',display:'flex',gap:10,flexWrap:'wrap',
          alignItems:'center'}}>
          <label className="small mut">Scope{' '}
            <select className="input" style={{width:'auto',display:'inline-block'}}
              value={genScope} onChange={e=>setGenScope(e.target.value)}>
              <option value="all">Overall — all endpoints</option>
              {agents.filter(a=>/^\d{3}$/.test(String(a.id)))
                .map(a=><option key={a.id} value={a.id}>{a.name} ({a.id})</option>)}
            </select></label>
          <Btn grad sm disabled={generating} onClick={generate}
            style={{padding:'8px 16px',fontWeight:700}}>
            {generating?'Generating...':'Generate report'}</Btn>
        </span>
      </div>
      <div className="hint" style={{marginTop:8}}>
        Overall or per-endpoint posture report — frameworks, benchmark baselines,
        top failing checks and vulnerabilities, with the ISO 27001 evidence summary.
        The finished report appears in the list below, ready to download.</div>
      {genStatus&&<div className="small mut" role="status"
        style={{marginTop:10}}>{genStatus}</div>}
      <div style={{marginTop:14}}>
        {reportsErr?<div className="small mut">Report history could not be loaded: {reportsErr}</div>
        :reports.length?<table><thead><tr><th>Report</th><th>Type</th>
            <th>Generated (PKT)</th><th>Size</th><th style={{textAlign:'right'}}>Download</th></tr></thead>
          <tbody>{reports.map(r=>
            <tr key={r.file} className="rowh">
              <td>{r.scopeLabel||r.file}<div className="small mut mono">{r.file}</div></td>
              <td className="mut">{r.kind||'—'}</td>
              <td className="mut small">{area.fmtPKT(r.generatedAt)}</td>
              <td className="mut">{r.sizeBytes!=null?area.fmtBytes(r.sizeBytes):'—'}</td>
              <td style={{textAlign:'right'}}>
                <Btn sm ghost onClick={()=>download(r.file)}>Download PDF</Btn></td></tr>)}
          </tbody></table>
        :<div className="small mut">{reportsLoaded
            ?'No reports generated yet.':'Loading report history…'}</div>}
      </div>
    </Card>

    <div className="grid" style={{gridTemplateColumns:'1fr'}}>
      <Card><h3>Framework Rule Tagging</h3><div className="hint" style={{marginBottom:9}}>Live from framework coverage</div>
        {(live?.frameworks||[]).slice(0,5).map(f=>
          <div key={f.label} className="kv"><span className="mut">{f.label} tagged rules</span>
            <b>{/iso/i.test(f.label||'')&&!f.rulesTagged
              ?'none returned (no native tags)':(f.rulesTagged??'—')}</b></div>)}
        {!live?.frameworks?.length&&<div className="small mut">{live?.errors?.frameworks?('Failed: '+live.errors.frameworks):live?'No framework data returned.':'Loading...'}</div>}</Card>
    </div>

    {fw&&<Modal title={fw.label+' — control coverage'}
      sub={(fw.pct!=null?fw.pct+'% of covered controls active · ':'Coverage unknown · ')+fw.sub}
      onClose={()=>setFw(null)}>
      <div style={{marginTop:16}}>
        <div className="kv"><span className="mut">Controls in ruleset</span>
          <b>{fw.raw.controlsCovered??'—'}</b></div>
        <div className="kv"><span className="mut">Controls active (30d)</span>
          <b>{fw.raw.controlsActive??'—'}</b></div>
        <div className="kv"><span className="mut">Mapped alerts (30d)</span>
          <b>{Number(fw.raw.alerts30d||0).toLocaleString('en-US')}</b></div>
        <div className="kv"><span className="mut">Last activity (PKT)</span>
          <b>{fw.raw.lastActivity?area.fmtPKT(fw.raw.lastActivity):'—'}</b></div>
        <div className="sect">Most active controls</div>
        {(fw.raw.topControls?.length
          ?fw.raw.topControls.map(t=>({label:t.control,alerts:t.alerts}))
          :[]).map(c=>
          <div key={c.label} className="kv" style={{padding:'10px 0',borderBottom:'1px solid rgba(30,42,68,.6)'}}>
            <span>{c.label} — {Number(c.alerts).toLocaleString('en-US')} alerts</span>
            <Pill cls={c.alerts>0?'p-ok':'p-mut'}>
              {c.alerts>0?'Active in 30d':'No alerts in 30d'}</Pill></div>)}
        {!fw.raw.topControls?.length&&
          <div className="small mut">No control activity returned for this framework.</div>}
        <p className="small mut" style={{lineHeight:1.6,marginTop:14}}>
          Coverage is computed from native framework tags on detection rules
          matched against indexed alerts. Activity shows monitoring reach, not certification.</p>
      </div></Modal>}

    {check&&<Modal title={check.title||'Compliance check'}
      sub={'Check '+check.id+' · '+(check.result||'')+
        (checks?.policyName?' · '+checks.policyName:'')+
        (selectedAgent?' · '+selectedAgent.name:'')}
      onClose={()=>setCheck(null)}>
      <div style={{marginTop:14,lineHeight:1.65}} className="small">
        {[['Description',check.description],['Rationale',check.rationale],
          ['Reason',check.reason],['Remediation',check.remediation],
          ['References',check.references]]
          .filter(([,v])=>v).map(([k,v])=>
          <div key={k} style={{marginBottom:13}}>
            <b>{k}</b>
            <p className="mut" style={{whiteSpace:'pre-wrap',wordBreak:'break-word',marginTop:4}}>{v}</p>
          </div>)}
        {![check.description,check.rationale,check.reason,check.remediation,check.references]
          .some(Boolean)&&
          <p className="mut">No further detail was returned for this check.</p>}
      </div></Modal>}
  </>;
}
