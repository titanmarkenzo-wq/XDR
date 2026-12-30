import React,{useState,useEffect} from 'react';
import {peek,remember} from '../api/cache.js';
import {Card,Chip,Pill,Sev,PageHead,DonutLegend,SEV_COLORS} from '../components/ui.jsx';
import * as api from '../api/mock.js';
import {Pager} from './Network.jsx';

const PAGE_SIZE=10;
const SEVS=['Critical','High','Medium','Low','Unknown'];
const sevColor=k=>SEV_COLORS[k]||'#8a97ad';
const sevCount=(bySev,k)=>bySev?.[k]??bySev?.[k.toLowerCase()]??
  (k==='Unknown'?(bySev?.['-']||0):0);

export default function Vulnerabilities(){
  // Two independent scopes (Titan 2026-12-29): summaryAgent drives only the
  // cards/donut/by-endpoint summary above; tableAgent drives only the
  // Detected CVEs table below. Changing one never changes the other.
  const [summaryAgent,setSummaryAgent]=useState('');
  const [tableAgent,setTableAgent]=useState('');
  const [data,setData]=useState(()=>peek('page:vulns'));
  const [tableData,setTableData]=useState(null);
  const [sevF,setSevF]=useState('All');
  const [sel,setSel]=useState(null);
  const [page,setPage]=useState(0);
  const [loading,setLoading]=useState(false);
  const [roster,setRoster]=useState([]);
  useEffect(()=>{ const ac=new AbortController();
    api.getEndpoints({signal:ac.signal}).then(d=>setRoster(d?.eps||[])).catch(()=>{});
    return ()=>ac.abort(); },[]);
  // Summary fetch: all agents, unfiltered — byAgent carries per-agent totals
  // and severity splits, so summary scope is applied client-side.
  useEffect(()=>{ const ac=new AbortController();
    api.getVulnerabilities({agent:'',severity:'',signal:ac.signal}).then(d=>{
      setData(d); remember('page:vulns',d);}).catch(()=>{});
    return ()=>ac.abort(); },[]);
  // Table fetch: only the table endpoint + severity filter.
  useEffect(()=>{ const ac=new AbortController(); setLoading(true);
    api.getVulnerabilities({agent:tableAgent,severity:sevF==='All'?'':sevF,signal:ac.signal}).then(d=>{
      setTableData(d); setSel(d.items?.[0]||null); setPage(0); setLoading(false);})
      .catch(()=>setLoading(false));
    return ()=>ac.abort(); },[tableAgent,sevF]);

  // Card/donut counts scope to the selected agent (or all agents).
  const scopedAgents=(data?.byAgent||[]).filter(a=>!summaryAgent||String(a.agentId)===summaryAgent);
  const bySev={};
  scopedAgents.forEach(a=>SEVS.forEach(k=>bySev[k]=(bySev[k]||0)+sevCount(a.bySeverity,k)));
  const total=summaryAgent?scopedAgents.reduce((n,a)=>n+(a.total||0),0)
    :(scopedAgents.reduce((n,a)=>n+(a.total||0),0)||data?.total||0);
  // Endpoint dropdown options: every roster agent (even with zero CVEs,
  // like the old dashboard) merged with agents present in the feed.
  const endpointOptions=(()=>{ const m=new Map();
    (data?.byAgent||[]).forEach(a=>m.set(String(a.agentId),
      {agentId:String(a.agentId),agentName:a.agentName||'',total:a.total||0}));
    roster.forEach(e=>{ const id=String(e.id||'');
      if(id&&!m.has(id))m.set(id,{agentId:id,agentName:e.name||'',total:0}); });
    return [...m.values()].sort((a,b)=>a.agentId.localeCompare(b.agentId)); })();
  const selectSummaryAgent=id=>setSummaryAgent(id);
  const selectTableAgent=id=>{ setTableAgent(id); setPage(0); };
  const items=tableData?.items||[];
  const filteredTotal=tableData?.filteredTotal??items.length;
  const pageRows=items.slice(page*PAGE_SIZE,page*PAGE_SIZE+PAGE_SIZE);
  const pages=Math.max(1,Math.ceil(items.length/PAGE_SIZE));
  const kevCount=items.filter(v=>v.kev).length;
  const agentLabel=a=>a.agentName?`${a.agentId} · ${a.agentName}`:a.agentId;

  return <>
    <PageHead title="Vulnerabilities"
      sub="Package inventory matched against the vulnerability feed · live"/>
    <div style={{display:'flex',gap:8,alignItems:'center',marginBottom:14,flexWrap:'wrap'}}>
      <span className="small mut" style={{fontWeight:600}}>Summary scope:</span>
      <Chip on={!summaryAgent} onClick={()=>selectSummaryAgent('')}>All agents</Chip>
      {(data?.byAgent||[]).map(a=>
        <Chip key={a.agentId} on={summaryAgent===String(a.agentId)}
          onClick={()=>selectSummaryAgent(String(a.agentId))}>
          {agentLabel(a)} ({Number(a.total).toLocaleString('en-US')})</Chip>)}
      {loading&&<span className="small mut">Loading…</span>}
    </div>
    <div className="grid" style={{gridTemplateColumns:'repeat(6,1fr)',marginBottom:14}}>
      <Card className="metric"><div className="lab">Total CVEs</div>
        <div className="val">{data?Number(total).toLocaleString('en-US'):'—'}</div>
        <div className="foot">{summaryAgent?`Agent ${summaryAgent} only`:`Across ${(data?.byAgent||[]).length} agent(s)`}</div></Card>
      {SEVS.map(k=>
        <Card key={k} className="metric clickable" onClick={()=>{setSevF(sevF===k?'All':k);setPage(0);}}>
          <div className="lab"><span style={{width:8,height:8,borderRadius:'50%',
            background:sevColor(k),display:'inline-block'}}/>{k}</div>
          <div className="val" style={{color:sevColor(k)}}>
            {data?Number(bySev[k]||0).toLocaleString('en-US'):'—'}</div>
          <div className="foot">{sevF===k?'Filter active — click to clear':
            k==='Unknown'?'Unscored in feed · click to filter table':'Click to filter table'}</div></Card>)}
    </div>
    <div className="grid" style={{gridTemplateColumns:'1fr 1fr',marginBottom:14}}>
      <Card><h3>Severity distribution</h3>
        <div className="hint">{summaryAgent?`Agent ${summaryAgent}`:'All agents'}, current feed
          {bySev.Unknown?` · Unknown = unscored in feed`:''}</div>
        <DonutLegend rows={SEVS.map(k=>[k,bySev[k]||0])}
          colors={SEVS.map(sevColor)}
          center={data?Number(total).toLocaleString('en-US'):'—'}
          sub="CVEs"/></Card>
      <Card><h3>CVEs by endpoint</h3><div className="hint">Click an agent to scope the summary cards and chart only — the table below has its own endpoint filter</div>
        <div style={{marginTop:8}}>
          {(data?.byAgent||[]).length?(data.byAgent).map(a=>
            <div key={a.agentId} className="kv" style={{cursor:'pointer',
              fontWeight:summaryAgent===String(a.agentId)?700:400}}
              onClick={()=>selectSummaryAgent(String(a.agentId))}>
              <span className="mono">{agentLabel(a)}{summaryAgent===String(a.agentId)?' (selected)':''}</span>
              <b>{Number(a.total).toLocaleString('en-US')}</b></div>)
           :<div className="small mut">No per-agent data returned</div>}
          {summaryAgent&&<Chip on style={{marginTop:8}} onClick={()=>selectSummaryAgent('')}>Summary: agent {summaryAgent} — clear</Chip>}
        </div></Card>
    </div>
    <div className="split-sticky" style={{display:'grid',gridTemplateColumns:'minmax(0,1fr) 400px',gap:18}}>
      <Card style={{padding:'14px 6px 4px'}}>
        <div style={{display:'flex',alignItems:'center',gap:9,padding:'0 12px 10px',flexWrap:'wrap'}}>
          <h3>Detected CVEs by endpoint{sevF!=='All'?` — ${sevF}`:''}</h3>
          <span className="small mut">
            {Number(filteredTotal).toLocaleString('en-US')} matching
            {items.length<filteredTotal?` · top ${items.length} shown`:''}
            {' · '}{kevCount} known-exploited in list</span>
          <label className="small mut" style={{marginLeft:'auto',display:'flex',
            alignItems:'center',gap:6,fontWeight:600}}>Endpoint
            <select data-testid="endpoint-filter" aria-label="Endpoint"
              value={tableAgent} onChange={e=>selectTableAgent(e.target.value)}
              style={{background:'var(--surface,#101a2e)',color:'inherit',
                border:'1px solid var(--border,#26324d)',borderRadius:8,
                padding:'5px 8px',font:'inherit'}}>
              <option value="">All endpoints</option>
              {endpointOptions.map(a=>
                <option key={a.agentId} value={a.agentId}>
                  {a.agentId}{a.agentName?` · ${a.agentName}`:''} ({Number(a.total).toLocaleString('en-US')})
                </option>)}
            </select></label>
          <span style={{display:'flex',gap:8}}>
            {['All',...SEVS].map(k=>
              <Chip key={k} on={sevF===k} onClick={()=>{setSevF(k);setPage(0);}}>{k}</Chip>)}
          </span></div>
        <table><thead><tr><th style={{width:170}}>CVE</th><th>Package</th>
          <th style={{width:110}}>Severity</th><th style={{width:70}}>Score</th>
          <th style={{width:150}}>Endpoint</th><th style={{width:90}}>KEV</th></tr></thead>
        <tbody>{pageRows.length?pageRows.map((v,i)=>
          <tr key={v.cve+i} className={`rowh${sel&&sel.cve===v.cve&&sel.packageName===v.packageName?' sel':''}`}
              style={{cursor:'pointer'}} onClick={()=>setSel(v)}>
            <td className="mono" style={{fontWeight:600}}>{v.cve}</td>
            <td>{v.packageName} <span className="mut">{v.packageVersion}</span></td>
            <td><Sev s={v.severity}/></td>
            <td className="mono">{v.score??'—'}</td>
            <td className="mono small">{v.agentName||v.agentId}</td>
            <td>{v.kev?<Pill cls="p-crit">KEV</Pill>:<span className="mut">—</span>}</td></tr>)
          :<tr><td colSpan="6" className="mut" style={{textAlign:'center',padding:24}}>
            {loading?'Loading vulnerabilities…':tableAgent&&filteredTotal===0
              ?'No vulnerabilities recorded for this endpoint.'
              :tableData?'No CVEs match this filter.':'Loading vulnerabilities...'}</td></tr>}</tbody></table>
        <Pager page={page} pages={pages} total={items.length} setPage={setPage}/>
      </Card>
      {sel&&<aside className="drawer">
        <div style={{display:'flex',gap:9,alignItems:'center'}}>
          <Sev s={sel.severity}/>{sel.kev&&<Pill cls="p-crit">Known exploited</Pill>}
          <span className="small mut" style={{marginLeft:'auto'}}>
            CVSS {sel.score??'—'}{sel.scoreVersion?` (v${sel.scoreVersion})`:''}</span></div>
        <h2 style={{fontSize:18,marginTop:12}}>{sel.cve}</h2>
        <div className="small mut" style={{marginTop:5}}>
          {sel.packageName} {sel.packageVersion} · {sel.agentName||sel.agentId}</div>
        <div className="sect">Summary</div>
        <p className="small" style={{lineHeight:1.65,color:'#c4d0e4'}}>
          {sel.title||sel.description||'No description in the vulnerability feed.'}</p>
        {sel.description&&sel.title&&<p className="small mut" style={{lineHeight:1.65,marginTop:8}}>{sel.description}</p>}
        <div className="sect">Detail</div>
        {[['Status',sel.status||'Not in feed'],
          ['Fixed in',sel.fixedIn||'Not in feed'],
          ['CWE',sel.cwe||'Not in feed'],
          ['Published',sel.published||'Not in feed'],
          ['Detected',sel.detectedAt],
          ['Category',sel.category||'Not in feed'],
          ['KEV added',sel.kevDate||(sel.kev?'—':'Not in KEV catalog')]]
          .map(r=><div key={r[0]} className="kv"><span className="k">{r[0]}</span><span>{r[1]}</span></div>)}
        {sel.reference&&<p className="small" style={{marginTop:12,wordBreak:'break-all'}}>
          {String(sel.reference).split(',').map(u=>u.trim()).filter(Boolean).map((u,i)=>
            <span key={i} style={{display:'block'}}>
              <a href={u} target="_blank" rel="noreferrer">Advisory reference{String(sel.reference).includes(',')?` ${i+1}`:''}</a></span>)}
        </p>}
      </aside>}
    </div>
  </>;
}
