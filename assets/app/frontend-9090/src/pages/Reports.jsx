// AI Security Reports (Centralized AI SOC Phase 1): scheduled +
// manual reports from actual aggregation queries, period comparison,
// download (Markdown/PDF/print HTML), retention, schedule link.
// Generalized labels only, no emojis, fixed PKT display.
import React,{useState,useEffect,useCallback} from 'react';
import {Card,Pill,Sev,PageHead,Icon,Donut,BarRow,SEV_COLORS} from '../components/ui.jsx';
import * as soc from '../api/area-soc.js';
import {useApp} from '../App.jsx';

const fmtPKT=t=>{ if(!t)return '—'; const d=new Date(t);
  return isNaN(d)?'—':d.toLocaleString('en-US',{timeZone:'Asia/Karachi',
    month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',
    hour12:false})+' PKT'; };
const num=n=>n===null||n===undefined?'n/a':Number(n).toLocaleString('en-US');
const deltaTxt=d=>d===null||d===undefined?'n/a':(d>0?'+':'')+d+'%';
// datetime-local value is PKT wall time (fixed UTC+5, no DST).
const pktInputToISO=v=>{ if(!v)return null;
  const d=new Date(v+':00Z'); if(isNaN(d))return null;
  return new Date(d.getTime()-5*3600e3).toISOString(); };
const isoToPktInput=iso=>{ const d=new Date(new Date(iso).getTime()+5*3600e3);
  return d.toISOString().slice(0,16); };

function narrativePill(r){
  if(r.narrativeStatus==='ready')return <Pill cls="p-ok">AI narrative ready</Pill>;
  if(r.narrativeStatus==='pending'||r.narrativeStatus==='generating')
    return <Pill cls="p-low">AI narrative generating</Pill>;
  return <Pill cls="p-med">AI narrative offline — retry queued</Pill>;
}

export default function Reports(){
  const {toast,hasPerm,demo}=useApp();
  const canWrite=hasPerm('report:write');
  const [rows,setRows]=useState(null);
  const [settings,setSettings]=useState(null);
  const [model,setModel]=useState(null);
  const [error,setError]=useState('');
  const [kind,setKind]=useState('');
  const [selected,setSelected]=useState(null);
  const [detail,setDetail]=useState(null);
  const [compareIds,setCompareIds]=useState([]);
  const [comparison,setComparison]=useState(null);
  const [busy,setBusy]=useState('');
  const [genKind,setGenKind]=useState('custom');
  const [from,setFrom]=useState(()=>isoToPktInput(new Date(Date.now()-86400e3).toISOString()));
  const [to,setTo]=useState(()=>isoToPktInput(new Date().toISOString()));
  const [retention,setRetention]=useState(90);
  const [maxReports,setMaxReports]=useState(500);

  const load=useCallback(async()=>{
    try{ const r=await soc.getReports(kind);
      setRows(r.reports); setSettings(r.settings); setModel(r.model);
      if(r.settings){ setRetention(r.settings.retentionDays);
        setMaxReports(r.settings.maxReports); }
      setError(''); }
    catch(e){ setError(e.message||'Failed to load reports'); }
  },[kind]);
  useEffect(()=>{ load(); },[load]);

  const openDetail=async(r)=>{
    if(selected===r.id){ setSelected(null); setDetail(null); return; }
    setSelected(r.id); setDetail(null);
    try{ const d=await soc.getReport(r.id); setDetail(d.report); }
    catch(e){ toast('Report load failed: '+e.message,'err'); } };
  const generate=async()=>{
    setBusy('generate');
    try{ const payload={kind:genKind};
      if(genKind==='custom'){ payload.from=pktInputToISO(from);
        payload.to=pktInputToISO(to);
        if(!payload.from||!payload.to||payload.to<=payload.from)
          throw new Error('Pick a valid custom period (PKT)'); }
      const r=await soc.generateReport(payload);
      toast('Report generated: '+num(r.report.summary.totalAlerts)+' alerts'+
        (r.report.narrativeStatus==='offline'
          ?' — AI narrative offline, retry queued':''));
      await load(); setSelected(r.report.id); setDetail(r.report); }
    catch(e){ toast('Generate failed: '+e.message,'err'); }
    finally{ setBusy(''); } };
  const toggleCompare=async(id)=>{
    const next=compareIds.includes(id)
      ?compareIds.filter(x=>x!==id):[...compareIds,id].slice(-2);
    setCompareIds(next); setComparison(null);
    if(next.length===2){
      try{ const r=await soc.compareReports(next[0],next[1]);
        setComparison(r.comparison); }
      catch(e){ toast('Compare failed: '+e.message,'err'); } } };
  const download=async(r,format)=>{
    try{ const d=await soc.downloadReport(r.id,format);
      toast('Downloaded '+d.name); }
    catch(e){ toast('Download failed: '+e.message,'err'); } };
  const remove=async(r)=>{
    if(!window.confirm('Delete this report?'))return;
    try{ await soc.deleteReport(r.id); toast('Report deleted');
      if(selected===r.id){setSelected(null);setDetail(null);} load(); }
    catch(e){ toast('Delete failed: '+e.message,'err'); } };
  const retry=async(r)=>{
    try{ await soc.retryNarrative(r.id);
      toast('AI narrative retry queued'); load(); }
    catch(e){ toast('Retry failed: '+e.message,'err'); } };
  const saveSettings=async()=>{
    setBusy('settings');
    try{ const r=await soc.updateReportSettings(
        {retentionDays:Number(retention),maxReports:Number(maxReports)});
      setSettings(r.settings);
      toast('Retention saved'+(r.purge
        ?` — purged ${r.purge.purgedAged+r.purge.purgedOverCap} old reports`:''));
      load(); }
    catch(e){ toast('Settings failed: '+e.message,'err'); }
    finally{ setBusy(''); } };

  const latest=(rows||[])[0];
  return <div>
    <PageHead title="Security Summary Reports"
      sub="These reports summarize alerts and logs for a chosen period: totals, severity, top threats, affected endpoints, recommendations. Not capture files. All times PKT."/>
    <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
      <Card><div className="small mut">Reports stored</div>
        <div style={{fontSize:26,fontWeight:700}}>{rows?rows.length:'—'}</div></Card>
      <Card><div className="small mut">Latest report alerts</div>
        <div style={{fontSize:26,fontWeight:700}}>
          {latest?num(latest.summary?.totalAlerts):'—'}</div></Card>
      <Card><div className="small mut">AI model</div>
        <div style={{fontSize:17,fontWeight:700,marginTop:6}}>
          {model?(model.name||'not configured'):'—'}</div>
        <div className="small mut">{model
          ?(model.status==='connected'?'Connected'
            :'Offline — statistics still generate, narrative retries')
          :''}</div></Card>
      <Card><div className="small mut">Retention</div>
        <div style={{fontSize:26,fontWeight:700}}>
          {settings?settings.retentionDays+'d':'—'}</div>
        <div className="small mut">max {settings?settings.maxReports:'—'} reports</div></Card>
    </div>

    <Card style={{marginBottom:14}}>
      <div style={{display:'flex',gap:10,flexWrap:'wrap',alignItems:'end'}}>
        <label className="small">Report type<br/>
          <select className="chip realinput" value={genKind}
            onChange={e=>setGenKind(e.target.value)} aria-label="Report type">
            <option value="daily">Daily (last 24h)</option>
            <option value="weekly">Weekly (last 7 days)</option>
            <option value="custom">Custom period</option>
          </select></label>
        {genKind==='custom'&&<>
          <label className="small">From (PKT)<br/>
            <input className="realinput" type="datetime-local" value={from}
              onChange={e=>setFrom(e.target.value)} aria-label="Period from PKT"/></label>
          <label className="small">To (PKT)<br/>
            <input className="realinput" type="datetime-local" value={to}
              onChange={e=>setTo(e.target.value)} aria-label="Period to PKT"/></label>
        </>}
        <button className="btn grad sm" disabled={!canWrite||busy==='generate'}
          onClick={generate} title={canWrite?'Generate report':'Needs report:write'}>
          <Icon name="reports" size={13}/> {busy==='generate'?'Generating…':'Generate report'}</button>
        <span className="small mut" style={{maxWidth:420,lineHeight:1.5}}>
          Report schedules are set in Automation.
          {!canWrite&&' Your role can view reports; generating needs report:write.'}
          {demo&&' Demo data mode: sample reports, labelled demo.'}
        </span>
      </div>
      <div style={{display:'flex',gap:10,flexWrap:'wrap',alignItems:'end',marginTop:14}}>
        <label className="small">Retention days<br/>
          <input className="realinput" type="number" min="1" max="730"
            value={retention} disabled={!canWrite} style={{width:90}}
            onChange={e=>setRetention(e.target.value)} aria-label="Retention days"/></label>
        <label className="small">Max reports<br/>
          <input className="realinput" type="number" min="10" max="5000"
            value={maxReports} disabled={!canWrite} style={{width:90}}
            onChange={e=>setMaxReports(e.target.value)} aria-label="Max reports"/></label>
        <button className="btn sm" disabled={!canWrite||busy==='settings'}
          onClick={saveSettings}>Save retention</button>
        <span className="small mut">Older reports purge automatically
          (age + count caps, disk guard).</span>
      </div>
    </Card>

    {error&&<Card style={{marginBottom:14}}><b>Could not load reports.</b>
      <div className="small mut" style={{marginTop:6}}>{error}</div>
      <button className="btn sm" style={{marginTop:10}} onClick={load}>Retry</button></Card>}
    {!rows&&!error&&<Card><span className="spin" style={{marginRight:10}}/>
      Loading security reports…</Card>}

    {rows&&<Card style={{padding:0,overflow:'hidden',marginBottom:14}}>
      <div style={{padding:'12px 14px',display:'flex',gap:8,flexWrap:'wrap'}}>
        {[['','All'],['daily','Daily'],['weekly','Weekly'],
          ['custom','Custom'],['interval','Interval']].map(([v,l])=>
          <button key={v} className={'btn sm'+(kind===v?' grad':' ghost')}
            onClick={()=>setKind(v)}>{l}</button>)}
        <span className="small mut" style={{alignSelf:'center'}}>
          Tick Compare on two reports for side-by-side deltas.</span>
      </div>
      <div style={{overflowX:'auto'}}>
      <table style={{width:'100%',borderCollapse:'collapse'}}>
        <thead><tr>{['Report','Period (PKT)','Alerts','Critical','AI narrative','Compare','Actions']
          .map(h=><th key={h} style={{textAlign:'left',padding:'10px 14px',fontSize:12,
            textTransform:'uppercase',letterSpacing:'.04em',color:'var(--mut,#8b93a7)'}}>{h}</th>)}
        </tr></thead>
        <tbody>
        {rows.length===0&&<tr><td colSpan={7} style={{padding:18}} className="small mut">
          No reports yet. Generate one above.</td></tr>}
        {rows.map(r=><React.Fragment key={r.id}>
          <tr style={{borderTop:'1px solid var(--border,#1e2a44)'}}>
            <td style={{padding:'12px 14px',minWidth:240}}>
              <div style={{fontWeight:600}}>{r.title}</div>
              <div className="small mut">{r.kind} · {r.trigger}
                {r.scheduleKey?' · '+r.scheduleKey:''} · generated {fmtPKT(r.generatedAt)}</div>
            </td>
            <td className="small" style={{padding:'12px 14px',whiteSpace:'nowrap'}}>
              {fmtPKT(r.periodStart)}<br/>to {fmtPKT(r.periodEnd)}</td>
            <td style={{padding:'12px 14px',fontWeight:700}}>{num(r.summary?.totalAlerts)}</td>
            <td style={{padding:'12px 14px',color:'var(--red)',fontWeight:700}}>
              {num(r.summary?.severity?.critical)}</td>
            <td style={{padding:'12px 14px',whiteSpace:'nowrap'}}>{narrativePill(r)}</td>
            <td style={{padding:'12px 14px'}}>
              <input type="checkbox" aria-label={'Compare '+r.title}
                checked={compareIds.includes(r.id)}
                onChange={()=>toggleCompare(r.id)}/></td>
            <td style={{padding:'12px 14px',whiteSpace:'nowrap'}}>
              <button className="btn sm" onClick={()=>openDetail(r)}>
                {selected===r.id?'Close':'View'}</button>{' '}
              <button className="btn sm ghost" onClick={()=>download(r,'md')}>MD</button>{' '}
              <button className="btn sm ghost" onClick={()=>download(r,'pdf')}>PDF</button>{' '}
              <button className="btn sm ghost" onClick={()=>download(r,'html')}>Print HTML</button>{' '}
              {r.narrativeStatus!=='ready'&&canWrite&&
                <button className="btn sm ghost" onClick={()=>retry(r)}>Retry AI</button>}{' '}
              {canWrite&&<button className="btn sm ghost" onClick={()=>remove(r)}
                style={{color:'var(--red)'}}>Delete</button>}
            </td>
          </tr>
          {selected===r.id&&<tr style={{borderTop:'1px solid var(--border,#1e2a44)'}}>
            <td colSpan={7} style={{padding:'16px',background:'rgba(99,102,241,.05)'}}>
              {!detail&&<span className="small mut">
                <span className="spin" style={{marginRight:8}}/>Loading report…</span>}
              {detail&&detail.id===r.id&&<ReportDetail r={detail}/>}
            </td></tr>}
        </React.Fragment>)}
        </tbody>
      </table></div>
    </Card>}

    {comparison&&<Card>
      <h3 style={{marginTop:0}}>Period comparison</h3>
      <div className="small mut" style={{marginBottom:10}}>
        A: {comparison.a.title}<br/>B: {comparison.b.title}<br/>
        Delta = B minus A.</div>
      <table style={{width:'100%',borderCollapse:'collapse'}}>
        <thead><tr>{['Metric','A','B','Delta','Delta %'].map(h=>
          <th key={h} className="small mut" style={{textAlign:'left',padding:'6px 8px'}}>{h}</th>)}
        </tr></thead>
        <tbody>
        {[['Total alerts','totalAlerts'],['Total events','totalEvents'],
          ['Critical','critical'],['High','high'],['Medium','medium'],
          ['Low','low'],['Malware/exploit','malwareExploit'],
          ['Authentication failures','authFailures']].map(([label,key])=>{
          const m=comparison.metrics[key]; return <tr key={key}
            style={{borderTop:'1px solid var(--border,#1e2a44)'}}>
            <td style={{padding:'6px 8px'}}>{label}</td>
            <td style={{padding:'6px 8px'}}>{num(m.a)}</td>
            <td style={{padding:'6px 8px'}}>{num(m.b)}</td>
            <td style={{padding:'6px 8px',fontWeight:700}}>
              {m.delta===null?'n/a':(m.delta>0?'+':'')+num(m.delta)}</td>
            <td style={{padding:'6px 8px'}}>{deltaTxt(m.deltaPct)}</td></tr>; })}
        </tbody></table>
    </Card>}
  </div>;
}

function ReportDetail({r}){
  const s=r.stats||{};
  const sev=s.severity||{critical:0,high:0,medium:0,low:0};
  const total=Math.max(1,(sev.critical||0)+(sev.high||0)+(sev.medium||0)+(sev.low||0));
  const bars=(rows,color)=>(rows||[]).length
    ?rows.map(x=><BarRow key={x.key} label={x.key} val={x.count}
        max={Math.max(...rows.map(y=>y.count),1)} color={color} w="220px"/>)
    :<div className="small mut">None in period.</div>;
  const trendRows=[['Total alerts',s.trend?.totalAlerts],
    ['Total events',s.trend?.totalEvents],
    ['Critical',s.trend?.severity?.critical],
    ['High',s.trend?.severity?.high],
    ['Malware/exploit',s.trend?.malwareExploit],
    ['Authentication failures',s.trend?.authFailures]];
  return <div>
    <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:12}}>
      {[['Total events',num(s.totalEvents)],['Total alerts',num(s.totalAlerts)],
        ['Malware / exploit',num(s.malwareExploit)],
        ['Authentication failures',num(s.authFailures)]].map(([l,v])=>
        <div key={l}><div className="small mut">{l}</div>
          <div style={{fontSize:22,fontWeight:700}}>{v}</div></div>)}
    </div>
    <div className="grid" style={{gridTemplateColumns:'260px 1fr 1fr',gap:18,marginBottom:12}}>
      <div><b className="small">Severity breakdown</b>
        <Donut center={num(total===1&&!(sev.critical||sev.high||sev.medium||sev.low)?0:total)} sub="alerts" segs={[
          [sev.critical/total*100,SEV_COLORS.Critical],
          [sev.high/total*100,SEV_COLORS.High],
          [sev.medium/total*100,SEV_COLORS.Medium],
          [sev.low/total*100,SEV_COLORS.Low]]}/>
        <div className="small mut" style={{lineHeight:1.7}}>
          Critical {num(sev.critical)} · High {num(sev.high)}<br/>
          Medium {num(sev.medium)} · Low {num(sev.low)}<br/>
          {s.meta?.severityMapping}</div></div>
      <div><b className="small">Most frequent threats</b>
        {bars(s.topThreats,SEV_COLORS.Critical)}</div>
      <div><b className="small">Most affected endpoints</b>
        {bars(s.affectedEndpoints,'#2dd4bf')}
        <b className="small" style={{display:'block',marginTop:12}}>
          Suspicious source IPs</b>
        {bars(s.suspiciousIps,SEV_COLORS.High)}</div>
    </div>
    <div className="grid" style={{gridTemplateColumns:'1fr 1fr 1fr',gap:18,marginBottom:12}}>
      <div><b className="small">Trend vs previous period</b>
        <table style={{width:'100%',borderCollapse:'collapse',marginTop:6}}>
          <tbody>{trendRows.map(([label,t])=>t&&<tr key={label}>
            <td className="small" style={{padding:'4px 6px'}}>{label}</td>
            <td className="small" style={{padding:'4px 6px'}}>{num(t.current)}</td>
            <td className="small mut" style={{padding:'4px 6px'}}>prev {num(t.previous)}</td>
            <td className="small" style={{padding:'4px 6px',fontWeight:700,
              color:t.deltaPct>0?'var(--red)':t.deltaPct<0?'var(--teal)':'inherit'}}>
              {deltaTxt(t.deltaPct)}</td></tr>)}</tbody></table></div>
      <div><b className="small">Top domains (sampled DNS)</b>
        <div className="small mut" style={{margin:'4px 0'}}>
          Sampled {num(s.dns?.sampled)} of {num(s.dns?.totalDnsEvents)} DNS events.</div>
        {bars(s.dns?.topDomains,'#818cf8')}</div>
      <div><b className="small">Emerging + false positives</b>
        <div className="small" style={{lineHeight:1.7,marginTop:6}}>
          New rules first seen: {s.emerging?.newRules?.length
            ?s.emerging.newRules.map(x=>(x.label||x.id)+' ('+num(x.count)+')').join('; ')
            :'none among top 100 rules'}<br/>
          New source IPs: {s.emerging?.newSrcIps?.length
            ?s.emerging.newSrcIps.map(x=>x.key).join(', '):'none'}<br/>
          AI verdicts in period: {s.aiVerdicts?.configured
            ?num(s.aiVerdicts.inPeriod)+' (benign '+num(s.aiVerdicts.benign)+
             ', disputed '+num(s.aiVerdicts.disputed)+
             ', low-confidence '+num(s.aiVerdicts.lowConfidence)+')'
            :'gateway not configured'}<br/>
          Peak hour: {s.repeatedPatterns?.peakHour
            ?fmtPKT(s.repeatedPatterns.peakHour.hour)+' ('+
             num(s.repeatedPatterns.peakHour.count)+' alerts)':'—'}<br/>
          Dominant rule share: {s.repeatedPatterns?.topRuleSharePct ?? '—'}%
        </div></div>
    </div>
    <b className="small">Recommended actions</b>
    <ul className="small" style={{lineHeight:1.7,margin:'6px 0 12px',paddingLeft:18}}>
      {(s.recommendations||[]).map((x,i)=><li key={i}>
        <Sev s={x.priority}/>{' '}
        {x.action} <span className="mut">Evidence: {x.evidence}</span></li>)}
    </ul>
    <b className="small">AI narrative</b>
    {r.narrativeStatus==='ready'&&r.narrative
      ?<div className="small" style={{lineHeight:1.7,marginTop:6,whiteSpace:'pre-wrap'}}>
         <span className="mut">AI-generated by {r.narrativeModel||'the configured 8B model'} at {fmtPKT(r.narrativeAt)} from the aggregates above.</span>
         {'\n'}{r.narrative}</div>
      :<div className="small" style={{lineHeight:1.7,marginTop:6}}>
         AI narrative offline — statistics above are real query results;
         the narrative retries automatically when the model host returns.
         {r.narrativeNextRetryAt&&<> Next retry {fmtPKT(r.narrativeNextRetryAt)}.</>}
         {r.narrativeError&&<div className="mut">{r.narrativeError}</div>}</div>}
    <div className="small mut" style={{marginTop:10}}>{s.meta?.generatedFrom}</div>
  </div>;
}
