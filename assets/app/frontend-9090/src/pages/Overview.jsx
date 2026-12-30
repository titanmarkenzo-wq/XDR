import React,{useState,useEffect} from 'react';
import {Card,Pill,Sev,PageHead,StackedBars,HourBars,
  DonutLegend,BarList,SEV_COLORS,Icon,Btn} from '../components/ui.jsx';
import {useApp} from '../App.jsx';
import * as shell from '../api/area-shell.js';
import {peek,remember} from '../api/cache.js';

const num=n=>Number(n||0).toLocaleString('en-US');

export default function Overview(){
  const {nav,toast,range,canAccess,demo,paused,refresh}=useApp();
  const [data,setData]=useState(()=>peek('overview:'+range)||shell.emptyOverview(range));
  const [loaded,setLoaded]=useState(()=>!!peek('overview:'+range));
  const [loadError,setLoadError]=useState('');
  const [streamState,setStreamState]=useState('off'); // off|open|error
  const [tick,setTick]=useState(0);
  const rangeLabel=shell.RANGE_LABELS[range]||range;

  // A slow/timed-out part must not blank what we already know:
  // partial renders keep last-known services/metrics/feed until
  // the real part lands (errors still surface in the banner).
  const mergeKeep=(prev,next)=>{
    if(!prev?.generatedAt)return next;
    const out={...next};
    if(!Object.keys(out.services||{}).length
      &&Object.keys(prev.services||{}).length)out.services=prev.services;
    if(!out.feed?.length&&prev.feed?.length)out.feed=prev.feed;
    out.metrics=out.metrics.map((m,i)=>
      m[1]==='—'&&prev.metrics?.[i]?.[1]!=='—'?prev.metrics[i]:m);
    if(!out.totalAlerts&&prev.totalAlerts)out.totalAlerts=prev.totalAlerts;
    if(!out.workload?.length&&prev.workload?.length&&next.errors?.breakdown)
      out.workload=prev.workload;
    if(!Object.keys(out.casesByPriority||{}).length
      &&Object.keys(prev.casesByPriority||{}).length&&next.errors?.breakdown)
      out.casesByPriority=prev.casesByPriority;
    return out; };
  useEffect(()=>{ const ac=new AbortController();
    shell.getOverviewRange(range,{signal:ac.signal,force:tick>0,
        onPartial:d=>{if(ac.signal.aborted)return;
          setData(prev=>{const merged=mergeKeep(prev,d);
            remember('overview:'+range,merged);return merged;});}})
      .then(d=>{setData(prev=>{const merged=mergeKeep(prev,d);
          remember('overview:'+range,merged);return merged;});
        setLoaded(true);setLoadError('');})
      .catch(e=>{ if(!ac.signal.aborted)
        setLoadError(shell.friendlyError(e)); });
    return ()=>ac.abort(); },[range,tick]);
  // Refresh selector is real: Off = no polling, Live = SSE stream,
  // otherwise a plain interval at the chosen period. Pause stops both.
  useEffect(()=>{ if(paused||refresh==='Off'||refresh==='Live')return;
    const ms={'30s':30000,'1m':60000,'5m':300000,'15m':900000}[refresh];
    if(!ms)return;
    const i=setInterval(()=>setTick(t=>t+1),ms);
    return ()=>clearInterval(i); },[paused,refresh]);
  useEffect(()=>{ if(paused||refresh!=='Live'||demo){
      setStreamState('off'); return; }
    setStreamState('error');
    const close=shell.openDashboardStream(range,
      summary=>setData(d=>d?{...d,...summary}:d),
      state=>setStreamState(state));
    return close; },[paused,refresh,range,demo]);

  if(!loaded&&loadError&&!data.generatedAt)return <div className="card" style={{maxWidth:560,margin:'40px auto',padding:26}}>
    <h3 style={{marginBottom:8}}>Overview data unavailable</h3>
    <div className="small mut" style={{lineHeight:1.6,marginBottom:16}}>{loadError}</div>
    <Btn grad sm onClick={()=>{setLoadError('');setLoaded(false);setTick(t=>t+1);}}>Retry</Btn></div>;
  const partialErrors=Object.entries(data.errors||{});
  const bs=data.bySeverity||{};
  const sevTot=['Critical','High','Medium','Low'].reduce((n,k)=>n+(bs[k]||0),0)||1;
  const cases=data.casesByPriority||{};
  const ep=data.endpointsStatus;
  const net=data.network||{};
  const netRows=[['DNS queries',net.dns],['NXDOMAIN',net.nxdomain],
    ['TLS connections',net.tls],['IDS flows',net.idsFlows],
    ['IDS alerts',net.idsAlerts],['Blocked actions',net.blocked]]
    .filter(r=>r[1]!=null);
  const serviceRows=Object.entries(data.services||{});
  const isHealthy=v=>/ok|healthy|up|running|connected/i.test(String(v));
  const healthyCount=serviceRows.filter(h=>isHealthy(h[1])).length;
  const healthPill=!serviceRows.length
    ?<Pill cls="p-mut">No data</Pill>
    :healthyCount===serviceRows.length
      ?<Pill cls="p-ok">All {serviceRows.length} services healthy</Pill>
      :<Pill cls="p-med">{healthyCount} of {serviceRows.length} services healthy</Pill>;
  const bucketLabel=i=>{const b=data.timelineBuckets?.[i];
    return b?.t?String(b.t).slice(5,16).replace('T',' '):'';};

  return <>
    <PageHead title="Security Overview"
      sub={`Live posture across endpoints, network and identity · ${rangeLabel}${loaded?'':' · loading data…'}`}
      />
    {!!partialErrors.length&&<div className="card" role="status"
      style={{marginBottom:14,padding:'11px 16px',borderColor:'rgba(251,191,36,.45)'}}>
      <span className="small" style={{color:'var(--amber)',fontWeight:650}}>
        Partial data — </span>
      <span className="small mut">{partialErrors
        .map(([k,v])=>`${k}: ${v}`).join(' · ')}</span>
      <Btn sm ghost onClick={()=>{setLoadError('');setTick(t=>t+1);}} style={{marginLeft:12}}>Retry</Btn>
    </div>}
    <div className="grid" style={{gridTemplateColumns:'repeat(6,1fr)',marginBottom:14}}>
      {data.metrics.map(m=>
        <Card key={m[0]} className={canAccess(m[4])?'metric clickable':'metric'} style={{padding:'15px 16px'}} onClick={()=>{if(canAccess(m[4]))nav(m[4]);}}>
          <div className="lab"><span style={{width:8,height:8,borderRadius:'50%',background:m[3],display:'inline-block'}}/>{m[0]}</div>
          <div className="val">{m[1]}</div><div className="foot">{m[2]}</div></Card>)}
    </div>

    {/* Row 1 — activity trend, severity, MITRE */}
    <div className="grid" style={{gridTemplateColumns:'1.55fr 1fr 1.25fr',marginBottom:14}}>
      <Card>
        <div style={{display:'flex',justifyContent:'space-between'}}><h3>Alert activity</h3><span className="small mut">{range}</span></div>
        <div className="hint" style={{marginBottom:8}}>Stacked by severity · {rangeLabel}</div>
        <StackedBars buckets={data.timelineBuckets}/>
        <div style={{display:'flex',justifyContent:'space-between'}} className="small mut">
          <span>{bucketLabel(0)||rangeLabel}</span>
          <span>{bucketLabel(Math.floor((data.timelineBuckets?.length||1)/2))}</span>
          <span>Now</span></div>
        <div style={{display:'flex',gap:14,marginTop:8}} className="small mut">
          {['Critical','High','Medium','Low'].map(k=>
            <span key={k}><span style={{display:'inline-block',width:9,height:9,borderRadius:3,
              background:SEV_COLORS[k],marginRight:6}}/>{k}</span>)}
        </div>
      </Card>
      <Card><h3>Severity distribution</h3><div className="hint">Share of indexed alerts</div>
        <DonutLegend rows={['Critical','High','Medium','Low'].map(k=>[k,bs[k]||0])}
          colors={['Critical','High','Medium','Low'].map(k=>SEV_COLORS[k])}
          center={num(['Critical','High','Medium','Low']
            .reduce((n,k)=>n+(bs[k]||0),0))}
          sub="total alerts"/>
      </Card>
      <Card><h3>Top MITRE ATT&amp;CK tactics</h3>
        <div className="hint" style={{marginBottom:8}}>Mapped detections, {rangeLabel}</div>
        <BarList rows={data.mitre} w="150px" empty="No MITRE tags in window"/>
      </Card>
    </div>

    {/* Row 2 — source, cases, endpoints, hourly */}
    <div className="grid" style={{gridTemplateColumns:'1fr 1fr 1fr 1.3fr',marginBottom:14}}>
      <Card><h3>Alerts by source</h3><div className="hint">Detection engine vs network sensors</div>
        <DonutLegend rows={data.bySource} sub="alerts"/></Card>
      <Card><h3>Cases by priority</h3><div className="hint">Case Management workload</div>
        {Object.keys(cases).length
          ?<DonutLegend rows={['Critical','High','Medium','Low']
              .filter(k=>cases[k]!=null).map(k=>[k,cases[k]||0])
              .concat(Object.entries(cases)
                .filter(([k])=>!['Critical','High','Medium','Low'].includes(k)))}
            colors={['Critical','High','Medium','Low']
              .filter(k=>cases[k]!=null).map(k=>SEV_COLORS[k])
              .concat(['#818cf8','#2dd4bf','#f59e0b'])} sub="cases"/>
          :<div className="small mut" style={{padding:'18px 0'}}>
            {data.errors?.breakdown
              ?'Case priority unavailable: '+data.errors.breakdown
              :loaded?'No cases by priority returned':'Loading case priorities…'}</div>}</Card>
      <Card><h3>Endpoint status</h3><div className="hint">Agent check-in health</div>
        {ep?<DonutLegend rows={[['Online',ep.online||0],['Offline',ep.offline||0]]}
            colors={['#34d399','#64748e']} sub="endpoints"/>
          :<div className="small mut" style={{padding:'18px 0'}}>
            {data.errors?.breakdown
              ?'Endpoint status unavailable: '+data.errors.breakdown
              :loaded?'No endpoint status returned':'Loading endpoint status…'}</div>}</Card>
      <Card><h3>Alerts by hour</h3><div className="hint">Hour-of-day pattern, {rangeLabel}</div>
        <div style={{marginTop:8}}><HourBars hours={data.alertsByHour}/></div></Card>
    </div>

    {/* Row 3 — top rules, top endpoints, network snapshot */}
    <div className="grid" style={{gridTemplateColumns:'1fr 1fr 1.3fr',marginBottom:14}}>
      <Card><h3>Top detection rules</h3>
        <div className="hint" style={{marginBottom:8}}>Most triggered rule IDs</div>
        <BarList rows={data.topRules} w="90px"
          color="linear-gradient(90deg,#f59e0b,#f87171)"/></Card>
      <Card><h3>Top endpoints by alerts</h3>
        <div className="hint" style={{marginBottom:8}}>Noisiest hosts in window</div>
        <BarList rows={data.topEndpoints} w="150px"
          color="linear-gradient(90deg,#38bdf8,#6366f1)"/></Card>
      <Card><h3>Network snapshot</h3>
        <div className="hint" style={{marginBottom:8}}>Network Monitor + Network IDS, {rangeLabel}</div>
        {netRows.length
          ?<div className="grid" style={{gridTemplateColumns:'repeat(3,1fr)',gap:'10px 18px'}}>
            {netRows.map(r=><div key={r[0]}>
              <div style={{fontSize:21,fontWeight:750}}>{num(r[1])}</div>
              <div className="small mut">{r[0]}</div></div>)}
          </div>
          :<div className="small mut">No network counters returned</div>}
        {!!net.protocols?.length&&<div style={{marginTop:12}}>
          <BarList rows={net.protocols} w="70px" color="#818cf8"/></div>}
      </Card>
    </div>

    {/* Row 4 — threat analytics: source IPs, rule groups, users, workload */}
    <div className="grid" style={{gridTemplateColumns:'1fr 1fr 1fr 1.3fr',marginBottom:14}}>
      <Card><h3>Top source IPs</h3>
        <div className="hint" style={{marginBottom:8}}>Alert sources, {rangeLabel}</div>
        <BarList rows={data.topSourceIps} w="120px"
          color="linear-gradient(90deg,#f87171,#a855f7)"/></Card>
      <Card><h3>Rule groups</h3>
        <div className="hint" style={{marginBottom:8}}>Detection content families</div>
        <BarList rows={data.ruleGroups} w="120px"/></Card>
      <Card><h3>Decoders</h3>
        <div className="hint" style={{marginBottom:8}}>Log sources by volume</div>
        <BarList rows={data.decoders} w="120px"
          color="linear-gradient(90deg,#2dd4bf,#38bdf8)"/></Card>
      <Card><h3>Analyst workload</h3>
        <div className="hint" style={{marginBottom:8}}>
          Open cases by assignee{data.unassigned!=null?` · ${data.unassigned} unassigned`:''}</div>
        {(data.workload||[]).length
          ?data.workload.slice(0,5).map(w=>
            <div key={w.name} className="kv"><span>{w.name}
              <span className="mut small"> · {w.role||''}</span></span>
              <b>{w.open} open{w.critical?` · ${w.critical} critical`:''}</b></div>)
          :<div className="small mut">{data.errors?.breakdown
              ?'Analyst workload unavailable: '+data.errors.breakdown
              :loaded?'No analyst workload returned'
              :'Loading analyst workload…'}</div>}
        {!!data.topUsers?.length&&<div style={{marginTop:10}}>
          <div className="small mut" style={{fontWeight:650,marginBottom:4}}>Top users in alerts</div>
          <BarList rows={data.topUsers.slice(0,3)} w="110px" color="#a855f7"/></div>}
      </Card>
    </div>

    {/* Row 5 — live feed + system health */}
    <div className="grid" style={{gridTemplateColumns:'1.55fr 1fr'}}>
      <Card style={{padding:'6px 6px 2px'}}>
        <div style={{display:'flex',justifyContent:'space-between',padding:'12px 12px 4px'}}>
          <h3>Live alert feed {paused&&<Pill cls="p-med">Paused</Pill>}</h3>
          {canAccess('alerts')&&<a className="small" href="#alerts">Open Explorer</a>}</div>
        <table><tbody>{data.feed.map((f,i)=>
          <tr key={i} className="rowh" style={{cursor:'pointer'}} onClick={()=>{if(canAccess('alerts'))nav('alerts');}}>
            <td style={{width:96}}><Sev s={f[0]}/></td>
            <td style={{fontWeight:550}}>{f[1]}
              {f[4]&&<div className="small mut" style={{marginTop:2}}>{f[4]}</div>}</td>
            <td className="mut mono" style={{width:190}}>{f[2]}</td>
            <td className="mut" style={{width:44,textAlign:'right'}}>{f[3]}</td></tr>)}
        </tbody></table>
      </Card>
      <Card>
        <div style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}>
          <h3>System health</h3>{healthPill}</div>
        <div className="hint">Service status from the platform health check
          {refresh==='Live'&&!paused
            ?(streamState==='open'?' · live stream connected':' · live stream reconnecting')
            :''}</div>
        <div style={{marginTop:10}}>
          {serviceRows.length
            ?serviceRows.map(h=><div key={h[0]} className="kv"><span className="mut">{h[0]}</span>
              <span style={{color:isHealthy(h[1])?'var(--green)':'var(--amber)',fontWeight:600,
                display:'inline-flex',alignItems:'center',gap:6}}>
                <span style={{width:8,height:8,borderRadius:'50%',
                  background:isHealthy(h[1])?'var(--green)':'var(--amber)'}}/>
                {String(h[1])}</span></div>)
            :<div className="small mut">{data.errors?.health
                ?'Health check unavailable: '+data.errors.health
                :loaded?'No service status returned by the health check.'
                :'Checking services…'}</div>}
        </div>
        <div className="small mut" style={{marginTop:10,borderTop:'1px solid var(--border)',paddingTop:10}}>
          {data.generatedAt&&<>Updated {new Date(data.generatedAt)
            .toLocaleTimeString('en-GB',{timeZone:'Asia/Karachi',hour12:false})} PKT</>}
          {data.eventsAnalyzed&&<> · Events analyzed: <b style={{color:'var(--text)'}}>{data.eventsAnalyzed}</b></>}</div>
      </Card>
    </div>
  </>;
}
