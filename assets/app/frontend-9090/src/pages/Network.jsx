import React,{useState,useEffect,useMemo,useCallback} from 'react';
import {Card,Chip,Pill,Sev,Btn,PageHead,Tabs,BarRow,Modal,Icon,SparkIcon} from '../components/ui.jsx';
import {useApp} from '../App.jsx';
import * as api from '../api/mock.js';
import * as area from '../api/area-views.js';
import {debounce} from '../api/cache.js';
import {peek,remember} from '../api/cache.js';

const statePill=s=>s?<Pill cls={s==='REJ'?'p-crit':s==='SF'?'p-ok':'p-med'}>{s}</Pill>
  :<span className="mut">—</span>;
const isBlocked=a=>['blocked','drop','reject'].includes(String(a||'').toLowerCase());
const fmtDur=(first,last)=>{
  if(!first||!last)return '—';
  const s=Math.max(0,Math.round((last-first)/1000));
  if(s<60)return s+'s';
  if(s<3600)return Math.floor(s/60)+'m '+(s%60)+'s';
  return Math.floor(s/3600)+'h '+Math.floor((s%3600)/60)+'m';};

export default function Network(){
  const {toast,demo,hasPerm,refresh,paused}=useApp();
  const [tab,setTab]=useState('traffic');
  const [stats,setStats]=useState(()=>peek('page:netstats'));
  const [tick,setTick]=useState(0);
  useEffect(()=>{ const ms={'30s':30000,'1m':60000,'5m':300000,'15m':900000}[refresh]; if(paused)return;
    if(!ms)return; const i=setInterval(()=>setTick(t=>t+1),ms);
    return ()=>clearInterval(i); },[refresh,paused]);
  // Connection explorer: real server pagination (per source).
  const [net,setNet]=useState(()=>peek('page:network'));
  const [netErr,setNetErr]=useState('');
  const [netLoading,setNetLoading]=useState(false);
  const [page,setPage]=useState(0);
  const [pageSize,setPageSize]=useState(50);
  const [filter,setFilter]=useState('All');
  const [q,setQ]=useState(''); const [dq,setDq]=useState('');
  const [selConn,setSelConn]=useState(null);
  const deb=useMemo(()=>debounce(v=>setDq(v),250),[]);
  // DNS log: per-query rows from the authenticated events API.
  const [dns,setDns]=useState(()=>peek('page:dns'));
  const [dnsErr,setDnsErr]=useState('');
  const [dnsPage,setDnsPage]=useState(0);
  const [dnsQ,setDnsQ]=useState(''); const [dnsDq,setDnsDq]=useState('');
  const debDns=useMemo(()=>debounce(v=>{setDnsDq(v);setDnsPage(0);},350),[]);
  // Sessions (packet capture)
  const [summary,setSummary]=useState(null);
  const [sess,setSess]=useState(()=>peek('page:sessions'));
  const [sessErr,setSessErr]=useState('');
  const [sessPage,setSessPage]=useState(0);
  const [range,setRange]=useState('7d');
  const [ip,setIp]=useState(''); const [port,setPort]=useState('');
  const [proto,setProto]=useState('');
  const [applied,setApplied]=useState({ip:'',port:'',proto:''});
  const [selSess,setSelSess]=useState(null);
  const [pcapSum,setPcapSum]=useState(null);
  const [pcapRange,setPcapRange]=useState('all');
  const [pcapPreview,setPcapPreview]=useState(null);
  const [confirmDel,setConfirmDel]=useState(false);
  const SESS_SIZE=25;

  useEffect(()=>{ const ac=new AbortController();
    api.getNetworkStats({signal:ac.signal}).then(d=>{setStats(d);remember('page:netstats',d);}).catch(()=>{});
    return ()=>ac.abort(); },[tick]);

  const loadNet=useCallback(async()=>{
    setNetLoading(true);
    try{ const r=await area.getNetworkPage({page,pageSize}); setNet(r); remember('page:network',r); setNetErr(''); }
    catch(e){ setNetErr(e.message||'Network load failed'); }
    setNetLoading(false);
  },[page,pageSize]);
  useEffect(()=>{ if(tab==='traffic')loadNet(); },[tab,loadNet,tick]);

  useEffect(()=>{ if(tab!=='dns')return;
    const ac=new AbortController();
    area.getDnsLog({page:dnsPage,pageSize:25,q:dnsDq,signal:ac.signal})
      .then(r=>{setDns(r);remember('page:dns',r);setDnsErr('');})
      .catch(e=>{if(!ac.signal.aborted)setDnsErr(e.message||'DNS load failed');});
    return ()=>ac.abort(); },[tab,dnsPage,dnsDq,tick]);

  useEffect(()=>{ if(tab!=='sessions')return;
    area.getSessionsSummary().then(setSummary).catch(()=>{});
    area.pcapInventoryPreview().then(setPcapPreview).catch(()=>{});
  },[tab,tick]);
  useEffect(()=>{ if(tab!=='sessions')return;
    const ac=new AbortController();
    area.getSessionsList({range,...applied,start:sessPage*SESS_SIZE,
      length:SESS_SIZE,signal:ac.signal})
      .then(r=>{setSess(r);remember('page:sessions',r);setSessErr('');})
      .catch(e=>{if(!ac.signal.aborted)setSessErr(e.message||'Sessions load failed');});
    return ()=>ac.abort(); },[tab,range,applied,sessPage,tick]);

  // Signatures panel: if the API actually sends IDS event types
  // (alert/flow/dns/...) label them as event types, not signatures.
  const EVENT_TYPES=new Set(['alert','flow','dns','http','tls','fileinfo',
    'anomaly','stats','ssh','smtp','ftp','smb','krb5','dhcp','rdp','sip',
    'ikev2','quic','mqtt','pgsql','nfs','tftp','rfb','snmp','dcerpc','ldap']);
  const sigRows=stats?.signatures||[];
  const sigAreEventTypes=sigRows.length>0&&sigRows.every(r=>
    EVENT_TYPES.has(String(r.label||'').toLowerCase()));
  const bar=(rows,color,w)=>{const list=(rows||[]).slice(0,5);
    const max=Math.max(1,...list.map(r=>r.count));
    return list.length?list.map(r=><BarRow key={r.label} label={r.label}
      val={r.count} max={max} color={color} w={w}/>)
      :<div className="small mut">No data in window</div>;};

  // Filters/search apply to the current server page only — labelled
  // as such below; paging itself is server-side per source.
  const rows=net?.rows||[];
  const filtered=rows.filter(c=>{
    if(filter==='TCP'&&c.protocol!=='TCP')return false;
    if(filter==='UDP'&&c.protocol!=='UDP')return false;
    if(filter==='REJ'&&c.connState!=='REJ')return false;
    if(filter==='IDS'&&!(c.rawSource==='Suricata'&&c.eventType==='alert'))return false;
    if(filter==='Blocked'&&!isBlocked(c.action))return false;
    if(filter==='Monitor'&&c.rawSource!=='Zeek')return false;
    if(dq&&![c.srcIp,c.dstIp,c.protocol,c.connState,c.service,c.signature,
      c.domain,c.eventType,c.source].join(' ').toLowerCase()
      .includes(dq.toLowerCase()))return false;
    return true;});
  const maxTotal=Math.max(net?.monitorTotal||0,net?.idsTotal||0);
  const pages=Math.max(1,Math.ceil(maxTotal/pageSize));

  const sessPages=Math.max(1,Math.ceil((sess?.total||0)/SESS_SIZE));
  const dnsPages=Math.max(1,Math.ceil((dns?.total||0)/25));

  const downloadPcap=async(s)=>{
    try{ const r=await area.downloadSessionPcap(s.node,s.id);
      toast('Downloaded '+r.name+' ('+area.fmtBytes(r.size)+')');
    }catch(e){ toast(e.message,'err'); }};

  const closePcap=()=>{ setPcapSum(null); setConfirmDel(false); };
  const runSummarize=async()=>{
    setPcapSum({status:'loading'});
    try{ const data=await area.summarizeStoredPcap(
      pcapRange==='all'?null:Number(pcapRange));
      setPcapSum({status:'ready',data});
    }catch(e){ setPcapSum({status:'error',error:e.message||'PCAP summary failed'});
      toast(e.message||'PCAP summary failed','err'); }};
  const keepFiles=async()=>{
    const data=pcapSum?.data; if(!data)return;
    setPcapSum({status:'keeping',data});
    try{ const result=await area.keepSummarizedPcap(data.summaryId);
      setPcapSum({status:'kept',data,result});
      toast(demo?'Sample files kept. No live files were touched.'
        :'Summarized PCAP files kept.');
    }catch(e){ setPcapSum({status:'kept',data,
        result:{message:'Files kept in this view, but the keep choice could not be recorded: '+(e.message||e)}});
      toast(e.message||'Keep choice could not be recorded','err'); }};
  const deleteFiles=async()=>{
    const data=pcapSum?.data; if(!data)return;
    setPcapSum({status:'deleting',data});
    try{ const result=await area.deleteSummarizedPcap(data.summaryId);
      setConfirmDel(false);
      setPcapSum({status:'deleted',data,result});
      setTick(t=>t+1);
      toast(demo?'Demo mode: no live files were deleted.'
        :'Deleted '+Number(result.deletedCount||0)+' summarized PCAP file(s), freed '+area.fmtBytes(result.deletedBytes||0)+'.',
        result.failed?.length?'err':undefined);
    }catch(e){ setConfirmDel(false); setPcapSum({status:'ready',data,
        error:e.message||'Delete failed'});
      toast(e.message||'Delete failed','err'); }};
  const pcapData=pcapSum?.data;
  const canDeletePcap=!!pcapData&&(demo||pcapData.canDelete===true||
    (hasPerm&&hasPerm('network:manage')));
  const pcapStatRows=rows=>(rows||[]).slice(0,5).map(r=>
    <div key={r.label} className="kv"><span className="mut mono">{r.label}</span>
      <b>{Number(r.count||0).toLocaleString('en-US')}</b></div>);

  return <>
    <PageHead title="Network Telemetry"
      sub="Network Monitor + Network IDS — traffic inspection, packet flow &amp; signatures · live, last 30 days"/>
    <Tabs active={tab} onChange={setTab} tabs={[
      {key:'traffic',label:'Traffic & IDS'},{key:'sessions',label:'Sessions (PCAP)'},{key:'dns',label:'DNS'}]}/>

    {tab==='traffic'&&<>
    <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
      <Card className="metric"><div className="lab">DNS Queries</div>
        <div className="val">{stats?Number(stats.dns||0).toLocaleString('en-US'):'—'}</div>
        <div className="foot">NXDOMAIN: {stats?Number(stats.nxdomain||0).toLocaleString('en-US'):'—'} · Network Monitor DNS log
          <div style={{marginTop:3,lineHeight:1.5}}>Note: most NXDOMAIN here comes
            from the manager's own DNS lookups, not endpoint malware.</div></div></Card>
      <Card className="metric"><div className="lab">TLS Connections</div>
        <div className="val">{stats?Number(stats.tls||0).toLocaleString('en-US'):'—'}</div>
        <div className="foot">TLS handshakes observed</div></Card>
      <Card className="metric"><div className="lab">IDS Flows</div>
        <div className="val">{stats?Number(stats.idsFlows||0).toLocaleString('en-US'):'—'}</div>
        <div className="foot">Network IDS flows · {stats?Number(stats.idsAlerts||0).toLocaleString('en-US'):'—'} IDS alerts</div></Card>
      <Card className="metric"><div className="lab">Blocked Actions</div>
        <div className="val">{stats?Number(stats.blocked||0).toLocaleString('en-US'):'—'}</div>
        <div className="foot">Network IDS blocked / dropped / rejected actions</div></Card>
    </div>
    <div className="grid" style={{gridTemplateColumns:'1.25fr 1fr',marginBottom:14}}>
      <Card><h3 style={{marginBottom:10}}>Top Network Talkers, Destinations &amp; Protocols</h3>
        <div className="grid" style={{gridTemplateColumns:'1fr 1fr 1fr',gap:20}}>
          <div><div className="small mut" style={{fontWeight:650,marginBottom:5}}>Top Talkers</div>
            {bar(stats?.talkers,'#38bdf8','82px')}</div>
          <div><div className="small mut" style={{fontWeight:650,marginBottom:5}}>Top Destinations</div>
            {bar(stats?.destinations,'#38bdf8','82px')}</div>
          <div><div className="small mut" style={{fontWeight:650,marginBottom:5}}>Protocol Breakdown</div>
            {bar(stats?.protocols,'#818cf8','52px')}</div>
        </div></Card>
      <Card><h3 style={{marginBottom:10}}>{sigAreEventTypes
          ?'IDS Event Types':'IDS Signatures'} &amp; Network Domains</h3>
        <div className="grid" style={{gridTemplateColumns:'1.15fr 1fr',gap:20}}>
          <div><div className="small mut" style={{fontWeight:650,marginBottom:5}}>
            {sigAreEventTypes?'Top IDS Event Types':'Top IDS Signatures'}</div>
            {bar(stats?.signatures,'#2dd4bf','150px')}
            {sigAreEventTypes&&<div className="small mut" style={{marginTop:6,lineHeight:1.55}}>
              The backend returns event types here, not signature names.</div>}</div>
          <div><div className="small mut" style={{fontWeight:650,marginBottom:5}}>Top Queried Domains &amp; Hostnames</div>
            {bar(stats?.domains,'#38bdf8','150px')}</div>
        </div></Card>
    </div>
    <Card style={{padding:'14px 6px 4px'}}>
      <div style={{display:'flex',alignItems:'center',gap:9,padding:'0 12px 10px',flexWrap:'wrap'}}>
        <h3>Connection Explorer</h3>
        <span className="small mut">
          {net?`Network Monitor total ${Number(net.monitorTotal).toLocaleString('en-US')} · Network IDS total ${Number(net.idsTotal).toLocaleString('en-US')} · ${pageSize} per source per page`
            :'Server-side pagination, per source'}</span>
        <span className="input" style={{marginLeft:'auto',width:300,padding:'7px 12px'}}>
          <input className="realinput" style={{flex:1,minWidth:0}}
            placeholder="Filter this page by IP, protocol, state, signature..."
            value={q} onChange={e=>{setQ(e.target.value);deb(e.target.value);}}/></span>
        {[['All','All'],['TCP','TCP'],['UDP','UDP'],['REJ','State: REJ'],
          ['IDS','IDS alerts only'],['Blocked','Blocked'],['Monitor','Network Monitor']]
          .map(([k,l])=><Chip key={k} on={filter===k}
            onClick={()=>setFilter(k)}>{l}</Chip>)}
        <select className="input" style={{width:'auto'}} value={pageSize}
          onChange={e=>{setPageSize(Number(e.target.value));setPage(0);}}
          title="Rows per source per page">
          {[25,50,100,200].map(n=><option key={n} value={n}>{n} / source</option>)}
        </select>
      </div>
      {netErr?<div className="mut" style={{padding:24,textAlign:'center'}}>
          Connections could not be loaded: {netErr}</div>
      :<table><thead><tr><th>Timestamp (PKT)</th><th>Source</th><th>Destination</th>
          <th>Protocol</th><th>Type / Service</th><th>Duration</th><th>State</th><th>Action</th></tr></thead>
        <tbody>{filtered.length?filtered.map((c,i)=>
          <tr key={c.id+i} className="rowh" style={{cursor:'pointer'}}
            onClick={()=>setSelConn(c)}>
            <td className="mono mut small">{c.timeLabel}</td>
            <td className="mono">{c.srcIp||'—'}{c.srcPort!=null?':'+c.srcPort:''}
              <div className="small mut">{c.source}</div></td>
            <td className="mono">{c.dstIp||'—'}{c.dstPort!=null?':'+c.dstPort:''}</td>
            <td>{c.protocol||'—'}</td>
            <td className="mut small">{c.eventType}{c.service?' · '+c.service:''}
              {c.signature&&<div>{c.signature}</div>}</td>
            <td className="mut">{c.duration!=null?Number(c.duration).toFixed(2)+'s':'—'}</td>
            <td>{statePill(c.connState)}</td>
            <td>{isBlocked(c.action)
              ?<b style={{color:'var(--red)'}}>{c.action}</b>
              :(c.action||(c.eventType==='alert'?'IDS alert':'Logged'))}</td></tr>)
          :<tr><td colSpan="8" className="mut" style={{textAlign:'center',padding:24}}>
            {netLoading||!net?'Loading connections...':'No connections on this page match the filter.'}</td></tr>}
        </tbody></table>}
      <Pager page={page} pages={pages} total={maxTotal} setPage={setPage}
        note={`showing ${filtered.length} of ${rows.length} rows on this server page · filters apply to this page`}/>
    </Card></>}

    {tab==='sessions'&&<>
    <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
      <Card className="metric"><div className="lab">Sessions (7 days)</div>
        <div className="val">{summary?.totalSessions7d!=null?Number(summary.totalSessions7d).toLocaleString('en-US'):'—'}</div>
        <div className="foot">Session metadata in range</div></Card>
      <Card className="metric"><div className="lab">Sessions (last hour)</div>
        <div className="val">{summary?.sessionsLastHour!=null?Number(summary.sessionsLastHour).toLocaleString('en-US'):'—'}</div>
        <div className="foot">Session metadata in range</div></Card>
      <Card className="metric"><div className="lab">Capture Status</div>
        <div className="val" style={{fontSize:20,paddingTop:6}}>
          {summary?(summary.captureRunning?'Recording'
            :summary.captureState&&summary.captureState!=='unknown'?'Off'
            :summary.configured?'Unknown':'Not configured'):'—'}</div>
        <div className="foot">{summary?.lastSessionAt
          ?'Last session '+area.fmtPKT(summary.lastSessionAt)+' PKT'
          :'Packet capture service'}</div></Card>
      <Card className="metric"><div className="lab">Matching Sessions</div>
        <div className="val">{sess?Number(sess.total).toLocaleString('en-US'):'—'}</div>
        <div className="foot">{sess?.grandTotal!=null
          ?'of '+Number(sess.grandTotal).toLocaleString('en-US')+' in index (metadata)':'current filters'}</div></Card>
    </div>
    {summary&&!summary.captureRunning&&summary.grandTotal!=null&&
    <div style={{marginBottom:14,padding:'11px 13px',border:'1px solid var(--border)',
      borderRadius:10}} className="small mut">
      Packet capture is <b>off</b> — no new sessions are being recorded.
      The index still holds metadata for {Number(summary.grandTotal).toLocaleString('en-US')} past
      sessions{summary.firstSessionAt?' ('+area.fmtPKT(summary.firstSessionAt)+' to '+
        area.fmtPKT(summary.lastSessionAt)+' PKT)':''}, but only{' '}
      {summary.storedFileCount!=null?Number(summary.storedFileCount).toLocaleString('en-US'):'—'}{' '}
      packet file(s){summary.storedBytes!=null?' ('+area.fmtBytes(summary.storedBytes)+')':''}{' '}
      remain on disk, so older sessions can be inspected as metadata but their
      packet files can no longer be downloaded.
    </div>}
    <Card style={{marginBottom:14}}>
      <div style={{display:'flex',alignItems:'flex-start',gap:12,flexWrap:'wrap'}}>
        <div style={{flex:'1 1 420px'}}>
          <h3>Stored Packet Captures (PCAP)</h3>
          <div className="hint">Choose how many days of stored capture files to summarize, review the result, then keep, delete, or close — closing changes nothing.</div>
          <div style={{display:'flex',gap:8,flexWrap:'wrap',alignItems:'center',marginTop:10}}>
            <span className="small mut" style={{fontWeight:700}}>Files from:</span>
            {[['1','Last 1 day'],['7','Last 7 days'],['30','Last 30 days'],['all','All stored files']].map(([v,label])=>{
              const pv=(pcapPreview?.ranges||[]).find(r=>
                (v==='all'?r.days==null:r.days===Number(v)));
              return <Chip key={v} on={pcapRange===v}
                onClick={()=>setPcapRange(v)}>{label}
                {pv?` · ${Number(pv.fileCount||0).toLocaleString('en-US')} file(s), ${area.fmtBytes(pv.totalBytes)}`:''}
              </Chip>;})}
          </div>
        </div>
        {pcapSum&&pcapSum.status!=='loading'&&pcapSum.status!=='deleting'&&
          <Btn ghost onClick={closePcap} title="Close summary, keep files as they are">
            <Icon name="x" size={15}/>Close</Btn>}
        <Btn grad disabled={pcapSum?.status==='loading'||pcapSum?.status==='deleting'}
          onClick={runSummarize}>
          <SparkIcon/>{pcapSum?.status==='loading'?'Summarizing stored PCAP...':
            pcapData?'Summarize again':'Summarize stored PCAP'}
        </Btn>
      </div>

      {pcapSum?.status==='loading'&&
        <div className="mut" style={{padding:'18px 0 4px'}}>
          Reading the stored-file inventory and packet-session metadata. No files will be deleted during summarization.
        </div>}
      {pcapSum?.status==='error'&&
        <div style={{marginTop:14,padding:'11px 13px',border:'1px solid var(--red)',
          borderRadius:10,color:'var(--red)'}}>
          PCAP summary could not be generated: {pcapSum.error}
        </div>}

      {pcapData&&pcapSum.status!=='loading'&&<div style={{marginTop:16}}>
        <div style={{display:'flex',gap:8,alignItems:'center',flexWrap:'wrap',marginBottom:12}}>
          {(demo||pcapData.demo)&&<Pill cls="p-teal">Sample data</Pill>}
          <Pill cls="p-mut">{Number(pcapData.fileCount||0).toLocaleString('en-US')} file(s)</Pill>
          <Pill cls="p-mut">{area.fmtBytes(pcapData.totalBytes)}</Pill>
          <Pill cls="p-mut">{pcapData.rangeDays
            ?`Last ${pcapData.rangeDays} day(s)`:'All stored files'}</Pill>
          {pcapData.stats?.captureState&&
            <Pill cls={pcapData.stats.captureState==='running'?'p-med':'p-mut'}>
              Capture {pcapData.stats.captureState}</Pill>}
          {pcapData.stats?.model?.status&&
            <Pill cls={pcapData.stats.model.status==='connected'?'p-ok':'p-med'}>
              AI summary {pcapData.stats.model.status}</Pill>}
        </div>

        <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
          <div className="metric"><div className="lab">Files summarized</div>
            <div className="val">{Number(pcapData.fileCount||0).toLocaleString('en-US')}</div>
            <div className="foot">Exact stored-file manifest</div></div>
          <div className="metric"><div className="lab">Stored size</div>
            <div className="val" style={{fontSize:22,paddingTop:5}}>{area.fmtBytes(pcapData.totalBytes)}</div>
            <div className="foot">Space used by summarized files</div></div>
          <div className="metric"><div className="lab">Sessions</div>
            <div className="val">{pcapData.stats?.sessions!=null?Number(pcapData.stats.sessions).toLocaleString('en-US'):'—'}</div>
            <div className="foot">Packet-session metadata</div></div>
          <div className="metric"><div className="lab">Packets / traffic</div>
            <div className="val" style={{fontSize:22,paddingTop:5}}>
              {pcapData.stats?.packets!=null?Number(pcapData.stats.packets).toLocaleString('en-US'):'—'}</div>
            <div className="foot">{area.fmtBytes(pcapData.stats?.bytes)} recorded traffic</div></div>
        </div>

        <div className="kv"><span className="mut">Time range (PKT)</span>
          <b style={{textAlign:'right'}}>{area.fmtPKT(pcapData.timeRange?.from)} to {area.fmtPKT(pcapData.timeRange?.to)}</b></div>
        {pcapData.timeRange?.basis&&
          <div className="kv"><span className="mut">Time-range basis</span><b>{pcapData.timeRange.basis}</b></div>}
        <div className="kv"><span className="mut">Summary generated (PKT)</span>
          <b>{area.fmtPKT(pcapData.generatedAt)}</b></div>

        {pcapData.narrative&&<div style={{marginTop:14,padding:'13px 15px',
          border:'1px solid var(--border)',borderRadius:12,lineHeight:1.55}}>
          <div className="small mut" style={{fontWeight:700,marginBottom:6}}>Summary</div>
          {pcapData.narrative}</div>}

        {(pcapData.warnings||[]).map((w,i)=>
          <div key={i} className="small" style={{marginTop:9,color:'var(--amber)'}}>{w}</div>)}
        {pcapSum.error&&<div className="small" style={{marginTop:9,color:'var(--red)'}}>{pcapSum.error}</div>}

        <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',gap:18,marginTop:16}}>
          <div><div className="small mut" style={{fontWeight:700,marginBottom:5}}>Protocols</div>
            {pcapStatRows(pcapData.stats?.protocols)}</div>
          <div><div className="small mut" style={{fontWeight:700,marginBottom:5}}>Top sources</div>
            {pcapStatRows(pcapData.stats?.topSources)}</div>
          <div><div className="small mut" style={{fontWeight:700,marginBottom:5}}>Top destinations</div>
            {pcapStatRows(pcapData.stats?.topDestinations)}</div>
          <div><div className="small mut" style={{fontWeight:700,marginBottom:5}}>Top destination ports</div>
            {pcapStatRows(pcapData.stats?.topDestinationPorts)}</div>
        </div>

        <div className="small mut" style={{fontWeight:700,margin:'16px 0 7px'}}>
          Exact files included in this summary</div>
        <div style={{maxHeight:190,overflowY:'auto',border:'1px solid var(--border)',
          borderRadius:10,padding:'4px 12px'}}>
          {(pcapData.files||[]).length?(pcapData.files||[]).map(f=>
            <div key={f.name} className="kv">
              <span className="mono small" style={{wordBreak:'break-all'}}>
                <Icon name="file" size={13}/> {f.name}</span>
              <b style={{textAlign:'right',whiteSpace:'nowrap'}}>
                {area.fmtBytes(f.sizeBytes)}<span className="mut small"> · {area.fmtPKT(f.modifiedAt)} PKT</span></b>
            </div>)
          :<div className="mut" style={{padding:'14px 0'}}>No stored PCAP files were found.</div>}
        </div>

        {pcapSum.status==='ready'&&<div style={{marginTop:16}}>
          <div style={{fontWeight:700,marginBottom:8}}>
            After reviewing this summary, what should happen to these files?</div>
          <div style={{display:'flex',gap:10,flexWrap:'wrap',alignItems:'center'}}>
            <Btn ghost onClick={keepFiles}><Icon name="check" size={15}/>Keep files</Btn>
            <Btn disabled={!canDeletePcap||!pcapData.fileCount}
              style={{color:'var(--red)',borderColor:'var(--red)'}}
              title={canDeletePcap?'Delete only the exact summarized files':'Requires packet-capture management permission'}
              onClick={()=>setConfirmDel(true)}>
              <Icon name="trash" size={15}/>Delete summarized files</Btn>
            <Btn ghost onClick={closePcap}
              title="Close this summary and keep files as they are">
              <Icon name="x" size={15}/>Close</Btn>
            {!canDeletePcap&&<span className="small mut">
              Delete requires packet-capture management permission.</span>}
          </div>
        </div>}
        {pcapSum.status==='keeping'&&<div className="mut" style={{marginTop:14}}>Recording your keep choice...</div>}
        {pcapSum.status==='kept'&&<div style={{marginTop:14,color:'var(--teal)',fontWeight:650}}>
          Files kept. {pcapSum.result?.message||''}</div>}
        {pcapSum.status==='deleting'&&<div className="mut" style={{marginTop:14}}>
          Deleting only the exact summarized files...</div>}
        {pcapSum.status==='deleted'&&<div style={{marginTop:14}}>
          <div style={{color:pcapSum.result?.failed?.length?'var(--amber)':'var(--teal)',fontWeight:650}}>
            {demo?'Demo mode: no live files were deleted.':
              `Deleted ${Number(pcapSum.result?.deletedCount||0).toLocaleString('en-US')} file(s), freed ${area.fmtBytes(pcapSum.result?.deletedBytes||0)}.`}
          </div>
          {(pcapSum.result?.failed||[]).map(f=>
            <div key={f.name} className="small" style={{color:'var(--red)',marginTop:5}}>
              Could not delete {f.name}: {f.error}</div>)}
          {pcapSum.result?.metadataCleanup?.message&&
            <div className="small mut" style={{marginTop:5}}>
              {pcapSum.result.metadataCleanup.message}</div>}
        </div>}
      </div>}
    </Card>
    <Card style={{padding:'14px 6px 4px'}}>
      <div style={{padding:'0 12px 10px',display:'flex',alignItems:'center',gap:9,flexWrap:'wrap'}}>
        <div><h3>Network Sessions (PCAP)</h3>
          <div className="hint">Full packet sessions from the packet-capture service · filter, inspect, download PCAP</div></div>
        {summary?.viewerUrl&&/^https?:\/\//.test(summary.viewerUrl)&&
          <a className="btn sm ghost" style={{marginLeft:'auto'}}
            href={summary.viewerUrl} target="_blank" rel="noreferrer">
            Open session explorer</a>}
      </div>
      <div style={{display:'flex',gap:9,padding:'0 12px 12px',flexWrap:'wrap',alignItems:'center'}}>
        <label className="small mut">Range{' '}
          <select className="input" style={{width:'auto',display:'inline-block'}}
            value={range} onChange={e=>{setRange(e.target.value);setSessPage(0);}}>
            <option value="1h">Last hour</option>
            <option value="24h">Last 24 hours</option>
            <option value="7d">Last 7 days</option>
            <option value="30d">Last 30 days</option>
          </select></label>
        <input className="input mono" style={{flex:'1 1 200px'}}
          placeholder="Source or destination IP" value={ip}
          onChange={e=>setIp(e.target.value)}
          onKeyDown={e=>e.key==='Enter'&&setApplied({ip:ip.trim(),port:port.trim(),proto})}/>
        <input className="input mono" style={{width:110}} placeholder="Port"
          value={port} onChange={e=>setPort(e.target.value)}
          onKeyDown={e=>e.key==='Enter'&&setApplied({ip:ip.trim(),port:port.trim(),proto})}/>
        <label className="small mut">Protocol{' '}
          <select className="input" style={{width:'auto',display:'inline-block'}}
            value={proto} onChange={e=>setProto(e.target.value)}>
            <option value="">All</option><option value="tcp">TCP</option>
            <option value="udp">UDP</option><option value="icmp">ICMP</option>
          </select></label>
        <Btn sm onClick={()=>{setSessPage(0);
          setApplied({ip:ip.trim(),port:port.trim(),proto});}}>Search</Btn>
        {(applied.ip||applied.port||applied.proto)&&
          <Chip on onClick={()=>{setIp('');setPort('');setProto('');
            setApplied({ip:'',port:'',proto:''});setSessPage(0);}}>
            Clear filters</Chip>}
      </div>
      {sessErr?<div className="mut" style={{padding:24,textAlign:'center'}}>
          Sessions could not be loaded: {sessErr}</div>
      :sess&&sess.configured===false?
        <div className="mut" style={{padding:24,textAlign:'center'}}>
          Packet capture is not configured on the backend.</div>
      :sess&&sess.reachable===false?
        <div className="mut" style={{padding:24,textAlign:'center'}}>
          Packet capture service is unreachable right now.</div>
      :<table><thead><tr><th>Start (PKT)</th><th>Source</th><th>Destination</th>
          <th>Proto</th><th>Packets</th><th>Bytes</th><th>Duration</th>
          <th style={{textAlign:'right'}}>PCAP</th></tr></thead>
        <tbody>{sess?.items?.length?sess.items.map(s=>
          <tr key={s.node+s.id} className="rowh" style={{cursor:'pointer'}}
            onClick={()=>setSelSess(s)}>
            <td className="mono mut small">{area.fmtPKT(s.firstPacket)}</td>
            <td className="mono">{s.srcIp}{s.srcPort!=null?':'+s.srcPort:''}</td>
            <td className="mono">{s.dstIp}{s.dstPort!=null?':'+s.dstPort:''}</td>
            <td>{s.protocol}</td>
            <td className="mut">{s.totPackets!=null?Number(s.totPackets).toLocaleString('en-US'):'—'}</td>
            <td className="mut">{area.fmtBytes(s.totBytes)}</td>
            <td className="mut">{fmtDur(s.firstPacket,s.lastPacket)}</td>
            <td style={{textAlign:'right'}}>
              <Btn sm ghost onClick={e=>{e.stopPropagation();downloadPcap(s);}}>
                Download PCAP</Btn></td></tr>)
          :<tr><td colSpan="8" className="mut" style={{textAlign:'center',padding:24}}>
            {sess?'No sessions match the current filters.':'Loading sessions...'}</td></tr>}
        </tbody></table>}
      <Pager page={sessPage} pages={sessPages} total={sess?.total||0}
        setPage={setSessPage} note="server-side pagination"/>
    </Card></>}

    {tab==='dns'&&<Card style={{padding:'14px 6px 4px'}}>
      <div style={{padding:'0 12px 10px',display:'flex',alignItems:'center',gap:9,flexWrap:'wrap'}}>
        <div><h3>DNS Query Log</h3>
          <div className="hint">Per-query Network Monitor DNS records, last 30 days (backend search window) · NXDOMAIN total {stats?Number(stats.nxdomain||0).toLocaleString('en-US'):'—'} in window.
            Most NXDOMAIN comes from the manager's own DNS lookups — check the Client column before treating it as endpoint activity.</div></div>
        <span className="input" style={{marginLeft:'auto',width:300,padding:'7px 12px'}}>
          <input className="realinput" style={{flex:1,minWidth:0}}
            placeholder="Search query, client IP, response..."
            value={dnsQ} onChange={e=>{setDnsQ(e.target.value);debDns(e.target.value);}}/></span>
      </div>
      {dnsErr?<div className="mut" style={{padding:24,textAlign:'center'}}>
          DNS log could not be loaded: {dnsErr}</div>
      :<table><thead><tr><th>Time (PKT)</th><th>Client</th><th>Query</th>
          <th>Type</th><th>Response</th><th>Answers</th><th>Server</th></tr></thead>
        <tbody>{dns?.rows?.length?dns.rows.map((r,i)=>
          <tr key={r.id+i} className="rowh">
            <td className="mono mut small">{r.timeLabel}</td>
            <td className="mono">{r.client||'—'}</td>
            <td className="mono" style={{fontWeight:600}}>{r.query||'—'}</td>
            <td>{r.qtype||'—'}</td>
            <td>{r.rcode
              ?<Pill cls={r.rcode==='NXDOMAIN'?'p-crit':r.rcode==='NOERROR'?'p-ok':'p-med'}>{r.rcode}</Pill>
              :<span className="mut">—</span>}</td>
            <td className="mono mut small" style={{wordBreak:'break-all'}}>{r.answers||'—'}</td>
            <td className="mono mut">{r.server||'—'}</td></tr>)
          :<tr><td colSpan="7" className="mut" style={{textAlign:'center',padding:24}}>
            {dns?'No DNS records match. The DNS log may be empty in this window.'
              :'Loading DNS log...'}</td></tr>}
        </tbody></table>}
      <Pager page={dnsPage} pages={dnsPages} total={dns?.total||0}
        setPage={setDnsPage} note="server-side pagination"/>
    </Card>}

    {confirmDel&&pcapData&&<Modal title="Delete summarized PCAP files?"
      sub={`${Number(pcapData.fileCount||0).toLocaleString('en-US')} exact file(s) · ${area.fmtBytes(pcapData.totalBytes)}`}
      onClose={()=>pcapSum.status!=='deleting'&&setConfirmDel(false)}>
      <div style={{marginTop:14,padding:'11px 13px',border:'1px solid var(--red)',
        borderRadius:10,color:'var(--red)',lineHeight:1.5}}>
        This permanently deletes only the files listed in the summary you just reviewed. Files created after that summary are not included.
      </div>
      <div style={{maxHeight:220,overflowY:'auto',marginTop:14,
        border:'1px solid var(--border)',borderRadius:10,padding:'4px 12px'}}>
        {(pcapData.files||[]).map(f=>
          <div key={f.name} className="kv">
            <span className="mono small" style={{wordBreak:'break-all'}}>{f.name}</span>
            <b>{area.fmtBytes(f.sizeBytes)}</b></div>)}
      </div>
      <div style={{display:'flex',gap:10,justifyContent:'flex-end',marginTop:16}}>
        <Btn ghost disabled={pcapSum.status==='deleting'}
          onClick={()=>setConfirmDel(false)}>Cancel</Btn>
        <Btn disabled={pcapSum.status==='deleting'}
          style={{color:'var(--red)',borderColor:'var(--red)'}}
          onClick={deleteFiles}>
          <Icon name="trash" size={15}/>
          {pcapSum.status==='deleting'?'Deleting...':
            `Delete ${Number(pcapData.fileCount||0).toLocaleString('en-US')} file(s)`}
        </Btn>
      </div>
    </Modal>}

    {selConn&&<Modal title="Connection detail"
      sub={selConn.source+' · '+selConn.eventType+' · '+selConn.timeLabel+' PKT'}
      onClose={()=>setSelConn(null)}>
      <div style={{marginTop:14}}>
        {[['Source',selConn.srcIp+(selConn.srcPort!=null?':'+selConn.srcPort:'')],
          ['Destination',selConn.dstIp+(selConn.dstPort!=null?':'+selConn.dstPort:'')],
          ['Protocol',selConn.protocol||'—'],
          ['Service',selConn.service||'—'],
          ['Signature',selConn.signature||'—'],
          ['Category',selConn.category||'—'],
          ['Severity',selConn.severity||'—'],
          ['Domain / host',selConn.domain||'—'],
          ['Duration',selConn.duration!=null?Number(selConn.duration).toFixed(2)+'s':'—'],
          ['Connection state',selConn.connState||'—'],
          ['Action',selConn.action||'—'],
          ['Bytes from source',area.fmtBytes(selConn.origBytes)],
          ['Bytes from destination',area.fmtBytes(selConn.respBytes)]]
          .map(r=><div key={r[0]} className="kv">
            <span className="mut">{r[0]}</span>
            {r[0]==='Severity'&&['Critical','High','Medium','Low']
              .some(k=>k.toLowerCase()===String(r[1]).toLowerCase())
              ?<Sev s={r[1]}/>
              :<b style={{textAlign:'right'}}>{r[1]}</b>}</div>)}
      </div></Modal>}

    {selSess&&<Modal title="Session detail"
      sub={'Session '+selSess.id+' on node '+selSess.node}
      onClose={()=>setSelSess(null)}>
      <div style={{marginTop:14}}>
        {[['Source',selSess.srcIp+(selSess.srcPort!=null?':'+selSess.srcPort:'')],
          ['Destination',selSess.dstIp+(selSess.dstPort!=null?':'+selSess.dstPort:'')],
          ['Protocol',selSess.protocol],
          ['First packet (PKT)',area.fmtPKT(selSess.firstPacket)],
          ['Last packet (PKT)',area.fmtPKT(selSess.lastPacket)],
          ['Duration',fmtDur(selSess.firstPacket,selSess.lastPacket)],
          ['Source packets',selSess.srcPackets!=null?Number(selSess.srcPackets).toLocaleString('en-US'):'—'],
          ['Source bytes',area.fmtBytes(selSess.srcBytes)],
          ['Destination packets',selSess.dstPackets!=null?Number(selSess.dstPackets).toLocaleString('en-US'):'—'],
          ['Destination bytes',area.fmtBytes(selSess.dstBytes)],
          ['Total packets',selSess.totPackets!=null?Number(selSess.totPackets).toLocaleString('en-US'):'—'],
          ['Total bytes',area.fmtBytes(selSess.totBytes)],
          ['Data bytes',area.fmtBytes(selSess.totDataBytes)]]
          .map(r=><div key={r[0]} className="kv">
            <span className="mut">{r[0]}</span><b>{r[1]}</b></div>)}
        <div style={{marginTop:16}}>
          <Btn grad sm onClick={()=>downloadPcap(selSess)}>Download PCAP</Btn>
          {demo&&<span className="small mut" style={{marginLeft:10}}>
            Demo mode: PCAP download is disabled for sample sessions.</span>}
        </div>
      </div></Modal>}
  </>;
}

export function Pager({page,pages,total,setPage,note}){
  return <div style={{display:'flex',alignItems:'center',gap:10,padding:'12px 14px',flexWrap:'wrap'}}>
    <span className="small mut">{Number(total||0).toLocaleString('en-US')} results · page {page+1}/{pages}
      {note?' · '+note:''}</span>
    <span style={{marginLeft:'auto',display:'flex',gap:8}}>
      <Btn sm ghost disabled={page<=0} onClick={()=>setPage(Math.max(0,page-1))}>Prev</Btn>
      <Btn sm ghost disabled={page+1>=pages}
        onClick={()=>setPage(Math.min(pages-1,page+1))}>Next</Btn></span></div>;
}
