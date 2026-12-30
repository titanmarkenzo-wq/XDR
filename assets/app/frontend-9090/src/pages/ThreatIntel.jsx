import React,{useState,useEffect,useCallback,useRef} from 'react';
import {peek,remember} from '../api/cache.js';
import {Card,Pill,Btn,Chip,PageHead,Modal,Tabs,Icon}
  from '../components/ui.jsx';
import {useApp} from '../App.jsx';
import * as area from '../api/area-views.js';
import {Pager} from './Network.jsx';
import {IntelStatusStrip,IntelEventsSection,IntelIndicatorsSection}
  from './IntelPlatform.jsx';

// Real sub-tabs (Titan 2026-12-29): clicking a tab shows ONLY that
// section; the others unmount. Four tabs: IOC Lookup (incl. file
// analysis), Blocked & pipeline, Indicators (published + stored +
// correlation merged) and Intelligence Events. Feed controls live
// in Automation; administration/health are not shown here. Tab
// state lives in the URL (?tab=blocked#intel) so it is deep-linkable
// and the back button moves between tabs. Only the active tab
// mounts, so the page opens fast; last-good data paints from cache.
const TABS=[
  ['lookup','IOC Lookup','discovery'],
  ['blocked','Blocked & pipeline','vulns'],
  ['indicators','Indicators','rules'],
  ['events','Intelligence Events','reports']];
const tabFromUrl=()=>{
  try{ const t=new URLSearchParams(location.search).get('tab');
    return TABS.some(([id])=>id===t)?t:'lookup'; }
  catch{ return 'lookup'; } };

function Section({title,sub,children}){
  return <section style={{marginBottom:30}}>
    <h2 style={{fontSize:18,marginBottom:4}}>{title}</h2>
    {sub&&<p className="small mut"
      style={{lineHeight:1.65,margin:'0 0 14px',maxWidth:980}}>{sub}</p>}
    {children}
  </section>;
}

const ipLike=v=>/^\d{1,3}(\.\d{1,3}){3}$/.test(String(v||'').trim())
  &&String(v).trim().split('.').every(o=>Number(o)<=255);
const ipv6Like=v=>/^[0-9a-fA-F:]+$/.test(String(v||'').trim())
  &&String(v).includes(':')
  &&(String(v).includes('::')||String(v).split(':').length>=6);
const HASH_KINDS={32:'MD5 hash',40:'SHA1 hash',64:'SHA256 hash',
  128:'SHA512 hash'};
// Unified analyzer (Titan 2026-12-29): one input, type auto-detected
// and routed — IP/domain/URL/email to reputation lookup, hash to
// reputation lookup + file-analysis job, file to upload analysis.
const detect=v=>{
  const q=String(v||'').trim();
  if(!q)return null;
  if(/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(q))return{type:'email',label:'Email address'};
  if(/^https?:\/\/\S+$/i.test(q)||/^www\.\S+\.\S+$/i.test(q))
    return{type:'url',label:'URL'};
  if(ipLike(q))return{type:'ip',label:'IPv4 address'};
  if(ipv6Like(q))return{type:'ip',label:'IPv6 address'};
  if(/^[a-fA-F0-9]+$/.test(q)&&HASH_KINDS[q.length])
    return{type:'hash',label:HASH_KINDS[q.length]};
  if(/^(?=.{1,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/.test(q))
    return{type:'domain',label:'Domain'};
  return{type:'invalid',label:'Not recognized'};
};
const kindOf=v=>detect(v)?.label||'—';

export default function ThreatIntel(){
  const {toast,demo,refresh,paused}=useApp();
  const [tab,setTabState]=useState(tabFromUrl);
  const setTab=useCallback(id=>{
    setTabState(id);
    try{ const p=new URLSearchParams(location.search);
      if(id==='lookup')p.delete('tab'); else p.set('tab',id);
      const qs=p.toString();
      history.pushState(null,'',
        `${location.pathname}${qs?`?${qs}`:''}#intel`);
    }catch{/* best effort */}
  },[]);
  useEffect(()=>{ const h=()=>setTabState(tabFromUrl());
    window.addEventListener('popstate',h);
    return ()=>window.removeEventListener('popstate',h); },[]);
  const [ioc,setIoc]=useState('');
  const [lookup,setLookup]=useState(null);
  const [lookupBusy,setLookupBusy]=useState(false);
  const [huntOs,setHuntOs]=useState('linux');
  const [huntBusy,setHuntBusy]=useState(false);
  const [confirm,setConfirm]=useState(null);
  const [data,setData]=useState(()=>peek('page:intel'));
  const [dataErr,setDataErr]=useState('');
  const [busy,setBusy]=useState('');
  const [blockIp,setBlockIp]=useState('');
  const [allowIn,setAllowIn]=useState('');
  const [ledgerQ,setLedgerQ]=useState('');
  const [sharedQ,setSharedQ]=useState('');
  const [ledgerPage,setLedgerPage]=useState(0);
  const [dragOver,setDragOver]=useState(false);
  const [inputErr,setInputErr]=useState('');
  const [lastJob,setLastJob]=useState(null);
  const [fileJobs,setFileJobs]=useState(()=>peek('page:filejobs')?.items||[]);
  const [fileMeta,setFileMeta]=useState(null);
  const [fileBusy,setFileBusy]=useState(false);
  const [jobDetail,setJobDetail]=useState(null);
  const [jobOpen,setJobOpen]=useState(false);
  const fileRef=useRef(null);
  const LEDGER_SIZE=12;

  const loadIntel=useCallback(async(fresh=false)=>{
    try{ const r=await area.getThreatIntelFull(fresh); setData(r); remember('page:intel',r); setDataErr(''); }
    catch(e){ setDataErr(e.message||'Threat intel load failed'); }
  },[]);
  const fileOpenedRef=useRef(false);
  const loadFiles=useCallback(async()=>{
    fileOpenedRef.current=true;
    try{ const r=await area.getFileJobs();
      setFileJobs(r.items||[]); setFileMeta(r); remember('page:filejobs',r);
    }catch(e){ setFileMeta({error:e.message,items:[]}); }
  },[]);
  useEffect(()=>{ loadIntel(); },[loadIntel]);
  // File-analysis jobs are part of the IOC Lookup tab; load them
  // only when that tab is shown, just after first paint.
  useEffect(()=>{ if(tab!=='lookup')return;
    const t=setTimeout(loadFiles,900);
    return ()=>clearTimeout(t); },[tab,loadFiles]);
  useEffect(()=>{ const ms={'30s':30000,'1m':60000,'5m':300000,'15m':900000}[refresh]; if(paused)return;
    if(!ms)return; const i=setInterval(()=>{loadIntel(true);
      if(fileOpenedRef.current)loadFiles();},ms);
    return ()=>clearInterval(i); },[refresh,paused,loadIntel,loadFiles]);

  const runAction=async(payload,label)=>{
    setBusy(label);
    try{
      const st=await area.runIntelAction(payload);
      if(st.demo)toast(st.message);
      else if(st.done)toast(st.message||(st.ok?'Done.':'Action failed.'),
        st.ok?'':'err');
      else toast(st.message||'Action queued.');
      await loadIntel(true);
    }catch(e){ toast('Action failed: '+e.message,'err'); }
    finally{ setBusy(''); }
  };

  const pollJob=useCallback(id=>{
    if(id==null)return;
    let tries=0;
    const tick=async()=>{
      tries++;
      try{ const r=await area.getFileJobs();
        setFileJobs(r.items||[]); setFileMeta(r);
        remember('page:filejobs',r);
        const job=(r.items||[]).find(j=>String(j.id)===String(id));
        if(job)setLastJob(prev=>prev&&String(prev.id)===String(id)
          ?{...prev,status:job.status}:prev);
        if(job&&/finish|complete|success|fail|error/i.test(job.status||''))
          return;
      }catch{/* keep polling */}
      if(tries<30)setTimeout(tick,4000);
    };
    setTimeout(tick,2500);
  },[]);

  const analyze=async()=>{
    const q=ioc.trim();
    const d=detect(q);
    if(!q||!d){setInputErr('Enter something to analyze — an IP, domain, URL, email or file hash, or drop a file.');return;}
    if(d.type==='invalid'){
      setInputErr('Could not recognize "'+q+'". Examples: 8.8.8.8 · '
        +'example.com · https://example.com/page · user@example.com · '
        +'a 32/40/64-character file hash — or drop a file to analyze it.');
      return;
    }
    setInputErr('');
    setLookupBusy(true); setLookup(null);
    try{
      const r=await area.lookupIOC(q);
      setLookup({query:q,kind:d.label,type:d.type,result:r,
        parsed:area.parseLookup(r)});
      if(d.type==='hash'){
        // Hashes also go to the file-analysis service as a job.
        try{
          const jr=await area.submitFileHashFull(q);
          if(jr.demo)toast(jr.message);
          else if(jr.error)toast('File analysis submit failed: '+jr.error,'err');
          else{ setLastJob({id:jr.job?.id??null,kind:d.label,label:q,
              status:'submitted'});
            toast('Hash submitted for file analysis'
              +(jr.job?.id!=null?' (job '+jr.job.id+')':''));
            pollJob(jr.job?.id); }
        }catch(e){ toast('File analysis submit failed: '+e.message,'err'); }
      }
    }catch(e){ toast('Lookup failed: '+e.message,'err'); }
    setLookupBusy(false);
  };

  const huntType=lookup?(lookup.type==='ip'?'ip'
    :lookup.type==='hash'?'hash':null):null;
  const doHunt=async()=>{
    setConfirm(null); setHuntBusy(true);
    try{
      const r=await area.huntIOC({iocType:huntType,iocValue:lookup.query,os:huntOs});
      if(r.demo)toast(r.message);
      else if(r.error)toast('Hunt failed: '+r.error,'err');
      else toast('Endpoint hunt started'+(r.huntId?' (hunt '+r.huntId+')':'')
        +(r.artifactName?' · '+r.artifactName:''));
    }catch(e){ toast('Hunt failed: '+e.message,'err'); }
    setHuntBusy(false);
  };

  const openJob=async(id)=>{
    setJobDetail(null); setJobOpen(true);
    try{ const r=await area.getFileJob(id); setJobDetail(r.item||null);
      if(!r.item)toast(r.error||'Job detail unavailable','err');
    }catch(e){ toast('Job detail failed: '+e.message,'err'); }
  };

  const submitFile=async(file)=>{
    if(!file)return;
    setInputErr(''); setFileBusy(true);
    try{
      const r=await area.submitFileUpload(file);
      if(r.demo)toast(r.message);
      else if(r.error)toast('Upload failed: '+r.error,'err');
      else{ setLastJob({id:r.job?.id??null,kind:'File',
          label:file.name,status:'submitted'});
        toast('File submitted for analysis'
          +(r.job?.id!=null?' (job '+r.job.id+')':''));
        pollJob(r.job?.id); }
    }catch(e){ toast('Upload failed: '+e.message,'err'); }
    setFileBusy(false);
  };

  const ledger=data?.ledger||{total:0,bySource:{},byStatus:{},recent:[]};
  const intel=data?.intel||{configured:false,eventsCount:null,recentIndicators:[]};
  const pipeline=data?.pipeline||{paused:false,timers:{},ledgerUpdatedAt:''};
  const allowlist=data?.allowlist||{builtin:[],custom:[]};
  const ledgerFiltered=(ledger.recent||[]).filter(e=>!ledgerQ||
    (e.ip+' '+e.source+' '+e.status).toLowerCase().includes(ledgerQ.toLowerCase()));
  const ledgerPages=Math.max(1,Math.ceil(ledgerFiltered.length/LEDGER_SIZE));
  const safeLedgerPage=Math.min(ledgerPage,ledgerPages-1);
  const ledgerRows=ledgerFiltered.slice(safeLedgerPage*LEDGER_SIZE,
    safeLedgerPage*LEDGER_SIZE+LEDGER_SIZE);
  const sharedRows=(intel.recentIndicators||[]).filter(x=>!sharedQ||
    (x.value+' '+x.type+' '+(x.eventInfo||'')+' '+(x.category||''))
      .toLowerCase().includes(sharedQ.toLowerCase()));
  const p=lookup?.parsed;

  return <>
    <PageHead title="Threat Intelligence &amp; IOC Analysis"
      sub="Look up an indicator or file, manage blocking, search indicators, and review intelligence events. Feed sync controls live in Automation."/>
    <Tabs active={tab} onChange={setTab} tabs={TABS.map(([id,label,icon])=>({
      key:id,
      label:<><Icon name={icon} size={15}/>{label}</>,
      badge:id==='blocked'&&data
          ?Number(ledger.byStatus?.blocked||0).toLocaleString('en-US')
        :id==='events'&&intel.eventsCount!=null
          ?Number(intel.eventsCount).toLocaleString('en-US')
        :null}))}/>
    {!data&&!dataErr&&<Card style={{marginBottom:14}}>
      <span className="small mut">Loading threat intelligence data...</span></Card>}
    {dataErr&&<Card style={{marginBottom:14,borderColor:'rgba(251,191,36,.5)'}}>
      <Pill cls="p-med">Partial data</Pill>{' '}
      <span className="small mut">Threat intel pipeline data could not be loaded: {dataErr}</span>
      {' '}<Btn sm ghost onClick={()=>loadIntel(true)}>Retry</Btn></Card>}

    {tab==='lookup'&&<Section title="IOC Lookup"
      sub="One analyzer for everything: paste an IP address, domain, URL, email or file hash — or drop a file — and it is analyzed the right way automatically. Block it or hunt for it across endpoints from the result.">
    <div onDragOver={e=>{e.preventDefault();setDragOver(true);}}
      onDragLeave={()=>setDragOver(false)}
      onDrop={e=>{e.preventDefault();setDragOver(false);
        submitFile(e.dataTransfer.files?.[0]);}}>
    <Card style={{padding:16,marginBottom:16,
        outline:dragOver?'2px dashed var(--teal, #2dd4bf)':'none',
        outlineOffset:-8}}>
      <div style={{display:'flex',gap:11,flexWrap:'wrap'}}>
        <span className="input" style={{flex:'1 1 340px',padding:'12px 15px'}}>
          <input className="realinput mono" style={{flex:1,minWidth:0}}
            placeholder="IP, domain, URL, email or file hash — or drop a file here..."
            value={ioc}
            onChange={e=>{setIoc(e.target.value);setInputErr('');}}
            onKeyDown={e=>e.key==='Enter'&&analyze()}/></span>
        <Btn grad style={{padding:'0 22px'}}
          disabled={lookupBusy||fileBusy} onClick={analyze}>
          {lookupBusy?'Analyzing...':'Analyze'}</Btn>
        <Btn ghost disabled={fileBusy}
          onClick={()=>fileRef.current?.click()}>
          {fileBusy?'Submitting file...':'Upload file'}</Btn>
        <input ref={fileRef} type="file" style={{display:'none'}}
          onChange={e=>{submitFile(e.target.files?.[0]);e.target.value='';}}/></div>
      <div style={{display:'flex',gap:8,marginTop:12,flexWrap:'wrap',alignItems:'center'}}>
        {ioc.trim()
          ?<Pill cls={detect(ioc)?.type==='invalid'?'p-med':'p-teal'}>
            Detected: {kindOf(ioc.trim())}</Pill>
          :<span className="small mut">
            Type is detected automatically. Files up to 650 KB.</span>}
        {detect(ioc)?.type==='hash'&&<span className="small mut">
          Hash: reputation lookup + file-analysis job, both from here.</span>}
        <span className="small mut" style={{marginLeft:'auto'}}>
          Allowlist (backend): {[...allowlist.builtin,...allowlist.custom]
            .join(', ')||'none returned'}</span></div>
      {inputErr&&<div className="small" style={{marginTop:10,
        color:'var(--amber, #fbbf24)',lineHeight:1.6}}>{inputErr}</div>}
      {lastJob&&<div style={{display:'flex',gap:10,marginTop:12,
          flexWrap:'wrap',alignItems:'center'}}>
        <Pill cls={/finish|complete|success/i.test(lastJob.status||'')
          ?'p-ok':/fail|error/i.test(lastJob.status||'')?'p-crit':'p-med'}>
          {lastJob.kind} analysis{lastJob.id!=null?' · job #'+lastJob.id:''}
          {' · '}{lastJob.status}</Pill>
        <span className="small mut mono" style={{wordBreak:'break-all'}}>
          {lastJob.label}</span>
        {lastJob.id!=null&&<Btn sm ghost
          onClick={()=>openJob(lastJob.id)}>View job result</Btn>}
      </div>}
    </Card></div>
    <div className="grid ti-split" style={{gridTemplateColumns:'1.15fr 1fr',alignItems:'stretch'}}>
      <div style={{display:'flex',flexDirection:'column'}}>
        <h3 style={{fontSize:16,marginBottom:12}}>
          {lookup?'IOC Enrichment: '+lookup.query:'IOC Enrichment'}</h3>
        <Card style={{flex:1,display:'flex',flexDirection:'column',minHeight:360}}>
          {!lookup&&<div className="small mut" style={{lineHeight:1.65}}>
            Enter an indicator and run Analyze. Results show only fields the
            reputation provider actually returns — no estimated scores.
            <div style={{marginTop:14,display:'flex',gap:8,flexWrap:'wrap'}}>
              {['8.8.8.8','example.com','https://example.com/path'].map(x=>
                <Btn key={x} sm ghost onClick={()=>{setIoc(x);setInputErr('');}}>
                  Try {x}</Btn>)}
            </div>
            <div style={{marginTop:14}}>
              IP and hash results can be blocked or hunted across endpoints
              straight from here. Hash and file submissions also create a
              file-analysis job, tracked below.</div></div>}
          {lookup&&lookup.result.demo&&
            <div className="small mut">{lookup.result.message}</div>}
          {lookup&&!lookup.result.demo&&lookup.result.configured===false&&
            <div className="small mut" style={{lineHeight:1.65}}>
              Reputation lookup is not configured on the backend
              (status: {lookup.result.status||'connector_not_configured'}).
              No enrichment is available for {lookup.query}.
              <div style={{marginTop:14,lineHeight:1.65}}>
                Once the reputation key is added on the server, this panel
                will show malicious-engine counts, reputation, GeoIP/ASN and
                categories for the indicator. Until then, blocking and
                endpoint hunting below still work on the indicator itself.</div>
              </div>}
          {lookup&&!lookup.result.demo&&lookup.result.configured!==false&&!p&&
            <div className="small mut" style={{lineHeight:1.65}}>
              The reputation provider returned no attributes for {lookup.query}
              {' '}(status: {lookup.result.status||'unknown'}
              {lookup.result.error?'; '+lookup.result.error:''}).
              {lookup.type==='hash'?' The file-analysis job result is tracked above and in the jobs list below.':''}</div>}
          {lookup&&p&&<>
            <div style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}>
              <b>Indicator Enrichment Details: {lookup.query}</b>
              <Pill cls="p-mut">{lookup.kind}</Pill></div>
            <div className="grid ti-enrich" style={{gridTemplateColumns:'repeat(4,1fr)',gap:0,margin:'16px 0',
              border:'1px solid var(--border)',borderRadius:11,overflow:'hidden'}}>
              <div style={{padding:'14px 16px',background:'var(--panel2)'}}>
                <div className="small mut">Malicious engines</div>
                <div style={{fontSize:25,fontWeight:800,marginTop:5,
                  color:p.malicious>0?'var(--red)':'var(--green)'}}>
                  {p.malicious??'—'} <span className="mut" style={{fontSize:14}}>
                  / {p.engines??'—'}</span></div>
                <div className="small mut" style={{lineHeight:1.45}}>
                  {p.suspicious!=null?p.suspicious+' suspicious · ':''}
                  {p.stats?((p.stats.harmless||0)+' harmless · '+(p.stats.undetected||0)+' undetected'):''}</div></div>
              <div style={{padding:'14px 16px',background:'var(--panel2)',borderLeft:'1px solid var(--border)'}}>
                <div className="small mut">Reputation</div>
                <div style={{fontSize:25,fontWeight:800,marginTop:5}}>
                  {p.reputation??'—'}</div>
                <div className="small mut" style={{lineHeight:1.45}}>
                  {p.votes?('votes: '+(p.votes.harmless||0)+' harmless / '
                    +(p.votes.malicious||0)+' malicious'):'no vote data returned'}</div></div>
              <div style={{padding:'14px 16px',background:'var(--panel2)',borderLeft:'1px solid var(--border)'}}>
                <div className="small mut">Abuse Reports</div>
                <div className="small mut" style={{lineHeight:1.55,marginTop:9}}>
                  Unavailable — no abuse-report source is connected to this lookup.</div></div>
              <div style={{padding:'14px 16px',background:'var(--panel2)',borderLeft:'1px solid var(--border)'}}>
                <div className="small mut">GeoIP / ASN</div>
                <div className="small" style={{lineHeight:1.6,marginTop:7}}>
                  {[p.country,p.asOwner,p.asn!=null?'ASN '+p.asn:'',p.network,
                    p.registrar].filter(Boolean).join(' · ')
                    ||'Not returned by the provider.'}</div></div>
            </div>
            {p.lastAnalysis&&<div className="kv">
              <span className="mut">Last analysis (PKT)</span><b>{p.lastAnalysis}</b></div>}
            {p.creationDate&&<div className="kv">
              <span className="mut">Domain created (PKT)</span><b>{p.creationDate}</b></div>}
            {p.categories.length>0&&<div className="kv">
              <span className="mut">Categories</span>
              <b style={{textAlign:'right'}}>{[...new Set(p.categories)].join(', ')}</b></div>}
            {p.tags.length>0&&<div className="kv">
              <span className="mut">Tags</span>
              <b style={{textAlign:'right'}}>{p.tags.join(', ')}</b></div>}
          </>}
          {lookup&&<div style={{display:'flex',gap:10,marginTop:'auto',paddingTop:18,flexWrap:'wrap',alignItems:'center'}}>
            <Btn grad sm disabled={!ipLike(lookup.query)||!!busy}
              title={ipLike(lookup.query)?'Queue a block for this IP'
                :'Only IP indicators can be blocked'}
              onClick={()=>runAction({action:'block',ip:lookup.query},'Blocking...')}>
              {busy==='Blocking...'?'Blocking...':'Block indicator'}</Btn>
            <label className="small mut">Hunt OS{' '}
              <select className="input" style={{width:'auto',display:'inline-block'}}
                value={huntOs} onChange={e=>setHuntOs(e.target.value)}>
                <option value="linux">Linux</option>
                <option value="windows">Windows</option>
                <option value="ALL">All (defaults to Linux artifact)</option>
              </select></label>
            <Btn ghost sm disabled={!huntType||huntBusy}
              title={huntType?'Start a fleet hunt for this indicator'
                :'Endpoint hunt supports IP and hash indicators'}
              onClick={()=>setConfirm('hunt')}>
              {huntBusy?'Starting hunt...':'Hunt on endpoints'}</Btn>
            {!huntType&&<span className="small mut">
              Endpoint hunt supports IP and hash indicators only.</span>}
          </div>}
        </Card>
      </div>
      <div style={{display:'flex',flexDirection:'column'}}>
        <h3 style={{fontSize:16,marginBottom:12}}>Intelligence status &amp; blocked IOCs</h3>
        <Card style={{flex:1,display:'flex',flexDirection:'column',minHeight:360,maxHeight:470,overflow:'hidden'}}>
          <b>Intelligence ingestion status</b>
          <div style={{marginTop:9}}>
            <div className="kv" style={{padding:'7px 0',borderBottom:'1px solid rgba(30,42,68,.6)'}}>
              <span style={{fontWeight:600}}>Block ledger</span>
              <Pill cls={ledger.available?'p-ok':'p-med'}>
                {ledger.available?'Live':'Unavailable'}</Pill>
              <span className="mut">{Number(ledger.total||0).toLocaleString('en-US')} entries</span>
              <span className="small mut" style={{marginLeft:'auto'}}>
                {pipeline.paused?'Pipeline paused':'Pipeline active'}</span></div>
            <div className="kv" style={{padding:'7px 0',borderBottom:'1px solid rgba(30,42,68,.6)'}}>
              <span style={{fontWeight:600}}>Published indicators</span>
              <Pill cls={intel.configured?'p-ok':'p-med'}>
                {intel.configured?'Connected':'Not configured'}</Pill>
              <span className="mut">{intel.eventsCount!=null
                ?Number(intel.eventsCount).toLocaleString('en-US')+' events':'—'}</span>
              <span className="small mut" style={{marginLeft:'auto'}}>
                feed timer: {pipeline.timers?.feedPull||'—'} ·
                intel timer: {pipeline.timers?.intelPull||'—'}</span></div>
            {(intel.recentIndicators||[]).slice(0,3).map((x,i)=>
              <div key={x.id+i} className="kv" style={{padding:'7px 0',borderBottom:'1px solid rgba(30,42,68,.6)'}}>
                <span className="mono" style={{fontWeight:600}}>{x.value}</span>
                <Pill cls="p-teal">{x.type}</Pill>
                <span className="mut">{x.category||x.eventInfo||''}</span></div>)}
          </div>
          <b style={{display:'block',margin:'17px 0 6px'}}>Recently Blocked IOCs</b>
          <div style={{overflowY:'auto',minHeight:0,flex:1,paddingRight:4}}>
            <BlockedTable rows={(ledger.recent||[]).slice(0,10)}
              busy={busy} runAction={runAction}/>
          </div>
        </Card>
      </div>
    </div>
    <div style={{marginTop:22}}>
      <h3 style={{fontSize:16,marginBottom:4}}>File analysis jobs</h3>
      <p className="small mut" style={{lineHeight:1.65,margin:'0 0 12px'}}>
        Hash and file submissions from the analyzer above appear here
        as jobs. Click a job to review its analyzer results.</p>
    <Card style={{padding:20}}>
      <div style={{display:'flex',gap:11,alignItems:'center',flexWrap:'wrap'}}>
        <h3 style={{margin:0}}>Analysis jobs</h3>
        <Btn ghost sm onClick={loadFiles} style={{marginLeft:'auto'}}>
          Refresh jobs</Btn>
      </div>
      {fileMeta&&fileMeta.configured===false&&
        <p className="small" style={{marginTop:12}}>
          File analysis is not configured on the backend.</p>}
      {fileMeta?.error&&<p className="small" style={{marginTop:12}}>
        Analysis jobs could not be loaded: {fileMeta.error}</p>}
      {fileJobs.length>0&&<table style={{marginTop:18}}><thead><tr>
        <th>Job</th><th>Name / hash</th><th>Status</th><th>Analyzers</th>
        <th>Received (PKT)</th></tr></thead>
        <tbody>{fileJobs.slice(0,25).map(j=>
          <tr key={j.id} className="rowh" style={{cursor:'pointer'}}
            onClick={()=>openJob(j.id)} title="View job details">
            <td className="mono">#{j.id}</td>
            <td className="mono small" style={{wordBreak:'break-all'}}>
              {j.name||j.md5}
              {j.analyzers?.length>0&&
                <div className="mut">{j.analyzers.join(', ')}</div>}</td>
            <td><Pill cls={/finish|complete|success/i.test(j.status||'')?'p-ok':'p-med'}>
              {j.status||'—'}</Pill></td>
            <td className="mut">{j.analyzerCount??'—'}
              {j.analyzerFailed?` (${j.analyzerFailed} failed)`:''}</td>
            <td className="mut small">{j.receivedAt?area.fmtPKT(j.receivedAt):'—'}</td></tr>)}
        </tbody></table>}
      {!fileJobs.length&&fileMeta&&!fileMeta.error&&
        <div className="small mut" style={{marginTop:16}}>No analysis jobs yet.</div>}
    </Card>
    </div></Section>}

    {tab==='blocked'&&<Section title="Blocked indicators &amp; blocking pipeline"
      sub="The automatic blocking ledger, pipeline timers, manual block/unblock controls and the allowlist of addresses that must never be blocked.">
    <div className="grid ti-metrics" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
      {[['Tracked indicators',ledger.total,'proactive block ledger'],
        ['Currently blocked',ledger.byStatus?.blocked||0,''],
        ['Expired blocks',ledger.byStatus?.expired||0,''],
        ['Published intel events',intel.eventsCount??'—','']]
        .map(m=><Card key={m[0]} className="metric"><div className="lab">{m[0]}</div>
          <div className="val">{typeof m[1]==='number'?m[1].toLocaleString('en-US'):m[1]}</div>
          <div className="foot">{m[2]}</div></Card>)}
    </div>
    <div className="grid ti-split" style={{gridTemplateColumns:'1.3fr 1fr'}}>
      <Card style={{padding:'16px 6px 4px'}}>
        <div style={{padding:'0 12px'}}><h3>Block Ledger / Pipeline</h3>
          <div className="small mut" style={{lineHeight:1.65,margin:'6px 0'}}>
            This is the automatic blocking pipeline. Threat feeds and published
            intelligence are collected on timers (right), malicious IP addresses are
            added to this ledger and blocked, and temporary blocks expire on
            schedule. You can also block an IP manually here, unblock an
            entry, make a block permanent, pull feeds now, pause or resume
            auto-pull, and manage the allowlist of addresses that must never
            be blocked.</div>
          <div className="hint">Proactive + reactive blocks · expiry shown per entry · dedup cache prevents repeats
            {pipeline.ledgerUpdatedAt?' · ledger updated '+area.fmtPKT(pipeline.ledgerUpdatedAt)+' PKT':''}</div>
          <div className="small mut" style={{marginTop:6}}>
            Sources: {Object.entries(ledger.bySource||{})
              .map(([s,n])=>s+': '+n).join(' · ')||'none returned'}</div></div>
        <div style={{display:'flex',gap:9,padding:'12px',flexWrap:'wrap'}}>
          <input className="input mono" style={{flex:'1 1 220px'}}
            placeholder="Block an IP now" value={blockIp}
            onChange={e=>setBlockIp(e.target.value)}
            onKeyDown={e=>{if(e.key==='Enter'&&ipLike(blockIp)&&!busy){
              runAction({action:'block',ip:blockIp.trim()},'Blocking...');
              setBlockIp('');}}}/>
          <Btn sm disabled={!!busy||!ipLike(blockIp)}
            onClick={()=>{runAction({action:'block',ip:blockIp.trim()},'Blocking...');
              setBlockIp('');}}>
            {busy==='Blocking...'?'Blocking...':'Block IP'}</Btn>
          <input className="input" style={{flex:'1 1 200px'}}
            placeholder="Search ledger (IP, source, status)" value={ledgerQ}
            onChange={e=>{setLedgerQ(e.target.value);setLedgerPage(0);}}/>
        </div>
        <div style={{padding:'0 12px'}}>
          <BlockedTable rows={ledgerRows} busy={busy} runAction={runAction} full/>
        </div>
        <Pager page={safeLedgerPage} pages={ledgerPages}
          total={ledgerFiltered.length} setPage={setLedgerPage}
          note={'of '+Number(ledger.total||0).toLocaleString('en-US')+' ledger entries returned (most recent first)'}/>
      </Card>
      <div style={{display:'flex',flexDirection:'column',gap:14}}>
        <Card><h3>Pipeline Timers</h3>
          <div style={{marginTop:10}}>
            {[['Feed collection',pipeline.timers?.feedPull||'—'],
              ['Published-intel collection',pipeline.timers?.intelPull||'—'],
              ['Block expiry sweep',pipeline.timers?.expiry||'—'],
              ['Pipeline state',pipeline.paused?'Paused':'Active'],
              ['Ledger updated',pipeline.ledgerUpdatedAt
                ?area.fmtPKT(pipeline.ledgerUpdatedAt)+' PKT':'—']]
              .map(t=><div key={t[0]} className="kv">
                <span className="mut">{t[0]}</span><b>{t[1]}</b></div>)}
          </div>
          {pipeline.paused&&<p className="small" style={{lineHeight:1.6,marginTop:10}}>
            Auto-pull is paused — feeds are not being collected.
            The block-expiry timer keeps running.</p>}
          <div style={{display:'flex',gap:9,marginTop:14,flexWrap:'wrap'}}>
            <Btn sm disabled={!!busy}
              onClick={()=>runAction({action:'pull'},'Starting pull...')}>
              {busy==='Starting pull...'?'Starting...':'Pull feeds now'}</Btn>
            <Btn sm ghost disabled={!!busy}
              onClick={()=>runAction({action:'pause',paused:!pipeline.paused},'Updating...')}>
              {pipeline.paused?'Resume auto-pull':'Pause auto-pull'}</Btn>
          </div></Card>
        <Card><h3>Allowlist</h3>
          <div className="hint" style={{marginBottom:11}}>
            Allowlisted addresses are never blocked. Built-in guardrails are
            locked; dashboard entries can be added and removed.</div>
          <div style={{display:'flex',gap:8,flexWrap:'wrap'}}>
            {allowlist.builtin.map(a=>
              <Chip key={'b'+a} on>{a} (built-in, locked)</Chip>)}
            {allowlist.custom.map(a=>
              <Chip key={'c'+a} on>{a}
                <span style={{cursor:'pointer',marginLeft:6}} title="Remove"
                  onClick={()=>runAction(
                    {action:'allowlist_remove',entry:a},'Removing...')}>
                  remove</span></Chip>)}
            {!allowlist.builtin.length&&!allowlist.custom.length&&
              <span className="small mut">No allowlist entries returned.</span>}
          </div>
          <div style={{display:'flex',gap:9,marginTop:14}}>
            <input className="input mono" style={{flex:1}}
              placeholder="Add an IP or CIDR range"
              value={allowIn} onChange={e=>setAllowIn(e.target.value)}/>
            <Btn sm disabled={!!busy||!allowIn.trim()}
              onClick={()=>{runAction(
                {action:'allowlist_add',entry:allowIn.trim()},'Adding...');
                setAllowIn('');}}>
              Add</Btn></div>
        </Card>
      </div>
    </div></Section>}

    {tab==='indicators'&&<Section title="Indicators"
      sub="Every indicator in one place: the most recent published indicators shared by other organisations, plus server-side search, export and correlation of all stored indicators. Add, edit or delete indicators where your role permits.">
      <h3 style={{fontSize:16,marginBottom:10}}>Recently published indicators</h3>
    <Card style={{padding:'16px 6px 4px'}}>
      <div style={{padding:'0 12px 10px'}}>
        <div className="small mut" style={{lineHeight:1.65}}>
          The filter below searches only the recent indicators already
          loaded on this page. A full-text search across all published
          indicators is not available from the backend (that search
          endpoint is not enabled), so nothing here pretends to search
          the whole set — use the server-side search further down
          this section for every stored indicator.</div>
        <div style={{display:'flex',gap:9,marginTop:12,flexWrap:'wrap',
          alignItems:'center'}}>
          <input className="input mono" style={{flex:'1 1 240px'}}
            placeholder="Search loaded indicators (value, type, event)"
            value={sharedQ} onChange={e=>setSharedQ(e.target.value)}/>
          <span className="small mut">{sharedRows.length} of
            {' '}{(intel.recentIndicators||[]).length} loaded indicators
            {intel.eventsCount!=null?' · '+Number(intel.eventsCount)
              .toLocaleString('en-US')+' published events total':''}</span>
        </div>
      </div>
      {!data&&!dataErr
        ?<div className="mut" style={{padding:24,textAlign:'center'}}>
          Loading published indicators...</div>
        :!intel.configured
        ?<div className="mut" style={{padding:24,textAlign:'center'}}>
          The intelligence platform is not configured, so no published indicators are available.</div>
        :<table><thead><tr><th>Value</th><th>Type</th><th>Event</th>
            <th>Date</th><th style={{textAlign:'right'}}>Action</th></tr></thead>
          <tbody>{sharedRows.length
            ?sharedRows.map((x,i)=>
              <tr key={x.id+i} className="rowh">
                <td className="mono" style={{fontWeight:600}}>{x.value}</td>
                <td><Pill cls="p-teal">{x.type||'—'}</Pill></td>
                <td className="mut small">{x.eventInfo||('Event '+x.eventId)}
                  {x.category&&<div>{x.category}</div>}</td>
                <td className="mut small">{x.eventDate
                  ||(x.timestamp?area.fmtPKT(x.timestamp):'—')}</td>
                <td style={{textAlign:'right'}}>
                  {ipLike(x.value)
                    ?<Btn sm ghost disabled={!!busy}
                      onClick={()=>runAction({action:'block',ip:x.value},'Blocking...')}>
                      Block</Btn>
                    :<span className="mut">—</span>}</td></tr>)
            :<tr><td colSpan="5" className="mut" style={{textAlign:'center',padding:24}}>
              {sharedQ?'No loaded indicators match your search.'
                :'No published indicators found.'}</td></tr>}
          </tbody></table>}
    </Card>
      <h3 style={{fontSize:16,margin:'22px 0 10px'}}>Search, correlation and management</h3>
      <IntelIndicatorsSection/>
    </Section>}

    {tab==='events'&&<Section title="Intelligence Events"
      sub="An intelligence event is a grouped intelligence report: related indicators bundled together with context, tags and a confidence level, and the campaign or threat actor when known. Open an event to view or add its indicators and tags, publish it to share it, or delete it. Unpublished events stay private to your organisation.">
      <IntelStatusStrip/>
      <IntelEventsSection/>
    </Section>}




    {confirm==='hunt'&&lookup&&<Modal title="Start endpoint hunt"
      sub={'Fleet hunt for '+lookup.query+' ('+huntType+', '+huntOs+')'}
      onClose={()=>setConfirm(null)}>
      <p className="small mut" style={{lineHeight:1.65,marginTop:14}}>
        This starts a real hunt across enrolled endpoints for this indicator.
        Results appear in the forensics hunt list. Continue?</p>
      <div style={{display:'flex',gap:10,marginTop:16}}>
        <Btn grad sm onClick={doHunt}>Start hunt</Btn>
        <Btn ghost sm onClick={()=>setConfirm(null)}>Cancel</Btn>
      </div></Modal>}

    {jobOpen&&<Modal title={jobDetail?jobDetail.name:'File analysis job'}
      sub={jobDetail?('Job #'+jobDetail.id+' · '+jobDetail.status):'Loading...'}
      onClose={()=>setJobOpen(false)}>
      <div style={{marginTop:14}}>
        {!jobDetail?<p className="small mut">Loading job details...</p>:<>
          {[['Status',jobDetail.status||'—'],
            ['Received (PKT)',jobDetail.receivedAt?area.fmtPKT(jobDetail.receivedAt):'—'],
            ['Finished (PKT)',jobDetail.finishedAt?area.fmtPKT(jobDetail.finishedAt):'—'],
            ['Analyzers',(jobDetail.analyzerCount??0)+' run · '
              +(jobDetail.analyzerFailed??0)+' failed'],
            ['MD5',jobDetail.md5||'—'],
            ['SHA-256',jobDetail.sha256||'—'],
            ['SHA-1',jobDetail.sha1||'—'],
            ['Type',jobDetail.mimetype||jobDetail.classification||'—'],
            ['Source',jobDetail.source||'—']]
            .map(r=><div key={r[0]} className="kv">
              <span className="mut">{r[0]}</span>
              <b className="mono small" style={{textAlign:'right',wordBreak:'break-all'}}>{r[1]}</b></div>)}
          <div className="sect">Analyzer results</div>
          {jobDetail.reports?.length?jobDetail.reports.map((r,i)=>
            <div key={r.name+i} style={{marginBottom:12}}>
              <b className="small">{r.name}</b>{' '}
              <Pill cls={r.status==='SUCCESS'?'p-ok':r.status==='FAIL'?'p-crit':'p-med'}>
                {r.status||'—'}</Pill>
              {(r.error||r.summary)&&<p className="small mut"
                style={{whiteSpace:'pre-wrap',wordBreak:'break-word',
                  lineHeight:1.6,marginTop:5}}>{r.error||r.summary}</p>}
            </div>)
          :<p className="small mut">No analyzer reports yet — the job may still be running.</p>}
          {jobDetail.errors?.length>0&&<>
            <div className="sect">Errors</div>
            {jobDetail.errors.map((e,i)=>
              <p key={i} className="small mut" style={{whiteSpace:'pre-wrap'}}>{e}</p>)}
          </>}
        </>}
      </div></Modal>}
  </>;
}

function BlockedTable({rows,busy,runAction,full}){
  if(!rows?.length)
    return <div className="small mut" style={{padding:'14px 0'}}>
      No indicators in the ledger yet.</div>;
  return <table><thead><tr><th style={{paddingLeft:0}}>Indicator</th>
      <th>Source / Feed</th><th>Status</th><th>First seen (PKT)</th>
      {full&&<th>Case</th>}
      <th style={{textAlign:'right',paddingRight:0}}>Action</th></tr></thead>
    <tbody>{rows.map((b,i)=>
      <tr key={b.ip+i} className="rowh">
        <td className="mono" style={{paddingLeft:0}}>{b.ip}</td>
        <td className="mut">{b.source||'—'}</td>
        <td><Pill cls={b.status==='blocked'?'p-crit'
            :b.status==='expired'?'p-mut':'p-med'}>
            {b.status||'—'}{b.status==='blocked'&&b.permanent?' · permanent':''}</Pill>
          {b.status==='blocked'&&!b.permanent&&b.expiry&&
            <div className="small mut">until {area.fmtPKT(b.expiry)}</div>}</td>
        <td className="mut small">{b.firstSeen?area.fmtPKT(b.firstSeen):'—'}</td>
        {full&&<td className="mut">{b.caseId!=null?'#'+b.caseId:'—'}</td>}
        <td style={{textAlign:'right',paddingRight:0,whiteSpace:'nowrap'}}>
          {b.status==='blocked'?<>
            <Btn sm ghost disabled={!!busy}
              onClick={()=>runAction({action:'unblock',ip:b.ip},'Unblocking...')}>
              Unblock</Btn>{' '}
            {!b.permanent&&<Btn sm ghost disabled={!!busy}
              onClick={()=>runAction({action:'extend',ip:b.ip},'Updating...')}>
              Make permanent</Btn>}
          </>:b.status==='expired'
            ?<Btn sm ghost disabled={!!busy}
              onClick={()=>runAction({action:'block',ip:b.ip},'Blocking...')}>
              Block again</Btn>
            :<span className="mut">—</span>}
        </td></tr>)}
    </tbody></table>;
}
