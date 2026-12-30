// Rule Discovery & Approval (Centralized AI SOC Phase 3): trusted
// community sources are fetched as untrusted text, evaluated
// deterministically (AI narrative only when the model is reachable),
// and nothing activates without human approval. Approval stages via
// the Rules pipeline; deploy writes manager files and waits for the
// human SIEM restart + confirm. Rejected items never stage.
import React,{useState,useEffect,useCallback,useRef} from 'react';
import {Card,Pill,Btn,PageHead,Tabs,Modal,Toggle,Icon} from '../components/ui.jsx';
import {SEVERITY_CLASS} from '../theme/themes.js';
import * as soc from '../api/area-soc.js';
import {useApp} from '../App.jsx';

const fmtPKT=t=>{ if(!t)return '—'; const d=new Date(t);
  return isNaN(d)?'—':d.toLocaleString('en-US',{timeZone:'Asia/Karachi',
    month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',
    hour12:false})+' PKT'; };
const FORMAT_LABEL={sigma:'Sigma',yara:'YARA','network-ids':'Network IDS',
  native:'Native XML','exploit-intel':'Exploit',
  vulnerability:'Vulnerability'};
const SOURCE_TYPES=[['sigma','Sigma'],['yara','YARA'],
  ['network-ids','Network IDS'],['exploit','Exploit'],
  ['vulnerability','Vulnerability']];
const typeOfSource=s=>s.type||({sigma:'sigma',yara:'yara',
  'network-ids':'network-ids','exploit-intel':'exploit',
  vulnerability:'vulnerability'}[s.format]||'sigma');
const statusPill=s=>({pending:<Pill cls="p-med">Pending approval</Pill>,
  approved:<Pill cls="p-ok">Approved</Pill>,
  rejected:<Pill cls="p-crit">Rejected</Pill>,
  'rolled-back':<Pill cls="p-mut">Rolled back</Pill>}[s]
  ||<Pill cls="p-mut">{s}</Pill>);
const prioPill=a=>{ if(!a)return <Pill cls="p-mut">Not evaluated</Pill>;
  const cls=SEVERITY_CLASS[Object.keys(SEVERITY_CLASS).find(k=>k.toLowerCase()===String(a.priority||'').toLowerCase())]||'p-mut';
  return <Pill cls={cls}>{a.priority} · {a.priorityScore}</Pill>; };
const healthPill=s=>({healthy:<Pill cls="p-ok">Healthy</Pill>,
  failing:<Pill cls="p-crit">Failing</Pill>,
  checking:<Pill cls="p-low">Checking</Pill>,
  disabled:<Pill cls="p-mut">Disabled</Pill>,
  manual:<Pill cls="p-mut">Manual</Pill>,
  'never-checked':<Pill cls="p-med">Never checked</Pill>}[s.health]
  ||<Pill cls="p-mut">{s.health}</Pill>);
const INTERVALS=[[60,'Hourly'],[360,'Every 6 hours'],[720,'Every 12 hours'],
  [1440,'Daily'],[10080,'Weekly']];

export default function Discovery(){
  const {toast,demo,hasPerm}=useApp();
  const canApprove=hasPerm('rule:approve');
  const canWrite=hasPerm('rule:write');
  const canManageSources=hasPerm('schedule:manage');
  const [tab,setTab]=useState('queue');
  const [overview,setOverview]=useState(null);
  const [items,setItems]=useState(null);
  const [total,setTotal]=useState(0);
  const [page,setPage]=useState(0);
  const [statusFilter,setStatusFilter]=useState('pending');
  const [sourceFilter,setSourceFilter]=useState('');
  const [q,setQ]=useState('');
  const [error,setError]=useState('');
  const [busy,setBusy]=useState('');
  const [detail,setDetail]=useState(null);
  const [submitOpen,setSubmitOpen]=useState(false);
  const [sourceForm,setSourceForm]=useState(null); // null | {} add | source edit
  const [deleteSource,setDeleteSource]=useState(null);
  const timer=useRef(null);

  const loadOverview=useCallback(async()=>{
    try{ setOverview(await soc.getDiscoveryOverview()); }
    catch(e){ setError(e.message||'Failed to load discovery'); } },[]);
  const loadItems=useCallback(async()=>{
    try{ const r=await soc.getDiscoveryItems({status:statusFilter,
        source:sourceFilter,q,page,pageSize:25});
      setItems(r.items); setTotal(r.total); setError(''); }
    catch(e){ setError(e.message||'Failed to load queue'); } },
    [statusFilter,sourceFilter,q,page]);
  const loadAll=useCallback(()=>{ loadOverview(); loadItems(); },
    [loadOverview,loadItems]);
  useEffect(()=>{ loadAll();
    timer.current=setInterval(loadAll,20000);
    return ()=>clearInterval(timer.current); },[loadAll]);

  const sources=overview?.sources||[];
  const counts=overview?.counts||{};

  const patchSource=async(s,patch,msg)=>{
    setBusy(s.key);
    try{ const r=await soc.updateDiscoverySource(s.key,patch);
      setOverview(o=>o?{...o,sources:r.sources}:o); toast(msg); }
    catch(e){ toast('Source update failed: '+e.message,'err'); loadOverview(); }
    finally{ setBusy(''); } };
  const checkNow=async(s)=>{
    setBusy(s.key);
    try{ await soc.checkDiscoverySource(s.key);
      toast(s.label+': check queued');
      setTimeout(loadAll,4000); setTimeout(loadAll,12000); }
    catch(e){ toast('Check failed: '+(e.data?.message||e.message),'err'); }
    finally{ setBusy(''); } };
  const openDetail=async(item)=>{
    setDetail({loading:true,item});
    try{ const r=await soc.getDiscoveryItem(item.id);
      setDetail({item:r.item,source:r.source,audit:r.audit}); }
    catch(e){ toast('Detail failed: '+e.message,'err'); setDetail(null); } };

  return <div>
    <PageHead title="Rule Discovery & Approval"
      sub="Community sources checked for new rules. Newly found rules wait here for your approval — nothing becomes active automatically. Approved rules move to Rules & Decoders. All times PKT."
      tools={<>
        <Btn ghost sm onClick={()=>{location.hash='rules';}}>
          See installed rules</Btn>
        {canWrite&&<Btn grad sm onClick={()=>setSubmitOpen(true)}>
          Submit a rule for approval</Btn>}</>}/>
    {demo&&<div className="small" style={{marginBottom:10}}>
      <Pill cls="p-med">Demo data</Pill>
      <span className="mut"> Sample discovery queue — not live sources.</span></div>}
    {error&&<Card style={{marginBottom:14,borderColor:'var(--red)'}}>
      <b>Discovery unavailable:</b> <span className="mut">{error}</span>
      <Btn ghost sm style={{marginLeft:10}} onClick={loadAll}>Retry</Btn></Card>}
    <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
      <Card><div className="small mut">Pending approval</div>
        <div style={{fontSize:26,fontWeight:700}}>{overview?counts.pending||0:'—'}</div></Card>
      <Card><div className="small mut">Approved</div>
        <div style={{fontSize:26,fontWeight:700}}>{overview?counts.approved||0:'—'}</div></Card>
      <Card><div className="small mut">Rejected (never activated)</div>
        <div style={{fontSize:26,fontWeight:700}}>{overview?counts.rejected||0:'—'}</div></Card>
      <Card><div className="small mut">AI model (narrative)</div>
        <div style={{fontSize:17,fontWeight:700,marginTop:6}}>
          {overview?(overview.model?.status==='connected'
            ?<Pill cls="p-ok">Connected</Pill>
            :<Pill cls="p-med">Offline — deterministic analysis only</Pill>):'—'}</div>
        <div className="small mut">{overview?.model?.name||''}</div></Card>
    </div>
    <Tabs active={tab} onChange={setTab} tabs={[
      {key:'queue',label:'Waiting for your approval',badge:counts.pending||0},
      {key:'sources',label:'Community sources checked',badge:sources.length}]}/>
    {tab==='queue'&&<Card style={{marginTop:14}}>
      <div style={{display:'flex',gap:10,flexWrap:'wrap',marginBottom:12}}>
        <select className="realinput" aria-label="Status filter" value={statusFilter}
          onChange={e=>{setStatusFilter(e.target.value);setPage(0);}}>
          <option value="pending">Pending approval</option>
          <option value="approved">Approved</option>
          <option value="rejected">Rejected</option>
          <option value="rolled-back">Rolled back</option>
          <option value="">All statuses</option></select>
        <select className="realinput" aria-label="Source filter" value={sourceFilter}
          onChange={e=>{setSourceFilter(e.target.value);setPage(0);}}>
          <option value="">All sources</option>
          {sources.map(s=><option key={s.key} value={s.key}>{s.label}</option>)}
        </select>
        <input className="realinput" placeholder="Search title or id" value={q}
          onChange={e=>{setQ(e.target.value);setPage(0);}} style={{flex:1,minWidth:180}}/>
        <Btn ghost sm onClick={loadAll}><Icon name="refresh" size={13}/> Refresh</Btn>
      </div>
      {!items?<div className="mut small">Loading queue…</div>
      :!items.length?<div className="mut small" style={{padding:'14px 0'}}>
          No discovered items in this view. Enabled community sources are checked on their
          interval; use Community sources checked, then Check now, for an immediate fetch.</div>
      :<div style={{overflowX:'auto'}}><table className="tbl">
        <thead><tr><th>Priority</th><th>Title</th><th>Format</th><th>Source</th>
          <th>Author</th><th>Evaluation</th><th>Status</th><th>Fetched</th></tr></thead>
        <tbody>{items.map(item=>
          <tr key={item.id} onClick={()=>openDetail(item)} style={{cursor:'pointer'}}>
            <td>{prioPill(item.analysis)}</td>
            <td style={{maxWidth:380}}><b>{item.title}</b>
              {item.cveRefs?.length>0&&<div className="small mut mono">
                {item.cveRefs.join(', ')}</div>}</td>
            <td><Pill cls="p-teal">{FORMAT_LABEL[item.format]||item.format}</Pill></td>
            <td className="small">{sources.find(s=>s.key===item.sourceKey)?.label||item.sourceKey}</td>
            <td className="small">{item.author||'—'}</td>
            <td className="small">
              {item.analysis?.valid===false
                ?<Pill cls="p-crit">Invalid</Pill>
                :<Pill cls="p-ok">Valid</Pill>}{' '}
              {item.analysis?.duplicate&&<Pill cls="p-high">Likely duplicate</Pill>}{' '}
              <span className="mut">False-positive risk {item.analysis?.falsePositiveRisk||'—'}</span></td>
            <td>{statusPill(item.status)}
              {item.deployState&&<div className="small mut" style={{marginTop:4}}>
                deploy: {item.deployState}</div>}
              {item.stagedKey&&<div className="small mut mono">rule {item.stagedKey}</div>}</td>
            <td className="small mut">{fmtPKT(item.fetchedAt)}</td>
          </tr>)}</tbody></table></div>}
      <div style={{display:'flex',gap:10,alignItems:'center',marginTop:12}}>
        <Btn ghost sm disabled={page===0} onClick={()=>setPage(p=>p-1)}>Previous</Btn>
        <span className="small mut">Page {page+1} · {total} item(s)</span>
        <Btn ghost sm disabled={(page+1)*25>=total}
          onClick={()=>setPage(p=>p+1)}>Next</Btn>
      </div>
    </Card>}
    {tab==='sources'&&<Card style={{marginTop:14}}>
      <div style={{display:'flex',justifyContent:'space-between',
          alignItems:'center',gap:10,flexWrap:'wrap',marginBottom:10}}>
        <b>Community sources</b>
        {canManageSources&&<Btn grad sm onClick={()=>setSourceForm({})}>
          <Icon name="discovery" size={13}/> Add source</Btn>}
      </div>
      <div className="small mut" style={{marginBottom:12,lineHeight:1.6}}>
        Per-source ON/OFF and interval. A disabled source is never checked,
        including manual checks. Scheduled checks also respect the
        Automation master switches (Community Rule Discovery /
        Exploit Intelligence Monitoring). Fetched content is untrusted
        text with size caps; nothing activates without approval.
        {!canManageSources&&' Your role can view sources but not change them (schedule:manage required).'}
      </div>
      <div style={{overflowX:'auto'}}><table className="tbl">
        <thead><tr><th>Source</th><th>Health</th><th>On/Off</th><th>Interval</th>
          <th>Last check</th><th>Next check</th><th>Checks / found</th>
          <th>Failures</th><th>Pending</th><th></th></tr></thead>
        <tbody>{sources.map(s=>
          <tr key={s.key}>
            <td style={{maxWidth:320}}><b>{s.label}</b>
              <div className="small mut">{s.description}</div>
              <Pill cls="p-teal">{FORMAT_LABEL[s.format]||s.format}</Pill>{' '}
              <Pill cls="p-mut">{s.category==='exploit'?'Exploit intel':'Rules'}</Pill>{' '}
              {s.custom&&<Pill cls="p-low">Custom</Pill>}
              {s.custom&&s.url&&<div className="small mut mono"
                style={{marginTop:4,wordBreak:'break-all'}}>{s.url}</div>}</td>
            <td>{healthPill(s)}
              {s.lastError&&<div className="small" style={{color:'var(--red)',marginTop:4,maxWidth:220}}>{s.lastError}</div>}</td>
            <td>{s.key==='manual'?<span className="mut small">—</span>
              :<Toggle on={s.enabled} label={s.label}
                onClick={()=>canManageSources&&busy!==s.key
                  &&patchSource(s,{enabled:!s.enabled},
                    s.label+(!s.enabled?' enabled':' disabled — checks stopped'))}/>}</td>
            <td>{s.key==='manual'?<span className="mut small">on submit</span>
              :<select className="realinput" aria-label="Check interval"
                  value={s.intervalMinutes} disabled={!canManageSources||busy===s.key}
                  onChange={e=>patchSource(s,
                    {intervalMinutes:Number(e.target.value)},
                    s.label+': interval updated')}>
                  {INTERVALS.map(([v,l])=><option key={v} value={v}>{l}</option>)}
                  {!INTERVALS.some(([v])=>v===s.intervalMinutes)
                    &&<option value={s.intervalMinutes}>{s.intervalMinutes} min</option>}
                </select>}</td>
            <td className="small">{fmtPKT(s.lastCheckAt)}
              {s.lastStatus&&<div className="mut">{s.lastStatus}</div>}</td>
            <td className="small">{s.enabled?fmtPKT(s.nextCheckAt):'—'}</td>
            <td className="small">{s.totalChecks} / {s.totalFound}</td>
            <td className="small">{s.failedAttempts}</td>
            <td className="small">{s.pendingCount}</td>
            <td><div style={{display:'flex',gap:6,flexWrap:'wrap'}}>
              {s.key!=='manual'&&<Btn ghost sm
                disabled={!canManageSources||!s.enabled||busy===s.key||s.checking}
                title={!s.enabled?'Source disabled — re-enable to check':''}
                onClick={()=>checkNow(s)}>
                <Icon name="play" size={12}/> Check now</Btn>}
              {s.custom&&canManageSources&&<>
                <Btn ghost sm disabled={busy===s.key}
                  onClick={()=>setSourceForm(s)}>Edit</Btn>
                <Btn ghost sm disabled={busy===s.key}
                  onClick={()=>setDeleteSource(s)}>Delete</Btn></>}
            </div></td>
          </tr>)}</tbody></table></div>
    </Card>}
    {detail&&<DetailModal detail={detail} canApprove={canApprove}
      canWrite={canWrite} toast={toast} demo={demo}
      onClose={()=>setDetail(null)}
      onChanged={()=>{ loadAll(); }}/>}
    {sourceForm&&<SourceFormModal source={sourceForm.key?sourceForm:null}
      toast={toast} demo={demo} onClose={()=>setSourceForm(null)}
      onDone={r=>{ setSourceForm(null);
        if(r?.sources)setOverview(o=>o?{...o,sources:r.sources}:o);
        loadAll(); }}/>}
    {deleteSource&&<Modal title="Delete this source?"
      sub="Custom source only — built-in sources cannot be deleted"
      onClose={()=>setDeleteSource(null)}>
      <div className="small" style={{lineHeight:1.7,marginTop:12}}>
        <p style={{margin:'0 0 8px'}}>Delete <b>{deleteSource.label}</b>?
          It will no longer be checked on its interval.</p>
        <p style={{margin:0}}>Items it already discovered stay in the
          approval queue. This cannot be undone.
          {demo?' Demo mode: sample source is removed locally only.':''}</p>
        <div style={{display:'flex',gap:10,marginTop:16,flexWrap:'wrap'}}>
          <Btn grad sm disabled={busy===deleteSource.key}
            onClick={async()=>{ setBusy(deleteSource.key);
              try{ const r=await soc.deleteDiscoverySource(deleteSource.key);
                toast(r.message||'Source deleted');
                if(r.sources)setOverview(o=>o?{...o,sources:r.sources}:o);
                setDeleteSource(null); loadAll(); }
              catch(e){ toast('Delete failed: '+(e.data?.message||e.message),'err'); }
              finally{ setBusy(''); } }}>Yes, delete source</Btn>
          <Btn ghost sm onClick={()=>setDeleteSource(null)}>Cancel</Btn>
        </div>
      </div>
    </Modal>}
    {submitOpen&&<SubmitModal toast={toast}
      onClose={()=>setSubmitOpen(false)}
      onDone={item=>{ setSubmitOpen(false); loadAll();
        if(item)openDetail(item); }}/>}
  </div>;
}

function SourceFormModal({source,toast,demo,onClose,onDone}){
  const editing=!!source;
  const [name,setName]=useState(source?.label||'');
  const [url,setUrl]=useState(source?.url||'');
  const [type,setType]=useState(source?typeOfSource(source):'sigma');
  const [description,setDescription]=useState(source?.description||'');
  const [intervalMinutes,setIntervalMinutes]=useState(
    source?.intervalMinutes||360);
  const [enabled,setEnabled]=useState(source?source.enabled:true);
  const [busy,setBusy]=useState('');
  const [test,setTest]=useState(null);
  const [error,setError]=useState('');
  const valid=name.trim().length>=3&&/^https?:\/\//i.test(url.trim());
  const runTest=async()=>{
    setBusy('test'); setTest(null); setError('');
    try{ setTest(await soc.testDiscoverySource({url:url.trim(),type})); }
    catch(e){ setError('Test fetch failed: '+(e.data?.message||e.message)); }
    finally{ setBusy(''); } };
  const save=async()=>{
    setBusy('save'); setError('');
    const payload={name:name.trim(),url:url.trim(),type,
      description:description.trim(),intervalMinutes,enabled};
    try{ const r=editing
        ? await soc.updateDiscoverySource(source.key,payload)
        : await soc.addDiscoverySource(payload);
      toast(r.message||(editing?'Source updated'
        :'Source added — discovered items go to pending approvals only'));
      onDone(r); }
    catch(e){ setError((editing?'Update':'Add source')+' failed: '
      +(e.data?.message||e.message)); }
    finally{ setBusy(''); } };
  return <Modal title={editing?'Edit source':'Add source'}
    sub="Checked on its interval; discovered items wait for your approval — nothing activates automatically"
    onClose={onClose}>
    <div style={{display:'grid',gap:10,marginTop:12}}>
      {demo&&<div className="small"><Pill cls="p-med">Demo data</Pill>
        <span className="mut"> Sample only — this form does not save or
        fetch anything real in demo mode.</span></div>}
      <label className="small mut">Name
        <input className="realinput" style={{width:'100%',marginTop:4}}
          placeholder="e.g. My team Sigma feed" value={name}
          onChange={e=>setName(e.target.value)}/></label>
      <label className="small mut">URL / feed / repository
        <input className="realinput mono" style={{width:'100%',marginTop:4}}
          placeholder="https://example.org/rules/feed"
          value={url} onChange={e=>{setUrl(e.target.value);setTest(null);}}/></label>
      <div className="small mut" style={{lineHeight:1.6}}>
        Public http/https only (standard ports). Private, loopback and
        internal addresses are refused. A public repository URL works
        for Sigma/YARA; other types expect a feed or file URL.</div>
      <div style={{display:'grid',gridTemplateColumns:'1fr 1fr',gap:10}}>
        <label className="small mut">Type
          <select className="realinput" style={{width:'100%',marginTop:4}}
            value={type} onChange={e=>{setType(e.target.value);setTest(null);}}>
            {SOURCE_TYPES.map(([v,l])=><option key={v} value={v}>{l}</option>)}
          </select></label>
        <label className="small mut">Check interval
          <select className="realinput" style={{width:'100%',marginTop:4}}
            value={intervalMinutes}
            onChange={e=>setIntervalMinutes(Number(e.target.value))}>
            {INTERVALS.map(([v,l])=><option key={v} value={v}>{l}</option>)}
            {!INTERVALS.some(([v])=>v===intervalMinutes)
              &&<option value={intervalMinutes}>{intervalMinutes} min</option>}
          </select></label>
      </div>
      <label className="small mut">Description (optional)
        <input className="realinput" style={{width:'100%',marginTop:4}}
          placeholder="What this source provides" value={description}
          onChange={e=>setDescription(e.target.value)}/></label>
      <div style={{display:'flex',alignItems:'center',gap:10}}>
        <Toggle on={enabled} label="Source enabled"
          onClick={()=>setEnabled(v=>!v)}/>
        <span className="small">{enabled
          ?'Enabled — checked on its interval'
          :'Disabled — never checked until re-enabled'}</span>
      </div>
      {test&&<div className="small" style={{lineHeight:1.7,
          background:'var(--panel2,#0d1526)',
          border:'1px solid var(--border2)',borderRadius:8,
          padding:'10px 12px'}}>
        <b>Test fetch {test.ok?'succeeded':'finished'}</b>
        {test.demo?' (demo sample)':''} — HTTP {test.status} ·{' '}
        {test.contentType} · {test.bytes} bytes ·{' '}
        <b>{test.ruleLikeCount} rule-like item(s)</b>
        <div className="mut mono" style={{wordBreak:'break-all'}}>
          {test.finalUrl}</div>
        <div className="mut">{test.note}</div>
      </div>}
      {error&&<div className="small" style={{color:'var(--red)'}}>{error}</div>}
      <div style={{display:'flex',gap:10,justifyContent:'flex-end',flexWrap:'wrap'}}>
        <Btn ghost sm onClick={onClose}>Cancel</Btn>
        <Btn ghost sm disabled={!!busy||!/^https?:\/\//i.test(url.trim())}
          onClick={runTest}>
          {busy==='test'?'Testing…':'Test fetch'}</Btn>
        <Btn grad sm disabled={!!busy||!valid} onClick={save}>
          {busy==='save'?'Saving…':editing?'Save changes':'Add source'}</Btn>
      </div>
    </div>
  </Modal>;
}

function SubmitModal({toast,onClose,onDone}){
  const [format,setFormat]=useState('sigma');
  const [title,setTitle]=useState('');
  const [content,setContent]=useState('');
  const [busy,setBusy]=useState(false);
  const submit=async()=>{
    setBusy(true);
    try{ const r=await soc.submitDiscoveryItem({format,title,content});
      toast('Submitted and evaluated — pending approval');
      onDone(r.item); }
    catch(e){ toast('Submit failed: '+(e.data?.message||e.message),'err'); }
    finally{ setBusy(false); } };
  return <Modal title="Submit rule for evaluation"
    sub="Evaluated like a discovered item; approval is still required before anything stages or deploys."
    onClose={onClose}>
    <div style={{display:'grid',gap:10,marginTop:12}}>
      <select className="realinput" aria-label="Format" value={format}
        onChange={e=>setFormat(e.target.value)}>
        <option value="sigma">Sigma</option>
        <option value="native">Native XML</option>
        <option value="yara">YARA</option>
        <option value="network-ids">Network IDS signature</option>
        <option value="exploit-intel">Exploit intel</option>
      </select>
      <input className="realinput" placeholder="Title (optional for Sigma)"
        value={title} onChange={e=>setTitle(e.target.value)}/>
      <textarea className="realinput mono" rows={12}
        placeholder="Paste rule content (text only, 64 KB cap)"
        value={content} onChange={e=>setContent(e.target.value)}/>
      <div style={{display:'flex',gap:10,justifyContent:'flex-end'}}>
        <Btn ghost sm onClick={onClose}>Cancel</Btn>
        <Btn grad sm disabled={busy||!content.trim()} onClick={submit}>
          {busy?'Evaluating…':'Submit + evaluate'}</Btn>
      </div>
    </div>
  </Modal>;
}

function DetailModal({detail,canApprove,canWrite,toast,demo,onClose,onChanged}){
  const item=detail.item;
  const a=item?.analysis||{};
  const [busy,setBusy]=useState('');
  const [editing,setEditing]=useState(false);
  const [edited,setEdited]=useState('');
  const [rejectReason,setRejectReason]=useState('');
  const [confirmApprove,setConfirmApprove]=useState(null); // 'queue' | 'write'
  const [local,setLocal]=useState(null);
  const view=local||item;
  const va=view?.analysis||a;
  if(detail.loading||!item)
    return <Modal title="Discovered item" sub="Loading…" onClose={onClose}>
      <div className="mut small" style={{padding:16}}>Loading detail…</div></Modal>;

  const act=async(name,fn,msg)=>{
    setBusy(name);
    try{ const r=await fn();
      if(r.item)setLocal(r.item);
      toast(msg(r)); onChanged(); }
    catch(e){ toast('Failed: '+(e.data?.message||e.message),'err'); }
    finally{ setBusy(''); } };
  const deployable=va.routing?.deployable;

  return <Modal title={view.title}
    sub={`${FORMAT_LABEL[view.format]||view.format} · ${detail.source?.label||view.sourceKey} · fetched ${fmtPKT(view.fetchedAt)}${demo?' · demo data':''}`}
    onClose={onClose}>
    <div style={{display:'grid',gap:14,marginTop:12,maxHeight:'72vh',overflowY:'auto',paddingRight:4}}>
      <div style={{display:'flex',gap:8,flexWrap:'wrap',alignItems:'center'}}>
        {statusPill(view.status)} {prioPill(va)}
        {va.valid===false?<Pill cls="p-crit">Invalid structure</Pill>
          :<Pill cls="p-ok">Valid structure</Pill>}
        {va.duplicate&&<Pill cls="p-high">Likely duplicate</Pill>}
        <Pill cls="p-mut">False-positive risk {va.falsePositiveRisk||'—'}</Pill>
        <Pill cls="p-mut">Performance {va.performance||'—'}</Pill>
        {view.stagedKey&&<Pill cls="p-teal">Staged rule {view.stagedKey}
          {view.stagedDeployState?' · '+view.stagedDeployState:''}</Pill>}
        {view.deployState&&<Pill cls="p-med">Deploy {view.deployState}</Pill>}
      </div>
      <div className="small" style={{lineHeight:1.65}}>
        <b>Author:</b> {view.author||'—'} · <b>External id:</b>{' '}
        <span className="mono">{view.externalId}</span>
        {view.cveRefs?.length>0&&<> · <b>CVE:</b> {view.cveRefs.join(', ')}</>}
        {va.classification?.length>0&&<> · <b>Class:</b> {va.classification.join(', ')}</>}
      </div>
      <section>
        <h4>Compatibility / routing</h4>
        <div className="small mut" style={{lineHeight:1.65}}>{va.routing?.label}</div>
        {va.routing?.conversion?.xmlPreview&&<>
          <div className="small" style={{marginTop:8}}><b>Conversion preview</b>
            <span className="mut"> (id assigned at approval)</span></div>
          <pre className="mono small" style={{whiteSpace:'pre-wrap',background:'var(--panel2,#0d1526)',
            padding:10,borderRadius:8,overflowX:'auto'}}>{va.routing.conversion.xmlPreview}</pre></>}
        {va.routing?.conversion?.unsupported?.length>0&&
          <div className="small" style={{color:'var(--red)'}}>
            Unsupported: {va.routing.conversion.unsupported.join('; ')}</div>}
      </section>
      <section>
        <h4>Evaluation checks</h4>
        {(va.errors||[]).map((e,i)=><div key={'e'+i} className="small"
          style={{color:'var(--red)'}}>Error: {e}</div>)}
        {(va.warnings||[]).map((w,i)=><div key={'w'+i} className="small mut">
          Warning: {w}</div>)}
        <ul className="small" style={{lineHeight:1.7,margin:'6px 0',paddingLeft:18}}>
          {(va.reasoning||[]).map((r,i)=><li key={i}>{r}</li>)}
          {(va.falsePositiveReasons||[]).map((r,i)=><li key={'fp'+i}>False positives: {r}</li>)}
          {(va.performanceReasons||[]).map((r,i)=><li key={'pf'+i}>Performance: {r}</li>)}
        </ul>
        {view.narrative
          ?<div className="small" style={{lineHeight:1.65}}>
              <b>Explain this source</b> <span className="mut">— AI summary of where this rule came from and what it does</span> <span className="mut">({view.narrativeModel} · {fmtPKT(view.narrativeAt)})</span>
              <div style={{marginTop:4}}>{view.narrative}</div></div>
          :<div className="small mut">{view.narrativeError
              ||'Explain this source: AI summary queued — the checks above are complete.'}</div>}
      </section>
      {va.similar?.length>0&&<section>
        <h4>Similar existing content</h4>
        {va.similar.map((s,i)=><div key={i} className="small" style={{lineHeight:1.7}}>
          <Pill cls={s.similarity>=0.9?'p-high':'p-mut'}>{Math.round(s.similarity*100)}%</Pill>{' '}
          <b>{s.title}</b> <span className="mut">({s.kind} {s.key} · {s.source}) — {s.reason}</span>
        </div>)}
      </section>}
      <section>
        <div style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}>
          <h4>Rule content {view.editedContent?'(edited before approval)':''}</h4>
          {canApprove&&view.status==='pending'&&!editing&&
            <Btn ghost sm onClick={()=>{setEdited(view.editedContent||view.rawContent||'');setEditing(true);}}>
              Edit rule before approving</Btn>}
        </div>
        <div className="small mut" style={{marginTop:4}}>
          Edit rule before approving: change the rule text yourself first.
          Saving asks the AI to re-check it. Nothing becomes active.</div>
        {editing?<>
          <textarea className="realinput mono" rows={14} value={edited}
            onChange={e=>setEdited(e.target.value)} style={{width:'100%'}}/>
          <div style={{display:'flex',gap:10,marginTop:8}}>
            <Btn grad sm disabled={busy==='edit'} onClick={()=>act('edit',
              async()=>{ const r=await soc.editDiscoveryItem(view.id,edited);
                setEditing(false); return r; },
              ()=>'Edit saved — AI checked it again')}>Save edit and ask AI to re-check</Btn>
            <Btn ghost sm onClick={()=>setEditing(false)}>Cancel</Btn>
          </div></>
        :<pre className="mono small" style={{whiteSpace:'pre-wrap',background:'var(--panel2,#0d1526)',
            padding:10,borderRadius:8,maxHeight:300,overflow:'auto'}}>
            {view.editedContent||view.rawContent}</pre>}
      </section>
      {view.decisionReason&&<div className="small">
        <b>Decision:</b> {view.status} by {view.decisionBy||'—'} · {fmtPKT(view.decisionAt)}
        <div className="mut">{view.decisionReason}</div></div>}
      {canApprove&&view.status==='pending'&&<section
          style={{borderTop:'1px solid var(--border2)',paddingTop:12}}>
        <h4 style={{marginBottom:8}}>Your decision</h4>
        <div className="small" style={{lineHeight:1.7,marginBottom:14,
            background:'var(--panel2,#0d1526)',border:'1px solid var(--border2)',
            borderRadius:8,padding:'10px 12px'}}>
          <b>AI evaluation summary</b>
          <div><b>Verdict:</b> {va.valid===false
              ?'Invalid structure — fix it before approving'
              :'Valid structure'}
            {va.duplicate?' · likely duplicate of an existing rule':''}
            {(va.errors||[]).length>0
              ?` · ${va.errors.length} error(s)`:' · no errors'}
            {(va.warnings||[]).length>0
              ?` · ${va.warnings.length} warning(s)`:''}</div>
          <div><b>Priority:</b> {va.priority||'—'}
            {va.priorityScore!=null?` (score ${va.priorityScore})`:''}
            {' · '}<b>False-positive risk:</b> {va.falsePositiveRisk||'—'}
            {' · '}<b>Performance impact:</b> {va.performance||'—'}</div>
          <div><b>Compatibility:</b>{' '}
            <span className="mut">{va.routing?.label
              ||'No compatibility information available.'}</span></div>
          <div className="mut">{view.narrative
            ?'AI written summary is in Evaluation checks above.'
            :(view.narrativeError
              ||'AI written summary is still queued — the checks above are complete.')}</div>
        </div>
        <div style={{display:'grid',gap:12}}>
          <div style={{display:'flex',gap:12,alignItems:'flex-start',flexWrap:'wrap'}}>
            <Btn grad sm disabled={!!busy} style={{minWidth:230}}
              onClick={()=>setConfirmApprove('queue')}>Approve this rule</Btn>
            <span className="small mut" style={{flex:1,minWidth:240,lineHeight:1.6}}>
              {deployable
                ?'Sends the rule to the Deploy Changes queue in Rules & Decoders. It is not active yet.'
                :'Records your approval. This type has no deploy step, so nothing becomes active.'}</span>
          </div>
          {deployable&&<div style={{display:'flex',gap:12,alignItems:'flex-start',flexWrap:'wrap'}}>
            <Btn sm disabled={!!busy} style={{minWidth:230}}
              onClick={()=>setConfirmApprove('write')}>Approve and write files now</Btn>
            <span className="small mut" style={{flex:1,minWidth:240,lineHeight:1.6}}>
              Approves and writes the rule files straight away, skipping
              the queue wait. Still not live — a person must restart the
              detection engine and confirm.</span>
          </div>}
          <div style={{display:'flex',gap:12,alignItems:'flex-start',flexWrap:'wrap'}}>
            <Btn ghost sm disabled={!!busy||!rejectReason.trim()}
              style={{minWidth:230}}
              onClick={()=>act('reject',
                ()=>soc.rejectDiscoveryItem(view.id,rejectReason),
                ()=>'Rejected — this rule was discarded and nothing changed')}>
              Reject</Btn>
            <span className="small mut" style={{flex:1,minWidth:240,lineHeight:1.6}}>
              Discards this rule. Nothing changes and it never becomes
              active. A reason is required below.</span>
          </div>
          <input className="realinput" placeholder="Reason for rejecting (required)"
            value={rejectReason} onChange={e=>setRejectReason(e.target.value)}
            style={{maxWidth:520}}/>
          {canWrite&&<div style={{display:'flex',gap:12,alignItems:'flex-start',flexWrap:'wrap'}}>
            <Btn ghost sm disabled={!!busy} style={{minWidth:230}}
              onClick={()=>act('eval',
                ()=>soc.evaluateDiscoveryItem(view.id),
                ()=>'AI checked this rule again — it is still waiting for your decision')}>
              Ask AI to re-check</Btn>
            <span className="small mut" style={{flex:1,minWidth:240,lineHeight:1.6}}>
              The AI evaluates this rule again. The rule stays waiting
              for your decision either way.</span>
          </div>}
        </div>
      </section>}
      {confirmApprove&&view.status==='pending'&&<Modal
        title={confirmApprove==='write'
          ?'Approve and write files now?':'Approve this rule?'}
        sub="Approving does not switch the rule on"
        onClose={()=>{if(!busy)setConfirmApprove(null);}}>
        <div className="small" style={{lineHeight:1.7,marginTop:12}}>
          {confirmApprove==='write'?<>
            <p style={{margin:'0 0 8px'}}>This approves the rule and writes
              its files now, instead of waiting in the Deploy Changes
              queue in Rules &amp; Decoders.</p>
            <p style={{margin:0}}>The rule is <b>still not live</b> after
              this. A person must restart the detection engine, then
              confirm it loaded, before the rule starts working.</p></>
          :deployable?<>
            <p style={{margin:'0 0 8px'}}>Approving sends this rule to the
              <b> Deploy Changes queue</b> in Rules &amp; Decoders. It is
              <b> not active yet</b> — this is not instant activation.</p>
            <p style={{margin:0}}>A person still has to approve writing
              the files there, then restart the detection engine and
              confirm it loaded, before the rule starts working.</p></>
          :<>
            <p style={{margin:'0 0 8px'}}>Approving records your decision
              for this item. This type has no deploy step, so nothing
              becomes active.</p>
            <p style={{margin:0}}>Nothing is switched on automatically.</p></>}
          <div style={{display:'flex',gap:10,marginTop:16,flexWrap:'wrap'}}>
            <Btn grad sm disabled={!!busy}
              onClick={()=>confirmApprove==='write'
                ?act('ad',
                  async()=>{ const r=await soc.approveDeployDiscoveryItem(view.id);
                    setConfirmApprove(null); return r; },
                  r=>'Approved and files written ('+(r.deploy?.state||'waiting')
                    +') — a person still has to restart the detection engine')
                :act('approve',
                  async()=>{ const r=await soc.approveDiscoveryItem(view.id);
                    setConfirmApprove(null); return r; },
                  r=>deployable
                    ?'Approved — rule '+(r.staged?.key||'')
                      +' is waiting in the Deploy Changes queue, not active yet'
                    :'Approved — decision recorded; nothing was activated')}>
              {confirmApprove==='write'
                ?'Yes, approve and write files now':'Yes, approve this rule'}</Btn>
            <Btn ghost sm disabled={!!busy}
              onClick={()=>setConfirmApprove(null)}>Cancel</Btn>
          </div>
        </div>
      </Modal>}
      {canApprove&&view.status==='approved'&&<section
          style={{borderTop:'1px solid var(--border2)',paddingTop:12}}>
        <div style={{display:'flex',gap:10,flexWrap:'wrap'}}>
          {view.stagedItemId&&view.deployState!=='pending-restart'
            &&view.deployState!=='deployed'&&
            <Btn grad sm disabled={!!busy} onClick={()=>act('deploy',
              ()=>soc.deployDiscoveryItem(view.id),
              r=>'Deploy '+(r.deploy?.state||'')+' — restart gate applies')}>
              Write the approved rule files now</Btn>}
          {view.deployId&&view.deployState==='pending-restart'&&
            <Btn sm disabled={!!busy} onClick={()=>act('confirm',
              async()=>{ const r=await soc.confirmDeployRestart(view.deployId);
                return {item:view,confirm:r}; },
              r=>r.confirm?.message||'Restart confirmation checked')}>
              I restarted it — confirm</Btn>}
          <Btn ghost sm disabled={!!busy} onClick={()=>act('rollback',
            ()=>soc.rollbackDiscoveryItem(view.id),
            r=>'Rolled back'+(r.removal?.needsDeploy
              ?' — removal deploy pending-restart':''))}>
            Rollback</Btn>
        </div>
        <div className="small mut" style={{marginTop:8,lineHeight:1.6}}>
          Writing the files does not switch the rule on — a person
          still restarts the detection engine, then confirms here.
          Rollback removes the approved rule; if its files were already
          written, the removal also waits for that restart + confirm.
        </div>
      </section>}
      {!canApprove&&<div className="small mut">
        Your role can view rules waiting for approval; approve/reject/deploy requires
        rule:approve.</div>}
      {detail.audit?.length>0&&<section>
        <h4>Audit trail</h4>
        {detail.audit.map(x=><div key={x.id} className="small"
          style={{lineHeight:1.7}}>
          <span className="mut">{fmtPKT(x.at)}</span> · <b>{x.action}</b>
          {' '}by {x.actor} · {x.result}
          {x.after?.reason&&<span className="mut"> — {x.after.reason}</span>}
        </div>)}
      </section>}
    </div>
  </Modal>;
}
