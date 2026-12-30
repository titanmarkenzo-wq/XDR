import React,{useState,useEffect,useMemo,useRef,useCallback} from 'react';
import {Card,Pill,Btn,PageHead,Tabs,Modal,Toggle} from '../components/ui.jsx';
import {SEVERITY_CLASS,severityForLevel} from '../theme/themes.js';
import {useApp} from '../App.jsx';
import * as soc from '../api/area-soc.js';
import * as area from '../api/area-views.js';
import {debounce} from '../api/cache.js';
import {Pager} from './Network.jsx';

// Phase 2 Rules & Decoders management. Stock content is read-only
// (copy-to-custom offered); custom files can be adopted; managed items
// are staged in the dashboard with versions, and only an approved
// deploy request writes manager files — the SIEM restart stays a
// separate human step, so states read staged / pending-restart /
// deployed / failed honestly.
const fmtPKT=t=>{const d=new Date(t);return isNaN(d)?'—':
  d.toLocaleString('en-US',{timeZone:'Asia/Karachi',month:'short',day:'numeric',
    hour:'numeric',minute:'2-digit'})+' PKT';};
// Same band as Alerts severity (central map): 12+ Critical red,
// 8-11 High orange, 5-7 Medium yellow, 0-4 Low blue.
const levelPill=l=><Pill cls={SEVERITY_CLASS[severityForLevel(l)]}
  >Level {l} · {severityForLevel(l)}</Pill>;
const statePill=s=>({staged:<Pill cls="p-med">Saved, waiting</Pill>,
  'pending-restart':<Pill cls="p-high">Waiting for restart</Pill>,
  deployed:<Pill cls="p-ok">Deployed</Pill>,
  failed:<Pill cls="p-crit">Failed</Pill>,
  deleted:<Pill cls="p-mut">Deleted</Pill>}[s]||<Pill cls="p-mut">{s}</Pill>);
const sourcePill=s=>({stock:<Pill cls="p-mut">Stock · read-only</Pill>,
  custom:<Pill cls="p-teal">Custom file</Pill>,
  managed:<Pill cls="p-teal">Managed</Pill>,
  adopted:<Pill cls="p-teal">Adopted</Pill>,
  copy:<Pill cls="p-teal">Custom copy</Pill>}[s]||<Pill cls="p-mut">{s}</Pill>);
const RULE_TEMPLATE=`<rule id="100900" level="7">
  <match>EXAMPLE-MARKER</match>
  <description>Describe what this rule detects</description>
  <group>custom,</group>
</rule>`;
const DECODER_TEMPLATE=`<decoder name="custom-decoder">
  <prematch>EXAMPLE-MARKER</prematch>
  <regex>user=(\\S+) ip=(\\S+)</regex>
  <order>srcuser,srcip</order>
</decoder>`;
const LOG_FORMATS=['syslog','json','eventchannel','audit','full_command'];
// Where a staged change came from: an approved discovery rule, or a
// manual edit made on this page. Defensive about item shape.
const stagedSourcePill=s=>{
  const meta=s?.metadata||{};
  const marker=[s?.origin,s?.source,meta?.origin,meta?.source]
    .filter(v=>typeof v==='string').join(' ').toLowerCase();
  const fromDiscovery=!!(s?.discoveredItemId||s?.discoveryItemId
    ||meta?.discoveredItemId||meta?.discoveryItemId)
    ||marker.includes('discover');
  return fromDiscovery
    ?<Pill cls="p-teal">Discovery approved</Pill>
    :<Pill cls="p-mut">Manual edit</Pill>; };

function ValidationBox({validation}){
  if(!validation)return null;
  return <div style={{marginTop:10,lineHeight:1.65}} className="small">
    {validation.valid
      ?<Pill cls="p-ok">Validation passed</Pill>
      :<Pill cls="p-crit">Validation failed — saving is blocked</Pill>}
    {(validation.errors||[]).map((e,i)=>
      <div key={'e'+i} style={{marginTop:6}}><b>{e.field}:</b> {e.message}</div>)}
    {(validation.warnings||[]).map((w,i)=>
      <div key={'w'+i} className="mut" style={{marginTop:6}}>Warning — <b>{w.field}:</b> {w.message}</div>)}
  </div>;
}

export default function Rules(){
  const {toast,demo,hasPerm}=useApp();
  const canWrite=hasPerm('rule:write');
  const canApprove=hasPerm('rule:approve');
  const [tab,setTab]=useState('rules');
  const kind=tab==='decoders'?'decoder':'rule';
  const [data,setData]=useState(null);
  const [loadErr,setLoadErr]=useState('');
  const [q,setQ]=useState(''); const [dq,setDq]=useState('');
  const [category,setCategory]=useState(''); const [source,setSource]=useState('');
  const [status,setStatus]=useState(''); const [statsDays,setStatsDays]=useState(7);
  const [page,setPage]=useState(0);
  const [selected,setSelected]=useState(()=>new Set());
  const [nonce,setNonce]=useState(0);
  const deb=useMemo(()=>debounce(v=>{setDq(v.trim());setPage(0);},350),[]);
  const [editor,setEditor]=useState(null); // {mode,itemId,kind,xml,category,title}
  const [validation,setValidation]=useState(null);
  const [busy,setBusy]=useState('');
  const [versions,setVersions]=useState(null);
  const [confirm,setConfirm]=useState(null);
  const [importState,setImportState]=useState(null);
  const [formats,setFormats]=useState([]);
  const [deploys,setDeploys]=useState(null);
  const [lab,setLab]=useState({event:'',logFormat:'syslog',
    location:'master->/var/log/syslog',xml:'',kind:'rule'});
  const [labResult,setLabResult]=useState(null);
  const [labMsg,setLabMsg]=useState('');
  const fileRef=useRef(null);

  const load=useCallback(()=>{
    if(tab==='lab')return;
    if(tab==='deploy'){
      soc.getDeploys().then(setDeploys)
        .catch(e=>setLoadErr(e.message));
      return;
    }
    let live=true;
    soc.getContentList({kind,q:dq,category,source,status,page,stats:statsDays})
      .then(d=>{if(live){setData(d);setLoadErr('');}})
      .catch(e=>{if(live)setLoadErr(e.data?.message||e.message);});
    return ()=>{live=false;};
  },[tab,kind,dq,category,source,status,page,statsDays,nonce]);
  useEffect(load,[load]);
  useEffect(()=>{soc.getContentFormats().then(d=>setFormats(d.formats||[])).catch(()=>{});},[]);

  const rows=data?.rows||[];
  const facets=data?.facets||{};
  const refresh=()=>{setNonce(n=>n+1);setSelected(new Set());};
  const fail=(label,e)=>toast(label+': '+(e.data?.message||e.message),'err');

  const openCreate=()=>{setValidation(null);
    setEditor({mode:'create',kind,xml:kind==='rule'?RULE_TEMPLATE:DECODER_TEMPLATE,category:'custom'});};
  const openEdit=async(row)=>{
    setBusy('edit-'+row.key); setValidation(null);
    try{
      let itemId=row.itemId;
      if(!itemId){ // custom file item: adopt first, then edit the managed copy
        const adopted=await soc.adoptContent({kind,key:row.key});
        itemId=adopted.item.id;
        toast(`${kind==='rule'?'Rule':'Decoder'} ${row.key} adopted for management`);
      }
      const detail=await soc.getContentItem(itemId);
      setEditor({mode:'edit',kind,itemId,xml:detail.item.xml,
        category:detail.item.category,title:detail.item.title,
        key:detail.item.key,version:detail.item.version,
        dependencies:detail.dependencies,dependents:detail.dependents});
      refresh();
    }catch(e){fail('Open editor failed',e);}
    setBusy('');
  };
  const runValidate=async()=>{
    if(!editor)return;
    setBusy('validate');
    try{
      const r=await soc.validateContent({kind:editor.kind,xml:editor.xml,
        itemId:editor.itemId||undefined});
      setValidation(r.validation);
    }catch(e){fail('Validation failed',e);}
    setBusy('');
  };
  const saveEditor=async()=>{
    if(!editor)return;
    setBusy('save');
    try{
      if(editor.mode==='create'){
        const r=await soc.createContentItem({kind:editor.kind,xml:editor.xml,
          category:editor.category});
        toast(`Staged ${editor.kind} ${r.item.key} (version 1) — deploy approval still required`);
      }else{
        const r=await soc.updateContentItem(editor.itemId,
          {xml:editor.xml,category:editor.category});
        toast(`Saved ${editor.kind} ${r.item.key} as version ${r.item.version} (staged)`);
      }
      setEditor(null); refresh();
    }catch(e){
      if(e.data?.validation)setValidation(e.data.validation);
      fail('Save blocked',e);
    }
    setBusy('');
  };
  const toggleRow=async(row)=>{
    setBusy('toggle-'+row.key);
    try{
      await soc.setContentEnabled(row.itemId,!row.stagedEnabled);
      toast(`${kind==='rule'?'Rule':'Decoder'} ${row.key} ${row.stagedEnabled?'disabled':'enabled'} (staged — deploy to apply)`);
      refresh();
    }catch(e){fail('Toggle failed',e);}
    setBusy('');
  };
  const copyRow=async(row)=>{
    setBusy('copy-'+row.key);
    try{
      const r=await soc.copyContent({kind,key:row.key});
      toast(`Copied stock ${kind} ${row.key} to custom ${r.newKey} (staged)`);
      refresh();
    }catch(e){fail('Copy failed',e);}
    setBusy('');
  };
  const deleteRow=async(row)=>{
    setConfirm(null); setBusy('delete-'+row.key);
    try{
      const r=await soc.deleteContentItem(row.itemId);
      toast(r.needsDeploy
        ?`${kind==='rule'?'Rule':'Decoder'} ${row.key} marked for deletion — deploy removes it from manager files`
        :`Staged ${kind} ${row.key} deleted`);
      refresh();
    }catch(e){fail('Delete failed',e);}
    setBusy('');
  };
  const bulk=async(action)=>{
    setBusy('bulk');
    try{
      const r=await soc.bulkContent({ids:[...selected],action});
      toast(`Bulk ${action}: ${r.succeeded} succeeded, ${r.failed} failed (staged)`);
      refresh();
    }catch(e){fail('Bulk action failed',e);}
    setBusy('');
  };
  const openVersions=async(row)=>{
    setBusy('versions-'+row.key);
    try{
      const r=await soc.getContentVersions(row.itemId);
      setVersions({row,...r});
    }catch(e){fail('Versions failed',e);}
    setBusy('');
  };
  const rollback=async(version)=>{
    setBusy('rollback');
    try{
      const r=await soc.rollbackContent(versions.row.itemId,version);
      toast(`Rolled back to version ${version} content as new version ${r.item.version} (staged)`);
      setVersions(null); refresh();
    }catch(e){fail('Rollback failed',e);}
    setBusy('');
  };
  const doImport=async()=>{
    if(!importState)return;
    setBusy('import');
    try{
      const r=await soc.importContent({kind,format:importState.format,
        content:importState.content,save:importState.save});
      setImportState({...importState,result:r});
      if(r.imported?.length)toast(`Imported ${r.imported.length} staged ${kind}(s)`);
      if(r.failed?.length)toast(`${r.failed.length} item(s) failed validation`,'err');
      refresh();
    }catch(e){
      setImportState({...importState,result:{error:e.data?.message||e.message,
        routing:e.data?.routing}});
      fail('Import blocked',e);
    }
    setBusy('');
  };
  const doDeploy=async()=>{
    setConfirm(null); setBusy('deploy');
    try{
      const r=await soc.requestDeploy({confirm:true});
      toast(r.message||`Deploy ${r.state}`);
      refresh();
    }catch(e){fail('Deploy failed',e);}
    setBusy('');
  };
  const confirmRestart=async(id)=>{
    setBusy('confirm-'+id);
    try{
      const r=await soc.confirmDeployRestart(id);
      toast(r.message);
      refresh();
    }catch(e){fail('Confirm failed',e);}
    setBusy('');
  };
  const runLab=async()=>{
    setBusy('lab'); setLabResult(null); setLabMsg('');
    try{
      const r=await soc.testContent({kind:lab.kind,event:lab.event,
        logFormat:lab.logFormat,location:lab.location,
        xml:lab.xml.trim()||undefined});
      setLabResult(r);
    }catch(e){setLabMsg('Test failed: '+(e.data?.message||e.message));}
    setBusy('');
  };
  const sendLabEvent=async()=>{
    setConfirm(null); setBusy('send');
    try{
      const r=await area.sendTestEvents([{event:lab.event}]);
      setLabMsg(r.demo?r.message:'Sent into live analysis — refresh Alerts after indexing.');
    }catch(e){setLabMsg('Send failed: '+e.message);}
    setBusy('');
  };

  const selectStyle={width:'auto',padding:'7px 10px'};
  return <>
    <PageHead title="Rules &amp; Decoders"
      sub={`Installed detection rules and decoders currently in the system. Create, edit, enable/disable, version and roll back.${demo||data?.demo?' DEMO DATA.':''}`}
      tools={<Btn ghost sm onClick={()=>{location.hash='discovery';}}>
        Looking for new community rules? Open Rule Discovery</Btn>}/>
    <Tabs active={tab} onChange={t=>{setTab(t);setPage(0);setSelected(new Set());}} tabs={[
      {key:'rules',label:'Detection Rules'},
      {key:'decoders',label:'Decoders'},
      {key:'lab',label:'Sample Log Tester'},
      {key:'deploy',label:'Deploy changes',badge:facets.staged||undefined}]}/>
    {(tab==='rules'||tab==='decoders')&&<>
    <div className="small mut" style={{marginBottom:10,lineHeight:1.65}}>
      This is the installed list. Changes you make here are staged first
      and only go live after an approved deploy (Deploy changes tab).
      New rules found from community sources do not appear here until
      they are approved in{' '}
      <a href="#discovery" onClick={e=>{e.preventDefault();location.hash='discovery';}}>
        Rule Discovery</a>.</div>
    <div className="grid ti-metrics" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
      <Card className="metric"><div className="lab">{kind==='rule'?'Detection rules':'Decoders'}</div>
        <div className="val">{data?Number(facets.total).toLocaleString():'—'}</div>
        <div className="foot">{facets.stock??'—'} stock · {facets.custom??'—'} custom file · {facets.managed??'—'} managed</div></Card>
      <Card className="metric"><div className="lab">Saved changes waiting</div>
        <div className="val">{data?facets.staged:'—'}</div>
        <div className="foot">Saved here, not written yet — step 3 in Deploy changes</div></Card>
      <Card className="metric"><div className="lab">Waiting for restart</div>
        <div className="val">{data?facets.pendingRestart:'—'}</div>
        <div className="foot">Files written — a person still has to restart the detection engine</div></Card>
      <Card className="metric"><div className="lab">Alert hits ({statsDays}d)</div>
        <div className="val">{data?.statsMeta&&!data.statsMeta.error?data.statsMeta.totalAlerts.toLocaleString():'—'}</div>
        <div className="foot">{data?.statsMeta?.error?'Stats unavailable: '+data.statsMeta.error:'Real alert-index counts'}</div></Card>
    </div>
    <Card style={{padding:'14px 6px 4px'}}>
      <div style={{display:'flex',alignItems:'center',gap:9,padding:'0 12px 10px',flexWrap:'wrap'}}>
        <h3>{kind==='rule'?'Detection Rules':'Log Decoders'}</h3>
        <span className="small mut">{data?`${data.total} matching`:''}</span>
        <span className="input" style={{marginLeft:'auto',width:280,padding:'7px 12px'}}>
          <input className="realinput" style={{flex:1,minWidth:0}}
            placeholder="Search ID, name, description, file..."
            value={q} onChange={e=>{setQ(e.target.value);deb(e.target.value);}}/></span>
        <select className="input" style={selectStyle} value={category}
          onChange={e=>{setCategory(e.target.value);setPage(0);}}>
          <option value="">All categories</option>
          {(facets.categories||[]).map(c=><option key={c} value={c}>{c}</option>)}
        </select>
        <select className="input" style={selectStyle} value={source}
          onChange={e=>{setSource(e.target.value);setPage(0);}}>
          <option value="">All sources</option>
          <option value="stock">Stock</option><option value="custom">Custom file</option>
          <option value="managed">Managed</option><option value="adopted">Adopted</option>
          <option value="copy">Custom copy</option>
        </select>
        <select className="input" style={selectStyle} value={status}
          onChange={e=>{setStatus(e.target.value);setPage(0);}}>
          <option value="">Any status</option>
          <option value="enabled">Enabled</option><option value="disabled">Disabled</option>
        </select>
        <select className="input" style={selectStyle} value={statsDays}
          title="Hit-count window" onChange={e=>setStatsDays(Number(e.target.value))}>
          <option value={1}>Hits 1d</option><option value={7}>Hits 7d</option>
          <option value={30}>Hits 30d</option>
        </select>
        {canWrite&&<Btn sm grad onClick={openCreate}>New {kind}</Btn>}
        {canWrite&&<Btn sm ghost onClick={()=>setImportState({format:'native',content:'',save:true,result:null})}>Import</Btn>}
        <Btn sm ghost onClick={async()=>{try{const r=await soc.exportContent(kind);
          toast('Exported managed '+kind+'s to '+r.name);}catch(e){fail('Export failed',e);}}}>Export managed</Btn>
      </div>
      {selected.size>0&&<div style={{display:'flex',gap:9,alignItems:'center',
          padding:'0 12px 10px',flexWrap:'wrap'}}>
        <Pill cls="p-teal">{selected.size} selected</Pill>
        <Btn sm ghost disabled={!!busy} onClick={()=>bulk('enable')}>Bulk enable</Btn>
        <Btn sm ghost disabled={!!busy} onClick={()=>bulk('disable')}>Bulk disable</Btn>
        <Btn sm ghost disabled={!!busy} onClick={()=>setConfirm({type:'bulk-delete'})}>Bulk delete</Btn>
        <Btn sm ghost onClick={()=>setSelected(new Set())}>Clear selection</Btn>
        <span className="small mut">Bulk actions stage changes; deploy applies them.</span>
      </div>}
      {!data&&!loadErr
        ?<div className="mut" style={{padding:26,textAlign:'center'}}>Loading detection content...</div>
        :loadErr
        ?<div className="mut" style={{padding:26,textAlign:'center'}}>
           Content could not be loaded: {loadErr}</div>
        :<div style={{overflowX:'auto'}}><table><thead><tr>
            <th style={{width:34}}></th>
            <th style={{width:110}}>{kind==='rule'?'Rule ID':'Decoder'}</th>
            <th>Description</th>
            {kind==='rule'&&<th style={{width:100}}>Severity</th>}
            <th style={{width:130}}>Category</th>
            <th style={{width:140}}>Source</th>
            <th style={{width:90}}>Hits {statsDays}d</th>
            <th style={{width:90}}>Enabled</th>
            <th style={{width:140}}>Deploy state</th>
            <th style={{width:230}}>Actions</th></tr></thead>
          <tbody>{rows.length?rows.map(r=>
            <tr key={r.kind+r.key+(r.itemId||'')} className="rowh">
              <td>{r.managed&&canWrite
                ?<input type="checkbox" checked={selected.has(r.itemId)}
                   onChange={e=>{const next=new Set(selected);
                     e.target.checked?next.add(r.itemId):next.delete(r.itemId);
                     setSelected(next);}}/>
                :null}</td>
              <td className="mono">{r.key}{r.version?<div className="small mut">v{r.version}</div>:null}</td>
              <td style={{fontWeight:550}}>{r.title||'—'}
                <div className="small mut" style={{marginTop:2}}>
                  {r.filename||''}{(r.groups||[]).length?' · '+r.groups.join(', '):''}
                  {(r.mitre||[]).length?' · MITRE '+r.mitre.join(', '):''}</div></td>
              {kind==='rule'&&<td>{r.level!=null?levelPill(r.level):'—'}</td>}
              <td className="mut small">{r.category||'—'}</td>
              <td>{sourcePill(r.source)}</td>
              <td className="mono">{r.hits?r.hits.hits.toLocaleString():'—'}</td>
              <td>{r.managed&&canWrite
                ?<Toggle on={r.stagedEnabled} label={`Toggle ${r.key}`}
                   onClick={()=>!busy&&toggleRow(r)}/>
                :r.stagedEnabled?<Pill cls="p-ok">Enabled</Pill>:<Pill cls="p-mut">Disabled</Pill>}</td>
              <td>{statePill(r.deployState)}</td>
              <td><div style={{display:'flex',gap:6,flexWrap:'wrap'}}>
                {r.editable&&canWrite&&<Btn sm ghost disabled={!!busy}
                  onClick={()=>openEdit(r)}>{r.managed?'Edit':'Adopt & edit'}</Btn>}
                {r.readOnly&&canWrite&&<Btn sm ghost disabled={!!busy}
                  onClick={()=>copyRow(r)}>Copy to custom</Btn>}
                {r.managed&&<Btn sm ghost disabled={!!busy}
                  onClick={()=>openVersions(r)}>Versions</Btn>}
                <Btn sm ghost onClick={()=>{setLab(l=>({...l,kind,
                  xml:''}));setTab('lab');}}>Test</Btn>
                {r.managed&&canWrite&&<Btn sm ghost disabled={!!busy}
                  onClick={()=>setConfirm({type:'delete',row:r})}>Delete</Btn>}
              </div></td></tr>)
            :<tr><td colSpan="10" className="mut" style={{textAlign:'center',padding:24}}>
              No {kind}s match these filters.</td></tr>}</tbody></table></div>}
      {data&&<Pager page={page} pages={data.pages} total={data.total} setPage={setPage}/>}
    </Card>

    <div className="small mut" style={{marginTop:13,lineHeight:1.65}}>
      Stock content is read-only — copy it to a custom {kind} to change it.
      Edits, toggles and deletes are staged with full version history and
      audit. Nothing reaches the SIEM until a deploy request is approved
      (rule:approve) and the SIEM manager is restarted by a human.
      {!canWrite&&' Your role is read-only for detection content (rule:write required to edit).'}
      {canWrite&&!canApprove&&' Your role can stage edits; deploy and rollback need rule:approve.'}
    </div>
    </>}

    {tab==='lab'&&<Card style={{padding:20}}>
      <h3>Sample Log Tester</h3>
      <div className="hint" style={{maxWidth:760,lineHeight:1.65,marginTop:6}}>
        Paste a sample log to check which rule/decoder matches before
        deploying. Nothing is activated. Staged XML you paste is checked
        locally, condition by condition (engine-only conditions are
        marked); loaded content is checked by the engine and shows the
        real decoder and parsed fields. Neither creates production
        alerts. Sending a test event is separate and does enter live
        analysis.</div>
      <div style={{display:'flex',gap:10,flexWrap:'wrap',marginTop:16}}>
        <select className="input" style={selectStyle} value={lab.kind}
          onChange={e=>setLab({...lab,kind:e.target.value})}>
          <option value="rule">Rule</option><option value="decoder">Decoder</option>
        </select>
        <select className="input" style={selectStyle} value={lab.logFormat}
          onChange={e=>setLab({...lab,logFormat:e.target.value})}>
          {LOG_FORMATS.map(f=><option key={f} value={f}>{f}</option>)}
        </select>
        <input className="input mono" style={{flex:'0 1 280px'}}
          value={lab.location} placeholder="master->/var/log/syslog"
          onChange={e=>setLab({...lab,location:e.target.value})}/>
      </div>
      <textarea className="input mono" rows={3} style={{width:'100%',marginTop:12,fontSize:12.5}}
        placeholder="Paste one sample log event"
        value={lab.event} onChange={e=>setLab({...lab,event:e.target.value})}/>
      <textarea className="input mono" rows={6} style={{width:'100%',marginTop:12,fontSize:12.5}}
        placeholder={`Optional: paste staged ${lab.kind} XML to evaluate locally (leave empty for engine-only)`}
        value={lab.xml} onChange={e=>setLab({...lab,xml:e.target.value})}/>
      <div style={{display:'flex',gap:9,marginTop:14,flexWrap:'wrap'}}>
        <Btn grad sm disabled={!!busy||!lab.event.trim()} onClick={runLab}>
          {busy==='lab'?'Testing...':'Run test'}</Btn>
        <Btn ghost sm disabled={!!busy||!lab.event.trim()}
          onClick={()=>setConfirm({type:'send'})}>Send as live test event (creates real alerts)</Btn>
      </div>
      {labMsg&&<p className="small" role="status" style={{lineHeight:1.65,marginTop:14}}>{labMsg}</p>}
      {labResult&&<div style={{marginTop:16,lineHeight:1.7}} className="small">
        {labResult.local&&<div>
          <h3 style={{fontSize:14,marginBottom:8}}>Staged {labResult.kind} — local evaluation</h3>
          {labResult.local.matched
            ?<Pill cls="p-ok">{labResult.local.indeterminate?'Local conditions pass (engine conditions pending)':'Matched'}</Pill>
            :<Pill cls="p-mut">Did not match</Pill>}
          {(labResult.local.conditions||[]).map((c,i)=>
            <div key={i} style={{marginTop:6}}>
              <Pill cls={c.status==='pass'?'p-ok':c.status==='fail'?'p-crit':'p-med'}>
                {c.status==='engine'?'engine-only':c.status}</Pill>{' '}
              {c.label}{c.detail?<span className="mut"> — {c.detail}</span>:null}</div>)}
          {(labResult.local.steps||[]).map((s,i)=>
            <div key={'s'+i} style={{marginTop:6}}>
              <Pill cls={s.status==='pass'?'p-ok':'p-crit'}>{s.status}</Pill>{' '}
              {s.step}: <span className="mono">{s.pattern}</span></div>)}
          {labResult.local.fields&&Object.keys(labResult.local.fields).length>0&&
            <div style={{marginTop:8}}>Parsed fields: <span className="mono">
              {Object.entries(labResult.local.fields).map(([k,v])=>`${k}=${v}`).join(' · ')}</span></div>}
          <div className="mut" style={{marginTop:6}}>{labResult.local.note}</div>
        </div>}
        {labResult.engine&&<div style={{marginTop:16}}>
          <h3 style={{fontSize:14,marginBottom:8}}>Installed content — engine check</h3>
          {!labResult.engine.ok
            ?<div>{labResult.engine.error}</div>
            :<>
              {labResult.engine.rule
                ?<div><Pill cls="p-teal">Matched rule {labResult.engine.rule.id}</Pill>{' '}
                   <b>{labResult.engine.rule.description}</b> · level {labResult.engine.rule.level}</div>
                :<div className="mut">No loaded rule matched.</div>}
              {labResult.engine.decoder&&<div style={{marginTop:6}}>
                Decoder: <span className="mono">{labResult.engine.decoder.name}</span>
                {labResult.engine.decoder.parent?` (parent ${labResult.engine.decoder.parent})`:''}</div>}
              {Object.keys(labResult.engine.fields||{}).length>0&&
                <div style={{marginTop:6}}>Parsed fields: <span className="mono">
                  {Object.entries(labResult.engine.fields).map(([k,v])=>`${k}=${v}`).join(' · ')}</span></div>}
              <div className="mut" style={{marginTop:6}}>{labResult.engine.note}</div>
            </>}
        </div>}
      </div>}
    </Card>}

    {tab==='deploy'&&<Card style={{padding:20}}>
      <h3>Deploy changes</h3>
      <div className="hint" style={{maxWidth:820,lineHeight:1.65,marginTop:6}}>
        A change is not live until all five steps are done. This page
        can do steps 1 to 3 and 5. Step 4 is always done by a person.
        This queue is the shared final step for both kinds of change:
        manual rule and decoder edits made here, and discovery rules
        you approved in Rule Discovery. Both wait here together, and
        each one is labelled with where it came from.</div>
      <ol className="small" style={{maxWidth:820,lineHeight:1.9,margin:'12px 0 4px',paddingLeft:22}}>
        <li>Check the change</li>
        <li>Save change (stage)</li>
        <li>Approve and write files</li>
        <li>Restart detection engine (human step — this page never restarts it)</li>
        <li>Confirm it loaded</li>
      </ol>
      {loadErr&&<div className="mut" style={{marginTop:12}}>{loadErr}</div>}
      <h3 style={{fontSize:14,margin:'18px 0 9px'}}>Saved changes waiting ({deploys?.staged?.length??'—'})</h3>
      <div className="small mut" style={{marginBottom:9}}>
        These are saved here only. They are not live yet.</div>
      {deploys?.staged?.length
        ?deploys.staged.map(s=><div key={s.id} className="small" style={{lineHeight:1.9}}>
            {statePill(s.deployState)}{' '}{stagedSourcePill(s)}{' '}
            <span className="mono">{s.kind} {s.key}</span>{' '}
            {s.title} · v{s.version} · {s.enabled?'enabled':'disabled'}
            {s.pendingDelete?' · pending delete':''}
            {s.deployError?<span> — {s.deployError}</span>:null}</div>)
        :<div className="small mut">Nothing waiting. Manual edits saved here and
          discovery rules you approve will appear in this queue.</div>}
      <div style={{display:'flex',gap:9,marginTop:16,flexWrap:'wrap',alignItems:'center'}}>
        <Btn grad sm disabled={!canApprove||!!busy||!deploys?.staged?.length}
          onClick={()=>setConfirm({type:'deploy'})}>
          {busy==='deploy'?'Writing files...':'Approve and write files'}</Btn>
        <span className="small mut">Step 3 only — this writes the files.
          It does not restart anything, so the change is not live yet.</span>
        {!canApprove&&<span className="small mut">Approving needs the rule:approve permission, which your role does not have.</span>}
      </div>
      <h3 style={{fontSize:14,margin:'22px 0 9px'}}>History</h3>
      {deploys?.deploys?.length?deploys.deploys.map(d=>
        <div key={d.id} style={{borderTop:'1px solid var(--border)',padding:'10px 0',lineHeight:1.7}} className="small">
          {statePill(d.state)}{' '}<span className="mut">{fmtPKT(d.createdAt)} · by {d.requestedBy}</span>
          <div>{(d.items||[]).map((i,idx)=>
            <span key={idx} className="mono" style={{marginRight:10}}>
              {i.kind}:{i.key}{i.ok?'':' FAILED'}</span>)}</div>
          {d.reason&&<div className="mut">{d.reason}</div>}
          {d.state==='pending-restart'&&<div style={{marginTop:8,display:'flex',gap:9,alignItems:'center',flexWrap:'wrap'}}>
            <span>Files are written. Now a person restarts the detection
              engine (step 4), then confirms here (step 5) so we can
              check the change really loaded.</span>
            <Btn sm ghost disabled={!canApprove||!!busy}
              onClick={()=>confirmRestart(d.id)}>I restarted it — confirm</Btn>
          </div>}
        </div>)
        :<div className="small mut">Nothing approved yet.</div>}
    </Card>}

    {editor&&<Modal title={editor.mode==='create'
        ?`New ${editor.kind} (staged)`:`Edit ${editor.kind} ${editor.key} · v${editor.version}`}
      sub="Validation runs before saving; deploy approval applies it"
      onClose={()=>setEditor(null)}>
      <div style={{marginTop:14}}>
        <label className="small mut">Category</label>
        <input className="input" style={{width:'100%',margin:'6px 0 12px'}}
          value={editor.category}
          onChange={e=>setEditor({...editor,category:e.target.value})}/>
        <label className="small mut">{editor.kind==='rule'?'Rule':'Decoder'} XML</label>
        <textarea className="input mono" rows={12}
          style={{width:'100%',marginTop:6,fontSize:12.5}}
          value={editor.xml}
          onChange={e=>{setEditor({...editor,xml:e.target.value});setValidation(null);}}/>
        {editor.dependencies&&Object.keys(editor.dependencies).length>0&&
          <div className="small mut" style={{marginTop:10,lineHeight:1.65}}>
            Dependencies: <span className="mono">{JSON.stringify(editor.dependencies)}</span>
            {editor.dependents?.length>0&&<> · Dependents: {editor.dependents.map(d=>`${d.kind} ${d.key}`).join(', ')}</>}
          </div>}
        <ValidationBox validation={validation}/>
        <div style={{display:'flex',gap:10,marginTop:16,flexWrap:'wrap'}}>
          <Btn ghost sm disabled={!!busy} onClick={runValidate}>
            {busy==='validate'?'Validating...':'Validate syntax'}</Btn>
          <Btn grad sm disabled={!!busy} onClick={saveEditor}>
            {busy==='save'?'Saving...':'Save staged version'}</Btn>
          <Btn ghost sm onClick={()=>setEditor(null)}>Cancel</Btn>
        </div>
      </div></Modal>}

    {versions&&<Modal title={`Version history — ${versions.row.kind} ${versions.row.key}`}
      sub={canApprove?'Rollback creates a new staged version':'Rollback requires rule:approve'}
      onClose={()=>setVersions(null)}>
      <div style={{marginTop:12}}>
        {versions.versions.map(v=>
          <div key={v.version} style={{borderTop:'1px solid var(--border)',padding:'10px 0'}}>
            <div className="small" style={{display:'flex',gap:9,alignItems:'center',flexWrap:'wrap'}}>
              <b>Version {v.version}</b><Pill cls="p-mut">{v.action}</Pill>
              <span className="mut">{v.actor} · {fmtPKT(v.at)} · {v.enabled?'enabled':'disabled'}</span>
              {v.version!==versions.item.version&&canApprove&&
                <Btn sm ghost disabled={!!busy} onClick={()=>rollback(v.version)}>
                  Roll back to v{v.version}</Btn>}
            </div>
            {v.note&&<div className="small mut" style={{marginTop:4}}>{v.note}</div>}
            <pre className="mono small mut" style={{whiteSpace:'pre-wrap',wordBreak:'break-word',
              background:'var(--panel2)',border:'1px solid var(--border)',borderRadius:10,
              padding:'10px 12px',marginTop:8,maxHeight:180,overflow:'auto'}}>{v.xml}</pre>
          </div>)}
      </div></Modal>}

    {importState&&<Modal title={`Import ${kind}s`}
      sub="Imported items are staged, never auto-deployed"
      onClose={()=>setImportState(null)}>
      <div style={{marginTop:14}}>
        <div className="small" style={{lineHeight:1.8}}>
          {formats.map(f=><div key={f.format}>
            <Pill cls={f.supported===true?'p-ok':f.supported==='preview'?'p-med':'p-mut'}>
              {f.supported===true?'Supported':f.supported==='preview'?'Preview':'Unavailable'}</Pill>{' '}
            <b>{f.label}</b><span className="mut"> — {f.routing}</span></div>)}
        </div>
        <div style={{display:'flex',gap:9,marginTop:14,flexWrap:'wrap'}}>
          <select className="input" style={selectStyle} value={importState.format}
            onChange={e=>setImportState({...importState,format:e.target.value,result:null})}>
            <option value="native">Native XML</option>
            <option value="sigma">Community Sigma (preview/convert)</option>
            <option value="yara">YARA</option>
            <option value="network-ids">Network IDS signatures</option>
          </select>
          <Btn sm ghost onClick={()=>fileRef.current?.click()}>Load file</Btn>
          <input ref={fileRef} type="file" accept=".xml,.yml,.yaml,.txt,.rules"
            style={{display:'none'}}
            onChange={async e=>{const f=e.target.files?.[0];e.target.value='';
              if(f){const text=await f.text();
                setImportState(s=>({...s,content:text,result:null}));}}}/>
          {importState.format==='sigma'&&<label className="small"
            style={{display:'flex',gap:6,alignItems:'center'}}>
            <input type="checkbox" checked={importState.save}
              onChange={e=>setImportState({...importState,save:e.target.checked})}/>
            Save converted rule as staged</label>}
        </div>
        <textarea className="input mono" rows={9}
          style={{width:'100%',marginTop:12,fontSize:12.5}}
          placeholder={importState.format==='sigma'?'Paste Sigma YAML':'Paste native XML (one or more items)'}
          value={importState.content}
          onChange={e=>setImportState({...importState,content:e.target.value,result:null})}/>
        {importState.result&&<div className="small" style={{marginTop:12,lineHeight:1.7}}>
          {importState.result.error&&<div><Pill cls="p-crit">Blocked</Pill>{' '}
            {importState.result.error}
            {importState.result.routing&&<div className="mut">{importState.result.routing}</div>}</div>}
          {importState.result.conversion&&<div>
            {importState.result.conversion.supported
              ?<Pill cls="p-ok">Conversion preview ready</Pill>
              :<Pill cls="p-med">Conversion needs manual review</Pill>}{' '}
            {importState.result.conversion.reason||''}
            <pre className="mono small mut" style={{whiteSpace:'pre-wrap',wordBreak:'break-word',
              background:'var(--panel2)',border:'1px solid var(--border)',borderRadius:10,
              padding:'10px 12px',marginTop:8,maxHeight:200,overflow:'auto'}}>
              {importState.result.conversion.xml}</pre></div>}
          {importState.result.imported?.length>0&&
            <div>Imported staged: {importState.result.imported.map(i=>i.key).join(', ')}</div>}
          {importState.result.failed?.length>0&&
            <div>Failed: {importState.result.failed.map(f=>`${f.key} (${f.error})`).join('; ')}</div>}
        </div>}
        <div style={{display:'flex',gap:10,marginTop:16}}>
          <Btn grad sm disabled={!!busy||!importState.content.trim()} onClick={doImport}>
            {busy==='import'?'Importing...':importState.format==='sigma'&&!importState.save?'Preview conversion':'Import as staged'}</Btn>
          <Btn ghost sm onClick={()=>setImportState(null)}>Close</Btn>
        </div>
      </div></Modal>}

    {confirm?.type==='delete'&&<Modal title={`Delete ${kind} ${confirm.row.key}`}
      sub="Versioned and audit logged" onClose={()=>setConfirm(null)}>
      <p className="small mut" style={{lineHeight:1.65,marginTop:14}}>
        {confirm.row.deployState==='staged'&&!confirm.row.filename
          ?'This staged item was never deployed; deleting removes it completely.'
          :'This marks the item for deletion. An approved deploy removes it from the manager files, and a SIEM restart makes the removal live.'}</p>
      <div style={{display:'flex',gap:10,marginTop:16}}>
        <Btn grad sm onClick={()=>deleteRow(confirm.row)}>Delete</Btn>
        <Btn ghost sm onClick={()=>setConfirm(null)}>Cancel</Btn>
      </div></Modal>}
    {confirm?.type==='bulk-delete'&&<Modal title={`Bulk delete ${selected.size} item(s)`}
      sub="Staged tombstones; deploy applies removal" onClose={()=>setConfirm(null)}>
      <div style={{display:'flex',gap:10,marginTop:16}}>
        <Btn grad sm onClick={()=>{setConfirm(null);bulk('delete');}}>Delete selected</Btn>
        <Btn ghost sm onClick={()=>setConfirm(null)}>Cancel</Btn>
      </div></Modal>}
    {confirm?.type==='deploy'&&<Modal title="Approve and write files"
      sub="Step 3 of 5 — writes files only, restarts nothing" onClose={()=>setConfirm(null)}>
      <p className="small mut" style={{lineHeight:1.65,marginTop:14}}>
        Every saved change is checked again, then written to the files
        the detection engine reads. The change is still not live after
        this. Next, a person restarts the detection engine (step 4 —
        this page never does that), then confirms here (step 5). Until
        then it shows as Waiting for restart. Continue?</p>
      <div style={{display:'flex',gap:10,marginTop:16}}>
        <Btn grad sm onClick={doDeploy}>Approve and write files</Btn>
        <Btn ghost sm onClick={()=>setConfirm(null)}>Cancel</Btn>
      </div></Modal>}
    {confirm?.type==='send'&&<Modal title="Send test event"
      sub="Live analysis — real alert candidates" onClose={()=>setConfirm(null)}>
      <p className="small mut" style={{lineHeight:1.65,marginTop:14}}>
        Send this event into live analysis? Matching events appear as
        alerts after indexing. This is not the log test.</p>
      <div style={{display:'flex',gap:10,marginTop:16}}>
        <Btn grad sm onClick={sendLabEvent}>Send event</Btn>
        <Btn ghost sm onClick={()=>setConfirm(null)}>Cancel</Btn>
      </div></Modal>}
  </>;
}
