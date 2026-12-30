// Intelligence platform management sections, embedded in the Threat
// Intelligence page (no separate tabs): events, indicators, feeds,
// administration and health for the internal platform, managed
// entirely from this dashboard. Generalized labels only; the platform
// API key never reaches the frontend. Capabilities the platform API
// does not expose are labelled, never simulated. Each section is
// lazy-mounted by the parent page, so its API calls only fire when
// the section is first scrolled into view; last-good data is painted
// from the shared cache on revisit and revalidated in place.
import React,{useState,useEffect,useCallback,useRef} from 'react';
import {Card,Pill,Btn,Modal,Toggle} from '../components/ui.jsx';
import {peek,remember} from '../api/cache.js';
import * as soc from '../api/area-soc.js';
import {useApp} from '../App.jsx';

const fmtPKT=t=>{ if(!t)return '—'; const d=new Date(t);
  return isNaN(d)?'—':d.toLocaleString('en-US',{timeZone:'Asia/Karachi',
    month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',
    hour12:false})+' PKT'; };
const DIST=[[0,'Your organisation only'],[1,'This community only'],
  [2,'Connected communities'],[3,'All communities'],[4,'Sharing group']];
const THREAT=[[1,'High'],[2,'Medium'],[3,'Low'],[4,'Undefined']];
const ANALYSIS=[[0,'Initial'],[1,'Ongoing'],[2,'Completed']];
const INTERVALS=[[60,'Hourly'],[360,'Every 6 hours'],[720,'Every 12 hours'],
  [1440,'Daily'],[10080,'Weekly']];
const FORMAT_LABELS={misp:'Platform format',freetext:'Free text',
  csv:'CSV',suricata:'Network IDS format',snort:'IDS format',text:'Text'};
const formatLabel=f=>FORMAT_LABELS[f]||f||'—';
// Server setting keys carry the platform prefix; display generalized,
// the original key is kept for the API call.
const settingLabel=n=>String(n||'').replace(/^MISP\./,'Platform.');
const ADMIN_SECTIONS=[['organisations','Organisations'],['users','Users'],
  ['roles','Roles'],['sharing-groups','Sharing groups'],['tags','Tags'],
  ['taxonomies','Taxonomies'],['galaxies','Galaxies'],
  ['warninglists','Warning lists'],['object-templates','Object templates'],
  ['sync-servers','Sync servers'],['settings','Server settings'],
  ['activity','Activity log']];

function LTgl({on,onClick,label}){
  return <span style={{display:'inline-flex',gap:8,alignItems:'center'}}>
    <Toggle on={on} onClick={onClick} label={label}/>
    <span className="small">{label}</span></span>;
}
function Field({label,children}){
  return <label className="small mut" style={{fontWeight:600,display:'block'}}>
    {label}<div style={{marginTop:6}}>{children}</div></label>;
}
function Pager({page,hasMore,onPage,note}){
  return <div style={{display:'flex',gap:9,alignItems:'center',marginTop:12,
    flexWrap:'wrap'}}>
    <Btn sm ghost disabled={page<=0} onClick={()=>onPage(page-1)}>Previous</Btn>
    <span className="small mut">Page {page+1}{note?' · '+note:''}</span>
    <Btn sm ghost disabled={!hasMore} onClick={()=>onPage(page+1)}>Next</Btn>
  </div>;
}
function ErrorCard({error,onRetry}){
  if(!error)return null;
  return <Card style={{marginBottom:14,borderColor:'rgba(251,191,36,.5)'}}>
    <Pill cls="p-med">Platform error</Pill>{' '}
    <span className="small mut">{error}</span>{' '}
    {onRetry&&<Btn sm ghost onClick={onRetry}>Retry</Btn>}</Card>;
}

// Connection status strip shown at the top of the events section:
// whether the intelligence platform is reachable, its version and the
// organisation the dashboard connects as.
export function IntelStatusStrip(){
  const {demo}=useApp();
  const [overview,setOverview]=useState(()=>peek('intel:overview'));
  const [error,setError]=useState('');
  const load=useCallback(async()=>{
    try{ const r=await soc.getIntelOverview();
      setOverview(r); remember('intel:overview',r); setError(''); }
    catch(e){ setError(e.message); } },[]);
  useEffect(()=>{ load(); },[load]);
  const health=overview?.health;
  return <>
    <div style={{display:'flex',gap:9,alignItems:'center',flexWrap:'wrap',
      marginBottom:12}}>
      {demo&&<Pill cls="p-med">Demo data</Pill>}
      {health&&<Pill cls={health.reachable?'p-ok':'p-crit'}>
        {health.reachable?'Platform connected':'Platform unavailable'}</Pill>}
      {health?.version&&<span className="small mut">
        Platform version {health.version}</span>}
      {health?.serviceAccount?.org&&<span className="small mut">
        Organisation {health.serviceAccount.org}</span>}
      {!health&&!error&&<span className="small mut">
        Checking platform connection...</span>}
    </div>
    <ErrorCard error={error} onRetry={load}/>
    {health&&!health.reachable&&<ErrorCard
      error={'The intelligence platform is not reachable: '
        +(health.error||'unknown error')
        +'. Management actions will fail honestly until it is back.'}
      onRetry={load}/>}
  </>;
}

// Embeddable sections for the Threat Intelligence page. RBAC gating is
// unchanged from the old tabbed layout: events/indicators need the
// intel write permission to change anything, feeds/administration
// need the integration manage permission.
export function IntelEventsSection(){
  const {toast,hasPerm}=useApp();
  return <EventsSection canWrite={hasPerm('intel:write')} toast={toast}/>;
}
export function IntelIndicatorsSection(){
  const {toast,hasPerm}=useApp();
  return <IndicatorsSection canWrite={hasPerm('intel:write')} toast={toast}/>;
}
export function IntelFeedsSection(){
  const {toast,hasPerm}=useApp();
  return <FeedsSection canManage={hasPerm('integration:manage')} toast={toast}/>;
}
export function IntelAdminSection(){
  const {toast,hasPerm}=useApp();
  return <AdminSection canManage={hasPerm('integration:manage')} toast={toast}/>;
}
export function IntelHealthSection(){
  return <HealthSection/>;
}

function EventsSection({canWrite,toast}){
  const [rows,setRows]=useState(()=>peek('intel:events')?.events||null);
  const [page,setPage]=useState(0);
  const [hasMore,setHasMore]=useState(()=>peek('intel:events')?.hasMore||false);
  const [q,setQ]=useState('');
  const [published,setPublished]=useState('');
  const [error,setError]=useState('');
  const [detail,setDetail]=useState(null);
  const [form,setForm]=useState(null); // create/edit event
  const [busy,setBusy]=useState('');
  const load=useCallback(async()=>{
    try{ const r=await soc.getIntelEvents({q,published,page,pageSize:25});
      setRows(r.events); setHasMore(r.hasMore); setError('');
      if(!q&&!published&&page===0)remember('intel:events',r); }
    catch(e){ setError(e.message); setRows(r=>r??[]); } },[q,published,page]);
  useEffect(()=>{ load(); },[load]);
  const open=async(id)=>{
    try{ const r=await soc.getIntelEvent(id); setDetail(r.event); }
    catch(e){ toast('Event load failed: '+e.message,'err'); } };
  const act=async(label,fn,after)=>{
    setBusy(label);
    try{ const r=await fn(); toast(label+' done');
      if(after)after(r); load(); }
    catch(e){ toast(label+' failed: '+e.message,'err'); }
    finally{ setBusy(''); } };
  return <>
    <Card style={{padding:'16px 6px 10px'}}>
      <div style={{padding:'0 12px 10px'}}>
        <div className="small mut" style={{lineHeight:1.6}}>
          An event is one intelligence report grouping related indicators
          (for example a phishing campaign). Open an event to view or add
          its indicators and tags, publish it to share it, or delete it.
          Unpublished events stay private to your organisation.</div>
        {!canWrite&&<div className="small mut" style={{marginTop:6}}>
          Read-only: your role does not include the intel write
          permission, so create/edit/publish/delete are hidden.</div>}
      </div>
      <div style={{display:'flex',gap:9,padding:'0 12px 12px',flexWrap:'wrap'}}>
        <input className="input" style={{flex:'1 1 240px'}}
          placeholder="Search events (title, indicator, tag...)"
          value={q} onChange={e=>{setQ(e.target.value);setPage(0);}}/>
        <select className="input" style={{width:'auto'}} value={published}
          onChange={e=>{setPublished(e.target.value);setPage(0);}}>
          <option value="">Published: all</option>
          <option value="1">Published</option>
          <option value="0">Unpublished</option></select>
        <Btn sm ghost onClick={load}>Refresh</Btn>
        {canWrite&&<Btn sm grad onClick={()=>setForm({info:'',
          distribution:0,threatLevelId:4,analysis:0,date:'',tags:''})}>
          New event</Btn>}
      </div>
      <ErrorCard error={error} onRetry={load}/>
      {rows===null?<div className="small mut" style={{padding:20}}>
          Loading events...</div>
        :!rows.length?<div className="small mut" style={{padding:20}}>
          No events match.</div>
        :<table><thead><tr><th style={{paddingLeft:12}}>Event</th>
            <th>State</th><th>Threat</th><th>Distribution</th>
            <th>Indicators</th><th>Organisation</th><th>Date</th>
            <th style={{textAlign:'right',paddingRight:12}}>Action</th>
          </tr></thead>
          <tbody>{rows.map(e=><tr key={e.id} className="rowh"
              style={{cursor:'pointer'}} onClick={()=>open(e.id)}>
            <td style={{paddingLeft:12}}><b>{e.info}</b>
              <div className="small mut">#{e.id}
                {e.tags?.length?' · '+e.tags.map(t=>t.name).join(', '):''}</div></td>
            <td><Pill cls={e.published?'p-ok':'p-mut'}>
              {e.published?'Published':'Unpublished'}</Pill>
              <div className="small mut">{e.analysisLabel}</div></td>
            <td>{e.threatLevel}</td>
            <td className="small">{e.distributionLabel}</td>
            <td>{e.attributeCount??'—'}</td>
            <td className="small mut">{e.orgc||e.org||'—'}</td>
            <td className="small mut">{e.date||fmtPKT(e.timestamp)}</td>
            <td style={{textAlign:'right',paddingRight:12}}>
              <Btn sm ghost onClick={ev=>{ev.stopPropagation();open(e.id);}}>
                Open</Btn></td></tr>)}</tbody></table>}
      <div style={{padding:'0 12px'}}>
        <Pager page={page} hasMore={hasMore} onPage={setPage}
          note="server-side search, 25 per page"/></div>
    </Card>
    {form&&<EventForm form={form} setForm={setForm} busy={busy}
      onSave={()=>act(form.id?'Edit event':'Create event',async()=>{
        const payload={...form};
        // Tags are only set on create; sending tags:[] on edit could
        // clear the event's existing tags on the backend.
        if(form.id)delete payload.tags;
        else payload.tags=form.tags
          ?form.tags.split(',').map(s=>s.trim()).filter(Boolean):[];
        return form.id?soc.updateIntelEvent(form.id,payload)
          :soc.createIntelEvent(payload); },
        r=>{ setForm(null); if(r.event)setDetail(r.event); })}/>}
    {detail&&<EventDetail event={detail} canWrite={canWrite} toast={toast}
      busy={busy} setBusy={setBusy} act={act}
      onClose={()=>setDetail(null)}
      onEdit={()=>setForm({id:detail.id,info:detail.info,
        distribution:detail.distribution,threatLevelId:detail.threatLevelId,
        analysis:detail.analysis,date:detail.date||'',tags:''})}
      refresh={async()=>{ await open(detail.id); load(); }}/>}
  </>;
}

function EventForm({form,setForm,onSave,busy}){
  const set=(k,v)=>setForm({...form,[k]:v});
  return <Modal title={form.id?'Edit event':'New event'}
    sub="Distribution defaults to your organisation only (private)."
    onClose={()=>setForm(null)}>
    <div style={{display:'grid',gap:13,marginTop:14}}>
      <Field label="Title / info">
        <input className="input" style={{width:'100%'}} value={form.info}
          onChange={e=>set('info',e.target.value)}
          placeholder="e.g. Phishing campaign indicators"/></Field>
      <div style={{display:'grid',gridTemplateColumns:'1fr 1fr',gap:13}}>
        <Field label="Distribution">
          <select className="input" style={{width:'100%'}}
            value={form.distribution}
            onChange={e=>set('distribution',Number(e.target.value))}>
            {DIST.map(([id,label])=><option key={id} value={id}>{label}</option>)}
          </select></Field>
        <Field label="Threat level">
          <select className="input" style={{width:'100%'}}
            value={form.threatLevelId}
            onChange={e=>set('threatLevelId',Number(e.target.value))}>
            {THREAT.map(([id,label])=><option key={id} value={id}>{label}</option>)}
          </select></Field>
        <Field label="Analysis state">
          <select className="input" style={{width:'100%'}}
            value={form.analysis}
            onChange={e=>set('analysis',Number(e.target.value))}>
            {ANALYSIS.map(([id,label])=><option key={id} value={id}>{label}</option>)}
          </select></Field>
        <Field label="Date">
          <input className="input" type="date" style={{width:'100%'}}
            value={form.date||''} onChange={e=>set('date',e.target.value)}/>
        </Field>
      </div>
      {form.distribution===4&&<Field label="Sharing group ID">
        <input className="input" style={{width:'100%'}} type="number"
          value={form.sharingGroupId||''}
          onChange={e=>set('sharingGroupId',Number(e.target.value))}/></Field>}
      {!form.id&&<Field label="Tags (comma separated)">
        <input className="input" style={{width:'100%'}} value={form.tags||''}
          onChange={e=>set('tags',e.target.value)}
          placeholder="e.g. phishing, campaign-x"/></Field>}
      <div style={{display:'flex',gap:10}}>
        <Btn grad sm disabled={!form.info.trim()||!!busy} onClick={onSave}>
          {form.id?'Save event':'Create event'}</Btn>
        <Btn ghost sm onClick={()=>setForm(null)}>Cancel</Btn>
      </div>
    </div></Modal>;
}

function EventDetail({event:e,canWrite,toast,busy,act,onClose,onEdit,refresh}){
  const [tagName,setTagName]=useState('');
  const [attr,setAttr]=useState({type:'ip-dst',category:'Network activity',
    value:'',comment:'',toIds:true,distribution:5,tags:''});
  const [types,setTypes]=useState(null);
  const [importText,setImportText]=useState('');
  const [importFormat,setImportFormat]=useState('csv');
  const [obj,setObj]=useState({templateId:'',name:'',metaCategory:'',
    templateUuid:'',templateVersion:1,relation:'',attrType:'filename',
    attrValue:''});
  const [confirmDelete,setConfirmDelete]=useState(false);
  const [typesErr,setTypesErr]=useState('');
  useEffect(()=>{ soc.getIntelDescribeTypes().then(setTypes)
    .catch(e=>setTypesErr(e.message)); },[]);
  const categories=types?.categories||['Network activity'];
  const typeOptions=types?.categoryTypeMappings?.[attr.category]
    ||types?.types||['ip-dst','domain','url','sha256'];
  return <Modal title={e.info} sub={'Event #'+e.id+' · '
      +(e.published?'Published':'Unpublished')+' · '+e.distributionLabel}
    onClose={onClose}>
    <div style={{marginTop:14,maxHeight:'72vh',overflowY:'auto',
      paddingRight:4}}>
      <div style={{display:'flex',gap:8,flexWrap:'wrap',marginBottom:12}}>
        <Pill cls={e.published?'p-ok':'p-mut'}>
          {e.published?'Published':'Unpublished'}</Pill>
        <Pill cls="p-mut">Threat: {e.threatLevel}</Pill>
        <Pill cls="p-mut">{e.analysisLabel}</Pill>
        <Pill cls="p-teal">{e.distributionLabel}</Pill>
        <span className="small mut">{e.orgc||''} · {e.date||''} ·
          updated {fmtPKT(e.timestamp)}</span>
      </div>
      <div className="sect">Tags</div>
      <div style={{display:'flex',gap:8,flexWrap:'wrap',alignItems:'center'}}>
        {(e.tags||[]).map(t=><Pill key={t.id||t.name} cls="p-teal">
          {t.name}{canWrite&&t.id&&<span style={{cursor:'pointer',marginLeft:6}}
            title="Remove tag"
            onClick={()=>act('Remove tag',
              ()=>soc.untagIntelEvent(e.id,t.id),r=>refresh())}>x</span>}
        </Pill>)}
        {!e.tags?.length&&<span className="small mut">No tags.</span>}
        {canWrite&&<><input className="input" style={{width:180}}
            placeholder="Add tag" value={tagName}
            onChange={ev=>setTagName(ev.target.value)}/>
          <Btn sm ghost disabled={!tagName.trim()||!!busy}
            onClick={()=>act('Add tag',()=>soc.tagIntelEvent(e.id,tagName),
              ()=>{setTagName('');refresh();})}>Add tag</Btn></>}
      </div>
      <div className="sect">Indicators ({e.attributes?.length||0})</div>
      {e.attributes?.length?<table><thead><tr><th>Value</th><th>Type</th>
          <th>Category</th><th>Detection</th><th>Comment</th>
          {canWrite&&<th style={{textAlign:'right'}}>Action</th>}</tr></thead>
        <tbody>{e.attributes.map(a=><tr key={a.id} className="rowh">
          <td className="mono small" style={{wordBreak:'break-all'}}>{a.value}</td>
          <td><Pill cls="p-teal">{a.type}</Pill></td>
          <td className="small mut">{a.category}</td>
          <td>{a.toIds?<Pill cls="p-high">to_ids</Pill>
            :<span className="small mut">context</span>}</td>
          <td className="small mut">{a.comment||'—'}</td>
          {canWrite&&<td style={{textAlign:'right'}}>
            <Btn sm ghost disabled={!!busy}
              onClick={()=>act('Delete indicator',
                ()=>soc.deleteIntelAttribute(a.id),()=>refresh())}>
              Delete</Btn></td>}</tr>)}</tbody></table>
        :<p className="small mut">No indicators in this event yet.</p>}
      {(e.objects||[]).length>0&&<><div className="sect">
          Objects ({e.objects.length})</div>
        {e.objects.map(o=><div key={o.id} className="small"
            style={{marginBottom:8}}>
          <b>{o.name}</b> <span className="mut">{o.metaCategory} ·
            {o.attributes.length} attributes</span>
          {canWrite&&<>{' '}<Btn sm ghost disabled={!!busy}
            onClick={()=>act('Delete object',
              ()=>soc.deleteIntelObject(o.id),()=>refresh())}>
            Delete object</Btn></>}
          <div className="mut">{o.attributes.map(a=>
            a.objectRelation+': '+a.value).join(' · ')}</div></div>)}</>}
      {(e.galaxies||[]).length>0&&<><div className="sect">Galaxies</div>
        {e.galaxies.map((g,i)=><div key={i} className="small">
          <b>{g.name}</b><span className="mut"> — {g.clusters
            .map(c=>c.value).join(', ')}</span></div>)}</>}
      {canWrite&&<>
        <div className="sect">Add indicator</div>
        {typesErr&&<p className="small mut" style={{lineHeight:1.6}}>
          Indicator type list could not be loaded ({typesErr}) — showing a
          basic fallback list.</p>}
        <div style={{display:'grid',gridTemplateColumns:'1fr 1fr',gap:11}}>
          <Field label="Category">
            <select className="input" style={{width:'100%'}}
              value={attr.category}
              onChange={ev=>setAttr({...attr,category:ev.target.value})}>
              {categories.map(c=><option key={c} value={c}>{c}</option>)}
            </select></Field>
          <Field label="Type">
            <select className="input" style={{width:'100%'}}
              value={attr.type}
              onChange={ev=>setAttr({...attr,type:ev.target.value})}>
              {typeOptions.map(t=><option key={t} value={t}>{t}</option>)}
            </select></Field>
          <Field label="Value">
            <input className="input mono" style={{width:'100%'}}
              value={attr.value} placeholder="IP, domain, URL, hash..."
              onChange={ev=>setAttr({...attr,value:ev.target.value})}/></Field>
          <Field label="Comment">
            <input className="input" style={{width:'100%'}}
              value={attr.comment}
              onChange={ev=>setAttr({...attr,comment:ev.target.value})}/></Field>
        </div>
        <div style={{display:'flex',gap:12,alignItems:'center',marginTop:11,
          flexWrap:'wrap'}}>
          <LTgl on={attr.toIds} label="Use for detection (to_ids)"
            onClick={()=>setAttr({...attr,toIds:!attr.toIds})}/>
          <input className="input" style={{width:200}}
            placeholder="Tags (comma separated)" value={attr.tags}
            onChange={ev=>setAttr({...attr,tags:ev.target.value})}/>
          <Btn sm grad disabled={!attr.value.trim()||!!busy}
            onClick={()=>act('Add indicator',()=>soc.addIntelAttribute(e.id,
              {...attr,tags:attr.tags.split(',').map(s=>s.trim())
                .filter(Boolean)}),
              ()=>{setAttr({...attr,value:'',comment:'',tags:''});refresh();})}>
            Add indicator</Btn>
        </div>
        <div className="sect">Import indicators (CSV / JSON, max 500 rows)</div>
        <p className="small mut" style={{lineHeight:1.6}}>
          CSV columns: value,type,category,comment,to_ids.
          JSON: array of objects with value/type/category/comment/toIds.</p>
        <div style={{display:'flex',gap:9,margin:'9px 0'}}>
          <select className="input" style={{width:'auto'}}
            value={importFormat}
            onChange={ev=>setImportFormat(ev.target.value)}>
            <option value="csv">CSV</option><option value="json">JSON</option>
          </select>
          <Btn sm ghost disabled={!importText.trim()||!!busy}
            onClick={()=>act('Import indicators',async()=>{
              const r=await soc.importIntelIndicators(e.id,
                {format:importFormat,content:importText});
              toast('Imported '+r.added+', failed '+r.failed,
                r.failed?'err':'');
              return r; },()=>{setImportText('');refresh();})}>
            Import into event</Btn>
        </div>
        <textarea className="input mono" rows="4"
          style={{width:'100%'}} value={importText}
          placeholder={'value,type,category,comment,to_ids\n203.0.113.9,ip-dst,Network activity,example,1'}
          onChange={ev=>setImportText(ev.target.value)}/>
        <div className="sect">Add object</div>
        <p className="small mut" style={{lineHeight:1.6}}>
          Template ID, name and UUID come from the Administration section
          below, under Object templates.
          One attribute here; add more indicators to the event after.</p>
        <div style={{display:'grid',gridTemplateColumns:'1fr 1fr',gap:11,
          marginTop:9}}>
          <Field label="Template ID"><input className="input"
            style={{width:'100%'}} type="number" value={obj.templateId}
            onChange={ev=>setObj({...obj,templateId:ev.target.value})}/></Field>
          <Field label="Object name"><input className="input"
            style={{width:'100%'}} value={obj.name}
            onChange={ev=>setObj({...obj,name:ev.target.value})}/></Field>
          <Field label="Meta category"><input className="input"
            style={{width:'100%'}} value={obj.metaCategory}
            onChange={ev=>setObj({...obj,metaCategory:ev.target.value})}/></Field>
          <Field label="Template UUID"><input className="input mono"
            style={{width:'100%'}} value={obj.templateUuid}
            onChange={ev=>setObj({...obj,templateUuid:ev.target.value})}/></Field>
          <Field label="Attribute relation"><input className="input"
            style={{width:'100%'}} value={obj.relation}
            placeholder="e.g. filename"
            onChange={ev=>setObj({...obj,relation:ev.target.value})}/></Field>
          <Field label="Attribute value"><input className="input mono"
            style={{width:'100%'}} value={obj.attrValue}
            onChange={ev=>setObj({...obj,attrValue:ev.target.value})}/></Field>
        </div>
        <Btn sm ghost style={{marginTop:11}}
          disabled={!obj.templateId||!obj.name||!obj.relation
            ||!obj.attrValue||!!busy}
          onClick={()=>act('Add object',()=>soc.addIntelObject(e.id,{
            templateId:Number(obj.templateId),name:obj.name,
            metaCategory:obj.metaCategory,templateUuid:obj.templateUuid,
            templateVersion:obj.templateVersion,
            attributes:[{objectRelation:obj.relation,type:obj.attrType,
              value:obj.attrValue,toIds:false}]}),()=>refresh())}>
          Add object</Btn>
      </>}
      <div style={{display:'flex',gap:10,marginTop:20,flexWrap:'wrap'}}>
        {canWrite&&<>
          <Btn sm ghost onClick={onEdit}>Edit event</Btn>
          <Btn sm grad disabled={!!busy}
            onClick={()=>act(e.published?'Unpublish event':'Publish event',
              ()=>soc.setIntelEventPublished(e.id,!e.published),
              ()=>refresh())}>
            {e.published?'Unpublish':'Publish'}</Btn>
          {!confirmDelete
            ?<Btn sm ghost onClick={()=>setConfirmDelete(true)}>
              Delete event</Btn>
            :<Btn sm grad disabled={!!busy}
              onClick={()=>act('Delete event',
                ()=>soc.deleteIntelEvent(e.id),()=>onClose())}>
              Confirm delete</Btn>}
        </>}
        <Btn sm ghost onClick={onClose}>Close</Btn>
      </div>
    </div></Modal>;
}

function IndicatorsSection({canWrite,toast}){
  const [rows,setRows]=useState(()=>peek('intel:indicators')?.attributes||null);
  const [page,setPage]=useState(0);
  const [hasMore,setHasMore]=useState(()=>peek('intel:indicators')?.hasMore||false);
  const [value,setValue]=useState('');
  const [type,setType]=useState('');
  const [category,setCategory]=useState('');
  const [tag,setTag]=useState('');
  const [error,setError]=useState('');
  const [busy,setBusy]=useState('');
  const [corrValue,setCorrValue]=useState('');
  const [corr,setCorr]=useState(null);
  const load=useCallback(async()=>{
    try{ const r=await soc.getIntelAttributes(
        {value,type,category,tag,page,pageSize:25});
      setRows(r.attributes); setHasMore(r.hasMore); setError('');
      if(!value&&!type&&!category&&!tag&&page===0)
        remember('intel:indicators',r); }
    catch(e){ setError(e.message); setRows(r=>r??[]); } },
    [value,type,category,tag,page]);
  useEffect(()=>{ load(); },[load]);
  const doExport=async(format)=>{
    try{ const r=await soc.exportIntelAttributes(
        {value,type,category,tag,format});
      const blob=new Blob([r.content],{type:'text/plain'});
      const a=document.createElement('a');
      a.href=URL.createObjectURL(blob); a.download=r.filename; a.click();
      URL.revokeObjectURL(a.href);
      toast('Exported '+r.rows+' indicators'+(r.truncated?' (capped)':'')); }
    catch(e){ toast('Export failed: '+e.message,'err'); } };
  const doCorrelate=async()=>{
    const values=corrValue.split(/[\s,]+/).map(s=>s.trim()).filter(Boolean);
    if(!values.length){toast('Enter at least one value','err');return;}
    setBusy('corr');
    try{ setCorr(await soc.correlateIntel(values,{source:'manual'})); }
    catch(e){ toast('Correlation failed: '+e.message,'err'); }
    finally{ setBusy(''); } };
  return <>
    <Card style={{padding:'16px 6px 10px',marginBottom:14}}>
      <div style={{padding:'0 12px 10px'}}>
        <div className="small mut" style={{lineHeight:1.6}}>
          Search every indicator stored on the platform by value, type,
          category or tag, and export the results. Indicators marked for
          detection are the ones used to match and block threats; the rest
          are context only. Use Correlate below to check whether a value
          you saw (for example in an alert) is already known intel.</div>
        {!canWrite&&<div className="small mut" style={{marginTop:6}}>
          Read-only: your role does not include the intel write
          permission, so tag/delete actions are hidden.</div>}
      </div>
      <div style={{display:'flex',gap:9,padding:'0 12px 12px',flexWrap:'wrap'}}>
        <input className="input mono" style={{flex:'1 1 220px'}}
          placeholder="Search indicator value" value={value}
          onChange={e=>{setValue(e.target.value);setPage(0);}}/>
        <input className="input" style={{width:150}} placeholder="Type"
          value={type} onChange={e=>{setType(e.target.value);setPage(0);}}/>
        <input className="input" style={{width:180}} placeholder="Category"
          value={category}
          onChange={e=>{setCategory(e.target.value);setPage(0);}}/>
        <input className="input" style={{width:150}} placeholder="Tag"
          value={tag} onChange={e=>{setTag(e.target.value);setPage(0);}}/>
        <Btn sm ghost onClick={load}>Search</Btn>
        <Btn sm ghost onClick={()=>doExport('csv')}>Export CSV</Btn>
        <Btn sm ghost onClick={()=>doExport('json')}>Export JSON</Btn>
      </div>
      <ErrorCard error={error} onRetry={load}/>
      {rows===null?<div className="small mut" style={{padding:20}}>
          Loading indicators...</div>
        :!rows.length?<div className="small mut" style={{padding:20}}>
          No indicators match.</div>
        :<table><thead><tr><th style={{paddingLeft:12}}>Value</th>
            <th>Type</th><th>Category</th><th>Event</th><th>Detection</th>
            <th>Updated (PKT)</th>
            {canWrite&&<th style={{textAlign:'right',paddingRight:12}}>Action</th>}
          </tr></thead>
          <tbody>{rows.map(a=><tr key={a.id} className="rowh">
            <td className="mono small" style={{paddingLeft:12,
              wordBreak:'break-all'}}>{a.value}
              {a.comment&&<div className="mut">{a.comment}</div>}
              {a.tags?.length>0&&<div>{a.tags.map(t=>
                <Pill key={t.id||t.name} cls="p-teal">{t.name}</Pill>)}</div>}</td>
            <td><Pill cls="p-teal">{a.type}</Pill></td>
            <td className="small mut">{a.category}</td>
            <td className="small">#{a.eventId}
              {a.eventInfo&&<div className="mut">{a.eventInfo}</div>}</td>
            <td>{a.toIds?<Pill cls="p-high">to_ids</Pill>
              :<span className="small mut">context</span>}</td>
            <td className="small mut">{fmtPKT(a.timestamp)}</td>
            {canWrite&&<td style={{textAlign:'right',paddingRight:12,
                whiteSpace:'nowrap'}}>
              <Btn sm ghost disabled={!!busy}
                onClick={async()=>{ setBusy('tag'+a.id);
                  try{ await soc.tagIntelAttribute(a.id,'reviewed');
                    toast('Tagged reviewed'); load(); }
                  catch(e){ toast('Tag failed: '+e.message,'err'); }
                  finally{ setBusy(''); } }}>Tag reviewed</Btn>{' '}
              <Btn sm ghost disabled={!!busy}
                onClick={async()=>{ setBusy('del'+a.id);
                  try{ await soc.deleteIntelAttribute(a.id);
                    toast('Indicator deleted'); load(); }
                  catch(e){ toast('Delete failed: '+e.message,'err'); }
                  finally{ setBusy(''); } }}>Delete</Btn></td>}
          </tr>)}</tbody></table>}
      <div style={{padding:'0 12px'}}>
        <Pager page={page} hasMore={hasMore} onPage={setPage}
          note="server-side search, export capped at 2000 rows"/></div>
    </Card>
    <Card>
      <h3>Correlate values against intel</h3>
      <p className="small mut" style={{lineHeight:1.6,margin:'8px 0 12px'}}>
        Paste IPs, domains, URLs or hashes (space or comma separated, max 25).
        Matches show the indicator, its event, derived confidence and any
        campaign/actor tags. The same panel appears inside alert popups.</p>
      <div style={{display:'flex',gap:9,flexWrap:'wrap'}}>
        <input className="input mono" style={{flex:'1 1 320px'}}
          placeholder="203.0.113.9 evil.example"
          value={corrValue} onChange={e=>setCorrValue(e.target.value)}
          onKeyDown={e=>e.key==='Enter'&&doCorrelate()}/>
        <Btn sm grad disabled={busy==='corr'} onClick={doCorrelate}>
          {busy==='corr'?'Checking...':'Correlate'}</Btn>
      </div>
      {corr&&<div style={{marginTop:14}}>
        {corr.results.map(r=><div key={r.value} className="small"
            style={{marginBottom:10}}>
          <span className="mono"><b>{r.value}</b></span>{' '}
          {r.matched?<Pill cls="p-crit">Matched</Pill>
            :<Pill cls="p-mut">No match</Pill>}
          {r.matches.map((m,i)=><div key={i} className="mut"
              style={{marginLeft:14,marginTop:5,lineHeight:1.6}}>
            {m.attribute.type} in event #{m.attribute.eventId}
            {m.event?' — '+m.event.info:''} · confidence{' '}
            {m.confidence.label} {m.confidence.score}% ({m.confidence.basis})
            {m.campaignOrActor.length>0
              ?' · '+m.campaignOrActor.join(', '):''}</div>)}
        </div>)}
      </div>}
    </Card>
  </>;
}

function FeedsSection({canManage,toast}){
  const [feeds,setFeeds]=useState(()=>peek('intel:feeds')?.feeds||null);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState('');
  const [form,setForm]=useState(null);
  const load=useCallback(async()=>{
    try{ const r=await soc.getIntelFeeds();
      setFeeds(r.feeds); remember('intel:feeds',r); setError(''); }
    catch(e){ setError(e.message); setFeeds(f=>f??[]); } },[]);
  useEffect(()=>{ load(); },[load]);
  const act=async(label,fn)=>{
    setBusy(label);
    try{ const r=await fn();
      if(r?.feeds){setFeeds(r.feeds);remember('intel:feeds',{feeds:r.feeds});} else load();
      toast(label+' done'); }
    catch(e){ toast(label+' failed: '+e.message,'err'); load(); }
    finally{ setBusy(''); } };
  return <>
    <Card style={{padding:'16px 6px 10px'}}>
      <div style={{display:'flex',gap:9,padding:'0 12px 12px',
        alignItems:'center',flexWrap:'wrap'}}>
        <span className="small mut" style={{flex:'1 1 420px'}}>
          Feeds automatically bring in new
          intelligence events and indicators from external sources. Enable
          a feed and set its sync schedule here, or sync it now. Sync runs
          through the Automation scheduler. Cache retention period is a
          server configuration value (not exposed by the platform API).</span>
        {!canManage&&<span className="small mut">Read-only: your role does not include the integration manage permission.</span>}
        <span style={{marginLeft:'auto',display:'flex',gap:9}}>
          <Btn sm ghost onClick={load}>Refresh</Btn>
          {canManage&&<Btn sm grad onClick={()=>setForm({name:'',
            provider:'',url:'',sourceFormat:'misp',enabled:false,
            cachingEnabled:false,deltaMerge:false,publish:false,
            distribution:0})}>New feed</Btn>}
        </span>
      </div>
      <ErrorCard error={error} onRetry={load}/>
      {feeds===null?<div className="small mut" style={{padding:20}}>
          Loading feeds...</div>
        :!feeds.length?<div className="small mut" style={{padding:20}}>
          No feeds configured on the platform.</div>
        :<table><thead><tr><th style={{paddingLeft:12}}>Feed</th>
            <th>State</th><th>Format</th><th>Sync schedule</th>
            <th>Last sync (PKT)</th><th>Next sync (PKT)</th>
            <th style={{textAlign:'right',paddingRight:12}}>Action</th>
          </tr></thead>
          <tbody>{feeds.map(f=><tr key={f.id} className="rowh">
            <td style={{paddingLeft:12}}><b>{f.name}</b>
              <div className="small mut">{f.provider} · {f.url}</div>
              <div className="small mut">{f.distributionLabel}
                {f.cachingEnabled?' · caching on':' · caching off'}
                {f.deltaMerge?' · delta merge':''}</div>
              {f.sync?.lastError&&<div className="small"
                style={{color:'var(--red)'}}>{f.sync.lastError}</div>}
              {f.sync?.lastDetail?.note&&<div className="small mut">
                {f.sync.lastDetail.note}</div>}</td>
            <td><Pill cls={f.enabled?'p-ok':'p-mut'}>
              {f.enabled?'Enabled':'Disabled'}</Pill></td>
            <td className="small">{formatLabel(f.sourceFormat)}</td>
            <td>{canManage
              ?<div style={{display:'flex',gap:8,alignItems:'center',
                  flexWrap:'wrap'}}>
                <LTgl on={!!f.sync?.enabled} label="Auto-sync"
                  onClick={()=>act('Sync schedule',
                    ()=>soc.setIntelFeedSyncSchedule(f.id,
                      {enabled:!f.sync?.enabled,
                       intervalMinutes:f.sync?.intervalMinutes||720}))}/>
                <select className="input" style={{width:'auto'}}
                  value={f.sync?.intervalMinutes||720}
                  onChange={e=>act('Sync schedule',
                    ()=>soc.setIntelFeedSyncSchedule(f.id,
                      {enabled:!!f.sync?.enabled,
                       intervalMinutes:Number(e.target.value)}))}>
                  {INTERVALS.map(([m,label])=>
                    <option key={m} value={m}>{label}</option>)}
                </select></div>
              :<span className="small mut">{f.sync?.enabled
                  ?'Every '+(f.sync.intervalMinutes/60)+'h':'Off'}</span>}</td>
            <td className="small mut">{fmtPKT(f.sync?.lastSyncAt)}
              {f.sync?.lastStatus&&<div>{f.sync.lastStatus}</div>}</td>
            <td className="small mut">{fmtPKT(f.sync?.nextSyncAt)}</td>
            <td style={{textAlign:'right',paddingRight:12,whiteSpace:'nowrap'}}>
              {canManage?<>
                <Btn sm ghost disabled={!!busy}
                  onClick={()=>act('Feed sync',()=>soc.syncIntelFeed(f.id))}>
                  Sync now</Btn>{' '}
                <Btn sm ghost disabled={!!busy}
                  onClick={()=>act(f.enabled?'Disable feed':'Enable feed',
                    ()=>soc.setIntelFeedEnabled(f.id,!f.enabled))}>
                  {f.enabled?'Disable':'Enable'}</Btn>{' '}
                <Btn sm ghost disabled={!!busy}
                  onClick={()=>setForm({...f})}>Edit</Btn>{' '}
                <Btn sm ghost disabled={!!busy}
                  onClick={()=>act('Cache feed',()=>soc.cacheIntelFeed(f.id))}>
                  Cache</Btn>{' '}
                <Btn sm ghost disabled={!!busy}
                  onClick={()=>act('Delete feed',()=>soc.deleteIntelFeed(f.id))}>
                  Delete</Btn>
              </>:<span className="small mut">read-only</span>}
            </td></tr>)}</tbody></table>}
    </Card>
    {form&&<Modal title={form.id?'Edit feed':'New feed'}
      sub="Feed credentials in headers stay server-side and are never shown."
      onClose={()=>setForm(null)}>
      <div style={{display:'grid',gap:13,marginTop:14}}>
        <Field label="Name"><input className="input" style={{width:'100%'}}
          value={form.name}
          onChange={e=>setForm({...form,name:e.target.value})}/></Field>
        <Field label="Provider"><input className="input" style={{width:'100%'}}
          value={form.provider||''}
          onChange={e=>setForm({...form,provider:e.target.value})}/></Field>
        <Field label="URL"><input className="input mono" style={{width:'100%'}}
          value={form.url}
          onChange={e=>setForm({...form,url:e.target.value})}/></Field>
        <div style={{display:'grid',gridTemplateColumns:'1fr 1fr',gap:13}}>
          <Field label="Source format">
            <select className="input" style={{width:'100%'}}
              value={form.sourceFormat}
              onChange={e=>setForm({...form,sourceFormat:e.target.value})}>
              {['misp','freetext','csv','suricata','snort','text']
                .map(f=><option key={f} value={f}>{formatLabel(f)}</option>)}
            </select></Field>
          <Field label="Distribution">
            <select className="input" style={{width:'100%'}}
              value={form.distribution}
              onChange={e=>setForm({...form,
                distribution:Number(e.target.value)})}>
              {DIST.map(([id,label])=>
                <option key={id} value={id}>{label}</option>)}
            </select></Field>
        </div>
        <div style={{display:'flex',gap:16,flexWrap:'wrap'}}>
          <LTgl on={!!form.enabled} label="Enabled"
            onClick={()=>setForm({...form,enabled:!form.enabled})}/>
          <LTgl on={!!form.cachingEnabled} label="Caching"
            onClick={()=>setForm({...form,
              cachingEnabled:!form.cachingEnabled})}/>
          <LTgl on={!!form.deltaMerge} label="Delta merge"
            onClick={()=>setForm({...form,deltaMerge:!form.deltaMerge})}/>
          <LTgl on={!!form.publish} label="Publish fetched events"
            onClick={()=>setForm({...form,publish:!form.publish})}/>
        </div>
        <div style={{display:'flex',gap:10}}>
          <Btn grad sm disabled={!form.name.trim()||!form.url.trim()||!!busy}
            onClick={()=>act(form.id?'Edit feed':'Create feed',async()=>{
              const payload={name:form.name,provider:form.provider||'',
                url:form.url,sourceFormat:form.sourceFormat,
                enabled:!!form.enabled,
                cachingEnabled:!!form.cachingEnabled,
                deltaMerge:!!form.deltaMerge,publish:!!form.publish,
                distribution:form.distribution};
              const r=form.id?await soc.updateIntelFeed(form.id,payload)
                :await soc.createIntelFeed(payload);
              setForm(null); return r; })}>
            {form.id?'Save feed':'Create feed'}</Btn>
          <Btn ghost sm onClick={()=>setForm(null)}>Cancel</Btn>
        </div>
      </div></Modal>}
  </>;
}

function AdminSection({canManage,toast}){
  const [section,setSection]=useState('organisations');
  const [data,setData]=useState(()=>peek('intel:admin'));
  const [q,setQ]=useState('');
  const [page,setPage]=useState(0);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState('');
  const [form,setForm]=useState(null);
  const [clusters,setClusters]=useState(null);
  const load=useCallback(async()=>{
    try{ const r=await soc.getIntelAdmin(section,{q,page,pageSize:25});
      setData(r); setError('');
      if(section==='organisations'&&!q&&page===0)
        remember('intel:admin',r); }
    catch(e){ setError(e.message);
      setData(d=>section==='organisations'&&!q&&page===0?d:null); } },[section,q,page]);
  useEffect(()=>{ load(); },[load]);
  const act=async(label,fn)=>{
    setBusy(label);
    try{ await fn(); toast(label+' done'); setForm(null); load(); }
    catch(e){ toast(label+' failed: '+e.message,'err'); }
    finally{ setBusy(''); } };
  const rows=data?.rows||[];
  const cols=rows.length?Object.keys(rows[0])
    .filter(k=>!['uuid'].includes(k)).slice(0,7):[];
  const cell=(v,col)=>col==='name'&&section==='settings'?settingLabel(v)
    :col==='group'&&section==='settings'?settingLabel(v+'.x').replace(/\.x$/,'')
    :v===null||v===undefined?'—'
    :typeof v==='boolean'?(v?'yes':'no')
    :typeof v==='object'?JSON.stringify(v).slice(0,80)
    :String(v).slice(0,120);
  return <>
    <p className="small mut" style={{lineHeight:1.65,margin:'0 0 12px',
      maxWidth:920}}>
      Administration for the intelligence platform: organisations and
      users who can access it, roles and sharing groups that control who
      sees what, tags/taxonomies/galaxies/warning lists used to classify
      intelligence, sync servers for exchanging intel with other
      platforms, server settings, and the platform activity log. Sections
      the platform API only exposes read-only are labelled as such.</p>
    <div style={{display:'flex',gap:8,flexWrap:'wrap',marginBottom:12}}>
      {ADMIN_SECTIONS.map(([key,label])=>
        <Btn key={key} sm ghost={section!==key} grad={section===key}
          onClick={()=>{setSection(key);setPage(0);setClusters(null);}}>
          {label}</Btn>)}
    </div>
    <Card style={{padding:'16px 6px 10px'}}>
      <div style={{display:'flex',gap:9,padding:'0 12px 12px',flexWrap:'wrap',
        alignItems:'center'}}>
        <input className="input" style={{flex:'1 1 220px'}}
          placeholder={'Search '+section} value={q}
          onChange={e=>{setQ(e.target.value);setPage(0);}}/>
        <span className="small mut">{data
          ?data.total+' of '+data.totalAll+' records':'Loading...'}</span>
        <Btn sm ghost onClick={load}>Refresh</Btn>
        {canManage&&['organisations','users','sharing-groups','tags',
            'sync-servers'].includes(section)&&
          <Btn sm grad onClick={()=>setForm({section})}>New</Btn>}
        {canManage&&section==='taxonomies'&&
          <Btn sm ghost disabled={!!busy}
            onClick={()=>act('Update taxonomies',
              ()=>soc.intelAdminAction('taxonomies',null,null,'POST',
                {update:true}))}>Update from source</Btn>}
      </div>
      <ErrorCard error={error} onRetry={load}/>
      {!rows.length?<div className="small mut" style={{padding:20}}>
          {data?'No records match.':'Loading...'}</div>
        :<table><thead><tr>{cols.map((c,i)=>
            <th key={c} style={i===0?{paddingLeft:12}:{}}>{c}</th>)}
            <th style={{textAlign:'right',paddingRight:12}}>Action</th>
          </tr></thead>
          <tbody>{rows.map((r,i)=><tr key={r.id??i} className="rowh">
            {cols.map((c,j)=><td key={c} className="small"
              style={j===0?{paddingLeft:12}:{}}>{cell(r[c],c)}</td>)}
            <td style={{textAlign:'right',paddingRight:12,whiteSpace:'nowrap'}}>
              {section==='galaxies'&&<Btn sm ghost
                onClick={async()=>{ try{
                    setClusters(await soc.getIntelGalaxyClusters(r.id)); }
                  catch(e){ toast('Clusters failed: '+e.message,'err'); } }}>
                Clusters</Btn>}
              {canManage&&(section==='taxonomies'
                  ||section==='warninglists')&&<>
                <Btn sm ghost disabled={!!busy}
                  onClick={()=>act(r.enabled?'Disable':'Enable',
                    ()=>soc.intelAdminAction(section,r.id,
                      r.enabled?'disable':'enable'))}>
                  {r.enabled?'Disable':'Enable'}</Btn>
                {section==='warninglists'&&<>{' '}<Btn sm ghost
                  disabled={!!busy}
                  onClick={()=>act('Update warning list',
                    ()=>soc.intelAdminAction(section,r.id,'update'))}>
                  Update</Btn></>}</>}
              {canManage&&section==='settings'&&r.editable&&
                <Btn sm ghost onClick={()=>setForm({section,
                  name:r.name,value:r.value})}>Edit</Btn>}
              {canManage&&section==='settings'&&!r.editable&&
                <span className="small mut">{r.fileOnly
                  ?'config-file only':'secret — hidden'}</span>}
              {canManage&&['organisations','users','sharing-groups',
                  'tags','sync-servers'].includes(section)&&<>
                <Btn sm ghost onClick={()=>setForm({section,...r})}>
                  Edit</Btn>{' '}
                <Btn sm ghost disabled={!!busy}
                  onClick={()=>act('Delete',
                    ()=>soc.intelAdminAction(section,r.id,null,'DELETE'))}>
                  Delete</Btn></>}
              {!canManage&&section!=='galaxies'&&
                <span className="small mut">read-only</span>}
            </td></tr>)}</tbody></table>}
      <div style={{padding:'0 12px'}}>
        <Pager page={page}
          hasMore={data?(page+1)*25<data.total:false}
          onPage={setPage} note="25 per page"/></div>
      {(section==='galaxies'||section==='warninglists'
          ||section==='object-templates')&&
        <p className="small mut" style={{padding:'10px 12px 0',lineHeight:1.6}}>
          Editing entries here is not exposed by the platform API — content is
          maintained by platform updates. Enable/disable and refresh are
          available where the API supports them.</p>}
    </Card>
    {clusters&&<Card style={{marginTop:14}}>
      <h3>Galaxy clusters ({clusters.total}
        {clusters.truncated?', showing first 200':''})</h3>
      <div style={{marginTop:10,maxHeight:320,overflowY:'auto'}}>
        {clusters.clusters.map(c=><div key={c.id} className="small"
            style={{marginBottom:7}}>
          <b>{c.value}</b>{c.tagName&&<span className="mut"> · {c.tagName}</span>}
          {c.description&&<div className="mut">{c.description}</div>}
        </div>)}
      </div>
      <Btn sm ghost onClick={()=>setClusters(null)}>Close</Btn></Card>}
    {form&&<AdminForm form={form} setForm={setForm} busy={busy} act={act}/>}
  </>;
}

function AdminForm({form,setForm,busy,act}){
  const set=(k,v)=>setForm({...form,[k]:v});
  const s=form.section;
  const title=(form.id?'Edit ':'New ')+s.replace(/-/g,' ');
  const save=()=>{
    if(s==='settings')
      return act('Update setting',()=>soc.intelAdminAction(
        'settings',null,null,'PATCH',{name:form.name,value:form.value}));
    const FIELDS={organisations:['name','description','nationality',
        'sector','type','local'],
      users:['email','orgId','roleId','password','disabled'],
      'sharing-groups':['name','description','releasability','active'],
      tags:['name','colour','exportable'],
      'sync-servers':['name','url','organisationId','authkey','push',
        'pull','cachingEnabled']};
    const body={};
    (FIELDS[s]||[]).forEach(k=>{ if(form[k]!==undefined&&form[k]!=='')
      body[k]=['orgId','roleId','organisationId'].includes(k)
        ?Number(form[k]):form[k]; });
    return act(form.id?'Edit':'Create',()=>soc.intelAdminAction(
      s,form.id||null,null,form.id?'PATCH':'POST',body));
  };
  const text=(label,key,type='text',ph='')=>
    <Field label={label}><input className="input" type={type}
      style={{width:'100%'}} value={form[key]??''} placeholder={ph}
      onChange={e=>set(key,e.target.value)}/></Field>;
  return <Modal title={s==='settings'?'Edit server setting':title}
    sub={s==='users'?'Password is write-only and never shown back.'
      :s==='sync-servers'?'Auth key is write-only and never shown back.'
      :s==='settings'?'Secret and config-file-only settings cannot be edited here.'
      :''}
    onClose={()=>setForm(null)}>
    <div style={{display:'grid',gap:13,marginTop:14}}>
      {s==='organisations'&&<>{text('Name','name')}
        {text('Description','description')}{text('Nationality','nationality')}
        {text('Sector','sector')}{text('Type','type')}
        <LTgl on={form.local!==false} label="Local organisation"
          onClick={()=>set('local',form.local===false)}/></>}
      {s==='users'&&<>{text('Email','email','email')}
        {text('Organisation ID','orgId','number')}
        {text('Role ID','roleId','number')}
        {text(form.id?'New password (blank = unchanged)':'Password',
          'password','password')}
        <LTgl on={!!form.disabled} label="Disabled"
          onClick={()=>set('disabled',!form.disabled)}/></>}
      {s==='sharing-groups'&&<>{text('Name','name')}
        {text('Description','description')}
        {text('Releasability','releasability')}
        <LTgl on={form.active!==false} label="Active"
          onClick={()=>set('active',form.active===false)}/></>}
      {s==='tags'&&<>{text('Name','name')}{text('Colour','colour','text','#14b8a6')}
        <LTgl on={form.exportable!==false} label="Exportable"
          onClick={()=>set('exportable',form.exportable===false)}/></>}
      {s==='sync-servers'&&<>{text('Name','name')}{text('URL','url')}
        {text('Organisation ID','organisationId','number')}
        {text(form.id?'Auth key (blank = unchanged)':'Auth key',
          'authkey','password')}
        <div style={{display:'flex',gap:16,flexWrap:'wrap'}}>
          <LTgl on={!!form.push} label="Push"
            onClick={()=>set('push',!form.push)}/>
          <LTgl on={!!form.pull} label="Pull"
            onClick={()=>set('pull',!form.pull)}/>
          <LTgl on={!!form.cachingEnabled} label="Caching"
            onClick={()=>set('cachingEnabled',!form.cachingEnabled)}/>
        </div></>}
      {s==='settings'&&<>{text('Setting','name')}
        {text('Value','value')}</>}
      <div style={{display:'flex',gap:10}}>
        <Btn grad sm disabled={!!busy} onClick={save}>Save</Btn>
        <Btn ghost sm onClick={()=>setForm(null)}>Cancel</Btn>
      </div>
    </div></Modal>;
}

function HealthSection(){
  const [overview,setOverview]=useState(()=>peek('intel:overview'));
  const [overviewErr,setOverviewErr]=useState('');
  const reload=useCallback(async()=>{
    try{ const r=await soc.getIntelOverview();
      setOverview(r); remember('intel:overview',r); setOverviewErr(''); }
    catch(e){ setOverviewErr(e.message); } },[]);
  useEffect(()=>{ reload(); },[reload]);
  const [audit,setAudit]=useState(null);
  const [auditErr,setAuditErr]=useState('');
  useEffect(()=>{ soc.getIntelAudit()
    .then(r=>setAudit(r.audit))
    .catch(e=>{ setAudit([]); setAuditErr(e.message); }); },[]);
  const h=overview?.health;
  const counts=overview?.counts;
  return <>
    <p className="small mut" style={{lineHeight:1.65,margin:'0 0 14px',
      maxWidth:920}}>
      Health shows whether the intelligence platform is connected and how
      fast it responds, which account the dashboard uses to reach it, any
      platform API limitations, and the recent intel management actions
      taken from this dashboard.</p>
    <ErrorCard error={overviewErr} onRetry={reload}/>
    <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',
      marginBottom:14}}>
      {[['Platform',h?.reachable?'Connected':'Unavailable',
          h?.version?'version '+h.version:(h?.error||'')],
        ['API latency',h?.latencyMs!=null?h.latencyMs+' ms':'—',
          'server-side check'],
        ['Feeds',counts?.feeds?counts.feeds.total:'—',
          counts?.feeds?counts.feeds.enabled+' enabled · '
            +counts.feeds.syncScheduled+' auto-sync':''],
        ['Correlations checked',counts?.correlations?.total??'—',
          counts?.correlations?counts.correlations.matched+' matched':'']]
        .map(m=><Card key={m[0]} className="metric">
          <div className="lab">{m[0]}</div><div className="val">{m[1]}</div>
          <div className="foot">{m[2]}</div></Card>)}
    </div>
    <div className="grid" style={{gridTemplateColumns:'1fr 1fr'}}>
      <Card><h3>Connection</h3>
        <div style={{marginTop:10}}>
          {[['Configured',h?.configured?'yes':'no'],
            ['Reachable',h?.reachable?'yes':'no'],
            ['Checked (PKT)',fmtPKT(h?.checkedAt)],
            ['Service account',h?.serviceAccount?.email||'—'],
            ['Organisation',h?.serviceAccount?.org||'—'],
            ['Role',h?.serviceAccount?.role||'—'],
            ['Tags on platform',counts?.tags??'—']]
            .map(r=><div key={r[0]} className="kv">
              <span className="mut">{r[0]}</span><b>{r[1]}</b></div>)}
        </div>
        <Btn sm ghost style={{marginTop:12}} onClick={reload}>
          Re-check connection</Btn>
        <div className="sect">Platform API limitations</div>
        {(h?.limitations||[]).map(l=><p key={l.area} className="small mut"
            style={{lineHeight:1.6,marginBottom:8}}>
          <b style={{color:'inherit'}}>{l.area}:</b> {l.reason}</p>)}
      </Card>
      <Card><h3>Recent intel management actions</h3>
        <div style={{marginTop:10,maxHeight:420,overflowY:'auto'}}>
          {auditErr?<p className="small mut">
              Recent actions could not be loaded: {auditErr}</p>
            :audit===null?<p className="small mut">Loading...</p>
            :!audit.length?<p className="small mut">
              No dashboard intel actions recorded yet.</p>
            :audit.map(a=><div key={a.id} className="small"
                style={{marginBottom:9,lineHeight:1.55}}>
              <b>{a.action}</b> <span className="mut">{a.target}</span>
              <div className="mut">{a.actor} · {fmtPKT(a.at)} · {a.result}</div>
            </div>)}
        </div></Card>
    </div>
  </>;
}
