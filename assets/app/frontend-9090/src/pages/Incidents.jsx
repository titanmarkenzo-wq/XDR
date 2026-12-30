import React,{useState,useEffect,useMemo,useCallback} from 'react';
import {debounce} from '../api/cache.js';
import {peek,remember} from '../api/cache.js';
import {Card,Chip,Pill,Sev,Btn,PageHead,Tabs} from '../components/ui.jsx';
import {useApp} from '../App.jsx';
import * as api from '../api/mock.js';
import * as area from '../api/area-alerts-cases.js';

const STEPS=['Open','Investigating','Resolved','Closed'];
const IOC_TYPES=['ip','domain','url','md5','sha1','sha256','email',
  'account','filename','process','other'];
const IOC_TLPS=['white','green','amber','red'];

// Demo rows come from the labelled sample layer; adapt them to the
// same shape as live cases without inventing live-looking fields.
const mapDemoCase=c=>({id:String(c.id),title:c.title,classification:null,
  sev:c.sev,priority:c.sev,status:c.status,assignee:c.assignee,
  createdAt:null,createdLabel:c.created,updatedAt:null,
  notes:c.sub||'',desc:c.desc||'',alertIds:[],local:false,demo:true});
const demoDetail=c=>({source:'demo',description:c?.desc||'',socId:'',client:'',
  openDate:null,closeDate:null,notes:[],iocs:[],assets:[],
  timeline:[{id:'demo',title:'Case created (demo sample)',date:null,
    category:'',content:'',source:''}]});
const fmtDate=v=>area.fmtPKT(v)||(v?String(v):null);

export default function Incidents(){
  const {toast,caseSeed,clearCaseSeed,demo,user:ctxUser}=useApp();
  const [cases,setCases]=useState(()=>peek('page:cases')||[]);
  const [listError,setListError]=useState('');
  const [loading,setLoading]=useState(()=>!peek('page:cases'));
  const [tab,setTab]=useState('list');
  const [status,setStatus]=useState('All');
  const [prio,setPrio]=useState('All');
  const [sort,setSort]=useState('Recent');
  const [q,setQ]=useState(''); const [dq,setDq]=useState('');
  const deb=useMemo(()=>debounce(setDq,250),[]);
  const [sel,setSel]=useState(null);
  const [dtab,setDtab]=useState('Overview');
  const [note,setNote]=useState('');
  const [details,setDetails]=useState({}); // id -> {loading,error,data}
  const [meUser,setMeUser]=useState(null);
  const [users,setUsers]=useState([]);
  const [usersError,setUsersError]=useState('');
  const [catalog,setCatalog]=useState(null);
  const [owner,setOwner]=useState('');
  const [busy,setBusy]=useState('');
  const [form,setForm]=useState({title:'',summary:'',sev:'Medium',
    severityId:'',classification:'Unclassified',classificationId:'',
    assignee:'',desc:''});
  const [iocForm,setIocForm]=useState({value:'',type:'domain',tlp:'amber',description:''});
  const [assetForm,setAssetForm]=useState({name:'',ip:'',domain:'',description:''});

  const user=meUser||ctxUser;
  const canWrite=demo||area.hasPerm(user,'case:write');
  const canAssign=!demo&&area.hasPerm(user,'case:assign');

  const loadCases=useCallback(async()=>{
    if(!peek('page:cases'))setLoading(true);
    try{
      if(demo){
        const r=await api.getCases({size:200});
        const mapped=r.rows.map(mapDemoCase); setCases(mapped); remember('page:cases',mapped); setListError('');
      }else{
        const r=await area.listCases();
        setCases(r.rows); remember('page:cases',r.rows);
        setListError(r.error?`Case list warning: ${r.error}`:'');
      }
    }catch(e){ if(!peek('page:cases'))setCases([]); setListError(e.message); }
    finally{setLoading(false);}
  },[demo]);
  useEffect(()=>{loadCases();},[loadCases]);
  useEffect(()=>{ if(!caseSeed)return;
    if(Date.now()-(caseSeed.ts||0)<10000){
      setSel(String(caseSeed.id)); setTab('list'); }
    clearCaseSeed(); // consume-once: revisit must not reselect
  },[caseSeed,clearCaseSeed]);
  useEffect(()=>{ if(demo)return; let live=true;
    area.getMe().then(u=>{if(live)setMeUser(u);}).catch(()=>{});
    area.getAssignableUsers().then(r=>{if(live){
      setUsers(r.users);setUsersError(r.error);}});
    area.getCaseCatalog().then(r=>{if(live)setCatalog(r);});
    return ()=>{live=false;}; },[demo]);

  const mineCount=cases.filter(x=>x.status!=='Closed'&&area.isMine(x.assignee,user)).length;
  let rows=cases.filter(c=>(tab!=='mine'||
      (c.status!=='Closed'&&area.isMine(c.assignee,user)))
    &&(status==='All'||c.status===status||(status==='Open'&&c.status!=='Closed'))
    &&(prio==='All'||c.sev===prio)
    &&(!dq||(c.title+' '+(c.classification||'')+' '+c.id+' '+
      area.assigneeLabel(c.assignee,users)).toLowerCase().includes(dq.toLowerCase())));
  if(sort==='Priority'){const w={Critical:0,High:1,Medium:2,Low:3};
    rows=[...rows].sort((a,b)=>w[a.sev]-w[b.sev]);}
  if(sort==='A-Z')rows=[...rows].sort((a,b)=>a.title.localeCompare(b.title));
  if(sort==='Recent')rows=[...rows].sort((a,b)=>
    (Date.parse(b.updatedAt||b.createdAt||'')||0)-
    (Date.parse(a.updatedAt||a.createdAt||'')||0));
  const c=cases.find(x=>x.id===sel)||rows[0];
  const detail=c?details[c.id]:null;
  const d=detail?.data||null;
  const stepIdx=c?Math.max(0,STEPS.indexOf(c.status)):0;

  const loadDetail=useCallback(async(cs,force=false)=>{
    if(!cs)return;
    if(demo){
      setDetails(prev=>prev[cs.id]&&!force?prev
        :{...prev,[cs.id]:{loading:false,error:'',data:demoDetail(cs)}});
      return;
    }
    setDetails(prev=>({...prev,[cs.id]:
      {loading:true,error:'',data:prev[cs.id]?.data||null}}));
    try{
      const data=await area.getCaseDetail(cs.id);
      setDetails(prev=>({...prev,[cs.id]:{loading:false,error:'',data}}));
    }catch(e){
      setDetails(prev=>({...prev,[cs.id]:
        {loading:false,error:e.message,data:prev[cs.id]?.data||null}}));
    }
  },[demo]);
  useEffect(()=>{ if(c&&!details[c.id])loadDetail(c); },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [c&&c.id,demo]);
  useEffect(()=>{ if(c)setOwner(
    c.assignee&&c.assignee!=='Unassigned'?String(c.assignee):''); },
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [c&&c.id,users.length]);

  const patchCase=(id,patch)=>setCases(list=>
    list.map(x=>x.id===id?{...x,...patch}:x));

  const setStatusOf=async(cs,st)=>{
    if(cs.status===st||busy)return;
    if(demo){patchCase(cs.id,{status:st});
      toast(`Demo mode: Case #${cs.id} status shown as ${st} (sample only)`);return;}
    setBusy('status');
    try{
      await area.updateCase(cs.id,{status:st});
      patchCase(cs.id,{status:st,updatedAt:new Date().toISOString()});
      toast(`Case #${cs.id} moved to ${st}`);
      loadDetail({...cs,status:st},true);
    }catch(e){toast('Status update failed: '+e.message,'err');}
    finally{setBusy('');}
  };
  const assignOwner=async()=>{
    if(!c||busy)return;
    if(d?.source==='iris'&&!owner){
      toast('The backend cannot clear the owner of a Case Management case','err');
      return;}
    setBusy('assign');
    try{
      await area.updateCase(c.id,{assignee:owner});
      patchCase(c.id,{assignee:owner||'Unassigned',
        updatedAt:new Date().toISOString()});
      toast(owner?`Case #${c.id} assigned to ${area.assigneeLabel(owner,users)}`
        :`Case #${c.id} ownership cleared`);
    }catch(e){toast('Assignment failed: '+e.message,'err');}
    finally{setBusy('');}
  };
  const addNote=async()=>{
    if(!note.trim()||!c||busy)return;
    const text=note.trim();
    if(demo){
      setDetails(prev=>{const cur=prev[c.id]?.data||demoDetail(c);
        return {...prev,[c.id]:{loading:false,error:'',data:{...cur,
          notes:[...cur.notes,{id:'demo-'+Date.now(),title:'Analyst note',
            content:text,createdAt:new Date().toISOString(),
            author:'Demo analyst (sample)'}]}}};});
      setNote(''); toast('Demo note added (sample only)'); return;
    }
    setBusy('note');
    try{
      await area.addCaseNote(c.id,'Analyst note',text);
      setNote(''); toast(`Note added to Case #${c.id}`);
      await loadDetail(c,true);
    }catch(e){toast('Note failed: '+e.message,'err');}
    finally{setBusy('');}
  };
  const addIOC=async()=>{
    if(!c||busy)return;
    if(!iocForm.value.trim()){toast('IOC value required','err');return;}
    setBusy('ioc');
    try{
      await area.addCaseIOC(c.id,{value:iocForm.value.trim(),
        type:iocForm.type,tlp:iocForm.tlp,
        description:iocForm.description.trim()});
      setIocForm({value:'',type:'domain',tlp:'amber',description:''});
      toast(`IOC added to Case #${c.id}`);
      await loadDetail(c,true);
    }catch(e){toast('IOC add failed: '+e.message,'err');}
    finally{setBusy('');}
  };
  const addAsset=async()=>{
    if(!c||busy)return;
    if(!assetForm.name.trim()){toast('Asset name required','err');return;}
    setBusy('asset');
    try{
      await area.addCaseAsset(c.id,{name:assetForm.name.trim(),
        ip:assetForm.ip.trim(),domain:assetForm.domain.trim(),
        description:assetForm.description.trim()});
      setAssetForm({name:'',ip:'',domain:'',description:''});
      toast(`Asset added to Case #${c.id}`);
      await loadDetail(c,true);
    }catch(e){toast('Asset add failed: '+e.message,'err');}
    finally{setBusy('');}
  };
  const create=async()=>{
    if(!form.title.trim()){toast('Case title required','err');return;}
    if(busy)return;
    setBusy('create');
    try{
      if(demo){
        const nc=await api.createCase({title:form.title,sub:form.summary,
          sev:form.sev,desc:[form.summary,form.desc].filter(Boolean).join('\n\n')});
        const mapped=mapDemoCase(nc);
        setCases(list=>[mapped,...list]); setSel(mapped.id); setTab('list');
        toast('Demo case created (sample only)');
      }else{
        const r=await area.createCase({title:form.title,summary:form.summary,
          description:form.desc,severity:form.sev,
          severityId:form.severityId||undefined,
          classification:form.classification,
          classificationId:form.classificationId||undefined,
          assignee:form.assignee||undefined});
        await loadCases();
        if(r.item?.id)setSel(r.item.id);
        setTab('list');
        toast(r.item?.id?`Case #${r.item.id} created in Case Management`
          :'Case created in Case Management');
        if(r.warning)toast(`Saved locally only: ${r.warning}`,'err');
      }
      setForm({title:'',summary:'',sev:'Medium',severityId:'',
        classification:'Unclassified',classificationId:'',assignee:'',desc:''});
    }catch(e){toast('Create failed: '+e.message,'err');}
    finally{setBusy('');}
  };

  const openDate=c?(fmtDate(d?.openDate)||fmtDate(c.createdAt)||c.createdLabel||null):null;
  const closeDate=c?(fmtDate(d?.closeDate)||null):null;
  const classification=c?(c.classification||
    (demo?'Not provided in demo sample':'Unavailable in case list record')):null;
  const description=c?(d?.description||c.desc||c.notes||''):'' ;
  const localOnly=d?.source==='local'||c?.local;

  return <div className="split-fixed" style={{gridTemplateColumns:'minmax(0,1fr) 440px'}}>
    <div className="split-main" style={{minWidth:0}}>
      <PageHead title="Case Management"
        sub={`${demo?'Demo cases (sample data)':'Live cases'} - click a row for full detail, ${cases.length} cases total`}/>
      <Tabs active={tab} onChange={setTab} tabs={[
        {key:'list',label:`Cases List (${cases.length})`},
        {key:'create',label:'Create Case'},
        {key:'mine',label:`My Active Cases (${mineCount})`}]}/>
      {listError&&<Card style={{marginBottom:13,
        borderColor:'rgba(251,191,36,.55)'}}>
        <span className="small" style={{lineHeight:1.6}}>{listError}</span></Card>}
      {tab==='create'
       ?<Card style={{padding:20}}>
          <h3 style={{marginBottom:14}}>Create a new case</h3>
          {!canWrite&&<p className="small mut" style={{lineHeight:1.6,marginBottom:12}}>
            Your role does not include the case write permission.</p>}
          <label className="small mut" style={{fontWeight:600}}>Title</label>
          <input className="input" style={{margin:'7px 0 14px'}}
            placeholder="e.g. Suspicious outbound traffic from db-primary"
            value={form.title} onChange={e=>setForm({...form,title:e.target.value})}/>
          <label className="small mut" style={{fontWeight:600}}>Summary</label>
          <input className="input" style={{margin:'7px 0 14px'}}
            placeholder="One-line summary (saved into the case notes)"
            value={form.summary} onChange={e=>setForm({...form,summary:e.target.value})}/>
          <label className="small mut" style={{fontWeight:600}}>Severity</label>
          {catalog?.severities?.length
            ?<select className="input realinput" style={{margin:'7px 0 14px',width:'100%'}}
                value={form.severityId}
                onChange={e=>{const opt=catalog.severities
                    .find(s=>String(s.id)===e.target.value);
                  setForm({...form,severityId:e.target.value,
                    sev:opt?opt.label:'Medium'});}}>
                <option value="">Select severity</option>
                {catalog.severities.map(s=>
                  <option key={s.id} value={s.id}>{s.label}</option>)}
              </select>
            :<div style={{display:'flex',gap:8,margin:'8px 0 14px'}}>
              {['Critical','High','Medium','Low'].map(s=>
                <Chip key={s} on={form.sev===s}
                  onClick={()=>setForm({...form,sev:s,severityId:''})}>{s}</Chip>)}
            </div>}
          <label className="small mut" style={{fontWeight:600}}>Classification</label>
          <select className="input realinput" style={{margin:'7px 0 14px',width:'100%'}}
            value={form.classificationId}
            onChange={e=>{const opt=(catalog?.classifications||[])
                .find(x=>String(x.id)===e.target.value);
              setForm({...form,classificationId:e.target.value,
                classification:opt?opt.label:'Unclassified'});}}>
            <option value="">Unclassified</option>
            {(catalog?.classifications||[]).map(x=>
              <option key={x.id} value={x.id}>{x.label}</option>)}
          </select>
          {catalog?.error&&<p className="small mut" style={{lineHeight:1.6,marginBottom:12}}>
            Classification catalog unavailable: {catalog.error}</p>}
          <label className="small mut" style={{fontWeight:600}}>Assignee</label>
          <select className="input realinput" style={{margin:'7px 0 14px',width:'100%'}}
            value={form.assignee} disabled={!demo&&!canAssign}
            onChange={e=>setForm({...form,assignee:e.target.value})}>
            <option value="">Unassigned</option>
            {users.map(u=><option key={u.id} value={u.id}>
              {u.displayName} - {u.role}</option>)}
          </select>
          {!demo&&!canAssign&&<p className="small mut" style={{lineHeight:1.6,marginBottom:12}}>
            Assigning on create requires the case assign permission.</p>}
          {usersError&&<p className="small mut" style={{lineHeight:1.6,marginBottom:12}}>
            {usersError}</p>}
          <label className="small mut" style={{fontWeight:600}}>Description</label>
          <textarea className="input" rows="4" style={{margin:'7px 0 18px'}}
            placeholder="What happened, evidence, affected hosts..."
            value={form.desc} onChange={e=>setForm({...form,desc:e.target.value})}/>
          <div style={{display:'flex',gap:10}}>
            <Btn grad disabled={!canWrite||busy==='create'} onClick={create}>
              {busy==='create'?'Creating...':'Create case'}</Btn>
            <Btn ghost onClick={()=>setTab('list')}>Cancel</Btn></div>
        </Card>
       :<>
        <div style={{display:'flex',gap:8,alignItems:'center',marginBottom:13,flexWrap:'wrap',rowGap:8}}>
          <span className="input" style={{width:210}}>
            <input className="realinput" style={{flex:1,minWidth:0}}
              placeholder="Search cases..."
              value={q} onChange={e=>{setQ(e.target.value);deb(e.target.value);}}/></span>
          <span className="small mut" style={{fontWeight:700,letterSpacing:'.06em'}}>STATUS:</span>
          {['All','Open','Closed'].map(s=><Chip key={s} on={status===s} onClick={()=>setStatus(s)}>{s}</Chip>)}
          <span className="small mut" style={{fontWeight:700,letterSpacing:'.06em'}}>PRIORITY:</span>
          {['All','Critical','High','Medium','Low'].map(s=>
            <Chip key={s} on={prio===s} onClick={()=>setPrio(s)}>{s}</Chip>)}
          <span className="small mut" style={{fontWeight:700,letterSpacing:'.06em'}}>SORT:</span>
          {['Recent','Priority','A-Z'].map(s=><Chip key={s} on={sort===s} onClick={()=>setSort(s)}>{s}</Chip>)}
          <Btn sm ghost onClick={loadCases}>Refresh</Btn>
          <span className="small mut" style={{marginLeft:'auto'}}>{rows.length} results</span>
        </div>
        {tab==='mine'&&<p className="small mut" style={{lineHeight:1.6,marginBottom:12}}>
          Assigned to {user?.displayName||user?.email||'the signed-in user'}
          {' '}(matched by user id, email or display name from the signed-in account).</p>}
        <Card style={{padding:'4px 6px'}}>
          <table><thead><tr><th style={{width:52}}>Case</th><th>Title</th>
            <th style={{width:118}}>Classification</th><th style={{width:92}}>Severity</th>
            <th style={{width:110}}>Assignee</th><th style={{width:86}}>Status</th></tr></thead>
          <tbody>{rows.length?rows.map(r=>
            <tr key={r.id} className={`rowh${c&&r.id===c.id?' sel':''}`} style={{cursor:'pointer'}}
                onClick={()=>{setSel(r.id);setDtab('Overview');}}>
              <td className="mono">{r.id}</td>
              <td><div style={{fontWeight:600}}>{r.title}</div>
                {(r.notes||'').trim()&&<div className="small mut"
                  style={{marginTop:2,overflow:'hidden',textOverflow:'ellipsis',
                    whiteSpace:'nowrap',maxWidth:420}}>
                  {r.notes.trim().split('\n')[0]}</div>}</td>
              <td className="mut">{r.classification||
                (demo?'Not in demo sample':'Unavailable')}</td>
              <td><Sev s={r.sev}/></td>
              <td>{area.assigneeLabel(r.assignee,users)}</td><td>{r.status}</td></tr>)
            :<tr><td colSpan="6" className="mut" style={{textAlign:'center',padding:24}}>
                {loading?'Loading cases...'
                  :tab==='mine'?'No active cases are assigned to the signed-in user.'
                  :'No cases match these filters.'}
              </td></tr>}
          </tbody></table>
        </Card></>}
    </div>
    {c&&<aside className="drawer">
      <div style={{display:'flex',gap:10,alignItems:'center'}}><Sev s={c.sev}/>
        <span className="mut small">Case #{c.id}</span>
        <span style={{marginLeft:'auto'}}><Pill cls="p-mut">{c.status}</Pill></span></div>
      <h2 style={{fontSize:17.5,lineHeight:1.42,marginTop:13}}>{c.title}</h2>
      <div className="small mut" style={{marginTop:7,lineHeight:1.6}}>
        Created: {openDate?`${openDate} PKT`:'Unavailable in case record'}
        {' | '}Assignee: {area.assigneeLabel(c.assignee,users)}</div>
      {detail?.loading&&<p className="small mut" style={{marginTop:10}}>
        Loading case detail...</p>}
      {detail?.error&&<div style={{marginTop:10}}>
        <p className="small" style={{color:'var(--red)',lineHeight:1.6}}>
          Case detail unavailable: {detail.error}</p>
        <Btn sm ghost style={{marginTop:8}} onClick={()=>loadDetail(c,true)}>
          Retry detail</Btn></div>}
      <Tabs active={dtab} onChange={setDtab} tabs={[
        {key:'Overview',label:'Overview'},
        {key:'Notes',label:`Notes (${d?d.notes.length:'-'})`},
        {key:'IOCs',label:`IOCs (${d?d.iocs.length:'-'})`},
        {key:'Assets',label:`Assets (${d?d.assets.length:'-'})`},
        {key:'Timeline',label:`Timeline (${d?d.timeline.length:'-'})`}]}/>
      {dtab==='Overview'&&<>
        <div className="grid" style={{gridTemplateColumns:'1fr 1fr',gap:'2px 26px'}}>
          <div className="kv"><span className="k">Assignee</span>
            <span>{area.assigneeLabel(c.assignee,users)}</span></div>
          <div className="kv"><span className="k">Status</span><span>{c.status}</span></div>
          <div className="kv"><span className="k">Classification</span>
            <span>{classification}</span></div>
          <div className="kv"><span className="k">Severity</span><span>{c.sev}</span></div>
          <div className="kv"><span className="k">Open date</span>
            <span>{openDate||'Unavailable'}</span></div>
          <div className="kv"><span className="k">Close date</span>
            <span className={closeDate?'':'mut'}>
              {closeDate||(detail?.loading?'Loading...'
                :c.status==='Closed'?'Unavailable in case detail':'-')}</span></div>
          {d?.socId&&<div className="kv"><span className="k">SOC ID</span>
            <span>{d.socId}</span></div>}
          {d?.client&&<div className="kv"><span className="k">Client</span>
            <span>{d.client}</span></div>}
        </div>
        <div className="sect">Ownership</div>
        {demo
          ?<p className="small mut" style={{lineHeight:1.6}}>
            Demo mode: assignment is disabled for sample data.</p>
          :<>
          <div style={{display:'flex',gap:9}}>
            <select className="input realinput" style={{flex:1}} value={owner}
              disabled={!canAssign}
              onChange={e=>setOwner(e.target.value)}>
              <option value="" disabled={d?.source==='iris'}>
                {d?.source==='iris'?'Unassigned (cannot clear)':'Unassigned'}</option>
              {c.assignee&&c.assignee!=='Unassigned'&&
                !users.some(u=>u.id===String(c.assignee))&&
                <option value={String(c.assignee)}>
                  {area.assigneeLabel(c.assignee,users)} (current)</option>}
              {users.map(u=><option key={u.id} value={u.id}>
                {u.displayName} - {u.role}</option>)}
            </select>
            <Btn sm disabled={!canAssign||busy==='assign'} onClick={assignOwner}>
              {busy==='assign'?'Assigning...':'Assign owner'}</Btn></div>
          {usersError&&<p className="small mut" style={{lineHeight:1.6,marginTop:8}}>
            {usersError}</p>}
          {!canAssign&&<p className="small mut" style={{lineHeight:1.6,marginTop:8}}>
            Assigning requires the case assign permission.</p>}
          {d?.source==='iris'&&<p className="small mut" style={{lineHeight:1.6,marginTop:8}}>
            The backend cannot clear the owner of a Case Management case;
            reassign to another user instead.</p>}
          </>}
        <div className="sect">Workflow</div>
        <div style={{display:'flex',gap:5}}>
          {STEPS.map((s,i)=><span key={s}
            onClick={()=>canWrite&&setStatusOf(c,s)}
            style={{flex:1,textAlign:'center',padding:'9px 2px 9px 14px',fontSize:12,fontWeight:600,
              cursor:canWrite?'pointer':'default',
              clipPath:'polygon(0 0,calc(100% - 12px) 0,100% 50%,calc(100% - 12px) 100%,0 100%,12px 50%)',
              ...(i<=stepIdx?{background:'linear-gradient(90deg,#0f766e,#155e75)',color:'#fff'}
                            :{background:'#16233e',color:'var(--muted)'})}}>{s}</span>)}
        </div>
        {!demo&&!canWrite&&<p className="small mut" style={{lineHeight:1.6,marginTop:8}}>
          Status changes require the case write permission.</p>}
        <div className="sect">Description</div>
        <p className="small" style={{lineHeight:1.65,color:'#c4d0e4',
          whiteSpace:'pre-wrap'}}>
          {description||'No description in the case record.'}</p>
        <div className="small mut" style={{marginTop:10,lineHeight:1.6}}>
          Source: {demo?'Demo sample data'
            :d?.source==='local'?'Local case record (Case Management sync unavailable at creation)'
            :d?.source==='iris'?'Case Management'
            :'Case list record'}
          {c.alertIds?.length?` | Linked alerts: ${c.alertIds.join(', ')}`:''}
        </div>
      </>}
      {dtab==='Notes'&&<div>
        {!d&&!detail?.error&&<p className="small mut">Loading notes...</p>}
        {d&&(d.notes.length?d.notes.map((n,i)=>
          <div key={n.id||i} className="card" style={{padding:'12px 14px',marginBottom:10}}>
            {n.title&&<div className="small" style={{fontWeight:650,marginBottom:4}}>
              {n.title}</div>}
            <div className="small" style={{lineHeight:1.6,whiteSpace:'pre-wrap'}}>
              {n.content}</div>
            <div className="small mut" style={{marginTop:6}}>
              {n.author||'Author unavailable'}
              {' | '}{fmtDate(n.createdAt)?`${fmtDate(n.createdAt)} PKT`
                :'Time unavailable'}
              {n.group?` | ${n.group}`:''}</div></div>)
         :<p className="small mut" style={{lineHeight:1.6}}>
            No notes yet. Add the first analyst note below.</p>)}
        <textarea className="input" rows="3" placeholder="Add an analyst note..."
          value={note} onChange={e=>setNote(e.target.value)} style={{marginTop:6}}/>
        <Btn grad sm style={{marginTop:10}} disabled={!canWrite||busy==='note'}
          onClick={addNote}>{busy==='note'?'Adding...':'Add Note'}</Btn>
        {!demo&&!canWrite&&<p className="small mut" style={{lineHeight:1.6,marginTop:8}}>
          Adding notes requires the case write permission.</p>}</div>}
      {dtab==='IOCs'&&<div>
        {!d&&!detail?.error&&<p className="small mut">Loading IOCs...</p>}
        {d&&<table><tbody>{d.iocs.length?d.iocs.map((x,i)=>
          <tr key={x.id||i}><td>
            <div className="mono" style={{wordBreak:'break-all'}}>{x.value}</div>
            {x.description&&<div className="small mut" style={{marginTop:2}}>
              {x.description}</div>}</td>
            <td style={{textAlign:'right',whiteSpace:'nowrap'}}>
              <Pill cls="p-med">{x.type||'Indicator'}</Pill>
              {x.tlp&&<div className="small mut" style={{marginTop:4}}>
                TLP {x.tlp}</div>}</td></tr>)
          :<tr><td className="mut">No IOCs linked.</td></tr>}</tbody></table>}
        <div className="sect">Add IOC</div>
        {demo
          ?<p className="small mut" style={{lineHeight:1.6}}>
            Demo mode: IOC adds are disabled for sample data.</p>
          :localOnly
          ?<p className="small mut" style={{lineHeight:1.6}}>
            IOCs are only supported on Case Management backed cases. This is
            a local case record, so the backend rejects IOC adds for it.</p>
          :<>
          <input className="input" placeholder="IOC value (IP, domain, hash...)"
            value={iocForm.value} style={{marginBottom:9}}
            onChange={e=>setIocForm({...iocForm,value:e.target.value})}/>
          <div style={{display:'flex',gap:9,marginBottom:9}}>
            <select className="input realinput" style={{flex:1}} value={iocForm.type}
              onChange={e=>setIocForm({...iocForm,type:e.target.value})}>
              {IOC_TYPES.map(t=><option key={t} value={t}>{t}</option>)}
            </select>
            <select className="input realinput" style={{flex:1}} value={iocForm.tlp}
              onChange={e=>setIocForm({...iocForm,tlp:e.target.value})}>
              {IOC_TLPS.map(t=><option key={t} value={t}>TLP {t}</option>)}
            </select>
          </div>
          <input className="input" placeholder="Description (optional)"
            value={iocForm.description} style={{marginBottom:10}}
            onChange={e=>setIocForm({...iocForm,description:e.target.value})}/>
          <Btn grad sm disabled={!canWrite||busy==='ioc'} onClick={addIOC}>
            {busy==='ioc'?'Adding...':'Add IOC'}</Btn>
          </>}
      </div>}
      {dtab==='Assets'&&<div>
        {!d&&!detail?.error&&<p className="small mut">Loading assets...</p>}
        {d&&<table><tbody>{d.assets.length?d.assets.map((x,i)=>
          <tr key={x.id||i}><td>
            <div style={{fontWeight:600}}>{x.name}</div>
            <div className="small mut" style={{marginTop:2}}>
              {[x.type,x.ip,x.domain].filter(Boolean).join(' | ')||
                'No type, IP or domain in asset record'}</div></td>
            <td style={{textAlign:'right'}}>
              <Pill cls={x.compromised?'p-crit'
                :x.status?'p-ok':'p-mut'}>
                {x.status||'Status unavailable'}</Pill></td></tr>)
          :<tr><td className="mut">No assets linked.</td></tr>}</tbody></table>}
        <div className="sect">Add asset</div>
        {demo
          ?<p className="small mut" style={{lineHeight:1.6}}>
            Demo mode: asset adds are disabled for sample data.</p>
          :localOnly
          ?<p className="small mut" style={{lineHeight:1.6}}>
            Assets are only supported on Case Management backed cases. This
            is a local case record, so the backend rejects asset adds for it.</p>
          :<>
          <input className="input" placeholder="Asset name"
            value={assetForm.name} style={{marginBottom:9}}
            onChange={e=>setAssetForm({...assetForm,name:e.target.value})}/>
          <div style={{display:'flex',gap:9,marginBottom:9}}>
            <input className="input" placeholder="IP (optional)" style={{flex:1}}
              value={assetForm.ip}
              onChange={e=>setAssetForm({...assetForm,ip:e.target.value})}/>
            <input className="input" placeholder="Domain (optional)" style={{flex:1}}
              value={assetForm.domain}
              onChange={e=>setAssetForm({...assetForm,domain:e.target.value})}/>
          </div>
          <input className="input" placeholder="Description (optional)"
            value={assetForm.description} style={{marginBottom:10}}
            onChange={e=>setAssetForm({...assetForm,description:e.target.value})}/>
          <Btn grad sm disabled={!canWrite||busy==='asset'} onClick={addAsset}>
            {busy==='asset'?'Adding...':'Add asset'}</Btn>
          </>}
      </div>}
      {dtab==='Timeline'&&<div>
        {!d&&!detail?.error&&<p className="small mut">Loading timeline...</p>}
        {d&&(d.timeline.length?d.timeline.map((t,i)=>
          <div key={t.id||i} style={{display:'flex',gap:12,padding:'9px 0',
            borderBottom:'1px solid rgba(30,42,68,.6)'}}>
            <span style={{width:8,height:8,borderRadius:'50%',flex:'0 0 auto',
              background:'var(--teal)',marginTop:5}}/>
            <span className="small" style={{lineHeight:1.55}}>
              <b>{t.title||'Timeline event'}</b>
              {t.content?` - ${t.content}`:''}
              <span className="mut" style={{display:'block'}}>
                {[fmtDate(t.date)?`${fmtDate(t.date)} PKT`:null,t.category,t.source]
                  .filter(Boolean).join(' | ')||'Time unavailable'}</span>
            </span></div>)
          :<p className="small mut" style={{lineHeight:1.6}}>
            No timeline events in the case detail record.</p>)}
      </div>}
      <div style={{display:'flex',gap:10,marginTop:20}}>
        <Btn sm disabled={!canWrite||c.status==='Closed'||busy==='status'}
          onClick={()=>setStatusOf(c,'Closed')}>Close Case</Btn>
        <Btn sm onClick={()=>setDtab('Notes')}>Add Note</Btn></div>
    </aside>}
  </div>;
}
