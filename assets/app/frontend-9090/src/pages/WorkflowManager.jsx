// Automation Workflows management + visual builder (Centralized AI
// SOC Phase 5). Workflows, builder canvas, executions, Human Approval
// queue and Autopilot policies, all wired to the real backend
// (/api/soc/workflows). Generalized labels only; credentials never
// reach the frontend. Destructive workflows need approval unless an
// Autopilot policy explicitly allows them; dry run is the default.
import React,{useState,useEffect,useCallback,useRef,useMemo} from 'react';
import {Card,Pill,Btn,Tabs,Modal,Toggle,Icon} from '../components/ui.jsx';
import * as soc from '../api/area-soc.js';
import {useApp} from '../App.jsx';

const fmtPKT=t=>{ if(!t)return '—'; const d=new Date(t);
  return isNaN(d)?'—':d.toLocaleString('en-US',{timeZone:'Asia/Karachi',
    month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',
    hour12:false})+' PKT'; };
const uid=()=> (crypto.randomUUID?crypto.randomUUID():
  'id-'+Date.now()+'-'+Math.random().toString(16).slice(2));
const statusPill=s=>{
  const cls={FINISHED:'p-ok',SUCCESS:'p-ok',ABORTED:'p-crit',FAILURE:'p-crit',
    EXECUTING:'p-low',RUNNING:'p-low',pending:'p-med',approved:'p-low',
    executed:'p-ok',rejected:'p-crit',running:'p-ok',stopped:'p-mut'}[s]||'p-mut';
  return <Pill cls={cls}>{s||'unknown'}</Pill>;
};
const CHECKS=['equals','does not equal','contains','does not contain',
  'starts with','ends with','larger than','smaller than','is empty',
  'is not empty'];
const labelSt={fontWeight:600,display:'block',marginBottom:6};
const fieldSt={marginBottom:12,width:'100%'};

export default function WorkflowManager(){
  const {toast,demo,hasPerm}=useApp();
  const canWrite=hasPerm?hasPerm('workflow:write'):true;
  const canExec=hasPerm?hasPerm('workflow:execute'):true;
  const canApprove=hasPerm?hasPerm('workflow:approve'):true;
  const [tab,setTab]=useState('workflows');
  const [workflows,setWorkflows]=useState([]);
  const [limitations,setLimitations]=useState([]);
  const [error,setError]=useState('');
  const [loading,setLoading]=useState(true);
  const [builderId,setBuilderId]=useState(null); // null=list, 'new', or id
  const [execWf,setExecWf]=useState('');
  const alive=useRef(true);
  useEffect(()=>{alive.current=true;return ()=>{alive.current=false;};},[]);

  const load=useCallback(()=>{
    setLoading(true);
    return soc.getWorkflows().then(r=>{
      if(!alive.current)return;
      setWorkflows(r.workflows||[]); setLimitations(r.limitations||[]);
      setError(''); setLoading(false);
    }).catch(e=>{ if(alive.current){setError(e.message);setLoading(false);} });
  },[]);
  useEffect(()=>{load();},[load,demo]);

  const openBuilder=id=>{ setBuilderId(id); setTab('builder'); };

  return <div>
    <Tabs tabs={[
      {key:'workflows',label:'Workflows'},
      {key:'builder',label:'Builder'},
      {key:'executions',label:'Executions'},
      {key:'approvals',label:'Approvals'},
      {key:'policies',label:'Policies'},
    ]} active={tab} onChange={setTab}/>
    {demo&&<Card style={{marginBottom:12}}><span className="small">
      Demo mode: sample automation data, mutations are local-only and
      nothing is executed.</span></Card>}
    {error&&<Card style={{marginBottom:12}}><span className="small"
      style={{color:'var(--sev-critical)'}}>
      Automation engine error: {error}</span></Card>}
    {tab==='workflows'&&<WorkflowsTab workflows={workflows} loading={loading}
      limitations={limitations} reload={load} openBuilder={openBuilder}
      canWrite={canWrite} canExec={canExec} toast={toast} demo={demo}
      showExecutions={id=>{setExecWf(id);setTab('executions');}}/>}
    {tab==='builder'&&<BuilderTab key={builderId||'none'}
      workflowId={builderId} workflows={workflows}
      openBuilder={openBuilder} reload={load} canWrite={canWrite}
      canExec={canExec} toast={toast} demo={demo}/>}
    {tab==='executions'&&<ExecutionsTab workflows={workflows}
      workflowId={execWf} setWorkflowId={setExecWf}
      canExec={canExec} toast={toast}/>}
    {tab==='approvals'&&<ApprovalsTab canApprove={canApprove}
      toast={toast} demo={demo}/>}
    {tab==='policies'&&<PoliciesTab canWrite={canWrite}
      canApprove={canApprove} toast={toast} reload={load}/>}
  </div>;
}

function WorkflowsTab({workflows,loading,limitations,reload,openBuilder,
    canWrite,canExec,toast,demo,showExecutions}){
  const [q,setQ]=useState('');
  const [execFor,setExecFor]=useState(null);
  const [schedFor,setSchedFor]=useState(null);
  const [busy,setBusy]=useState('');
  const fileRef=useRef(null);
  const rows=workflows.filter(w=>!q||
    w.name.toLowerCase().includes(q.toLowerCase()));
  const act=async(key,fn,msg)=>{
    setBusy(key);
    try{ const r=await fn(); if(msg)toast(msg); reload(); return r; }
    catch(e){ toast(e.message); }
    finally{ setBusy(''); }
  };
  const doExport=async w=>{
    try{
      const r=await soc.exportWorkflow(w.id);
      const blob=new Blob([JSON.stringify(r.workflow,null,2)],
        {type:'application/json'});
      const a=document.createElement('a');
      a.href=URL.createObjectURL(blob); a.download=r.filename||'workflow.json';
      a.click(); URL.revokeObjectURL(a.href);
      toast('Workflow exported (credential values redacted)');
    }catch(e){ toast(e.message); }
  };
  const doImport=async file=>{
    try{
      const text=await file.text();
      const parsed=JSON.parse(text);
      const r=await soc.importWorkflow(parsed.workflow||parsed,
        (parsed.workflow||parsed).name);
      toast('Imported workflow '+(r.name||'')); reload();
    }catch(e){ toast('Import failed: '+e.message); }
  };
  return <div>
    <div style={{display:'flex',gap:10,flexWrap:'wrap',marginBottom:12,
      alignItems:'center'}}>
      <input className="input" placeholder="Search workflows" value={q}
        onChange={e=>setQ(e.target.value)} style={{maxWidth:280}}/>
      <span className="small mut">{rows.length} workflows
        {workflows.some(w=>w.production)&&
          ` · ${workflows.filter(w=>w.production).length} production response`}</span>
      <span style={{flex:1}}/>
      {canWrite&&<>
        <Btn sm ghost onClick={()=>fileRef.current?.click()}>Import JSON</Btn>
        <input ref={fileRef} type="file" accept=".json,application/json"
          style={{display:'none'}}
          onChange={e=>{ if(e.target.files[0])doImport(e.target.files[0]);
            e.target.value=''; }}/>
        <Btn sm grad onClick={()=>openBuilder('new')}>New workflow</Btn>
      </>}
      <Btn sm ghost onClick={reload}>Refresh</Btn>
    </div>
    {!canWrite&&<p className="small mut" style={{marginBottom:10}}>
      Read-only role: workflow create/edit needs the workflow write
      permission.</p>}
    <Card style={{padding:0,overflowX:'auto'}}>
      <table className="tbl"><thead><tr>
        <th>Workflow</th><th>Triggers</th><th>Actions</th><th>Policy</th>
        <th>Schedule</th><th>Edited (PKT)</th><th></th>
      </tr></thead><tbody>
        {loading&&<tr><td colSpan={7} className="small mut">
          Loading workflows from the automation engine…</td></tr>}
        {!loading&&rows.length===0&&<tr><td colSpan={7} className="small mut">
          No workflows returned by the automation engine.</td></tr>}
        {rows.map(w=><tr key={w.id}>
          <td><b>{w.name}</b>{w.production&&
            <Pill cls="p-high" style={{marginLeft:8}}>production</Pill>}
            {w.destructiveActions?.length>0&&
              <Pill cls="p-crit" style={{marginLeft:6}}>destructive</Pill>}
            <div className="small mut">{w.description||''}</div>
            {w.destructiveActions?.length>0&&<div className="small mut">
              Approval-gated: {w.destructiveActions.join(', ')}</div>}</td>
          <td>{w.triggers?.length?w.triggers.map(t=>
            <div key={t.id} className="small">{t.label} {statusPill(t.status)}</div>)
            :<span className="small mut">manual / scheduled</span>}</td>
          <td>{w.actionCount}</td>
          <td><div className="small">{w.policy?.mode==='autopilot'
              ?'Autopilot':'Manual approval'}</div>
            <div className="small mut">{w.policy?.enabled===false
              ?'disabled (dashboard)':'enabled'}</div></td>
          <td className="small">{w.schedule?.enabled
            ?`every ${w.schedule.intervalMinutes}m · next ${fmtPKT(w.schedule.nextRunAt)}`
            :'—'}</td>
          <td className="small mut">{fmtPKT(w.editedAt)}</td>
          <td style={{whiteSpace:'nowrap'}}>
            <Btn sm ghost onClick={()=>openBuilder(w.id)}>Builder</Btn>{' '}
            {canExec&&<Btn sm ghost onClick={()=>setExecFor(w)}>Run</Btn>}{' '}
            <Btn sm ghost onClick={()=>showExecutions(w.id)}>History</Btn>{' '}
            {canWrite&&<>
              <Btn sm ghost disabled={busy===w.id+'dup'}
                onClick={()=>act(w.id+'dup',
                  ()=>soc.duplicateWorkflow(w.id),'Workflow duplicated')}>
                Duplicate</Btn>{' '}
              <Btn sm ghost onClick={()=>doExport(w)}>Export</Btn>{' '}
              <Btn sm ghost onClick={()=>setSchedFor(w)}>Schedule</Btn>{' '}
              <Btn sm ghost disabled={busy===w.id+'en'}
                onClick={()=>act(w.id+'en',
                  ()=>soc.setWorkflowEnabled(w.id,w.policy?.enabled===false),
                  w.policy?.enabled===false?'Workflow enabled':'Workflow disabled')}>
                {w.policy?.enabled===false?'Enable':'Disable'}</Btn>{' '}
              {!w.production&&<Btn sm ghost disabled={busy===w.id+'del'}
                onClick={()=>{ if(confirm(`Delete workflow "${w.name}"? `+
                    'The engine removes it asynchronously.'))
                  act(w.id+'del',()=>soc.deleteWorkflow(w.id),
                    'Delete requested'); }}>Delete</Btn>}
            </>}
          </td>
        </tr>)}
      </tbody></table>
    </Card>
    {limitations.length>0&&<Card style={{marginTop:12}}>
      <b className="small">Platform limitations (labelled, never simulated)</b>
      {limitations.map(l=><div key={l.area} className="small mut"
        style={{marginTop:6}}><b>{l.area}:</b> {l.reason}</div>)}
    </Card>}
    {execFor&&<ExecuteModal workflow={execFor}
      onClose={()=>setExecFor(null)} toast={toast}/>}
    {schedFor&&<ScheduleModal workflow={schedFor}
      onClose={()=>setSchedFor(null)} toast={toast} reload={reload}/>}
  </div>;
}

function ExecuteModal({workflow,onClose,toast}){
  const [argument,setArgument]=useState('{}');
  const [dryRun,setDryRun]=useState(true);
  const [confirmRun,setConfirmRun]=useState(false);
  const [result,setResult]=useState(null);
  const [busy,setBusy]=useState(false);
  const submit=async()=>{
    setBusy(true); setResult(null);
    try{
      const r=await soc.executeWorkflow(workflow.id,
        {argument,dryRun,confirm:confirmRun});
      setResult(r);
      toast(r.pendingApproval
        ?'Destructive workflow queued for human approval'
        :r.dryRun?'Dry run complete — nothing executed'
        :'Execution started');
    }catch(e){ setResult({error:e.message,detail:e.data?.detail}); }
    finally{ setBusy(false); }
  };
  return <Modal title={`Run ${workflow.name}`}
    sub="Dry run validates the graph and executes nothing. Real runs of destructive workflows queue for human approval unless Autopilot allows them."
    onClose={onClose}>
    <label className="small mut" style={labelSt}>Execution argument (JSON)</label>
    <textarea className="input" rows={4} style={fieldSt} value={argument}
      onChange={e=>setArgument(e.target.value)}/>
    <label className="small" style={{display:'flex',gap:8,marginBottom:10}}>
      <input type="checkbox" checked={dryRun}
        onChange={e=>setDryRun(e.target.checked)}/>
      Dry run (default, nothing executes)</label>
    {!dryRun&&<label className="small"
      style={{display:'flex',gap:8,marginBottom:10}}>
      <input type="checkbox" checked={confirmRun}
        onChange={e=>setConfirmRun(e.target.checked)}/>
      I confirm this real execution</label>}
    {workflow.destructiveActions?.length>0&&<p className="small"
      style={{color:'var(--sev-critical)'}}>
      Destructive actions: {workflow.destructiveActions.join(', ')}</p>}
    {result&&<pre className="small" style={{whiteSpace:'pre-wrap',
      background:'var(--panel3)',padding:10,borderRadius:8,maxHeight:220,
      overflow:'auto'}}>{JSON.stringify(result,null,2)}</pre>}
    <div style={{display:'flex',gap:10,marginTop:12}}>
      <Btn grad disabled={busy||(!dryRun&&!confirmRun)} onClick={submit}>
        {dryRun?'Dry run':'Execute'}</Btn>
      <Btn ghost onClick={onClose}>Close</Btn>
    </div>
  </Modal>;
}

function ScheduleModal({workflow,onClose,toast,reload}){
  const s=workflow.schedule;
  const [enabled,setEnabled]=useState(Boolean(s?.enabled));
  const [interval,setIntervalMin]=useState(s?.intervalMinutes||60);
  const [argument,setArgument]=useState(s?.argument||'{}');
  const [busy,setBusy]=useState(false);
  const save=async()=>{
    setBusy(true);
    try{
      const r=await soc.saveWorkflowSchedule(workflow.id,
        {enabled,intervalMinutes:Number(interval),argument});
      toast(enabled
        ?(r.masterEnabled===false
          ?'Schedule saved. Enable Scheduled Automation Workflows in Automation settings to activate it.'
          :'Workflow schedule saved and active')
        :'Workflow schedule disabled');
      reload(); onClose();
    }catch(e){ toast(e.message); }
    finally{ setBusy(false); }
  };
  return <Modal title={`Schedule ${workflow.name}`}
    sub="Runs through the centralized scheduler registry under the same approval and Autopilot policy. The master Scheduled Automation Workflows switch must be on in Automation settings."
    onClose={onClose}>
    <label className="small" style={{display:'flex',gap:8,marginBottom:12}}>
      <input type="checkbox" checked={enabled}
        onChange={e=>setEnabled(e.target.checked)}/> Schedule enabled</label>
    <label className="small mut" style={labelSt}>Interval (minutes)</label>
    <input className="input" type="number" min={1} max={43200}
      style={fieldSt} value={interval}
      onChange={e=>setIntervalMin(e.target.value)}/>
    <label className="small mut" style={labelSt}>Execution argument (JSON)</label>
    <textarea className="input" rows={3} style={fieldSt} value={argument}
      onChange={e=>setArgument(e.target.value)}/>
    {s&&<p className="small mut">Last run {fmtPKT(s.lastRunAt)} ·{' '}
      {s.lastStatus||'never'} · next {fmtPKT(s.nextRunAt)}</p>}
    <div style={{display:'flex',gap:10,marginTop:12}}>
      <Btn grad disabled={busy} onClick={save}>Save schedule</Btn>
      <Btn ghost onClick={onClose}>Cancel</Btn>
    </div>
  </Modal>;
}

// ---------- visual builder ----------
const NODE_W=190,NODE_H=64;
function BuilderTab({workflowId,workflows,openBuilder,reload,canWrite,
    canExec,toast,demo}){
  const [name,setName]=useState('');
  const [description,setDescription]=useState('');
  const [graph,setGraph]=useState({nodes:[],edges:[],variables:[]});
  const [catalog,setCatalog]=useState(null);
  const [catQ,setCatQ]=useState('');
  const [selected,setSelected]=useState(null); // node id
  const [selectedEdge,setSelectedEdge]=useState(null);
  const [connectFrom,setConnectFrom]=useState(null);
  const [issues,setIssues]=useState(null);
  const [busy,setBusy]=useState(false);
  const [production,setProduction]=useState(false);
  const [confirmProd,setConfirmProd]=useState(false);
  const drag=useRef(null);
  const isNew=workflowId==='new';

  useEffect(()=>{
    soc.getWorkflowCatalog().then(setCatalog)
      .catch(e=>toast('Catalog: '+e.message));
    if(isNew){
      setName('SOC-TEST-new-workflow'); setDescription('');
      setGraph({nodes:[{id:uid(),kind:'trigger',label:'Webhook',
        triggerType:'WEBHOOK',triggerStatus:'stopped',x:60,y:180,
        params:{},requiredParams:[]}],edges:[],variables:[]});
      setProduction(false);
    }else if(workflowId){
      soc.getWorkflow(workflowId).then(r=>{
        setName(r.workflow.name); setDescription(r.workflow.description||'');
        setGraph(r.graph); setProduction(Boolean(r.workflow.production));
      }).catch(e=>toast(e.message));
    }
  },[workflowId]);

  const nodeById=useMemo(()=>new Map(graph.nodes.map(n=>[n.id,n])),
    [graph.nodes]);
  const selNode=selected?nodeById.get(selected):null;
  const selEdge=selectedEdge
    ?graph.edges.find(e=>e.id===selectedEdge):null;

  const patchNode=(id,patch)=>setGraph(g=>({...g,
    nodes:g.nodes.map(n=>n.id===id?{...n,...patch}:n)}));
  const addAction=(app,act)=>{
    const label=(act.name+'_'+Math.floor(Math.random()*900+100))
      .replace(/[^\w]/g,'_');
    const params={};
    for(const p of act.parameters||[])params[p.name]='';
    const node={id:uid(),kind:'action',label,
      appName:app.appName,appDisplay:app.displayName,
      appVersion:app.appVersion,appId:app.appId,
      actionName:act.name,actionDisplay:act.displayName,
      params,requiredParams:(act.parameters||[])
        .filter(p=>p.required).map(p=>p.name),
      destructive:act.destructive,
      isStart:!graph.nodes.some(n=>n.kind==='action'),
      x:340+graph.nodes.length*30,y:120+graph.nodes.length*40};
    setGraph(g=>({...g,nodes:[...g.nodes,node]}));
    setSelected(node.id);
  };
  const addTrigger=()=>{
    const node={id:uid(),kind:'trigger',label:'Webhook',
      triggerType:'WEBHOOK',triggerStatus:'stopped',
      x:60,y:120+graph.nodes.length*40,params:{},requiredParams:[]};
    setGraph(g=>({...g,nodes:[...g.nodes,node]}));
    setSelected(node.id);
  };
  const clickNode=id=>{
    if(connectFrom&&connectFrom!==id){
      setGraph(g=>({...g,edges:[...g.edges,
        {id:uid(),source:connectFrom,dest:id,label:'',conditions:[]}]}));
      setConnectFrom(null); setSelected(id); return;
    }
    setSelected(id); setSelectedEdge(null);
  };
  const onNodeDown=(e,id)=>{
    const node=nodeById.get(id); if(!node)return;
    drag.current={id,dx:e.clientX-node.x,dy:e.clientY-node.y,moved:false};
  };
  const onCanvasMove=e=>{
    if(!drag.current)return;
    const {id,dx,dy}=drag.current;
    drag.current.moved=true;
    patchNode(id,{x:Math.max(0,e.clientX-dx),y:Math.max(0,e.clientY-dy)});
  };
  const validate=async()=>{
    try{
      const r=await soc.validateWorkflowGraph(graph);
      setIssues(r.issues||[]);
      toast(r.valid?'Graph is valid':'Graph has validation errors');
      return r;
    }catch(e){ toast(e.message); return null; }
  };
  const save=async()=>{
    setBusy(true);
    try{
      const v=await soc.validateWorkflowGraph(graph);
      setIssues(v.issues||[]);
      if(!v.valid){ toast('Fix validation errors before saving'); return; }
      if(isNew){
        const r=await soc.createWorkflow({name,description,graph});
        toast('Workflow created'); reload();
        if(r.id)openBuilder(r.id);
      }else{
        await soc.saveWorkflow(workflowId,
          {name,description,graph,confirmProduction:confirmProd});
        toast('Workflow saved'); reload();
      }
    }catch(e){
      if(e.data?.issues)setIssues(e.data.issues);
      toast(e.message);
    }finally{ setBusy(false); }
  };
  const testRun=async()=>{
    if(isNew){ toast('Save the workflow before a test execution'); return; }
    if(!confirm('Run a real test execution of this workflow?'))return;
    setBusy(true);
    try{
      const r=await soc.testWorkflow(workflowId,
        {run:true,confirm:true,argument:JSON.stringify({soc_test:true})});
      toast(r.pendingApproval
        ?'Test queued for human approval (destructive actions)'
        :'Test execution started: '+(r.executionId||''));
    }catch(e){ toast(e.message); }
    finally{ setBusy(false); }
  };
  // Execution path preview: BFS order from triggers.
  const pathPreview=useMemo(()=>{
    const adj=new Map(graph.nodes.map(n=>[n.id,[]]));
    for(const e of graph.edges)if(adj.has(e.source))adj.get(e.source).push(e.dest);
    const roots=graph.nodes.filter(n=>n.kind==='trigger');
    const seen=new Set(),order=[],queue=roots.map(r=>r.id);
    while(queue.length){
      const id=queue.shift();
      if(seen.has(id))continue; seen.add(id);
      const n=nodeById.get(id); if(n)order.push(n.label);
      for(const d of adj.get(id)||[])queue.push(d);
    }
    return order;
  },[graph,nodeById]);

  if(!workflowId)return <Card>
    <p className="small">Select a workflow to open in the builder, or
      create a new one.</p>
    <div style={{display:'flex',gap:8,flexWrap:'wrap',marginTop:10}}>
      {canWrite&&<Btn sm grad onClick={()=>openBuilder('new')}>
        New workflow</Btn>}
      {workflows.map(w=><Btn key={w.id} sm ghost
        onClick={()=>openBuilder(w.id)}>{w.name}</Btn>)}
    </div></Card>;

  const catalogApps=(catalog?.apps||[]).filter(a=>!catQ||
    a.displayName.toLowerCase().includes(catQ.toLowerCase())||
    a.actions.some(x=>x.displayName.toLowerCase()
      .includes(catQ.toLowerCase())));

  return <div>
    <div style={{display:'flex',gap:10,flexWrap:'wrap',marginBottom:12,
      alignItems:'flex-end'}}>
      <div style={{flex:'1 1 260px'}}>
        <label className="small mut" style={labelSt}>Workflow name</label>
        <input className="input" value={name} disabled={!canWrite}
          onChange={e=>setName(e.target.value)} style={{width:'100%'}}/>
      </div>
      <div style={{flex:'2 1 320px'}}>
        <label className="small mut" style={labelSt}>Description</label>
        <input className="input" value={description} disabled={!canWrite}
          onChange={e=>setDescription(e.target.value)} style={{width:'100%'}}/>
      </div>
      <Btn sm ghost onClick={validate}>Validate</Btn>
      {canExec&&!isNew&&<Btn sm ghost disabled={busy} onClick={testRun}>
        Test execution</Btn>}
      {canWrite&&<Btn sm grad disabled={busy} onClick={save}>
        {isNew?'Create workflow':'Save workflow'}</Btn>}
    </div>
    {production&&<Card style={{marginBottom:12}}>
      <span className="small">Production response workflow. Saving
        changes requires explicit confirmation; the full-auto trigger
        path, dedup cache and allowlist guardrails stay untouched.</span>
      <label className="small" style={{display:'flex',gap:8,marginTop:8}}>
        <input type="checkbox" checked={confirmProd}
          onChange={e=>setConfirmProd(e.target.checked)}/>
        I confirm editing this production workflow</label>
    </Card>}
    {issues&&issues.length>0&&<Card style={{marginBottom:12}}>
      <b className="small">Validation</b>
      {issues.map((i,idx)=><div key={idx} className="small"
        style={{color:i.level==='error'?'var(--sev-critical)':'inherit',
          marginTop:4}}>{i.level}: {i.message}</div>)}
    </Card>}
    {issues&&issues.length===0&&<Card style={{marginBottom:12}}>
      <span className="small">Graph valid. Execution path:{' '}
        {pathPreview.join(' → ')||'—'}</span></Card>}
    <div style={{display:'grid',gridTemplateColumns:'250px 1fr 300px',
      gap:12,alignItems:'start'}}>
      <Card style={{maxHeight:640,overflow:'auto'}}>
        <b className="small">Action catalog</b>
        <div className="small mut" style={{margin:'4px 0 8px'}}>
          {catalog?`${catalog.appCount} apps · ${catalog.actionCount} actions (installed only)`
            :'Loading catalog…'}</div>
        <input className="input" placeholder="Search apps / actions"
          value={catQ} onChange={e=>setCatQ(e.target.value)}
          style={{width:'100%',marginBottom:10}}/>
        {canWrite&&<Btn sm ghost onClick={addTrigger}
          style={{marginBottom:10}}>Add webhook trigger</Btn>}
        {catalogApps.slice(0,60).map(app=><div key={app.appName+app.appVersion}
          style={{marginBottom:10}}>
          <div className="small"><b>{app.displayName}</b>{' '}
            <span className="mut">{app.appVersion}</span></div>
          {app.actions.filter(a=>!catQ||
            a.displayName.toLowerCase().includes(catQ.toLowerCase())||
            app.displayName.toLowerCase().includes(catQ.toLowerCase()))
            .slice(0,40).map(act=><button key={act.name} type="button"
              disabled={!canWrite}
              onClick={()=>addAction(app,act)}
              title={act.description||''}
              style={{display:'block',width:'100%',textAlign:'left',
                background:'transparent',border:'1px solid var(--border)',
                borderRadius:8,padding:'5px 8px',marginTop:4,
                color:'inherit',cursor:canWrite?'pointer':'default',
                fontSize:12}}>
              {act.displayName}
              {act.destructive&&<Pill cls="p-crit"
                style={{marginLeft:6}}>destructive</Pill>}
            </button>)}
        </div>)}
      </Card>
      <Card style={{padding:0,overflow:'auto'}}>
        <div style={{position:'relative',height:640,minWidth:760,
          background:'radial-gradient(circle, var(--border) 1px, transparent 1px)',
          backgroundSize:'24px 24px'}}
          onMouseMove={onCanvasMove}
          onMouseUp={()=>{drag.current=null;}}
          onClick={e=>{ if(e.target===e.currentTarget){
            setSelected(null); setSelectedEdge(null); } }}>
          <svg style={{position:'absolute',inset:0,width:'100%',height:'100%',
            pointerEvents:'none'}}>
            {graph.edges.map(e=>{
              const a=nodeById.get(e.source),b=nodeById.get(e.dest);
              if(!a||!b)return null;
              const x1=a.x+NODE_W,y1=a.y+NODE_H/2,x2=b.x,y2=b.y+NODE_H/2;
              const mx=(x1+x2)/2;
              return <g key={e.id}>
                <path d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                  fill="none" strokeWidth={selectedEdge===e.id?3:2}
                  stroke={e.conditions?.length?'#f59e0b':'#14b8a6'}/>
                <circle cx={x2} cy={y2} r={4} fill="#14b8a6"/>
              </g>;
            })}
          </svg>
          {graph.edges.map(e=>{
            const a=nodeById.get(e.source),b=nodeById.get(e.dest);
            if(!a||!b)return null;
            return <button key={'hit'+e.id} type="button"
              aria-label="Select connection"
              onClick={()=>{setSelectedEdge(e.id);setSelected(null);}}
              style={{position:'absolute',
                left:(a.x+NODE_W+b.x)/2-14,top:(a.y+b.y)/2+NODE_H/2-14,
                width:28,height:28,borderRadius:'50%',
                border:'1px solid var(--border)',
                background:selectedEdge===e.id?'var(--panel3)':'var(--panel)',
                color:'inherit',cursor:'pointer',fontSize:11}}>
              {e.conditions?.length?'if':'→'}</button>;
          })}
          {graph.nodes.map(n=><div key={n.id}
            onMouseDown={e=>onNodeDown(e,n.id)}
            onClick={()=>clickNode(n.id)}
            style={{position:'absolute',left:n.x,top:n.y,width:NODE_W,
              minHeight:NODE_H,borderRadius:12,padding:'8px 10px',
              cursor:'grab',userSelect:'none',
              background:'var(--panel)',
              border:`2px solid ${selected===n.id?'#14b8a6':
                connectFrom===n.id?'#f59e0b':'var(--border)'}`}}>
            <div className="small" style={{fontWeight:700,
              overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}}>
              {n.label}</div>
            <div className="small mut" style={{overflow:'hidden',
              textOverflow:'ellipsis',whiteSpace:'nowrap'}}>
              {n.kind==='trigger'
                ?`${n.triggerType} trigger · ${n.triggerStatus||'stopped'}`
                :`${n.appDisplay||n.appName} · ${n.actionDisplay||n.actionName}`}</div>
            <div style={{display:'flex',gap:4,marginTop:4}}>
              {n.isStart&&<Pill cls="p-low">start</Pill>}
              {n.destructive&&<Pill cls="p-crit">destructive</Pill>}
              {n.kind==='trigger'&&<Pill cls="p-med">trigger</Pill>}
            </div>
          </div>)}
          {graph.nodes.length===0&&<div className="small mut"
            style={{position:'absolute',left:24,top:24}}>
            Add a trigger and actions from the catalog.</div>}
        </div>
        <div className="small mut" style={{padding:'8px 12px'}}>
          Drag nodes to arrange. Select a node, choose Connect, then
          click the target node. Amber connections carry conditions.
          Path preview: {pathPreview.join(' → ')||'—'}
        </div>
      </Card>
      <Card style={{maxHeight:640,overflow:'auto'}}>
        {selNode&&<NodeInspector node={selNode} catalog={catalog}
          canWrite={canWrite} connectFrom={connectFrom}
          setConnectFrom={setConnectFrom}
          patch={patch=>patchNode(selNode.id,patch)}
          makeStart={()=>setGraph(g=>({...g,nodes:g.nodes.map(n=>
            ({...n,isStart:n.id===selNode.id}))}))}
          remove={()=>{ setGraph(g=>({nodes:g.nodes
              .filter(n=>n.id!==selNode.id),
            edges:g.edges.filter(e=>e.source!==selNode.id&&
              e.dest!==selNode.id),variables:g.variables}));
            setSelected(null); }}/>}
        {selEdge&&<EdgeInspector edge={selEdge} nodeById={nodeById}
          canWrite={canWrite}
          patch={patch=>setGraph(g=>({...g,edges:g.edges.map(e=>
            e.id===selEdge.id?{...e,...patch}:e)}))}
          remove={()=>{ setGraph(g=>({...g,
            edges:g.edges.filter(e=>e.id!==selEdge.id)}));
            setSelectedEdge(null); }}/>}
        {!selNode&&!selEdge&&<div>
          <b className="small">Inspector</b>
          <p className="small mut">Select a node or connection to
            configure it.</p>
          <b className="small">Workflow variables</b>
          {(graph.variables||[]).map((v,i)=><div key={i}
            style={{display:'flex',gap:6,marginTop:6}}>
            <input className="input" placeholder="name" value={v.name}
              disabled={!canWrite} style={{flex:1}}
              onChange={e=>setGraph(g=>({...g,variables:g.variables
                .map((x,j)=>j===i?{...x,name:e.target.value}:x)}))}/>
            <input className="input" placeholder="value" value={v.value}
              disabled={!canWrite} style={{flex:1}}
              onChange={e=>setGraph(g=>({...g,variables:g.variables
                .map((x,j)=>j===i?{...x,value:e.target.value}:x)}))}/>
            {canWrite&&<Btn sm ghost onClick={()=>setGraph(g=>({...g,
              variables:g.variables.filter((_,j)=>j!==i)}))}>x</Btn>}
          </div>)}
          {canWrite&&<Btn sm ghost style={{marginTop:8}}
            onClick={()=>setGraph(g=>({...g,
              variables:[...(g.variables||[]),{name:'',value:''}]}))}>
            Add variable</Btn>}
        </div>}
      </Card>
    </div>
  </div>;
}

function NodeInspector({node,catalog,canWrite,patch,makeStart,remove,
    connectFrom,setConnectFrom}){
  const app=(catalog?.apps||[]).find(a=>a.appName===node.appName);
  const act=app?.actions.find(a=>a.name===node.actionName);
  const paramDefs=act?.parameters||
    Object.keys(node.params||{}).map(name=>({name,
      required:(node.requiredParams||[]).includes(name)}));
  return <div>
    <b className="small">{node.kind==='trigger'?'Trigger':'Action'} node</b>
    <label className="small mut" style={{...labelSt,marginTop:10}}>Label</label>
    <input className="input" value={node.label} disabled={!canWrite}
      style={fieldSt} onChange={e=>patch({label:e.target.value})}/>
    {node.kind==='action'&&<>
      <div className="small mut" style={{marginBottom:10}}>
        {node.appDisplay||node.appName} · {node.actionDisplay||node.actionName}
        {node.authenticationId&&<div>Stored credential reference assigned
          in engine.</div>}
      </div>
      {paramDefs.map(p=><div key={p.name}>
        <label className="small mut" style={labelSt}>
          {p.name}{p.required?' *':''}</label>
        {p.description&&<div className="small mut">{p.description}</div>}
        {p.options?.length
          ?<select className="input" style={fieldSt} disabled={!canWrite}
              value={node.params?.[p.name]||''}
              onChange={e=>patch({params:{...node.params,
                [p.name]:e.target.value}})}>
              <option value="">Select…</option>
              {p.options.map(o=><option key={o} value={o}>{o}</option>)}
            </select>
          :<textarea className="input" rows={2} style={fieldSt}
              disabled={!canWrite} value={node.params?.[p.name]||''}
              placeholder={p.example||''}
              onChange={e=>patch({params:{...node.params,
                [p.name]:e.target.value}})}/>}
      </div>)}
      {canWrite&&!node.isStart&&<Btn sm ghost onClick={makeStart}
        style={{marginRight:8}}>Make start node</Btn>}
    </>}
    {node.kind==='trigger'&&<p className="small mut">
      {node.triggerType} trigger · engine status {node.triggerStatus}.
      Engine trigger start/stop is not exposed by the engine API;
      dashboard enable/disable gates manual and scheduled runs.</p>}
    {canWrite&&<div style={{display:'flex',gap:8,marginTop:12,flexWrap:'wrap'}}>
      <Btn sm ghost onClick={()=>setConnectFrom(
        connectFrom===node.id?null:node.id)}>
        {connectFrom===node.id?'Click target node…':'Connect from here'}</Btn>
      <Btn sm ghost onClick={remove}>Delete node</Btn>
    </div>}
  </div>;
}

function EdgeInspector({edge,nodeById,canWrite,patch,remove}){
  const conditions=edge.conditions||[];
  const setCond=(i,p)=>patch({conditions:conditions
    .map((c,j)=>j===i?{...c,...p}:c)});
  return <div>
    <b className="small">Connection</b>
    <p className="small mut">{nodeById.get(edge.source)?.label} →{' '}
      {nodeById.get(edge.dest)?.label}</p>
    <b className="small">Conditions (all must match)</b>
    {conditions.length===0&&<p className="small mut">
      No conditions: this path always runs.</p>}
    {conditions.map((c,i)=><div key={i} style={{marginTop:10}}>
      <input className="input" placeholder="$node_label.field"
        value={c.source} disabled={!canWrite} style={fieldSt}
        onChange={e=>setCond(i,{source:e.target.value})}/>
      <select className="input" value={c.check} disabled={!canWrite}
        style={fieldSt} onChange={e=>setCond(i,{check:e.target.value})}>
        {CHECKS.map(x=><option key={x} value={x}>{x}</option>)}
      </select>
      <input className="input" placeholder="value" value={c.value}
        disabled={!canWrite} style={fieldSt}
        onChange={e=>setCond(i,{value:e.target.value})}/>
      {canWrite&&<Btn sm ghost onClick={()=>patch({conditions:
        conditions.filter((_,j)=>j!==i)})}>Remove condition</Btn>}
    </div>)}
    {canWrite&&<div style={{display:'flex',gap:8,marginTop:12}}>
      <Btn sm ghost onClick={()=>patch({conditions:[...conditions,
        {source:'',check:'equals',value:''}]})}>Add condition</Btn>
      <Btn sm ghost onClick={remove}>Delete connection</Btn>
    </div>}
  </div>;
}

// ---------- executions ----------
function ExecutionsTab({workflows,workflowId,setWorkflowId,canExec,toast}){
  const [executions,setExecutions]=useState([]);
  const [loading,setLoading]=useState(true);
  const [detail,setDetail]=useState(null);
  const load=useCallback(()=>{
    setLoading(true);
    soc.getWorkflowExecutions(workflowId||null,25).then(r=>{
      setExecutions(r.executions||[]); setLoading(false);
    }).catch(e=>{ toast(e.message); setLoading(false); });
  },[workflowId]);
  useEffect(()=>{load();},[load]);
  const openDetail=async e=>{
    try{
      const r=await soc.getWorkflowExecution(e.workflowId,e.executionId);
      setDetail(r.execution);
    }catch(err){ toast(err.message); }
  };
  const retry=async e=>{
    if(!confirm('Retry this execution with its original argument?'))return;
    try{
      const r=await soc.retryWorkflowExecution(e.workflowId,e.executionId);
      toast(r.pendingApproval
        ?'Retry queued for human approval (destructive actions)'
        :'Retry started: '+(r.executionId||''));
      setTimeout(load,3000);
    }catch(err){ toast(err.message); }
  };
  return <div>
    <div style={{display:'flex',gap:10,marginBottom:12,alignItems:'center'}}>
      <select className="input" value={workflowId}
        onChange={e=>setWorkflowId(e.target.value)} style={{maxWidth:340}}>
        <option value="">All workflows (recent)</option>
        {workflows.map(w=><option key={w.id} value={w.id}>{w.name}</option>)}
      </select>
      <Btn sm ghost onClick={load}>Refresh</Btn>
      <span className="small mut">{executions.length} executions</span>
    </div>
    <Card style={{padding:0,overflowX:'auto'}}>
      <table className="tbl"><thead><tr>
        <th>Workflow</th><th>Status</th><th>Started (PKT)</th>
        <th>Completed (PKT)</th><th>Source</th><th>Actions</th><th></th>
      </tr></thead><tbody>
        {loading&&<tr><td colSpan={7} className="small mut">
          Loading execution history…</td></tr>}
        {!loading&&executions.length===0&&<tr><td colSpan={7}
          className="small mut">No executions in the recent window.</td></tr>}
        {executions.map(e=><tr key={e.executionId}>
          <td><b>{e.workflowName||e.workflowId}</b>
            <div className="small mut mono">{e.executionId}</div>
            {e.retryOf&&<div className="small mut">retry of {e.retryOf}</div>}</td>
          <td>{statusPill(e.status)}</td>
          <td className="small">{fmtPKT(e.startedAt)}</td>
          <td className="small">{fmtPKT(e.completedAt)}</td>
          <td className="small">{e.source}{e.actor?` · ${e.actor}`:''}</td>
          <td>{e.resultCount}</td>
          <td style={{whiteSpace:'nowrap'}}>
            <Btn sm ghost onClick={()=>openDetail(e)}>Results / debug</Btn>{' '}
            {canExec&&<Btn sm ghost onClick={()=>retry(e)}>Retry</Btn>}
          </td>
        </tr>)}
      </tbody></table>
    </Card>
    {detail&&<Modal title={`${detail.workflowName} execution`}
      sub={`${detail.executionId} · started ${fmtPKT(detail.startedAt)}`}
      onClose={()=>setDetail(null)}>
      <div style={{display:'flex',gap:8,alignItems:'center',marginBottom:10}}>
        {statusPill(detail.status)}
        <span className="small mut">source {detail.source}
          {detail.actor?` · ${detail.actor}`:''}</span>
        {canExec&&<Btn sm ghost onClick={()=>retry(detail)}>
          Retry execution</Btn>}
      </div>
      {detail.debug?.failedActions?.length>0&&<Card
        style={{marginBottom:10}}>
        <b className="small">Debug: failed actions</b>
        {detail.debug.failedActions.map((f,i)=><div key={i}
          className="small" style={{marginTop:6}}>
          <b>{f.label}</b> {statusPill(f.status)}
          <pre style={{whiteSpace:'pre-wrap',marginTop:4}}>{f.error}</pre>
        </div>)}
      </Card>}
      <b className="small">Per-action results</b>
      {(detail.results||[]).map((r,i)=><div key={i}
        style={{borderTop:'1px solid var(--border)',padding:'8px 0'}}>
        <div className="small"><b>{r.label}</b>{' '}
          <span className="mut">{r.appDisplay} · {r.actionDisplay}</span>{' '}
          {statusPill(r.status)}
          <span className="mut"> · {fmtPKT(r.startedAt)}</span></div>
        <pre className="small" style={{whiteSpace:'pre-wrap',
          maxHeight:160,overflow:'auto',marginTop:4}}>{r.result}</pre>
      </div>)}
      {detail.argument&&<><b className="small">Execution argument</b>
        <pre className="small" style={{whiteSpace:'pre-wrap',
          maxHeight:140,overflow:'auto'}}>{detail.argument}</pre></>}
    </Modal>}
  </div>;
}

// ---------- approvals ----------
function ApprovalsTab({canApprove,toast,demo}){
  const [approvals,setApprovals]=useState([]);
  const [filter,setFilter]=useState('pending');
  const [loading,setLoading]=useState(true);
  const [reasons,setReasons]=useState({});
  const load=useCallback(()=>{
    setLoading(true);
    soc.getWorkflowApprovals(filter==='all'?null:filter).then(r=>{
      setApprovals(r.approvals||[]); setLoading(false);
    }).catch(e=>{ toast(e.message); setLoading(false); });
  },[filter]);
  useEffect(()=>{load();},[load,demo]);
  const decide=async(a,decision)=>{
    const reason=reasons[a.id]||'';
    if(decision==='reject'&&!reason.trim()){
      toast('A rejection reason is required'); return;
    }
    if(decision==='approve'&&
      !confirm(`Approve and execute "${a.workflowName}" now?`))return;
    try{
      const r=await soc.decideWorkflowApproval(a.id,decision,reason);
      toast(decision==='approve'
        ?'Approved and executed: '+(r.executionId||r.approval?.executionId||'')
        :'Rejected — action will not execute');
      load();
    }catch(e){ toast(e.message); }
  };
  return <div>
    <div style={{display:'flex',gap:8,marginBottom:12,alignItems:'center'}}>
      {['pending','executed','rejected','all'].map(f=>
        <Btn key={f} sm ghost={filter!==f} grad={filter===f}
          onClick={()=>setFilter(f)}>{f}</Btn>)}
      <Btn sm ghost onClick={load}>Refresh</Btn>
      {!canApprove&&<span className="small mut">
        Approving needs the workflow approve permission.</span>}
    </div>
    {loading&&<Card><span className="small mut">Loading approval queue…</span></Card>}
    {!loading&&approvals.length===0&&<Card><span className="small mut">
      No {filter==='all'?'':filter+' '}approval requests.</span></Card>}
    {approvals.map(a=><Card key={a.id} style={{marginBottom:10}}>
      <div style={{display:'flex',gap:8,alignItems:'center',flexWrap:'wrap'}}>
        <b>{a.workflowName}</b>{statusPill(a.status)}
        <Pill cls="p-mut">{a.source}</Pill>
        <span className="small mut">requested by {a.requestedBy} ·{' '}
          {fmtPKT(a.createdAt)}</span>
      </div>
      <div className="small" style={{marginTop:6}}>{a.reason}</div>
      {a.destructiveActions?.length>0&&<div className="small"
        style={{color:'var(--sev-critical)',marginTop:4}}>
        Destructive: {a.destructiveActions.join(', ')}</div>}
      {a.argument&&<pre className="small" style={{whiteSpace:'pre-wrap',
        maxHeight:120,overflow:'auto',marginTop:6}}>{a.argument}</pre>}
      {a.status!=='pending'&&<div className="small mut" style={{marginTop:6}}>
        Decided by {a.decidedBy} · {fmtPKT(a.decidedAt)}
        {a.decisionReason?` · ${a.decisionReason}`:''}
        {a.executionId?` · execution ${a.executionId}`:''}</div>}
      {a.status==='pending'&&canApprove&&<div
        style={{display:'flex',gap:8,marginTop:10,flexWrap:'wrap'}}>
        <input className="input" placeholder="Decision reason"
          value={reasons[a.id]||''} style={{flex:'1 1 240px'}}
          onChange={e=>setReasons({...reasons,[a.id]:e.target.value})}/>
        <Btn sm grad onClick={()=>decide(a,'approve')}>
          Approve and execute</Btn>
        <Btn sm ghost onClick={()=>decide(a,'reject')}>Reject</Btn>
      </div>}
    </Card>)}
  </div>;
}

// ---------- policies ----------
function PoliciesTab({canWrite,canApprove,toast,reload}){
  const [policies,setPolicies]=useState([]);
  const [drafts,setDrafts]=useState({});
  const [loading,setLoading]=useState(true);
  const load=useCallback(()=>{
    setLoading(true);
    soc.getWorkflowPolicies().then(r=>{
      setPolicies(r.policies||[]); setLoading(false);
    }).catch(e=>{ toast(e.message); setLoading(false); });
  },[]);
  useEffect(()=>{load();},[load]);
  const draft=p=>drafts[p.workflowId]||p;
  const setDraft=(p,patch)=>setDrafts(d=>({...d,
    [p.workflowId]:{...draft(p),...patch}}));
  const save=async p=>{
    const d=draft(p);
    try{
      await soc.saveWorkflowPolicy(p.workflowId,
        {enabled:d.enabled,mode:d.mode,
         allowDestructive:d.allowDestructive});
      toast('Policy saved for '+p.workflowName); load(); reload();
    }catch(e){ toast(e.message); }
  };
  return <div>
    <Card style={{marginBottom:12}}><span className="small">
      Autopilot is opt-in per workflow. Destructive actions stay
      blocked pending human approval unless Autopilot with destructive
      allowance is explicitly enabled (approve permission required).
      Allowlist and dedup guardrails inside workflows are preserved.
      Production webhook automation is unaffected by these policies.
    </span></Card>
    {loading&&<Card><span className="small mut">Loading policies…</span></Card>}
    <Card style={{padding:0,overflowX:'auto'}}>
      <table className="tbl"><thead><tr>
        <th>Workflow</th><th>Enabled</th><th>Mode</th>
        <th>Allow destructive</th><th>Schedule</th><th></th>
      </tr></thead><tbody>
        {policies.map(p=>{ const d=draft(p); return <tr key={p.workflowId}>
          <td><b>{p.workflowName}</b>
            {p.production&&<Pill cls="p-high"
              style={{marginLeft:8}}>production</Pill>}
            {p.destructiveActions?.length>0&&<div className="small mut">
              Destructive: {p.destructiveActions.join(', ')}</div>}</td>
          <td><Toggle on={d.enabled!==false} label="Enabled"
            onClick={()=>canWrite&&setDraft(p,{enabled:d.enabled===false})}/></td>
          <td><select className="input" value={d.mode||'manual'}
              disabled={!canWrite}
              onChange={e=>setDraft(p,{mode:e.target.value})}>
              <option value="manual">Manual approval</option>
              <option value="autopilot">Autopilot</option>
            </select></td>
          <td><Toggle on={Boolean(d.allowDestructive)}
            label="Allow destructive"
            onClick={()=>canWrite&&setDraft(p,
              {allowDestructive:!d.allowDestructive})}/>
            {d.mode==='autopilot'&&d.allowDestructive&&!canApprove&&
              <div className="small mut">needs approve permission</div>}</td>
          <td className="small">{p.schedule?.enabled
            ?`every ${p.schedule.intervalMinutes}m`:'—'}</td>
          <td>{canWrite&&<Btn sm grad onClick={()=>save(p)}>Save</Btn>}</td>
        </tr>; })}
      </tbody></table>
    </Card>
  </div>;
}
