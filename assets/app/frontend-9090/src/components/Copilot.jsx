// AI Support copilot panel. Server history + clear, analyst status
// banner, console context injection (page / selected alert), file
// attachments (text files inline as context, binary named only —
// same contract as the old console), tool activity, and a seeded
// question from the bottom-bar search (+AI passes the typed query).
// In demo mode replies are the labelled sample and nothing is sent.
import React,{useState,useRef,useEffect,useCallback} from 'react';
import {SparkIcon,Chip,Icon} from './ui.jsx';
import * as api from '../api/mock.js';
import * as shell from '../api/area-shell.js';
import {useApp} from '../App.jsx';

const MAX_ATTACHMENTS=5;
const MAX_FILE_SIZE=10*1024*1024;
const ALLOWED_EXT=/\.(csv|docx|json|md|pdf|png|jpe?g|txt|webp)$/i;
const IMAGE_EXT=/\.(png|jpe?g|webp)$/i;
const TOOL_LABELS={search_alerts:'Checking alerts',
  alert_verdict:'Checking the AI verdict',list_cases:'Checking cases',
  threat_lookup:'Checking threat intelligence',
  network_sessions:'Checking network sessions',
  anomalies:'Checking AI anomalies'};

export function CopilotPanel({onClose,seed,onSeedConsumed,context}){
  const {user,demo}=useApp();
  const [msgs,setMsgs]=useState([]); // {role:'user'|'assistant'|'system',content}
  const [val,setVal]=useState('');
  const [sending,setSending]=useState(false);
  const [activity,setActivity]=useState('');
  const [status,setStatus]=useState({state:'loading'});
  const [attachments,setAttachments]=useState([]);
  const [notice,setNotice]=useState('');
  const logRef=useRef(null);
  const objectUrls=useRef(new Set());
  const seededRef=useRef(null);
  const queuedRef=useRef(null); // question waiting for connection
  const msgsRef=useRef([]);
  msgsRef.current=msgs;

  useEffect(()=>{ if(logRef.current)
    logRef.current.scrollTop=logRef.current.scrollHeight; },[msgs,activity]);

  useEffect(()=>{ let live=true;
    if(demo){ setStatus({state:'demo'}); return; }
    shell.copilotStatus()
      .then(r=>{ if(live)setStatus({state:'ready',result:r}); })
      .catch(e=>{ if(live)setStatus({state:'error',
        message:shell.friendlyError(e)}); });
    shell.copilotHistory()
      .then(h=>{ if(live&&h.length)setMsgs(prev=>{
        const hist=h.map(m=>({role:m.role,content:m.content}));
        const extra=prev.filter(m=>!hist.some(x=>
          x.role===m.role&&x.content===m.content));
        return [...hist,...extra]; }); })
      .catch(()=>{});
    return ()=>{live=false;};
  },[demo]);

  useEffect(()=>()=>{ objectUrls.current.forEach(u=>URL.revokeObjectURL(u)); },[]);

  const connected=demo||(status.state==='ready'
    &&status.result.status==='connected');

  const performSend=useCallback(async outgoing=>{
    setSending(true); setActivity('');
    let acc='';
    const patchAssistant=next=>setMsgs(m=>{
      const copy=[...m]; copy[copy.length-1]={role:'assistant',content:next};
      return copy;});
    try{
      if(demo){
        await api.copilotChat(outgoing,delta=>{acc+=delta;patchAssistant(acc);});
      }else{
        await shell.copilotChat(outgoing,context||{},ev=>{
          if(ev.type==='delta'&&ev.text){acc+=ev.text;patchAssistant(acc);}
          else if(ev.type==='tool'&&ev.name)
            setActivity((TOOL_LABELS[ev.name]||'Checking console data')+'…');
          else if(ev.type==='error'&&ev.message)
            setMsgs(m=>[...m.filter(x=>x.content!==''),
              {role:'system',content:ev.message}]);
        });
      }
      if(!acc)setMsgs(m=>m.filter(x=>x.content!==''));
    }catch(e){
      setMsgs(m=>[...m.filter(x=>x.content!==''),
        {role:'system',content:'Copilot request failed: '+shell.friendlyError(e)}]);
    }finally{ setSending(false); setActivity(''); }
  },[demo,context]);

  const send=useCallback(async text=>{
    const trimmed=(text||'').trim();
    if((!trimmed&&!attachments.length)||sending)return;
    let content=trimmed;
    for(const att of attachments){
      const isText=att.file.type.startsWith('text/')
        ||/\.(md|csv|json|txt)$/i.test(att.file.name);
      if(isText){
        try{ const body=await att.file.text();
          content+=`\n\n--- Attached file: ${att.file.name} ---\n${body.slice(0,20000)}`;
        }catch{ content+=`\n\n[Attachment: ${att.file.name} — could not be read]`; }
      }else{
        content+=`\n\n[Attachment: ${att.file.name} — binary file, content not sent]`;
      }
    }
    const outgoing=[...msgsRef.current.filter(m=>m.role!=='system'),
      {role:'user',content}].slice(-20);
    setVal(''); setAttachments([]);
    if(!connected){
      // Never silently drop the question: show it in the
      // transcript immediately and queue it. It sends as soon as
      // the model reports connected; if the model is offline the
      // queue resolves into an honest error bubble below.
      queuedRef.current={content};
      setMsgs(outgoing);
      setNotice(status.state==='loading'
        ?'Connecting to the AI model — your question is queued and will send automatically.'
        :'AI model is not connected — your question is shown above but was not sent.');
      return;
    }
    setNotice('');
    setMsgs([...outgoing,{role:'assistant',content:''}]);
    performSend(outgoing);
  },[attachments,sending,connected,status.state,performSend]);
  const sendRef=useRef(send); sendRef.current=send;

  // Queued question: send the moment the model connects.
  useEffect(()=>{
    if(!connected||sending||!queuedRef.current)return;
    queuedRef.current=null;
    setNotice('');
    const outgoing=msgsRef.current.filter(m=>m.role!=='system').slice(-20);
    setMsgs([...outgoing,{role:'assistant',content:''}]);
    performSend(outgoing);
  },[connected,sending,performSend]);
  // Queued question + model offline/error: honest error bubble,
  // question stays visible in the transcript.
  useEffect(()=>{
    if(!queuedRef.current||status.state==='loading'||connected)return;
    queuedRef.current=null;
    const model=status.result?.model;
    setMsgs(m=>[...m,{role:'system',content:
      'The AI model'+(model?' ('+model+')':'')+' is offline, so this question could not be sent. '
      +(status.result?.message||status.message||'Check the model connection and ask again.')}]);
    setNotice('');
  },[status,connected]);

  // Seeded question from the bottom bar: consume once, immediately
  // (queue handles loading/offline), ignore stale seeds. Reopening
  // the drawer must never resend it.
  useEffect(()=>{ if(!seed?.q||seededRef.current===seed.ts)return;
    seededRef.current=seed.ts;
    if(Date.now()-seed.ts<10000)sendRef.current(seed.q);
    if(onSeedConsumed)onSeedConsumed();
  },[seed,onSeedConsumed]);

  const clearHistory=async()=>{
    if(!demo){ try{ await shell.copilotClearHistory(); }catch{} }
    setMsgs([]); setNotice('Conversation history cleared.');
  };

  const selectFiles=e=>{
    const files=Array.from(e.currentTarget.files||[]);
    e.currentTarget.value='';
    setNotice('');
    const next=[]; const errors=[];
    for(const file of files){
      if(attachments.length+next.length>=MAX_ATTACHMENTS){
        errors.push(`You can attach up to ${MAX_ATTACHMENTS} files.`); break; }
      if(!ALLOWED_EXT.test(file.name)){
        errors.push(`${file.name}: choose a PDF, DOCX, TXT, MD, CSV, JSON, PNG, JPG or WebP file.`);
        continue; }
      if(file.size>MAX_FILE_SIZE){
        errors.push(`${file.name}: files must be 10 MB or smaller.`); continue; }
      const previewUrl=IMAGE_EXT.test(file.name)?URL.createObjectURL(file):null;
      if(previewUrl)objectUrls.current.add(previewUrl);
      next.push({id:Math.random().toString(36).slice(2),file,previewUrl});
    }
    if(next.length)setAttachments(a=>[...a,...next]);
    if(errors.length)setNotice(errors.join(' '));
  };
  const removeAttachment=att=>{
    if(att.previewUrl){URL.revokeObjectURL(att.previewUrl);
      objectUrls.current.delete(att.previewUrl);}
    setAttachments(a=>a.filter(x=>x.id!==att.id));
  };

  const statusDot=status.state==='demo'?'var(--amber)'
    :connected?'var(--green)':'var(--red)';
  const statusTitle=status.state==='loading'?'Checking assistant availability'
    :status.state==='demo'?'Demo mode — sample replies'
    :status.state==='error'?'Status check failed'
    :status.result.status==='connected'
      ?`Connected · ${status.result.model||'model'}`
      :status.result.status==='offline'?'Model offline':'Assistant not connected';
  const statusBody=status.state==='loading'?'Connecting to the application server…'
    :status.state==='demo'?'Nothing is sent to a model in demo mode.'
    :status.state==='error'?status.message
    :status.result.message;

  return <>
    <div className="copilot-backdrop" aria-hidden="true" onClick={onClose}/>
    <aside id="gdrawer" className="show" role="dialog" aria-modal="true" aria-label="AI Support">
    <div style={{display:'flex',alignItems:'center',gap:11,padding:'16px 18px',borderBottom:'1px solid var(--border)',
      background:'linear-gradient(92deg,rgba(20,184,166,.14),rgba(168,85,247,.14))'}}>
      <span style={{width:36,height:36,borderRadius:10,background:'var(--grad)',display:'flex',
        alignItems:'center',justifyContent:'center',color:'#fff'}}><SparkIcon/></span>
      <div><b>AI Support</b><div className="small mut">AI Analyst · grounded in your telemetry</div></div>
      <button type="button" className="copilot-close"
        aria-label="Close AI Support" title="Close (Esc)" onClick={onClose}>
        <Icon name="x" size={19}/></button></div>
    <div className="copilot-status" aria-live="polite">
      <span className="dot" style={{background:statusDot}}/>
      <div><b>{statusTitle}</b>
        {statusBody&&<div className="mut">{statusBody}</div>}
        {context?.page&&<div className="mut">Context: {context.page}
          {context.alertId?' · selected alert attached':''}</div>}
      </div>
    </div>
    <div ref={logRef} style={{flex:1,overflowY:'auto',padding:18,display:'flex',flexDirection:'column',gap:14}}>
      {!msgs.length&&<div className="msg bot">
        {user?.displayName?`Hello ${user.displayName.split(' ')[0]}. `:''}
        Ask about alerts, cases, endpoints or blocked indicators.
        Answers cite live console data; the copilot suggests actions,
        it never executes them.</div>}
      {msgs.map((m,i)=>m.content===''&&sending&&i===msgs.length-1
        ?<div key={i} className="msg bot typing"><span/><span/><span/></div>
        :<div key={i} className={`msg ${m.role==='user'?'me':'bot'}`}
           style={{whiteSpace:'pre-wrap',wordBreak:'break-word'}}>{m.content}</div>)}
      {activity&&<div className="small mut">{activity}</div>}
      {!msgs.length&&<div style={{display:'flex',gap:8,flexWrap:'wrap'}}>
        {['Brute force ka summary do','Kitne IOCs blocked hain?','Needs Review me kia hai?','Compliance status?']
          .map(c=><Chip key={c} onClick={()=>send(c)}>{c}</Chip>)}
      </div>}
    </div>
    <div style={{padding:'14px 16px',borderTop:'1px solid var(--border)'}}>
      {!!attachments.length&&<div className="attach-row">
        {attachments.map(att=><span key={att.id} className="attach-chip">
          {att.previewUrl
            ?<img src={att.previewUrl} alt=""/>
            :<Icon name="paperclip" size={14}/>}
          <span style={{overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}}>
            {att.file.name} · {(att.file.size/(1024*1024)).toFixed(2)} MB</span>
          <button type="button" aria-label={`Remove ${att.file.name}`}
            onClick={()=>removeAttachment(att)}><Icon name="x" size={13}/></button>
        </span>)}
      </div>}
      <div style={{display:'flex',gap:9}}>
        <label className="icon-btn" title="Attach files (up to 5, 10 MB each)">
          <Icon name="paperclip" size={17}/>
          <input type="file" multiple className="sr-only"
            accept=".txt,.md,.csv,.json,.pdf,.docx,.png,.jpg,.jpeg,.webp"
            onChange={selectFiles}/>
        </label>
        <input className="realinput" style={{flex:1,minWidth:0,background:'var(--panel2)',border:'1px solid var(--border2)',
          borderRadius:9,padding:'10px 13px'}} placeholder="Ask anything about your alerts, hosts, cases..."
          value={val} onChange={e=>setVal(e.target.value)}
          onKeyDown={e=>{if(e.key==='Enter')send(val);}} autoFocus/>
        <button className="btn grad sm" disabled={sending||(!val.trim()&&!attachments.length)}
          onClick={()=>send(val)}>Send <Icon name="send" size={14}/></button></div>
      {notice&&<div className="small" role="status"
        style={{color:'var(--amber)',marginTop:9,lineHeight:1.5}}>{notice}</div>}
      <div className="small" style={{color:'var(--muted2)',textAlign:'center',marginTop:10,lineHeight:1.55}}>
        {demo?'Demo mode: sample reply, no live query.'
          :connected?'Text file contents are attached as context; other files are named only. History is stored on the server under your account.'
          :'Nothing is sent until a model is connected.'}
        {!!msgs.length&&<> <button type="button" className="chip-clear"
          onClick={clearHistory}>Clear history</button></>}
      </div>
    </div></aside></>;
}
