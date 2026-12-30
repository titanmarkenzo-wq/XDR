import React,{useState,useEffect,useRef} from 'react';
import {Shield,Pill,Icon,Btn} from '../components/ui.jsx';
import globeArt from '../assets/login-globe.webp';
import {useApp} from '../App.jsx';
import * as api from '../api/mock.js';
import * as shell from '../api/area-shell.js';

// Login concept 1 (Midnight Ops): left brand/globe panel, right
// glass sign-in card. Real handlers only — sign-in, forgot
// password (email code / offline recovery code) and
// first-deployment administrator setup, contracts in
// area-shell.js. Deliberately omitted as fake: remember-me (the
// backend session cookie has a fixed lifetime),
// single-sign-on, request-account, and invented stats (signals/day, response
// time, region latencies, version, TLS claim). Status footer is
// probed live (see probeStatus) and never claims "operational"
// without a healthy /api/health response. Demo shortcut preserved:
// Alt+Shift+D is global in App.jsx; 5 quick clicks on either logo
// here toggles demo the same way the rail logo does.

const Ico=({d,size=17})=>(
  <svg viewBox="0 0 24 24" width={size} height={size} fill="none"
    stroke="currentColor" strokeWidth="1.8" strokeLinecap="round"
    strokeLinejoin="round" aria-hidden="true">{d}</svg>);
const MailIco=()=><Ico d={<><rect x="3" y="5" width="18" height="14" rx="2"/>
  <path d="M3.5 6.5L12 13l8.5-6.5"/></>}/>;
const LockIco=()=><Ico d={<><rect x="5" y="11" width="14" height="9" rx="2"/>
  <path d="M8 11V8a4 4 0 0 1 8 0v3"/></>}/>;
const EyeIco=({off})=><Ico d={off
  ?<><path d="M3 3l18 18"/><path d="M10.6 6.1A9.8 9.8 0 0 1 12 6c5.5 0 9.5 6 9.5 6a17.6 17.6 0 0 1-3.3 3.4M6.6 6.9A16.9 16.9 0 0 0 2.5 12S6.5 18 12 18c1.5 0 2.9-.4 4.1-1"/></>
  :<><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/>
    <circle cx="12" cy="12" r="3"/></>}/>;
const BoltIco=()=><Ico size={20} d={<path d="M13 2L4.5 13.5H11L9.5 22 19 10h-6.5z"/>}/>;
const TargetIco=()=><Ico size={20} d={<><circle cx="12" cy="12" r="9"/>
  <circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.2"/></>}/>;
const ArrowIco=()=><Ico size={16} d={<path d="M4 12h15M13.5 6l6 6-6 6"/>}/>;

// Honest capability chips — labels, not invented numbers.
const CHIPS=[
  {icon:<Shield size={20}/>,big:'24/7',small:'Threat monitoring'},
  {icon:<TargetIco/>,big:'AI triage',small:'Verdicts on every alert'},
  {icon:<BoltIco/>,big:'Automated',small:'Playbook-driven response'},
];

export default function Login(){
  const {nav,toast,brand,branding,setBrand,setUser,demo,toggleDemo}=useApp();
  const [mode,setMode]=useState('signin'); // signin|reset|setup|recovery-saved
  const [needsSetup,setNeedsSetup]=useState(null);
  const [email,setEmail]=useState('');
  const [pw,setPw]=useState('');
  const [show,setShow]=useState(false);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [notice,setNotice]=useState('');
  // reset
  const [resetMethod,setResetMethod]=useState('email'); // email|recovery
  const [code,setCode]=useState('');
  const [recoveryCode,setRecoveryCode]=useState('');
  const [newPw,setNewPw]=useState('');
  const [showNew,setShowNew]=useState(false);
  // setup
  const [workspace,setWorkspace]=useState('');
  const [displayName,setDisplayName]=useState('');
  const [confirmPw,setConfirmPw]=useState('');
  const [savedRecovery,setSavedRecovery]=useState('');
  const [createdUser,setCreatedUser]=useState(null);
  // console status: checking|operational|degraded|reachable|unreachable
  const [status,setStatus]=useState({kind:'checking',label:'Checking status…'});
  const [globeOn,setGlobeOn]=useState(false);
  const logoClicks=useRef([]);
  const logoClick=()=>{ const now=Date.now();
    logoClicks.current=[...logoClicks.current.filter(t=>now-t<2000),now];
    if(logoClicks.current.length>=5){logoClicks.current=[];toggleDemo();} };

  useEffect(()=>{ shell.setupStatus()
    .then(r=>{ setNeedsSetup(!!r.needsSetup);
      if(r.needsSetup)setMode('setup'); })
    .catch(()=>setNeedsSetup(false)); },[]);

  // Status probe. /api/health returns {status,services} but may
  // be auth-gated pre-login: a 401/403 still proves the console
  // API is reachable, so say exactly that instead of faking
  // "operational". Only a 200 with a healthy status earns it.
  useEffect(()=>{ let alive=true;
    const ac=new AbortController();
    const timer=setTimeout(()=>ac.abort(),6000);
    fetch('/api/health',{credentials:'include',signal:ac.signal})
      .then(async r=>{ if(!alive)return;
        if(r.ok){ let s=''; try{s=(await r.json())?.status||'';}catch{}
          if(/^(ok|healthy|operational)$/i.test(String(s)))
            setStatus({kind:'operational',label:'Systems Operational'});
          else setStatus({kind:'degraded',
            label:s?`System status: ${s}`:'System status reported'}); }
        else if(r.status===401||r.status===403)
          setStatus({kind:'reachable',label:'Console reachable'});
        else setStatus({kind:'degraded',
          label:`Console responded (${r.status})`}); })
      .catch(()=>{ if(alive)
        setStatus({kind:'unreachable',label:'Console unreachable'}); })
      .finally(()=>clearTimeout(timer));
    return ()=>{alive=false;ac.abort();clearTimeout(timer);}; },[]);

  // Static concept globe artwork (Titan rollback choice, same look as chosen
  // concept) mounts after first paint / idle so the form paints
  // first; static under prefers-reduced-motion.
  useEffect(()=>{ let id,t;
    const start=()=>setGlobeOn(true);
    const raf=requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(window.requestIdleCallback)
        id=requestIdleCallback(start,{timeout:1500});
      else t=setTimeout(start,300); }));
    return ()=>{cancelAnimationFrame(raf);
      if(id&&window.cancelIdleCallback)cancelIdleCallback(id);
      clearTimeout(t);}; },[]);

  const fail=e=>setError(shell.friendlyError(e));
  const clearMsgs=()=>{setError('');setNotice('');};

  const go=async()=>{ clearMsgs();
    if(!email.trim())return setError('Email address required.');
    if(!pw)return setError('Password required.');
    setBusy(true);
    try{ const u=await api.login(email.trim(),pw);
      shell.warmOverview('24h'); setUser(u); setPw('');
      toast('Welcome back, '+(u?.displayName||u?.email||''));
      nav(shell.firstAccessiblePage(u,
        ['overview','alerts','endpoints','compliance','vulns','incidents',
         'network','rules','playbooks','intel','admin','settings']));
    }catch(e){ fail(e); setBusy(false); } };

  const requestReset=async()=>{ clearMsgs();
    if(!email.trim())return setError('Enter your email first.');
    setBusy(true);
    try{ const r=await shell.forgotPassword(email);
      setResetMethod('email'); setMode('reset');
      setNotice(r.message||'If this email is registered, a reset code has been sent.');
    }catch(e){ fail(e); } finally{ setBusy(false); } };

  const submitReset=async()=>{ clearMsgs();
    if(newPw.length<12)return setError('New password must be at least 12 characters.');
    if(resetMethod==='email'&&!code.trim())return setError('Enter the 6-digit code from your email.');
    if(resetMethod==='recovery'&&!recoveryCode.trim())return setError('Enter your offline recovery code.');
    setBusy(true);
    try{ await shell.resetPassword({email,password:newPw,
        code:resetMethod==='email'?code:'',
        recoveryCode:resetMethod==='recovery'?recoveryCode:''});
      setCode(''); setRecoveryCode(''); setNewPw(''); setPw('');
      setMode('signin');
      setNotice('Password reset successful. Please sign in.'
        +(resetMethod==='recovery'
          ?' That recovery code is now used up — generate a new one in Settings after signing in.':''));
    }catch(e){ fail(e); } finally{ setBusy(false); } };

  const submitSetup=async()=>{ clearMsgs();
    if(!workspace.trim())return setError('Workspace name is required.');
    if(!displayName.trim())return setError('Your name is required.');
    if(!email.trim())return setError('Admin email is required.');
    if(pw.length<12)return setError('Password must be at least 12 characters.');
    if(pw!==confirmPw)return setError('Passwords do not match.');
    setBusy(true);
    try{ const r=await shell.setupAdmin({displayName,email,password:pw,
        workspaceName:workspace});
      setPw(''); setConfirmPw('');
      setSavedRecovery(r.recoveryCode); setCreatedUser(r.user);
      setMode('recovery-saved');
    }catch(e){ fail(e); } finally{ setBusy(false); } };

  const finishSetup=()=>{ if(createdUser)setUser(createdUser);
    if(workspace.trim())setBrand(workspace.trim());
    setSavedRecovery(''); nav('overview'); };

  // Brand wordmark: workspace name from branding when wired;
  // the default CyberTitan name gets the two-tone treatment.
  const brandMark=()=>{
    if(/^CyberTitan\b/.test(brand))
      return <>Cyber<span className="lg-brand-accent">Titan</span>
        {brand.replace(/^CyberTitan\s*/,'')
          ?<span className="lg-brand-suffix"> {brand.replace(/^CyberTitan\s*/,'')}</span>
          :null}</>;
    return brand; };
  const logoImg=cls=>branding?.logoDarkUrl
    ?<img src={branding.logoDarkUrl} alt="" className={cls}/>
    :<Shield size={cls==='lg-logo-img'?26:30}/>;

  const pwField=(value,setValue,showV,setShowV,autoComplete,placeholder)=>(
    <div className="input lg-input">
      <span className="lg-input-ico"><LockIco/></span>
      <input className="realinput" style={{flex:1,minWidth:0}}
        type={showV?'text':'password'} autoComplete={autoComplete}
        placeholder={placeholder} value={value}
        onChange={e=>setValue(e.target.value)}/>
      <button type="button" className="lg-eye"
        aria-label={showV?'Hide password':'Show password'}
        onClick={()=>setShowV(s=>!s)}><EyeIco off={showV}/></button></div>);

  const statusView=demo
    ?{kind:'demo',label:'Demo data mode'}
    :status;
  const statusPill=(
    <span className={`lg-status lg-status-${statusView.kind}`} role="status">
      <span className="lg-status-dot"/>{statusView.label}</span>);

  return <div className="lg-root">
    {/* ---------- left: brand + globe ---------- */}
    <section className="lg-left">
      <div className="lg-globe-wrap" aria-hidden="true">
        {globeOn&&<img src={globeArt} alt="" className="lg-globe-img" loading="lazy" fetchPriority="low"/>}
      </div>
      <header className="lg-brandrow">
        <button type="button" className="lg-logo" onClick={logoClick}
          aria-label={brand} title={brand}>{logoImg('lg-logo-img')}</button>
        <div>
          <div className="lg-brand">{brandMark()}</div>
          <div className="lg-brand-sub">Extended Detection &amp; Response</div>
        </div>
      </header>
      <div className="lg-hero">
        <h1 className="lg-headline">See everything.<br/>
          <span className="lg-headline-accent">Respond faster.</span></h1>
        <p className="lg-subtext">Unified visibility across endpoints,
          network, and identity — built for the speed of modern defense.</p>
      </div>
      <div className="lg-chips">
        {CHIPS.map(c=><div key={c.small} className="lg-chip">
          <span className="lg-chip-ico">{c.icon}</span>
          <span><span className="lg-chip-big">{c.big}</span>
            <span className="lg-chip-small">{c.small}</span></span>
        </div>)}
      </div>
      <footer className="lg-leftfoot">
        <div className="lg-ops">Midnight Ops<span className="lg-ops-line"/></div>
        <div className="lg-ops-sub">Global security operations, continuously on watch.</div>
        <div className="lg-copy">© {new Date().getFullYear()} {brand}. All rights reserved.</div>
      </footer>
    </section>

    {/* ---------- right: glass card ---------- */}
    <section className="lg-right">
      <div className="lg-right-top">{statusPill}</div>
      <div className="lg-card">
        {mode==='setup'&&<form onSubmit={e=>{e.preventDefault();submitSetup();}}>
          <div className="lg-card-logo" onClick={logoClick}>{logoImg('lg-card-logo-img')}</div>
          <h1 className="lg-title">Create administrator</h1>
          <div className="lg-subtitle">
            First deployment — name this workspace and create its first secure account.</div>
          <label className="field-label" htmlFor="lg-workspace">Workspace name</label>
          <div className="input lg-input">
            <input id="lg-workspace" className="realinput" style={{flex:1,minWidth:0}}
              maxLength={80} placeholder="Organization or workspace name"
              value={workspace} onChange={e=>setWorkspace(e.target.value)}/></div>
          <label className="field-label" htmlFor="lg-name">Your name</label>
          <div className="input lg-input">
            <input id="lg-name" className="realinput" style={{flex:1,minWidth:0}}
              autoComplete="name" placeholder="Full name" value={displayName}
              onChange={e=>setDisplayName(e.target.value)}/></div>
          <label className="field-label" htmlFor="lg-email">Admin email</label>
          <div className="input lg-input">
            <span className="lg-input-ico"><MailIco/></span>
            <input id="lg-email" className="realinput" style={{flex:1,minWidth:0}}
              type="email" autoComplete="username" placeholder="admin@company.com"
              value={email} onChange={e=>setEmail(e.target.value)}/></div>
          <label className="field-label">Password</label>
          {pwField(pw,setPw,show,setShow,'new-password','At least 12 characters')}
          <label className="field-label">Confirm password</label>
          {pwField(confirmPw,setConfirmPw,show,setShow,'new-password','Repeat password')}
          {error&&<div className="form-error" role="alert"><Icon name="alert" size={15}/>{error}</div>}
          <button type="submit" className="btn grad lg-submit" disabled={busy}>
            {busy?<><span className="spin"/> Creating…</>
              :<>Create administrator <ArrowIco/></>}</button>
          <div className="small mut" style={{marginTop:16,lineHeight:1.6}}>
            Password is stored as a one-way hash. You will get a one-time
            offline recovery code on the next step.</div>
        </form>}

        {mode==='recovery-saved'&&<>
          <div className="lg-card-logo" onClick={logoClick}>{logoImg('lg-card-logo-img')}</div>
          <h1 className="lg-title">Save your recovery code</h1>
          <div className="lg-subtitle" style={{lineHeight:1.6}}>
            Shown only once. It resets your password without email and is
            used up after one use. Keep it in a password manager or offline.</div>
          <div className="recovery-code">{savedRecovery}</div>
          <div style={{display:'flex',gap:10,flexWrap:'wrap'}}>
            <Btn ghost onClick={()=>{navigator.clipboard?.writeText(savedRecovery)
              .then(()=>toast('Recovery code copied'));}}>Copy code</Btn>
            <Btn grad onClick={finishSetup} style={{flex:1,justifyContent:'center'}}>
              I saved it — continue</Btn>
          </div>
        </>}

        {(mode==='signin'||mode==='reset')&&
        <form onSubmit={e=>{e.preventDefault();
            if(mode==='signin')go(); else submitReset();}}>
          <div className="lg-card-logo" onClick={logoClick}>{logoImg('lg-card-logo-img')}</div>
          <h1 className="lg-title">Welcome back</h1>
          <div className="lg-subtitle">
            Sign in to your secure operations console.</div>
          <label className="field-label" htmlFor="lg-email">Work Email</label>
          <div className="input lg-input">
            <span className="lg-input-ico"><MailIco/></span>
            <input id="lg-email" className="realinput" style={{flex:1,minWidth:0}}
              type="email" autoComplete="username" placeholder="you@company.com"
              value={email} onChange={e=>setEmail(e.target.value)}/></div>

          {mode==='signin'&&<>
            <label className="field-label">Password</label>
            {pwField(pw,setPw,show,setShow,'current-password','Enter your password')}
            <div className="lg-row">
              <span className="lg-row-note">Role-based access enforced</span>
              <button type="button" className="lg-link" disabled={busy}
                onClick={requestReset}>Forgot password?</button>
            </div>
            {error&&<div className="form-error" role="alert"><Icon name="alert" size={15}/>{error}</div>}
            {notice&&<div className="form-ok" role="status">{notice}</div>}
            <button type="submit" className="btn grad lg-submit" disabled={busy}>
              {busy?<><span className="spin"/> Signing in…</>
                :<>Sign In <ArrowIco/></>}</button>
            <div style={{textAlign:'center',marginTop:16}}>
              <button type="button" className="lg-link lg-link-mut"
                onClick={()=>{clearMsgs();setResetMethod('recovery');setMode('reset');}}>
                Have an offline recovery code?</button></div>
          </>}

          {mode==='reset'&&<>
            <label className="field-label">
              {resetMethod==='email'?'6-digit code from your email':'Offline recovery code'}</label>
            <div className="input lg-input">
              {resetMethod==='email'
                ?<input className="realinput mono" style={{flex:1,minWidth:0}}
                   inputMode="numeric" autoComplete="one-time-code"
                   placeholder="123456" value={code}
                   onChange={e=>setCode(e.target.value)}/>
                :<input className="realinput mono" style={{flex:1,minWidth:0}}
                   autoComplete="off" placeholder="XXXX-XXXX-XXXX"
                   value={recoveryCode}
                   onChange={e=>setRecoveryCode(e.target.value)}/>}</div>
            <div className="small mut" style={{marginBottom:16,lineHeight:1.55}}>
              {resetMethod==='email'
                ?'The code expires 15 minutes after it was sent.'
                :'The code is used up once the password is reset.'}</div>
            <label className="field-label">New password</label>
            {pwField(newPw,setNewPw,showNew,setShowNew,'new-password',
              'At least 12 characters')}
            {error&&<div className="form-error" role="alert"><Icon name="alert" size={15}/>{error}</div>}
            {notice&&<div className="form-ok" role="status">{notice}</div>}
            <button type="submit" className="btn grad lg-submit" disabled={busy}>
              {busy?<><span className="spin"/> Resetting…</>
                :<>Set new password <ArrowIco/></>}</button>
            <div className="lg-row" style={{marginTop:16}}>
              <button type="button" className="lg-link lg-link-mut"
                onClick={()=>{clearMsgs();
                  setResetMethod(m=>m==='email'?'recovery':'email');
                  setCode('');setRecoveryCode('');}}>
                {resetMethod==='email'
                  ?'Use offline recovery code instead'
                  :'Use email code instead'}</button>
              {resetMethod==='email'&&<button type="button" className="lg-link"
                disabled={busy} onClick={requestReset}>Resend code</button>}
            </div>
            <div style={{textAlign:'center',marginTop:10}}>
              <button type="button" className="lg-link lg-link-mut"
                onClick={()=>{clearMsgs();setMode('signin');
                  setCode('');setRecoveryCode('');setNewPw('');}}>
                Back to sign in</button></div>
          </>}

          <div className="lg-cardfoot">
            {statusPill}
            <span className="lg-cardfoot-sep"/>
            <span>{brand} · Midnight Ops</span>
          </div>
          {needsSetup===false&&<div className="lg-audit">
            <span className="lg-input-ico"><LockIco/></span>
            Protected console — pages and actions follow your role
            permissions, and sign-ins are recorded in the audit log.
            <Pill cls="p-ok">Enforced</Pill></div>}
        </form>}
      </div>
    </section>
  </div>;
}
