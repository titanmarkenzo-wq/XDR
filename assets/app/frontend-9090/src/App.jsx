// CyberTitan XDR — Midnight Ops redesign.
// App shell (v3 layout, Titan 2026-12-27): left rail, top bar,
// single +AI entry in search, routing, toasts, themes.
// RBAC nav/route gating, branding fetch, global range and copilot
// context/question seeding wired in the parity wave (Area D).
import React,{Component,createContext,useContext,useState,useEffect,useCallback,useRef,Suspense,lazy} from 'react';
import {Icon,Shield,Globe,RangeTools} from './components/ui.jsx';
import {CopilotPanel} from './components/Copilot.jsx';
import {applyTheme,savedTheme} from './theme/themes.js';
import * as api from './api/mock.js';
import * as shell from './api/area-shell.js';
import {remember,peek} from './api/cache.js';
import Login from './pages/Login.jsx';
// Route chunk resilience (2026-12-22): a failed dynamic import must
// never leave an infinite skeleton. Retry twice, then one guarded
// full reload (stale tab after a deploy picks up the new index);
// the sessionStorage timestamp prevents a reload loop.
const isChunkError=e=>/ChunkLoadError|dynamically imported module|Failed to fetch|Importing a module script failed|error loading dynamically/i
  .test(String(e?.message||e||''));
async function loadWithRetry(loader){
  let lastErr;
  for(let attempt=0;attempt<3;attempt++){
    try{ return await loader(); }
    catch(e){ lastErr=e;
      if(attempt<2)await new Promise(r=>setTimeout(r,attempt?1200:400)); } }
  if(isChunkError(lastErr)){
    try{ const last=Number(sessionStorage.getItem('ct-chunk-reload')||0);
      if(Date.now()-last>60000){
        sessionStorage.setItem('ct-chunk-reload',String(Date.now()));
        location.reload();
        return new Promise(()=>{}); } }catch{ /* storage unavailable */ } }
  throw lastErr; }
const lazyPage=loader=>lazy(()=>loadWithRetry(loader));
const Overview=lazyPage(()=>import('./pages/Overview.jsx'));
const Alerts=lazyPage(()=>import('./pages/Alerts.jsx'));
const Endpoints=lazyPage(()=>import('./pages/Endpoints.jsx'));
const Compliance=lazyPage(()=>import('./pages/Compliance.jsx'));
const Incidents=lazyPage(()=>import('./pages/Incidents.jsx'));
const Network=lazyPage(()=>import('./pages/Network.jsx'));
const Playbooks=lazyPage(()=>import('./pages/Playbooks.jsx'));
const ThreatIntel=lazyPage(()=>import('./pages/ThreatIntel.jsx'));
const Settings=lazyPage(()=>import('./pages/Settings.jsx'));
const Rules=lazyPage(()=>import('./pages/Rules.jsx'));
const Vulnerabilities=lazyPage(()=>import('./pages/Vulnerabilities.jsx'));
const Administration=lazyPage(()=>import('./pages/Administration.jsx'));
const Automation=lazyPage(()=>import('./pages/Automation.jsx'));
const Discovery=lazyPage(()=>import('./pages/Discovery.jsx'));

// One page crash must never blank the whole app (Compliance TDZ
// crash, 2026-12-21): show a recoverable card, keep rail/top bar.
class PageBoundary extends Component{
  constructor(p){super(p);this.state={err:null};}
  static getDerivedStateFromError(err){return{err};}
  componentDidCatch(err){console.error('Page crash:',err);}
  render(){ if(!this.state.err)return this.props.children;
    const chunk=isChunkError(this.state.err);
    return <div className="card" style={{maxWidth:560,margin:'40px auto',padding:26}}>
      <h3 style={{marginBottom:8}}>{chunk?'Page failed to load':'This page hit an error'}</h3>
      <div className="small mut" style={{lineHeight:1.6,marginBottom:16}}>
        {chunk?'A dashboard update may have replaced this page file while your tab was open. Reload to pick up the current version.'
          :'The rest of the dashboard is fine. Retry the page, or go back to Overview.'}
        <div className="mono" style={{marginTop:8}}>{String(this.state.err?.message||this.state.err)}</div></div>
      <div style={{display:'flex',gap:10}}>
        {chunk
          ?<button className="btn grad sm" onClick={()=>location.reload()}>Reload dashboard</button>
          :<button className="btn grad sm" onClick={()=>this.setState({err:null})}>Retry page</button>}
        <button className="btn ghost sm" onClick={()=>{this.setState({err:null});this.props.onHome();}}>Back to Overview</button>
      </div></div>; }
}

export const Ctx=createContext({});
export const useApp=()=>useContext(Ctx);

const NAV=[['overview','Overview'],['alerts','Alerts'],['endpoints','Endpoints'],
 ['compliance','Compliance'],['vulns','Vulnerabilities'],['incidents','Incidents'],
 ['network','Network'],['rules','Rules &\nDecoders'],['discovery','Rule\nDiscovery'],['playbooks','Playbooks'],
 ['intel','Threat\nIntelligence'],['automation','Automation'],['admin','Administration'],['settings','Settings']];
const NAV_ORDER=NAV.map(n=>n[0]);
const CRUMBS={overview:<><b>Overview</b> <span className="sep">/</span> Security Operations</>,
 alerts:<>Alerts <span className="sep">/</span> <b>Explorer &amp; AI Triage</b></>,
 endpoints:<>Endpoints <span className="sep">/</span> <b>Fleet &amp; Forensics</b></>,
 compliance:<>Compliance <span className="sep">/</span> <b>Frameworks &amp; Posture</b></>,
 incidents:<>Incidents <span className="sep">/</span> <b>Case Management</b></>,
 network:<>Network <span className="sep">/</span> <b>Traffic &amp; IDS Telemetry</b></>,
 playbooks:<>Playbooks <span className="sep">/</span> <b>Forensics &amp; SOAR Operations</b></>,
 intel:<>Threat Intelligence <span className="sep">/</span> <b>IOC Lookup &amp; Indicators</b></>,
 vulns:<>Vulnerabilities <span className="sep">/</span> <b>CVEs &amp; Findings</b></>,
 rules:<>Rules &amp; Decoders <span className="sep">/</span> <b>Detection Content</b></>,
 discovery:<>Rule Discovery <span className="sep">/</span> <b>Community Rules &amp; Approval</b></>,
 automation:<>Automation <span className="sep">/</span> <b>Schedules &amp; Controls</b></>,
 admin:<>Administration <span className="sep">/</span> <b>Users, Roles &amp; Audit</b></>,
 settings:<>Settings <span className="sep">/</span> <b>Account, Appearance &amp; Platform</b></>};
const PAGES={overview:Overview,alerts:Alerts,endpoints:Endpoints,compliance:Compliance,
 vulns:Vulnerabilities,incidents:Incidents,network:Network,rules:Rules,
 playbooks:Playbooks,intel:ThreatIntel,discovery:Discovery,automation:Automation,admin:Administration,settings:Settings};
const CHUNK_LOADERS={overview:()=>import('./pages/Overview.jsx'),
 alerts:()=>import('./pages/Alerts.jsx'),endpoints:()=>import('./pages/Endpoints.jsx'),
 compliance:()=>import('./pages/Compliance.jsx'),incidents:()=>import('./pages/Incidents.jsx'),
 network:()=>import('./pages/Network.jsx'),playbooks:()=>import('./pages/Playbooks.jsx'),
 intel:()=>import('./pages/ThreatIntel.jsx'),settings:()=>import('./pages/Settings.jsx'),
 rules:()=>import('./pages/Rules.jsx'),vulns:()=>import('./pages/Vulnerabilities.jsx'),
 automation:()=>import('./pages/Automation.jsx'),
 discovery:()=>import('./pages/Discovery.jsx'),
 admin:()=>import('./pages/Administration.jsx')};
// Backend branding defaultTheme ids -> redesign theme names (only the
// ones with a real equivalent; day/lavender have none and are ignored).
const BRANDING_THEMES={abyss:'Abyss Teal',midnight:'Midnight Ops',
 night:'Night',sandstone:'Sand'};

export function applyCustomTheme(){
  try{ const vars=JSON.parse(localStorage.getItem('ct-custom-theme')||'null');
    if(!vars)return false;
    Object.entries(vars).forEach(([k,v])=>
      document.documentElement.style.setProperty(k,v));
    return true;
  }catch{ return false; }
}

export default function App(){
  const [page,setPage]=useState(()=>location.hash.slice(1)||'login');
  const [toasts,setToasts]=useState([]);
  const [copilot,setCopilot]=useState(false);
  const [copilotSeed,setCopilotSeed]=useState(null);
  const [brand,setBrand]=useState('CyberTitan XDR');
  const [branding,setBranding]=useState(null);
  const [theme,setTheme]=useState(savedTheme());
  const [demo,setDemo]=useState(()=>api.isDemo());
  const [menu,setMenu]=useState(false);
  const [user,setUser]=useState(null);
  const [authChecked,setAuthChecked]=useState(false);
  const [range,setRange]=useState('24h'); // global data window (old default)
  // Global topbar controls (Titan 2026-12-29): Pause/Fit/range/
  // refresh live in the top bar on every tab.
  const [paused,setPaused]=useState(false);
  const [fit,setFit]=useState(false);
  const [refresh,setRefresh]=useState('1m');
  const [alertSeed,setAlertSeed]=useState(null);
  const [caseSeed,setCaseSeed]=useState(null);
  const toastId=useRef(0);
  const prefetchTimer=useRef(null);

  const nav=useCallback(p=>{ if(location.hash==='#'+p) setPage(p); else location.hash=p; },[]);
  const toast=useCallback((msg,kind)=>{ const id=++toastId.current;
    setToasts(t=>[...t,{id,msg,kind}]);
    setTimeout(()=>setToasts(t=>t.filter(x=>x.id!==id)),4200); },[]);
  const toggleDemo=useCallback(()=>{ setDemo(d=>{ const next=api.setDemo(!d);
      toast('Demo data mode '+(next?'ON — dummy data shown':'OFF — live data')); return next; }); },[toast]);

  useEffect(()=>{ api.me().then(u=>{ setUser(u); setAuthChecked(true);
      if(u&&(location.hash==='#login'||!location.hash))
        nav(shell.firstAccessiblePage(u,NAV_ORDER));
      if(!u&&location.hash&&location.hash!=='#login')nav('login'); }); },[nav]);
  // Branding from the server (workspace name, default theme, logo).
  useEffect(()=>{ shell.getBranding().then(b=>{ if(!b)return;
      setBranding(b);
      if(b.workspaceName)setBrand(b.workspaceName);
      let saved=null; try{saved=localStorage.getItem('ct-theme');}catch{}
      if(!saved&&BRANDING_THEMES[b.defaultTheme])
        setTheme(BRANDING_THEMES[b.defaultTheme]);
    }).catch(()=>{}); },[]);
  useEffect(()=>{ const h=()=>setPage(location.hash.slice(1)||'login');
    addEventListener('hashchange',h); return ()=>removeEventListener('hashchange',h); },[]);
  // Session can expire while the tab stays open (backend restart,
  // cookie expiry). Recheck on focus/visibility and every 5 min:
  // an expired session goes straight to login instead of leaving
  // pages polling 401s behind a skeleton.
  useEffect(()=>{ if(!user)return;
    let alive=true;
    const check=()=>{ api.me().then(u=>{ if(alive&&!u){ setUser(null); nav('login'); } }).catch(()=>{}); };
    const onVis=()=>{ if(document.visibilityState==='visible')check(); };
    addEventListener('focus',check);
    document.addEventListener('visibilitychange',onVis);
    const i=setInterval(check,5*60*1000);
    return ()=>{ alive=false; removeEventListener('focus',check);
      document.removeEventListener('visibilitychange',onVis); clearInterval(i); };
  },[user,nav]);
  useEffect(()=>{ if(theme==='Custom')applyCustomTheme(); else applyTheme(theme); },[theme]);
  useEffect(()=>{ document.title=brand; },[brand]);
  useEffect(()=>{ const c=document.getElementById('content');
    if(c)c.classList.toggle('fit',fit); },[fit,page]);
  useEffect(()=>{ const h=e=>{
      if(e.key==='Escape'){ setCopilot(false); setMenu(false); }
      if(e.altKey&&e.shiftKey&&(e.key==='D'||e.key==='d')) toggleDemo(); };
    addEventListener('keydown',h); return ()=>removeEventListener('keydown',h); },[toggleDemo]);
  // Route guard: a gated page (deep link, role change) falls back to
  // the first page this role can open — same as the old console.
  useEffect(()=>{ if(!authChecked||!user)return;
    // Unknown/removed routes (e.g. the old #control deep link) fall
    // back to the first page this role can open (Overview normally),
    // never to the login screen while signed in.
    if(page!=='login'&&(!PAGES[page]||!shell.canAccessPage(page,user)))
      nav(shell.firstAccessiblePage(user,NAV_ORDER));
  },[authChecked,user,page,nav]);

  useEffect(()=>{ if(user)shell.warmOverview(range); },[user]); // eslint-disable-line
  // Idle prefetch + data warm (smooth wave): after login and first
  // paint, warm every RBAC-visible route chunk (staggered,
  // concurrency <= 2), then the heavy pages' data one at a time in
  // idle slots, remembered under the exact peek keys the pages
  // read — first visit to each tab paints data, not a skeleton.
  // Skipped in demo mode and on save-data connections; navigating
  // away aborts the remaining warm queue.
  const warmedFor=useRef('');
  useEffect(()=>{
    if(!user||demo||!PAGES[page])return;
    const key=user.email||user.displayName||'user';
    if(warmedFor.current===key)return;
    warmedFor.current=key;
    try{ if(navigator.connection?.saveData)return; }catch{}
    let cancelled=false;
    const startHash=location.hash;
    const alive=()=>!cancelled&&location.hash===startHash;
    const idleWait=()=>new Promise(res=>{
      if(window.requestIdleCallback)
        requestIdleCallback(()=>res(),{timeout:2000});
      else setTimeout(res,250); });
    const startedAt=Date.now();
    const run=async()=>{
      const keys=NAV_ORDER.filter(k=>shell.canAccessPage(k,user));
      let i=0;
      const worker=async()=>{ while(i<keys.length){
        if(!alive())return;
        const k=keys[i++];
        await CHUNK_LOADERS[k]().catch(()=>{});
        if(i<keys.length)await new Promise(r=>setTimeout(r,200)); } };
      await Promise.all([worker(),worker()]);
      // Data warm waits for Overview's first data (or 8s after
      // login, whichever first) so it never competes with the
      // first paint; chunk warm above stays immediate.
      while(alive()&&!peek('overview:'+range)
          &&Date.now()-startedAt<8000)
        await new Promise(r=>setTimeout(r,500));
      if(!alive())return;
      const jobs=[];
      if(shell.canAccessPage('alerts',user))jobs.push(async()=>{
        const r=await api.getAlerts({tab:'all',severity:'All',source:'All',
          eventType:'All',aiReview:'All',q:'',range:'24h',page:0,pageSize:25});
        remember('page:alerts',{rows:r.rows,total:r.total}); });
      if(shell.canAccessPage('endpoints',user))jobs.push(async()=>{
        const resp=await import('./api/area-response.js');
        remember('page:endpoints',await resp.getEndpointsFleet()); });
      if(shell.canAccessPage('incidents',user))jobs.push(async()=>{
        const area=await import('./api/area-alerts-cases.js');
        const r=await area.listCases();
        remember('page:cases',r.rows); });
      if(shell.canAccessPage('network',user))jobs.push(async()=>{
        remember('page:netstats',await api.getNetworkStats()); });
      if(shell.canAccessPage('compliance',user))jobs.push(async()=>{
        remember('page:compliance',await api.getCompliance()); });
      for(const job of jobs){
        if(!alive())return;
        await idleWait();
        if(!alive())return;
        await job().catch(()=>{}); }
    };
    let cancelIdle=null;
    const raf=requestAnimationFrame(()=>requestAnimationFrame(()=>{
      if(window.requestIdleCallback){
        const id=requestIdleCallback(()=>{if(alive())run();},{timeout:2500});
        cancelIdle=()=>cancelIdleCallback(id);
      }else{ const t=setTimeout(()=>{if(alive())run();},1500);
        cancelIdle=()=>clearTimeout(t); }
    }));
    return ()=>{ cancelled=true; cancelAnimationFrame(raf);
      if(cancelIdle)cancelIdle(); };
  },[user,demo,page]);
  const logoClicks=useRef([]);
  // Logo click = go to main dashboard (Overview). The hidden demo
  // shortcut still works: 5 quick clicks toggle demo — navigation
  // happens on every click (logo stays mounted), so the click
  // counter keeps counting across the page change.
  const logoClick=()=>{ const now=Date.now();
    logoClicks.current=[...logoClicks.current.filter(t=>now-t<2000),now];
    if(logoClicks.current.length>=5){logoClicks.current=[];toggleDemo();}
    nav('overview'); };
  const signOut=async()=>{ setMenu(false); setCopilot(false);
    await api.logout(); setUser(null); toast('Signed out. Session cleared.'); nav('login'); };
  const openCopilot=useCallback(question=>{
    if(question&&String(question).trim())
      setCopilotSeed({q:String(question).trim(),ts:Date.now()});
    setCopilot(true);
  },[]);
  const clearAlertSeed=useCallback(()=>setAlertSeed(null),[]);
  const clearCaseSeed=useCallback(()=>setCaseSeed(null),[]);
  const clearCopilotSeed=useCallback(()=>setCopilotSeed(null),[]);
  const canAccess=useCallback(p=>shell.canAccessPage(p,user),[user]);
  const hasPerm=useCallback(p=>shell.hasPerm(user,p),[user]);

  const ctx={nav,toast,brand,setBrand,branding,theme,setTheme,demo,toggleDemo,
    openCopilot,alertSeed,caseSeed,signOut,user,setUser,range,setRange,
    paused,setPaused,fit,setFit,refresh,setRefresh,
    canAccess,hasPerm,
    // Seeds are consume-once: the receiving page clears its seed
    // after applying (or dropping a stale one), so revisiting the
    // page never re-applies an old search/selection/question.
    clearAlertSeed,clearCaseSeed,clearCopilotSeed};

  if(!authChecked)
    return <Ctx.Provider value={ctx}>
      <div style={{height:'100vh',display:'flex',alignItems:'center',
        justifyContent:'center'}} className="mut">
        <span className="spin" style={{marginRight:10}}/> Checking session…
      </div><Toasts toasts={toasts}/></Ctx.Provider>;

  if(page==='login'||!PAGES[page]||!user)
    return <Ctx.Provider value={ctx}><Login/>
      <Toasts toasts={toasts}/>{demo&&<div id="demobadge">DEMO DATA</div>}</Ctx.Provider>;

  const visibleNav=NAV.filter(([key])=>canAccess(key));
  const Page=PAGES[page];
  const prefetch=key=>{ if(!canAccess(key))return;
    const load=CHUNK_LOADERS[key];
    if(load)load(); // chunk warm on intent (rail hover)
    if(key==='overview')shell.warmOverview(range);
 };
  const initials=(user.displayName||user.email||'?').trim()
    .split(/\s+/).map(w=>w[0]).slice(0,2).join('').toUpperCase();
  return <Ctx.Provider value={ctx}>
    <div className="app">
      <aside className="rail">
        <button type="button" onClick={logoClick}
          className={`logo${branding?.logoDarkUrl?' has-img':''}`}
          title="CyberTitan XDR — Overview" aria-label="CyberTitan XDR — go to Overview">
          {branding?.logoDarkUrl
            ?<img src={branding.logoDarkUrl} alt=""/>:<Shield size={28}/>}</button>
        {visibleNav.map(([key,label])=>
          <div key={key} className={`navitem${page===key?' active':''}`} onClick={()=>nav(key)}
               onMouseEnter={()=>{clearTimeout(prefetchTimer.current);
                 prefetchTimer.current=setTimeout(()=>prefetch(key),180);}}
               onMouseLeave={()=>clearTimeout(prefetchTimer.current)}
               title={label.replace('\n',' ')}>
            <Icon name={key}/><span style={{whiteSpace:'pre-line'}}>{label}</span></div>)}
        <div className="spacer"/><div className="ver">v2.0 · Midnight</div>
      </aside>
      <div className="main">
        <Globe/>
        <header className="topbar">
          <div className="topbar-left">
            <div className="brand">{brand.toUpperCase()}</div>
            <div className="crumb">{CRUMBS[page]}</div>
          </div>
          <TopSearch user={user} canAccess={canAccess}
                     onAlert={(q,sel)=>{setAlertSeed({q,sel,ts:Date.now()});nav('alerts');}}
                     onCase={id=>{setCaseSeed({id,ts:Date.now()});nav('incidents');}}
                     onEndpoints={()=>nav('endpoints')} openCopilot={openCopilot}/>
          <div className="topbar-right">
          <span className="toolbar topbar-tools">
            <button type="button" className={`tseg tbtn${paused?' on':''}`}
              title={paused?'Resume live feed':'Pause live feed'}
              onClick={()=>{setPaused(p=>!p);toast(paused?'Live feed resumed':'Live feed paused');}}>
              <Icon name={paused?'play':'pause'} size={13}/> <span className="tlabel">{paused?'Resume':'Pause'}</span></button>
            <button type="button" className={`tseg tbtn${fit?' on':''}`}
              title="Fit screen — full width / capped width"
              onClick={()=>{setFit(f=>!f);toast('Fit screen '+(!fit?'ON — full width':'OFF — capped width'));}}>
              <Icon name="fit" size={13}/> <span className="tlabel">Fit</span></button>
            <RangeTools bare allowLive range={range} setRange={r=>{setRange(r);
                toast('Data window: '+(shell.RANGE_LABELS[r]||r));}}
              refresh={refresh} setRefresh={r=>{setRefresh(r);
                toast(r==='Off'?'Auto-refresh off'
                  :r==='Live'?'Live stream on':'Auto-refresh: '+r);}}/>
          </span>
          <div className="avatar" style={{cursor:'pointer',position:'relative'}}
               onClick={e=>{e.stopPropagation();setMenu(m=>!m);}}>
            <div className="face">{user.avatarUrl
              ?<img src={user.avatarUrl} alt=""/>:initials}</div>
            <span className="avatar-name">{user.displayName||user.email}</span>
            {menu&&<div id="menu" style={{position:'absolute',top:'calc(100% + 10px)',right:0}}
                        onClick={e=>e.stopPropagation()}>
              <div className="mi" style={{display:'block'}}>
                <b>{user.displayName||user.email}</b>
                <div className="small mut">{user.email} · {user.role}</div></div>
              <div className="mi act" onClick={()=>{setMenu(false);nav('settings');}}>
                <Icon name="user" size={15}/> Account &amp; settings</div>
              <div className="mi act" onClick={()=>{setMenu(false);toggleDemo();}}>
                <Icon name="eye" size={15}/> Demo data: {demo?'ON':'OFF'}</div>
              <div className="mi act" style={{color:'var(--red)'}} onClick={signOut}>
                <Icon name="power" size={15}/> Sign out</div>
            </div>}
          </div>
          </div>
        </header>
        <section className="content" id="content">
          <PageBoundary key={page+':'+(demo?'demo':'live')} onHome={()=>nav(firstAccessiblePageSafe(user))}><Suspense fallback={<Skeleton/>}><Page/></Suspense></PageBoundary></section>
      </div>
    </div>
    {copilot&&<CopilotPanel onClose={()=>setCopilot(false)}
      seed={copilotSeed} onSeedConsumed={()=>setCopilotSeed(null)}
      context={{page,alertId:alertSeed?.sel||undefined}}/>}
    <Toasts toasts={toasts}/>
    {demo&&<div id="demobadge">DEMO DATA</div>}
  </Ctx.Provider>;
}
const firstAccessiblePageSafe=user=>shell.firstAccessiblePage(user,NAV_ORDER);

function Toasts({toasts}){
  return <div id="toasts">{toasts.map(t=>
    <div key={t.id} className={`toast show${t.kind==='err'?' err':''}`}>
      <span style={{color:t.kind==='err'?'var(--red)':'var(--teal)',display:'inline-flex'}}>
        <Icon name={t.kind==='err'?'alert':'check'} size={16}/></span> {t.msg}
    </div>)}</div>;
}

function TopSearch({user,canAccess,onAlert,onCase,onEndpoints,openCopilot}){
  const [q,setQ]=useState(''); const [hits,setHits]=useState(null);
  const inputRef=useRef(null);
  const canAI=shell.hasPerm(user,'dashboard:read');
  useEffect(()=>{ const h=e=>{ if((e.metaKey||e.ctrlKey)&&(e.key==='k'||e.key==='K')){
      e.preventDefault(); inputRef.current?.focus(); inputRef.current?.select(); } };
    addEventListener('keydown',h); return ()=>removeEventListener('keydown',h); },[]);
  useEffect(()=>{ if(q.trim().length<2){setHits(null);return;}
    let live=true;
    const timer=setTimeout(()=>{ if(!live)return;
    const jobs=[];
    if(canAccess('alerts'))jobs.push(api.getAlerts({q,size:4})
      .then(r=>r.rows.slice(0,4).map(a=>({t:a.title,
        s:'Alert · '+a.sev+' · '+a.ep,go:()=>onAlert('',a.i)}))).catch(()=>[]));
    if(canAccess('incidents'))jobs.push(shell.searchCases(q)
      .then(cs=>cs.slice(0,3).map(c=>({t:c.title,
        s:'Case · '+c.status+' · '+c.assignee,go:()=>onCase(c.id)}))).catch(()=>[]));
    if(canAccess('endpoints'))jobs.push(api.getEndpoints()
      .then(eps=>(eps.eps||[])
        .filter(e=>(e.name+e.ip).toLowerCase().includes(q.toLowerCase()))
        .slice(0,3).map(e=>({t:e.name,s:'Endpoint · '+e.ip,go:onEndpoints})))
      .catch(()=>[]));
    Promise.all(jobs).then(parts=>{ if(live)setHits(parts.flat().slice(0,7)); });
    },250); // debounce: one search burst per pause, not per keystroke
    return ()=>{live=false;clearTimeout(timer);}; },[q]); // eslint-disable-line
  const askAI=()=>{ openCopilot(q); setQ(''); setHits(null); };
  const hasText=q.trim().length>0;
  return <div className="search">
    <span className="kbd">Ctrl K</span>
    <input ref={inputRef} className="realinput" style={{flex:1,minWidth:0}}
      placeholder="Ask AI or search... Enter to ask"
      value={q} onChange={e=>setQ(e.target.value)}
      onKeyDown={e=>{ if(e.key==='Enter'){
                        // Enter asks AI (Titan 00:47); suggestion
                        // clicks still navigate. Alerts search is
                        // only the fallback without AI permission.
                        if(canAI)askAI();
                        else if(canAccess('alerts')){onAlert(q,null);setQ('');setHits(null);} }
                      if(e.key==='Escape'){setHits(null);e.target.blur();} }}/>
    {canAI&&<button type="button"
      className={`ai-chip${hasText?' send':''}`} onClick={askAI}
      aria-label={hasText?'Send to AI':'Open AI Support'}
      title={hasText?'Send to AI':'Open AI Support'}>
      {hasText?<><Icon name="send" size={13}/> Send</>:'+ AI'}</button>}
    {hits&&<div id="searchres">
      {hits.length?hits.map((h,i)=>
        <div key={i} className="sres" onClick={()=>{setHits(null);setQ('');h.go();}}>
          <div style={{fontWeight:600,fontSize:13}}>{h.t}</div>
          <div className="small mut">{h.s}</div></div>)
       :<div className="sres mut">No matches{canAI
          ?' — press Enter to ask AI'
          :canAccess('alerts')?' — press Enter to search alerts':''}</div>}
    </div>}
  </div>;
}

// Loading skeleton — reserves layout, no shift while route chunk loads.
function Skeleton(){
  const [slow,setSlow]=useState(false);
  useEffect(()=>{ const t=setTimeout(()=>setSlow(true),8000);
    return ()=>clearTimeout(t); },[]);
  return <div aria-busy="true">
    {slow&&<div className="card" style={{maxWidth:560,margin:'0 auto 16px',padding:20}}>
      <h3 style={{marginBottom:8}}>Still loading</h3>
      <div className="small mut" style={{lineHeight:1.6,marginBottom:14}}>
        This page is taking longer than usual. The connection may be
        slow, or a dashboard update replaced the page file while this
        tab was open. Reloading picks up the current version.</div>
      <button className="btn grad sm" onClick={()=>location.reload()}>
        Reload dashboard</button></div>}
    <div className="skel" style={{width:320,height:26,marginBottom:10}}/>
    <div className="skel" style={{width:480,height:15,marginBottom:22}}/>
    <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
      {[0,1,2,3].map(i=><div key={i} className="skel" style={{height:104}}/>)}
    </div>
    <div className="skel" style={{height:320}}/>
  </div>;
}
