import React,{useState,useEffect} from 'react';
import {Card,Pill,Btn,PageHead,Icon} from '../components/ui.jsx';
import * as shell from '../api/area-shell.js';
import * as api from '../api/mock.js';
import {peek} from '../api/cache.js';
import {THEMES,applyTheme} from '../theme/themes.js';
import {applyCustomTheme,useApp} from '../App.jsx';

const SWATCH={'Midnight Ops':['#0a101f','#6366f1'],'Abyss Teal':['#062a30','#2dd4bf'],
 'Night':['#111827','#818cf8'],'Ember':['#1c1005','#f59e0b'],'Forest':['#071a10','#34d399'],
 'Crimson':['#1d0a10','#f87171'],'Slate':['#0f172a','#94a3b8'],'Violet':['#170b2e','#a855f7'],
 'Ocean':['#041e33','#38bdf8'],'Sand':['#211a0e','#e7c873'],'Mono':['#0a0a0a','#e5e5e5'],
 'Custom':['#101a2e','#2dd4bf']};
const CUSTOM_FIELDS=[['--bg','Background'],['--panel','Panel'],
 ['--border','Border'],['--teal','Accent'],['--purple','Secondary accent']];
const fmtPKT=t=>{const d=new Date(t);return isNaN(d)?String(t||'—'):
  d.toLocaleString('en-US',{timeZone:'Asia/Karachi',month:'short',day:'numeric',
    year:'numeric',hour:'2-digit',minute:'2-digit',hour12:false})+' PKT';};

export default function Settings(){
  const {toast,theme,setTheme,brand,setBrand,branding,signOut,user,setUser,hasPerm,demo}=useApp();
  const canWorkspace=hasPerm('role:manage');
  const canIntegrations=hasPerm('dashboard:read');
  return <div>
    <PageHead title="Settings &amp; Appearance"
      sub="Account, theme, branding, system health and connected services"/>
    <AccountCard user={user} setUser={setUser} toast={toast}/>
    <ThemeCard theme={theme} setTheme={setTheme} toast={toast}
      branding={branding}/>
    <div className="grid" style={{gridTemplateColumns:'1fr 1fr',marginBottom:14}}>
      <BrandingCard brand={brand} setBrand={setBrand} branding={branding}
        canEdit={canWorkspace} toast={toast}/>
      <SessionCard user={user} signOut={signOut}/>
    </div>
    <div style={{marginTop:14}}><HealthCard demo={demo}/></div>
    <div style={{marginTop:14}}>
      {canIntegrations?<IntegrationsCard/>
        :<Card><h3>Connected services (API status)</h3>
          <div className="hint" style={{marginTop:8,lineHeight:1.6}}>
            Connection status needs the dashboard:read permission,
            which your role does not have.</div></Card>}
    </div>
  </div>;
}

// Profile name/avatar, change password, recovery-code rotation.
// Contracts: PUT /api/auth/profile, POST /api/auth/change-password,
// POST /api/auth/recovery-code (area-shell.js).
function AccountCard({user,setUser,toast}){
  const [displayName,setDisplayName]=useState(user?.displayName||'');
  const [avatarUrl,setAvatarUrl]=useState(user?.avatarUrl||'');
  const [currentPw,setCurrentPw]=useState('');
  const [newPw,setNewPw]=useState('');
  const [confirmPw,setConfirmPw]=useState('');
  const [recovery,setRecovery]=useState('');
  const [busy,setBusy]=useState('');
  const [error,setError]=useState('');
  const [notice,setNotice]=useState('');
  useEffect(()=>{ setDisplayName(user?.displayName||'');
    setAvatarUrl(user?.avatarUrl||''); },[user?.id]); // eslint-disable-line
  if(!user)return null;
  const initials=(displayName||user.email||'?').trim().split(/\s+/)
    .map(w=>w[0]).slice(0,2).join('').toUpperCase();

  const chooseAvatar=file=>{ if(!file)return; setError('');
    if(!/\.(png|jpe?g|webp)$/i.test(file.name)||file.size>500*1024)
      return setError('Use a PNG, JPG or WebP image up to 500 KB.');
    const reader=new FileReader();
    reader.onload=()=>setAvatarUrl(String(reader.result||''));
    reader.readAsDataURL(file); };

  const saveProfile=async()=>{ setBusy('profile'); setError(''); setNotice('');
    try{ const updated=await shell.updateProfile({displayName,avatarUrl});
      setUser(updated); setNotice('Profile updated.');
      toast('Profile updated');
    }catch(e){ setError(shell.friendlyError(e)); }
    finally{ setBusy(''); } };

  const changePw=async()=>{ setError(''); setNotice('');
    if(!currentPw)return setError('Enter your current password.');
    if(newPw.length<12)return setError('New password must be at least 12 characters.');
    if(newPw!==confirmPw)return setError('New password and confirmation do not match.');
    setBusy('password');
    try{ await shell.changePassword(currentPw,newPw);
      setCurrentPw(''); setNewPw(''); setConfirmPw('');
      setNotice('Password changed. Other active sessions were signed out.');
      toast('Password changed');
    }catch(e){ setError(shell.friendlyError(e)); }
    finally{ setBusy(''); } };

  const rotate=async()=>{ setError(''); setNotice('');
    if(!currentPw)return setError('Enter your current password first (Security section).');
    setBusy('recovery');
    try{ const code=await shell.rotateRecoveryCode(currentPw);
      setRecovery(code);
      setNotice('New offline recovery code created. The previous code is now invalid.');
    }catch(e){ setError(shell.friendlyError(e)); }
    finally{ setBusy(''); } };

  const pwInput=(label,value,setValue,autoComplete)=>(
    <div style={{marginBottom:12}}>
      <label className="field-label">{label}</label>
      <input className="input" type="password" autoComplete={autoComplete}
        value={value} onChange={e=>setValue(e.target.value)}/></div>);

  return <Card style={{marginBottom:14}}>
    <h3>Account</h3>
    <div className="hint" style={{marginBottom:16}}>
      Your profile and sign-in security. Administrator controls stay in Administration.</div>
    <div className="grid" style={{gridTemplateColumns:'1fr 1fr 1fr'}}>
      <div>
        <div className="sect" style={{marginTop:0}}>Profile</div>
        <div style={{display:'flex',alignItems:'center',gap:14,marginBottom:14}}>
          <div className="face" style={{width:56,height:56,borderRadius:'50%',
            background:'linear-gradient(135deg,#f59e0b,#b45309)',display:'flex',
            alignItems:'center',justifyContent:'center',fontSize:19,color:'#fff',
            border:'2px solid var(--border2)',overflow:'hidden'}}>
            {avatarUrl?<img src={avatarUrl} alt="Profile preview"
              style={{width:'100%',height:'100%',objectFit:'cover'}}/>:initials}</div>
          <div style={{display:'flex',flexDirection:'column',gap:6}}>
            <label className="btn sm ghost" style={{cursor:'pointer'}}>
              <Icon name="camera" size={14}/> Change photo
              <input type="file" className="sr-only"
                accept="image/png,image/jpeg,image/webp"
                onChange={e=>chooseAvatar(e.target.files?.[0])}/></label>
            {avatarUrl&&<button type="button" className="chip-clear"
              onClick={()=>setAvatarUrl('')}>Remove photo</button>}
          </div>
        </div>
        <label className="field-label">Display name</label>
        <input className="input" maxLength={80} value={displayName}
          onChange={e=>setDisplayName(e.target.value)}
          style={{marginBottom:12}}/>
        <div className="kv"><span className="mut">Email</span><b>{user.email}</b></div>
        <div className="kv"><span className="mut">Role</span><b>{user.role}</b></div>
        <Btn grad sm disabled={busy==='profile'} onClick={saveProfile}
          style={{marginTop:12}}>
          {busy==='profile'?<><span className="spin"/> Saving…</>:'Save profile'}</Btn>
      </div>
      <div>
        <div className="sect" style={{marginTop:0}}>Security</div>
        {pwInput('Current password',currentPw,setCurrentPw,'current-password')}
        {pwInput('New password (12+ characters)',newPw,setNewPw,'new-password')}
        {pwInput('Confirm new password',confirmPw,setConfirmPw,'new-password')}
        <div className="small mut" style={{lineHeight:1.55,marginBottom:12}}>
          Changing your password signs out your other active sessions.</div>
        <Btn grad sm disabled={busy==='password'} onClick={changePw}>
          {busy==='password'?<><span className="spin"/> Updating…</>
            :<><Icon name="key" size={14}/> Change password</>}</Btn>
      </div>
      <div>
        <div className="sect" style={{marginTop:0}}>Offline recovery</div>
        <div className="small mut" style={{lineHeight:1.6,marginBottom:12}}>
          One-time code that resets your password without email.
          Generating a new one needs your current password (Security
          section) and invalidates the previous code immediately.</div>
        <Btn sm disabled={busy==='recovery'} onClick={rotate}>
          {busy==='recovery'?<><span className="spin"/> Generating…</>
            :<><Icon name="refresh" size={14}/> Generate new recovery code</>}</Btn>
        {recovery&&<><div className="recovery-code" style={{fontSize:16}}>{recovery}</div>
          <Btn sm ghost onClick={()=>navigator.clipboard?.writeText(recovery)
            .then(()=>toast('Recovery code copied'))}>Copy code</Btn>
          <div className="small mut" style={{marginTop:8}}>
            Shown once — save it in a password manager or offline.</div></>}
      </div>
    </div>
    {error&&<div className="form-error" role="alert"><Icon name="alert" size={15}/>{error}</div>}
    {notice&&<div className="form-ok" role="status">{notice}</div>}
  </Card>;
}

function ThemeCard({theme,setTheme,toast,branding}){
  const [customOpen,setCustomOpen]=useState(theme==='Custom');
  const [custom,setCustom]=useState(()=>{
    try{ return JSON.parse(localStorage.getItem('ct-custom-theme')||'null')
      ||{'--bg':'#0a101f','--panel':'#101a2e','--border':'#1e2a44',
         '--teal':'#2dd4bf','--purple':'#a855f7'}; }
    catch{ return {'--bg':'#0a101f','--panel':'#101a2e','--border':'#1e2a44',
      '--teal':'#2dd4bf','--purple':'#a855f7'}; } });
  const pick=name=>{ setTheme(name);
    if(name!=='Custom'){ applyTheme(name); setCustomOpen(false); }
    toast('Theme applied: '+name+' (saved on this browser)'); };
  const applyCustom=vars=>{ const next={...custom,...vars}; setCustom(next);
    try{ localStorage.setItem('ct-custom-theme',JSON.stringify(next));
      localStorage.setItem('ct-theme','Custom'); }catch{}
    setTheme('Custom'); applyCustomTheme(); };
  return <Card style={{marginBottom:14}}>
    <div style={{display:'flex',justifyContent:'space-between',alignItems:'center',flexWrap:'wrap',gap:8}}>
      <h3>Theme</h3>
      <span className="small mut">Current: <b style={{color:'var(--text)'}}>{theme}</b>
        {' '}· your choice is saved on this browser only and does not
        change the theme for other users</span></div>
    <div className="grid" style={{gridTemplateColumns:'repeat(6,1fr)',gap:11,marginTop:15}}>
      {[...Object.keys(THEMES),'Custom'].map(name=>{
        const on=theme===name; const [bg,acc]=SWATCH[name]||SWATCH.Custom;
        return <div key={name} role="button" aria-pressed={on}
          onClick={()=>{ if(name==='Custom'){setCustomOpen(true);applyCustom({});}
            else pick(name); }}
          style={{border:'1.5px solid '+(on?'transparent':'var(--border)'),cursor:'pointer',
            ...(on?{background:'linear-gradient(var(--panel2),var(--panel2)) padding-box,var(--grad) border-box',
                    boxShadow:'0 0 14px rgba(99,102,241,.3)'}:{}),
            borderRadius:11,padding:10}}>
          <div style={{height:42,borderRadius:8,background:bg,border:'1px solid var(--border2)',
            position:'relative',overflow:'hidden'}}>
            <span style={{position:'absolute',left:7,top:7,width:26,height:7,borderRadius:4,background:acc}}/>
            <span style={{position:'absolute',left:7,top:20,width:44,height:6,borderRadius:4,background:'rgba(255,255,255,.22)'}}/>
            <span style={{position:'absolute',left:7,top:31,width:34,height:6,borderRadius:4,background:'rgba(255,255,255,.13)'}}/></div>
          <div className="small" style={{fontWeight:650,marginTop:8,display:'flex',
            alignItems:'center',gap:6}}>
            {name}{on&&<span style={{color:'var(--teal)',display:'inline-flex'}}>
              <Icon name="check" size={13}/></span>}</div>
        </div>;})}
    </div>
    {customOpen&&<div style={{marginTop:16}}>
      <div className="sect">Custom theme</div>
      <div className="grid" style={{gridTemplateColumns:'repeat(5,1fr)'}}>
        {CUSTOM_FIELDS.map(([key,label])=><div key={key}>
          <label className="field-label">{label}</label>
          <input type="color" className="swatch-input" value={custom[key]||'#101a2e'}
            aria-label={label}
            onChange={e=>applyCustom({[key]:e.target.value})}/>
          <div className="small mut mono" style={{marginTop:4}}>{custom[key]}</div>
        </div>)}
      </div>
      <div className="small mut" style={{marginTop:10}}>
        Applied immediately and saved on this browser.</div>
    </div>}
  </Card>;
}

function BrandingCard({brand,setBrand,branding,canEdit,toast}){
  const [name,setName]=useState(brand);
  const [busy,setBusy]=useState(false);
  const [msg,setMsg]=useState('');
  useEffect(()=>setName(brand),[brand]);
  const save=async()=>{ if(!name.trim())return setMsg('Workspace name is required.');
    setBusy(true); setMsg('');
    try{ const saved=await shell.saveWorkspace(name);
      setBrand(saved); setName(saved);
      setMsg('Saved — shown on login and in the console shell.');
      toast('Workspace renamed to '+saved);
    }catch(e){ setMsg(shell.friendlyError(e)); }
    finally{ setBusy(false); } };
  return <Card><h3>Branding</h3>
    <div className="hint" style={{marginBottom:12}}>
      Workspace name from the server — shown on login and in the shell</div>
    <label className="field-label">Workspace name</label>
    <div style={{display:'flex',gap:10}}>
      <input className="input" maxLength={80} value={name} disabled={!canEdit}
        onChange={e=>setName(e.target.value)}
        onKeyDown={e=>{if(e.key==='Enter'&&canEdit&&!busy)save();}}/>
      {canEdit&&<Btn grad sm disabled={busy} onClick={save}>
        {busy?<><span className="spin"/> Saving…</>:'Save'}</Btn>}
    </div>
    {!canEdit&&<div className="small mut" style={{marginTop:9}}>
      Renaming needs the role:manage permission.</div>}
    <div className="kv" style={{marginTop:12}}><span className="mut">Logo</span>
      <b>{branding?.logoDarkUrl||branding?.logoLightUrl
        ?'Server-configured logo in use'
        :'Built-in shield mark (no server logo configured)'}</b></div>
    {(branding?.logoDarkUrl||branding?.logoLightUrl)&&
      <div style={{marginTop:10,display:'inline-flex',alignItems:'center',
        gap:12,background:'#f1f5f9',border:'1px solid var(--border2)',
        borderRadius:10,padding:'10px 14px'}}>
        <img src={branding.logoDarkUrl||branding.logoLightUrl}
          alt="Workspace logo"
          style={{height:34,maxWidth:180,objectFit:'contain'}}/>
        <span className="small" style={{color:'#334155',fontWeight:600}}>
          {brand}</span></div>}
    <div className="small mut" style={{marginTop:9,lineHeight:1.55}}>
      Uploading a logo from this console is not available — the logo
      is configured on the server.</div>
    {msg&&<div className="small" role="status" style={{marginTop:10}}>{msg}</div>}
  </Card>;
}

function SessionCard({user,signOut}){
  if(!user)return null;
  const perms=user.permissions||[];
  return <Card><div style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}>
      <h3>Session &amp; Security</h3>
      <Pill cls="p-teal">{user.role}</Pill></div>
    <div style={{marginTop:10}}>
      <div className="kv"><span className="mut">Signed in as</span>
        <b>{user.displayName||user.email}</b></div>
      <div className="kv"><span className="mut">Email</span><b>{user.email}</b></div>
      <div className="kv"><span className="mut">Permissions</span>
        <b>{perms.includes('*')?'Full access (all)':`${perms.length} granted`}</b></div>
      {!!perms.length&&!perms.includes('*')&&
        <div className="small mut mono" style={{lineHeight:1.7,marginTop:6}}>
          {perms.join(' · ')}</div>}
    </div>
    <div style={{display:'flex',gap:10,marginTop:14,alignItems:'center'}}>
      <Btn sm ghost onClick={signOut}><Icon name="power" size={14}/> Sign out</Btn>
      <span className="small mut">For AI help, use the <b>+ AI</b> button in the bottom search bar.</span>
    </div></Card>;
}

// Real service health from GET /api/health. There is no watchdog
// endpoint in the backend, so no watchdog claim is made here.
function HealthCard({demo}){
  const [health,setHealth]=useState(()=>peek('health'));
  const [error,setError]=useState('');
  const [checkedAt,setCheckedAt]=useState('');
  const [busy,setBusy]=useState(false);
  const [model,setModel]=useState(null); // {name,status} | {error}
  const load=()=>{ setBusy(true);
    if(demo)setModel({name:'soc-qwen-8b',status:'Demo — not checked'});
    else shell.copilotStatus()
      .then(r=>setModel({name:r?.model||'soc-qwen-8b',
        status:r?.status==='connected'?'Connected':'Offline'}))
      .catch(()=>setModel({name:'soc-qwen-8b',status:'Offline'}));
    shell.getHealth().then(h=>{ setHealth(h); setError('');
        setCheckedAt(fmtPKT(new Date().toISOString())); })
      .catch(e=>setError(shell.friendlyError(e)))
      .finally(()=>setBusy(false)); };
  useEffect(()=>{ load(); },[]); // eslint-disable-line
  const serviceRows=Object.entries(health?.services||{});
  // A12: AI model row from the analyst/copilot status endpoint
  // (GET /api/ai/analyst -> {status,model}); Offline shown honestly.
  const rows=model&&!serviceRows.some(([n])=>/ai|model|copilot/i.test(n))
    ?[...serviceRows,[`AI model (${model.name})`,model.status]]
    :serviceRows;
  const isHealthy=v=>/ok|healthy|up|running|connected/i.test(String(v));
  const healthy=rows.filter(r=>isHealthy(r[1])).length;
  return <Card>
    <div style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}>
      <h3>System health</h3>
      {health&&(rows.length
        ?<Pill cls={healthy===rows.length?'p-ok':'p-med'}>
           {healthy} of {rows.length} services healthy</Pill>
        :<Pill cls="p-mut">No service data</Pill>)}
    </div>
    <div className="hint" style={{marginBottom:10}}>
      Live status from the platform health check
      {health?.status&&<> · overall: <b>{String(health.status)}</b></>}
      {checkedAt&&<> · last checked {checkedAt}</>}.
      Refresh re-checks at most every 30 seconds. Watchdog status is
      not available from the backend, so it is not shown here.</div>
    <Btn sm ghost disabled={busy} onClick={load} style={{marginBottom:10}}>
      {busy?<><span className="spin"/> Checking…</>
        :<><Icon name="refresh" size={13}/> Refresh health</>}</Btn>
    {error&&<div className="small" style={{color:'var(--amber)'}}>
      Health check unavailable: {error}</div>}
    {!health&&!error&&<div className="small mut">Checking services…</div>}
    <div className="grid" style={{gridTemplateColumns:'repeat(3,1fr)',gap:'2px 28px'}}>
      {rows.map(([name,status])=><div key={name} className="kv">
        <span className="mut">{name}</span>
        <span style={{color:isHealthy(status)?'var(--green)':'var(--amber)',
          fontWeight:600,display:'inline-flex',alignItems:'center',gap:6}}>
          <span style={{width:8,height:8,borderRadius:'50%',
            background:isHealthy(status)?'var(--green)':'var(--amber)'}}/>
          {String(status)}</span></div>)}
    </div>
  </Card>;
}


// Connected services / API status from GET /api/integrations
// (dashboard:read). Provider names arrive generalized from the API
// layer. There is no API-key management endpoint, so none is offered.
function IntegrationsCard(){
  const [items,setItems]=useState(null);
  const [error,setError]=useState('');
  useEffect(()=>{ const ac=new AbortController();
    api.getIntegrations({signal:ac.signal})
      .then(r=>setItems(Array.isArray(r)?r:[]))
      .catch(e=>{ if(!ac.signal.aborted)setError(shell.friendlyError(e)); });
    return ()=>ac.abort(); },[]);
  const ok=v=>/connected|ok|healthy|up|running/i.test(String(v||''));
  const connected=(items||[]).filter(x=>ok(x.status)).length;
  return <Card>
    <div style={{display:'flex',justifyContent:'space-between',alignItems:'center'}}>
      <h3>Connected services (API status)</h3>
      {items&&(items.length
        ?<Pill cls={connected===items.length?'p-ok':'p-med'}>
           {connected} of {items.length} connected</Pill>
        :<Pill cls="p-mut">No services returned</Pill>)}
    </div>
    <div className="hint" style={{marginBottom:10,lineHeight:1.6}}>
      Whether each platform service the console talks to is reachable
      and configured. Managing API keys from this console is not
      available — keys stay on the server.</div>
    {error&&<div className="small" style={{color:'var(--amber)'}}>
      Connection status unavailable: {error}</div>}
    {!items&&!error&&<div className="small mut">Checking connections…</div>}
    <div className="grid" style={{gridTemplateColumns:'repeat(2,1fr)',gap:'2px 28px'}}>
      {(items||[]).map((x,i)=><div key={(x.provider||'service')+'-'+i} className="kv">
        <span className="mut">{x.provider||'Service'}
          {x.message&&<span className="small"> — {api.srcLabel(x.message)}</span>}</span>
        <span style={{display:'inline-flex',alignItems:'center',gap:8}}>
          <span className="small mut">{x.configured?'Configured':'Not configured'}</span>
          <Pill cls={ok(x.status)?'p-ok':'p-med'}>{String(x.status||'Unknown')}</Pill>
        </span></div>)}
    </div>
  </Card>;
}
