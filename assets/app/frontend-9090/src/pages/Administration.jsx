import React,{useState,useEffect,useCallback} from 'react';
import {peek,remember} from '../api/cache.js';
import {Card,Pill,PageHead,Tabs,Btn,Modal,Icon} from '../components/ui.jsx';
import * as shell from '../api/area-shell.js';
import * as api from '../api/mock.js';
import {useApp} from '../App.jsx';
import {Pager} from './Network.jsx';

const PAGE_SIZE=12;
const EMAIL_RE=/^[^\s@]+@[^\s@]+\.[^\s@]+$/;

function strength(pw){
  if(!pw)return {score:0,label:''};
  let n=0;
  if(pw.length>=12)n++;
  if(pw.length>=16)n++;
  if(/[a-z]/.test(pw)&&/[A-Z]/.test(pw))n++;
  if(/\d/.test(pw))n++;
  if(/[^A-Za-z0-9]/.test(pw))n++;
  return {score:n,label:['Too weak','Weak','Fair','Good','Strong','Excellent'][n]};
}

export default function Administration(){
  const {toast,user:me,hasPerm,setBrand}=useApp();
  const canUsers=hasPerm('user:manage');
  const canRoles=hasPerm('role:manage');
  const canAudit=hasPerm('audit_log:read');
  const [tab,setTab]=useState('users');
  const [data,setData]=useState(()=>peek('page:admin'));
  const [page,setPage]=useState(0);
  const [tick,setTick]=useState(0);
  const [addOpen,setAddOpen]=useState(false);
  const [delTarget,setDelTarget]=useState(null);
  const [userQuery,setUserQuery]=useState('');
  const [userRole,setUserRole]=useState('all');
  const [auditQuery,setAuditQuery]=useState('');
  const tabs=[
    ...(canUsers?[{key:'users',label:`Users (${(data?.users||[]).length})`}]:[]),
    ...(canRoles?[{key:'roles',label:'Roles & Permissions'}]:[]),
    ...(canAudit?[{key:'audit',label:`Audit Log (${(data?.audit||[]).length})`}]:[]),
    ...(canRoles?[{key:'workspace',label:'Workspace'}]:[]),
    ...(canAudit?[{key:'backups',label:'Backups'}]:[])];
  const activeTab=tabs.some(t=>t.key===tab)?tab:(tabs[0]?.key||'users');

  useEffect(()=>{ const ac=new AbortController();
    api.getAdmin({signal:ac.signal}).then(d=>{setData(d);remember('page:admin',d);}).catch(()=>{});
    return ()=>ac.abort(); },[tick]);

  const users=data?.users||[], roles=data?.roles||[],
        perms=data?.permissions||[], audit=data?.audit||[];
  const groups=[...new Set(perms.map(p=>p.group||'General'))];
  const uq=userQuery.trim().toLowerCase();
  const shownUsers=users.filter(u=>
    (userRole==='all'||u.role===userRole)&&
    (!uq||`${u.displayName||''} ${u.email||''} ${u.role||''}`
      .toLowerCase().includes(uq)));
  const aq=auditQuery.trim().toLowerCase();
  const shownAudit=audit.filter(a=>!aq||
    `${a.user||''} ${a.role||''} ${a.action||''} ${a.target||''} ${a.result||''}`
      .toLowerCase().includes(aq));
  const auditRows=shownAudit.slice(page*PAGE_SIZE,page*PAGE_SIZE+PAGE_SIZE);
  const pages=Math.max(1,Math.ceil(shownAudit.length/PAGE_SIZE));
  const adminCount=users.filter(u=>u.role==='Administrator').length;

  const onCreated=u=>{
    setData(d=>d?{...d,users:[...(d.users||[]).filter(x=>x.email!==u.email),u]}:d);
    setTick(t=>t+1);
  };
  const onDeleted=email=>{
    setData(d=>d?{...d,users:(d.users||[]).filter(x=>x.email!==email)}:d);
    setTick(t=>t+1);
  };

  return <>
    <PageHead title="Administration"
      sub="Users, roles &amp; permissions and the audit trail · live"
      tools={canUsers?<Btn grad onClick={()=>setAddOpen(true)}><Icon name="plus" size={14}/> Add user</Btn>:null}/>
    <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
      <Card className="metric"><div className="lab"><Icon name="admin" size={14}/> Users</div>
        <div className="val">{data&&!data.usersError?users.length:'—'}</div>
        <div className="foot">Console accounts</div></Card>
      <Card className="metric"><div className="lab"><Icon name="key" size={14}/> Roles</div>
        <div className="val">{data&&!data.rolesError?roles.length:'—'}</div>
        <div className="foot">{perms.length} permissions defined</div></Card>
      <Card className="metric"><div className="lab"><Icon name="archive" size={14}/> Audit events</div>
        <div className="val">{data&&!data.auditError?audit.length:'—'}</div>
        <div className="foot">Recent administrative activity</div></Card>
      <Card className="metric"><div className="lab"><Icon name="lock" size={14}/> Your access</div>
        <div className="val" style={{fontSize:20,paddingTop:6}}>{me?.role||'—'}</div>
        <div className="foot">{(me?.permissions||[]).includes('*')
          ?'Full access (all permissions)'
          :`${(me?.permissions||[]).length} permissions granted`}</div></Card>
    </div>
    <Tabs active={activeTab} onChange={t=>{setTab(t);setPage(0);}} tabs={tabs}/>

    {activeTab==='users'&&<Card style={{padding:'14px 6px 4px'}}>
      <div style={{padding:'0 12px 10px',display:'flex',alignItems:'flex-start',gap:12}}>
        <div style={{flex:1}}><h3>Console Users</h3>
          <div className="hint">Accounts that can sign in to this console.
            Changing an existing user's role or resetting their password
            from here is not available — delete and re-add the account,
            or ask the user to use the sign-in recovery flow.</div></div>
        <Btn grad sm onClick={()=>setAddOpen(true)}><Icon name="plus" size={13}/> Add user</Btn>
      </div>
      <div style={{padding:'0 12px 10px',display:'flex',gap:10,flexWrap:'wrap'}}>
        <input className="input" style={{maxWidth:320}} value={userQuery}
          aria-label="Search users" placeholder="Search name, email or role"
          onChange={e=>setUserQuery(e.target.value)}/>
        <select className="input realinput" style={{width:200}} value={userRole}
          aria-label="Filter users by role"
          onChange={e=>setUserRole(e.target.value)}>
          <option value="all">All roles</option>
          {[...new Set(users.map(u=>u.role).filter(Boolean))]
            .map(r=><option key={r} value={r}>{r}</option>)}
        </select>
        <span className="small mut" style={{alignSelf:'center'}}>
          Showing {shownUsers.length} of {users.length} users</span>
      </div>
      {data?.usersError
        ?<div className="mut" style={{padding:24,textAlign:'center'}}>
           Users could not be loaded: {data.usersError}</div>
        :<table><thead><tr><th>Name</th><th>Email</th>
            <th style={{width:160}}>Role</th><th style={{width:110}}></th></tr></thead>
          <tbody>{shownUsers.length?shownUsers.map(u=>{
            const isMe=me?.email&&u.email?.toLowerCase()===me.email.toLowerCase();
            const lastAdmin=u.role==='Administrator'&&adminCount<=1;
            return <tr key={u.id||u.email} className="rowh">
              <td style={{fontWeight:600}}>{u.displayName||'—'}
                {isMe&&<span className="small mut"> (you)</span>}</td>
              <td className="mono small">{u.email}</td>
              <td><Pill cls={u.role==='Administrator'?'p-teal':'p-mut'}>{u.role}</Pill></td>
              <td style={{textAlign:'right'}}>
                <Btn sm ghost disabled={isMe||lastAdmin}
                  title={isMe?'You cannot delete your own account'
                    :lastAdmin?'The last Administrator cannot be deleted'
                    :`Delete ${u.email}`}
                  onClick={()=>setDelTarget(u)}>Delete</Btn></td></tr>;})
            :<tr><td colSpan="4" className="mut" style={{textAlign:'center',padding:24}}>
              {data?(users.length?'No users match this search.':'No users returned.'):'Loading users…'}</td></tr>}</tbody></table>}
    </Card>}

    {activeTab==='roles'&&<Card style={{padding:'14px 6px 4px'}}>
      <div style={{padding:'0 12px 10px'}}><h3>Roles &amp; Permissions</h3>
        <div className="hint">What each role is allowed to see and do</div></div>
      {data?.rolesError
        ?<div className="mut" style={{padding:24,textAlign:'center'}}>
           Roles could not be loaded: {data.rolesError}</div>
        :<table><thead><tr><th>Permission</th>
            {roles.map(r=><th key={r.name} style={{textAlign:'center'}}>{r.name}</th>)}</tr></thead>
          <tbody>
            {groups.map(g=><React.Fragment key={g}>
              <tr><td colSpan={1+roles.length} style={{fontWeight:700,paddingTop:16}}>{g}</td></tr>
              {perms.filter(p=>(p.group||'General')===g).map(p=>
                <tr key={p.key} className="rowh">
                  <td>{p.label}<div className="small mut mono">{p.key}</div></td>
                  {roles.map(r=><td key={r.name} style={{textAlign:'center',
                    color:(r.permissions||[]).includes(p.key)||(r.permissions||[]).includes('*')
                      ?'var(--green)':'var(--muted2)'}}>
                    {((r.permissions||[]).includes(p.key)||(r.permissions||[]).includes('*'))
                      ?<Icon name="check" size={15}/>:'—'}</td>)}
                </tr>)}
            </React.Fragment>)}
            {!perms.length&&<tr><td className="mut" style={{textAlign:'center',padding:24}}>
              {data?'No permissions returned.':'Loading roles…'}</td></tr>}
          </tbody></table>}
    </Card>}

    {activeTab==='audit'&&<Card style={{padding:'14px 6px 4px'}}>
      <div style={{padding:'0 12px 10px'}}><h3>Audit Log</h3>
        <div className="hint">Administrative actions recorded by the platform.
          Search covers the recent events loaded here.</div></div>
      <div style={{padding:'0 12px 10px',display:'flex',gap:10,flexWrap:'wrap'}}>
        <input className="input" style={{maxWidth:360}} value={auditQuery}
          aria-label="Search audit log"
          placeholder="Search user, action, target or result"
          onChange={e=>{setAuditQuery(e.target.value);setPage(0);}}/>
        <span className="small mut" style={{alignSelf:'center'}}>
          Showing {shownAudit.length} of {audit.length} events</span>
      </div>
      {data?.auditError
        ?<div className="mut" style={{padding:24,textAlign:'center'}}>
           Audit log could not be loaded: {data.auditError}</div>
        :<><table><thead><tr><th style={{width:190}}>Time</th><th>User</th>
            <th>Action</th><th>Target</th><th style={{width:110}}>Result</th></tr></thead>
          <tbody>{auditRows.length?auditRows.map(a=>
            <tr key={a.id} className="rowh"><td className="mono small mut">{a.time}</td>
              <td>{a.user}<div className="small mut">{a.role}</div></td>
              <td style={{fontWeight:550}}>{a.action}</td>
              <td className="mut">{a.target}</td>
              <td><Pill cls={/ok|success/i.test(a.result||'')?'p-ok':'p-med'}>{a.result||'—'}</Pill></td></tr>)
            :<tr><td colSpan="5" className="mut" style={{textAlign:'center',padding:24}}>
              {data?(audit.length?'No audit events match this search.':'No audit events returned.'):'Loading audit log…'}</td></tr>}</tbody></table>
          <Pager page={page} pages={pages} total={shownAudit.length} setPage={setPage}/></>}
    </Card>}
    {activeTab==='roles'&&canRoles&&!data?.rolesError&&
      <RoleEditor roles={roles} perms={perms} toast={toast}
        onSaved={(role,permissions)=>setData(d=>d?{...d,
          roles:(d.roles||[]).map(r=>r.name===role?{...r,permissions}:r)}:d)}
        onCreated={(role,permissions)=>setData(d=>d?{...d,
          roles:[...(d.roles||[]).filter(r=>r.name!==role),
            {name:role,permissions}]}:d)}
        onDeleted={role=>setData(d=>d?{...d,
          roles:(d.roles||[]).filter(r=>r.name!==role)}:d)}/>}
    {activeTab==='workspace'&&<WorkspaceCard toast={toast} setBrand={setBrand}/>}
    {activeTab==='backups'&&<BackupsCard toast={toast}/>}
    <div className="small mut" style={{marginTop:13}}>
      New users are provisioned across the platform with the role you pick.
      Passwords are sent once to the backend and never stored in this browser.</div>

    {addOpen&&<AddUserModal roles={roles} toast={toast}
      onClose={()=>setAddOpen(false)}
      onCreated={u=>{onCreated(u);setAddOpen(false);}}/>}
    {delTarget&&<DeleteUserModal target={delTarget} toast={toast}
      onClose={()=>setDelTarget(null)}
      onDeleted={email=>{onDeleted(email);setDelTarget(null);}}/>}
  </>;
}

function Field({label,children,hint}){
  return <div style={{marginBottom:14}}>
    <label className="small mut" style={{fontWeight:650,display:'block',marginBottom:6}}>
      {label}</label>
    {children}
    {hint&&<div className="small" style={{marginTop:5}}>{hint}</div>}
  </div>;
}

function AddUserModal({roles,toast,onClose,onCreated}){
  const roleNames=roles.length?roles.map(r=>r.name)
    :['Viewer','Analyst','Responder','Administrator'];
  const [form,setForm]=useState({displayName:'',email:'',password:'',
    confirm:'',role:roleNames.includes('Analyst')?'Analyst':roleNames[0]});
  const [show,setShow]=useState(false);
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const [result,setResult]=useState(null);
  const set=(k,v)=>{setForm(f=>({...f,[k]:v}));setError('');};
  const str=strength(form.password);

  const close=useCallback(()=>{
    setForm({displayName:'',email:'',password:'',confirm:'',role:form.role});
    onClose();
  },[form.role,onClose]);

  const submit=async()=>{
    const email=form.email.trim().toLowerCase();
    if(!form.displayName.trim())return setError('Display name is required.');
    if(!EMAIL_RE.test(email))return setError('Enter a valid email address.');
    if(form.password.length<12)
      return setError('Password must be at least 12 characters.');
    if(form.password!==form.confirm)
      return setError('Password and confirmation do not match.');
    setBusy(true); setError('');
    try{
      const r=await api.createUser({email,displayName:form.displayName,
        password:form.password,role:form.role});
      const prov=r.providerResults||[];
      const failed=prov.filter(x=>['failed','unsupported'].includes(x.status)).length;
      setForm(f=>({...f,password:'',confirm:''}));
      if(failed){
        setResult({user:r.user,failed,total:prov.length,providerResults:prov});
        toast(`User ${email} created — ${failed} linked account(s) need attention`,'err');
      }else{
        toast(`User ${email} created with role ${form.role}`);
        onCreated(r.user||{email,displayName:form.displayName,role:form.role});
      }
    }catch(e){ setError(e.message||'Could not create user.'); }
    finally{ setBusy(false); }
  };

  if(result)return <Modal title="User created" sub="Console account is ready"
    onClose={()=>onCreated(result.user)}>
    <p className="small" style={{lineHeight:1.65,marginBottom:12}}>
      <b>{result.user?.email}</b> can sign in now. {result.failed} of {result.total}{' '}
      linked platform account(s) could not be provisioned automatically.
      Retry a failed one below — the temporary password is re-entered
      for that attempt only and never stored.</p>
    <div style={{display:'flex',flexDirection:'column',gap:8}}>
      {(result.providerResults||[]).map((pr,i)=>
        <ProvisionRow key={pr.provider+'-'+i} result={pr}
          email={result.user?.email} toast={toast}
          onRetried={next=>setResult(r=>({...r,
            providerResults:r.providerResults.map(x=>
              x.provider===next.provider?next:x),
            failed:r.providerResults.map(x=>
              x.provider===next.provider?next:x)
              .filter(x=>['failed','unsupported'].includes(x.status)).length}))}/>)}
    </div>
    <div style={{display:'flex',justifyContent:'flex-end',marginTop:18}}>
      <Btn grad onClick={()=>onCreated(result.user)}>Done</Btn></div>
  </Modal>;

  return <Modal title="Add user" sub="Create a console account with a role"
    onClose={close}>
    <div style={{marginTop:16}}>
      <Field label="Display name">
        <input className="input" autoFocus placeholder="e.g. Laiba Baig"
          value={form.displayName} onChange={e=>set('displayName',e.target.value)}/>
      </Field>
      <Field label="Email">
        <input className="input" type="email" placeholder="name@example.com"
          value={form.email} onChange={e=>set('email',e.target.value)}/>
      </Field>
      <Field label="Role">
        <select className="input realinput" value={form.role}
          onChange={e=>set('role',e.target.value)}>
          {roleNames.map(r=><option key={r} value={r}>{r}</option>)}
        </select>
      </Field>
      <Field label="Password" hint={form.password&&<>
        <span className="bar" style={{display:'block',marginBottom:5}}>
          <i style={{width:`${str.score/5*100}%`,
            background:str.score>=4?'var(--green)':str.score>=3?'var(--teal)'
              :str.score>=2?'var(--amber)':'var(--red)'}}/></span>
        <span className="mut">{str.label} · minimum 12 characters</span></>}>
        <span className="input" style={{display:'flex',alignItems:'center'}}>
          <input className="realinput" style={{flex:1,minWidth:0}}
            type={show?'text':'password'} autoComplete="new-password"
            placeholder="At least 12 characters" value={form.password}
            onChange={e=>set('password',e.target.value)}/>
          <button type="button" className="chip-clear" style={{flex:'0 0 auto'}}
            onClick={()=>setShow(v=>!v)}>{show?'Hide':'Show'}</button>
        </span>
      </Field>
      <Field label="Confirm password">
        <input className="input" type={show?'text':'password'}
          autoComplete="new-password" placeholder="Repeat the password"
          value={form.confirm} onChange={e=>set('confirm',e.target.value)}
          onKeyDown={e=>{if(e.key==='Enter'&&!busy)submit();}}/>
      </Field>
      {error&&<div className="small" role="alert"
        style={{color:'var(--red)',fontWeight:650,marginBottom:12}}>{error}</div>}
      <div style={{display:'flex',gap:10,justifyContent:'flex-end'}}>
        <Btn ghost onClick={close} disabled={busy}>Cancel</Btn>
        <Btn grad onClick={submit} disabled={busy}>
          {busy?<><span className="spin"/> Creating…</>:'Create user'}</Btn>
      </div>
    </div>
  </Modal>;
}

function DeleteUserModal({target,toast,onClose,onDeleted}){
  const [confirm,setConfirm]=useState('');
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState('');
  const match=confirm.trim().toLowerCase()===target.email.toLowerCase();

  const submit=async()=>{
    if(!match)return;
    setBusy(true); setError('');
    try{
      await api.deleteUser(target.email);
      toast(`User ${target.email} deleted`);
      onDeleted(target.email);
    }catch(e){ setError(e.message||'Could not delete user.'); setBusy(false); }
  };

  return <Modal title="Delete user" sub="This removes the console account"
    onClose={onClose}>
    <div style={{marginTop:16}}>
      <p className="small" style={{lineHeight:1.65,marginBottom:14}}>
        <b>{target.displayName||target.email}</b> ({target.email}, {target.role})
        will lose console access and linked platform accounts will be removed.
        Type the email to confirm:</p>
      <input className="input" autoFocus placeholder={target.email}
        value={confirm} onChange={e=>setConfirm(e.target.value)}
        onKeyDown={e=>{if(e.key==='Enter'&&match&&!busy)submit();}}/>
      {error&&<div className="small" role="alert"
        style={{color:'var(--red)',fontWeight:650,marginTop:12}}>{error}</div>}
      <div style={{display:'flex',gap:10,justifyContent:'flex-end',marginTop:18}}>
        <Btn ghost onClick={onClose} disabled={busy}>Cancel</Btn>
        <Btn onClick={submit} disabled={!match||busy}
          style={{background:'rgba(248,113,113,.16)',borderColor:'rgba(248,113,113,.55)',
            color:'var(--red)'}}>
          {busy?<><span className="spin"/> Deleting…</>:'Delete user'}</Btn>
      </div>
    </div>
  </Modal>;
}


// One linked-account provisioning result with retry (old console
// ProvisionResultRow): retry asks for the temporary password again
// because the backend never stores it.
function ProvisionRow({result,email,toast,onRetried}){
  const [open,setOpen]=useState(false);
  const [password,setPassword]=useState('');
  const [busy,setBusy]=useState(false);
  const [msg,setMsg]=useState('');
  const failed=result.status==='failed';
  const retry=async()=>{
    if(password.length<12)
      return setMsg('Enter the temporary password (12+ characters) to retry.');
    setBusy(true); setMsg('');
    try{ const next=await shell.retryProvisioning(email,result.provider,password);
      setPassword(''); setOpen(false); onRetried(next);
      if(next.status==='failed')setMsg(next.message||'Retry failed.');
      else toast(`Provisioning retried for ${email}`);
    }catch(e){ setMsg(shell.friendlyError(e)); }
    finally{ setBusy(false); }
  };
  return <div style={{border:`1px solid ${failed?'rgba(248,113,113,.55)':'var(--border)'}`,
      borderRadius:10,padding:'10px 12px',
      background:failed?'rgba(248,113,113,.06)':'transparent'}}>
    <div style={{display:'flex',alignItems:'center',gap:10}}>
      <span className="small" style={{flex:1}}>
        <b>{api.srcLabel(result.provider)}</b>: {result.status}
        {result.message?` — ${api.srcLabel(result.message)}`:''}</span>
      {failed&&!open&&<Btn sm ghost onClick={()=>setOpen(true)}>
        <Icon name="refresh" size={13}/> Retry provisioning</Btn>}
    </div>
    {failed&&open&&<div style={{display:'flex',gap:8,marginTop:10}}>
      <input className="input" type="password" autoComplete="new-password"
        placeholder="Re-enter temporary password (12+ characters)"
        value={password} onChange={e=>setPassword(e.target.value)}
        onKeyDown={e=>{if(e.key==='Enter'&&!busy)retry();}}/>
      <Btn sm grad disabled={busy} onClick={retry}>
        {busy?<><span className="spin"/> Retrying…</>:'Submit'}</Btn>
      <Btn sm ghost disabled={busy}
        onClick={()=>{setOpen(false);setPassword('');setMsg('');}}>Cancel</Btn>
    </div>}
    {msg&&<div className="small" role="status"
      style={{color:'var(--amber)',marginTop:8}}>{msg}</div>}
  </div>;
}

// Edit role permissions (PUT /api/admin/roles/<role>), create custom
// roles (POST /api/admin/roles) and delete unused custom roles
// (DELETE /api/admin/roles/<role>). Administrator is a locked system
// role on the backend and stays read-only here; built-in roles cannot
// be deleted. Custom roles persist server-side across restarts.
const BUILTIN_ROLES=['Viewer','Analyst','Responder','Administrator'];
function RoleEditor({roles,perms,toast,onSaved,onCreated,onDeleted}){
  const editable=roles.filter(r=>r.name!=='Administrator');
  const [role,setRole]=useState(editable[0]?.name||'');
  const [selected,setSelected]=useState([]);
  const [busy,setBusy]=useState(false);
  const [msg,setMsg]=useState('');
  const [newName,setNewName]=useState('');
  useEffect(()=>{ if(role&&editable.some(r=>r.name===role))return;
    if(editable[0])setRole(editable[0].name); },[roles]); // eslint-disable-line
  useEffect(()=>{ const r=roles.find(x=>x.name===role);
    setSelected(r?(r.permissions||[]).filter(p=>p!=='*'):[]);
  },[role]); // eslint-disable-line
  if(!editable.length)return null;
  const groups=[...new Set(perms.map(p=>p.group||'General'))];
  const toggle=key=>setSelected(sel=>sel.includes(key)
    ?sel.filter(k=>k!==key):[...sel,key]);
  const save=async()=>{ setBusy(true); setMsg('');
    try{ const r=await shell.saveRolePermissions(role,selected);
      onSaved(role,r.permissions);
      setMsg(r.demo?'Demo mode: permissions changed locally only.'
        :'Permissions saved and audit logged.');
      toast(`Role ${role} updated — ${r.permissions.length} permissions`);
    }catch(e){ setMsg(shell.friendlyError(e)); }
    finally{ setBusy(false); } };
  const create=async()=>{ const name=newName.trim(); if(!name)return;
    setBusy(true); setMsg('');
    try{ const r=await shell.createRole(name,selected);
      onCreated(r.role,r.permissions); setRole(r.role); setNewName('');
      setMsg(r.demo?'Demo mode: role created locally only.'
        :`Role ${r.role} created with ${r.permissions.length} permissions and audit logged.`);
      toast(`Role ${r.role} created`);
    }catch(e){ setMsg(shell.friendlyError(e)); }
    finally{ setBusy(false); } };
  const remove=async()=>{ if(BUILTIN_ROLES.includes(role))return;
    setBusy(true); setMsg('');
    try{ const r=await shell.deleteRole(role);
      onDeleted(role);
      setMsg(r.demo?'Demo mode: role removed locally only.'
        :`Role ${role} deleted and audit logged.`);
      toast(`Role ${role} deleted`);
    }catch(e){ setMsg(shell.friendlyError(e)); }
    finally{ setBusy(false); } };
  return <Card style={{marginTop:14}}>
    <div style={{display:'flex',alignItems:'flex-start',gap:12,flexWrap:'wrap'}}>
      <div style={{flex:1,minWidth:220}}><h3>Edit role permissions</h3>
        <div className="hint">Backend enforced. Administrator is a locked
          system role with full access.</div></div>
      <select className="input realinput" style={{width:200}} value={role}
        aria-label="Role to edit" onChange={e=>setRole(e.target.value)}>
        {editable.map(r=><option key={r.name} value={r.name}>{r.name}</option>)}
      </select>
      <Btn grad disabled={busy} onClick={save}>
        {busy?<><span className="spin"/> Saving…</>
          :<><Icon name="save" size={14}/> Save changes</>}</Btn>
      {!BUILTIN_ROLES.includes(role)&&
        <Btn sm ghost disabled={busy} onClick={remove}
          title="Delete this custom role (refused while assigned to a user)">
          Delete role</Btn>}
    </div>
    <div style={{display:'flex',gap:10,flexWrap:'wrap',marginTop:12,
      alignItems:'center'}}>
      <input className="input realinput" style={{width:240}} maxLength={64}
        placeholder="New custom role name" value={newName}
        aria-label="New custom role name"
        onChange={e=>setNewName(e.target.value)}
        onKeyDown={e=>{if(e.key==='Enter'&&!busy)create();}}/>
      <Btn sm disabled={busy||!newName.trim()} onClick={create}>
        <Icon name="plus" size={13}/> Create role with selected permissions</Btn>
      <span className="small mut">Custom roles persist across restarts.
        Built-in roles cannot be deleted.</span>
    </div>
    <div className="small mut" style={{margin:'10px 0'}}>{selected.length} enabled</div>
    <div className="grid" style={{gridTemplateColumns:'repeat(2,1fr)'}}>
      {groups.map(g=><div key={g}>
        <div className="sect">{g}</div>
        {perms.filter(p=>(p.group||'General')===g).map(p=>
          <label key={p.key} className="perm-check">
            <input type="checkbox" checked={selected.includes(p.key)}
              onChange={()=>toggle(p.key)}/>
            <span>{p.label}<span className="small mut mono"> · {p.key}</span></span>
          </label>)}
      </div>)}
    </div>
    {msg&&<div className="small" role="status" style={{marginTop:12}}>{msg}</div>}
  </Card>;
}

// Workspace rename (PUT /api/admin/workspace) — the name shown on
// login, in the bottom bar and as the document title.
function WorkspaceCard({toast,setBrand}){
  const [name,setName]=useState('');
  const [busy,setBusy]=useState(false);
  const [msg,setMsg]=useState('');
  useEffect(()=>{ shell.getWorkspace()
    .then(r=>setName(r.name||''))
    .catch(()=>setMsg('Workspace settings could not be loaded.')); },[]);
  const save=async()=>{ if(!name.trim())return setMsg('Workspace name is required.');
    setBusy(true); setMsg('');
    try{ const saved=await shell.saveWorkspace(name);
      setName(saved); setBrand(saved);
      setMsg('Workspace name saved and audit logged.');
      toast('Workspace renamed to '+saved);
    }catch(e){ setMsg(shell.friendlyError(e)); }
    finally{ setBusy(false); } };
  return <Card>
    <h3>Workspace settings</h3>
    <div className="hint" style={{marginBottom:14}}>
      Name this deployment for your organization. Shown on the login
      screen and in the console shell.</div>
    <div style={{display:'flex',gap:10,maxWidth:560}}>
      <input className="input" maxLength={80}
        placeholder="Organization or workspace name" value={name}
        onChange={e=>setName(e.target.value)}
        onKeyDown={e=>{if(e.key==='Enter'&&!busy)save();}}/>
      <Btn grad disabled={busy} onClick={save}>
        {busy?<><span className="spin"/> Saving…</>:'Save workspace name'}</Btn>
    </div>
    {msg&&<div className="small" role="status" style={{marginTop:12}}>{msg}</div>}
  </Card>;
}

// State backups (GET/POST /api/admin/backups). The list is the proof:
// after a create request we refetch and only claim what appears.
function BackupsCard({toast}){
  const [backups,setBackups]=useState(null);
  const [busy,setBusy]=useState(false);
  const [msg,setMsg]=useState('');
  const load=useCallback(()=>shell.getBackups()
    .then(r=>setBackups(r.backups))
    .catch(e=>{setBackups([]);setMsg(shell.friendlyError(e));}),[]);
  useEffect(()=>{load();},[load]);
  const create=async()=>{ setBusy(true); setMsg('');
    const before=(backups||[]).length;
    try{ await shell.createBackup();
      const r=await shell.getBackups(); setBackups(r.backups);
      if(r.backups.length>before){ setMsg('Backup created.'); toast('Backup created'); }
      else setMsg('Backup request accepted, but no new backup file appeared. '
        +'In production the state is stored in the database, so file backups may be disabled.');
    }catch(e){ setMsg(shell.friendlyError(e)); }
    finally{ setBusy(false); } };
  const fmtSize=n=>n==null?'—':n>1048576?(n/1048576).toFixed(1)+' MB'
    :n>1024?(n/1024).toFixed(1)+' KB':n+' B';
  return <Card style={{padding:'14px 6px 4px'}}>
    <div style={{padding:'0 12px 10px',display:'flex',alignItems:'flex-start',gap:12}}>
      <div style={{flex:1}}><h3>State backups</h3>
        <div className="hint">Snapshots of users, roles, workspace and audit state.
          Downloading or restoring a backup from this console is not
          available — restore is a server-side operation.</div></div>
      <Btn grad sm disabled={busy} onClick={create}>
        {busy?<><span className="spin"/> Creating…</>
          :<><Icon name="archive" size={14}/> Create backup</>}</Btn>
    </div>
    {msg&&<div className="small" role="status" style={{padding:'0 12px 10px'}}>{msg}</div>}
    <table><thead><tr><th>File</th><th style={{width:140}}>Size</th></tr></thead>
      <tbody>{backups===null
        ?<tr><td colSpan="2" className="mut" style={{textAlign:'center',padding:24}}>Loading backups…</td></tr>
        :backups.length?backups.map(b=><tr key={b.file} className="rowh">
            <td className="mono small">{b.file}</td><td>{fmtSize(b.size)}</td></tr>)
        :<tr><td colSpan="2" className="mut" style={{textAlign:'center',padding:24}}>
            No backup files returned.</td></tr>}</tbody></table>
  </Card>;
}
