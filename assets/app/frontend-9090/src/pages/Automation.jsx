// Automation Settings (Centralized AI SOC Phase 0): every scheduled
// feature with master ON/OFF, interval, last/next run (fixed PKT),
// status, manual run and run history. Generalized labels only.
// Titan 2026-12-22: this tab is home for everything controllable or
// scheduled, grouped as Scheduled jobs, Compliance controls (data
// retention + automatic compliance reports) and Vulnerability data
// (public database cross-check, moved from Vulnerabilities). The
// editable retention card and compliance schedule moved here from
// Settings the same day; no duplicate controls remain there. Moved
// controls reuse the same API calls and keep their original
// endpoint:read gate.
// Timer-backed jobs are labelled honestly: the system timer still
// fires them during transition; the registry reflects and can run
// them manually, and never double-fires.
// Titan 2026-12-22: AI Security Reports tab removed (AiSOC verdicts
// in Alerts are the AI layer), so the scheduled AI report jobs have
// no controls here — their registry keys are filtered out below.
// Backend historical report data is untouched.
// Intelligence feed controls moved here from Threat Intelligence
// (Titan 2026-12-22): feeds are a scheduled control, so Automation
// is their single home; no duplicate controls remain there.
// Packet capture ON/OFF also lives here (default OFF, confirm +
// network:manage, audited on the backend).
import React,{useState,useEffect,useCallback,useRef} from 'react';
import {Card,Pill,Sev,PageHead,Icon,Chip,Toggle,Btn,Modal} from '../components/ui.jsx';
import * as soc from '../api/area-soc.js';
import * as api from '../api/mock.js';
import * as area from '../api/area-views.js';
import * as shell from '../api/area-shell.js';
import {peek,remember} from '../api/cache.js';
import {useApp} from '../App.jsx';
import {IntelFeedsSection} from './IntelPlatform.jsx';

const fmtPKT=t=>{ if(!t)return '—'; const d=new Date(t);
  return isNaN(d)?'—':d.toLocaleString('en-US',{timeZone:'Asia/Karachi',
    month:'short',day:'numeric',hour:'2-digit',minute:'2-digit',
    hour12:false})+' PKT'; };
const fmtDur=ms=>ms==null?'—':ms<1000?ms+' ms'
  :ms<60000?(ms/1000).toFixed(1)+' s':Math.floor(ms/60000)+'m '+Math.round(ms%60000/1000)+'s';
const COMPLIANCE_INTERVALS=[['off','Off'],['daily','Daily'],['weekly','Weekly'],['monthly','Monthly']];
// Scheduled AI report jobs: no controls in Automation (Titan
// 2026-12-22, AI Security Reports removed). Filtered from the
// registry rows; backend history is not deleted.
const HIDDEN_SCHEDULE_KEYS=new Set(
  ['ai-log-analysis','ai-daily-summary','ai-threat-reports']);
const PRESETS=[['15m','Every 15 minutes'],['30m','Every 30 minutes'],
  ['1h','Hourly'],['6h','Every 6 hours'],['12h','Every 12 hours'],
  ['daily','Daily'],['weekly','Weekly'],['custom','Custom minutes']];

function statusPill(s){
  if(s.activeRun)return <Pill cls="p-low">{s.activeRun.status==='queued'?'Queued':'Running'}</Pill>;
  if(s.enginePhase)return <Pill cls="p-mut">Engine pending — Phase {s.enginePhase}</Pill>;
  if(!s.enabled&&s.mode==='registry')return <Pill cls="p-mut">Disabled</Pill>;
  if(s.lastStatus==='succeeded')return <Pill cls="p-ok">Completed</Pill>;
  if(s.lastStatus==='failed')return <Pill cls="p-crit">Failed</Pill>;
  if(s.lastStatus==='running')return <Pill cls="p-low">Running</Pill>;
  return <Pill cls="p-mut">Scheduled</Pill>;
}

export default function Automation(){
  const {toast,hasPerm,demo}=useApp();
  const canManage=hasPerm('schedule:manage');
  const [rows,setRows]=useState(null);
  const [error,setError]=useState('');
  const [busy,setBusy]=useState('');
  const [historyKey,setHistoryKey]=useState(null);
  const [runs,setRuns]=useState(null);
  const timer=useRef(null);

  const load=useCallback(async()=>{
    try{ const r=await soc.getSchedules();
      setRows((r.schedules||[]).filter(s=>!HIDDEN_SCHEDULE_KEYS.has(s.key)));
      setError(''); }
    catch(e){ setError(e.message||'Failed to load schedules'); }
  },[]);
  useEffect(()=>{ load();
    timer.current=setInterval(load,15000);
    return ()=>clearInterval(timer.current); },[load]);

  const patch=async(s,p,msg)=>{
    setBusy(s.key);
    try{ const r=await soc.updateSchedule(s.key,p);
      setRows(rs=>rs.map(x=>x.key===s.key?r.schedule:x));
      toast(msg); }
    catch(e){ toast('Update failed: '+e.message,'err'); load(); }
    finally{ setBusy(''); } };
  const runNow=async(s)=>{
    setBusy(s.key);
    try{ await soc.runSchedule(s.key);
      toast(s.label+': run queued'); setTimeout(load,1200); }
    catch(e){ toast(e.status===409
      ? s.label+': a run is already active — overlap blocked'
      : 'Run failed: '+e.message,'err'); }
    finally{ setBusy(''); } };
  const openHistory=async(s)=>{
    if(historyKey===s.key){ setHistoryKey(null); setRuns(null); return; }
    setHistoryKey(s.key); setRuns(null);
    try{ const r=await soc.getScheduleRuns(s.key,25); setRuns(r.runs); }
    catch(e){ toast('History failed: '+e.message,'err'); setRuns([]); } };

  const enabledCount=(rows||[]).filter(r=>r.enabled).length;
  const failedCount=(rows||[]).filter(r=>r.lastStatus==='failed').length;
  const runningCount=(rows||[]).filter(r=>r.activeRun).length;

  return <div>
    <PageHead title="Automation Settings"
      sub="Everything that runs on a schedule or can be switched on and off — jobs, intelligence feeds, packet capture, compliance controls and vulnerability data. All times PKT"/>
    <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginBottom:14}}>
      <Card><div className="small mut">Scheduled features</div>
        <div style={{fontSize:26,fontWeight:700}}>{rows?rows.length:'—'}</div></Card>
      <Card><div className="small mut">Enabled</div>
        <div style={{fontSize:26,fontWeight:700}}>{rows?enabledCount:'—'}</div></Card>
      <Card><div className="small mut">Running / queued</div>
        <div style={{fontSize:26,fontWeight:700}}>{rows?runningCount:'—'}</div></Card>
      <Card><div className="small mut">Last run failed</div>
        <div style={{fontSize:26,fontWeight:700,
          color:failedCount?'var(--red)':'inherit'}}>{rows?failedCount:'—'}</div></Card>
    </div>
    <GroupHead title="Scheduled jobs"
      sub="Jobs that run by themselves on a timer. Switch a job off to stop future runs, change how often it runs, run it now, or check its history."/>
    {error&&<Card style={{marginBottom:14}}><b>Could not load schedules.</b>
      <div className="small mut" style={{marginTop:6}}>{error}</div>
      <button className="btn sm" style={{marginTop:10}} onClick={load}>Retry</button></Card>}
    {!rows&&!error&&<Card><span className="spin" style={{marginRight:10}}/>
      Loading automation schedules…</Card>}
    {rows&&<Card style={{padding:0,overflow:'hidden'}}>
      <div style={{overflowX:'auto'}}>
      <table className="tbl" style={{width:'100%',borderCollapse:'collapse'}}>
        <thead><tr>
          {['Feature','Status','On / Off','Interval','Last run','Next run','Actions']
            .map(h=><th key={h} style={{textAlign:'left',padding:'12px 14px',
              fontSize:12,textTransform:'uppercase',letterSpacing:'.04em',
              color:'var(--mut,#8b93a7)'}}>{h}</th>)}
        </tr></thead>
        <tbody>
        {rows.map(s=><React.Fragment key={s.key}>
          <tr style={{borderTop:'1px solid var(--border,#1e2a44)'}}>
            <td style={{padding:'12px 14px',minWidth:230}}>
              <div style={{fontWeight:600}}>{s.label}</div>
              <div className="small mut" style={{lineHeight:1.5}}>{s.description}</div>
              <div className="small mut" style={{marginTop:4}}>
                {s.category}
                {s.mode==='timer'?' · system timer active (transition)':''}
                {s.retryMax?` · retries ${s.retryMax}`:''}
                {` · history ${s.retentionDays}d`}
              </div>
              {s.lastError&&s.lastStatus==='failed'&&
                <div className="small" style={{color:'var(--red)',marginTop:4}}>
                  {s.lastError}</div>}
            </td>
            <td style={{padding:'12px 14px',whiteSpace:'nowrap'}}>{statusPill(s)}</td>
            <td style={{padding:'12px 14px'}}>
              <button type="button" role="switch" aria-checked={s.enabled}
                aria-label={s.label+' enabled'} disabled={!canManage||busy===s.key}
                onClick={()=>patch(s,{enabled:!s.enabled},
                  s.label+(s.enabled?' disabled':' enabled'))}
                style={{width:46,height:26,borderRadius:13,border:'none',
                  cursor:canManage?'pointer':'not-allowed',position:'relative',
                  background:s.enabled?'var(--teal,#2dd4bf)':'#334155',
                  opacity:canManage?1:.55,transition:'background .15s'}}>
                <span style={{position:'absolute',top:3,left:s.enabled?23:3,
                  width:20,height:20,borderRadius:'50%',background:'#fff',
                  transition:'left .15s'}}/>
              </button>
              <div className="small mut">{s.enabled?'ON':'OFF'}</div>
              {s.mode==='timer'&&<div className="small mut" style={{maxWidth:130,lineHeight:1.4}}>
                Timer keeps firing until handover</div>}
            </td>
            <td style={{padding:'12px 14px',whiteSpace:'nowrap'}}>
              <IntervalEditor s={s} canManage={canManage} busy={busy===s.key}
                onSave={(preset,minutes)=>patch(s,
                  preset==='custom'?{intervalPreset:'custom',intervalMinutes:minutes}
                    :{intervalPreset:preset},
                  s.label+': interval updated')}/>
            </td>
            <td style={{padding:'12px 14px',whiteSpace:'nowrap'}}>{fmtPKT(s.lastRunAt)}</td>
            <td style={{padding:'12px 14px',whiteSpace:'nowrap'}}>
              {s.enabled||s.mode==='timer'?fmtPKT(s.nextRunAt):'—'}</td>
            <td style={{padding:'12px 14px',whiteSpace:'nowrap'}}>
              <button className="btn sm" disabled={!canManage||busy===s.key||!!s.activeRun}
                onClick={()=>runNow(s)} title={canManage?'Run now':'Needs schedule:manage'}>
                <Icon name="play" size={13}/> Run</button>{' '}
              <button className="btn sm ghost" onClick={()=>openHistory(s)}>
                History</button>
            </td>
          </tr>
          {historyKey===s.key&&<tr style={{borderTop:'1px solid var(--border,#1e2a44)'}}>
            <td colSpan={7} style={{padding:'12px 14px',background:'rgba(99,102,241,.05)'}}>
              <b className="small">Run history — {s.label}</b>
              {runs===null&&<div className="small mut" style={{marginTop:8}}>
                <span className="spin" style={{marginRight:8}}/>Loading history…</div>}
              {runs&&runs.length===0&&<div className="small mut" style={{marginTop:8}}>
                No runs recorded yet.</div>}
              {runs&&runs.length>0&&<table style={{width:'100%',marginTop:8,borderCollapse:'collapse'}}>
                <thead><tr>{['Queued (PKT)','Trigger','Status','Duration','Actor','Detail / error']
                  .map(h=><th key={h} className="small mut"
                    style={{textAlign:'left',padding:'4px 8px'}}>{h}</th>)}</tr></thead>
                <tbody>{runs.map(r=><tr key={r.id}>
                  <td className="small" style={{padding:'4px 8px'}}>{fmtPKT(r.queuedAt)}</td>
                  <td className="small" style={{padding:'4px 8px'}}>{r.trigger}{r.attempt>1?` (attempt ${r.attempt})`:''}</td>
                  <td className="small" style={{padding:'4px 8px'}}>
                    <Pill cls={r.status==='succeeded'?'p-ok':r.status==='failed'?'p-crit':'p-low'}>
                      {r.status}</Pill></td>
                  <td className="small" style={{padding:'4px 8px'}}>{fmtDur(r.durationMs)}</td>
                  <td className="small" style={{padding:'4px 8px'}}>{r.actor||'—'}</td>
                  <td className="small" style={{padding:'4px 8px',maxWidth:420,
                    color:r.error?'var(--red)':'inherit',wordBreak:'break-word'}}>
                    {r.error||(r.detail?JSON.stringify(r.detail):'—')}</td>
                </tr>)}</tbody></table>}
            </td></tr>}
        </React.Fragment>)}
        </tbody>
      </table></div>
      <div className="small mut" style={{padding:'12px 14px',lineHeight:1.6}}>
        Registry jobs fire from the central scheduler; disabling one stops
        future scheduled runs. Jobs marked “system timer active (transition)”
        still fire from their existing system timer — the registry reflects
        them and manual Run executes the real job, with overlap blocked.
        Features whose engine lands in a later phase are labelled with that
        phase and never report fake success.
        {!canManage&&' Your role can view schedules; changes need the schedule:manage permission.'}
        {demo&&' Demo data mode: rows are dummy data.'}
      </div>
    </Card>}

    <GroupHead title="Intelligence feeds"
      sub="Feeds bring in new intelligence events and indicators from external sources on a schedule. Add or edit a feed, switch it on or off, set how often it syncs, sync now, and see its last sync status and errors here."/>
    <IntelFeedsSection/>

    <GroupHead title="Packet capture"
      sub="Full packet recording for session review. It stays OFF unless an admin turns it on here — while ON it writes capture files to disk continuously."/>
    <PacketCaptureControl/>

    <GroupHead title="Compliance controls"
      sub="How long alert and archive data is kept, and automatic compliance report generation. Manual compliance reports are generated on the Compliance page."/>
    <ComplianceControls/>

    <GroupHead title="Vulnerability data"
      sub="Endpoint packages checked against the public vulnerability database. Turn the check on or off, or sync now — detected CVEs stay on the Vulnerabilities page."/>
    <VulnCrossCheck/>
  </div>;
}

function GroupHead({title,sub}){
  return <div style={{margin:'22px 0 12px'}}>
    <h2 style={{fontSize:17,margin:0}}>{title}</h2>
    <div className="small mut" style={{lineHeight:1.55,marginTop:4,maxWidth:760}}>{sub}</div>
  </div>;
}

// Packet capture ON/OFF (Titan 2026-12-22). Real backend status
// (GET /api/views/packet-capture, network:read); start/stop via
// POST /api/views/packet-capture/control (network:manage, confirm
// modal, audited). ON = start now + start on boot; OFF = stop now +
// no boot start. Default OFF. Demo: sample state, toggle disabled.
function PacketCaptureControl(){
  const {toast,hasPerm,demo,nav}=useApp();
  const canManage=hasPerm('network:manage');
  const [st,setSt]=useState(null);
  const [err,setErr]=useState('');
  const [busy,setBusy]=useState(false);
  const [confirmAction,setConfirmAction]=useState(null); // 'start'|'stop'

  const load=useCallback(async()=>{
    try{ const r=await area.getPacketCaptureStatus();
      setSt(r); setErr(''); }
    catch(e){ setErr(e.message||'Failed to load packet-capture status'); }
  },[]);
  useEffect(()=>{ load();
    const t=setInterval(load,20000);
    return ()=>clearInterval(t); },[load]);

  const apply=async(action)=>{
    setBusy(true);
    try{ const r=await area.controlPacketCapture(action);
      if(r.demo){ toast(r.message); }
      else{ setSt(r); toast(r.message||
        ('Packet capture '+(action==='start'?'ON':'OFF'))); }
      setConfirmAction(null); load();
    }catch(e){ toast('Packet capture change failed: '+e.message,'err');
      setConfirmAction(null); load(); }
    finally{ setBusy(false); } };

  const running=!!st?.running;
  const toggleDisabled=!st||busy||demo||!canManage;
  return <Card>
    <div style={{display:'flex',gap:10,alignItems:'center',flexWrap:'wrap'}}>
      <h3>Packet capture</h3>
      {st&&<Pill cls={running?'p-ok':'p-mut'}>{running?'ON — recording':'OFF'}</Pill>}
      {st&&<Pill cls={st.enabledState==='enabled'?'p-low':'p-mut'}>
        {st.enabledState==='enabled'?'starts on boot':'does not start on boot'}</Pill>}
      {demo&&<Pill cls="p-med">Demo sample</Pill>}
      <span className="small mut" style={{marginLeft:'auto'}}>
        {st?.since&&running?('recording since '+fmtPKT(st.since)):'real service state'}</span>
    </div>
    <div className="hint" style={{marginBottom:12,lineHeight:1.6}}>
      When ON, full packets are recorded to stored capture files for
      session review and download. Recording consumes disk
      continuously — on a busy network this grows fast, and a full
      disk takes other services down. Keep it OFF unless you are
      actively investigating, and turn it off again afterwards.
      Stored files are summarized and deleted from Network, Sessions.</div>
    {err&&!st&&<div className="small" style={{marginBottom:10}}>
      Packet-capture status could not be loaded: {err}{' '}
      <button className="btn sm" onClick={load}>Retry</button></div>}
    {!st&&!err&&<div className="small mut">
      <span className="spin" style={{marginRight:8}}/>Loading packet-capture status…</div>}
    {st&&<>
      <div style={{display:'flex',alignItems:'center',gap:12,flexWrap:'wrap'}}>
        <button type="button" role="switch" aria-checked={running}
          aria-label="Packet capture on or off" disabled={toggleDisabled}
          onClick={()=>setConfirmAction(running?'stop':'start')}
          style={{width:52,height:28,borderRadius:14,border:'none',
            cursor:toggleDisabled?'not-allowed':'pointer',position:'relative',
            background:running?'var(--teal,#2dd4bf)':'#334155',
            opacity:toggleDisabled?.55:1,transition:'background .15s'}}>
          <span style={{position:'absolute',top:3,left:running?27:3,
            width:22,height:22,borderRadius:'50%',background:'#fff',
            transition:'left .15s'}}/>
        </button>
        <b>{running?'ON':'OFF'}</b>
        <span className="small mut">
          {demo?'Demo mode: sample state, toggle disabled — live capture is never changed from demo.'
            :!canManage?'Changing packet capture needs the network:manage permission.'
            :busy?'Applying…'
            :running?'Recording now. Turning OFF stops recording and disables boot start.'
            :'Not recording. Turning ON starts recording now and on every boot until turned OFF.'}
        </span>
        <Btn sm ghost disabled={busy} onClick={load} style={{marginLeft:'auto'}}>
          Refresh status</Btn>
      </div>
      <div className="grid" style={{gridTemplateColumns:'repeat(4,1fr)',marginTop:14}}>
        <div><div className="small mut">Stored capture files</div>
          <div style={{fontSize:20,fontWeight:700}}>{st.fileCount??'—'}</div></div>
        <div><div className="small mut">Stored size</div>
          <div style={{fontSize:20,fontWeight:700}}>{area.fmtBytes(st.totalBytes)}</div></div>
        <div><div className="small mut">Oldest stored file</div>
          <div style={{fontSize:14,fontWeight:600,marginTop:4}}>{fmtPKT(st.oldestModifiedAt)}</div></div>
        <div><div className="small mut">Newest stored file</div>
          <div style={{fontSize:14,fontWeight:600,marginTop:4}}>{fmtPKT(st.newestModifiedAt)}</div></div>
      </div>
      <div className="small mut" style={{marginTop:12,lineHeight:1.6}}>
        {st.diskFreeBytes!=null&&<>
          Disk free: <b>{area.fmtBytes(st.diskFreeBytes)}</b>
          {st.diskTotalBytes!=null&&<> of {area.fmtBytes(st.diskTotalBytes)}</>}. </>}
        Retention: old capture files are pruned to keep the free-disk
        percentage set in Data retention below; that pruning only
        protects the disk while capture is running, it does not stop
        recording. Review, summarize or delete stored files in{' '}
        <button type="button" className="btn sm ghost"
          onClick={()=>nav('network')}>
          Network — Sessions: summarize stored capture</button>
      </div>
    </>}
    {confirmAction&&<Modal
      title={confirmAction==='start'?'Turn packet capture ON?':'Turn packet capture OFF?'}
      sub={confirmAction==='start'
        ?'Recording starts immediately and on every boot until turned OFF here.'
        :'Recording stops immediately and will not start on boot.'}
      onClose={()=>{ if(!busy)setConfirmAction(null); }}>
      <div className="small mut" style={{marginTop:12,lineHeight:1.65}}>
        {confirmAction==='start'?<>
          Full packets will be written to disk continuously.
          {st?.diskFreeBytes!=null&&<> Disk free right now:{' '}
            <b>{area.fmtBytes(st.diskFreeBytes)}</b>.</>}
          {' '}Stored capture currently holds {st?.fileCount??'—'} file(s),{' '}
          {area.fmtBytes(st?.totalBytes)}. A full disk can take the
          dashboard and database down — turn capture OFF again when
          the investigation is done. This change is recorded in the
          audit log.</>
        :<>New packets will no longer be recorded. Stored capture
          files ({st?.fileCount??'—'} file(s),{' '}
          {area.fmtBytes(st?.totalBytes)}) stay on disk until you
          summarize and delete them from Network, Sessions. This
          change is recorded in the audit log.</>}
      </div>
      <div style={{display:'flex',gap:10,marginTop:16,justifyContent:'flex-end'}}>
        <Btn ghost disabled={busy} onClick={()=>setConfirmAction(null)}>Cancel</Btn>
        <Btn grad disabled={busy} onClick={()=>apply(confirmAction)}>
          {busy?<><span className="spin"/> Applying…</>
            :confirmAction==='start'?'Yes, turn capture ON':'Yes, turn capture OFF'}
        </Btn>
      </div>
    </Modal>}
  </Card>;
}

// Compliance controls (Titan 2026-12-22): editable data retention
// (moved from Settings, replaces the earlier display-only card) plus
// the automatic compliance report schedule (interval + scope, same
// POST /api/views/compliance/report-settings as Settings used).
// Both keep the endpoint:read gate they had in Settings.
function ComplianceControls(){
  const {toast,hasPerm}=useApp();
  const canPlatform=hasPerm('endpoint:read'); // retention/schedule gate
  const [live,setLive]=useState(()=>peek('page:compliance'));
  const [loadErr,setLoadErr]=useState(null);
  // Schedule (interval + scope, backend whitelist off/daily/weekly/monthly)
  const [schedInterval,setSchedInterval]=useState('off');
  const [schedScope,setSchedScope]=useState('all');
  const [schedDirty,setSchedDirty]=useState(false);
  const [schedBusy,setSchedBusy]=useState(false);

  useEffect(()=>{ if(!canPlatform)return; const ac=new AbortController();
    api.getCompliance({signal:ac.signal}).then(d=>{setLive(d);remember('page:compliance',d);})
      .catch(e=>{if(!ac.signal.aborted)setLoadErr(e.message||'load failed');});
    return ()=>ac.abort(); },[canPlatform]);
  useEffect(()=>{
    if(live?.schedule&&!schedDirty){
      setSchedInterval(live.schedule.autoInterval||'off');
      setSchedScope(live.schedule.autoScope||'all');
    }
  },[live,schedDirty]);

  const agents=live?.scaAgents||[];
  const saveSchedule=async(interval,scope)=>{
    setSchedBusy(true);
    try{
      const r=await area.saveComplianceScheduleFull(interval,scope);
      setSchedDirty(false);
      toast(r.demo?'Demo mode: schedule not saved.'
        :interval==='off'?'Compliance schedule OFF'
        :'Compliance schedule saved: '+interval+', scope '+(scope==='all'?'all endpoints':scope));
      api.invalidateCompliance();
    }catch(e){ toast('Schedule save failed: '+e.message,'err'); }
    setSchedBusy(false);
  };

  if(!canPlatform)return <div className="grid" style={{gridTemplateColumns:'1fr 1fr'}}>
    <Card><h3>Data retention</h3><div className="hint" style={{marginTop:8,lineHeight:1.6}}>
        Retention settings need the endpoint:read permission,
        which your role does not have.</div></Card>
    <Card><h3>Compliance schedule</h3><div className="hint" style={{marginTop:8,lineHeight:1.6}}>
        The compliance report schedule needs the endpoint:read
        permission, which your role does not have.</div></Card>
  </div>;

  return <div className="grid" style={{gridTemplateColumns:'1fr 1fr'}}>
    <RetentionCard toast={toast}/>
    <Card><h3>Compliance schedule</h3>
      <div className="hint" style={{marginBottom:12,lineHeight:1.6}}>
        How often a compliance report is generated automatically, and
        for which endpoints. Reports themselves are on the Compliance page.</div>
      <div style={{display:'flex',alignItems:'center',gap:12}}>
        <Toggle on={schedInterval!=='off'} onClick={()=>{
          const next=schedInterval==='off'?'weekly':'off';
          setSchedInterval(next); setSchedDirty(true);
          saveSchedule(next,schedScope);}}/>
        <b>{schedInterval==='off'?'OFF':'ON'}</b>
        <span className="small mut">
          {schedInterval==='off'?'no automatic reports'
            :schedInterval+' reports, scope '+(schedScope==='all'?'all endpoints':schedScope)}</span></div>
      <div style={{display:'flex',gap:8,marginTop:13,flexWrap:'wrap'}}>
        {COMPLIANCE_INTERVALS.map(([k,l])=>
          <Chip key={k} on={schedInterval===k} onClick={()=>{
            setSchedInterval(k); setSchedDirty(true);
            saveSchedule(k,schedScope);}}>{l}</Chip>)}
      </div>
      <label className="small mut" style={{display:'block',marginTop:12}}>Scope{' '}
        <select className="input" style={{width:'auto',display:'inline-block'}}
          value={schedScope} disabled={schedBusy}
          onChange={e=>{setSchedScope(e.target.value);setSchedDirty(true);
            saveSchedule(schedInterval,e.target.value);}}>
          <option value="all">Overall — all endpoints</option>
          {agents.filter(a=>/^\d{3}$/.test(String(a.id)))
            .map(a=><option key={a.id} value={a.id}>{a.name} ({a.id})</option>)}
        </select></label>
      {loadErr&&<div className="small mut" style={{marginTop:9}}>
        Schedule details could not be loaded: {loadErr}</div>}
      {live?.schedule?.lastAutoAt&&
        <div className="small mut" style={{marginTop:9}}>
          Last automatic report: {area.fmtPKT(live.schedule.lastAutoAt)} PKT</div>}
    </Card>
  </div>;
}

// Editable retention settings + apply status + disk, moved from
// Settings (Titan 2026-12-22: all controllable/scheduled things
// live in Automation). Same APIs (GET/POST /api/views/retention*)
// and same endpoint:read gate as in Settings.
function RetentionCard({toast}){
  const seed=peek('retention-full');
  const [data,setData]=useState(seed||null);
  const [alertsDays,setAlertsDays]=useState(
    seed?.settings?.alertsDays!=null?String(seed.settings.alertsDays):'');
  const [archivesDays,setArchivesDays]=useState(
    seed?.settings?.archivesDays!=null?String(seed.settings.archivesDays):'');
  const [pcapFree,setPcapFree]=useState(
    seed?.settings?.pcapFreePercent!=null?String(seed.settings.pcapFreePercent):'');
  const [msg,setMsg]=useState('');
  const [busy,setBusy]=useState(false);
  const pollRef=useRef(null);
  const load=()=>shell.getRetentionFull().then(d=>{ setData(d);
      setAlertsDays(String(d.settings?.alertsDays??''));
      setArchivesDays(String(d.settings?.archivesDays??''));
      setPcapFree(String(d.settings?.pcapFreePercent??''));
    }).catch(e=>setMsg(shell.friendlyError(e)));
  useEffect(()=>{ load(); return ()=>clearTimeout(pollRef.current); },[]); // eslint-disable-line
  const save=async()=>{
    const payload={alertsDays:parseInt(alertsDays,10),
      archivesDays:parseInt(archivesDays,10),
      pcapFreePercent:parseInt(pcapFree,10)};
    if(Object.values(payload).some(Number.isNaN))
      return setMsg('Enter whole numbers in all three fields.');
    setBusy(true); setMsg('Saving — applying retention policies…');
    try{ const res=await shell.saveRetentionFull(payload);
      toast('Retention settings saved');
      if(!res.requestId){ setMsg('Retention settings saved.'); setBusy(false); load(); return; }
      const deadline=Date.now()+180000;
      const poll=async()=>{
        if(Date.now()>deadline){ setMsg('Apply is still running — check back in a bit.');
          setBusy(false); load(); return; }
        try{ const st=await shell.retentionApplyStatus(res.requestId);
          if(st.pending){ pollRef.current=setTimeout(poll,4000); return; }
          setMsg(st.message||(st.ok?'Retention applied.':'Apply failed.'));
        }catch{ setMsg('Settings saved, but apply status could not be read.'); }
        setBusy(false); load(); };
      pollRef.current=setTimeout(poll,3000);
    }catch(e){ setMsg(shell.friendlyError(e)
      +' (alerts 7–3650 days, archives 1–365 days, packet-capture free space 10–50%)');
      setBusy(false); } };
  const disk=data?.disk;
  const ism=data?.status?.ism;
  const numField=(label,value,setValue,min,max)=>(
    <div className="kv"><span className="mut">{label}</span>
      <input className="input" type="number" min={min} max={max} value={value}
        aria-label={label} style={{width:110,padding:'6px 10px'}}
        onChange={e=>setValue(e.target.value)}/></div>);
  return <Card><h3>Data retention</h3>
    <div className="hint" style={{marginBottom:10}}>
      How long each kind of data is kept before it is deleted automatically. Saving applies the new limits to stored data.</div>
    {!data&&!msg&&<div className="small mut">Loading retention settings…</div>}
    {data&&<>
      {numField('Alerts kept (days)',alertsDays,setAlertsDays,7,3650)}
      {numField('Raw archive kept (days)',archivesDays,setArchivesDays,1,365)}
      {numField('Packet capture — keep disk free (%)',pcapFree,setPcapFree,10,50)}
      {ism&&<div className="kv"><span className="mut">Policies</span>
        <b>Alerts: {ism.alerts?.ok?'active':ism.alerts?.blocked?'waiting for credentials':'—'}
          {' · '}Archive: {ism.archives?.ok?'active':ism.archives?.blocked?'waiting for credentials':'—'}</b></div>}
      {(ism?.alerts?.blocked||ism?.archives?.blocked)&&
        <div className="small" style={{color:'var(--amber)',marginTop:6}}>
          {ism.alerts?.blocked?ism.alerts.detail:ism.archives?.detail}</div>}
      <Btn grad sm disabled={busy} onClick={save} style={{marginTop:12}}>
        {busy?<><span className="spin"/> Applying…</>:'Save & apply'}</Btn>
      {disk&&<div style={{marginTop:16}}>
        <div className="sect">Disk</div>
        {(disk.mounts||[]).map(m=><div key={m.mount} style={{marginBottom:10}}>
          <div style={{display:'flex',justifyContent:'space-between'}} className="small">
            <span className="mono">{m.mount}</span>
            <span className="mut">{m.usedGb} of {m.totalGb} GB used ({m.pct}%) · {m.freeGb} GB free</span></div>
          <span className="bar" style={{display:'block',marginTop:5}}>
            <i style={{width:Math.min(100,m.pct)+'%',
              background:m.pct>=95?'var(--red)':m.pct>=85?'var(--orange)'
                :m.pct>=70?'var(--amber)':'var(--green)'}}/></span>
        </div>)}
        <div className="small mut" style={{lineHeight:1.6}}>
          Alerts data {disk.indices?.alertsGb} GB · Raw archive {disk.indices?.archivesGb} GB
          {' · '}Packet capture {disk.pcapGb??'—'} GB
          {disk.growthPerDayGb!=null&&<> · growing ~{disk.growthPerDayGb} GB/day</>}
          {disk.daysLeftEstimate!=null&&<> · at this rate the disk fills in ~{disk.daysLeftEstimate} days</>}
        </div>
      </div>}
    </>}
    {msg&&<div className="small" role="status" style={{marginTop:12,lineHeight:1.55}}>{msg}</div>}
  </Card>;
}

// Moved from Vulnerabilities (Titan 2026-12-22): public database
// cross-check on/off, manual sync, status and additional findings.
// Same API calls and shared peek cache as before.
function VulnCrossCheck(){
  const {toast}=useApp();
  const [ext,setExt]=useState(()=>peek('page:vulnext'));
  const [extErr,setExtErr]=useState('');
  const [syncing,setSyncing]=useState(false);
  const [syncMsg,setSyncMsg]=useState('');
  const [extSel,setExtSel]=useState(null);
  const loadExt=useCallback(()=>{
    area.getVulnExternal().then(r=>{setExt(r);remember('page:vulnext',r);setExtErr('');})
      .catch(e=>setExtErr(e.message||'External cross-check load failed'));},[]);
  useEffect(loadExt,[loadExt]);
  const toggleExt=async()=>{
    if(!ext)return;
    try{ const r=await area.setVulnExternalEnabled(!ext.enabled);
      toast(r.demo?r.message:('Public database cross-check '
        +(!ext.enabled?'enabled':'disabled')));
      loadExt();
    }catch(e){ toast('Setting save failed: '+e.message,'err'); }};
  const syncExt=async()=>{
    setSyncing(true); setSyncMsg('Sync queued...');
    try{ const st=await area.syncVulnExternalAndWait(
        ()=>setSyncMsg('Sync running...'));
      setSyncMsg(st.message||(st.ok?'Sync complete.':'Sync failed.'));
      loadExt();
    }catch(e){ setSyncMsg('Sync could not be queued: '+e.message); }
    setSyncing(false);};

  return <>
    <Card>
      <div style={{display:'flex',gap:10,alignItems:'center',flexWrap:'wrap'}}>
        <h3>Public database cross-check</h3>
        <Pill cls="p-teal">OSV + CISA KEV</Pill>
        {ext&&<Pill cls={ext.enabled?'p-ok':'p-med'}>
          {ext.enabled?'Enabled':'Disabled'}</Pill>}
        <span className="small mut" style={{marginLeft:'auto'}}>
          {ext?.lastSync?('last sync '+area.fmtPKT(ext.lastSync)+' PKT')
            :ext?'no sync recorded yet':'loading...'}</span></div>
      <div className="hint" style={{marginBottom:8}}>
        Endpoint packages checked against the public vulnerability database
        and flagged against the known-exploited list. Shows only what the
        built-in scanner did not already report.</div>
      <div style={{display:'flex',gap:10,alignItems:'center',marginBottom:10,flexWrap:'wrap'}}>
        <Toggle on={!!ext?.enabled} onClick={toggleExt}/>
        <span className="small mut">{ext?.enabled?'Cross-check on':'Cross-check off'}</span>
        <Btn sm disabled={syncing||!ext?.enabled} onClick={syncExt}>
          {syncing?'Syncing...':'Sync now'}</Btn>
        {syncMsg&&<span className="small mut" role="status">{syncMsg}</span>}
      </div>
      {extErr?<div className="small mut">
          External cross-check could not be loaded: {extErr}</div>
      :ext&&!ext.enabled?<div className="small mut">
          External sources are off. Turn them on to cross-check endpoint packages.</div>
      :<>
        <div className="small mut" style={{marginBottom:8}}>
          {ext?`${ext.counts?.total??0} additional findings · ${ext.counts?.kev??0} known-exploited`
            :'External cross-check loading...'}
          {ext?.status?.message?' · '+ext.status.message:''}</div>
        {(ext?.findings||[]).slice(0,6).map((f,i)=>
          <div key={i} className="small" style={{marginBottom:8,lineHeight:1.55,cursor:'pointer'}}
            onClick={()=>setExtSel(f)} title="View finding details">
            {f.severity?<Sev s={f.severity}/>:<Pill cls="p-mut">CVE</Pill>}{f.kev?<>{' '}<Pill cls="p-crit">KEV</Pill></>:null}&nbsp;
            <b>{f.cve}</b> — {f.package} {f.version} on{' '}
            <span className="mono">{f.agentName||f.agentId}</span>
            <div className="mut">{f.summary}</div></div>)}
        {ext&&!ext.findings?.length&&
          <div className="small mut" style={{marginBottom:8}}>
            No additional findings yet — run a sync.</div>}
      </>}
      <div className="small mut" style={{lineHeight:1.55}}>
        Primary-feed PHP blind spot still applies — do not trust a clear scanner result for PHP.</div>
    </Card>
    {extSel&&<Modal title={extSel.cve}
      sub={'External finding'+(extSel.source?' · '+extSel.source:'')}
      onClose={()=>setExtSel(null)}>
      <div style={{marginTop:14}}>
        {[['Severity',extSel.severity||'—'],
          ['Package',extSel.package||'—'],
          ['Version',extSel.version||'—'],
          ['Endpoint',extSel.agentName
            ?extSel.agentName+' ('+(extSel.agentId||'')+')'
            :(extSel.agentId||'—')],
          ['Known exploited',extSel.kev
            ?'Yes — CISA KEV'+(extSel.kevDate?' (listed '+extSel.kevDate+')':'')
            :'No']]
          .map(r=><div key={r[0]} className="kv">
            <span className="mut">{r[0]}</span><b>{r[1]}</b></div>)}
        {extSel.summary&&<><div className="sect">Summary</div>
          <p className="small mut" style={{lineHeight:1.65,whiteSpace:'pre-wrap'}}>
            {extSel.summary}</p></>}
        {extSel.references?.length>0&&<><div className="sect">References</div>
          {extSel.references.map(r=>
            <p key={r} className="small" style={{wordBreak:'break-all',marginBottom:4}}>
              {/^https?:\/\//.test(r)
                ?<a href={r} target="_blank" rel="noreferrer">{r}</a>:r}</p>)}</>}
      </div></Modal>}
  </>;
}

function IntervalEditor({s,canManage,busy,onSave}){
  const [preset,setPreset]=useState(s.intervalPreset);
  const [minutes,setMinutes]=useState(s.intervalMinutes);
  useEffect(()=>{ setPreset(s.intervalPreset); setMinutes(s.intervalMinutes); },
    [s.intervalPreset,s.intervalMinutes]);
  const dirty=preset!==s.intervalPreset||
    (preset==='custom'&&Number(minutes)!==s.intervalMinutes);
  return <div style={{display:'flex',gap:6,alignItems:'center'}}>
    <select className="chip realinput" value={preset} disabled={!canManage||busy}
      aria-label={s.label+' interval'}
      onChange={e=>setPreset(e.target.value)}>
      {PRESETS.map(([v,l])=><option key={v} value={v}>{l}</option>)}
    </select>
    {preset==='custom'&&<input className="realinput" type="number" min="5" max="43200"
      value={minutes} disabled={!canManage||busy} style={{width:76}}
      aria-label={s.label+' custom minutes'}
      onChange={e=>setMinutes(e.target.value)}/>}
    {dirty&&<button className="btn sm" disabled={busy}
      onClick={()=>onSave(preset,Number(minutes))}>Save</button>}
  </div>;
}
