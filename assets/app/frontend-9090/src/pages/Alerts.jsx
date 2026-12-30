import React,{useState,useEffect,useMemo,useRef,useCallback} from 'react';
import {createPortal} from 'react-dom';
import {debounce} from '../api/cache.js';
import {peek,remember} from '../api/cache.js';
import {Card,Chip,Pill,Sev,Btn,PageHead,Icon,SEV_COLORS} from '../components/ui.jsx';
import {useApp} from '../App.jsx';
import * as api from '../api/mock.js';
import * as area from '../api/area-alerts-cases.js';
import {correlateIntel} from '../api/area-soc.js';
import {AlertFilterBar,EMPTY_ALERT_FILTERS,FIELD_DEFS,activeFilterFields,
  countActiveFilters,filtersToApi,normalizeFilters,readAlertsUrlState,
  writeAlertsUrlState} from './AlertFilters.jsx';

const SEV_DOT=SEV_COLORS; // central severity map (theme/themes.js)
const RANGES=[['15m','15m'],['1h','1h'],['24h','24h'],['7d','7d'],['30d','30d'],['all','All']];

// Creative filter deck (Titan 2026-12-21): grouped segmented pill
// clusters instead of the old console's text-tab rows. Counts render
// only when the API actually returns them — never invented.
const fmtCount=n=>n==null?null:Number(n).toLocaleString('en-US');
// AI-failed rows (engine offline) carry verdict needs_review with
// confidence 0 — that is NOT a verdict, so never show "Needs review 0%".
const aiFailed=r=>!!r&&/needs review/i.test(r.verdict||'')
  &&(r.conf==null||Number(r.conf)===0
    ||/fail|could not|unable/i.test(`${r.title||''} ${r.note||''}`));
const AI_FAIL_TIP='The AI engine could not analyze this alert (it was '
  +'offline or errored), so there is no AI verdict or confidence — '
  +'an analyst must review it manually.';
function VerdictPill({r,style}){
  if(aiFailed(r))return <span title={AI_FAIL_TIP}>
    <Pill cls="p-mut" style={style}>AI failed — manual review</Pill></span>;
  return <Pill cls={/malicious|true/i.test(r.verdict)?'p-crit':'p-med'}
    style={style}>{r.verdict}
    {r.conf!=null&&Number(r.conf)>0?` ${Math.round(r.conf)}%`:''}</Pill>;
}
function Seg({label,options,value,onChange,className='',counts}){
  return <div className="deck-cluster">
    {label&&<span className="deck-label">{label}</span>}
    <div className={`seg ${className}`} role="group" aria-label={label||'Filter'}>
      {options.map(o=><button key={o} type="button" aria-pressed={value===o}
        className={value===o?'on':''} onClick={()=>onChange(o)}>
        {SEV_DOT[o]&&<span className="dot" style={{background:SEV_DOT[o]}}/>}
        {o}
        {counts?.[o]!=null&&<span className="cnt">{fmtCount(counts[o])}</span>}
      </button>)}
    </div>
  </div>;
}


// Compact left filter rail group (Titan option 4, 2026-12-22):
// vertical option list inside a ~168px rail so the alerts table
// gets maximum width/height. Same values/handlers as the old deck.
function RailGroup({label,options,value,onChange,counts,grid}){
  return <div className="rail-group">
    <span className="deck-label">{label}</span>
    <div className={`rail-opts${grid?' grid':''}`} role="group" aria-label={label}>
      {options.map(o=><button key={o} type="button" aria-pressed={value===o}
        className={value===o?'on':''} onClick={()=>onChange(o)}>
        {SEV_DOT[o]&&<span className="dot" style={{background:SEV_DOT[o]}}/>}
        <span className="rail-opt-label">{o}</span>
        {counts?.[o]!=null&&<span className="cnt">{fmtCount(counts[o])}</span>}
      </button>)}
    </div>
  </div>;
}

export default function Alerts(){
  const {toast,alertSeed,clearAlertSeed,demo,user:ctxUser}=useApp();
  const [urlState]=useState(readAlertsUrlState);
  const [mode,setMode]=useState('all');           // all | anomalies
  const [severity,setSeverity]=useState(urlState.severity);
  const [source,setSource]=useState(urlState.source);
  const [eventType,setEventType]=useState(urlState.eventType);
  const [aiReview,setAiReview]=useState(urlState.aiReview);
  const [anomalyStatus,setAnomalyStatus]=useState('All');
  const [range,setRange]=useState(urlState.range);
  const [filters,setFilters]=useState(urlState.filters);
  const [qInput,setQInput]=useState(urlState.query);
  const [q,setQ]=useState(urlState.query);
  const [pageSize,setPageSize]=useState(50);
  const [rows,setRows]=useState(()=>peek('page:alerts')?.rows||[]);
  const [total,setTotal]=useState(()=>peek('page:alerts')?.total||0);
  const [hasMore,setHasMore]=useState(false);
  const [loading,setLoading]=useState(()=>!peek('page:alerts'));
  const [loadError,setLoadError]=useState('');
  const [eventTypes,setEventTypes]=useState(['alert']);
  const [facets,setFacets]=useState(null);
  const [sel,setSel]=useState(null);
  const [popupOpen,setPopupOpen]=useState(false);
  const [workflow,setWorkflow]=useState({}); // id -> saved {status,assignee,tags}
  const [meUser,setMeUser]=useState(null);
  const [users,setUsers]=useState([]);
  const [usersError,setUsersError]=useState('');
  const [queueUnavailable,setQueueUnavailable]=useState([]);
  const [needs,setNeeds]=useState(0);
  const [counts,setCounts]=useState(null);
  const [detail,setDetail]=useState(null);
  const [filtersOpen,setFiltersOpen]=useState(()=>countActiveFilters(urlState.filters)>0);
  const [columnsOpen,setColumnsOpen]=useState(false);
  const [railCollapsed,setRailCollapsed]=useState(()=>{
    try{return localStorage.getItem('xdr-alert-rail')==='collapsed';}catch{return false;}
  });
  const [mobileRailOpen,setMobileRailOpen]=useState(false);
  const toggleRail=()=>setRailCollapsed(v=>{
    try{localStorage.setItem('xdr-alert-rail',v?'open':'collapsed');}catch{}
    return !v;});
  const [refreshTick,setRefreshTick]=useState(0);
  const [columnChoice,setColumnChoice]=useState(()=>{
    try{const v=localStorage.getItem('xdr-alert-columns');
      return v?JSON.parse(v):null;}catch{return null;}
  });
  const debQ=useMemo(()=>debounce(v=>setQ(v),350),[]);

  const queueMode=mode==='all'&&aiReview==='Needs review';
  const filterKey=JSON.stringify([mode,severity,source,eventType,aiReview,
    anomalyStatus,q,filters,range,pageSize,refreshTick]);
  const [pagination,setPagination]=useState({key:'',page:0});
  const page=pagination.key===filterKey?pagination.page:0;
  const setPage=p=>setPagination({key:filterKey,page:Math.max(0,p)});
  const cursors=useRef({key:'',pages:{}});
  const pageCache=useRef({key:'',pages:new Map(),total:0,eventTypes:['alert']});
  const anchor=useRef({key:'',value:''});
  const [firstCachedPage,setFirstCachedPage]=useState(0);
  const cursorMode=mode==='all'&&!queueMode&&(source==='All'||source==='SIEM');

  const [qFromSeed,setQFromSeed]=useState(false);
  useEffect(()=>{ if(!alertSeed)return;
    // Consume-once + freshness: a seed older than 10s (stale
    // revisit) is dropped, and the seed is always cleared so
    // returning to Alerts never re-applies it.
    const fresh=Date.now()-(alertSeed.ts||0)<10000;
    if(fresh){
      if(alertSeed.q!=null){setQInput(alertSeed.q);setQ(alertSeed.q);
        setQFromSeed(!!alertSeed.q);}
      if(alertSeed.sel!=null){setSel(alertSeed.sel);setPopupOpen(true);}
      setMode('all'); setAiReview('All');
    }
    clearAlertSeed();
  },[alertSeed,clearAlertSeed]);
  useEffect(()=>{ if(demo)return; let live=true;
    area.getMe().then(u=>{if(live)setMeUser(u);}).catch(()=>{});
    area.getAssignableUsers().then(r=>{if(live){
      setUsers(r.users);setUsersError(r.error);}});
    return ()=>{live=false;}; },[demo]);
  useEffect(()=>{ api.fetchNeedsReviewCount().then(setNeeds).catch(()=>{}); },[refreshTick]);
  useEffect(()=>{ writeAlertsUrlState(filters,
    // A seed-origin query (from global search) is not persisted
    // to the URL; only a query typed here is.
    {query:qFromSeed?'':q,source,eventType,severity,range,aiReview}); },
    [filters,q,qFromSeed,source,eventType,severity,range,aiReview]);
  useEffect(()=>{ const ac=new AbortController();
    api.getAlertFacets({range,from:filters.from,to:filters.to,signal:ac.signal})
      .then(setFacets).catch(()=>setFacets(null));
    return ()=>ac.abort(); },[range,filters.from,filters.to]);

  useEffect(()=>{
    if(cursors.current.key!==filterKey){
      cursors.current={key:filterKey,pages:{}};
      pageCache.current={key:filterKey,pages:new Map(),total:0,eventTypes:['alert']};
      anchor.current={key:filterKey,value:new Date().toISOString()};
      setFirstCachedPage(0);
    }
    const cachedPage=pageCache.current.pages.get(page);
    if(cachedPage){
      setRows(cachedPage.rows); setTotal(pageCache.current.total);
      if(cachedPage.counts)setCounts(cachedPage.counts);
      setHasMore(cachedPage.hasMore); setLoadError(''); setLoading(false);
      setQueueUnavailable(queueMode&&!demo
        ?area.unavailableQueueFilters(filtersToApi({...filters,severities:[]})):[]);
      if(cachedPage.rows.length&&!cachedPage.rows.some(a=>a.i===sel))
        setSel(cachedPage.rows[0].i);
      return;
    }
    const ac=new AbortController();
    if(!peek('page:alerts'))setLoading(true);
    const apiFilters=filtersToApi({...filters,severities:[]});
    // Needs Review: the queue payload has no MITRE/parser/group/IP
    // fields, so live queue filtering runs in the area module -
    // range/custom range and every supported filter apply, and
    // unsupported ones are labelled instead of matching nothing.
    const load=queueMode&&!demo
      ?area.getNeedsReview({severity,source,eventType,q,filters:apiFilters,
          range,rangeEnd:anchor.current.value,
          from:filters.from,to:filters.to,page,pageSize,signal:ac.signal})
      :api.getAlerts({tab:mode==='anomalies'?'anomalies':queueMode?'needs':'all',
          severity,source,eventType,aiReview,anomalyStatus,q,
          filters:apiFilters,
          customFrom:filters.from,customTo:filters.to,
          range,rangeEnd:anchor.current.value,
          page:queueMode?0:page,pageSize:queueMode?200:pageSize,
          cursor:cursors.current.pages[page],signal:ac.signal})
        .then(r=>{
          if(!queueMode)return r;
          const filtered=area.filterQueueRows(r.rows,
            {range,rangeEnd:anchor.current.value,
             from:filters.from,to:filters.to});
          return {...r,rows:filtered.slice(page*pageSize,page*pageSize+pageSize),
            total:filtered.length,hasMore:(page+1)*pageSize<filtered.length,
            unavailableFilters:[]};
        });
    load
    .then(r=>{
      if(ac.signal.aborted)return;
      setRows(r.rows); setTotal(r.total);
      // Only the default view seeds the revisit paint — a filtered
      // result remembered here would poison the next visit with
      // rows that do not match the (default) filters shown.
      const isDefaultView=mode==='all'&&severity==='All'&&source==='All'
        &&eventType==='All'&&aiReview==='All'&&anomalyStatus==='All'
        &&!q&&range==='24h'&&page===0&&pageSize===50
        &&countActiveFilters(filters)===0;
      if(isDefaultView)remember('page:alerts',{rows:r.rows,total:r.total});
      setHasMore(!!r.hasMore);
      setQueueUnavailable(r.unavailableFilters||[]);
      setCounts(r.bySeverity||r.counts||null);
      setLoadError(r.error||''); setLoading(false);
      if(r.eventTypes?.length){
        setEventTypes(r.eventTypes);
        pageCache.current.eventTypes=r.eventTypes;
      }
      pageCache.current.pages.set(page,{rows:r.rows,hasMore:!!r.hasMore,
        counts:r.bySeverity||r.counts||null});
      pageCache.current.total=r.total;
      while(pageCache.current.pages.size>50){
        const oldest=pageCache.current.pages.keys().next().value;
        if(oldest===undefined)break;
        pageCache.current.pages.delete(oldest);
        setFirstCachedPage(oldest+1);
      }
      if(r.nextCursor)cursors.current.pages[page+1]=r.nextCursor;
      if(r.rows.length&&!r.rows.some(a=>a.i===sel))setSel(r.rows[0].i);
      if(!r.rows.length)setSel(null);
    })
    .catch(e=>{
      if(ac.signal.aborted)return;
      setLoading(false);
      if(/expired/i.test(e.message||'')&&page>0){
        cursors.current={key:'',pages:{}};
        pageCache.current={key:'',pages:new Map(),total:0,eventTypes:['alert']};
        setPagination({key:filterKey,page:0});
        setLoadError('Alert results expired. Restarting from the newest alerts.');
        setRefreshTick(t=>t+1);
        return;
      }
      if(!peek('page:alerts')){setRows([]); setTotal(0);} setHasMore(false);
      setLoadError(e.message||'Unable to load alerts.');
    });
    return ()=>ac.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  },[filterKey,page]);

  const rawA=rows.find(r=>r.i===sel)||rows[0];
  const a=rawA?{...rawA,...(workflow[rawA.id]||{})}:rawA;
  useEffect(()=>{ setDetail(null);
    if(!popupOpen||!a||!a.verdict||mode==='anomalies')return;
    let live=true; api.getAlertVerdict(a.id).then(v=>{if(live&&v)setDetail(v);});
    return ()=>{live=false;}; },[popupOpen,a&&a.id,mode]);

  const autoColumns=activeFilterFields(filters).slice(0,2);
  const extraColumns=(columnChoice??autoColumns)
    .filter(f=>FIELD_DEFS.some(d=>d.field===f)).slice(0,2);
  const toggleColumn=field=>{
    const base=columnChoice??autoColumns;
    const next=base.includes(field)?base.filter(x=>x!==field)
      :[...base,field].slice(-2);
    setColumnChoice(next);
    try{localStorage.setItem('xdr-alert-columns',JSON.stringify(next));}catch{}
  };
  const resetColumns=()=>{
    setColumnChoice(null);
    try{localStorage.removeItem('xdr-alert-columns');}catch{}
  };

  const applyQuickFilter=useCallback((field,value,how,closePopup)=>{
    if(!value)return;
    setFilters(prev=>{
      if(how==='out')return {...prev,
        custom:[...prev.custom,{field,op:'is_not',value:String(value)}]};
      const add=xs=>[...new Set([...xs,String(value)])];
      switch(field){
        case 'agent.name':return {...prev,agents:add(prev.agents)};
        case 'rule.id':return {...prev,ruleIds:add(prev.ruleIds)};
        case 'rule.groups':return {...prev,groups:add(prev.groups)};
        case 'data.srcip':return {...prev,srcIps:add(prev.srcIps)};
        case 'data.dstip':return {...prev,dstIps:add(prev.dstIps)};
        case 'data.srcport':return {...prev,srcPorts:add(prev.srcPorts)};
        case 'data.dstport':return {...prev,dstPorts:add(prev.dstPorts)};
        default:return {...prev,
          custom:[...prev.custom,{field,op:'is',value:String(value)}]};
      }
    });
    setFiltersOpen(true); setRailCollapsed(false);
    if(closePopup)setPopupOpen(false);
    toast(`Filter ${how==='out'?'excluding':'for'} ${value} applied`);
  },[toast]);

  const anyActive=countActiveFilters(filters)>0||severity!=='All'||source!=='All'
    ||eventType!=='All'||aiReview!=='All'||q||range!=='24h';
  const clearAll=()=>{
    debQ.cancel(); // a pending debounce must not resurrect q
    setFilters(EMPTY_ALERT_FILTERS); setSeverity('All'); setSource('All');
    setEventType('All'); setAiReview('All'); setRange('24h');
    setQInput(''); setQ(''); setQFromSeed(false); setAnomalyStatus('All');
    writeAlertsUrlState(EMPTY_ALERT_FILTERS,
      {query:'',source:'All',eventType:'All',severity:'All',
       range:'24h',aiReview:'All'});
    toast('All alert filters cleared');
  };

  // Entering Needs Review: it is a pending queue whose items can
  // be weeks old, so unrelated defaults (24h range, a severity or
  // source picked for the live feed) must not silently empty it —
  // badge count and table total have to agree on entry.
  const toggleNeedsReview=()=>{
    if(aiReview==='Needs review'){setAiReview('All');setRange('24h');return;}
    debQ.cancel();
    setAiReview('Needs review'); setRange('all');
    setSeverity('All'); setSource('All'); setEventType('All');
    setFilters(EMPTY_ALERT_FILTERS); setQInput(''); setQ(''); setQFromSeed(false);
  };
  const showAllQueue=()=>{
    debQ.cancel();
    setRange('all'); setSeverity('All'); setSource('All'); setEventType('All');
    setFilters(EMPTY_ALERT_FILTERS); setQInput(''); setQ(''); setQFromSeed(false);
  };

  const applyPreset=p=>{
    if(p.filters)setFilters(normalizeFilters(p.filters));
    if(p.query!=null){setQInput(p.query);setQ(p.query);setQFromSeed(false);}
    if(p.source)setSource(p.source);
    if(p.eventType)setEventType(p.eventType);
    if(p.severity)setSeverity(p.severity);
    if(p.range)setRange(p.range);
    else if(p.aiReview==='Needs review')setRange('all');
    if(p.aiReview)setAiReview(p.aiReview);
    setMode('all'); setFiltersOpen(true); setRailCollapsed(false);
  };

  const exportRows=()=>{
    const safe=v=>{
      const s=String(v??'');
      const guarded=/^[=+\-@\t\r]/.test(s)?`'${s}`:s;
      return `"${guarded.replaceAll('"','""')}"`;
    };
    const extraDefs=extraColumns.map(f=>FIELD_DEFS.find(d=>d.field===f));
    const header=['severity','title','source','endpoint','time','id',
      ...extraDefs.map(d=>d.label.toLowerCase().replace(/\s+/g,'_'))];
    const csv=[header.join(','),
      ...rows.map(r=>[r.sev,r.title,r.src,r.ep,r.time,r.id,
        ...extraDefs.map(d=>r.fields?.[d.field]||'')].map(safe).join(',')),
    ].join('\n');
    const link=document.createElement('a');
    link.href=URL.createObjectURL(new Blob([csv],{type:'text/csv'}));
    link.download='xdr-alerts.csv';
    link.click();
    URL.revokeObjectURL(link.href);
    toast(`Exported ${rows.length} rows (current page) to CSV`);
  };

  const review=how=>{
    if(!a)return Promise.resolve(false);
    const done=msg=>{toast(msg);setPopupOpen(false);setRefreshTick(t=>t+1);
      return true;};
    if(mode==='anomalies'){
      return api.anomalyFeedback(a.id,how==='confirm'?'confirmed':'dismissed')
        .then(r=>r.ok===false
          ?(toast('Anomaly feedback could not be recorded','err'),false)
          :done(`Anomaly ${how==='confirm'?'confirmed':'dismissed'}`))
        .catch(e=>{toast('Feedback failed: '+e.message,'err');return false;});
    }
    return api.reviewAlert(a.i,how)
      .then(()=>done(how==='confirm'
        ?'Verdict confirmed - analyst feedback saved'
        :'Verdict disputed - sent back to AI queue for re-triage'))
      .catch(e=>{toast('Feedback failed: '+e.message,'err');return false;});
  };

  const pageCount=Math.max(1,Math.ceil(total/pageSize),hasMore?page+2:1);
  const eventOptions=['All',...new Set([...eventTypes,
    ...(eventType!=='All'?[eventType]:[])])];
  const showSource=extraColumns.length===0;

  const sevCounts=counts&&['Critical','High','Medium','Low']
    .some(k=>counts[k]!=null)?counts:null;

  const activeCount=(severity!=='All'?1:0)+(source!=='All'?1:0)
    +(eventType!=='All'?1:0)+(aiReview!=='All'?1:0)+(range!=='24h'?1:0)
    +(q?1:0)+countActiveFilters(filters);
  return <div className="alerts-page">
    <div className={`alerts-layout${railCollapsed?' rail-collapsed':''}`}>
      {mobileRailOpen&&<div className="rail-scrim" onClick={()=>setMobileRailOpen(false)}/>}
      <aside className={`filter-rail${mobileRailOpen?' mobile-open':''}`}
        aria-label="Alert filters">
        <div className="rail-head">
          {!railCollapsed&&<span className="rail-title">Filters
            {activeCount>0&&<span className="bdg">{activeCount}</span>}</span>}
          <button type="button" className="rail-toggle"
            aria-label={railCollapsed?'Expand filters':'Collapse filters'}
            title={railCollapsed?'Expand filters':'Collapse filters'}
            onClick={()=>{toggleRail();setMobileRailOpen(false);}}>
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none"
              stroke="currentColor" strokeWidth="2.2" strokeLinecap="round"
              strokeLinejoin="round" aria-hidden="true">
              {railCollapsed
                ?<path d="M9 5l7 7-7 7"/>
                :<path d="M15 5l-7 7 7 7"/>}
            </svg>
          </button>
        </div>
        {railCollapsed
          ?<div className="rail-icons">
            <button type="button" className="rail-icon-btn"
              aria-label="Open filters" title="Filters"
              onClick={toggleRail}>
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none"
                stroke="currentColor" strokeWidth="1.9" strokeLinecap="round"
                strokeLinejoin="round" aria-hidden="true">
                <path d="M4 5h16l-6.2 7.2V19l-3.6-2v-4.8L4 5z"/>
              </svg>
              {activeCount>0&&<span className="bdg">{activeCount}</span>}
            </button>
            {['Critical','High','Medium','Low'].map(o=>
              <button key={o} type="button"
                className={`rail-icon-btn${severity===o?' on':''}`}
                aria-label={`Severity ${o}`} title={`Severity: ${o}`}
                onClick={()=>setSeverity(severity===o?'All':o)}>
                <span className="dot" style={{background:SEV_DOT[o]}}/>
              </button>)}
            {anyActive&&<button type="button" className="rail-icon-btn danger"
              aria-label="Clear all filters" title="Clear all filters"
              onClick={clearAll}>
              <svg width="15" height="15" viewBox="0 0 24 24" fill="none"
                stroke="currentColor" strokeWidth="2.2" strokeLinecap="round"
                aria-hidden="true"><path d="M5 5l14 14M19 5L5 19"/></svg>
            </button>}
          </div>
          :<div className="rail-body">
            <RailGroup label="View" options={['Alerts','AI Anomalies']}
              value={mode==='anomalies'?'AI Anomalies':'Alerts'}
              onChange={v=>setMode(v==='AI Anomalies'?'anomalies':'all')}/>
            {mode==='all'&&<button type="button"
              aria-pressed={aiReview==='Needs review'}
              className={`deck-toggle rail-wide${aiReview==='Needs review'?' on':''}`}
              onClick={toggleNeedsReview}>
              AI review: Needs review
              {needs>0&&<span className="bdg">{Number(needs).toLocaleString('en-US')}</span>}
            </button>}
            {mode==='anomalies'
              ?<RailGroup label="Status"
                options={['All','Needs review','Confirmed','Dismissed']}
                value={anomalyStatus} onChange={setAnomalyStatus}/>
              :<>
                <RailGroup label="Severity"
                  options={['All','Critical','High','Medium','Low']}
                  value={severity} onChange={setSeverity} counts={sevCounts}/>
                <RailGroup label="Source"
                  options={['All','SIEM','Network Monitor','Network IDS']}
                  value={source} onChange={setSource}/>
                <RailGroup label="Event type" options={eventOptions}
                  value={eventType} onChange={setEventType}/>
                <RailGroup label="Range" grid options={RANGES.map(r=>r[1])}
                  value={RANGES.find(r=>r[0]===range)?.[1]||'24h'}
                  onChange={v=>setRange(RANGES.find(r=>r[1]===v)[0])}/>
              </>}
            {mode==='all'&&<>
              <button type="button" className="rail-custom-btn"
                aria-expanded={filtersOpen}
                onClick={()=>setFiltersOpen(o=>!o)}>
                Custom filters{countActiveFilters(filters)>0
                  ?` (${countActiveFilters(filters)})`:''}
                <span>{filtersOpen?'Hide':'Show'}</span>
              </button>
              <div className="alerts-custom">
                <AlertFilterBar filters={filters} onChange={setFilters}
                  facets={facets} open={filtersOpen} toast={toast}
                  fullState={{query:q,source,eventType,severity,range,aiReview}}
                  onApplyPreset={applyPreset}/></div>
            </>}
            {anyActive&&<button type="button" className="rail-clear"
              onClick={clearAll}>Clear all filters</button>}
            <div className="small mut deck-note">
              Easy search: <span className="mono">rule level=12</span>,{' '}
              <span className="mono">severity=high</span>,{' '}
              <span className="mono">source ip=1.2.3.4</span>,{' '}
              <span className="mono">endpoint=name</span>, or plain words.
              Also: <span className="mono">rule.level:&gt;=10</span>, AND / OR / NOT.
              {queueMode&&' Needs Review queue filters apply to the pending queue set.'}
              {mode==='all'&&source!=='All'&&source!=='SIEM'
                &&' Facet values come from the SIEM index; agent, MITRE and parser filters match nothing on network events.'}
            </div>
          </div>}
      </aside>
      <div className="alerts-main">
        <div className="alerts-headrow">
          <div style={{minWidth:0}}>
            <h1>Alert &amp; Event Explorer</h1>
            <div className="sub">Filters apply to the whole dataset first, then paging. Click an alert for its detail popup.</div>
          </div>
          <span className="small mut" style={{whiteSpace:'nowrap'}}>
            {loading?'Loading...':queueMode
              ?(needs>total
                ?`${total} of ${needs} pending in queue (filters applied)`
                :`${total} pending in queue`)
              :`${Number(total).toLocaleString('en-US')} results, page ${page+1}/${pageCount}`}
          </span>
        </div>
        <div className="alerts-searchrow">
          <span className="rail-mobile-btn"><Btn sm onClick={()=>setMobileRailOpen(true)}>
            Filters{activeCount>0?` (${activeCount})`:''}</Btn></span>
          <span className="input">
            <span className="mut small" style={{whiteSpace:'nowrap'}}>Search&nbsp;</span>
            <input className="realinput" style={{flex:1,minWidth:0}}
              placeholder="Search: rule level=12, severity=high, source ip=1.2.3.4, or plain words"
              value={qInput}
              onChange={e=>{setQInput(e.target.value);setQFromSeed(false);debQ(e.target.value);}}/></span>
          <Btn sm onClick={exportRows} disabled={!rows.length}>Export CSV</Btn>
          {mode==='all'&&<span className="columns-wrap">
            <Btn sm onClick={()=>setColumnsOpen(o=>!o)}>Columns</Btn>
            {columnsOpen&&<div className="columns-pop">
              <p className="small mut" style={{lineHeight:1.55,marginBottom:10}}>
                Show up to 2 extra columns. By default they follow your active
                filters and replace the Source column.</p>
              {FIELD_DEFS.map(d=><label key={d.field} className="ms-opt">
                <input type="checkbox" checked={extraColumns.includes(d.field)}
                  onChange={()=>toggleColumn(d.field)}/>{d.label}
              </label>)}
              <Btn sm ghost style={{marginTop:10}} onClick={resetColumns}>
                Auto (from filters)</Btn>
            </div>}
          </span>}
          {anyActive&&<button type="button" className="chip-clear"
            style={{color:'var(--red)',fontWeight:700,whiteSpace:'nowrap'}}
            onClick={clearAll}>Clear all</button>}
        </div>
      {queueMode&&queueUnavailable.length>0&&
        <Card style={{marginBottom:14,borderColor:'rgba(251,191,36,.55)',flex:'0 0 auto'}}
          data-testid="queue-unavailable">
          <span className="small" style={{lineHeight:1.6}}>
            <b>Not applied to the Needs Review queue:</b>{' '}
            {queueUnavailable.join(', ')}. The queue record returned by the
            backend does not include these fields, so they cannot filter this
            list. All other active filters above are applied. Clear those
            filters or leave the queue to search the full alert dataset.</span>
        </Card>}
      {loadError&&<Card style={{marginBottom:14,borderColor:'rgba(248,113,113,.5)',flex:'0 0 auto'}}>
        <span style={{color:'var(--red)',fontWeight:650}}>{loadError}</span>
      </Card>}

      <div className="alerts-split no-drawer">
      <div style={{minWidth:0,display:'flex',flexDirection:'column',minHeight:0}}>
      <Card className="alerts-listcard">
        <div className="alerts-scroll" data-testid="alerts-scroll">
        <table><thead><tr>
          <th style={{width:104}}>Severity</th><th>Detection</th>
          {showSource&&<th style={{width:130}}>Source</th>}
          <th style={{width:190}}>Endpoint</th>
          {extraColumns.map(f=><th key={f} style={{width:140}}>
            {FIELD_DEFS.find(d=>d.field===f).label}</th>)}
          <th style={{width:150}}>Time (PKT)</th>
          <th style={{width:190}}>AI Analyst notes</th>
          <th style={{width:150}}>AI Verdict</th></tr></thead>
        <tbody>
          {rows.length?rows.map(r=>{
            const w=workflow[r.id]||{};
            const wfStatus=w.status||r.workflowStatus||
              (r.status&&r.status!=='Reviewed'?r.status:null);
            const wfAssignee=w.assignee!==undefined?w.assignee:r.assignee;
            const wfTags=w.tags||r.tags;
            return <tr key={r.i} data-alert-id={r.i}
                className={`rowh${a&&r.i===a.i?' sel':''}`}
                style={{cursor:'pointer'}}
                onClick={()=>{setSel(r.i);setPopupOpen(true);}}>
              <td><Sev s={r.sev}/></td>
              <td><div style={{fontWeight:600,lineHeight:1.4}}>{r.title}</div>
                <div className="small mut mono" style={{marginTop:3}}>{r.id}</div>
                {(wfStatus&&wfStatus!=='Open'||wfAssignee||wfTags?.length)&&
                  <div className="small mut" style={{marginTop:3}}>
                    {[wfStatus&&wfStatus!=='Open'?wfStatus:null,
                      wfAssignee?`Assignee: ${area.assigneeLabel(wfAssignee,users)}`:null,
                      wfTags?.length?`Tags: ${wfTags.join(', ')}`:null]
                      .filter(Boolean).join(' | ')}</div>}</td>
              {showSource&&<td className="mut">{r.src}</td>}
              <td className="mono small">{r.ep}
                {mode==='all'&&r.src==='SIEM'&&<span className="qf-btns">
                  <button type="button" title="Filter for this agent"
                    onClick={e=>{e.stopPropagation();
                      applyQuickFilter('agent.name',r.ep,'for');}}>+</button>
                  <button type="button" title="Filter out this agent"
                    onClick={e=>{e.stopPropagation();
                      applyQuickFilter('agent.name',r.ep,'out');}}>-</button>
                </span>}</td>
              {extraColumns.map(f=><td key={f} className="mono small"
                title={r.fields?.[f]||''}>{r.fields?.[f]||'-'}</td>)}
              <td className="small" style={{lineHeight:1.45}}>
                {String(r.time).replace(', ',',\n').split('\n')
                  .map((p,i)=><div key={i}>{p}</div>)}</td>
              <td className="small mut" title={r.note||''}
                style={{maxWidth:190,lineHeight:1.45,overflowWrap:'anywhere',
                  display:'-webkit-box',WebkitLineClamp:3,
                  WebkitBoxOrient:'vertical',overflow:'hidden'}}>
                {r.note||'-'}</td>
              <td>{r.status==='Reviewed'||r.reviewed
                   ?<Pill cls="p-ok">Reviewed</Pill>
                   :r.verdict?<VerdictPill r={r}/>
                   :<span className="mut">-</span>}</td></tr>;})
          :<tr><td colSpan={9} className="mut" style={{textAlign:'center',padding:26}}>
              {loading?'Loading alerts...'
                :queueMode&&needs>0
                ?<>{needs} alerts are pending review, but none match the
                    current filters (queue items can be weeks old — check
                    the Range).{' '}
                  <a href="#alerts" onClick={e=>{e.preventDefault();showAllQueue();}}>
                    Show all {needs} pending</a></>
                :<>No alerts match these filters.{' '}
                  <a href="#alerts" onClick={e=>{e.preventDefault();clearAll();}}>
                    Clear all filters</a></>}
            </td></tr>}
        </tbody></table>
        </div>
        <div className="alerts-pager">
          <span className="small mut">
            {Number(total).toLocaleString('en-US')} results, page {page+1}/{pageCount}
            {cursorMode?', cursor paging':''}</span>
          <span style={{marginLeft:'auto',display:'flex',gap:8,alignItems:'center'}}>
            <span className="small mut">Per page</span>
            {[25,50,100].map(n=><Chip key={n} on={pageSize===n}
              onClick={()=>setPageSize(n)}>{n}</Chip>)}
            <Btn sm ghost disabled={page<=(cursorMode?firstCachedPage:0)}
              onClick={()=>setPage(page-1)}>Prev</Btn>
            <Btn sm ghost disabled={!hasMore&&page>=pageCount-1}
              onClick={()=>setPage(page+1)}>Next</Btn>
          </span>
        </div>
      </Card>
      </div>
      </div>
      </div>
    </div>
      {popupOpen&&a&&<AlertPopup key={a.id} a={a} detail={detail} mode={mode}
        demo={demo} user={meUser||ctxUser} users={users} usersError={usersError}
        toast={toast} onClose={()=>setPopupOpen(false)} onReview={review}
        onQuickFilter={applyQuickFilter}
        onWorkflowSaved={(id,saved)=>setWorkflow(w=>
          ({...w,[id]:{...(w[id]||{}),...saved}}))}/>}
  </div>;
}

const POPUP_CSS=`
.alert-popup-overlay{position:fixed;inset:0;z-index:170;background:rgba(4,8,18,.74);
 backdrop-filter:blur(3px);display:flex;align-items:center;justify-content:center;padding:22px}
.alert-popup{background:var(--panel);border:1px solid var(--border2);border-radius:16px;
 width:min(1020px,96vw);max-height:calc(100dvh - 44px);display:flex;flex-direction:column;
 box-shadow:0 30px 90px rgba(0,0,0,.65);overflow:hidden}
.alert-popup-head{flex:0 0 auto;padding:20px 24px 14px;border-bottom:1px solid var(--border)}
.alert-popup-body{flex:1 1 auto;min-height:0;overflow-y:auto;scrollbar-width:thin;
 padding:6px 24px 24px}
.alert-popup-foot{flex:0 0 auto;padding:14px 24px;border-top:1px solid var(--border);
 display:flex;align-items:center;gap:10px;flex-wrap:wrap}
.alert-popup-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));
 gap:2px 28px}
.alert-popup ul{margin-left:16px;color:#c4d0e4;font-size:13px;line-height:1.55}
.alert-popup li{margin-bottom:5px}
.alert-confirm-overlay{position:fixed;inset:0;z-index:180;background:rgba(4,8,18,.66);
 display:flex;align-items:center;justify-content:center;padding:18px}
.alert-confirm{background:var(--panel);border:1px solid var(--border2);border-radius:14px;
 width:min(520px,94vw);max-height:calc(100dvh - 36px);overflow-y:auto;padding:22px;
 box-shadow:0 30px 80px rgba(0,0,0,.65)}
@media(max-width:760px){
 .alert-popup-overlay{padding:0}
 .alert-popup{width:100vw;max-height:100dvh;height:100dvh;border-radius:0;border:none}
 .alert-popup-head{padding:16px 16px 12px}
 .alert-popup-body{padding:4px 16px 20px}
 .alert-popup-foot{padding:12px 16px}
}`;

const CloseIcon=()=><svg width="16" height="16" viewBox="0 0 24 24" fill="none"
  stroke="currentColor" strokeWidth="2.2" aria-hidden="true">
  <path d="M5 5l14 14M19 5L5 19"/></svg>;

// Centered detail popup (Titan 2026-12-21: alert tap opens a window
// like the old dashboard). Own internal scroll; the list behind it
// keeps its scroll position and selected row.
function AlertPopup({a,detail,mode,demo,user,users,usersError,toast,
    onClose,onReview,onQuickFilter,onWorkflowSaved}){
  const statusKnown=a.workflowStatus!==undefined||
    (a.status&&a.status!=='Reviewed');
  const assigneeKnown=a.assignee!==undefined;
  const tagsKnown=Array.isArray(a.tags);
  const initStatus=statusKnown?(a.workflowStatus||a.status):'';
  const initAssignee=assigneeKnown?(a.assignee||''):'__keep';
  const initTags=tagsKnown?a.tags:[];
  const [status,setStatus]=useState(initStatus);
  const [assignee,setAssignee]=useState(initAssignee);
  const [tagsText,setTagsText]=useState(initTags.join(', '));
  const [tagsTouched,setTagsTouched]=useState(false);
  const [saving,setSaving]=useState(false);
  const [related,setRelated]=useState(null);
  const [intelCorr,setIntelCorr]=useState(null);
  const [intelCorrError,setIntelCorrError]=useState('');
  const [relatedError,setRelatedError]=useState('');
  const [client,setClient]=useState(null);
  const [confirmKind,setConfirmKind]=useState('');
  const [reason,setReason]=useState('');
  const [actionBusy,setActionBusy]=useState(false);
  const [actionResult,setActionResult]=useState('');
  const [caseOpen,setCaseOpen]=useState(false);
  const [catalog,setCatalog]=useState(null);
  const [caseForm,setCaseForm]=useState({title:a.title,classificationId:'',
    classification:'Unclassified',
    assignee:assigneeKnown?(a.assignee||''):'',
    notes:(a.ev||[]).join('\n')});
  const [caseBusy,setCaseBusy]=useState(false);
  const [createdCase,setCreatedCase]=useState('');
  const closeRef=useRef(null);

  const canUpdate=!demo&&area.hasPerm(user,'alert:update');
  const canAssign=!demo&&area.hasPerm(user,'case:assign');
  const canCase=!demo&&area.hasPerm(user,'case:write');
  const canTriage=!demo&&area.hasPerm(user,'investigation:run');
  const canQuarantine=!demo&&area.hasPerm(user,'endpoint:respond');
  const isAlert=mode!=='anomalies';

  useEffect(()=>{ closeRef.current?.focus(); },[]);
  useEffect(()=>{
    const h=e=>{if(e.key==='Escape'){e.stopPropagation();
      if(confirmKind)setConfirmKind('');else onClose();}};
    addEventListener('keydown',h,true);
    return ()=>removeEventListener('keydown',h,true);
  },[confirmKind,onClose]);
  useEffect(()=>{ if(demo||!isAlert)return; let live=true;
    area.getRelatedEvents(a)
      .then(r=>{if(live)setRelated(r);})
      .catch(e=>{if(live)setRelatedError(e.message);});
    area.resolveForensicsClient(a.ep)
      .then(r=>{if(live)setClient(r);})
      .catch(e=>{if(live)setClient({clientId:null,error:e.message});});
    return ()=>{live=false;};
    // eslint-disable-next-line react-hooks/exhaustive-deps
  },[a.id]);
  useEffect(()=>{ let live=true;
    const f=a.fields||{};
    const values=[...new Set([a.srcIp,a.dstIp,f['data.srcip'],f['data.dstip'],
      f['data.domain'],f['data.url'],f['data.hash'],f['data.sha256'],
      f['data.md5'],f['dns.query'],f['http.hostname'],f['http.url']]
      .filter(v=>v&&v!=='-'&&String(v).length>=4).map(String))].slice(0,10);
    if(!values.length){ setIntelCorr({results:[],none:true}); return; }
    correlateIntel(values,{source:'alert-popup',alertRef:String(a.id)})
      .then(r=>{if(live)setIntelCorr(r);})
      .catch(e=>{if(live)setIntelCorrError(e.message);});
    return ()=>{live=false;};
    // eslint-disable-next-line react-hooks/exhaustive-deps
  },[a.id]);
  useEffect(()=>{ if(!caseOpen||demo||catalog)return; let live=true;
    area.getCaseCatalog().then(r=>{if(live)setCatalog(r);});
    return ()=>{live=false;}; },[caseOpen,demo,catalog]);

  const saveWorkflow=async()=>{
    const tags=tagsTouched
      ?tagsText.split(',').map(t=>t.trim()).filter(Boolean):initTags;
    const payload=area.buildAlertUpdate(
      {status:initStatus,assignee:initAssignee,tags:initTags},
      {status,assignee,tags});
    if(!Object.keys(payload).length){toast('No workflow changes to save');return;}
    if(payload.assignee!==undefined&&!canAssign){
      toast('Assigning requires the case assign permission','err');return;}
    setSaving(true);
    try{
      const saved=await area.updateAlert(a.id,payload);
      const overlay={};
      const newStatus=saved.status??payload.status;
      if(newStatus!==undefined){overlay.status=newStatus;
        overlay.workflowStatus=newStatus;}
      const newAssignee=saved.assignee!==undefined?saved.assignee:payload.assignee;
      if(newAssignee!==undefined)overlay.assignee=newAssignee;
      const newTags=saved.tags||payload.tags;
      if(newTags!==undefined)overlay.tags=newTags;
      onWorkflowSaved(a.id,overlay);
      toast('Alert workflow saved and audit logged');
    }catch(e){toast('Alert update failed: '+e.message,'err');}
    finally{setSaving(false);}
  };

  const runResponse=async()=>{
    if(!client?.clientId)return;
    setActionBusy(true); setActionResult('');
    try{
      const r=confirmKind==='triage'
        ?await area.collectTriage(client.clientId)
        :await area.quarantine(client.clientId,
            reason.trim()||`Alert ${a.id}: ${a.title}`);
      if(r.error)throw new Error(area.sanitize(r.error));
      const label=confirmKind==='triage'?'Quick triage':'Quarantine';
      setActionResult(r.flowId
        ?`${label} started on ${a.ep}. Flow ${r.flowId}.`
        :`${label} submitted for ${a.ep}.`);
      toast(`${label} submitted for ${a.ep}`);
      setConfirmKind('');
    }catch(e){
      setActionResult(`Action failed: ${e.message}`);
      toast('Action failed: '+e.message,'err');
    }finally{setActionBusy(false);}
  };
  const checkFlow=async()=>{
    const m=actionResult.match(/Flow (\S+)\./);
    if(!m||!client?.clientId)return;
    try{
      const r=await area.flowStatus(client.clientId,m[1]);
      if(r.error)throw new Error(area.sanitize(r.error));
      setActionResult(`Flow ${m[1]} state: ${r.state||'unknown'}`+
        `${r.finished?', finished':', still running'}`+
        `${r.totalRows!=null?`, ${r.totalRows} rows collected`:''}.`);
    }catch(e){toast('Flow status failed: '+e.message,'err');}
  };

  const createCase=async()=>{
    if(!caseForm.title.trim()){toast('Case title required','err');return;}
    setCaseBusy(true);
    try{
      const r=await area.createCase({title:caseForm.title,severity:a.sev,
        classificationId:caseForm.classificationId||undefined,
        classification:caseForm.classification,
        assignee:caseForm.assignee||undefined,
        description:caseForm.notes,alertIds:[a.id]});
      const id=r.item?.id||'';
      setCreatedCase(id?`Case #${id} created from this alert.`:'Case created from this alert.');
      toast(id?`Case #${id} created`:'Case created');
      if(r.warning)toast(`Saved locally only: ${r.warning}`,'err');
    }catch(e){toast('Case creation failed: '+e.message,'err');}
    finally{setCaseBusy(false);}
  };

  const f=a.fields||{};
  const fieldRows=[
    ['Endpoint',a.ep],['Source',a.src],['Severity',a.sev],
    ['Detection rule',a.rule],['Event type',a.eventType],
    ['Time (PKT)',a.time],['Agent',f['agent.name']],
    ['Agent ID',f['agent.id']],['Rule level',f['rule.level']],
    ['Rule groups',f['rule.groups']],
    ['MITRE tactic',f['rule.mitre.tactic']],
    ['MITRE technique',f['rule.mitre.technique']||a.mitre],
    ['MITRE technique ID',f['rule.mitre.id']],
    ['Parser / Decoder',f['decoder.name']],
    ['Source IP',a.srcIp||f['data.srcip']],
    ['Destination IP',a.dstIp||f['data.dstip']],
    ['Source port',a.srcPort||f['data.srcport']],
    ['Destination port',a.dstPort||f['data.dstport']],
    ['Location',f['location']],['Management server',f['manager.name']],
    ['Workflow status',status||null],
    ['Assignee',assignee==='__keep'?null:area.assigneeLabel(assignee,users)],
    ['Tags',tagsTouched?(tagsText||'None')
      :tagsKnown?(initTags.join(', ')||'None'):null],
  ];
  const evidence=detail?.body?.findings?.length
    ?detail.body.findings.map(x=>x.claim)
    :detail?.body?.summary?[detail.body.summary,...(a.ev||[]).slice(1)]:(a.ev||[]);
  const gaps=detail?.body?.data_gaps?.length?detail.body.data_gaps:(a.gaps||[]);
  const actions=detail?.body?.recommended_actions?.length
    ?detail.body.recommended_actions:(a.act||[]);
  const listOrNone=xs=>xs?.length
    ?<ul>{xs.map((e,i)=><li key={i}>{e}</li>)}</ul>
    :<p className="small mut">Unavailable in this record.</p>;

  // Portal: .content creates a stacking context under the bottom
  // bar, so an in-tree fixed overlay would render beneath it.
  return createPortal(<>
  <style>{POPUP_CSS}</style>
  <div className="alert-popup-overlay" data-testid="alert-popup-overlay"
    onMouseDown={e=>{if(e.target===e.currentTarget)onClose();}}>
    <section className="alert-popup" role="dialog" aria-modal="true"
      aria-label="Alert detail" data-testid="alert-popup">
      <header className="alert-popup-head">
        <div style={{display:'flex',justifyContent:'space-between',
          alignItems:'flex-start',gap:14}}>
          <div style={{minWidth:0}}>
            <div style={{display:'flex',gap:9,alignItems:'center',flexWrap:'wrap'}}>
              <Sev s={a.sev}/><Pill cls="p-mut">{a.src}</Pill>
              {(a.status==='Reviewed'||a.reviewed)&&<Pill cls="p-ok">Reviewed</Pill>}
            </div>
            <h2 style={{fontSize:19,lineHeight:1.4,marginTop:11}}>{a.title}</h2>
            <div className="small mut mono" style={{marginTop:7,wordBreak:'break-all'}}>
              {a.id} | Rule {a.rule} | {a.ep} | {a.time} PKT</div>
          </div>
          <button type="button" ref={closeRef} className="xbtn"
            aria-label="Close alert detail" onClick={onClose}
            style={{background:'none',border:'none',cursor:'pointer',
              color:'var(--muted)',padding:6,flex:'0 0 auto'}}>
            <CloseIcon/></button>
        </div>
      </header>
      <div className="alert-popup-body" data-testid="alert-popup-body">
        <div className="sect">AI verdict</div>
        {a.verdict?<div style={{display:'flex',gap:9,alignItems:'center',flexWrap:'wrap'}}>
            <VerdictPill r={a} style={{fontSize:12.5,padding:'4px 13px'}}/>
            {aiFailed(a)&&<span className="small mut">{AI_FAIL_TIP}</span>}
            <Pill cls="p-mut"><span className="mono">AI Analyst</span></Pill>
            {a.mitre&&<Pill cls="p-teal">MITRE {a.mitre}</Pill>}</div>
          :<div className="small mut">
            {mode==='anomalies'?'No AI verdict on this anomaly record.'
              :'No AI verdict on this alert record.'}
            {a.mitre&&<> <Pill cls="p-teal">MITRE {a.mitre}</Pill></>}</div>}
        <div className="sect">Intel correlation</div>
        {intelCorrError
          ?<p className="small mut" style={{lineHeight:1.6}}>
            Intel correlation unavailable: {intelCorrError}</p>
          :intelCorr===null
            ?<p className="small mut">Checking alert indicators against
              the intel platform...</p>
            :intelCorr.none
              ?<p className="small mut">This alert carries no IP, domain,
                URL or hash indicator to correlate.</p>
              :intelCorr.results.map(r=><div key={r.value}
                  className="small" style={{marginBottom:9}}>
                <span className="mono"><b>{r.value}</b></span>{' '}
                {r.matched?<Pill cls="p-crit">Intel match</Pill>
                  :<Pill cls="p-mut">No intel match</Pill>}
                {demo&&<>{' '}<Pill cls="p-med">Demo</Pill></>}
                {r.matches.map((m,i)=><div key={i} className="mut"
                    style={{marginLeft:14,marginTop:5,lineHeight:1.6}}>
                  {m.attribute.type} indicator in event
                  #{m.attribute.eventId}
                  {m.event?' — '+m.event.info:''}
                  {m.event?.published?' (published)':''} · confidence{' '}
                  {m.confidence.label} {m.confidence.score}%
                  ({m.confidence.basis})
                  {m.campaignOrActor?.length>0
                    ?' · campaign/actor: '+m.campaignOrActor.join(', '):''}
                </div>)}
              </div>)}
        <div className="sect">Evidence</div>
        {listOrNone(evidence)}
        <div className="sect">Data gaps</div>
        {listOrNone(gaps)}
        <div className="sect">Recommended actions</div>
        {listOrNone(actions)}

        <div className="sect">Alert fields</div>
        <div className="alert-popup-grid">
          {fieldRows.map(([k,v])=><div className="kv" key={k}>
            <span className="k">{k}</span>
            <span style={{textAlign:'right',wordBreak:'break-word'}}>
              {v===null||v===undefined||v===''||v==='-'
                ?<span className="mut">Unavailable</span>:String(v)}</span>
          </div>)}
        </div>
        {(!statusKnown||!assigneeKnown||!tagsKnown)&&isAlert&&
          <p className="small mut" style={{lineHeight:1.6,marginTop:8}}>
            Some workflow fields are not included in the list record for this
            alert, so they show as unavailable above. Setting them below
            saves the real value to the backend.</p>}

        {isAlert&&mode==='all'&&a.src==='SIEM'&&<>
          <div className="sect">Quick filters</div>
          <div>
            {[['agent.name','Agent',a.ep],['rule.id','Rule',a.rule],
              ['data.srcip','Source IP',a.srcIp],['data.dstip','Destination IP',a.dstIp],
              ['data.srcport','Source port',a.srcPort?String(a.srcPort):''],
              ['data.dstport','Destination port',a.dstPort?String(a.dstPort):''],
              ...(a.ruleGroups||[]).map(g=>['rule.groups','Group',g])]
              .filter(([, ,v])=>v&&v!=='-')
              .map(([field,label,value])=>
                <span key={`${field}-${value}`} className="qf-item">
                  <span>{label}: {value}</span>
                  <button type="button" title={`Filter for ${value}`}
                    onClick={()=>onQuickFilter(field,value,'for',true)}>+</button>
                  <button type="button" title={`Filter out ${value}`}
                    onClick={()=>onQuickFilter(field,value,'out',true)}>-</button>
                </span>)}
          </div>
        </>}

        {!isAlert&&<p className="small mut" style={{lineHeight:1.6,marginTop:16}}>
          Anomaly records use the confirm or dismiss feedback below. Alert
          workflow, case creation and endpoint response actions apply to
          alerts, not anomaly records.</p>}
        {isAlert&&<>
        <div className="sect">Analyst workflow</div>
        {demo
          ?<p className="small mut" style={{lineHeight:1.6}}>
            Demo mode: live workflow, case and response actions are disabled
            for sample data.</p>
          :<>
          <div className="alert-popup-grid">
            <label className="small mut" style={{fontWeight:600}}>Status
              <select className="input realinput" style={{marginTop:6,width:'100%'}}
                value={status} disabled={!canUpdate}
                onChange={e=>setStatus(e.target.value)}>
                {!statusKnown&&<option value="">Unavailable - choose to set</option>}
                {area.ALERT_STATUSES.map(s=><option key={s} value={s}>{s}</option>)}
                {statusKnown&&!area.ALERT_STATUSES.includes(initStatus)&&
                  <option value={initStatus}>{initStatus}</option>}
              </select></label>
            <label className="small mut" style={{fontWeight:600}}>Assignee
              <select className="input realinput" style={{marginTop:6,width:'100%'}}
                value={assignee} disabled={!canAssign}
                onChange={e=>setAssignee(e.target.value)}>
                {!assigneeKnown&&<option value="__keep">Unavailable - leave unchanged</option>}
                <option value="">Unassigned</option>
                {assigneeKnown&&a.assignee&&
                  !users.some(u=>u.id===String(a.assignee))&&
                  <option value={a.assignee}>
                    {area.assigneeLabel(a.assignee,users)} (current)</option>}
                {users.map(u=><option key={u.id} value={u.id}>
                  {u.displayName} - {u.role}</option>)}
              </select></label>
            <label className="small mut" style={{fontWeight:600}}>Tags (comma separated)
              <input className="input" style={{marginTop:6,width:'100%'}}
                value={tagsText} disabled={!canUpdate}
                placeholder={tagsKnown?'e.g. phishing, priority':'Unavailable - type to set'}
                onChange={e=>{setTagsText(e.target.value);setTagsTouched(true);}}/></label>
          </div>
          {usersError&&<p className="small mut" style={{lineHeight:1.6,marginTop:8}}>
            {usersError}</p>}
          {!canUpdate&&<p className="small mut" style={{lineHeight:1.6,marginTop:8}}>
            Your role does not include the alert update permission, so status
            and tags are read-only.</p>}
          {!canAssign&&<p className="small mut" style={{lineHeight:1.6,marginTop:4}}>
            Assigning requires the case assign permission.</p>}
          <div style={{display:'flex',gap:9,marginTop:12,flexWrap:'wrap'}}>
            <Btn grad sm disabled={saving||(!canUpdate&&!canAssign)}
              onClick={saveWorkflow}>
              {saving?'Saving...':'Save workflow'}</Btn>
            <Btn sm disabled={!canCase||!!createdCase}
              title={canCase?'Create a case from this alert'
                :'Requires the case write permission'}
              onClick={()=>setCaseOpen(o=>!o)}>
              {createdCase?'Case created':'Create case from alert'}</Btn>
          </div>
          {createdCase&&<p className="small" style={{marginTop:9}}>{createdCase}</p>}
          {caseOpen&&!createdCase&&<div style={{marginTop:14}}>
            <label className="small mut" style={{fontWeight:600}}>Case title
              <input className="input" style={{margin:'6px 0 12px',width:'100%'}}
                value={caseForm.title}
                onChange={e=>setCaseForm({...caseForm,title:e.target.value})}/></label>
            <div className="alert-popup-grid">
              <label className="small mut" style={{fontWeight:600}}>Classification
                <select className="input realinput" style={{marginTop:6,width:'100%'}}
                  value={caseForm.classificationId}
                  onChange={e=>{
                    const opt=(catalog?.classifications||[])
                      .find(c=>String(c.id)===e.target.value);
                    setCaseForm({...caseForm,classificationId:e.target.value,
                      classification:opt?opt.label:'Unclassified'});}}>
                  <option value="">Unclassified</option>
                  {(catalog?.classifications||[]).map(c=>
                    <option key={c.id} value={c.id}>{c.label}</option>)}
                </select></label>
              <label className="small mut" style={{fontWeight:600}}>Assignee
                <select className="input realinput" style={{marginTop:6,width:'100%'}}
                  value={caseForm.assignee} disabled={!canAssign}
                  onChange={e=>setCaseForm({...caseForm,assignee:e.target.value})}>
                  <option value="">Unassigned</option>
                  {users.map(u=><option key={u.id} value={u.id}>
                    {u.displayName} - {u.role}</option>)}
                </select></label>
              <div className="kv"><span className="k">Severity</span>
                <span>{a.sev} (from alert)</span></div>
            </div>
            {catalog?.error&&<p className="small mut" style={{marginTop:8,lineHeight:1.6}}>
              Classification catalog unavailable: {catalog.error}</p>}
            <label className="small mut" style={{fontWeight:600,display:'block',marginTop:12}}>
              Case notes
              <textarea className="input" rows="4"
                style={{margin:'6px 0 12px',width:'100%'}}
                value={caseForm.notes}
                onChange={e=>setCaseForm({...caseForm,notes:e.target.value})}/></label>
            <Btn grad sm disabled={caseBusy} onClick={createCase}>
              {caseBusy?'Creating...':'Create case'}</Btn>
          </div>}

          <div className="sect">Endpoint response</div>
          <p className="small mut" style={{lineHeight:1.6}}>
            {client===null?'Checking Endpoint Forensics enrollment for this endpoint...'
              :client.clientId
                ?`Endpoint Forensics client matched by ${client.matchedBy}: ${client.clientId}`
                :client.error}</p>
          <div style={{display:'flex',gap:9,marginTop:10,flexWrap:'wrap'}}>
            <Btn sm disabled={!canTriage||!client?.clientId}
              title={canTriage?'Collect a quick triage package from this endpoint'
                :'Requires the investigation permission'}
              onClick={()=>setConfirmKind('triage')}>Quick triage</Btn>
            <Btn sm disabled={!canQuarantine||!client?.clientId}
              title={canQuarantine?'Isolate this endpoint from the network'
                :'Requires the endpoint response permission'}
              onClick={()=>setConfirmKind('quarantine')}>Quarantine endpoint</Btn>
            {/Flow \S+\./.test(actionResult)&&
              <Btn sm ghost onClick={checkFlow}>Check flow status</Btn>}
          </div>
          {actionResult&&<p className="small" style={{marginTop:10,lineHeight:1.6}}>
            {actionResult}</p>}

          <div className="sect">Related events</div>
          {relatedError
            ?<p className="small mut" style={{lineHeight:1.6}}>
              Related events unavailable: {relatedError}</p>
            :related===null
              ?<p className="small mut">Finding related records...</p>
              :<>
                <p className="small mut" style={{lineHeight:1.6}}>
                  {related.total} related event{related.total===1?'':'s'} matched
                  by shared identity within 30 minutes of this alert
                  (searched 24 hours either side of the alert time).</p>
                {related.items.length>0&&<table style={{marginTop:8}}><tbody>
                  {related.items.slice(0,12).map(x=><tr key={x.id}>
                    <td style={{width:92}}>{['Critical','High','Medium','Low']
                      .includes(x.severity)?<Sev s={x.severity}/>
                      :<Pill cls="p-mut">{x.severity}</Pill>}</td>
                    <td><div style={{fontWeight:600,lineHeight:1.4}}>{x.title}</div>
                      <div className="small mut" style={{marginTop:2}}>
                        {x.source} | {x.endpoint} | {x.time} PKT</div></td>
                  </tr>)}
                </tbody></table>}
              </>}
          </>}
        </>}
      </div>
      <footer className="alert-popup-foot">
        {/* A9: Confirm/Dispute judge an AI verdict — with no verdict
            there is nothing to confirm or dispute, so hide them
            (anomaly feedback stays: it judges the anomaly itself). */}
        {(mode==='anomalies'||(a.verdict&&!aiFailed(a)))?<>
        <span className="small mut" style={{fontWeight:600}}>
          {mode==='anomalies'?'Anomaly feedback:':'Analyst feedback:'}</span>
        <Btn grad sm style={{marginLeft:'auto'}} onClick={()=>onReview('confirm')}>
          {mode==='anomalies'?'Confirm anomaly':'Confirm verdict'}</Btn>
        <Btn ghost sm onClick={()=>onReview('dispute')}>
          {mode==='anomalies'?'Dismiss':'Dispute'}</Btn>
        </>:<span className="small mut" style={{fontWeight:600}}>
          {aiFailed(a)
            ?'AI analysis failed — review this alert manually.'
            :'No AI verdict on this alert — nothing to confirm or dispute yet.'}
          </span>}
        <Btn ghost sm style={{marginLeft:'auto'}} onClick={onClose}>Close</Btn>
      </footer>
    </section>
  </div>
  {confirmKind&&<div className="alert-confirm-overlay"
    onMouseDown={e=>{if(e.target===e.currentTarget&&!actionBusy)setConfirmKind('');}}>
    <section className="alert-confirm" role="alertdialog" aria-modal="true"
      aria-label={confirmKind==='triage'?'Confirm quick triage':'Confirm quarantine'}>
      <div style={{display:'flex',gap:10,alignItems:'center'}}>
        <span style={{color:'var(--teal)',display:'inline-flex'}}>
          <Icon name="endpoints"/></span>
        <h3 style={{fontSize:16}}>
          {confirmKind==='triage'?'Run quick triage?':'Quarantine this endpoint?'}</h3>
      </div>
      <p className="small" style={{lineHeight:1.65,marginTop:12}}>
        {confirmKind==='triage'
          ?`Collect a quick triage package from ${a.ep} through Endpoint Forensics. This reads endpoint data and does not isolate the host.`
          :`Isolate ${a.ep} from the network through Endpoint Forensics. This is a destructive response action and will cut the endpoint off until it is released.`}
      </p>
      {confirmKind==='quarantine'&&
        <label className="small mut" style={{fontWeight:600,display:'block',marginTop:12}}>
          Reason (audit logged)
          <input className="input" style={{marginTop:6,width:'100%'}} value={reason}
            placeholder={`Alert ${a.id}`}
            onChange={e=>setReason(e.target.value)}/></label>}
      <div style={{display:'flex',gap:9,marginTop:18,justifyContent:'flex-end'}}>
        <Btn ghost sm disabled={actionBusy} onClick={()=>setConfirmKind('')}>Cancel</Btn>
        <Btn grad sm disabled={actionBusy} onClick={runResponse}>
          {actionBusy?'Submitting...'
            :confirmKind==='triage'?'Run quick triage':'Quarantine endpoint'}</Btn>
      </div>
    </section>
  </div>}
  </>,document.body);
}
