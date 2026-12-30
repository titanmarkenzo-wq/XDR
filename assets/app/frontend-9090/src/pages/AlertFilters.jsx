import React,{useEffect,useRef,useState} from 'react';
import {Btn,Chip,Icon} from '../components/ui.jsx';

// Alerts filter system restored from the old console: structured
// backend filters (allowlisted fields), active-filter chips, saved
// presets in localStorage and URL sync. Generic labels only.

// Custom-range times are PKT wall-clock in the inputs/chip and
// ISO/UTC on the wire (PKT is fixed UTC+5, no DST).
const fmtPKT=t=>new Date(t).toLocaleString('en-US',{timeZone:'Asia/Karachi',
  month:'short',day:'numeric',year:'numeric',hour:'2-digit',minute:'2-digit',hour12:false});
const pktInputValue=iso=>iso?new Date(new Date(iso).getTime()+5*3600e3).toISOString().slice(0,16):'';
const pktInputToISO=v=>v?new Date(v.length===16?v+':00+05:00':v+'+05:00').toISOString():'';

export const EMPTY_ALERT_FILTERS={
  severities:[],agents:[],ruleIds:[],ruleText:'',groups:[],tactics:[],
  techniques:[],decoders:[],srcIps:[],dstIps:[],srcPorts:[],dstPorts:[],
  custom:[],from:'',to:'',
};

export const FIELD_DEFS=[
  ['agent.name','Agent'],['agent.id','Agent ID'],
  ['rule.id','Detection rule ID'],['rule.level','Rule level'],
  ['rule.description','Rule description'],['rule.groups','Rule groups'],
  ['rule.mitre.tactic','MITRE tactic'],['rule.mitre.technique','MITRE technique'],
  ['rule.mitre.id','MITRE technique ID'],['decoder.name','Parser/Decoder'],
  ['data.srcip','Source IP'],['data.dstip','Destination IP'],
  ['data.srcport','Source port'],['data.dstport','Destination port'],
  ['location','Location'],['manager.name','Management server'],
].map(([field,label])=>({field,label}));

export const CUSTOM_OPS=[
  ['is','is'],['is_not','is not'],['contains','contains'],
  ['exists','exists'],['not_exists','does not exist'],
].map(([value,label])=>({value,label}));

const uniq=xs=>[...new Set(xs)];
const LIST_KEYS=['severities','agents','ruleIds','groups','tactics','techniques',
  'decoders','srcIps','dstIps','srcPorts','dstPorts'];

export function normalizeFilters(f){
  const out={...EMPTY_ALERT_FILTERS,...(f&&typeof f==='object'?f:{})};
  LIST_KEYS.forEach(k=>{out[k]=Array.isArray(out[k])?out[k].map(String):[];});
  out.custom=Array.isArray(out.custom)?out.custom.filter(c=>c&&c.field)
    .map(c=>({field:String(c.field),op:String(c.op||'is'),value:String(c.value??'')})):[];
  out.ruleText=String(out.ruleText||'');
  out.from=String(out.from||''); out.to=String(out.to||'');
  return out;
}

export function countActiveFilters(f){
  return LIST_KEYS.reduce((n,k)=>n+(f[k]?.length||0),0)
    +(f.custom?.length||0)+(f.ruleText?.trim()?1:0)+((f.from||f.to)?1:0);
}

// Shape sent to the API as `filters` JSON (empties omitted).
export function filtersToApi(f){
  const out={};
  const put=(k,v)=>{if(Array.isArray(v)?v.length:v)out[k]=v;};
  LIST_KEYS.forEach(k=>put(k,f[k]));
  put('ruleText',f.ruleText?.trim());
  put('custom',f.custom);
  return Object.keys(out).length?out:undefined;
}

export function activeFilterFields(f){
  const out=[];
  const push=(cond,field)=>{if(cond&&!out.includes(field))out.push(field);};
  push(f.severities.length,'rule.level');
  push(f.agents.length,'agent.name');
  push(f.ruleIds.length,'rule.id');
  push(!!f.ruleText.trim(),'rule.description');
  push(f.groups.length,'rule.groups');
  push(f.tactics.length,'rule.mitre.tactic');
  push(f.techniques.length,'rule.mitre.technique');
  push(f.decoders.length,'decoder.name');
  push(f.srcIps.length,'data.srcip');
  push(f.dstIps.length,'data.dstip');
  push(f.srcPorts.length,'data.srcport');
  push(f.dstPorts.length,'data.dstport');
  (f.custom||[]).forEach(c=>push(true,c.field));
  return out.filter(x=>FIELD_DEFS.some(d=>d.field===x));
}

/* URL sync — params live in location.search, hash route (#alerts) kept. */
export function readAlertsUrlState(){
  const fallback={filters:EMPTY_ALERT_FILTERS,query:'',source:'All',
    eventType:'All',severity:'All',range:'24h',aiReview:'All'};
  try{
    const p=new URLSearchParams(location.search);
    let filters=EMPTY_ALERT_FILTERS;
    if(p.get('f'))filters=normalizeFilters(JSON.parse(p.get('f')));
    const aiReview=p.get('ai')||'All';
    return {filters,query:p.get('q')||'',source:p.get('source')||'All',
      eventType:p.get('ev')||'All',severity:p.get('sev')||'All',
      // Needs Review is a pending queue, not a time window: its
      // items can be weeks old, so the 24h default emptied it.
      // Default the queue to all-time unless range was explicit.
      range:p.get('range')||(aiReview==='Needs review'?'all':'24h'),
      aiReview};
  }catch{return fallback;}
}

export function writeAlertsUrlState(f,extra){
  try{
    const p=new URLSearchParams(location.search);
    const set=(k,v,skip)=>{if(v&&v!==skip)p.set(k,v);else p.delete(k);};
    if(countActiveFilters(f))p.set('f',JSON.stringify(f));else p.delete('f');
    set('q',extra.query); set('source',extra.source,'All');
    set('ev',extra.eventType,'All'); set('sev',extra.severity,'All');
    set('range',extra.range,'24h'); set('ai',extra.aiReview,'All');
    const qs=p.toString();
    history.replaceState(null,'',
      `${location.pathname}${qs?`?${qs}`:''}${location.hash||'#alerts'}`);
  }catch{/* best effort */}
}

/* Small controls */
function MultiSelect({label,options,selected,onChange,disabled}){
  const [open,setOpen]=useState(false);
  const [term,setTerm]=useState('');
  const ref=useRef(null);
  useEffect(()=>{
    if(!open)return;
    const close=e=>{if(ref.current&&!ref.current.contains(e.target))setOpen(false);};
    document.addEventListener('mousedown',close);
    return ()=>document.removeEventListener('mousedown',close);
  },[open]);
  const visible=(options||[]).filter(o=>
    o.value.toLowerCase().includes(term.toLowerCase()));
  return <div className="afb-control">
    <label>{label}</label>
    <div className="ms-wrap" ref={ref}>
      <button type="button" className="ms-btn" disabled={disabled}
        onClick={()=>setOpen(v=>!v)}>
        {selected.length?`${label} (${selected.length})`:label}<Icon name="chevron" size={12}/>
      </button>
      {open&&<div className="ms-pop">
        <input autoFocus className="input" style={{width:'100%',marginBottom:6}}
          placeholder={`Search ${label.toLowerCase()}…`} value={term}
          onChange={e=>setTerm(e.target.value)}/>
        {!visible.length
          ?<p className="small mut" style={{padding:'6px 4px'}}>No values in this range.</p>
          :visible.map(o=><label key={o.value} className="ms-opt">
            <input type="checkbox" checked={selected.includes(o.value)}
              onChange={e=>onChange(e.target.checked
                ?uniq([...selected,o.value])
                :selected.filter(x=>x!==o.value))}/>
            <span style={{flex:1,overflow:'hidden',textOverflow:'ellipsis'}}>{o.value}</span>
            <span className="small mut">{Number(o.count).toLocaleString('en-US')}</span>
          </label>)}
      </div>}
    </div>
  </div>;
}

function TagInput({label,values,onChange,placeholder,disabled}){
  const [draft,setDraft]=useState('');
  const commit=()=>{
    const v=draft.trim().replace(/,$/,'');
    if(v)onChange(uniq([...values,v]));
    setDraft('');
  };
  return <div className="afb-control">
    <label>{label}</label>
    <input className="input" value={draft} disabled={disabled} placeholder={placeholder}
      onChange={e=>setDraft(e.target.value)}
      onKeyDown={e=>{if(e.key==='Enter'||e.key===','){e.preventDefault();commit();}}}
      onBlur={commit}/>
  </div>;
}

const PRESETS_KEY='xdr-alert-filter-presets';
function loadPresets(){
  try{
    const raw=localStorage.getItem(PRESETS_KEY);
    const parsed=raw?JSON.parse(raw):[];
    return Array.isArray(parsed)?parsed:[];
  }catch{return [];}
}

// fullState: {filters,query,source,eventType,severity,range,aiReview}
// onApplyPreset(fullState) restores everything; old presets that only
// carry {name,filters} still apply their filters.
export function AlertFilterBar({filters,onChange,facets,disabled,open,
  fullState,onApplyPreset,toast}){
  const set=patch=>onChange({...filters,...patch});
  const [ruleTextDraft,setRuleTextDraft]=useState(filters.ruleText);
  const [builder,setBuilder]=useState({field:'rule.id',op:'is',value:''});
  const [presets,setPresets]=useState(loadPresets);
  const [presetName,setPresetName]=useState('');

  useEffect(()=>setRuleTextDraft(filters.ruleText),[filters.ruleText]);
  useEffect(()=>{
    const t=setTimeout(()=>{
      if(ruleTextDraft!==filters.ruleText)set({ruleText:ruleTextDraft});
    },400);
    return ()=>clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  },[ruleTextDraft]);

  const savePresets=next=>{
    setPresets(next);
    try{localStorage.setItem(PRESETS_KEY,JSON.stringify(next));}catch{}
  };

  const chips=[];
  const drop=(key,v)=>set({[key]:filters[key].filter(x=>x!==v)});
  const chipList=(key,label)=>filters[key].forEach(v=>
    chips.push({label:`${label}: ${v}`,clear:()=>drop(key,v)}));
  chipList('severities','Severity'); chipList('agents','Agent');
  chipList('ruleIds','Rule'); chipList('groups','Group');
  chipList('tactics','Tactic'); chipList('techniques','Technique');
  chipList('decoders','Parser/Decoder'); chipList('srcIps','Source IP');
  chipList('dstIps','Destination IP'); chipList('srcPorts','Source port');
  chipList('dstPorts','Destination port');
  if(filters.ruleText.trim())chips.push({
    label:`Description ~ "${filters.ruleText.trim()}"`,
    clear:()=>set({ruleText:''})});
  if(filters.from||filters.to)chips.push({
    label:`Range (PKT): ${filters.from?fmtPKT(filters.from):'…'} to ${filters.to?fmtPKT(filters.to):'…'}`,
    clear:()=>set({from:'',to:''})});
  filters.custom.forEach((c,i)=>{
    const def=FIELD_DEFS.find(d=>d.field===c.field);
    chips.push({
      label:`${def?def.label:c.field} ${c.op}${['exists','not_exists'].includes(c.op)?'':` ${c.value}`}`,
      clear:()=>set({custom:filters.custom.filter((_,j)=>j!==i)})});
  });

  const f=facets||{agents:[],groups:[],tactics:[],techniques:[],decoders:[]};

  return <section aria-label="Alert filters">
    {open&&<fieldset disabled={disabled} className="afb-fieldset">
      <div className="afb-row">
        <MultiSelect label="Agent" options={f.agents} selected={filters.agents}
          onChange={v=>set({agents:v})}/>
        <MultiSelect label="Rule group" options={f.groups} selected={filters.groups}
          onChange={v=>set({groups:v})}/>
        <MultiSelect label="MITRE tactic" options={f.tactics} selected={filters.tactics}
          onChange={v=>set({tactics:v})}/>
        <MultiSelect label="MITRE technique" options={f.techniques} selected={filters.techniques}
          onChange={v=>set({techniques:v})}/>
        <MultiSelect label="Parser/Decoder" options={f.decoders} selected={filters.decoders}
          onChange={v=>set({decoders:v})}/>
      </div>
      <div className="afb-row">
        <TagInput label="Detection rule ID" values={filters.ruleIds}
          placeholder="e.g. 5715, Enter" onChange={v=>set({ruleIds:v})}/>
        <TagInput label="Source IP" values={filters.srcIps}
          placeholder="IP, Enter" onChange={v=>set({srcIps:v})}/>
        <TagInput label="Destination IP" values={filters.dstIps}
          placeholder="IP, Enter" onChange={v=>set({dstIps:v})}/>
        <TagInput label="Source port" values={filters.srcPorts}
          placeholder="Port, Enter" onChange={v=>set({srcPorts:v})}/>
        <TagInput label="Destination port" values={filters.dstPorts}
          placeholder="Port, Enter" onChange={v=>set({dstPorts:v})}/>
        <div className="afb-control">
          <label>Description contains</label>
          <input className="input" value={ruleTextDraft}
            placeholder="e.g. authentication success"
            onChange={e=>setRuleTextDraft(e.target.value)}/>
        </div>
      </div>
      <div className="afb-row">
        <div className="afb-control">
          <label>Custom range from (PKT)</label>
          <input className="input" type="datetime-local"
            value={pktInputValue(filters.from)}
            onChange={e=>set({from:pktInputToISO(e.target.value)})}/>
        </div>
        <div className="afb-control">
          <label>Custom range to (PKT)</label>
          <input className="input" type="datetime-local"
            value={pktInputValue(filters.to)}
            onChange={e=>set({to:pktInputToISO(e.target.value)})}/>
        </div>
        <div className="afb-control" style={{flex:'2 1 340px'}}>
          <label>Add filter (16 backend fields)</label>
          <div style={{display:'flex',gap:8,flexWrap:'wrap'}}>
            <select className="input realinput" style={{flex:'1 1 150px'}} value={builder.field}
              onChange={e=>setBuilder({...builder,field:e.target.value})}>
              {FIELD_DEFS.map(o=><option key={o.field} value={o.field}>{o.label}</option>)}
            </select>
            <select className="input realinput" style={{flex:'0 1 130px'}} value={builder.op}
              onChange={e=>setBuilder({...builder,op:e.target.value})}>
              {CUSTOM_OPS.map(o=><option key={o.value} value={o.value}>{o.label}</option>)}
            </select>
            {!['exists','not_exists'].includes(builder.op)&&
              <input className="input" style={{flex:'1 1 120px'}} value={builder.value}
                placeholder="Value"
                onChange={e=>setBuilder({...builder,value:e.target.value})}
                onKeyDown={e=>{if(e.key==='Enter')e.currentTarget.blur();}}/>}
            <Btn sm onClick={()=>{
              if(!['exists','not_exists'].includes(builder.op)&&!builder.value.trim()){
                toast&&toast('Enter a filter value first','err');return;}
              set({custom:[...filters.custom,{...builder,value:builder.value.trim()}]});
              setBuilder({...builder,value:''});
            }}>+ Add</Btn>
          </div>
        </div>
        <div className="afb-control" style={{flex:'2 1 340px'}}>
          <label>Saved presets (this browser)</label>
          <div style={{display:'flex',gap:8,flexWrap:'wrap',alignItems:'center'}}>
            <input className="input" style={{flex:'1 1 140px'}} value={presetName}
              placeholder="Preset name" onChange={e=>setPresetName(e.target.value)}/>
            <Btn sm onClick={()=>{
              const name=presetName.trim()||`Preset ${presets.length+1}`;
              savePresets([...presets.filter(p=>p.name!==name),
                {name,...fullState,filters}]);
              setPresetName('');
              toast&&toast(`Preset “${name}” saved`);
            }}>Save current</Btn>
            {presets.map(p=><span key={p.name} style={{display:'inline-flex',gap:2}}>
              <Chip onClick={()=>{onApplyPreset(p);toast&&toast(`Preset “${p.name}” applied`);}}>
                {p.name}</Chip>
              <Chip onClick={()=>savePresets(presets.filter(x=>x.name!==p.name))}
                style={{padding:'6px 8px'}}>×</Chip>
            </span>)}
          </div>
        </div>
      </div>
    </fieldset>}
    {chips.length>0&&<div className="chip-row">
      {chips.map((chip,i)=><span key={i} className="filter-chip">
        {chip.label}
        <button type="button" aria-label={`Remove filter ${chip.label}`}
          onClick={chip.clear}>×</button>
      </span>)}
      <button type="button" className="chip-clear"
        onClick={()=>onChange(EMPTY_ALERT_FILTERS)}>Clear all</button>
    </div>}
  </section>;
}
