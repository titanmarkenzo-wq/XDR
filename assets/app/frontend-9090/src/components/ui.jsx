// Shared UI primitives — Midnight Ops design system.
import React,{useRef,useEffect} from 'react';
import {SEVERITY_COLORS,SEVERITY_CLASS} from '../theme/themes.js';

export const Pill=({cls='p-mut',children,style})=>
  <span className={`pill ${cls}`} style={style}>{children}</span>;

const SEV_CLS=SEVERITY_CLASS;
export const Sev=({s})=>{const k=Object.keys(SEV_CLS)
  .find(x=>x.toLowerCase()===String(s||'').toLowerCase());
  return <Pill cls={k?SEV_CLS[k]:'p-mut'}>{k||s}</Pill>;};

export const Chip=({on,children,onClick,style})=>
  <span className={`chip${on?' on':''}`} onClick={onClick} style={style}>{children}</span>;

export const Btn=({grad,ghost,sm,children,onClick,style,disabled,title})=>
  <button className={`btn${grad?' grad':''}${ghost?' ghost':''}${sm?' sm':''}`} onClick={onClick} style={style} disabled={disabled} title={title}>{children}</button>;

export const Card=({children,style,className='',onClick,id})=>
  <div id={id} className={`card ${className}`} style={style} onClick={onClick}>{children}</div>;

export const PageHead=({title,sub,tools})=>
  <div className="pagehead"><div><h1>{title}</h1><div className="sub">{sub}</div></div>
  <div className="headtools">{tools}</div></div>;

// Compact toolbar pill (Titan v2): range + refresh as slim segments
// in ONE pill. Both segments are real controls: range renders only
// when the page wires setRange (no dead chip), refresh only when the
// page wires setRefresh. Options are the backend range vocabulary
// (15m/1h/24h/7d/30d/all) and refresh intervals incl. Live (SSE)
// and Off.
export const RangeTools=({range,setRange,refresh,setRefresh,bare,allowLive})=>{
  const segs=<>
    {setRange&&<label className="tseg tsel" title="Data window">
      <Icon name="calendar" size={13}/>
      <select aria-label="Data window" value={range||'24h'}
        onChange={e=>setRange(e.target.value)}>
        {[['15m','15m'],['1h','1h'],['24h','24h'],['7d','7d'],
          ['30d','30d'],['all','All']].map(([v,l])=>
          <option key={v} value={v}>{l}</option>)}
      </select></label>}
    {setRefresh&&<label className="tseg tsel" title="Auto-refresh">
      <Icon name="refresh" size={13}/>
      <select aria-label="Auto-refresh interval" value={refresh||'Off'}
        onChange={e=>setRefresh(e.target.value)}>
        {(allowLive?['Live','30s','1m','5m','15m','Off']:['30s','1m','5m','15m','Off']).map(o=>
          <option key={o} value={o}>{o}</option>)}
      </select></label>}</>;
  return bare?segs:<span className="toolbar">{segs}</span>;};

export const Tabs=({tabs,active,onChange})=>
  <div className="tabs">{tabs.map(t=>
    <span key={t.key} className={`tab${active===t.key?' on':''}`} onClick={()=>onChange(t.key)}>
      {t.label}{t.badge!=null&&<span className="bdg">{t.badge}</span>}</span>)}</div>;

export const Toggle=({on,onClick,label})=>
  <button type="button" role="switch" aria-checked={!!on} aria-label={label||'Toggle'}
    className={`toggle${on?' on':''}`} onClick={onClick}><i/></button>;

export const Modal=({title,sub,onClose,children})=>
  <div id="overlay" className="show" onMouseDown={e=>{if(e.target.id==='overlay')onClose();}}>
    <div className="modal">
      <div style={{display:'flex',justifyContent:'space-between',alignItems:'flex-start'}}>
        <div><h3 style={{fontSize:17}}>{title}</h3><div className="hint">{sub}</div></div>
        <button type="button" className="xbtn" aria-label="Close" onClick={onClose}><Icon name="x" size={16}/></button></div>
      {children}
    </div></div>;

export const BarRow=({label,val,max,color,w='150px'})=>
  <div style={{display:'flex',alignItems:'center',gap:10,padding:'4.5px 0',fontSize:12.5}}>
    <span className="mono" title={String(label)} style={{width:w,whiteSpace:'nowrap',overflow:'hidden',textOverflow:'ellipsis'}}>{label}</span>
    <span className="bar" style={{flex:1}}><i style={{width:Math.round(val/max*100)+'%',background:color}}/></span>
    <b style={{minWidth:52,textAlign:'right'}}>{val.toLocaleString()}</b></div>;

export const Donut=({segs,center,sub})=>{let off=0;const C=2*Math.PI*52;return (
  <svg width="150" height="150" viewBox="0 0 130 130">
    <circle cx="65" cy="65" r="52" fill="none" stroke="#1a2742" strokeWidth="15"/>
    {segs.map((s,i)=>{const len=s[0]/100*C;const el=
      <circle key={i} cx="65" cy="65" r="52" fill="none" stroke={s[1]} strokeWidth="15"
        strokeDasharray={`${len} ${C-len}`} strokeDashoffset={-off/100*C}
        transform="rotate(-90 65 65)"/>;off+=s[0];return el;})}
    <text x="65" y="62" textAnchor="middle" fill="#e6edf7" fontSize="19" fontWeight="750">{center}</text>
    <text x="65" y="80" textAnchor="middle" fill="#8a97ad" fontSize="10.5">{sub}</text></svg>);};

export const Ring=({pct,color})=>{const C=2*Math.PI*30;return (
  <svg width="78" height="78" viewBox="0 0 78 78">
    <circle cx="39" cy="39" r="30" fill="none" stroke="#1a2742" strokeWidth="8"/>
    <circle cx="39" cy="39" r="30" fill="none" stroke={color} strokeWidth="8" strokeLinecap="round"
      strokeDasharray={`${pct/100*C} ${C}`} transform="rotate(-90 39 39)"/>
    <text x="39" y="44" textAnchor="middle" fill="#e6edf7" fontSize="15" fontWeight="750">{pct}%</text></svg>);};

export const AreaChart=({points})=>{
  const pts=(points&&points.length>1)?points:[0,0];
  const max=Math.max(...pts,1);
  const xy=pts.map((v,i)=>[i/(pts.length-1)*560,118-(v/max)*96]);
  const line='M'+xy.map(p=>p[0].toFixed(1)+' '+p[1].toFixed(1)).join(' L');
  return <svg width="100%" height="128" viewBox="0 0 560 128" preserveAspectRatio="none">
    <defs><linearGradient id="ag" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stopColor="#6366f1" stopOpacity=".45"/>
      <stop offset="1" stopColor="#6366f1" stopOpacity="0"/></linearGradient></defs>
    {[24,56,88].map(y=><line key={y} x1="0" y1={y} x2="560" y2={y} stroke="#1e2a44"/>)}
    <path d={line+' L560 128 L0 128 Z'} fill="url(#ag)"/>
    <path d={line} fill="none" stroke="#818cf8" strokeWidth="2.2"/>
    <circle cx={xy[xy.length-1][0]} cy={xy[xy.length-1][1]} r="4" fill="#2dd4bf"/></svg>;};

export const Spark=({c,points})=>{
  const pts=(points||[]).filter(v=>typeof v==='number');
  if(pts.length<2)return null;
  const max=Math.max(...pts,1);
  const line=pts.map((v,i)=>`${(i/(pts.length-1)*86).toFixed(1)},${(27-(v/max)*24).toFixed(1)}`).join(' ');
  return <svg width="86" height="30" viewBox="0 0 86 30">
    <polyline points={line} fill="none" stroke={c} strokeWidth="2"/></svg>;};

const ICON_PATHS={
 overview:<><rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/></>,
 alerts:<><path d="M18 8a6 6 0 1 0-12 0c0 7-3 8-3 8h18s-3-1-3-8"/><path d="M10.3 21a2 2 0 0 0 3.4 0"/></>,
 endpoints:<><rect x="2" y="4" width="20" height="13" rx="2"/><path d="M8 21h8M12 17v4"/></>,
 compliance:<><path d="M12 2l8 3v6c0 5-3.5 9.3-8 11-4.5-1.7-8-6-8-11V5z"/><path d="M8.5 12l2.5 2.5 4.5-5"/></>,
 incidents:<><path d="M12 3L2 20h20z"/><path d="M12 10v4M12 17.5v.5"/></>,
 network:<><rect x="9" y="2" width="6" height="6" rx="1.5"/><rect x="2" y="16" width="6" height="6" rx="1.5"/><rect x="16" y="16" width="6" height="6" rx="1.5"/><path d="M12 8v4M5 16v-2a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2v2"/></>,
 playbooks:<><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M9 14l2 2 4-4"/></>,
 intel:<><path d="M12 2l8 3v6c0 5-3.5 9.3-8 11-4.5-1.7-8-6-8-11V5z"/><circle cx="12" cy="11" r="3"/></>,
 rules:<><path d="M4 6h16M4 12h16M4 18h10"/><circle cx="19" cy="18" r="2"/></>,
 vulns:<><path d="M12 2l8 3v6c0 5-3.5 9.3-8 11-4.5-1.7-8-6-8-11V5z"/><path d="M12 8v5M12 16.5v.5"/></>,
 admin:<><circle cx="9" cy="8" r="3.5"/><path d="M3 20c0-3.3 2.7-5.5 6-5.5s6 2.2 6 5.5"/><path d="M16 4.6a3.5 3.5 0 0 1 0 6.8M18.5 14.9c1.6.8 2.5 2.4 2.5 5.1"/></>,
 chevron:<path d="M6 9l6 6 6-6"/>,
 automation:<><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/></>,
 reports:<><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6M8 17v-4M12 17V9M16 17v-6"/></>,
 discovery:<><circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3M11 8v6M8 11h6"/></>,
 control:<><path d="M4 14a8 8 0 1 1 16 0"/><path d="M12 14l4-4"/><circle cx="12" cy="14" r="1.6"/><path d="M2 20h20"/></>,
 refresh:<><path d="M21 12a9 9 0 1 1-2.6-6.4"/><path d="M21 3v6h-6"/></>,
 play:<path d="M7 4.5v15l13-7.5z"/>,
 check:<path d="M4.5 12.5l5 5L19.5 6.5"/>,
 alert:<><path d="M12 3L2 20h20z"/><path d="M12 10v4M12 17.5v.5"/></>,
 send:<path d="M21 3L10 14M21 3l-7 18-4-7-7-4z"/>,
 eye:<><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></>,
 trash:<><path d="M4 7h16M9 7V4h6v3M6 7l1 14h10l1-14M10 11v6M14 11v6"/></>,
 file:<><path d="M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z"/><path d="M14 3v6h6"/></>,
 user:<><circle cx="12" cy="8" r="4"/><path d="M4 21c0-4 3.6-6.5 8-6.5s8 2.5 8 6.5"/></>,
 power:<><path d="M12 3v8"/><path d="M6.3 6.5a8 8 0 1 0 11.4 0"/></>,
 archive:<><rect x="3" y="4" width="18" height="5" rx="1.5"/><path d="M5 9v10a1.5 1.5 0 0 0 1.5 1.5h11A1.5 1.5 0 0 0 19 19V9M10 14h4"/></>,
 calendar:<><rect x="3" y="5" width="18" height="16" rx="2"/><path d="M3 10h18M8 3v4M16 3v4"/></>,
 camera:<><path d="M4 8h3l2-3h6l2 3h3a1.5 1.5 0 0 1 1.5 1.5V19a1.5 1.5 0 0 1-1.5 1.5h-16A1.5 1.5 0 0 1 2.5 19V9.5A1.5 1.5 0 0 1 4 8z"/><circle cx="12" cy="14" r="3.5"/></>,
 fit:<><path d="M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5"/></>,
 key:<><circle cx="8" cy="15" r="4.5"/><path d="M11.2 11.8L20 3M16.5 6.5l3 3M13.8 9.2l2.4 2.4"/></>,
 lock:<><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3M12 15.5v2"/></>,
 paperclip:<path d="M20 12.5l-8.2 8.2a5 5 0 0 1-7-7L13 5.5a3.3 3.3 0 0 1 4.7 4.7l-8.2 8.2a1.7 1.7 0 0 1-2.4-2.4l7.4-7.4"/>,
 pause:<><path d="M8 5v14M16 5v14"/></>,
 plus:<path d="M12 5v14M5 12h14"/>,
 save:<><path d="M5 3h11l3 3v13a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2z"/><path d="M8 3v5h7V3M8 21v-7h8v7"/></>,
 x:<path d="M5 5l14 14M19 5L5 19"/>,
 settings:<><circle cx="12" cy="12" r="3.2"/><path d="M19 12a7 7 0 0 0-.1-1.2l2-1.6-2-3.4-2.4 1a7 7 0 0 0-2-1.2L14 3h-4l-.5 2.6a7 7 0 0 0-2 1.2l-2.4-1-2 3.4 2 1.6A7 7 0 0 0 5 12c0 .4 0 .8.1 1.2l-2 1.6 2 3.4 2.4-1a7 7 0 0 0 2 1.2L10 21h4l.5-2.6a7 7 0 0 0 2-1.2l2.4 1 2-3.4-2-1.6c.1-.4.1-.8.1-1.2z"/></>};
export const Icon=({name,size})=>
  <svg viewBox="0 0 24 24" width={size} height={size} fill="none" stroke="currentColor"
    strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round"
    aria-hidden="true">{ICON_PATHS[name]}</svg>;
export const Shield=({size=20})=>
  <svg width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="#fff" strokeWidth="2">
    <path d="M12 2l8 3v6c0 5-3.5 9.3-8 11-4.5-1.7-8-6-8-11V5z"/><path d="M8.5 12l2.5 2.5 4.5-5"/></svg>;
export const SparkIcon=()=>
  <svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor">
    <path d="M12 2l1.8 6.2L20 10l-6.2 1.8L12 18l-1.8-6.2L4 10l6.2-1.8zM19 15l.9 3.1L23 19l-3.1.9L19 23l-.9-3.1L15 19l3.1-.9z"/></svg>;

// ---------- richer live charts (no chart lib, plain SVG) ----------
export const SEV_COLORS=SEVERITY_COLORS; // central map: theme/themes.js

// Stacked severity columns from timeline buckets [{critical,high,medium,low}]
export const StackedBars=({buckets,height=128})=>{
  const rows=(buckets||[]).filter(Boolean);
  if(!rows.length)return <div className="small mut" style={{padding:'18px 0'}}>No timeline data in window</div>;
  const W=560,H=height,max=Math.max(1,...rows.map(b=>b.critical+b.high+b.medium+b.low));
  const bw=W/rows.length;
  const seg=(b)=>[['critical',SEV_COLORS.Critical],['high',SEV_COLORS.High],
    ['medium',SEV_COLORS.Medium],['low',SEV_COLORS.Low]];
  return <svg width="100%" height={H} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none">
    {[0.25,0.5,0.75].map(f=><line key={f} x1="0" y1={H*f} x2={W} y2={H*f} stroke="#1e2a44"/>)}
    {rows.map((b,i)=>{let y=H;return <g key={i}>{seg(b).map(([k,c])=>{
      const h=(b[k]||0)/max*(H-8); y-=h;
      return h>0?<rect key={k} x={i*bw+0.6} y={y} width={Math.max(1,bw-1.2)} height={h} fill={c} opacity=".88"/>:null;})}</g>;})}
  </svg>;};

// 24-hour activity columns [{hour,count}]
export const HourBars=({hours,height=104})=>{
  const map={}; (hours||[]).forEach(h=>{map[h.hour]=(map[h.hour]||0)+h.count;});
  const vals=Array.from({length:24},(_,h)=>map[h]||0);
  const max=Math.max(1,...vals),W=560,H=height,bw=W/24;
  if(!vals.some(v=>v>0))return <div className="small mut" style={{padding:'18px 0'}}>No hourly data in window</div>;
  return <div>
    <svg width="100%" height={H} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none">
      {vals.map((v,i)=><rect key={i} x={i*bw+2} y={H-(v/max)*(H-10)} width={bw-4}
        height={Math.max(v?2:0,(v/max)*(H-10))} rx="2"
        fill={i===vals.indexOf(max)?'#2dd4bf':'#6366f1'} opacity=".9"/>)}
    </svg>
    <div style={{display:'flex',justifyContent:'space-between'}} className="small mut">
      <span>00</span><span>06</span><span>12</span><span>18</span><span>23</span></div></div>;};

// Donut + legend from [[label,count],...]
export const DonutLegend=({rows,colors,center,sub})=>{
  const cols=colors||['#2dd4bf','#6366f1','#a855f7','#f59e0b','#38bdf8','#f87171'];
  // Pair each row with ITS color before dropping zero rows — filtering
  // first shifted colors (e.g. High rendered Critical-red when the
  // Critical count was 0). Percentages and the default center both
  // come from this same filtered sum.
  const list=(rows||[]).map((r,i)=>[r[0],r[1],cols[i%cols.length]])
    .filter(r=>r[1]>0);
  const tot=list.reduce((n,r)=>n+r[1],0)||1;
  if(!list.length)return <div className="small mut" style={{padding:'18px 0'}}>No data in window</div>;
  return <div style={{display:'flex',alignItems:'center',gap:14,marginTop:6}}>
    <Donut segs={list.map(r=>[Math.max(0.4,r[1]/tot*100),r[2]])}
      center={center??tot.toLocaleString('en-US')} sub={sub||'total'}/>
    <div style={{flex:1,minWidth:0}}>
      {list.map(r=><div key={r[0]} className="kv" style={{alignItems:'flex-start'}}>
        <span title={String(r[0])} style={{flex:1,minWidth:0,fontSize:12.5,
          lineHeight:1.35,overflowWrap:'anywhere'}}>
        <span style={{display:'inline-block',width:9,height:9,borderRadius:3,
          background:r[2],marginRight:8,flex:'0 0 9px'}}/>{r[0]}</span>
        <b style={{whiteSpace:'nowrap',fontSize:12.5}}>{r[1].toLocaleString('en-US')} · {Math.round(r[1]/tot*100)}%</b></div>)}
    </div></div>;};

// Horizontal bar list from [[label,count],...]
export const BarList=({rows,color='linear-gradient(90deg,#14b8a6,#6366f1)',w='138px',empty='No data in window'})=>{
  const list=(rows||[]).filter(r=>r[1]>0);
  if(!list.length)return <div className="small mut" style={{padding:'10px 0'}}>{empty}</div>;
  const max=Math.max(1,...list.map(r=>r[1]));
  return <div>{list.map(r=><BarRow key={r[0]} label={r[0]} val={r[1]} max={max} color={color} w={w}/>)}</div>;};

// Moving dotted globe — theme-following ambient background (Titan: keep it).
// Canvas, ~30fps cap, pauses off-screen/hidden tab, static under
// prefers-reduced-motion. Colors read from CSS vars each frame batch so
// theme switches recolor it without a remount.
export const Globe=({size=560,className='globe-bg'})=>{
  const ref=useRef(null);
  useEffect(()=>{
    const cv=ref.current; if(!cv)return;
    const ctx=cv.getContext('2d');
    const dpr=Math.min(2,window.devicePixelRatio||1);
    cv.width=size*dpr; cv.height=size*dpr; ctx.scale(dpr,dpr);
    const reduced=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    // Fibonacci sphere points
    const N=520,pts=[];
    for(let i=0;i<N;i++){const y=1-(i/(N-1))*2,r=Math.sqrt(Math.max(0,1-y*y)),
      th=i*2.399963;pts.push([Math.cos(th)*r,y,Math.sin(th)*r]);}
    let rot=0,raf=0,last=0,visible=true;
    const draw=()=>{
      const cs=getComputedStyle(document.documentElement);
      const teal=cs.getPropertyValue('--teal').trim()||'#2dd4bf';
      const purple=cs.getPropertyValue('--purple').trim()||'#a855f7';
      ctx.clearRect(0,0,size,size);
      const cx=size/2,cy=size/2,R=size*0.46,tilt=0.42;
      const cosR=Math.cos(rot),sinR=Math.sin(rot),cosT=Math.cos(tilt),sinT=Math.sin(tilt);
      // graticule rings
      ctx.strokeStyle=teal; ctx.globalAlpha=0.10; ctx.lineWidth=1;
      for(let k=-2;k<=2;k++){ctx.beginPath();
        ctx.ellipse(cx,cy+k*R*0.36,R*Math.cos(k*0.36),R*Math.cos(k*0.36)*0.30,0,0,Math.PI*2);ctx.stroke();}
      ctx.beginPath();ctx.arc(cx,cy,R,0,Math.PI*2);ctx.stroke();
      pts.forEach((p,i)=>{
        let x=p[0]*cosR+p[2]*sinR, z=-p[0]*sinR+p[2]*cosR, y=p[1];
        const y2=y*cosT-z*sinT, z2=y*sinT+z*cosT;
        if(z2<-0.15)return;
        const a=0.10+0.55*Math.max(0,(z2+0.15)/1.15);
        ctx.globalAlpha=a;
        ctx.fillStyle=i%9===0?purple:teal;
        ctx.beginPath();ctx.arc(cx+x*R,cy+y2*R,i%9===0?2.1:1.5,0,Math.PI*2);ctx.fill();
      });
      ctx.globalAlpha=1;
    };
    const loop=t=>{
      raf=requestAnimationFrame(loop);
      if(!visible||document.hidden)return;
      if(t-last<50)return; last=t;
      rot+=0.0035; draw();
    };
    draw();
    let startTimer=null;
    if(!reduced)startTimer=setTimeout(()=>{raf=requestAnimationFrame(loop);},1200);
    const io=new IntersectionObserver(e=>{visible=e[0].isIntersecting;});
    io.observe(cv);
    return ()=>{cancelAnimationFrame(raf);clearTimeout(startTimer);io.disconnect();};
  },[size]);
  return <canvas ref={ref} className={className} aria-hidden="true"
    style={{width:size,height:size}}/>;
};
