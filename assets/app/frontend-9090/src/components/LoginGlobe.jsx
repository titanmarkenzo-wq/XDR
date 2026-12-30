// Rotating dotted-earth globe for the login page, matching Titan's
// chosen concept: dotted continents, cyan/teal glow rim, bright city
// nodes and curved connection arcs. Canvas orthographic projection
// of coarse continent polygons sampled into land dots. Slow rotation,
// ~24fps cap, pauses when the tab is hidden or off-screen, static
// single frame under prefers-reduced-motion. Mounted after first
// paint by Login.jsx so the form paints first.
import React,{useEffect,useRef} from 'react';

// Coarse continent outlines as [lon,lat] polygons — enough for a
// recognisable dotted earth at login size, no external data fetch.
const LAND=[
 // North America
 [[-168,66],[-140,70],[-125,71],[-110,68],[-95,69],[-85,66],[-80,62],
  [-78,58],[-65,50],[-60,46],[-70,42],[-74,39],[-76,35],[-80,32],
  [-81,26],[-84,30],[-89,30],[-94,29],[-97,26],[-97,22],[-94,18],
  [-90,21],[-87,21],[-88,16],[-83,9],[-79,9],[-83,15],[-90,14],
  [-97,16],[-105,20],[-110,24],[-114,30],[-117,33],[-122,37],
  [-124,46],[-130,55],[-150,60],[-165,60]],
 // Greenland
 [[-45,60],[-30,68],[-22,70],[-25,76],[-40,80],[-55,76],[-58,68],[-53,62]],
 // South America
 [[-79,9],[-72,12],[-64,10],[-52,5],[-44,-3],[-35,-8],[-39,-15],
  [-40,-22],[-48,-26],[-52,-33],[-58,-39],[-65,-45],[-68,-52],
  [-71,-54],[-74,-48],[-73,-40],[-72,-30],[-70,-20],[-70,-15],
  [-75,-10],[-80,-4],[-80,3]],
 // Africa
 [[-17,15],[-10,31],[0,36],[10,37],[20,32],[30,31],[35,28],[40,20],
  [43,12],[48,11],[51,10],[48,0],[40,-10],[38,-20],[35,-27],
  [28,-33],[20,-35],[16,-28],[12,-18],[13,-10],[9,-1],[9,4],
  [-8,5],[-16,12]],
 // Europe
 [[-9,43],[-2,49],[0,51],[5,53],[8,55],[8,57],[18,56],[21,60],
  [25,66],[30,70],[45,68],[55,68],[60,65],[50,60],[40,55],[35,50],
  [30,46],[28,41],[23,36],[19,40],[15,38],[12,44],[7,44],[3,43],
  [-2,37],[-9,37]],
 // Asia (mainland)
 [[30,70],[60,69],[90,75],[120,73],[150,70],[178,66],[170,60],
  [160,55],[142,50],[140,40],[129,33],[122,30],[120,24],[108,15],
  [105,8],[100,6],[98,12],[92,16],[89,22],[80,13],[77,8],[72,20],
  [66,25],[57,27],[50,29],[48,30],[44,29],[40,31],[36,36],[30,41],
  [35,46],[40,52],[45,60],[50,66]],
 // SE Asia / Indonesia blobs
 [[95,5],[105,0],[115,-2],[125,-2],[135,-3],[145,-5],[147,-9],
  [138,-8],[128,-8],[118,-9],[108,-7],[98,-2]],
 // Australia
 [[113,-22],[114,-32],[118,-35],[126,-32],[132,-32],[137,-35],
  [140,-38],[147,-38],[150,-37],[153,-30],[153,-24],[150,-22],
  [146,-19],[142,-11],[142,-15],[136,-15],[135,-12],[130,-12],
  [125,-14],[121,-17],[116,-20]],
 // Japan / UK-ish accents
 [[130,31],[133,34],[137,35],[140,37],[141,41],[142,44],[140,44],
  [138,38],[135,34],[131,32]],
 [[-5,50],[-3,53],[-5,56],[-8,55],[-6,52]],
];
const CITIES=[[-74,40],[-99,19],[-58,-35],[-43,-22],[0,51],[13,52],
  [28,-26],[31,30],[55,25],[67,25],[77,28],[90,24],[103,1],
  [116,40],[121,31],[127,37],[139,35],[151,-33],[37,56]];
const ARCS=[[0,4],[0,3],[4,8],[4,13],[8,11],[11,12],[12,13],
  [13,16],[4,6],[1,0],[9,12],[17,13]];
const inPoly=(x,y,poly)=>{ let inside=false;
  for(let i=0,j=poly.length-1;i<poly.length;j=i++){
    const [xi,yi]=poly[i],[xj,yj]=poly[j];
    if(((yi>y)!==(yj>y))&&(x<(xj-xi)*(y-yi)/(yj-yi)+xi))inside=!inside; }
  return inside; };
const landPoints=()=>{ const pts=[];
  for(let lat=-56;lat<=82;lat+=2.1)
    for(let lon=-180;lon<180;lon+=2.1/Math.max(.35,Math.cos(lat*Math.PI/180)))
      if(LAND.some(p=>inPoly(lon,lat,p)))pts.push([lon,lat]);
  return pts; };
let LAND_PTS=null;

export default function LoginGlobe(){
  const ref=useRef(null);
  useEffect(()=>{
    const cv=ref.current; if(!cv)return;
    const ctx=cv.getContext('2d');
    if(!LAND_PTS)LAND_PTS=landPoints();
    const reduced=window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    let rot=-0.55,raf=0,last=0,visible=true,W=0,H=0;
    const resize=()=>{ const r=cv.getBoundingClientRect();
      const dpr=Math.min(1.5,window.devicePixelRatio||1);
      W=Math.max(280,r.width); H=Math.max(280,r.height);
      cv.width=W*dpr; cv.height=H*dpr; ctx.setTransform(dpr,0,0,dpr,0,0); };
    resize();
    const ro=new ResizeObserver(()=>{resize();draw(performance.now());});
    ro.observe(cv);
    const proj=(lon,lat)=>{
      const la=lat*Math.PI/180, lo=lon*Math.PI/180+rot;
      const tilt=-0.21, x=Math.cos(la)*Math.sin(lo),
        y0=Math.sin(la), z0=Math.cos(la)*Math.cos(lo);
      const y=y0*Math.cos(tilt)-z0*Math.sin(tilt),
        z=y0*Math.sin(tilt)+z0*Math.cos(tilt);
      return [x,y,z]; };
    function draw(t){
      if(!W)return;
      const cx=W/2,cy=H/2,R=Math.min(W,H)*0.44;
      ctx.clearRect(0,0,W,H);
      // halo + rim glow
      const halo=ctx.createRadialGradient(cx,cy,R*0.7,cx,cy,R*1.25);
      halo.addColorStop(0,'rgba(34,211,238,0.10)');
      halo.addColorStop(0.8,'rgba(45,212,191,0.05)');
      halo.addColorStop(1,'rgba(34,211,238,0)');
      ctx.fillStyle=halo; ctx.beginPath();
      ctx.arc(cx,cy,R*1.25,0,Math.PI*2); ctx.fill();
      const body=ctx.createRadialGradient(cx-R*0.35,cy-R*0.4,R*0.1,cx,cy,R);
      body.addColorStop(0,'rgba(21,64,110,0.55)');
      body.addColorStop(0.75,'rgba(8,30,58,0.72)');
      body.addColorStop(1,'rgba(4,18,38,0.88)');
      ctx.fillStyle=body; ctx.beginPath();
      ctx.arc(cx,cy,R,0,Math.PI*2); ctx.fill();
      // graticule
      ctx.strokeStyle='rgba(94,234,212,0.10)'; ctx.lineWidth=1;
      for(let k=-2;k<=2;k++){ ctx.beginPath();
        ctx.ellipse(cx,cy+k*R*0.38,R*Math.sqrt(1-(k*0.38)**2),
          R*Math.sqrt(1-(k*0.38)**2)*0.24,0,0,Math.PI*2); ctx.stroke(); }
      // land dots
      for(const [lon,lat] of LAND_PTS){
        const [x,y,z]=proj(lon,lat);
        if(z<0.02)continue;
        const a=0.18+0.75*z;
        ctx.fillStyle=`rgba(${z>0.72?'165,243,252':'56,189,248'},${a})`;
        ctx.beginPath();
        ctx.arc(cx+x*R,cy-y*R,z>0.72?1.7:1.35,0,Math.PI*2); ctx.fill(); }
      // arcs between cities (front hemisphere only)
      ctx.lineWidth=1.1;
      for(const [ai,bi] of ARCS){
        const A=CITIES[ai],B=CITIES[bi]; let started=false;
        ctx.strokeStyle='rgba(94,234,212,0.42)';
        ctx.setLineDash([4,6]); ctx.lineDashOffset=-t/90;
        ctx.beginPath();
        for(let i=0;i<=40;i++){ const f=i/40;
          const lon=A[0]+(B[0]-A[0])*f,
            lat=A[1]+(B[1]-A[1])*f+Math.sin(f*Math.PI)*14;
          const [x,y,z]=proj(lon,lat);
          if(z<0.05){started=false;continue;}
          const lift=1+Math.sin(f*Math.PI)*0.13;
          const px=cx+x*R*lift, py=cy-y*R*lift;
          if(!started){ctx.moveTo(px,py);started=true;}
          else ctx.lineTo(px,py); }
        ctx.stroke(); }
      ctx.setLineDash([]);
      // city nodes, gentle pulse
      CITIES.forEach(([lon,lat],i)=>{
        const [x,y,z]=proj(lon,lat); if(z<0.08)return;
        const px=cx+x*R, py=cy-y*R;
        const pulse=reduced?0.7:0.55+0.45*Math.sin(t/620+i*1.7);
        ctx.fillStyle=`rgba(167,243,234,${0.25*pulse*z})`;
        ctx.beginPath(); ctx.arc(px,py,7,0,Math.PI*2); ctx.fill();
        ctx.fillStyle=`rgba(236,254,255,${0.95*z})`;
        ctx.beginPath(); ctx.arc(px,py,2.1,0,Math.PI*2); ctx.fill(); });
      // rim
      ctx.strokeStyle='rgba(103,232,249,0.75)'; ctx.lineWidth=1.6;
      ctx.shadowColor='rgba(34,211,238,0.8)'; ctx.shadowBlur=18;
      ctx.beginPath(); ctx.arc(cx,cy,R,0,Math.PI*2); ctx.stroke();
      ctx.shadowBlur=0;
      cv.dataset.rotation=rot.toFixed(4);
    }
    const loop=t=>{ raf=requestAnimationFrame(loop);
      if(!visible||document.hidden)return;
      if(t-last<42)return; // ~24fps cap
      const dt=Math.min(100,t-last); last=t;
      rot+=dt*0.000045; // slow: full turn in about 2.3 minutes
      draw(t); };
    draw(performance.now());
    if(!reduced)raf=requestAnimationFrame(loop);
    const io=new IntersectionObserver(e=>{visible=e[0].isIntersecting;});
    io.observe(cv);
    return ()=>{cancelAnimationFrame(raf);io.disconnect();ro.disconnect();};
  },[]);
  return <canvas ref={ref} className="lg-globe-canvas" aria-hidden="true"/>;
}
