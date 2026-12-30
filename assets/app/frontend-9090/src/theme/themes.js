// Theme variants. Each theme overrides CSS variables defined in tokens.css.
// Default redesign theme: "Midnight Ops". Current live default: "Abyss Teal".
export const THEMES={
 'Midnight Ops':{'--bg':'#0a101f','--bg2':'#0c1426','--panel':'#101a2e','--panel2':'#0e1729','--panel3':'#13203a','--border':'#1e2a44','--border2':'#26355a','--teal':'#2dd4bf','--cyan':'#22d3ee','--purple':'#a855f7','--grad':'linear-gradient(92deg,#14b8a6,#6366f1 55%,#a855f7)'},
 'Abyss Teal':{'--bg':'#04262b','--bg2':'#062a30','--panel':'#0a3d46','--panel2':'#08333c','--panel3':'#0e4a54','--border':'#14505c','--border2':'#1b6472','--teal':'#3fe8c5','--cyan':'#3fe8c5','--purple':'#2bb3a6','--grad':'linear-gradient(92deg,#0e7a6d,#14b8a6 55%,#3fe8c5)'},
 'Night':{'--bg':'#0b0f1a','--bg2':'#111827','--panel':'#151e30','--panel2':'#121a2b','--panel3':'#1c2942','--border':'#24314d','--border2':'#2f3f61','--teal':'#818cf8','--cyan':'#93c5fd','--purple':'#c084fc','--grad':'linear-gradient(92deg,#4f46e5,#7c3aed 55%,#c084fc)'},
 'Ember':{'--bg':'#170d04','--bg2':'#1c1005','--panel':'#281708','--panel2':'#221306','--panel3':'#37200c','--border':'#4a2f14','--border2':'#5f3d1b','--teal':'#f59e0b','--cyan':'#fbbf24','--purple':'#f97316','--grad':'linear-gradient(92deg,#b45309,#f59e0b 55%,#f97316)'},
 'Forest':{'--bg':'#04120a','--bg2':'#071a10','--panel':'#0a2416','--panel2':'#081e12','--panel3':'#0f3320','--border':'#17452c','--border2':'#1f5a39','--teal':'#34d399','--cyan':'#6ee7b7','--purple':'#10b981','--grad':'linear-gradient(92deg,#047857,#10b981 55%,#34d399)'},
 'Crimson':{'--bg':'#16060c','--bg2':'#1d0a10','--panel':'#2a0f18','--panel2':'#230c14','--panel3':'#3a1522','--border':'#521f31','--border2':'#69293f','--teal':'#f87171','--cyan':'#fca5a5','--purple':'#e11d48','--grad':'linear-gradient(92deg,#9f1239,#e11d48 55%,#f87171)'},
 'Slate':{'--bg':'#0b1120','--bg2':'#0f172a','--panel':'#16213a','--panel2':'#131d33','--panel3':'#1e2c4a','--border':'#2a3a5c','--border2':'#36496f','--teal':'#94a3b8','--cyan':'#cbd5e1','--purple':'#64748b','--grad':'linear-gradient(92deg,#475569,#64748b 55%,#94a3b8)'},
 'Violet':{'--bg':'#100626','--bg2':'#170b2e','--panel':'#1f1040','--panel2':'#1a0d36','--panel3':'#2b1854','--border':'#3d2470','--border2':'#4e2f8c','--teal':'#a855f7','--cyan':'#c084fc','--purple':'#7c3aed','--grad':'linear-gradient(92deg,#6d28d9,#9333ea 55%,#c084fc)'},
 'Ocean':{'--bg':'#02182b','--bg2':'#041e33','--panel':'#072a47','--panel2':'#06243d','--panel3':'#0a3759','--border':'#104a75','--border2':'#165d91','--teal':'#38bdf8','--cyan':'#7dd3fc','--purple':'#0284c7','--grad':'linear-gradient(92deg,#0369a1,#0ea5e9 55%,#38bdf8)'},
 'Sand':{'--bg':'#171208','--bg2':'#211a0e','--panel':'#2c2313','--panel2':'#261e10','--panel3':'#3a2f1a','--border':'#50401f','--border2':'#665228','--teal':'#e7c873','--cyan':'#f3d98b','--purple':'#c9a227','--grad':'linear-gradient(92deg,#92700c,#c9a227 55%,#e7c873)'},
 'Mono':{'--bg':'#050505','--bg2':'#0a0a0a','--panel':'#141414','--panel2':'#101010','--panel3':'#1e1e1e','--border':'#2c2c2c','--border2':'#3d3d3d','--teal':'#e5e5e5','--cyan':'#f5f5f5','--purple':'#a3a3a3','--grad':'linear-gradient(92deg,#525252,#a3a3a3 55%,#e5e5e5)'}};

// Central severity palette (B15) — ONE map for every surface:
// donuts, stacked bars, badges/pills, table dots, Rules level chips,
// network/incident severity. Fixed across themes on purpose: a theme
// switch (incl. Crimson) must never recolor severity meaning.
// Critical red, High orange, Medium yellow, Low blue.
export const SEVERITY_COLORS={Critical:'#f87171',High:'#fb923c',
 Medium:'#fbbf24',Low:'#60a5fa'};
export const SEVERITY_ORDER=['Critical','High','Medium','Low'];
export const SEVERITY_CLASS={Critical:'p-crit',High:'p-high',
 Medium:'p-med',Low:'p-low'};
// Unified rule-level band, same as the Alerts severity band:
// level 12+ Critical, 8-11 High (level 8 is High/orange), 5-7
// Medium, 0-4 Low.
export const severityForLevel=l=>{const n=Number(l);
 return n>=12?'Critical':n>=8?'High':n>=5?'Medium':'Low';};
export const severityColor=s=>SEVERITY_COLORS[
 SEVERITY_ORDER.find(k=>k.toLowerCase()===String(s||'').toLowerCase())]
 ||'#8a97ad';

export function applyTheme(name){
  const t=THEMES[name]; if(!t) return;
  for(const k in t) document.documentElement.style.setProperty(k,t[k]);
  try{ localStorage.setItem('ct-theme',name); }catch(e){}
}
export function savedTheme(){
  try{ return localStorage.getItem('ct-theme')||'Midnight Ops'; }catch(e){ return 'Midnight Ops'; }
}
