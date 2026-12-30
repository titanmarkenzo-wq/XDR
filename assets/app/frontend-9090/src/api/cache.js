// API cache layer — stale-while-revalidate with last-good retention.
// Rules (Titan perf wave 2026-12-22):
// - Revisit paints instantly from last data; background revalidate.
// - A rejected/timed-out promise is evicted immediately and never
//   served again — Retry always fires a fresh request.
// - Caller abort (unmount/route change) never poisons the shared
//   in-flight fetch for other or future mounts.
// - Bounded memory: max entries, oldest evicted first.
// - clearCache() on login/logout/demo toggle: no demo/live leak.
const DEFAULT_FRESH_MS = 20_000;
const DEFAULT_STALE_MS = 180_000;
const MAX_ENTRIES = 200;
const store = new Map(); // key -> {data, ts, promise}
const lastData = new Map();
export const peek=(key,fallback=null)=>lastData.has(key)?lastData.get(key):fallback;
export const remember=(key,data)=>{
  if(data===undefined)return data;
  lastData.delete(key); lastData.set(key,data);
  while(lastData.size>MAX_ENTRIES)lastData.delete(lastData.keys().next().value);
  return data;
};
function trim(){
  while(store.size>MAX_ENTRIES){
    const oldest=store.keys().next().value;
    if(store.get(oldest)?.promise)break;
    store.delete(oldest);
  }
}
export function cached(key, fetcher, {signal,freshMs=DEFAULT_FRESH_MS,
    staleMs=DEFAULT_STALE_MS}={}){
  const now = Date.now();
  const hit = store.get(key);
  if(hit && hit.data !== undefined){
    const age = now - hit.ts;
    if(age < freshMs) return Promise.resolve(hit.data);
    if(age < staleMs){
      if(!hit.promise){
        hit.promise = Promise.resolve().then(()=>fetcher())
          .then(data=>{ store.set(key,{data,ts:Date.now()}); remember(key,data); })
          .catch(()=>{}) // keep last-good on error
          .finally(()=>{ const h=store.get(key); if(h)h.promise=null; });
      }
      return Promise.resolve(hit.data);
    }
  }
  if(hit && hit.promise) return hit.promise;
  const promise = Promise.resolve().then(()=>fetcher())
    .then(data=>{ store.set(key,{data,ts:Date.now()}); remember(key,data); trim(); return data; })
    .catch(err=>{
      const h=store.get(key);
      if(h&&h.data===undefined)store.delete(key); // failure never cached
      else if(h)h.promise=null;
      throw err;
    });
  store.set(key,{...(hit||{}),promise});
  trim();
  return promise;
}
export function invalidate(prefix){
  for(const key of [...store.keys()]) if(key.startsWith(prefix)) store.delete(key);
}
export function clearCache(){ store.clear(); lastData.clear(); }
export function debounce(fn, ms=250){
  let t; const d=(...args)=>{ clearTimeout(t); t=setTimeout(()=>fn(...args),ms); };
  d.cancel=()=>clearTimeout(t); return d;
}
