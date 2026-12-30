// CyberTitan SOC scheduler worker (sidecar, xdr-soc-worker.service).
// Single instance ticks the Postgres registry every 5s: claims queued
// manual/retry runs, fires due registry jobs, syncs systemd-timer jobs
// (reflect only — timers keep firing during transition), purges run
// history past retention. Runs as root only because manual triggers
// start whitelisted systemd units; unit names come from code seed,
// never from user input or DB content beyond the seeded rows.
import { ensureSocSchema, workerTick } from "./scheduler.mjs";
import "./executors.mjs";

let ticking = false;
async function tick() {
  if (ticking) return;
  ticking = true;
  try { await workerTick(); }
  catch (e) { console.error("soc worker tick failed:", e?.message || e); }
  finally { ticking = false; }
}

await ensureSocSchema();
console.log("SOC scheduler worker started (tick 5s)");
await tick();
setInterval(tick, 5000);
