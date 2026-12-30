// SOC executor registrations. Phase 0 registers the one registry job
// whose engine already exists (rule inventory check). Later phases add
// their executors here (import + registerExecutor) without touching
// the scheduler core. Timer-backed jobs need no executor: the worker
// starts their whitelisted systemd unit. Jobs with enginePhase set and
// no executor fail honestly with "engine not yet installed — Phase N".
import fs from "node:fs";
import path from "node:path";
import { registerExecutor, registerTickHook } from "./scheduler.mjs";
import { registerDiscovery } from "./discovery.mjs";
import { registerIntel } from "./intel.mjs";
import { registerWorkflows } from "./workflows.mjs";
import { registerReportExecutors } from "./reports.mjs";
import { decoderValidationSweep } from "./rules.mjs";

function scanXmlDir(dir, pattern) {
  let files = 0, entries = 0, newest = null;
  let names = [];
  try { names = fs.readdirSync(dir); } catch { return { dir, files: 0, entries: 0, newest: null, missing: true }; }
  for (const name of names) {
    if (!name.endsWith(".xml")) continue;
    const full = path.join(dir, name);
    try {
      const stat = fs.statSync(full);
      if (!stat.isFile()) continue;
      files += 1;
      if (!newest || stat.mtime > newest) newest = stat.mtime;
      const text = fs.readFileSync(full, "utf8");
      entries += (text.match(pattern) || []).length;
    } catch { /* unreadable file counted in files only if stat ok */ }
  }
  return { dir, files, entries, newest: newest?.toISOString() || null };
}

// Real read-only inventory of detection content on the manager.
registerExecutor("rule-update-checks", async () => {
  const localRules = scanXmlDir("/var/ossec/etc/rules", /<rule\s+id=/g);
  const stockRules = scanXmlDir("/var/ossec/ruleset/rules", /<rule\s+id=/g);
  const localDecoders = scanXmlDir("/var/ossec/etc/decoders", /<decoder\s+name=/g);
  const stockDecoders = scanXmlDir("/var/ossec/ruleset/decoders", /<decoder\s+name=/g);
  if (localRules.missing && stockRules.missing)
    throw new Error("detection rule directories not found on manager");
  const newest = [localRules.newest, stockRules.newest,
    localDecoders.newest, stockDecoders.newest]
    .filter(Boolean).sort().pop() || null;
  return {
    customRuleFiles: localRules.files, customRules: localRules.entries,
    stockRuleFiles: stockRules.files, stockRules: stockRules.entries,
    customDecoderFiles: localDecoders.files, customDecoders: localDecoders.entries,
    stockDecoderFiles: stockDecoders.files, stockDecoders: stockDecoders.entries,
    latestContentChange: newest,
  };
});

// Phase 1: AI Intelligence Reports executors (ai-log-analysis,
// ai-daily-summary, ai-threat-reports) + narrative retry tick hook.
registerReportExecutors();

// Phase 2: decoder validation sweep (managed + custom decoders,
// sample-log parse tests where stored). Real counts, honest errors.
registerExecutor("decoder-validation", async () => decoderValidationSweep());

// Phase 3: community rule discovery + exploit intel monitoring
// executors and the per-source due-check / AI narrative tick hook.
registerDiscovery(registerExecutor, registerTickHook);

// Phase 4: Intel Platform feed sync + TI correlation executors and
// the per-feed due-sync tick hook.
registerIntel(registerExecutor, registerTickHook);

// Phase 5: scheduled automation workflows executor + per-workflow
// due-schedule tick hook (approval/autopilot gate inside).
registerWorkflows(registerExecutor, registerTickHook);
