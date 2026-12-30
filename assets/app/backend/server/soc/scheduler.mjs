// CyberTitan Centralized AI SOC — Phase 0 scheduler registry.
// Postgres-backed jobs/schedules/runs. The API process only serves
// routes; a single sidecar worker (soc/worker.mjs) ticks and executes,
// so blue-green API instances never double-fire a job. Overlap is
// blocked at the DB level by a partial unique index (one active run
// per job). Later phases register real executors via registerExecutor
// from soc/executors.mjs — see centralized-soc/PROGRESS.md.
import { randomUUID } from "node:crypto";
import { execFile } from "node:child_process";
import { queryPostgres, postgresEnabled } from "../postgres.mjs";

export const INTERVAL_PRESETS = {
  "15m": 15, "30m": 30, "1h": 60, "6h": 360, "12h": 720,
  daily: 1440, weekly: 10080,
};
export const DISPLAY_TIMEZONE = "Asia/Karachi";

// mode: "timer"    = existing systemd timer still fires it (transition;
//                    registry reflects it, manual run starts the unit,
//                    worker never auto-fires -> no double-run)
//       "registry" = worker fires it when due and enabled
// enginePhase: set when the executor lands in a later phase; runs then
// fail honestly with "engine not yet installed", never fake success.
export const JOB_SEED = [
  { key: "ai-log-analysis", label: "AI Log Analysis", category: "AI",
    description: "Scheduled AI analysis of recent security logs with severity, threat and pattern summary.",
    mode: "registry", enginePhase: null, interval: "1h", enabled: false },
  { key: "ai-daily-summary", label: "AI Daily Summary", category: "AI",
    description: "Daily intelligence summary generated from actual alert and endpoint data.",
    mode: "registry", enginePhase: null, interval: "daily", enabled: false },
  { key: "ai-threat-reports", label: "AI Threat Reports", category: "AI",
    description: "Periodic AI threat report with period comparison, history and download.",
    mode: "registry", enginePhase: null, interval: "weekly", enabled: false },
  { key: "community-rule-discovery", label: "Community Rule Discovery", category: "Detection Content",
    description: "Monitor trusted community sources for new detection rules; human approval before activation.",
    mode: "registry", enginePhase: null, interval: "6h", enabled: false },
  { key: "exploit-intel-monitoring", label: "Exploit Intelligence Monitoring", category: "Detection Content",
    description: "Monitor exploit and vulnerability intelligence sources for relevant new threats.",
    mode: "registry", enginePhase: null, interval: "6h", enabled: false },
  { key: "rule-update-checks", label: "Rule Update Checks", category: "Detection Content",
    description: "Inventory detection rules and decoders on the manager and report counts and latest change.",
    mode: "registry", enginePhase: null, interval: "daily", enabled: true },
  { key: "decoder-validation", label: "Decoder Validation", category: "Detection Content",
    description: "Validate managed and custom decoders, test stored sample logs, and report parse failures.",
    mode: "registry", enginePhase: null, interval: "daily", enabled: false },
  { key: "intel-feed-sync", label: "Threat Intelligence Feed Sync", category: "Threat Intelligence",
    description: "Pull indicators from the intel platform into proactive blocking and case enrichment.",
    mode: "timer", enginePhase: null, interval: "12h", enabled: true,
    systemdUnit: "ct-intel-misp-pull.service", systemdTimer: "ct-intel-misp-pull.timer" },
  { key: "intel-pull", label: "Threat Intelligence Pull", category: "Threat Intelligence",
    description: "Pull external threat intelligence feeds into the local indicator store.",
    mode: "timer", enginePhase: null, interval: "12h", enabled: true,
    systemdUnit: "ct-intel-pull.service", systemdTimer: "ct-intel-pull.timer" },
  { key: "intel-expiry", label: "Indicator Expiry", category: "Threat Intelligence",
    description: "Expire stale indicators and blocks past their retention window.",
    mode: "timer", enginePhase: null, interval: "1h", enabled: true,
    systemdUnit: "ct-intel-expiry.service", systemdTimer: "ct-intel-expiry.timer" },
  { key: "osv-monitoring", label: "Vulnerability Database Monitoring", category: "Vulnerabilities",
    description: "Cross-check installed packages against public vulnerability databases and known-exploited lists.",
    mode: "timer", enginePhase: null, interval: "6h", enabled: true,
    systemdUnit: "ct-vuln-ext.service", systemdTimer: "ct-vuln-ext.timer" },
  { key: "ti-correlation", label: "Threat Intelligence Correlation", category: "Threat Intelligence",
    description: "Correlate alerts and network events with known indicators and attach event context.",
    mode: "registry", enginePhase: null, interval: "30m", enabled: false },
  { key: "scheduled-workflows", label: "Scheduled Automation Workflows", category: "Automation",
    description: "Run automation workflows on a schedule under approval and autopilot policy.",
    mode: "registry", enginePhase: null, interval: "1h", enabled: false },
  { key: "retention-snapshot", label: "Retention Snapshot", category: "Platform",
    description: "Snapshot data-retention state and index lifecycle status.",
    mode: "timer", enginePhase: null, interval: "1h", enabled: true,
    systemdUnit: "ct-retention-snapshot.service", systemdTimer: "ct-retention-snapshot.timer" },
  { key: "compliance-auto", label: "Compliance Auto Check", category: "Compliance",
    description: "Automatic compliance posture check and scheduled report generation.",
    mode: "timer", enginePhase: null, interval: "1h", enabled: true,
    systemdUnit: "ct-compliance-auto.service", systemdTimer: "ct-compliance-auto.timer" },
];

// ---- executor registry (extension point for Phases 1-5) ----
// registerExecutor(jobKey, async (ctx) => detailObject)
// ctx: { job, run, actor, trigger } ; throw Error for a failed run.
const executors = new Map();
export function registerExecutor(key, fn) { executors.set(key, fn); }
export function hasExecutor(key) { return executors.has(key); }
// Tick hooks (Phase 1+): background queues the worker drains each
// tick (e.g. AI narrative retries). Hooks must not block long;
// long work runs detached behind its own in-flight guard.
const tickHooks = [];
export function registerTickHook(fn) { tickHooks.push(fn); }

let schemaReady = null;
export function ensureSocSchema() {
  if (!postgresEnabled) return Promise.reject(new Error("postgres_unavailable"));
  if (!schemaReady) {
    schemaReady = (async () => {
      await queryPostgres(`
        CREATE TABLE IF NOT EXISTS soc_jobs (
          job_key text PRIMARY KEY,
          label text NOT NULL,
          description text NOT NULL DEFAULT '',
          category text NOT NULL DEFAULT 'General',
          mode text NOT NULL DEFAULT 'registry',
          engine_phase int,
          systemd_unit text,
          systemd_timer text,
          created_at timestamptz NOT NULL DEFAULT now(),
          updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS soc_schedules (
          job_key text PRIMARY KEY REFERENCES soc_jobs(job_key) ON DELETE CASCADE,
          enabled boolean NOT NULL DEFAULT false,
          interval_preset text NOT NULL DEFAULT '1h',
          interval_minutes int NOT NULL DEFAULT 60,
          next_run_at timestamptz,
          last_run_at timestamptz,
          last_status text,
          retry_max int NOT NULL DEFAULT 0,
          retry_delay_minutes int NOT NULL DEFAULT 5,
          retention_days int NOT NULL DEFAULT 90,
          updated_by text,
          updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE TABLE IF NOT EXISTS soc_runs (
          id uuid PRIMARY KEY,
          job_key text NOT NULL REFERENCES soc_jobs(job_key) ON DELETE CASCADE,
          trigger text NOT NULL DEFAULT 'scheduled',
          status text NOT NULL DEFAULT 'queued',
          actor text,
          attempt int NOT NULL DEFAULT 1,
          run_after timestamptz,
          queued_at timestamptz NOT NULL DEFAULT now(),
          started_at timestamptz,
          finished_at timestamptz,
          duration_ms int,
          error text,
          detail jsonb
        );
        CREATE UNIQUE INDEX IF NOT EXISTS soc_runs_one_active
          ON soc_runs(job_key) WHERE status IN ('queued','running');
        CREATE INDEX IF NOT EXISTS soc_runs_job_time
          ON soc_runs(job_key, queued_at DESC);
      `);
      for (const job of JOB_SEED) {
        await queryPostgres(
          `INSERT INTO soc_jobs (job_key,label,description,category,mode,engine_phase,systemd_unit,systemd_timer)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
           ON CONFLICT (job_key) DO UPDATE SET label=EXCLUDED.label,
             description=EXCLUDED.description, category=EXCLUDED.category,
             mode=EXCLUDED.mode, engine_phase=EXCLUDED.engine_phase,
             systemd_unit=EXCLUDED.systemd_unit,
             systemd_timer=EXCLUDED.systemd_timer, updated_at=now()`,
          [job.key, job.label, job.description, job.category, job.mode,
           job.enginePhase, job.systemdUnit || null, job.systemdTimer || null]);
        // Schedule row: seed once, never overwrite operator config.
        await queryPostgres(
          `INSERT INTO soc_schedules (job_key,enabled,interval_preset,interval_minutes,next_run_at)
           VALUES ($1,$2,$3,$4, now() + make_interval(mins => $4))
           ON CONFLICT (job_key) DO NOTHING`,
          [job.key, job.enabled, job.interval, INTERVAL_PRESETS[job.interval]]);
      }
    })().catch((e) => { schemaReady = null; throw e; });
  }
  return schemaReady;
}

const rowToSchedule = (r) => ({
  key: r.job_key, label: r.label, description: r.description,
  category: r.category, mode: r.mode, enginePhase: r.engine_phase,
  systemdUnit: r.systemd_unit, systemdTimer: r.systemd_timer,
  enabled: r.enabled, intervalPreset: r.interval_preset,
  intervalMinutes: r.interval_minutes,
  nextRunAt: r.next_run_at, lastRunAt: r.last_run_at,
  lastStatus: r.last_status, retryMax: r.retry_max,
  retryDelayMinutes: r.retry_delay_minutes,
  retentionDays: r.retention_days, updatedBy: r.updated_by,
  updatedAt: r.updated_at,
  activeRun: r.active_run_id ? {
    id: r.active_run_id, status: r.active_status,
    trigger: r.active_trigger, startedAt: r.active_started_at,
    queuedAt: r.active_queued_at,
  } : null,
  lastError: r.last_error || null,
});

export async function listSchedules() {
  await ensureSocSchema();
  const { rows } = await queryPostgres(`
    SELECT j.*, s.enabled, s.interval_preset, s.interval_minutes,
      s.next_run_at, s.last_run_at, s.last_status, s.retry_max,
      s.retry_delay_minutes, s.retention_days, s.updated_by, s.updated_at,
      a.id AS active_run_id, a.status AS active_status,
      a.trigger AS active_trigger, a.started_at AS active_started_at,
      a.queued_at AS active_queued_at,
      (SELECT error FROM soc_runs r WHERE r.job_key=j.job_key
         AND r.error IS NOT NULL ORDER BY r.queued_at DESC LIMIT 1) AS last_error
    FROM soc_jobs j JOIN soc_schedules s USING (job_key)
    LEFT JOIN soc_runs a ON a.job_key=j.job_key AND a.status IN ('queued','running')
    ORDER BY j.category, j.label`);
  return rows.map(rowToSchedule);
}

export async function getSchedule(key) {
  const all = await listSchedules();
  return all.find((s) => s.key === key) || null;
}

function httpError(status, error, extra = {}) {
  const e = new Error(error); e.statusCode = status; Object.assign(e, extra);
  return e;
}

export async function updateSchedule(key, patch, actorEmail) {
  await ensureSocSchema();
  const current = await getSchedule(key);
  if (!current) throw httpError(404, "schedule_not_found");
  let { enabled, intervalPreset, intervalMinutes, retryMax,
        retryDelayMinutes, retentionDays } = current;
  if (patch.enabled !== undefined) {
    if (typeof patch.enabled !== "boolean") throw httpError(400, "enabled_must_be_boolean");
    enabled = patch.enabled;
  }
  if (patch.intervalPreset !== undefined) {
    if (patch.intervalPreset === "custom") {
      const m = Number(patch.intervalMinutes);
      if (!Number.isInteger(m) || m < 5 || m > 43200)
        throw httpError(400, "custom_interval_minutes_5_to_43200");
      intervalPreset = "custom"; intervalMinutes = m;
    } else if (INTERVAL_PRESETS[patch.intervalPreset]) {
      intervalPreset = patch.intervalPreset;
      intervalMinutes = INTERVAL_PRESETS[patch.intervalPreset];
    } else throw httpError(400, "invalid_interval_preset");
  }
  const bounded = (v, lo, hi, name) => {
    const n = Number(v);
    if (!Number.isInteger(n) || n < lo || n > hi) throw httpError(400, name);
    return n;
  };
  if (patch.retryMax !== undefined) retryMax = bounded(patch.retryMax, 0, 5, "retry_max_0_to_5");
  if (patch.retryDelayMinutes !== undefined)
    retryDelayMinutes = bounded(patch.retryDelayMinutes, 1, 1440, "retry_delay_1_to_1440");
  if (patch.retentionDays !== undefined)
    retentionDays = bounded(patch.retentionDays, 1, 730, "retention_days_1_to_730");
  // Interval/enable change recomputes next run from now (registry jobs).
  // Timer jobs keep the systemd next elapse; registry flag is the
  // transition control and is labelled as such in the UI.
  const recompute = current.mode === "registry" &&
    (patch.enabled !== undefined || patch.intervalPreset !== undefined);
  const { rows } = await queryPostgres(
    `UPDATE soc_schedules SET enabled=$2, interval_preset=$3,
       interval_minutes=$4, retry_max=$5, retry_delay_minutes=$6,
       retention_days=$7, updated_by=$8, updated_at=now(),
       next_run_at = CASE WHEN $9 THEN now() + make_interval(mins => $4)
                          ELSE next_run_at END
     WHERE job_key=$1 RETURNING *`,
    [key, enabled, intervalPreset, intervalMinutes, retryMax,
     retryDelayMinutes, retentionDays, actorEmail, recompute]);
  if (!rows.length) throw httpError(404, "schedule_not_found");
  return getSchedule(key);
}

export async function queueManualRun(key, actorEmail) {
  await ensureSocSchema();
  const job = await getSchedule(key);
  if (!job) throw httpError(404, "schedule_not_found");
  const id = randomUUID();
  try {
    const { rows } = await queryPostgres(
      `INSERT INTO soc_runs (id,job_key,trigger,status,actor)
       VALUES ($1,$2,'manual','queued',$3) RETURNING *`,
      [id, key, actorEmail]);
    return rows[0];
  } catch (e) {
    if (e.code === "23505")
      throw httpError(409, "run_already_active",
        { detail: "A run for this job is already queued or running; overlap is blocked." });
    throw e;
  }
}

export async function listRuns(key, limit = 25) {
  await ensureSocSchema();
  const job = await getSchedule(key);
  if (!job) throw httpError(404, "schedule_not_found");
  const { rows } = await queryPostgres(
    `SELECT * FROM soc_runs WHERE job_key=$1 ORDER BY queued_at DESC LIMIT $2`,
    [key, Math.min(Math.max(Number(limit) || 25, 1), 100)]);
  return rows.map((r) => ({
    id: r.id, key: r.job_key, trigger: r.trigger, status: r.status,
    actor: r.actor, attempt: r.attempt, queuedAt: r.queued_at,
    startedAt: r.started_at, finishedAt: r.finished_at,
    durationMs: r.duration_ms, error: r.error, detail: r.detail,
  }));
}

// ---- worker side ----
function systemctlShow(unit, props) {
  return new Promise((resolve) => {
    execFile("systemctl", ["show", unit, ...props.flatMap((p) => ["-p", p])],
      { timeout: 10000 }, (err, stdout) => {
        if (err) return resolve(null);
        const out = {};
        for (const line of String(stdout).split("\n")) {
          const i = line.indexOf("=");
          if (i > 0) out[line.slice(0, i)] = line.slice(i + 1);
        }
        resolve(out);
      });
  });
}
const parseSystemdTime = (v) => {
  if (!v || v === "n/a" || v === "0") return null;
  const d = new Date(v.replace(/^[A-Za-z]{3} /, ""));
  return isNaN(d) ? null : d;
};

async function syncTimerJobs() {
  const { rows } = await queryPostgres(
    `SELECT j.job_key, j.systemd_unit, j.systemd_timer, s.last_run_at
     FROM soc_jobs j JOIN soc_schedules s USING(job_key) WHERE j.mode='timer'`);
  for (const job of rows) {
    const timer = await systemctlShow(job.systemd_timer,
      ["NextElapseUSecRealtime", "LastTriggerUSec"]);
    const svc = await systemctlShow(job.systemd_unit,
      ["Result", "ExecMainExitTimestamp", "ActiveState"]);
    if (!timer && !svc) continue;
    const next = parseSystemdTime(timer?.NextElapseUSecRealtime);
    const lastTrig = parseSystemdTime(timer?.LastTriggerUSec);
    const exitAt = parseSystemdTime(svc?.ExecMainExitTimestamp);
    const lastRun = exitAt || lastTrig;
    const status = svc?.ActiveState === "activating" || svc?.ActiveState === "active"
      ? "running" : (svc?.Result === "success" ? "succeeded" : (svc?.Result || null));
    await queryPostgres(
      `UPDATE soc_schedules SET next_run_at=COALESCE($2,next_run_at),
         last_run_at=COALESCE($3,last_run_at),
         last_status=COALESCE($4,last_status) WHERE job_key=$1`,
      [job.job_key, next, lastRun, status]);
    // Record timer-fired history once per trigger timestamp.
    if (lastTrig && status !== "running") {
      const seen = await queryPostgres(
        `SELECT 1 FROM soc_runs WHERE job_key=$1 AND trigger='system-timer'
           AND queued_at >= $2::timestamptz - interval '2 minutes'
           AND queued_at <= $2::timestamptz + interval '2 minutes' LIMIT 1`,
        [job.job_key, lastTrig.toISOString()]);
      const active = await queryPostgres(
        `SELECT 1 FROM soc_runs WHERE job_key=$1 AND status IN ('queued','running') LIMIT 1`,
        [job.job_key]);
      if (!seen.rows.length && !active.rows.length) {
        await queryPostgres(
          `INSERT INTO soc_runs (id,job_key,trigger,status,actor,queued_at,started_at,finished_at,duration_ms,error,detail)
           VALUES ($1,$2,'system-timer',$3,'system-timer',$4,$4,$5,$6,$7,$8)
           ON CONFLICT DO NOTHING`,
          [randomUUID(), job.job_key,
           status === "succeeded" ? "succeeded" : "failed",
           lastTrig.toISOString(), (exitAt || lastTrig).toISOString(),
           exitAt ? Math.max(0, exitAt - lastTrig) : null,
           status === "succeeded" ? null : `system timer result: ${svc?.Result || "unknown"}`,
           JSON.stringify({ source: "systemd-timer", unit: job.systemd_unit })]);
      }
    }
  }
}

async function executeRun(run) {
  const started = Date.now();
  const { rows: jobRows } = await queryPostgres(
    `SELECT j.*, s.retry_max, s.retry_delay_minutes, s.interval_minutes, s.enabled
     FROM soc_jobs j JOIN soc_schedules s USING(job_key) WHERE j.job_key=$1`,
    [run.job_key]);
  const job = jobRows[0];
  let status = "succeeded", error = null, detail = null;
  try {
    const fn = executors.get(run.job_key);
    if (fn) {
      detail = await fn({ job, run, actor: run.actor, trigger: run.trigger });
    } else if (job.mode === "timer" && job.systemd_unit) {
      detail = await startSystemdUnit(job.systemd_unit);
    } else {
      const phase = job.engine_phase ? `Phase ${job.engine_phase}` : "a later phase";
      throw new Error(`engine not yet installed — ${phase}`);
    }
  } catch (e) {
    status = "failed";
    error = String(e?.message || e).slice(0, 1000);
  }
  const duration = Date.now() - started;
  await queryPostgres(
    `UPDATE soc_runs SET status=$2, finished_at=now(), duration_ms=$3,
       error=$4, detail=$5 WHERE id=$1`,
    [run.id, status, duration, error,
     detail ? JSON.stringify(detail).slice(0, 8000) : null]);
  await queryPostgres(
    `UPDATE soc_schedules SET last_run_at=now(), last_status=$2,
       next_run_at = CASE WHEN $3='registry' AND enabled
         THEN now() + make_interval(mins => interval_minutes)
         ELSE next_run_at END
     WHERE job_key=$1`,
    [run.job_key, status, job.mode]);
  // Retry with backoff config; the retry is a fresh queued run so the
  // one-active index still guards overlap.
  if (status === "failed" && run.attempt <= (job.retry_max || 0) &&
      !/engine not yet installed/.test(error || "")) {
    await queryPostgres(
      `INSERT INTO soc_runs (id,job_key,trigger,status,actor,attempt,run_after)
       VALUES ($1,$2,'retry','queued',$3,$4, now() + make_interval(mins => $5))
       ON CONFLICT DO NOTHING`,
      [randomUUID(), run.job_key, run.actor, run.attempt + 1,
       job.retry_delay_minutes || 5]);
  }
  return status;
}

async function startSystemdUnit(unit) {
  // Whitelist: unit names come from the seed in code, never from input.
  if (!/^[a-z0-9-]+\.service$/.test(unit)) throw new Error("invalid unit");
  // Phase 7: a missing/masked unit reports Result=success from
  // `systemctl show` (LoadState=not-found) while `systemctl start`
  // exits non-zero — never report that as a successful run.
  const before = await systemctlShow(unit, ["LoadState"]);
  if (!before || before.LoadState !== "loaded")
    throw new Error(
      `system service ${unit} not loaded (loadState=${before?.LoadState || "unknown"})`);
  return new Promise((resolve, reject) => {
    execFile("systemctl", ["start", unit],
      { timeout: 30 * 60 * 1000, maxBuffer: 1024 * 1024 },
      async (err) => {
        const svc = await systemctlShow(unit,
          ["Result", "ExecMainStatus", "ActiveState", "LoadState"]);
        if (err && svc?.Result !== "success")
          return reject(new Error(
            `system service ${unit} failed (result=${svc?.Result || "unknown"}, exit=${svc?.ExecMainStatus ?? "?"})`));
        if (err && !["active", "activating"].includes(svc?.ActiveState))
          return reject(new Error(
            `system service ${unit} start failed (loadState=${svc?.LoadState || "unknown"}, activeState=${svc?.ActiveState || "unknown"})`));
        resolve({ source: "systemd", unit, result: svc?.Result || "success" });
      });
  });
}

export async function workerTick() {
  await ensureSocSchema();
  // Stale-run recovery: a worker that died mid-run must not lock a job.
  await queryPostgres(
    `UPDATE soc_runs SET status='failed', finished_at=now(),
       error='worker interrupted (stale run recovered)'
     WHERE status='running' AND started_at < now() - interval '45 minutes'`);
  await syncTimerJobs().catch((e) =>
    console.error("soc timer sync failed:", e.message));
  // Claim queued runs (manual + retry) whose time has come.
  const { rows: queued } = await queryPostgres(
    `UPDATE soc_runs SET status='running', started_at=now()
     WHERE id IN (SELECT id FROM soc_runs WHERE status='queued'
       AND (run_after IS NULL OR run_after <= now())
       ORDER BY queued_at LIMIT 4)
     RETURNING *`);
  for (const run of queued) await executeRun(run);
  // Fire due registry jobs. Disabled jobs never fire; timer jobs are
  // owned by systemd during transition and are never fired here.
  const { rows: due } = await queryPostgres(
    `SELECT s.job_key FROM soc_schedules s JOIN soc_jobs j USING(job_key)
     WHERE s.enabled AND j.mode='registry'
       AND s.next_run_at IS NOT NULL AND s.next_run_at <= now()`);
  for (const { job_key } of due) {
    try {
      const { rows } = await queryPostgres(
        `INSERT INTO soc_runs (id,job_key,trigger,status,actor,started_at)
         VALUES ($1,$2,'scheduled','running','scheduler',now()) RETURNING *`,
        [randomUUID(), job_key]);
      await executeRun(rows[0]);
    } catch (e) {
      if (e.code !== "23505") throw e; // already active: overlap blocked
    }
  }
  for (const hook of tickHooks) {
    try { await hook(); }
    catch (e) { console.error("soc tick hook failed:", e?.message); }
  }
  // Retention purge per job config.
  await queryPostgres(
    `DELETE FROM soc_runs r USING soc_schedules s
     WHERE r.job_key=s.job_key AND r.status IN ('succeeded','failed')
       AND r.finished_at < now() - make_interval(days => s.retention_days)`);
}

// ---- HTTP routes (mounted by index.mjs before the legacy fallback) ----
export async function handleSocRoute(request, response, url, helpers) {
  if (!url.pathname.startsWith("/api/soc/")) return false;
  const { json, body, requirePermission, audit } = helpers;
  try {
    if (url.pathname === "/api/soc/schedules" && request.method === "GET") {
      const actor = requirePermission(request, response, "schedule:read");
      if (!actor) return true;
      return json(response, 200, {
        schedules: await listSchedules(),
        timezone: DISPLAY_TIMEZONE,
        presets: Object.keys(INTERVAL_PRESETS).concat("custom"),
      }), true;
    }
    const m = url.pathname.match(/^\/api\/soc\/schedules\/([a-z0-9-]+)(\/runs|\/run)?$/);
    if (m) {
      const [, key, sub] = m;
      if (!sub && request.method === "PATCH") {
        const actor = requirePermission(request, response, "schedule:manage");
        if (!actor) return true;
        const patch = await body(request);
        const before = await getSchedule(key);
        if (!before) return json(response, 404, { error: "schedule_not_found" }), true;
        const after = await updateSchedule(key, patch, actor.email);
        audit(actor, "Update automation schedule",
          `${key}: enabled ${before.enabled}->${after.enabled}, interval ${before.intervalPreset}->${after.intervalPreset} (${after.intervalMinutes}m), retry ${after.retryMax}, retention ${after.retentionDays}d`);
        return json(response, 200, { schedule: after }), true;
      }
      if (sub === "/run" && request.method === "POST") {
        const actor = requirePermission(request, response, "schedule:manage");
        if (!actor) return true;
        await body(request).catch(() => ({}));
        try {
          const run = await queueManualRun(key, actor.email);
          audit(actor, "Manual automation run", key);
          return json(response, 202, { accepted: true, run: {
            id: run.id, key: run.job_key, status: run.status,
            trigger: run.trigger, queuedAt: run.queued_at } }), true;
        } catch (e) {
          if (e.statusCode === 409) {
            audit(actor, "Manual automation run blocked (overlap)", key, "Failed");
            return json(response, 409, { error: e.message, detail: e.detail }), true;
          }
          throw e;
        }
      }
      if (sub === "/runs" && request.method === "GET") {
        const actor = requirePermission(request, response, "schedule:read");
        if (!actor) return true;
        return json(response, 200, {
          runs: await listRuns(key, url.searchParams.get("limit")),
        }), true;
      }
    }
    // Honest 404 for unknown SOC routes — never the legacy fake Queued.
    return json(response, 404, { error: "not_found" }), true;
  } catch (e) {
    const status = Number.isInteger(e?.statusCode) ? e.statusCode : 500;
    if (status >= 500) console.error("soc route failed:", url.pathname, e?.message);
    return json(response, status, {
      error: status >= 500 ? "internal_server_error" : e.message,
    }), true;
  }
}
