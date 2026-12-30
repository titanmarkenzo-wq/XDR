// CyberTitan Centralized AI SOC — Phase 6: AI SOC Control Center.
// One aggregate endpoint over Phases 0-5 real state. Every card is
// computed from live DB rows / service probes at request time (short
// SWR cache); a failing source degrades only its own card with an
// honest partial/failed label, never a blank board and never a
// hardcoded status. Generalized labels only in anything returned.
import fs from "node:fs";
import os from "node:os";
import { execFile } from "node:child_process";
import { queryPostgres } from "../postgres.mjs";
import { listSchedules } from "./scheduler.mjs";
import { listReports, probeModel, sanitizeLabel } from "./reports.mjs";
import { intelHealth } from "./intel.mjs";
import { workflowsOverview } from "./workflows.mjs";

const env = (n) => (process.env[n] || "").trim();
export const CHIPS = ["Active", "Disabled", "Running",
  "Pending Approval", "Completed", "Failed", "Requires Attention"];

// ---------- pure status computation (contract-tested) ----------
export const isFailedStatus = (s) =>
  !!s && !["succeeded", "running", "queued", "ok", "not-modified",
    "success", "not-enabled"].includes(String(s).toLowerCase());

export function aiStatusChip({ model, gatewayOk, engineActive,
                               narrativeGenerating }) {
  if (narrativeGenerating) return "Running";
  const modelOk = model === "connected";
  if (!modelOk && !gatewayOk) return "Failed";
  if (!modelOk || !gatewayOk || engineActive === false)
    return "Requires Attention";
  return "Active";
}
export function reportsChip({ total, latestNarrative, generating,
                              schedulesEnabled }) {
  if (generating) return "Running";
  if (total > 0 && ["offline", "pending"].includes(latestNarrative))
    return "Requires Attention";
  if (!schedulesEnabled) return "Disabled";
  if (total > 0 && latestNarrative === "ready") return "Completed";
  return "Active";
}
export function discoveryChip({ pending, checking, failingSources,
                                enabledSources }) {
  if (checking) return "Running";
  if (pending > 0) return "Pending Approval";
  if (failingSources > 0) return "Failed";
  if (!enabledSources) return "Disabled";
  return "Active";
}
export function intelChip({ reachable, syncing, syncError,
                            syncScheduled }) {
  if (!reachable) return "Failed";
  if (syncing) return "Running";
  if (syncError) return "Requires Attention";
  if (!syncScheduled) return "Active";
  return "Active";
}
export function workflowsChip({ reachable, pendingApprovals, running }) {
  if (!reachable) return "Failed";
  if (running) return "Running";
  if (pendingApprovals > 0) return "Pending Approval";
  return "Active";
}
export function jobsChip({ failed, running, enabled }) {
  if (running > 0) return "Running";
  if (failed > 0) return "Failed";
  if (!enabled) return "Disabled";
  return "Active";
}
export function deployChip({ pendingRestart, staged, failed }) {
  if (pendingRestart > 0) return "Pending Approval";
  if (failed > 0) return "Failed";
  if (staged > 0) return "Active";
  return "Completed";
}
export function diskState({ freeBytes, totalBytes }) {
  if (freeBytes == null || !totalBytes)
    return { state: "unknown", freePct: null };
  const freePct = (freeBytes / totalBytes) * 100;
  const state = freeBytes <= 2 * 1024 ** 3 || freePct <= 3 ? "critical"
    : freePct <= 15 ? "warning" : "ok";
  return { state, freePct: Math.round(freePct * 10) / 10 };
}
export function systemChip({ disk, postgresOk, servicesDown }) {
  if (disk === "critical" || postgresOk === false) return "Failed";
  if (disk === "warning" || disk === "unknown" || servicesDown > 0)
    return "Requires Attention";
  return "Active";
}
export function integrationsChip(items) {
  if (items.some((i) => i.status === "Error")) return "Failed";
  if (items.some((i) => i.status === "Not configured"))
    return "Requires Attention";
  return "Active";
}
// Monotonic systemd timers expose no NextElapse, so the registry
// next_run_at for timer jobs can sit behind last_run_at. Derive the
// next elapse from last run + interval instead of false-flagging
// overdue; registry jobs always use their stored next_run_at.
export function effectiveNextRun(s) {
  if (!s?.nextRunAt) return null;
  const next = new Date(s.nextRunAt).getTime();
  if (s.mode === "timer" && s.lastRunAt &&
      next <= new Date(s.lastRunAt).getTime())
    return new Date(new Date(s.lastRunAt).getTime() +
      (s.intervalMinutes || 60) * 60000).toISOString();
  return s.nextRunAt;
}
export const integrationItemChip = (status) =>
  status === "Connected" ? "Active"
    : status === "Error" ? "Failed" : "Requires Attention";

// ---------- helpers ----------
const clean = (v, max = 300) =>
  sanitizeLabel(String(v ?? "")).slice(0, max);
const iso = (v) => (v ? new Date(v).toISOString() : null);
const num = (v) => (v == null ? null : Number(v));

function serviceState(unit) {
  return new Promise((resolve) => {
    execFile("systemctl",
      ["show", unit, "-p", "ActiveState", "-p", "SubState",
       "-p", "NRestarts", "-p", "ActiveEnterTimestamp"],
      { timeout: 5000 }, (err, stdout) => {
        if (err) return resolve(null);
        const out = {};
        for (const line of String(stdout).split("\n")) {
          const i = line.indexOf("=");
          if (i > 0) out[line.slice(0, i)] = line.slice(i + 1);
        }
        const since = out.ActiveEnterTimestamp
          ? new Date(out.ActiveEnterTimestamp.replace(/^[A-Za-z]{3} /, ""))
          : null;
        resolve({
          active: out.ActiveState === "active",
          state: out.ActiveState || "unknown",
          subState: out.SubState || null,
          restarts: Number(out.NRestarts || 0),
          since: since && !isNaN(since) ? since.toISOString() : null,
        });
      });
  });
}

async function gatewayProbe() {
  const url = (env("AISOC_GATEWAY_URL") || "http://127.0.0.1:8088")
    .replace(/\/+$/, "");
  const token = env("AISOC_GATEWAY_TOKEN");
  const out = { configured: !!token, reachable: false, health: null,
    verdicts: null, latestVerdict: null, error: null };
  try {
    const h = await fetch(`${url}/health`,
      { signal: AbortSignal.timeout(4000) });
    out.reachable = h.ok;
    if (h.ok) {
      const d = await h.json().catch(() => ({}));
      out.health = { indexerReachable: !!d.indexer_reachable,
        minLevel: num(d.min_level) };
    } else out.error = `verdict gateway http ${h.status}`;
  } catch (e) {
    out.error = `verdict gateway unreachable (${e?.cause?.code || e?.message || e})`;
    return out;
  }
  if (!token) { out.error = out.error || "verdict gateway token not configured"; return out; }
  try {
    const res = await fetch(`${url}/v1/verdicts?limit=500`, {
      headers: { authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(8000) });
    if (!res.ok) { out.error = `verdicts http ${res.status}`; return out; }
    const items = (await res.json()).items || [];
    const byVerdict = {};
    let latest = null;
    for (const v of items) {
      byVerdict[v.verdict] = (byVerdict[v.verdict] || 0) + 1;
      const t = Number(v.created_at) * 1000;
      if (Number.isFinite(t) && (!latest || t > latest.atMs))
        latest = { atMs: t, verdict: v.verdict,
          confidence: num(v.confidence), ruleId: v.rule_id ?? null,
          endpoint: clean(v.agent, 120) || null,
          analystVerdict: v.analyst_verdict || null };
    }
    out.verdicts = { scanned: items.length, byVerdict };
    out.latestVerdict = latest ? { ...latest,
      at: new Date(latest.atMs).toISOString(), atMs: undefined } : null;
  } catch (e) {
    out.error = `verdicts unavailable (${e?.cause?.code || e?.message || e})`;
  }
  return out;
}

const q = async (sql, params = []) =>
  (await queryPostgres(sql, params)).rows;

// ---------- card builders (each may throw; caller isolates) ----------
async function aiCard(ctx) {
  const [model, gateway, engine, gatewaySvc, worker, reports] =
    await Promise.all([
      probeModel(3000).catch((e) => ({ status: "offline",
        model: null, error: String(e?.message || e) })),
      gatewayProbe(),
      serviceState("xdr-engine.service"),
      serviceState("xdr-gateway.service"),
      serviceState("xdr-soc-worker.service"),
      ctx.reports().catch(() => null),
    ]);
  const generating = (reports?.latest || [])
    .some((r) => r.narrativeStatus === "generating");
  const status = aiStatusChip({ model: model.status,
    gatewayOk: gateway.reachable && !gateway.error,
    engineActive: engine ? engine.active : null,
    narrativeGenerating: generating });
  return {
    id: "ai", title: "AI Analysis", status, route: "reports",
    permission: "dashboard:read",
    headline: model.status === "connected"
      ? `Model ${model.model || ""} connected`
      : model.status === "not_configured"
        ? "AI model is not configured on the server"
        : "AI model host unreachable — statistics stay real, narratives retry",
    counts: { verdictsScanned: gateway.verdicts?.scanned ?? null,
      reports: reports?.total ?? null },
    detail: {
      model: { status: model.status, name: model.model || null,
        error: model.error ? clean(model.error) : null },
      gateway: { configured: gateway.configured,
        reachable: gateway.reachable, health: gateway.health,
        error: gateway.error ? clean(gateway.error) : null },
      engine: engine && { ...engine, label: "AI verdict engine" },
      gatewayService: gatewaySvc &&
        { ...gatewaySvc, label: "AI verdict gateway" },
      worker: worker && { ...worker, label: "Scheduler worker" },
      verdicts: gateway.verdicts,
      latestVerdict: gateway.latestVerdict,
      latestReport: reports?.latest?.[0] || null,
    },
    partial: !gateway.reachable || model.status !== "connected" ||
      !engine || !worker,
    updatedAt: new Date().toISOString(),
  };
}

async function reportsData() {
  const [latest, totals] = await Promise.all([
    listReports({ limit: 5 }),
    q(`SELECT count(*)::int AS total,
         count(*) FILTER (WHERE narrative_status='ready')::int AS ready,
         count(*) FILTER (WHERE narrative_status='offline')::int AS offline,
         count(*) FILTER (WHERE narrative_status IN ('pending','generating'))::int AS pending,
         max(generated_at) AS latest_at
       FROM soc_reports`),
  ]);
  return { latest: latest.map((r) => ({ id: r.id, kind: r.kind,
      title: clean(r.title), generatedAt: iso(r.generatedAt),
      narrativeStatus: r.narrativeStatus, trigger: r.trigger,
      totalAlerts: r.summary?.totalAlerts ?? null,
      totalEvents: r.summary?.totalEvents ?? null })),
    total: totals[0].total, ready: totals[0].ready,
    offline: totals[0].offline, pending: totals[0].pending,
    latestAt: iso(totals[0].latest_at) };
}

async function reportsCard(ctx) {
  const [data, schedules] = await Promise.all([
    ctx.reports(), ctx.schedules()]);
  const aiJobs = schedules.filter((s) =>
    ["ai-log-analysis", "ai-daily-summary", "ai-threat-reports"]
      .includes(s.key));
  const enabled = aiJobs.filter((s) => s.enabled).length;
  const generating = data.latest
    .some((r) => r.narrativeStatus === "generating") ||
    aiJobs.some((s) => s.activeRun);
  return {
    id: "reports", title: "Intelligence Reports",
    status: reportsChip({ total: data.total,
      latestNarrative: data.latest[0]?.narrativeStatus || null,
      generating, schedulesEnabled: enabled > 0 }),
    route: "reports", permission: "report:read",
    headline: data.total
      ? `${data.total} reports stored, latest narrative ${data.latest[0]?.narrativeStatus || "unknown"}`
      : "No intelligence reports generated yet",
    counts: { total: data.total, narrativeReady: data.ready,
      narrativeOffline: data.offline, narrativePending: data.pending,
      schedulesEnabled: enabled, schedulesTotal: aiJobs.length },
    items: data.latest,
    detail: { latestAt: data.latestAt,
      schedules: aiJobs.map((s) => ({ key: s.key, label: s.label,
        enabled: s.enabled, nextRunAt: iso(s.nextRunAt),
        lastStatus: s.lastStatus })) },
    partial: false, updatedAt: new Date().toISOString(),
  };
}

async function discoveryCard() {
  const [counts, pendingItems, sources] = await Promise.all([
    q(`SELECT status, count(*)::int AS n FROM soc_discovered_items
       GROUP BY status`),
    q(`SELECT i.id, i.title, i.format, i.author, i.fetched_at,
         i.analysis->>'priority' AS priority,
         (i.analysis->>'priorityScore')::int AS score,
         s.label AS source_label
       FROM soc_discovered_items i
       LEFT JOIN soc_discovery_sources s ON s.source_key = i.source_key
       WHERE i.status='pending'
       ORDER BY (i.analysis->>'priorityScore')::int DESC NULLS LAST,
         i.fetched_at DESC LIMIT 5`),
    q(`SELECT source_key, label, enabled, last_status, last_error,
         failed_attempts, checking, last_check_at, next_check_at,
         total_found FROM soc_discovery_sources
       ORDER BY CASE source_key WHEN 'manual' THEN 1 ELSE 0 END, label`),
  ]);
  const byStatus = Object.fromEntries(counts.map((r) => [r.status, r.n]));
  const pending = byStatus.pending || 0;
  const enabledSources = sources.filter((s) => s.enabled).length;
  const failing = sources.filter((s) => s.enabled &&
    (isFailedStatus(s.last_status) || s.failed_attempts > 0));
  const checking = sources.some((s) => s.checking);
  return {
    id: "discovery", title: "Rule Discovery & Approvals",
    status: discoveryChip({ pending, checking,
      failingSources: failing.length, enabledSources }),
    route: "discovery", permission: "rule:read",
    headline: pending
      ? `${pending} discovered items awaiting human approval`
      : "No discovered items awaiting approval",
    counts: { pending, approved: byStatus.approved || 0,
      rejected: byStatus.rejected || 0,
      rolledBack: byStatus["rolled-back"] || 0,
      sourcesEnabled: enabledSources, sourcesTotal: sources.length,
      sourcesFailing: failing.length },
    items: pendingItems.map((r) => ({ id: r.id,
      title: clean(r.title, 160), format: r.format,
      author: clean(r.author, 80) || null,
      source: clean(r.source_label, 80) || null,
      priority: r.priority, score: r.score,
      fetchedAt: iso(r.fetched_at) })),
    detail: { sources: sources.map((s) => ({ key: s.source_key,
        label: clean(s.label, 100), enabled: s.enabled,
        lastStatus: s.last_status, failedAttempts: s.failed_attempts,
        checking: s.checking, lastCheckAt: iso(s.last_check_at),
        nextCheckAt: iso(s.next_check_at), totalFound: s.total_found,
        error: s.last_error ? clean(s.last_error) : null })) },
    partial: failing.length > 0,
    updatedAt: new Date().toISOString(),
  };
}

async function intelCard() {
  const [health, syncRows, corr, auditRows] = await Promise.all([
    intelHealth().catch((e) => ({ configured: true, reachable: false,
      error: String(e?.message || e) })),
    q(`SELECT feed_id, feed_name, enabled, interval_minutes,
         last_sync_at, next_sync_at, last_status, last_error, syncing
       FROM soc_intel_feed_sync ORDER BY feed_id`).catch(() => null),
    q(`SELECT count(*)::int AS total,
         count(*) FILTER (WHERE matched)::int AS matched,
         count(*) FILTER (WHERE matched AND created_at > now() - interval '24 hours')::int AS matched24h,
         max(created_at) AS latest_at FROM soc_intel_correlations`)
      .catch(() => null),
    q(`SELECT actor, action, target, result, created_at
       FROM soc_intel_audit ORDER BY created_at DESC LIMIT 5`)
      .catch(() => null),
  ]);
  const sync = syncRows || [];
  const syncError = sync.find((s) => s.last_error ||
    isFailedStatus(s.last_status));
  return {
    id: "intel", title: "Threat Intelligence Sync",
    status: intelChip({ reachable: !!health.reachable,
      syncing: sync.some((s) => s.syncing),
      syncError: !!syncError,
      syncScheduled: sync.filter((s) => s.enabled).length }),
    route: "intel", permission: "threat_intelligence:read",
    headline: health.reachable
      ? "Intel platform reachable"
      : "Intel platform unreachable — sync state shown from local records",
    counts: { feedSchedules: sync.length,
      feedSchedulesEnabled: sync.filter((s) => s.enabled).length,
      correlations: corr?.[0]?.total ?? null,
      correlationMatches: corr?.[0]?.matched ?? null,
      matches24h: corr?.[0]?.matched24h ?? null },
    items: (auditRows || []).map((r) => ({ actor: r.actor,
      action: clean(r.action, 140), target: clean(r.target, 140),
      result: r.result, at: iso(r.created_at) })),
    detail: {
      platform: { configured: !!health.configured,
        reachable: !!health.reachable,
        version: health.version || null,
        latencyMs: health.latencyMs ?? null,
        org: health.serviceAccount?.org || null,
        error: health.error ? clean(health.error) : null },
      feedSync: sync.map((s) => ({ feedId: s.feed_id,
        name: clean(s.feed_name, 120), enabled: s.enabled,
        intervalMinutes: s.interval_minutes,
        lastSyncAt: iso(s.last_sync_at), nextSyncAt: iso(s.next_sync_at),
        lastStatus: s.last_status, syncing: s.syncing,
        error: s.last_error ? clean(s.last_error) : null })),
      latestCorrelationAt: iso(corr?.[0]?.latest_at),
    },
    partial: !health.reachable || syncRows === null || corr === null,
    updatedAt: new Date().toISOString(),
  };
}

async function workflowsCard() {
  const [overview, approvals, schedules, auditRows] = await Promise.all([
    workflowsOverview().catch((e) => ({ configured: true,
      reachable: false, workflowCount: null, productionCount: null,
      pendingApprovals: null, error: String(e?.message || e) })),
    q(`SELECT id, workflow_name, source, reason, requested_by,
         destructive_actions, created_at FROM soc_workflow_approvals
       WHERE status='pending' ORDER BY created_at DESC LIMIT 5`)
      .catch(() => null),
    q(`SELECT count(*)::int AS total,
         count(*) FILTER (WHERE enabled)::int AS enabled,
         count(*) FILTER (WHERE running)::int AS running,
         min(next_run_at) FILTER (WHERE enabled) AS next_run_at
       FROM soc_workflow_schedules`).catch(() => null),
    q(`SELECT actor, action, target, result, created_at
       FROM soc_workflow_audit ORDER BY created_at DESC LIMIT 5`)
      .catch(() => null),
  ]);
  const pending = overview.pendingApprovals ??
    (approvals ? approvals.length : null);
  return {
    id: "workflows", title: "Automation Workflows",
    status: workflowsChip({ reachable: !!overview.reachable,
      pendingApprovals: pending || 0,
      running: (schedules?.[0]?.running || 0) > 0 }),
    route: "playbooks", permission: "workflow:read",
    headline: overview.reachable
      ? `${overview.workflowCount ?? "?"} workflows, ${pending ?? "?"} approvals pending`
      : "Automation engine unreachable — approval queue shown from local records",
    counts: { workflows: overview.workflowCount,
      production: overview.productionCount,
      pendingApprovals: pending,
      schedules: schedules?.[0]?.total ?? null,
      schedulesEnabled: schedules?.[0]?.enabled ?? null },
    items: (approvals || []).map((r) => ({ id: r.id,
      workflow: clean(r.workflow_name, 140), source: r.source,
      reason: clean(r.reason, 200), requestedBy: r.requested_by,
      destructive: Array.isArray(r.destructive_actions)
        ? r.destructive_actions.length : 0,
      at: iso(r.created_at) })),
    detail: { configured: !!overview.configured,
      reachable: !!overview.reachable,
      nextScheduledRunAt: iso(schedules?.[0]?.next_run_at),
      recentActions: (auditRows || []).map((r) => ({ actor: r.actor,
        action: clean(r.action, 140), target: clean(r.target, 140),
        result: r.result, at: iso(r.created_at) })),
      error: overview.error ? clean(overview.error) : null },
    partial: !overview.reachable || approvals === null,
    updatedAt: new Date().toISOString(),
  };
}

async function jobsCard(ctx) {
  const [schedules, recent, failed24] = await Promise.all([
    ctx.schedules(),
    q(`SELECT r.job_key, j.label, r.status, r.trigger, r.actor,
         r.queued_at, r.finished_at, r.duration_ms, r.error
       FROM soc_runs r LEFT JOIN soc_jobs j USING (job_key)
       ORDER BY r.queued_at DESC LIMIT 8`),
    q(`SELECT count(*)::int AS n FROM soc_runs
       WHERE status='failed' AND queued_at > now() - interval '24 hours'`),
  ]);
  const failed = schedules.filter((s) => s.enabled &&
    isFailedStatus(s.lastStatus));
  const running = schedules.filter((s) => s.activeRun);
  const enabled = schedules.filter((s) => s.enabled).length;
  return {
    id: "jobs", title: "Automation & Scheduler Jobs",
    status: jobsChip({ failed: failed.length,
      running: running.length, enabled }),
    route: "automation", permission: "schedule:read",
    headline: failed.length
      ? `${failed.length} enabled job(s) failed on last run`
      : `${enabled} of ${schedules.length} scheduled features enabled`,
    counts: { total: schedules.length, enabled,
      running: running.length, failedLastRun: failed.length,
      failed24h: failed24[0].n },
    items: recent.map((r) => ({ key: r.job_key,
      label: clean(r.label || r.job_key, 120), status: r.status,
      trigger: r.trigger, actor: r.actor, queuedAt: iso(r.queued_at),
      finishedAt: iso(r.finished_at), durationMs: r.duration_ms,
      error: r.error ? clean(r.error) : null })),
    detail: { failedJobs: failed.map((s) => ({ key: s.key,
        label: s.label, lastStatus: s.lastStatus,
        lastRunAt: iso(s.lastRunAt),
        error: s.lastError ? clean(s.lastError) : null })),
      runningJobs: running.map((s) => ({ key: s.key, label: s.label,
        status: s.activeRun.status,
        startedAt: iso(s.activeRun.startedAt || s.activeRun.queuedAt) })) },
    partial: false, updatedAt: new Date().toISOString(),
  };
}

async function scheduleCard(ctx) {
  const schedules = await ctx.schedules();
  const upcoming = schedules
    .filter((s) => (s.enabled || s.mode === "timer") && s.nextRunAt)
    .map((s) => ({ ...s, effectiveNextRunAt: effectiveNextRun(s) }))
    .sort((a, b) => new Date(a.effectiveNextRunAt) -
      new Date(b.effectiveNextRunAt));
  const overdue = upcoming.filter((s) =>
    new Date(s.effectiveNextRunAt) < Date.now() - 5 * 60000 &&
    !s.activeRun);
  return {
    id: "schedule", title: "Scheduled Operations",
    status: schedules.some((s) => s.activeRun) ? "Running"
      : overdue.length ? "Requires Attention"
      : upcoming.length ? "Active" : "Disabled",
    route: "automation", permission: "schedule:read",
    headline: upcoming.length
      ? `Next: ${upcoming[0].label}`
      : "No scheduled operations upcoming",
    counts: { upcoming: upcoming.length, overdue: overdue.length,
      enabled: schedules.filter((s) => s.enabled).length,
      total: schedules.length },
    items: upcoming.slice(0, 6).map((s) => ({ key: s.key,
      label: s.label, category: s.category, mode: s.mode,
      intervalPreset: s.intervalPreset,
      nextRunAt: iso(s.effectiveNextRunAt),
      lastStatus: s.lastStatus,
      overdue: new Date(s.effectiveNextRunAt) < Date.now() - 5 * 60000 })),
    detail: { timezone: "Asia/Karachi",
      nextRunNote: "Timer-backed jobs: next elapse derived from last run + interval when the system timer exposes no next-elapse time." },
    partial: false, updatedAt: new Date().toISOString(),
  };
}

async function deployCard() {
  const [deploys, content] = await Promise.all([
    q(`SELECT state, count(*)::int AS n, max(created_at) AS latest_at
       FROM soc_deploy_requests GROUP BY state`),
    q(`SELECT deploy_state, count(*)::int AS n FROM soc_content_items
       WHERE deleted_at IS NULL GROUP BY deploy_state`),
  ]);
  const d = Object.fromEntries(deploys.map((r) => [r.state, r.n]));
  const c = Object.fromEntries(content.map((r) => [r.deploy_state, r.n]));
  const pendingRestart = d["pending-restart"] || 0;
  return {
    id: "deploy", title: "Rules & Decoders Deployment",
    status: deployChip({ pendingRestart, staged: c.staged || 0,
      failed: (d.failed || 0) + (c.failed || 0) }),
    route: "rules", permission: "rule:read",
    headline: pendingRestart
      ? `${pendingRestart} deploy request(s) awaiting SIEM restart confirmation`
      : "No deployment awaiting restart confirmation",
    counts: { pendingRestart, stagedItems: c.staged || 0,
      deployedItems: c.deployed || 0,
      failedDeploys: d.failed || 0, failedItems: c.failed || 0 },
    items: deploys.map((r) => ({ state: r.state, count: r.n,
      latestAt: iso(r.latest_at) })),
    detail: {}, partial: false, updatedAt: new Date().toISOString(),
  };
}

async function systemCard() {
  let disk = { freeBytes: null, totalBytes: null };
  try {
    const st = fs.statfsSync("/");
    disk = { freeBytes: st.bavail * st.bsize,
      totalBytes: st.blocks * st.bsize };
  } catch { /* labelled unknown below */ }
  const guard = diskState(disk);
  const started = Date.now();
  let postgresOk = true, postgresMs = null;
  try {
    await queryPostgres("SELECT 1");
    postgresMs = Date.now() - started;
  } catch { postgresOk = false; }
  const [api, worker, engine, gateway] = await Promise.all([
    serviceState("xdr-api.service"), serviceState("xdr-soc-worker.service"),
    serviceState("xdr-engine.service"), serviceState("xdr-gateway.service"),
  ]);
  const services = [
    { label: "Dashboard API", ...api },
    { label: "Scheduler worker", ...worker },
    { label: "AI verdict engine", ...engine },
    { label: "AI verdict gateway", ...gateway },
  ].map((s) => ({ label: s.label,
    active: s.active ?? null, state: s.state || "unknown",
    restarts: s.restarts ?? null, since: s.since || null }));
  const down = services.filter((s) => s.active === false).length;
  const mem = process.memoryUsage();
  return {
    id: "system", title: "System Health & Disk Guard",
    status: systemChip({ disk: guard.state, postgresOk,
      servicesDown: down }),
    route: "settings", permission: "dashboard:read",
    headline: guard.state === "critical"
      ? "Disk guard critical — free space below safe threshold"
      : guard.state === "warning"
        ? "Disk guard warning — free space under 15%"
        : "Disk guard OK",
    counts: { servicesDown: down,
      diskFreePct: guard.freePct },
    detail: {
      disk: { state: guard.state, freePct: guard.freePct,
        freeBytes: disk.freeBytes, totalBytes: disk.totalBytes,
        guard: "generation refused under 2 GB free or 3% free" },
      postgres: { ok: postgresOk, latencyMs: postgresMs },
      services,
      host: { uptimeSeconds: Math.round(os.uptime()),
        load1m: Math.round(os.loadavg()[0] * 100) / 100,
        cpuCount: os.cpus().length,
        memoryTotalBytes: os.totalmem(), memoryFreeBytes: os.freemem() },
      apiProcess: { uptimeSeconds: Math.round(process.uptime()),
        rssBytes: mem.rss },
    },
    partial: guard.state === "unknown" || services.some((s) => s.active === null),
    updatedAt: new Date().toISOString(),
  };
}

// Network Monitor / Network IDS telemetry is local files on this
// platform (the connector API URLs are stale placeholders that return
// non-JSON, which is why the health snapshot hides them). Probe the
// real telemetry path: readable + fresh mtime = Connected.
function localTelemetryProbe(envName, fallback) {
  const target = env(envName) || fallback;
  try {
    fs.accessSync(target, fs.constants.R_OK);
    const st = fs.statSync(target);
    const ageMs = Date.now() - st.mtimeMs;
    if (ageMs > 24 * 3600e3)
      return { status: "Error", configured: true,
        message: `local telemetry stale (last update ${new Date(st.mtimeMs).toISOString()})` };
    return { status: "Connected", configured: true,
      message: `local telemetry readable, updated ${new Date(st.mtimeMs).toISOString()}` };
  } catch {
    return { status: "Error", configured: true,
      message: "local telemetry path is not readable" };
  }
}
const INTEGRATIONS = [
  ["wazuh", "SIEM", "alerts"],
  ["zeek", "Network Monitor", "network", () =>
    localTelemetryProbe("ZEEK_LOG_DIR", "/opt/zeek/logs/current")],
  ["suricata", "Network IDS", "network", () =>
    localTelemetryProbe("SURICATA_EVE_PATH", "/var/log/suricata/eve.json")],
  ["velociraptor", "Forensics", "endpoints"],
  ["iris", "Cases", "incidents"],
  ["shuffle", "Automation", "playbooks"],
];
async function integrationsCard(helpers) {
  const check = helpers?.checkConnectorHealth;
  const [probed, intel] = await Promise.all([
    check ? Promise.all(INTEGRATIONS.map(async ([key, label, route, local]) => {
      try {
        const r = local ? local() : await check(key);
        return { label, route, status: r.status,
          chip: integrationItemChip(r.status),
          configured: !!r.configured,
          message: r.message ? clean(r.message) : null,
          checkedAt: r.checkedAt ? new Date(r.checkedAt).toISOString() : null };
      } catch (e) {
        return { label, route, status: "Error", chip: "Failed",
          configured: true, message: clean(e?.message || e),
          checkedAt: new Date().toISOString() };
      }
    })) : Promise.resolve(INTEGRATIONS.map(([, label, route]) => ({
      label, route, status: "Error", chip: "Failed", configured: false,
      message: "health probe not wired", checkedAt: null }))),
    intelHealth().catch((e) => ({ reachable: false,
      error: String(e?.message || e) })),
  ]);
  const items = [...probed, {
    label: "Intel Platform", route: "intel",
    status: intel.reachable ? "Connected"
      : intel.configured === false ? "Not configured" : "Error",
    chip: intel.reachable ? "Active"
      : intel.configured === false ? "Requires Attention" : "Failed",
    configured: intel.configured !== false,
    message: intel.error ? clean(intel.error) : null,
    checkedAt: intel.checkedAt || new Date().toISOString(),
  }];
  const connected = items.filter((i) => i.status === "Connected").length;
  return {
    id: "integrations", title: "Integration Health",
    status: integrationsChip(items),
    route: "settings", permission: "integration:read",
    headline: `${connected} of ${items.length} integrations connected`,
    counts: { connected, total: items.length,
      errors: items.filter((i) => i.status === "Error").length },
    items, detail: {},
    partial: connected < items.length,
    updatedAt: new Date().toISOString(),
  };
}

function adminCard(helpers) {
  const logs = typeof helpers?.getAuditLogs === "function"
    ? helpers.getAuditLogs() : [];
  const items = (logs || []).slice(0, 8).map((l) => ({
    user: l.user, role: l.role, action: clean(l.action, 140),
    target: clean(l.target, 180), result: l.result,
    at: iso(l.time) }));
  return {
    id: "admin", title: "Recent Admin Actions",
    status: items.some((i) => /fail/i.test(i.result || ""))
      ? "Requires Attention" : "Active",
    route: "admin", permission: "audit_log:read",
    headline: `${(logs || []).length} audit entries recorded`,
    counts: { total: (logs || []).length },
    items, detail: {}, partial: false,
    updatedAt: new Date().toISOString(),
  };
}

// ---------- aggregate with per-card isolation + SWR cache ----------
const CARD_DEFS = [
  ["ai", "dashboard:read", (ctx) => aiCard(ctx)],
  ["reports", "report:read", (ctx) => reportsCard(ctx)],
  ["discovery", "rule:read", () => discoveryCard()],
  ["intel", "threat_intelligence:read", () => intelCard()],
  ["workflows", "workflow:read", () => workflowsCard()],
  ["jobs", "schedule:read", (ctx) => jobsCard(ctx)],
  ["schedule", "schedule:read", (ctx) => scheduleCard(ctx)],
  ["deploy", "rule:read", () => deployCard()],
  ["integrations", "integration:read",
    (ctx, helpers) => integrationsCard(helpers)],
  ["system", "dashboard:read", () => systemCard()],
  ["admin", "audit_log:read", (ctx, helpers) => adminCard(helpers)],
];

export async function buildControlCenter(actor, helpers) {
  const perms = actor?.permissions instanceof Set
    ? actor.permissions : new Set(actor?.permissions || []);
  const has = (p) => perms.has("*") || perms.has(p);
  // Shared sub-fetches so cards agree with each other in one response.
  let schedulesP = null, reportsP = null;
  const ctx = {
    schedules: () => (schedulesP ||= listSchedules()),
    reports: () => (reportsP ||= reportsData()),
  };
  const visible = CARD_DEFS.filter(([, perm]) => has(perm));
  const cards = await Promise.all(visible.map(async ([id, perm, build]) => {
    try {
      const card = await build(ctx, helpers);
      if (!CHIPS.includes(card.status)) card.status = "Requires Attention";
      return card;
    } catch (e) {
      return { id, title: id, status: "Failed", route: "overview",
        permission: perm, headline: "This card could not load its data",
        counts: {}, items: [], detail: {},
        error: clean(e?.message || e), partial: true,
        updatedAt: new Date().toISOString() };
    }
  }));
  const byId = Object.fromEntries(cards.map((c) => [c.id, c]));
  const summary = {
    pendingApprovals:
      (byId.discovery?.counts.pending || 0) +
      (byId.workflows?.counts.pendingApprovals || 0) +
      (byId.deploy?.counts.pendingRestart || 0),
    failedJobs: byId.jobs?.counts.failedLastRun ?? null,
    failed24h: byId.jobs?.counts.failed24h ?? null,
    running: cards.filter((c) => c.status === "Running").length,
    requiresAttention: cards
      .filter((c) => c.status === "Requires Attention").length,
    failedCards: cards.filter((c) => c.status === "Failed").length,
    partialCards: cards.filter((c) => c.partial).length,
    cardsVisible: cards.length,
    cardsHidden: CARD_DEFS.length - cards.length,
  };
  return { generatedAt: new Date().toISOString(),
    timezone: "Asia/Karachi", summary, cards };
}

const cache = new Map(); // permSignature -> {at, data, flight}
const FRESH_MS = 15000, STALE_MS = 60000;
export async function controlCenter(actor, helpers, { refresh = false } = {}) {
  const perms = actor?.permissions instanceof Set
    ? [...actor.permissions] : [...(actor?.permissions || [])];
  const key = perms.sort().join(",");
  let entry = cache.get(key);
  if (!entry) { entry = { at: 0, data: null, flight: null };
    cache.set(key, entry); }
  const age = Date.now() - entry.at;
  if (!refresh && entry.data && age < FRESH_MS)
    return { ...entry.data, cache: { hit: true, stale: false, ageMs: age } };
  if (!entry.flight) {
    entry.flight = buildControlCenter(actor, helpers)
      .then((data) => { entry.data = data; entry.at = Date.now();
        return data; })
      .finally(() => { entry.flight = null; });
    entry.flight.catch(() => {});
  }
  if (!refresh && entry.data && age < STALE_MS)
    return { ...entry.data, cache: { hit: true, stale: true, ageMs: age } };
  const data = await entry.flight;
  return { ...data, cache: { hit: false, stale: false, ageMs: 0 } };
}

export async function handleControlCenterRoute(request, response, url,
                                               helpers) {
  if (!url.pathname.startsWith("/api/soc/control-center")) return false;
  const { json, requirePermission } = helpers;
  if (url.pathname !== "/api/soc/control-center" ||
      request.method !== "GET")
    return json(response, 404, { error: "not_found" }), true;
  const actor = requirePermission(request, response, "dashboard:read");
  if (!actor) return true;
  try {
    const refresh = url.searchParams.get("refresh") === "1";
    return json(response, 200,
      await controlCenter(actor, helpers, { refresh })), true;
  } catch (e) {
    return json(response, 500,
      { error: "control_center_failed",
        message: clean(e?.message || e) }), true;
  }
}
