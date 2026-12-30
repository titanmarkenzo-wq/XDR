# CyberTitan XDR — Deployment Guide (current system, 2026-12-30)

Companion to `README.md` (quick start, placeholders, checklist). This
guide covers preparation, each phase, verification and troubleshooting.
It replaces the Oct-2026 guide sections that described the old
8090-only app; base-stack behaviour (Wazuh/Suricata/Zeek/Velociraptor/
Shuffle/IRIS/MISP/IntelOwl/Arkime install mechanics) is unchanged from
the rehearsal-proven package, plus fixes #44/#45/#46.

## 1. Prepare the VM

- Ubuntu 22.04 LTS amd64, static LAN IP (`<SERVER_IP>`), snapshot first.
- Sizing: warn <8 vCPU/32 GiB; **recommend 16 vCPU / 64 GiB / 500 GiB
  NVMe**, LLM (Ollama `soc-qwen-8b`) on a separate host.
- Internet required at install time only (apt, Docker images, GitHub
  releases, npm). No offline mode.
- Copy the zip, unzip, edit `config.env` from `config.env.example`
  (VM_IP, DOMAIN/OLD_DOMAIN, optional BUNDLE_PATH/VT/OLLAMA slots).
- Dry-run first: `sudo ./deploy_cybertitan.sh --config config.env --dry-run`.

## 2. Phases

Order and resume semantics: see README. Every step is idempotent;
state in `/var/lib/cybertitan/state.env`, log
`/var/log/cybertitan-deploy.log`, secrets
`/etc/cybertitan/secrets.env` (600, generated, never printed).

Key current-system points per phase:

- **preflight** — FIX #44 HOME normalisation; OS/specs/ports/internet.
- **os/repos** — hostname, timezone, NTP on, sysctl, Docker, Node 22,
  PostgreSQL 16.
- **wazuh** — 4.14.5 assistant, heap, password harvest, `xdr_reader`.
  Indexer users are managed **only** via `/_plugins/_security/api/*`;
  never run a disk `securityadmin.sh` push (it deletes API users).
- **suricata/zeek** — EVE + Zeek logs into Wazuh; eve logrotate is
  installed by new-system (daily/7/compress/maxsize 500M).
- **velociraptor** — human moment 1 (wizard), GUI admin, API client.
- **shuffle/iris** — clone-retry (FIX #46), digest-pinned images,
  `.env` 600. IRIS token = human moment 2.
- **app** — harvested backend + 9090 console + optional 8090 +
  generated bridge token + nginx Host routing + wait-indexer gate
  (180 s) + heap 3072 + last-good dirs. Rollback: remove 9090 conf.
- **layers-soar** — FIX #45 hotload poll; auth entries created at
  install; 10 harvested workflows (allowlist 127.0.0.0/8 only);
  harvested rules/decoders in `etc/rules`+`etc/decoders` (fix #41).
- **layers-advanced/misp/integrations/views** — intel pullers+timers,
  forensics bridge, MISP, IntelOwl, Arkime (**capture OFF**, viewer
  on, config 600), VD reader least-privilege check.
- **new-system** — indexer users/roles (Security API), agent groups,
  CPUWeights, watchdog 37 + digest timer, retention ISM + snapshot,
  vuln-ext OSV/KEV 6 h (Automation-only controls), ct-intel ctl path,
  compliance, AiSOC gateway/engine (OLLAMA_URL slot), PCAP helper.
- **verify** — 59 checks (old 42 − capture-on + soc-worker/gateway/
  engine + 15 current-system: 9090 title/bundle/healthz, watchdog
  timer+37, last-good writable, health-gate/heap, capture OFF, TI
  unified/deploy-command/vuln-filter 401 gates, logrotate, VT slot,
  ISM policy, agent groups). Exit code = fail count.

## 3. After install

Follow the README post-install checklist (VT key, LLM host, IRIS
token, agent enrolment via the dashboard deploy command, optional
cloudflared + PK firewall rule on both hosts, NTP verify, PCAP cap
before capture). Credentials: `~/docs/ACCESS_ALL_TOOLS.md` (600).

Agent extras per enrolled endpoint: `deploy-agent-extras.sh` +
staged `~/docs/agents-extras/` (ct-* scripts, YARA, installers).

## 4. Troubleshooting

- **Step died** → read the log tail, fix, re-run; it resumes.
  `--force-step NAME` re-runs a completed step.
- **9090 blank/403** → dist perms (dirs 775/files o+r), nginx -t,
  `systemctl status xdr-api`, Ctrl+F5.
- **Overview empty after reboot** → indexer warm-up: xdr-api waits
  ≤180 s (wait-indexer), last-good payloads serve meanwhile; check
  watchdog `indexer:json-ready`/`overview:latency`.
- **Shuffle workflows not executing** → ENVIRONMENT_NAME must stay
  `Shuffle`; check orborus/workers, auth entries, hook registration.
- **Cases disconnected** → IRIS token not set (human moment 2).
- **AI offline** → host Ollama first (`OLLAMA_URL`), then gateway/
  engine journals. VT not-configured → key slot empty.
- **Disk growth** → retention settings in Automation, eve rotation,
  PCAP cap; never hand-delete `/var/ossec/queue`.

## 5. Uninstall / rollback

`--uninstall` stops services/stacks, keeps data + secrets;
`--purge` also deletes app DB/volumes/app dir. Per-layer rollback in
README. OS packages are left installed deliberately.
