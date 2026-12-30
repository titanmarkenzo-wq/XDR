# CyberTitan XDR — One-Shot Deployment (current system, 2026-12-30)

Deploys Titan's **current** XDR system onto a fresh Ubuntu 22.04 amd64 VM:
Wazuh 4.14.5 SIEM · Suricata · Zeek · Velociraptor · Shuffle SOAR
(10 CT-* workflows) · DFIR-IRIS · MISP · IntelOwl · Arkime (viewer on,
**capture OFF**) · PostgreSQL 16 · harvested current backend
(`/opt/xdr/server`) · **9090 "Midnight Ops" console** (prebuilt dist +
source) · optional old 8090 dashboard · watchdog (37 checks) ·
retention ISM · vuln-ext (OSV/KEV) · ct-intel ctl · compliance ·
AiSOC gateway/engine.

Base = the `xdr-*` rename package (admin@xdr.local) **+ canonical field
fixes #44 (HOME under sudo), #45 (hotload timeout poll), #46
(git_clone_retry — extended to Shuffle/IRIS clones)**. Ansible prototype
dropped. App layer replaced with the 2026-12-30 live harvest
(`AUDIT-53.md` in the build workspace).

## Quick start

```bash
unzip CyberTitan-XDR-OneShot-20261230.zip && cd package
cp config.env.example /tmp/config.env   # edit VM_IP etc.
sudo ./deploy_cybertitan.sh --config /tmp/config.env --dry-run   # plan
sudo ./deploy_cybertitan.sh --config /tmp/config.env             # deploy
sudo ./deploy_cybertitan.sh --verify-only                        # 59 checks
```

Idempotent + resumable (`/var/lib/cybertitan/state.env`).
`--force-step NAME` re-runs one step, `--skip-NAME` skips,
`--without-layers` = base only, `--uninstall [--purge]`.

## Specs

Ubuntu 22.04 amd64, internet at install time. Preflight warns below
**8 vCPU / 32 GiB**; recommended **16 vCPU / 64 GiB / 500 GiB NVMe**
(LLM model on a separate host). The live reference runs 6 vCPU/30 GiB
with swap pressure — do not copy that sizing for production.

## Placeholders

| Placeholder | Meaning | Where |
|---|---|---|
| `<SERVER_IP>` / `VM_IP` | static LAN IP of new VM | config.env |
| `<DOMAIN>` / `DOMAIN` | public hostname → 9090 console (Host routing) | config.env |
| `<OLD_DOMAIN>` / `OLD_DOMAIN` | public hostname → old 8090 | config.env |
| `BUNDLE_PATH` | optional Frontend_Glimpse copy for old 8090 | config.env |
| `VIRUSTOTAL_API_KEY` | optional VT key slot (`/etc/xdr.env`) | config.env or server env |
| `OLLAMA_URL`, `LLM_MODEL=soc-qwen-8b` | optional LLM host | config.env |

## Phases / steps (in order)

`preflight → os → repos → wazuh → suricata → zeek → velociraptor →
shuffle → iris → app → firewall(opt) → layers-soar → layers-advanced →
layers-misp → layers-integrations → layers-views → new-system → verify`

- **app**: harvested backend, 9090 dist (source shipped; rebuild only
  with `BUILD_FRONTEND=1`), optional 8090, bridge token **generated**
  into `/etc/nginx/xdr-bridge-auth.inc` (600, never shipped), nginx
  8090/9090 + domain Host-routing templates, xdr-api unit with
  wait-indexer ExecStartPre (180 s), `NODE_OPTIONS` heap 3072,
  `/var/lib/xdr/lastgood` + request-queue dirs, admin@xdr.local setup.
- **layers-soar**: Shuffle auth entries created at install (Wazuh/IRIS/
  VirusTotal placeholders), 10 harvested workflows imported via API
  (scrubbed auth IDs rebound by action purpose, live IP rewritten),
  hooks, harvested Wazuh rules/decoders, ct-* AR scripts.
- **new-system**: indexer users/roles via **Security API only**
  (`xdr_reader`, `dashboard_vuln_reader`, `gateway`, `retention_mgr`,
  role `xdr_dashboard_readers`; generated passwords → secrets.env 600),
  agent groups `default/soar-endpoints/yara-dropwatch`, CPUWeights
  (api/indexer 200, docker 50), watchdog 37 checks + timers, retention
  ISM policies (`xdr-retention-alerts/archives`) + snapshot timer,
  vuln-ext 6 h timer (**controls only in Automation**), ct-intel ctl
  path unit, compliance, AiSOC gateway :8088 + engine, PCAP helper,
  eve.json logrotate (daily/7/compress/maxsize 500M), capture OFF.

## Human moments (2 max)

1. **Velociraptor wizard** — `sudo velociraptor config generate -i`
   once (defaults except GUI 8889), then re-run; it resumes.
2. **IRIS API token** — log in https://<SERVER_IP>:8443 as
   `administrator`, create API key, add `IRIS_API_TOKEN=…` to
   `/etc/cybertitan/secrets.env`, re-run `--force-step app` and
   `--force-step layers-soar`. (No stable token-mint API in the pinned
   IRIS pattern, so this stays manual; everything else degrades
   gracefully until then.)

## Allowlist state (documented decision)

Never-block = **`127.0.0.0/8` only**, exactly as harvested live
(workflows, ct-intel pullers/ctl, dashboard builtin). `10.0.2.0/24`
was removed from every allowlist on Titan's order 2026-11-18 (LAN can
be SOAR-blocked for brute-force testing) and left as-is 2026-12-27.
This package does **not** reintroduce it. `LAN_SUBNET` in config is
for the optional firewall only.

## Secrets

Generate-on-target into `/etc/cybertitan/secrets.env` (600); no real
secrets in this package (grep-verified). `.env` files and Arkime
`config.ini` are installed 600. Records: `~/docs/SECRETS_RESTRICTED.txt`
+ `~/docs/ACCESS_ALL_TOOLS.md` (600).

## Post-install checklist

- [ ] Ctrl+F5 login at http://<SERVER_IP>:9090 (admin@xdr.local)
- [ ] VT key: set `VIRUSTOTAL_API_KEY` in `/etc/xdr.env`, restart xdr-api
- [ ] LLM host: start Ollama + `soc-qwen-8b`, set `OLLAMA_URL`, re-run
      `--force-step new-system` + `--force-step app`
- [ ] IRIS token (human moment 2); enrol agents (dashboard deploy
      command: Administration → Deploy SIEM Agent), set INTEL_AGENT_*
- [ ] Optional cloudflared tunnel + Pakistan-only Cloudflare firewall
      rule on **both** domain hostnames (old-dashboard host included)
- [ ] NTP: `sudo timedatectl set-ntp true` (verify synchronized)
- [ ] PCAP retention cap before enabling capture in Automation
- [ ] Watchdog alerting: fill `/etc/xdr-watchdog.env` if wanted

## Rollback (per layer)

9090: remove `xdr-redesign-9090.conf` (+ domain conf) from
sites-enabled, reload nginx — 8090 untouched. Backend: restore prior
`/opt/xdr/server` copy + restart xdr-api. Watchdog/retention/vuln-ext/
intel-ctl: disable their timers/path units. Capture: Automation toggle
or `systemctl disable --now arkimecapture`. Whole stack:
`--uninstall` (data kept) / `--uninstall --purge`.

## Honest limits / UNVERIFIED

- Not yet rehearsed end-to-end on a fresh VM (tester phase next).
- Old 8090 dist/source not in harvest → optional bundle layer.
- Backend has no harvested lockfile → `npm install --omit=dev` resolves
  from package.json; frontend dist is the proven bundle.
- Postgres schema is created by the backend on first boot (live
  `runtime_state` seed not shipped); ISM/role bodies reconstructed
  from audit names + apply.py, not exported live bodies.
- Container images: Shuffle/IRIS digest-pinned from old package;
  MISP/IntelOwl float with their repos. Tenzir + titansec-portal
  (live extras) not included. PCAP helper is the Dec-22 sandbox copy.
- Authenticated click-through, VT lookup, LLM verdicts: verify on
  target after the checklist above.
