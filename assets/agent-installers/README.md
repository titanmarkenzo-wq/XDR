# CyberTitan agent installer scripts

One script per OS. Each installs **both** endpoint clients for the
CyberTitan server (10.0.2.51) — the SIEM agent (4.14.5) and the
Endpoint Forensics client (0.77.1) — enrols them, starts the services,
and ends with an automatic health check. Read
`../AGENT_DEPLOYMENT_GUIDE.md` for the manual procedures these
automate, and `../AGENT_DISCOVERY_REPORT.md` for why the values are
what they are.

| Script | Run it on | Shell |
|---|---|---|
| `install_agent_linux.sh` | Ubuntu/Debian, RHEL/Rocky/Alma/CentOS/Fedora (x86_64 + ARM64) | bash, as root |
| `install_agent_windows.ps1` | Windows 10/11, Server 2016–2022 | PowerShell, elevated |
| `install_agent_macos.sh` | macOS (Intel + Apple Silicon) | bash/zsh, via sudo |

## The one thing every OS needs first

The Forensics client config is **generated on the server** (it
carries the server CA and the corrected URL — the server's baked-in
`0.0.0.0` URL is the trap documented in the guide §B.4):

```bash
# on the server, once:
sudo -u velociraptor /usr/local/bin/velociraptor \
  --config /etc/velociraptor/server.config.yaml config client \
  > client.config.yaml
sed -i 's|https://0.0.0.0:8000/|https://10.0.2.51:8000/|' client.config.yaml
```

Copy `client.config.yaml` to the endpoint (or bake it into the
Windows client MSI, guide §C.3) and pass `--velo-config
./client.config.yaml` (Linux/macOS) / the MSI itself (Windows).
All three scripts **refuse** a config that doesn't point at the real
server (the shell scripts rewrite a lingering `0.0.0.0` with a
warning; anything else fails with instructions).
No Forensics client? Add `--skip-forensics` / `-SkipForensics`.

## Quick starts

```bash
# Linux
sudo ./install_agent_linux.sh --velo-config ./client.config.yaml
# macOS
sudo ./install_agent_macos.sh --velo-config ./client.config.yaml
```
```powershell
# Windows (elevated)
.\install_agent_windows.ps1 -VeloMsi C:\deploy\velociraptor-client.msi
```

## Common flags (all scripts)

| Flag | Meaning |
|---|---|
| `--manager` / `-Manager` | server IP (default `10.0.2.51`) |
| `--name` / `-AgentName` | agent name (default: hostname) |
| `--group` / `-Group` | SIEM group (default `default` — the only one that exists) |
| `--sha256` / `-Sha256` | expected package SHA-256 — **verify is enforced when given**; when omitted the script logs the computed hash and warns (pin it after the first run) |
| `--skip-forensics` / `-SkipForensics` | install only the SIEM agent |
| `--silent` / `-Silent` | no prompts (mass deployment) |
| `--dry-run` / `-DryRun` | print every action, change nothing |
| `--status` / `-Status` | versions + services + connection evidence |
| `--upgrade` / `-Upgrade` | reinstall the package over the existing agent (keys preserved; never above 4.14.5) |
| `--uninstall` / `-Uninstall` | remove both clients |
| `--password` (Linux only) | enrolment password — **this server uses none**; kept for future-proofing, never logged |

Behaviour shared by design: root/admin + disk + **connectivity
pre-flight** (1514/1515, and 8000 unless Forensics is skipped) before
anything is installed; **idempotent** re-runs (an already-correct
install is detected and skipped); timestamped log file
(`/var/log/cybertitan-agent-install.log` ·
`C:\ProgramData\CyberTitan\agent-install.log`); a failing step names
itself; enrolment secrets are never printed or logged.

## Testing status (honest)

- **Linux + macOS shell scripts:** `bash -n` clean, **ShellCheck
  0.10.0 clean** (warning level). Runtime testing happens in Phase 3
  (Linux on real endpoints; macOS remains *untested* until a Mac is
  available).
- **Windows PowerShell:** run for real on a Windows 10 agent
  (2026-10-27) — the fixes from that run are in the shipped copy
  (UTF-8 BOM so PowerShell 5.1 parses it, a StrictMode-safe version
  probe, and a health check that requires a *fresh* "Connected" log
  line instead of matching a stale one). PSScriptAnalyzer has still
  not been run (no PowerShell in the build sandbox).

## Maintaining an installed agent

Already enrolled and the world changed around the agent? The
procedures live in `../AGENT_DEPLOYMENT_GUIDE.md` **Part E**:

- **Manager IP changed** (§E.1) — repoint the agent's `ossec.conf`
  `<address>` and the Forensics client's `server_urls`, restart both,
  verify with a *fresh* "Connected to the server" line. Same ID, same
  key, no re-enrolment.
- **New ID / new key** (§E.2) — remove the stale manager entry
  (`manage_agents -r <ID>`), then `agent-auth … -f` on the agent.
- **Failures** (§E.3 + `../AGENT_TROUBLESHOOTING.md` §12) — including
  "API says success but nothing happened on the agent" (restart the
  agent after installing response scripts; Windows commands register
  as `ct-*.cmd` in the `windows` group) and the Velociraptor download
  stall (this folder's Linux installer already forces
  `curl --http1.1`).

## Bonus 1 — internal package hosting (suggestion, NOT applied)

So endpoints need no internet at install time, serve this folder and
the vendor packages from the server itself. Suggested nginx addition
(a **server change — needs the owner's approval**, not done):

```nginx
# inside a server block on the SIEM UI vhost (or a new :8081 vhost)
location /agents/ {
    alias /home/main-server/docs/agents/;
    autoindex on;            # scripts + guide, readable on the LAN
}
location /agent-packages/ {
    alias /srv/cybertitan-packages/;   # .deb/.rpm/.msi/.pkg mirrored here
    autoindex off;
}
```

Mirror the packages once from packages.wazuh.com / GitHub, record
their SHA-256 sums in a `SHA256SUMS` file beside them, and point the
scripts at the mirror by editing the two download URLs (they are
single lines near each install function, marked by the version
constants at the top of each script).

## Bonus 2 — one-liner install (the safe equivalent)

Never `curl | sudo bash` blind. The safe pattern is download →
**verify** → run:

```bash
curl -fsSLO http://10.0.2.51/agents/scripts/install_agent_linux.sh
echo "<PINNED_SHA256>  install_agent_linux.sh" | sha256sum -c -
sudo ./install_agent_linux.sh --velo-config ./client.config.yaml --sha256 <PACKAGE_SHA256>
```

## Bonus 3 — mass deployment pointers

- **Linux/macOS fleets:** Ansible — one role that copies the script +
  `client.config.yaml` and runs it with `--silent` (handlers check
  `--status` output). The deployment package's Ansible prototype
  (`~/docs/deployment/ansible/`) is the natural home for that role.
- **Windows fleets:** GPO / SCCM / Intune with the silent MSI flows —
  guide §C.5.
- **macOS fleets:** Jamf/Kandji with the envs-before-pkg sequence and
  a PPPC profile — guide §D.4.

## Bonus 4 — "Deploy new agent" dashboard wizard: PLAN (not built)

Per the mission rules this is a **plan only** until approved.

**Idea:** a page in the CyberTitan dashboard (Frontend_Glimpse) where
an operator picks an OS and gets a ready-to-paste install command —
no doc hunting, values always current.

- **UI:** new route `/deploy-agent` ("Deploy Agent" in the sidebar,
  admin-role only). OS selector (Linux / Windows / macOS) → the page
  renders: (1) the pre-flight checklist, (2) the exact command block
  for that OS with the server IP, agent name = a text field the
  operator fills, group dropdown (from the groups API), (3) a
  **download** of the matching script + the Forensics
  `client.config.yaml` (generated server-side on demand, with the
  corrected URL), (4) the verification steps, live-linked to the
  Agents page so the operator watches the new agent turn **Active**.
- **Backend:** one read-only endpoint `GET /api/deploy/script?os=…`
  serving the script text from `~/docs/agents/scripts/` (single
  source of truth — the wizard can never drift from the files), and
  `GET /api/deploy/velo-config` that runs the same generation +
  URL-rewrite as guide §B.4 and streams the YAML. Both behind the
  existing session auth + admin role; both **audit-logged** (the
  velo-config contains the server CA pin — treat its download like a
  credential issuance).
- **Security notes:** no enrolment password exists to embed (this
  server's posture) — if one is ever enabled, the wizard must inject
  it at download time from the server env, never store it in the
  bundle. The page must carry the generic display names (SIEM /
  Endpoint Forensics) like the rest of the UI.
- **Effort estimate:** ~half a day: one page component, two small API
  routes, sidebar entry, smoke test with screenshots — following the
  same backup/build/verify discipline as the earlier dashboard work.
