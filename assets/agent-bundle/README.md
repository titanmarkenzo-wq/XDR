# Agent-side extras — staged by the one-shot deploy

Everything in this folder runs **on enrolled agents**, not on the
server. A fresh deployment has no agents yet, so the deploy script
stages this bundle on the server (`~/docs/agents-extras/`) instead of
installing it. Apply it to each Linux agent **after enrolment** (see
`docs/agents/AGENT_DEPLOYMENT_GUIDE.md` for enrolment itself).

## Contents

| Item | What it is | Where it goes |
|---|---|---|
| `install-ct-scripts.sh` | Self-contained installer for the 10 `ct-*` active-response scripts (base64-embedded, byte-identical to the reference deployment's proven copies) | Run on the agent as root |
| `KALI_INSTALL.md` | The per-agent install notes from the reference build | Reference |
| `yara/` | YARA curation (`index.yar`, `custom/`, `build_report.json`) + the `ct-yara-scan` / `ct-yara-scan0` scanner pair | See `yara/README.md` |
| `windows/README.md` | Pointer to the Windows `ct-*` ports | Reference |
| `scripts-windows/` | The proven Windows `ct-*` set (12 `.ps1` + 2 `.cmd` shims + `WINDOWS_INSTALL.md`), staged beside this bundle | On each Windows agent, per its `WINDOWS_INSTALL.md` |
| `agent-installers/` | Per-OS agent installers (Linux/macOS/Windows) + their README — enrolment itself, before any extras | Run on the endpoint (or via your MDM/GPO) |

## After installing on an agent — mandatory

`wazuh-execd` builds its active-response command table once, at agent
start, and silently drops commands whose executable is missing at that
moment. **Restart the agent after installing any AR script**, or the
commands will never run:

```bash
sudo systemctl restart wazuh-agent
```

Verify on the agent itself — a manager-side "delivered / error 0"
response only proves dispatch, never execution:

```bash
sudo tail -f /var/ossec/logs/active-responses.log
```
