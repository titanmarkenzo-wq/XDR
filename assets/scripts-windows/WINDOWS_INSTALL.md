# CyberTitan SOAR - Windows Custom Active-Response Scripts: Install Guide

> ## *** TESTED — VM2 agent 002, 2026-10-27 ***
> **The full set (the original ten, plus `ct-block-ip` and the
> `firewall-drop` workflow shim added 2026-10-27) has been executed and
> verified on a real Windows agent** (Windows 10 Home 22H2, Wazuh agent
> 4.14.5, manager VM2): every command was dispatched through the Wazuh
> API and its effect proven on the host (firewall rules, vault contents,
> hosts file, session/account state, `active-responses.log`). The
> `ct-block-ip` + `firewall-drop` block path is additionally proven
> end-to-end through the live `CT-Network-BlockIOC` SOAR workflow
> (execution FINISHED, IRIS case created, block present on the host,
> removed via `ct-unblock-ip`). Registration must follow the corrected
> section 3 (the `.cmd` pattern) — the original "identical to Linux"
> claim was wrong and silently broke every dispatch.

---

## 1. What is in this directory

| Script (.ps1) | API command | Purpose |
|---|---|---|
| `ct-kill-process.ps1` | `ct-kill-process0` | Kill a process by PID (or exact name); protected-process denylist |
| `ct-quarantine-file.ps1` | `ct-quarantine-file0` | Move a file into the vault `quarantine\<sha256>.bin` + `.meta` |
| `ct-restore-file.ps1` | `ct-restore-file0` | Restore a quarantined file to its original path (refuses to overwrite) |
| `ct-block-hash.ps1` | `ct-block-hash0` | Find files by sha256 (scope: `C:\Users`, Temp trees, `C:\ProgramData`, `C:\Temp`; depth 6) and quarantine them |
| `ct-force-reset.ps1` | `ct-force-reset0` | Force password change at next logon (ADSI `PasswordExpired`, fallback `net user /logonpasswordchg:yes`); refuses Administrator (RID 500) / SYSTEM |
| `ct-revoke-sessions.ps1` | `ct-revoke-sessions0` | Log off all sessions of a user (`qwinsta` + `logoff`); refuses Administrator (RID 500) / SYSTEM |
| `ct-sinkhole-domain.ps1` | `ct-sinkhole-domain0` | Sinkhole a domain: hosts `0.0.0.0` entry + firewall block rules for resolved public IPs (`delete` undoes it) |
| `ct-isolate-host.ps1` | `ct-isolate-host0` | Isolate the host: block all in/out except manager `10.0.2.51` and loopback (`delete` = unisolate) |
| `ct-unisolate-host.ps1` | `ct-unisolate-host0` | Restore half of isolation (same as `ct-isolate-host` with `delete`) |
| `ct-unblock-ip.ps1` | `ct-unblock-ip0` | Remove the firewall block rule(s) for one IP (see naming contract in section 5) |
| `ct-block-ip.ps1` | `ct-block-ip0` | Create the firewall block rules for one IP (`ct-proactive-<ip>-in`/`-out`, section 5a); refuses 127.0.0.0/8 and 10.0.2.0/24; idempotent; `delete` removes its rules |
| `firewall-drop.ps1` | `firewall-drop0` | Workflow-compatibility shim (section 5a): the CT-* workflows dispatch the stock `firewall-drop0`, which is a silent no-op on Windows; this script is its Windows implementation (windows group only) |

Every script:

- reads **exactly one line** of JSON from stdin (Wazuh 4.x `wazuh-execd`
  delivers `{"command":"add","parameters":{"extra_args":["<target>"]}}`
  and keeps the pipe open - reading to EOF would hang, exactly as proven
  on Linux), falling back to positional argv for manual runs;
- logs every invocation and outcome to
  `C:\Program Files (x86)\ossec-agent\active-responses.log`
  (or `$env:WAZUH_HOME\active-responses.log` when set);
- validates its target, refuses protected processes/paths/accounts, and
  exits 0 on handled no-ops; it never throws an unhandled error.

## 2. Install on a Windows agent (operator steps)

Prerequisites: Wazuh **Windows agent installed and enrolled** (default
install dir `C:\Program Files (x86)\ossec-agent`), an elevated
(Administrator) shell on the endpoint, and this directory copied to the
endpoint (e.g. to `C:\Temp\scripts-windows\`).

### 2.1 Why every .ps1 needs a .cmd shim

**Wazuh's Windows agent does not execute `.ps1` files as active
responses.** `wazuh-execd` on Windows runs `.exe`, `.bat` and `.cmd`
files from `active-response\bin\`. The standard pattern is therefore a
tiny `.cmd` shim with the **same base name** as the script; the shim
launches PowerShell on the sibling `.ps1`. `stdin` (the one-line JSON)
and the exit code pass through the shim unchanged.

Generic shim content (one per script, only the name differs):

```cmd
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dpn0.ps1"
exit /b %ERRORLEVEL%
```

`%~dpn0` is the shim's own drive+path+name, so `ct-kill-process.cmd`
runs `ct-kill-process.ps1` sitting next to it.

### 2.2 Copy the scripts and create the shims

From an **elevated** Command Prompt:

```cmd
set BIN=C:\Program Files (x86)\ossec-agent\active-response\bin
copy /Y C:\Temp\scripts-windows\*.ps1 "%BIN%\"
for %S in (ct-kill-process ct-quarantine-file ct-restore-file ct-block-hash ct-force-reset ct-revoke-sessions ct-sinkhole-domain ct-isolate-host ct-unisolate-host ct-unblock-ip ct-block-ip firewall-drop) do @echo @echo off> "%BIN%\%S.cmd" & @echo powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%%~dpn0.ps1">> "%BIN%\%S.cmd" & @echo exit /b %%ERRORLEVEL%%>> "%BIN%\%S.cmd"
dir "%BIN%\ct-*"
```

(Inside a `.bat` file, double every `%`: `%%S`, `%%~dpn0`,
`%%ERRORLEVEL%%`. Typed interactively at the prompt, use single `%` for
the loop variable and `%~dpn0` / `%ERRORLEVEL%` as written in the shim
template above - when in doubt, create the ten `.cmd` files by hand from
the template; each is exactly three lines.)

Result per script, e.g. for `ct-kill-process`:

- `C:\Program Files (x86)\ossec-agent\active-response\bin\ct-kill-process.ps1`
- `C:\Program Files (x86)\ossec-agent\active-response\bin\ct-kill-process.cmd`

containing:

```cmd
@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dpn0.ps1"
exit /b %ERRORLEVEL%
```

### 2.3 Execution policy

The shim passes `-ExecutionPolicy Bypass` **for that process only**, so
no machine-wide policy change is needed or recommended. If Group Policy
enforces a stricter policy that overrides the command-line flag, sign
the scripts instead and set the agent service's policy accordingly -
out of scope for this (untested) package.

The local files are not marked as downloaded-from-the-internet, so no
`Unblock-File` step is needed; if you transfer them via a browser/email
client that adds the mark, run once, elevated:

```powershell
Get-ChildItem 'C:\Program Files (x86)\ossec-agent\active-response\bin\ct-*.ps1' | Unblock-File
```

### 2.4 Restart the agent - MANDATORY

`wazuh-execd` builds its command table **once, at startup**, from the
manager-supplied command definitions whose executables exist on the
agent at that moment. Commands whose executable is missing at startup
are dropped for the whole run (proven on Linux, TROUBLESHOOTING T-16).
After copying the files:

```cmd
net stop wazuh-agent
net start wazuh-agent
```

(or restart the `Wazuh` service from `services.msc`.) Skipping this step
is the #1 cause of "command not defined / not present" after install.

## 3. Manager-side registration (NOT identical to Linux — corrected 2026-10-27)

> **Correction (proven live on VM2, 2026-10-27):** the original text here
> claimed registration is "identical to Linux" with the `.cmd` shim's base
> name as the command name. That does NOT work: with only the bare-name
> ar.conf lines below, the Windows agent's execd reported
> `Active response command not present: 'active-response/bin/ct-*'` for all
> ten commands and API dispatches returned success while never executing
> (no active-responses.log entry). What works — mirroring how stock Wazuh
> registers `restart-wazuh0` with BOTH a bare and a `.cmd` line — is:
>
> 1. Keep the bare-name ar.conf lines AND the bare-name `<command>` defs
>    (they serve Linux agents in the same group).
> 2. ADD one ar.conf line per command in the form
>    `ct-<name>0 - ct-<name>.cmd - 0`, and one `<command>` def per command
>    named `ct-<name>.cmd` with `<executable>ct-<name>.cmd</executable>`
>    (mirror each command's `<timeout_allowed>` value).
> 3. Put the Windows agents in their OWN manager group carrying those
>    extra defs (on VM2: group `windows`, cloned from `default`); do not
>    add the `.cmd` defs to a group that Linux agents consume.
> 4. Restart each Windows agent after the group config lands so execd
>    rebuilds its command table; the "not present" lines must be gone
>    from ossec.log.
>
> execd resolves availability and dispatch through the ar.conf
> command-name field, so the executable that must exist in
> `active-response\bin` on Windows is the `.cmd` shim.

1. **`/var/ossec/etc/shared/ar.conf`** - one line per command in the
   format `<api-name> - <command-name> - <timeout>`; the first token is
   the API-visible name (suffix `0` = timeout variant 0). The wave-2
   file already carries the seven original lines verbatim:

   ```
   ct-kill-process0 - ct-kill-process - 0
   ct-quarantine-file0 - ct-quarantine-file - 0
   ct-restore-file0 - ct-restore-file - 0
   ct-block-hash0 - ct-block-hash - 0
   ct-force-reset0 - ct-force-reset - 0
   ct-revoke-sessions0 - ct-revoke-sessions - 0
   ct-sinkhole-domain0 - ct-sinkhole-domain - 0
   ```

   The three advanced responses add, in the same format:

   ```
   ct-isolate-host0 - ct-isolate-host - 0
   ct-unisolate-host0 - ct-unisolate-host - 0
   ct-unblock-ip0 - ct-unblock-ip - 0
   ```

2. **Manager `ossec.conf`** - a `<command>` + `<active-response>` pair
   per script, mirroring the wave-2 blocks (note: in the existing
   config `ct-kill-process` and `ct-sinkhole-domain` carry
   `<timeout_allowed>yes</timeout_allowed>`, the other five `no`):

   ```xml
   <command>
     <name>ct-kill-process</name>
     <executable>ct-kill-process.cmd</executable>
     <timeout_allowed>yes</timeout_allowed>
   </command>
   ```

   Note the `.cmd` extension in `<executable>` - on Linux it is the bare
   script name; on Windows execd must be pointed at the shim. (If a
   shared `agent.conf` serves both OS families, keep per-OS
   `<agent_config os="Windows">` / `os="Linux"` blocks so each family
   gets its own executable name.)

3. **Shared `agent.conf`** (`/var/ossec/etc/shared/default/agent.conf`)
   gets the same `<command>` definitions so agents learn them; the
   `<active-response>` trigger blocks stay manager-side, exactly as in
   the Linux setup (see `~/docs/soar/wave2/KALI_INSTALL.md` and
   `SOAR_CHANGELOG.md`).

4. Restart the manager after config changes (requires the operator's
   usual confirmation for SIEM restarts):

   ```
   sudo systemctl restart wazuh-manager
   ```

## 4. Manual smoke test (on the Windows endpoint, elevated)

Simulate an execd dispatch by piping one line of JSON into the shim:

```cmd
echo {"command":"add","parameters":{"extra_args":["203.0.113.99"]}} | "C:\Program Files (x86)\ossec-agent\active-response\bin\ct-unblock-ip.cmd"
type "C:\Program Files (x86)\ossec-agent\active-responses.log"
```

Expect a `ct-unblock-ip` log line (`no block rule found ... ; noop` on a
clean machine). More first-run checks, safest first: `ct-unblock-ip`
(above), `ct-force-reset` against a throwaway local test user,
`ct-quarantine-file` against a throwaway file in `C:\Temp`, then
`ct-restore-file` with its hash. **Do not smoke-test `ct-isolate-host`
on a machine you cannot physically reach** until it has been verified
in a VM with console access - an isolation bug can cut the endpoint off
(the manager exception is created first and the policy flip is refused
if it fails, but this code is UNTESTED).

## 5. Firewall rule naming contract (needed by ct-unblock-ip)

- Proactive / workflow IP blocks created on Windows endpoints must use:
  `ct-proactive-<ip>-in` and `ct-proactive-<ip>-out`
  (`netsh advfirewall firewall add rule name="ct-proactive-<ip>-in" dir=in action=block remoteip=<ip>`, and the `dir=out` twin).
- `ct-sinkhole-domain` uses `ct-sinkhole-<domain>-in` / `-out`.
- `ct-isolate-host` uses `ct-isolate-allow-manager-in` / `-out`.
- `ct-unblock-ip <ip>` deletes the `ct-proactive-*` / `ct-block-*`
  names for that IP and, as a catch-all, any rule whose name contains
  the IP. It does **not** touch sinkhole or isolation rules (those have
  their own delete paths).

## 5a. The Windows block path: ct-block-ip + the firewall-drop shim

On Linux the workflows' network block relies on the stock
`firewall-drop` script. **On Windows the stock path is a silent
no-op**: the bare manager def resolves to an executable execd reports
`not present` (`ossec.log`: `Active response command not present:
'active-response/bin/firewall-drop'`), so the Wazuh API returns
error 0 while no rule is created and nothing is logged (verified by
full rule enumeration on VM2 agent 002, 2026-10-27). Two pieces close
the gap, both registered with the section-3 `.cmd` pattern **in the
windows group only** (Linux agents and the default group are
untouched):

1. **`ct-block-ip0`** — the explicit block command. ar.conf line
   `ct-block-ip0 - ct-block-ip.cmd - 0` + a `<command>` def named
   `ct-block-ip.cmd` in the windows group's `agent.conf`.
   `ct-block-ip.ps1` creates `ct-proactive-<ip>-in` / `-out`
   (section 5), reads its target from `extra_args[0]` (falling back to
   `parameters.alert.data.srcip`), refuses 127.0.0.0/8 and 10.0.2.0/24
   with a logged noop, is idempotent, and treats `delete` as unblock.
2. **`firewall-drop0` shim** — so the *unmodified* workflows
   (`CT-Network-BlockIOC`, the Auth/Identity block nodes) work against
   Windows agents: ar.conf line `firewall-drop0 - firewall-drop.cmd - 0`
   + a `<command>` def named `firewall-drop.cmd` (mirror the bare
   def's `timeout_allowed`), and on the agent a real
   `firewall-drop.cmd` shim (the stock file is a 0-byte placeholder —
   replace it) launching `firewall-drop.ps1`, which is the same block
   logic as `ct-block-ip.ps1`. The workflow dispatch carries **no
   arguments**; the target arrives as `parameters.alert.data.srcip`,
   which the script resolves after `extra_args`.

Proven end-to-end on VM2 (2026-10-27): hook fire of
`CT-Network-BlockIOC` for agent 002 / 203.0.113.98 → execution
FINISHED, IRIS case created, both `ct-proactive-203.0.113.98-*` rules
present on the host, `firewall-drop` run lines in
`active-responses.log`; cleanup via `ct-unblock-ip0`.

## 6. Known Windows adaptations vs the Linux originals

- **Vault/meta format is identical** (`<sha256>.bin` + `<sha256>.meta`
  with `path=` / `sha256=` / `quarantined_at=` / `host=` / `by=` lines),
  so a file quarantined on Windows restores with the same procedure.
- **Process kill:** Linux TERM-then-KILL maps to `Stop-Process` then
  `Stop-Process -Force`; the denylist maps to Windows equivalents
  (`lsass`, `csrss`, `smss`, `wininit`, `services`, `svchost`,
  MsMpEng, the agent's own processes, shells, ...).
- **Protected paths:** `/var/ossec`, `/etc`, `/usr/bin` map to the
  agent install dir and `C:\Windows`. Symlink refusal maps to
  reparse-point refusal.
- **force-reset:** `chage -d 0` has no direct equivalent; ADSI
  `PasswordExpired = 1` is the primary mechanism (works for local SAM
  accounts), `net user /logonpasswordchg:yes` the fallback. Domain
  accounts are out of scope (the Linux scripts are local-account only
  too).
- **revoke-sessions:** `loginctl` maps to `qwinsta` parsing + `logoff`
  per session ID.
- **sinkhole:** `iptables` in/out DROP maps to two `netsh advfirewall`
  block rules carrying the full resolved-IP list; state file format
  (one public IPv4 per line) is identical. `ipconfig /flushdns`
  replaces the Linux behaviour of relying on `/etc/hosts` being read
  live.
- **block-hash scope:** Linux `/home /tmp /var/tmp /opt /root /usr/local`
  maps to `C:\Users`, `C:\Windows\Temp`, `%TEMP%`, `C:\ProgramData`,
  `C:\Temp`, depth 6. `C:\Program Files` is deliberately not scanned
  (large, vendor-managed, and contains the agent itself).
- **Isolation:** Linux would use iptables default-drop with a manager
  exception; Windows uses `netsh advfirewall set allprofiles
  firewallpolicy blockinbound,blockoutbound` **after** creating the
  manager allow rules, with the state marker written before anything
  changes. Loopback is not firewall-filtered on Windows, so it remains
  reachable by platform design. Unisolate restores the Windows default
  `blockinbound,allowoutbound` (the pre-isolation policy is assumed to
  be the Windows default; if a site runs a custom default policy,
  record it in the state file before first use - see the script
  header).

## 7. Uninstall

```cmd
net stop wazuh-agent
del "C:\Program Files (x86)\ossec-agent\active-response\bin\ct-*"
net start wazuh-agent
```

and remove the corresponding `<command>` / ar.conf entries on the
manager if the commands should disappear fleet-wide. Quarantined files
stay in `C:\Program Files (x86)\ossec-agent\quarantine\` until restored
with `ct-restore-file` or removed by hand.
