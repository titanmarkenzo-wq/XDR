# Windows ct-* ports

Windows versions of the `ct-*` active-response scripts ship **in
this package** at `assets/scripts-windows/` (12 PowerShell scripts +
2 `.cmd` shims) with their own `WINDOWS_INSTALL.md`; the deploy
stages them on the server at `~/docs/agents-extras/scripts-windows/`.

**TESTED — 2026-10-27**, on a real Windows 10 agent enrolled to a
manager of this family: all 10 original scripts executed on the box
through the Wazuh API, plus the 11th script, `ct-block-ip.ps1`,
proven end-to-end through the live `CT-Network-BlockIOC` SOAR
workflow (the block landed on the Windows agent; the workflow's
stock `firewall-drop` is a 0-byte placeholder on Windows, so the
packaged `firewall-drop` shim in the dedicated `windows` manager
group carries it — see `WINDOWS_INSTALL.md` §5a).

Registration is the part that silently fails if done the Linux way:
Windows commands are defined as `ct-<name>.cmd` in the dedicated
`windows` manager group, and the agent must be restarted after
installing the scripts (execd builds its command table at startup).
