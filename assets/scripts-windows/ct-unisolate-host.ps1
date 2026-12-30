#Requires -Version 5.1
# UNTESTED - no Windows agent in lab (2026-10-24). PowerShell port of the Linux ct-unisolate-host active-response script; same stdin-JSON contract.
# CyberTitan SOAR advanced response: ct-unisolate-host (Windows)
# The restore half of ct-isolate-host: sets the default firewall policy back
# to blockinbound,allowoutbound, deletes the manager allow rules created by
# isolation, and removes the isolation state marker. Idempotent: with no
# state marker and no rules present it is a clean noop. Also callable as
# action=delete on ct-isolate-host (both paths do exactly this) - this
# standalone script exists so the manager can register a distinct
# ct-unisolate-host0 command for runbook/manual use.
$ErrorActionPreference = 'Continue'
$ScriptName = 'ct-unisolate-host'
$ManagerIp = '10.0.2.51'
$WazuhHome = $null
foreach ($cand in @($env:WAZUH_HOME, 'C:\Program Files (x86)\ossec-agent', 'C:\Program Files\ossec-agent')) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $WazuhHome = $cand; break }
}
if (-not $WazuhHome) { $WazuhHome = 'C:\Program Files (x86)\ossec-agent' }
$LogFile = Join-Path $WazuhHome 'active-responses.log'
$Vault = Join-Path $WazuhHome 'quarantine'
$StateFile = Join-Path $Vault 'isolation-state.txt'
$RuleIn = 'ct-isolate-allow-manager-in'
$RuleOut = 'ct-isolate-allow-manager-out'
function Write-CtLog([string]$Msg) {
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "$ts ${ScriptName}: $Msg"
    try { Add-Content -LiteralPath $LogFile -Value $line -ErrorAction SilentlyContinue } catch {}
    Write-Output $line
}
# --- Wazuh 4.x stdin protocol (same as Linux fix 2026-10-24) ----------------
# Read exactly ONE line of JSON from stdin; NEVER read to EOF.
$Action = 'add'
$Tokens = @()
try {
    $raw = $null
    if ([Console]::IsInputRedirected) { $raw = [Console]::In.ReadLine() }
    if ($raw) {
        try {
            $req = $raw | ConvertFrom-Json
            if ($req.command) { $Action = [string]$req.command }
            if ($req.parameters -and $req.parameters.extra_args) {
                $Tokens = @($req.parameters.extra_args | ForEach-Object { [string]$_ })
            }
            $ts0 = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
            try { Add-Content -LiteralPath $LogFile -Value "$ts0 $ScriptName stdin action=$Action extra_args=[$($Tokens -join ' ')]" -ErrorAction SilentlyContinue } catch {}
        } catch {
            Write-CtLog 'stdin JSON parse failed; falling back to argv'
        }
    }
} catch {}
if ($Tokens.Count -eq 0 -and $args.Count -gt 0) {
    if ($args[0] -eq 'add' -or $args[0] -eq 'delete') {
        $Action = [string]$args[0]
        if ($args.Count -gt 1) { $Tokens = @($args[1..($args.Count - 1)] | ForEach-Object { [string]$_ }) }
    } else {
        $Tokens = @($args | ForEach-Object { [string]$_ })
    }
}
$ts0 = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
try { Add-Content -LiteralPath $LogFile -Value "$ts0 $ScriptName action=$Action argv=[$($Tokens -join ' ')]" -ErrorAction SilentlyContinue } catch {}

try {
    $hadState = Test-Path -LiteralPath $StateFile
    & netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound 2>$null | Out-Null
    $policyRc = $LASTEXITCODE
    # Restore the per-profile firewall STATE recorded by ct-isolate-host
    # (profile_state_<Name>=True/False). A host whose firewall was OFF before
    # isolation must end OFF again; without this the round trip leaves the
    # firewall ON with default Block inbound (defect found 2026-10-27).
    # State files written by older isolate versions carry no profile_state
    # lines - behavior is then unchanged (profiles stay on).
    if ($hadState) {
        try {
            foreach ($line in (Get-Content -LiteralPath $StateFile -ErrorAction SilentlyContinue)) {
                if ($line -match '^profile_state_(Domain|Private|Public)=(True|False)$') {
                    $profName = $Matches[1]; $wasOn = ($Matches[2] -eq 'True')
                    if ($wasOn) { & netsh advfirewall set "$($profName.ToLower())profile" state on 2>$null | Out-Null }
                    else { & netsh advfirewall set "$($profName.ToLower())profile" state off 2>$null | Out-Null }
                }
            }
        } catch {}
    }
    & netsh advfirewall firewall delete rule name="$RuleIn" 2>$null | Out-Null
    & netsh advfirewall firewall delete rule name="$RuleOut" 2>$null | Out-Null
    Remove-Item -LiteralPath $StateFile -Force -ErrorAction SilentlyContinue
    if ($policyRc -ne 0) {
        Write-CtLog 'ERROR: restoring default firewallpolicy failed; check netsh advfirewall show allprofiles'
        exit 1
    }
    if ($hadState) {
        Write-CtLog 'host unisolated: default policy blockinbound,allowoutbound restored; manager allow rules and state marker removed'
    } else {
        Write-CtLog 'no isolation state marker found; defaults re-applied anyway (idempotent unisolate)'
    }
    exit 0
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
