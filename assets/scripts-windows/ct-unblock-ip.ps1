#Requires -Version 5.1
# UNTESTED - no Windows agent in lab (2026-10-24). PowerShell port of the Linux ct-unblock-ip active-response script; same stdin-JSON contract.
# CyberTitan SOAR advanced response: ct-unblock-ip (Windows)
# Removes the Windows Firewall block rule(s) for ONE IP (extra_args[0]).
# Rule names tried, in order (see WINDOWS_INSTALL.md for the naming contract):
#   ct-proactive-<ip>-in / ct-proactive-<ip>-out  (proactive-block naming)
#   ct-proactive-<ip>                             (single-rule variant)
#   ct-block-<ip>-in / ct-block-<ip>-out / ct-block-<ip>
# As a catch-all it also enumerates all firewall rules and deletes any whose
# NAME contains the IP. Clean noop (exit 0) when nothing matches. Only
# private/loopback manager addresses are refused as a safety rail in the
# sense that unblocking is harmless; no refusal list applies - every valid
# public or private IPv4 target is processed, invalid targets noop.
$ErrorActionPreference = 'Continue'
$ScriptName = 'ct-unblock-ip'
$WazuhHome = $null
foreach ($cand in @($env:WAZUH_HOME, 'C:\Program Files (x86)\ossec-agent', 'C:\Program Files\ossec-agent')) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $WazuhHome = $cand; break }
}
if (-not $WazuhHome) { $WazuhHome = 'C:\Program Files (x86)\ossec-agent' }
$LogFile = Join-Path $WazuhHome 'active-responses.log'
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
    $Ip = ''
    foreach ($tok in $Tokens) {
        if ($tok -match '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$') {
            $o = $tok -split '\.'
            $ok = $true
            foreach ($part in $o) { if ([int]$part -gt 255) { $ok = $false } }
            if ($ok) { $Ip = $tok }
        }
    }
    if (-not $Ip) { Write-CtLog 'no valid IPv4 target in input; noop'; exit 0 }
    $removed = 0
    $names = @("ct-proactive-$Ip-in", "ct-proactive-$Ip-out", "ct-proactive-$Ip", "ct-block-$Ip-in", "ct-block-$Ip-out", "ct-block-$Ip")
    foreach ($n in $names) {
        $before = & netsh advfirewall firewall show rule name="$n" 2>$null
        if ($before -and ($before -join ' ') -notmatch 'No rules match') {
            & netsh advfirewall firewall delete rule name="$n" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { $removed++; Write-CtLog "deleted firewall rule '$n' for $Ip" }
        }
    }
    # Catch-all: delete any remaining rule whose name contains the IP.
    try {
        $all = & netsh advfirewall firewall show rule name=all 2>$null
        $foundNames = @()
        foreach ($ln in $all) {
            if ($ln -match '^\s*Rule Name\s*:\s*(.+)$') {
                $rn = $Matches[1].Trim()
                if ($rn.Contains($Ip) -and ($names -notcontains $rn)) { $foundNames += $rn }
            }
        }
        foreach ($rn in ($foundNames | Select-Object -Unique)) {
            & netsh advfirewall firewall delete rule name="$rn" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { $removed++; Write-CtLog "deleted firewall rule '$rn' (name contains $Ip)" }
        }
    } catch {
        Write-CtLog "rule enumeration fallback failed: $($_.Exception.Message)"
    }
    if ($removed -eq 0) {
        Write-CtLog "no block rule found for $Ip; noop"
    } else {
        Write-CtLog "unblocked $Ip : $removed rule(s) removed"
    }
    exit 0
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
