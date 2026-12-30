#Requires -Version 5.1
# CyberTitan SOAR compatibility shim: firewall-drop (Windows)
# The CT-* SOAR workflows dispatch the STOCK command firewall-drop0 for
# network blocks. On Windows that command is a silent noop: the bare
# manager def resolves to an executable execd reports 'not present'
# (ossec.log, agent 002, 2026-10-27), so the API returns error 0 while
# nothing is blocked and nothing is logged. This script is the Windows
# implementation behind a windows-group 'firewall-drop.cmd' def
# (registration pattern #W4): same block logic, rule names and
# guardrails as ct-block-ip.ps1. The workflow sends NO arguments - the
# target arrives as parameters.alert.data.srcip - so target resolution
# here tries extra_args first, then the alert (see ct-block-ip.ps1).
#
# Rule names (the naming contract ct-unblock-ip removes, WINDOWS_INSTALL.md §5):
#   ct-proactive-<ip>-in  (dir=in,  action=block, remoteip=<ip>)
#   ct-proactive-<ip>-out (dir=out, action=block, remoteip=<ip>)
#
# Safety rails (D2 guardrails, same as the workflows):
#   - targets in 127.0.0.0/8 or 10.0.2.0/24 are REFUSED (graceful noop + log)
#   - invalid / missing target is a clean noop (exit 0)
#   - idempotent: re-running creates no duplicate rules
# Action 'delete' removes the same two rules (ct-unblock-ip equivalent).
# Target resolution order: parameters.extra_args[0], then
# parameters.alert.data.srcip (stock firewall-drop dispatch shape), then
# alert.data.srcip.
$ErrorActionPreference = 'Continue'
$ScriptName = 'firewall-drop'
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
$ReqObj = $null
try {
    $raw = $null
    if ([Console]::IsInputRedirected) { $raw = [Console]::In.ReadLine() }
    if ($raw) {
        try {
            $req = $raw | ConvertFrom-Json
            $ReqObj = $req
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

function Test-Ipv4([string]$Tok) {
    if ($Tok -match '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$') {
        $o = $Tok -split '\.'
        foreach ($part in $o) { if ([int]$part -gt 255) { return $false } }
        return $true
    }
    return $false
}
function Test-RuleExists([string]$Name) {
    $out = & netsh advfirewall firewall show rule name="$Name" 2>$null
    return ($out -and (($out -join ' ') -notmatch 'No rules match'))
}

try {
    $Ip = ''
    $Source = ''
    foreach ($tok in $Tokens) {
        if (Test-Ipv4 $tok) { $Ip = $tok; $Source = 'extra_args'; break }
    }
    if (-not $Ip -and $ReqObj) {
        $cand = $null
        try { $cand = [string]$ReqObj.parameters.alert.data.srcip } catch {}
        if ($cand -and (Test-Ipv4 $cand)) { $Ip = $cand; $Source = 'parameters.alert.data.srcip' }
        if (-not $Ip) {
            $cand = $null
            try { $cand = [string]$ReqObj.alert.data.srcip } catch {}
            if ($cand -and (Test-Ipv4 $cand)) { $Ip = $cand; $Source = 'alert.data.srcip' }
        }
    }
    if (-not $Ip) { Write-CtLog 'no valid IPv4 target in input; noop'; exit 0 }
    Write-CtLog "target resolved: $Ip (source=$Source)"

    # --- Guardrails: never block loopback or the lab/manager LAN -----------
    $oct = $Ip -split '\.'
    if ([int]$oct[0] -eq 127) {
        Write-CtLog "refused $Ip : loopback range 127.0.0.0/8 is never blocked (guardrail); noop"
        exit 0
    }
    if ([int]$oct[0] -eq 10 -and [int]$oct[1] -eq 0 -and [int]$oct[2] -eq 2) {
        Write-CtLog "refused $Ip : internal range 10.0.2.0/24 is never blocked (guardrail); noop"
        exit 0
    }

    $names = @(
        @{ Name = "ct-proactive-$Ip-in";  Dir = 'in'  },
        @{ Name = "ct-proactive-$Ip-out"; Dir = 'out' }
    )

    if ($Action -eq 'delete') {
        $removed = 0
        foreach ($r in $names) {
            if (Test-RuleExists $r.Name) {
                & netsh advfirewall firewall delete rule name="$($r.Name)" 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) { $removed++; Write-CtLog "deleted firewall rule '$($r.Name)' for $Ip" }
            }
        }
        if ($removed -eq 0) { Write-CtLog "no block rule found for $Ip; noop" }
        else { Write-CtLog "unblocked $Ip : $removed rule(s) removed" }
        exit 0
    }

    # --- add (default): create both rules, idempotently --------------------
    $created = 0
    $present = 0
    foreach ($r in $names) {
        if (Test-RuleExists $r.Name) {
            $present++
            Write-CtLog "rule '$($r.Name)' already present for $Ip; keeping (idempotent)"
        } else {
            & netsh advfirewall firewall add rule name="$($r.Name)" dir=$($r.Dir) action=block remoteip=$Ip 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0 -and (Test-RuleExists $r.Name)) {
                $created++
                Write-CtLog "created firewall block rule '$($r.Name)' (dir=$($r.Dir), remoteip=$Ip)"
            } else {
                Write-CtLog "ERROR: failed to create firewall rule '$($r.Name)' for $Ip"
            }
        }
    }
    Write-CtLog "blocked $Ip : $($created + $present) rule(s) present (created $created, already present $present)"
    exit 0
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
