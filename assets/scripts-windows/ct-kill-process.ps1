#Requires -Version 5.1
# UNTESTED - no Windows agent in lab (2026-10-24). PowerShell port of the Linux ct-kill-process active-response script; same stdin-JSON contract.
# CyberTitan SOAR wave-2 custom active response: ct-kill-process (Windows)
# Kills a process by PID (preferred, from the alert) or exact process name.
# Mirrors the Linux version: protected-process denylist, PID > 100 floor,
# TERM-then-KILL becomes Stop-Process then Stop-Process -Force.
$ErrorActionPreference = 'Continue'
$ScriptName = 'ct-kill-process'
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
# wazuh-execd delivers the AR request as ONE LINE of JSON on stdin and passes
# NO argv tokens: action = top-level "command", target = parameters.extra_args.
# Read exactly ONE line; NEVER read to EOF (execd keeps the pipe open).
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
    # Manual run fallback: same positional convention as the Linux scripts
    # (first token may be the action, the rest are scanned for the target).
    if ($args[0] -eq 'add' -or $args[0] -eq 'delete') {
        $Action = [string]$args[0]
        if ($args.Count -gt 1) { $Tokens = @($args[1..($args.Count - 1)] | ForEach-Object { [string]$_ }) }
    } else {
        $Tokens = @($args | ForEach-Object { [string]$_ })
    }
}
$ts0 = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
try { Add-Content -LiteralPath $LogFile -Value "$ts0 $ScriptName action=$Action argv=[$($Tokens -join ' ')]" -ErrorAction SilentlyContinue } catch {}

function Test-DeniedName([string]$Name) {
    if (-not $Name) { return $true }
    $n = $Name.ToLower()
    if ($n.EndsWith('.exe')) { $n = $n.Substring(0, $n.Length - 4) }
    $denied = @('ossec-agent','ossec-authd','ossec-execd','ossec-syscheckd','ossec-remoted','ossec-monitord','ossec-logcollector','ossec-agent','wazuh-agent','wazuh-execd','wazuh-syscheckd','wazuh-remoted','wazuh-monitord','wazuh-logcollector','wazuh-modulesd','system','system idle process','registry','smss','csrss','wininit','winlogon','services','lsass','svchost','dwm','fontdrvhost','spoolsv','msmpeng','nissrv','securityhealthservice','explorer','powershell','pwsh','cmd','conhost','taskhostw','runtimebroker','sihost','ctfmon','lsm','wmiprvse','searchindexer','trustedinstaller','tiworker','ngen','mscorsvw','audiodg','wudfhost','dashost','brokerbackgroundhost')
    return ($denied -contains $n)
}

try {
    if ($Action -eq 'delete') {
        Write-CtLog 'delete action not applicable to process kill; noop'
        exit 0
    }
    $PidTarget = 0
    $NameTarget = ''
    foreach ($tok in $Tokens) {
        if ($tok -eq $Action) { continue }
        if ($tok -eq 'add' -or $tok -eq 'delete' -or $tok -eq '-') { continue }
        if ($tok -match '^[0-9]+$') {
            $v = [int]$tok
            if ($v -gt 100) { $PidTarget = $v; $NameTarget = '' }
            continue
        }
        if ($tok -match '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$') { continue }
        if ($tok -match '[\\/]' -or $tok.StartsWith('.')) { continue }
        if ($tok -match '^[a-zA-Z0-9_][a-zA-Z0-9_.\-]{1,63}$') { $NameTarget = $tok; $PidTarget = 0 }
    }
    if ($PidTarget -gt 0) {
        $proc = Get-Process -Id $PidTarget -ErrorAction SilentlyContinue
        if (-not $proc) { Write-CtLog "pid $PidTarget not running; noop"; exit 0 }
        $pname = $proc.ProcessName
        if (Test-DeniedName $pname) { Write-CtLog "REFUSED: pid $PidTarget is protected process '$pname'"; exit 0 }
        if ($PidTarget -eq $PID) { Write-CtLog "REFUSED: pid $PidTarget is this script"; exit 0 }
        # Windows (defect found 2026-10-27): a graceful Stop-Process BLOCKS
        # indefinitely when the caller (SYSTEM via execd) does not own the
        # target process's console/session - proven live: the graceful call
        # never returned under both execd and a SYSTEM scheduled task, while
        # the same script completed in seconds as the process owner.
        # Terminate directly (the -Force path), then verify.
        Stop-Process -Id $PidTarget -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 1
        if (Get-Process -Id $PidTarget -ErrorAction SilentlyContinue) {
            Write-CtLog "ERROR: pid $PidTarget ($pname) still alive after Force"
            exit 1
        }
        Write-CtLog "killed pid $PidTarget ($pname)"
        exit 0
    }
    if ($NameTarget) {
        if (Test-DeniedName $NameTarget) { Write-CtLog "REFUSED: protected process name '$NameTarget'"; exit 0 }
        $lookup = $NameTarget
        if ($lookup.EndsWith('.exe')) { $lookup = $lookup.Substring(0, $lookup.Length - 4) }
        $procs = @(Get-Process -Name $lookup -ErrorAction SilentlyContinue)
        if ($procs.Count -eq 0) { Write-CtLog "process '$NameTarget' not running; noop"; exit 0 }
        $idList = @()
        foreach ($p in $procs) {
            if ($p.Id -le 100) { Write-CtLog "skip protected pid $($p.Id)"; continue }
            if ($p.Id -eq $PID) { continue }
            $idList += $p.Id
            # -Force directly: graceful Stop-Process can block cross-account
            # (see the PID branch note above).
            Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
        }
        Start-Sleep -Seconds 1
        Write-CtLog "killed process name '$NameTarget' pids: $($idList -join ' ')"
        exit 0
    }
    Write-CtLog 'no valid pid/name target found in input; noop'
    exit 0
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
