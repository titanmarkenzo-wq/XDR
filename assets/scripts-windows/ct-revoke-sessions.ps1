#Requires -Version 5.1
# UNTESTED - no Windows agent in lab (2026-10-24). PowerShell port of the Linux ct-revoke-sessions active-response script; same stdin-JSON contract.
# CyberTitan SOAR wave-2 custom active response: ct-revoke-sessions (Windows)
# Terminates all logon sessions of a user. Linux uses loginctl terminate-user
# (fallback pkill -KILL -u); the Windows equivalent enumerates the user's
# sessions with qwinsta / "query session" and logs each off with logoff.
# Refuses built-in Administrator (RID 500) and SYSTEM, mirroring the Linux
# root / uid 0 refusal; graceful noop for nonexistent users.
$ErrorActionPreference = 'Continue'
$ScriptName = 'ct-revoke-sessions'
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

function Find-UserToken {
    foreach ($tok in $Tokens) {
        if ($tok -eq $Action) { continue }
        if ($tok -eq 'add' -or $tok -eq 'delete' -or $tok -eq '-') { continue }
        if ($tok -match '[\\/]') { continue }
        if ($tok -match '\.') { continue }
        if ($tok -match '^[a-zA-Z_][a-zA-Z0-9_\-]{0,31}$') { return $tok }
    }
    return ''
}

try {
    if ($Action -eq 'delete') { Write-CtLog 'delete action not applicable to revoke-sessions; noop'; exit 0 }
    $UserT = Find-UserToken
    if (-not $UserT) { Write-CtLog 'no username target in input; noop'; exit 0 }
    $lower = $UserT.ToLower()
    if ($lower -eq 'administrator' -or $lower -eq 'system' -or $lower -eq 'localsystem') {
        Write-CtLog "REFUSED: protected account '$UserT'"; exit 0
    }
    $localUser = $null
    try { $localUser = Get-LocalUser -Name $UserT -ErrorAction SilentlyContinue } catch {}
    if (-not $localUser) {
        $netOut = & net user $UserT 2>$null
        if ($LASTEXITCODE -ne 0) { Write-CtLog "user '$UserT' does not exist; graceful noop"; exit 0 }
    }
    if ($localUser -and $localUser.SID) {
        $rid = ($localUser.SID.Value -split '-')[-1]
        if ($rid -eq '500') { Write-CtLog "REFUSED: built-in Administrator account '$UserT' (RID 500)"; exit 0 }
    }
    # Enumerate sessions for this user via qwinsta (query session).
    $sessionIds = @()
    $qOut = $null
    try { $qOut = & qwinsta 2>$null } catch {}
    if (-not $qOut) { try { $qOut = & query session 2>$null } catch {} }
    if ($qOut) {
        foreach ($ln in $qOut) {
            # qwinsta columns: SESSIONNAME USERNAME ID STATE TYPE DEVICE
            # The current session line starts with '>'; disconnected sessions
            # may have an empty session name, shifting the columns by one.
            $clean = $ln.TrimStart('>', ' ')
            if (-not $clean) { continue }
            if ($clean -match '^(SESSIONNAME|services\s)') { continue }
            $parts = $clean -split '\s+'
            foreach ($i in 0..($parts.Count - 1)) {
                if ($parts[$i].ToLower() -eq $lower) {
                    # The session ID is the first purely numeric token after the username.
                    for ($j = $i + 1; $j -lt $parts.Count; $j++) {
                        if ($parts[$j] -match '^[0-9]+$') { $sessionIds += [int]$parts[$j]; break }
                    }
                    break
                }
            }
        }
    }
    $sessionIds = @($sessionIds | Select-Object -Unique)
    if ($sessionIds.Count -eq 0) {
        Write-CtLog "no active sessions found for user '$UserT'; noop"
        exit 0
    }
    foreach ($sid in $sessionIds) {
        & logoff $sid 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) {
            Write-CtLog "logged off session $sid for user '$UserT'"
        } else {
            Write-CtLog "logoff returned $LASTEXITCODE for session $sid (user '$UserT')"
        }
    }
    Write-CtLog "revoked sessions via logoff for user '$UserT' (sessions: $($sessionIds -join ' '))"
    exit 0
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
