#Requires -Version 5.1
# UNTESTED - no Windows agent in lab (2026-10-24). PowerShell port of the Linux ct-force-reset active-response script; same stdin-JSON contract.
# CyberTitan SOAR wave-2 custom active response: ct-force-reset (Windows)
# Forces a password change at next logon for a local user. Linux uses
# chage -d 0; the Windows equivalent used here is the ADSI WinNT provider
# PasswordExpired flag (= 1), with a fallback to
# "net user <user> /logonpasswordchg:yes". Refuses built-in Administrator
# (RID 500) and SYSTEM, mirroring the Linux root / uid 0 refusal; graceful
# noop for nonexistent users.
$ErrorActionPreference = 'Continue'
$ScriptName = 'ct-force-reset'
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
    if ($Action -eq 'delete') { Write-CtLog 'delete action not applicable to force-reset; noop'; exit 0 }
    $UserT = Find-UserToken
    if (-not $UserT) { Write-CtLog 'no username target in input; noop'; exit 0 }
    $lower = $UserT.ToLower()
    if ($lower -eq 'administrator' -or $lower -eq 'system' -or $lower -eq 'localsystem') {
        Write-CtLog "REFUSED: protected account '$UserT'"; exit 0
    }
    $localUser = $null
    try { $localUser = Get-LocalUser -Name $UserT -ErrorAction SilentlyContinue } catch {}
    if (-not $localUser) {
        # Fallback existence check for older / minimal systems.
        $netOut = & net user $UserT 2>$null
        if ($LASTEXITCODE -ne 0) { Write-CtLog "user '$UserT' does not exist; graceful noop"; exit 0 }
    }
    if ($localUser -and $localUser.SID) {
        $rid = ($localUser.SID.Value -split '-')[-1]
        if ($rid -eq '500') { Write-CtLog "REFUSED: built-in Administrator account '$UserT' (RID 500)"; exit 0 }
    }
    $done = $false
    try {
        $adsiUser = [ADSI]"WinNT://./$UserT,user"
        $adsiUser.PasswordExpired = 1
        $adsiUser.SetInfo()
        $done = $true
    } catch {
        Write-CtLog "ADSI PasswordExpired failed for '$UserT': $($_.Exception.Message); trying net user fallback"
    }
    if (-not $done) {
        & net user $UserT /logonpasswordchg:yes 2>$null | Out-Null
        if ($LASTEXITCODE -eq 0) { $done = $true }
    }
    if ($done) {
        Write-CtLog "forced password change at next logon for user '$UserT'"
        exit 0
    }
    Write-CtLog "ERROR: force-reset failed for user '$UserT'"
    exit 1
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
