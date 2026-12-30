#Requires -Version 5.1
# UNTESTED - no Windows agent in lab (2026-10-24). PowerShell port of the Linux ct-block-hash active-response script; same stdin-JSON contract.
# CyberTitan SOAR wave-2 custom active response: ct-block-hash (Windows)
# Searches bounded directory roots for files matching a sha256 and
# quarantines every match into the vault (same format as ct-quarantine-file).
# Windows search scope (documented adaptation): the Linux roots
# /home /tmp /var/tmp /opt /root /usr/local map to C:\Users (all profiles),
# C:\Windows\Temp + %TEMP%, C:\ProgramData and C:\Temp when present.
# C:\Program Files trees are intentionally NOT scanned recursively here:
# they are large, mostly signed/vendor-managed, and the Wazuh install dir
# itself must never be touched; user-writable trees are where dropped
# payloads land. Recursion depth is capped at 6, mirroring Linux -maxdepth 6.
$ErrorActionPreference = 'Continue'
$ScriptName = 'ct-block-hash'
$WazuhHome = $null
foreach ($cand in @($env:WAZUH_HOME, 'C:\Program Files (x86)\ossec-agent', 'C:\Program Files\ossec-agent')) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $WazuhHome = $cand; break }
}
if (-not $WazuhHome) { $WazuhHome = 'C:\Program Files (x86)\ossec-agent' }
$LogFile = Join-Path $WazuhHome 'active-responses.log'
$Vault = Join-Path $WazuhHome 'quarantine'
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
    if ($Action -eq 'delete') { Write-CtLog 'delete action not applicable to block-hash; noop'; exit 0 }
    $Hash = ''
    foreach ($tok in $Tokens) {
        if ($tok -match '^[a-f0-9]{64}$') { $Hash = $tok.ToLower() }
    }
    if (-not $Hash) { Write-CtLog 'no sha256 target in input; noop'; exit 0 }
    if (-not (Test-Path -LiteralPath $Vault)) {
        New-Item -ItemType Directory -Path $Vault -Force -ErrorAction SilentlyContinue | Out-Null
    }
    $binPath = Join-Path $Vault "$Hash.bin"
    $metaPath = Join-Path $Vault "$Hash.meta"
    $roots = @('C:\Users', 'C:\Windows\Temp', 'C:\ProgramData', 'C:\Temp')
    if ($env:TEMP) { $roots += $env:TEMP }
    $roots = @($roots | Select-Object -Unique)
    $count = 0
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -Depth 6 -File -Force -ErrorAction SilentlyContinue)
        foreach ($f in $files) {
            if (($f.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ($f.FullName.ToLower().StartsWith($WazuhHome.ToLower())) { continue }
            $hObj = Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction SilentlyContinue
            if (-not $hObj) { continue }
            if ($hObj.Hash.ToLower() -ne $Hash) { continue }
            if (-not (Test-Path -LiteralPath $binPath)) {
                Copy-Item -LiteralPath $f.FullName -Destination $binPath -Force -ErrorAction SilentlyContinue
                if (-not (Test-Path -LiteralPath $binPath)) { continue }
                $metaLines = @("path=$($f.FullName)", "sha256=$Hash", "quarantined_at=$((Get-Date).ToString('o'))", "host=$env:COMPUTERNAME", "by=$ScriptName")
                Set-Content -LiteralPath $metaPath -Value $metaLines -ErrorAction SilentlyContinue
            }
            $vObj = Get-FileHash -LiteralPath $binPath -Algorithm SHA256 -ErrorAction SilentlyContinue
            if ($vObj -and $vObj.Hash.ToLower() -eq $Hash) {
                Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue
                if (-not (Test-Path -LiteralPath $f.FullName)) {
                    $count++
                    Write-CtLog "quarantined match: $($f.FullName)"
                }
            }
        }
    }
    Write-CtLog "block-hash $Hash complete: $count file(s) quarantined"
    exit 0
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
