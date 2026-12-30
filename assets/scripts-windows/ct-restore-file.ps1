#Requires -Version 5.1
# UNTESTED - no Windows agent in lab (2026-10-24). PowerShell port of the Linux ct-restore-file active-response script; same stdin-JSON contract.
# CyberTitan SOAR wave-2 custom active response: ct-restore-file (Windows)
# Restores a quarantined file from the vault to its original path.
# Target: a sha256 (64-hex) or the original absolute path. Refuses to
# overwrite an existing destination. Mirrors the Linux version.
$ErrorActionPreference = 'Continue'
$ScriptName = 'ct-restore-file'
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

function Test-ProtectedPath([string]$P) {
    if (-not $P) { return $true }
    $full = $P
    try { $full = [System.IO.Path]::GetFullPath($P) } catch {}
    $lower = $full.ToLower()
    if ($lower.StartsWith($WazuhHome.ToLower())) { return $true }
    if ($lower.StartsWith('c:\windows\')) { return $true }
    if ($lower -eq 'c:\windows') { return $true }
    return $false
}

try {
    $Hash = ''
    $Orig = ''
    foreach ($tok in $Tokens) {
        if ($tok -match '^[a-f0-9]{64}$') { $Hash = $tok.ToLower() }
        if ($tok -match '^[a-zA-Z]:\\' -or $tok.StartsWith('\\')) { $Orig = $tok }
    }
    if (-not $Hash -and $Orig) {
        if (Test-Path -LiteralPath $Vault) {
            foreach ($m in (Get-ChildItem -LiteralPath $Vault -Filter '*.meta' -ErrorAction SilentlyContinue)) {
                $lines = Get-Content -LiteralPath $m.FullName -ErrorAction SilentlyContinue
                foreach ($ln in $lines) {
                    if ($ln -eq "path=$Orig") { $Hash = $m.BaseName.ToLower(); break }
                }
                if ($Hash) { break }
            }
        }
    }
    if (-not $Hash) { Write-CtLog 'no vault entry found for target; noop'; exit 0 }
    $metaPath = Join-Path $Vault "$Hash.meta"
    $binPath = Join-Path $Vault "$Hash.bin"
    if (-not (Test-Path -LiteralPath $metaPath) -or -not (Test-Path -LiteralPath $binPath)) {
        Write-CtLog "ERROR: vault entry incomplete for $Hash"; exit 1
    }
    $Dest = ''
    foreach ($ln in (Get-Content -LiteralPath $metaPath -ErrorAction SilentlyContinue)) {
        if ($ln.StartsWith('path=')) { $Dest = $ln.Substring(5); break }
    }
    if (-not $Dest) { Write-CtLog "ERROR: meta has no path for $Hash"; exit 1 }
    if (Test-ProtectedPath $Dest) { Write-CtLog "REFUSED: protected restore destination $Dest"; exit 1 }
    if (Test-Path -LiteralPath $Dest) { Write-CtLog "ERROR: destination already exists, refusing to overwrite: $Dest"; exit 1 }
    $destDir = Split-Path -Path $Dest -Parent
    if ($destDir -and -not (Test-Path -LiteralPath $destDir)) {
        New-Item -ItemType Directory -Path $destDir -Force -ErrorAction SilentlyContinue | Out-Null
    }
    Move-Item -LiteralPath $binPath -Destination $Dest -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $Dest)) { Write-CtLog "ERROR: restore move failed to $Dest"; exit 1 }
    $rHashObj = Get-FileHash -LiteralPath $Dest -Algorithm SHA256 -ErrorAction SilentlyContinue
    $rHash = ''
    if ($rHashObj) { $rHash = $rHashObj.Hash.ToLower() }
    Remove-Item -LiteralPath $metaPath -Force -ErrorAction SilentlyContinue
    Write-CtLog "restored sha256=$Hash to $Dest (verified hash: $rHash)"
    if ($rHash -eq $Hash) { exit 0 }
    Write-CtLog 'ERROR: restored file hash mismatch'
    exit 1
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
