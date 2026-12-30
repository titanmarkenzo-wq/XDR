#Requires -Version 5.1
# UNTESTED - no Windows agent in lab (2026-10-24). PowerShell port of the Linux ct-quarantine-file active-response script; same stdin-JSON contract.
# CyberTitan SOAR wave-2 custom active response: ct-quarantine-file (Windows)
# Copies a file into the quarantine vault (<WazuhHome>\quarantine\<sha256>.bin
# + .meta, SAME layout/naming as Linux), verifies the copy by hash, then
# removes the original. Restorable with ct-restore-file.
$ErrorActionPreference = 'Continue'
$ScriptName = 'ct-quarantine-file'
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
    if ($Action -eq 'delete') {
        Write-CtLog 'delete action not applicable to quarantine (use ct-restore-file); noop'
        exit 0
    }
    $Target = ''
    foreach ($tok in $Tokens) {
        if ($tok -match '^[a-zA-Z]:\\' -or $tok.StartsWith('\\')) { $Target = $tok }
    }
    if (-not $Target) { Write-CtLog 'no absolute-path target in input; noop'; exit 0 }
    if (Test-ProtectedPath $Target) { Write-CtLog "REFUSED: protected path: $Target"; exit 0 }
    $item = Get-Item -LiteralPath $Target -ErrorAction SilentlyContinue
    if (-not $item) { Write-CtLog "target not a regular file (missing?): $Target; noop"; exit 0 }
    if ($item.PSIsContainer) { Write-CtLog "target is a directory, not a file: $Target; noop"; exit 0 }
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-CtLog "REFUSED: symlink/reparse point not quarantined: $Target"; exit 0
    }
    $hashObj = Get-FileHash -LiteralPath $Target -Algorithm SHA256 -ErrorAction SilentlyContinue
    if (-not $hashObj) { Write-CtLog "ERROR: could not hash $Target"; exit 1 }
    $Hash = $hashObj.Hash.ToLower()
    if ($Hash -notmatch '^[a-f0-9]{64}$') { Write-CtLog "ERROR: could not hash $Target"; exit 1 }
    if (-not (Test-Path -LiteralPath $Vault)) {
        New-Item -ItemType Directory -Path $Vault -Force -ErrorAction SilentlyContinue | Out-Null
    }
    $binPath = Join-Path $Vault "$Hash.bin"
    $metaPath = Join-Path $Vault "$Hash.meta"
    if (-not (Test-Path -LiteralPath $binPath)) {
        Copy-Item -LiteralPath $Target -Destination $binPath -Force -ErrorAction SilentlyContinue
        if (-not (Test-Path -LiteralPath $binPath)) { Write-CtLog "ERROR: copy to vault failed for $Target"; exit 1 }
        $metaLines = @("path=$Target", "sha256=$Hash", "quarantined_at=$((Get-Date).ToString('o'))", "host=$env:COMPUTERNAME", "by=$ScriptName")
        Set-Content -LiteralPath $metaPath -Value $metaLines -ErrorAction SilentlyContinue
    } else {
        Write-CtLog "hash $Hash already in vault; removing original anyway"
    }
    $vHashObj = Get-FileHash -LiteralPath $binPath -Algorithm SHA256 -ErrorAction SilentlyContinue
    $vHash = ''
    if ($vHashObj) { $vHash = $vHashObj.Hash.ToLower() }
    if ($vHash -ne $Hash) { Write-CtLog "ERROR: vault copy hash mismatch for $Target; original kept"; exit 1 }
    Remove-Item -LiteralPath $Target -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $Target) { Write-CtLog "ERROR: could not remove original $Target"; exit 1 }
    Write-CtLog "quarantined $Target sha256=$Hash -> quarantine\$Hash.bin"
    exit 0
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
