#Requires -RunAsAdministrator
# =============================================================================
# install_agent_windows.ps1 — CyberTitan agent installer for Windows  ⚠️ UNTESTED
#
# Installs BOTH endpoint clients for the CyberTitan server
# (main-server, 10.0.2.51):
#   * SIEM agent            Wazuh 4.14.5 MSI
#   * Endpoint Forensics    Velociraptor 0.77.1 client (repackaged MSI)
#
# Enrolment on this server is KEY-BASED with NO password — do NOT pass
# -RegistrationPassword for this server (the parameter exists only for
# future-proofing; it is never written to the log by this script).
#
# The Forensics client MSI must be generated from the server first
# (guide §C.3 — it embeds the corrected client config pointing at
# https://10.0.2.51:8000/). Pass it with -VeloMsi, or -SkipForensics.
#
# Usage (elevated PowerShell):
#   .\install_agent_windows.ps1 [-Manager 10.0.2.51] [-AgentName HOST]
#       [-Group default] [-VeloMsi C:\path\velociraptor-client.msi]
#       [-Sha256 HEX] [-SkipForensics] [-Silent]
#       [-Status | -Upgrade | -Uninstall | -DryRun]
#
# Log: C:\ProgramData\CyberTitan\agent-install.log (secrets never logged)
# =============================================================================
[CmdletBinding()]
param(
    [string]$Manager = '10.0.2.51',
    [string]$AgentName = $env:COMPUTERNAME,
    [string]$Group = 'default',
    [string]$RegistrationPassword = '',
    [string]$VeloMsi = '',
    [string]$Sha256 = '',
    [switch]$SkipForensics,
    [switch]$Silent,
    [switch]$DryRun,
    [switch]$Status,
    [switch]$Upgrade,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$AgentVersion = '4.14.5'
$AgentHome    = 'C:\Program Files (x86)\ossec-agent'
$LogDir       = 'C:\ProgramData\CyberTitan'
$LogFile      = Join-Path $LogDir 'agent-install.log'
$Step         = 'init'
$Action       = 'install'
if ($Status)    { $Action = 'status' }
if ($Uninstall) { $Action = 'uninstall' }
if ($Upgrade)   { $Action = 'upgrade' }

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = "[{0}] [{1}] {2}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    Write-Host $line
    try {
        if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
        Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
    } catch { }
}
function Write-Ok   { param([string]$M) Write-Log "  OK  $M" }
function Write-Warn2 { param([string]$M) Write-Log "  !   $M" 'WARN' }
function Stop-WithError {
    param([string]$M)
    Write-Log "  ERROR $M (step: $Step)" 'ERROR'
    exit 1
}
function Invoke-Step {
    param([string]$What, [scriptblock]$Body)
    if ($DryRun) { Write-Log "  [dry-run] $What"; return }
    Write-Log "  > $What"
    & $Body
}

function Test-Port {
    param([string]$HostName, [int]$Port)
    try { return (Test-NetConnection -ComputerName $HostName -Port $Port -InformationLevel Quiet -WarningAction SilentlyContinue) }
    catch { return $false }
}

function Get-SiemAgentVersion {
    $paths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $entry = Get-ItemProperty $paths -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like 'Wazuh Agent*' } | Select-Object -First 1
    if ($entry) { return ($entry.DisplayVersion -replace '-1$','') }
    return $null
}

function Invoke-Preflight {
    $script:Step = 'preflight'
    $free = (Get-PSDrive -Name C).Free / 1MB
    if ($free -lt 500) { Stop-WithError "less than 500 MB free on C: ($([int]$free) MB)" }
    Write-Ok "admin + disk ($([int]$free) MB free)"
    if (-not (Test-Port $Manager 1514)) { Stop-WithError "cannot reach $Manager`:1514 (SIEM events)" }
    if (-not (Test-Port $Manager 1515)) { Stop-WithError "cannot reach $Manager`:1515 (enrolment)" }
    Write-Ok 'manager reachable: 1514 + 1515'
    if (-not $SkipForensics) {
        if (-not (Test-Port $Manager 8000)) { Stop-WithError "cannot reach $Manager`:8000 (Forensics) — or use -SkipForensics" }
        Write-Ok 'forensics frontend reachable: 8000'
    }
    $ntp = (Get-Service W32Time -ErrorAction SilentlyContinue).Status
    if ($ntp -ne 'Running') { Write-Warn2 'Windows Time service not running — enrolment TLS is clock-sensitive' }
}

function Install-SiemAgent {
    $script:Step = 'siem-install'
    $current = Get-SiemAgentVersion
    if ($current -and $Action -eq 'install') {
        if ($current -eq $AgentVersion) {
            Write-Ok "SIEM agent $current already installed — skipping package step (idempotent)"
        } else {
            Write-Warn2 "SIEM agent $current installed (target $AgentVersion) — rerun with -Upgrade to replace"
        }
    } else {
        $msiName = "wazuh-agent-$AgentVersion-1.msi"
        $msiPath = Join-Path $env:TEMP $msiName
        $url = "https://packages.wazuh.com/4.x/windows/$msiName"
        Invoke-Step "download $url" { Invoke-WebRequest -Uri $url -OutFile $msiPath -UseBasicParsing }
        if (-not $DryRun) {
            $hash = (Get-FileHash -Path $msiPath -Algorithm SHA256).Hash.ToLower()
            if ($Sha256) {
                if ($hash -ne $Sha256.ToLower()) { Stop-WithError "SHA256 MISMATCH (got $hash)" }
                Write-Ok 'sha256 verified'
            } else {
                Write-Warn2 "no -Sha256 given; MSI sha256 = $hash (logged — pin it next time)"
            }
            $args = @('/i', "`"$msiPath`"", '/q', '/norestart',
                      "WAZUH_MANAGER=`"$Manager`"",
                      "WAZUH_REGISTRATION_SERVER=`"$Manager`"",
                      "WAZUH_AGENT_NAME=`"$AgentName`"",
                      "WAZUH_AGENT_GROUP=`"$Group`"")
            if ($RegistrationPassword) {
                # Passed only as an MSI property; never logged by this script.
                $args += "WAZUH_REGISTRATION_PASSWORD=`"$RegistrationPassword`""
                Write-Warn2 'a registration password was supplied — note: THIS server does not use one'
            }
            Invoke-Step 'install SIEM agent MSI (silent)' {
                $p = Start-Process msiexec.exe -ArgumentList $args -Wait -PassThru
                if ($p.ExitCode -notin @(0, 3010)) { Stop-WithError "msiexec failed with exit code $($p.ExitCode) (see guide §C.7, error 1603)" }
            }
            Write-Ok 'SIEM agent installed'
        }
    }
    Invoke-Step 'enable + start WazuhSvc' {
        Set-Service WazuhSvc -StartupType Automatic
        Start-Service WazuhSvc -ErrorAction SilentlyContinue
    }
}

function Install-ForensicsClient {
    $script:Step = 'forensics-install'
    if ($SkipForensics) { Write-Log '  forensics skipped (-SkipForensics)'; return }
    if (-not $VeloMsi) { Stop-WithError '-VeloMsi is required (generate the client MSI from the server — guide §C.3) or pass -SkipForensics' }
    if (-not (Test-Path $VeloMsi)) { Stop-WithError "forensics MSI not found: $VeloMsi" }
    Invoke-Step "install forensics client MSI $VeloMsi" {
        $p = Start-Process msiexec.exe -ArgumentList @('/i', "`"$VeloMsi`"", '/q', '/norestart') -Wait -PassThru
        if ($p.ExitCode -notin @(0, 3010)) { Stop-WithError "forensics msiexec failed: $($p.ExitCode)" }
    }
    Write-Ok 'forensics client installed (config embedded in the MSI — verify it points at 10.0.2.51:8000, guide §C.3)'
}

function Invoke-HealthCheck {
    $script:Step = 'health'
    if ($DryRun) { Write-Log '  [dry-run] health check skipped'; return }
    $fail = $false
    $svc = Get-Service WazuhSvc -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq 'Running') { Write-Ok 'service WazuhSvc: Running' }
    else { Write-Warn2 'service WazuhSvc NOT running'; $fail = $true }
    if (-not $SkipForensics) {
        $vsvc = Get-Service Velociraptor -ErrorAction SilentlyContinue
        if ($vsvc -and $vsvc.Status -eq 'Running') { Write-Ok 'service Velociraptor: Running' }
        else { Write-Warn2 'service Velociraptor NOT running'; $fail = $true }
    }
    $ossecLog = Join-Path $AgentHome 'ossec.log'
    # Only a Connected line written after this run counts: a stale line left
    # in ossec.log by a previous install/manager must not pass the check.
    $baseline = 0
    if (Test-Path $ossecLog) { $baseline = @(Select-String -Path $ossecLog -Pattern 'Connected to the server' -ErrorAction SilentlyContinue).Count }
    $connected = $false
    for ($i = 0; $i -lt 12; $i++) {
        if (Test-Path $ossecLog) {
            $now = @(Select-String -Path $ossecLog -Pattern 'Connected to the server' -ErrorAction SilentlyContinue).Count
            if ($now -gt $baseline) { $connected = $true; break }
        }
        Start-Sleep -Seconds 5
    }
    if ($connected) { Write-Ok "SIEM agent connected to $Manager (log-verified)" }
    else { Write-Warn2 'no Connected line yet — check ossec.log and agent_control on the manager shortly'; $fail = $true }
    if ($fail) { Stop-WithError 'health check incomplete — see warnings above and AGENT_TROUBLESHOOTING.md' }
    Write-Ok "health check passed — confirm on the manager: agent_control -l shows $AgentName Active"
}

function Show-Status {
    $v = Get-SiemAgentVersion
    $svc = Get-Service WazuhSvc -ErrorAction SilentlyContinue
    $vsvc = Get-Service Velociraptor -ErrorAction SilentlyContinue
    Write-Host "SIEM agent:      $(if ($v) { $v } else { 'not installed' })  service=$(if ($svc) { $svc.Status } else { 'absent' })"
    Write-Host "Forensics svc:   $(if ($vsvc) { $vsvc.Status } else { 'absent' })"
    $ossecLog = Join-Path $AgentHome 'ossec.log'
    $c = (Test-Path $ossecLog) -and (Select-String -Path $ossecLog -Pattern 'Connected to the server' -Quiet)
    Write-Host "SIEM connection: $(if ($c) { 'log shows Connected' } else { 'no Connected line in log' })"
}

function Uninstall-All {
    $script:Step = 'uninstall'
    Invoke-Step 'stop + remove SIEM agent' {
        Stop-Service WazuhSvc -Force -ErrorAction SilentlyContinue
        $msi = Join-Path $env:TEMP "wazuh-agent-$AgentVersion-1.msi"
        $code = '{*WAZUH*}'
        # Prefer the product's uninstall entry:
        $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
        $entry = Get-ItemProperty $paths -ErrorAction SilentlyContinue |
            Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like 'Wazuh Agent*' } | Select-Object -First 1
        if ($entry -and $entry.PSChildName) {
            Start-Process msiexec.exe -ArgumentList @('/x', $entry.PSChildName, '/q', '/norestart') -Wait | Out-Null
        }
        Remove-Item $AgentHome -Recurse -Force -ErrorAction SilentlyContinue
    }
    Invoke-Step 'remove forensics client (if present)' {
        Stop-Service Velociraptor -Force -ErrorAction SilentlyContinue
        $paths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')
        $entry = Get-ItemProperty $paths -ErrorAction SilentlyContinue |
            Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -like '*Velociraptor*' } | Select-Object -First 1
        if ($entry -and $entry.PSChildName) {
            Start-Process msiexec.exe -ArgumentList @('/x', $entry.PSChildName, '/q', '/norestart') -Wait | Out-Null
        }
    }
    Write-Ok 'uninstalled (manager-side agent entry can be removed with manage_agents -r)'
}

# ------------------------------------------------------------------- main
try {
    Write-Log "=== CyberTitan Windows agent installer — action=$Action manager=$Manager name=$AgentName ==="
    Write-Warn2 'this platform path is UNTESTED against this server (Phase 3 checklist applies)'
    switch ($Action) {
        'status'    { Show-Status }
        'uninstall' {
            if (-not ($Silent -or $DryRun)) {
                $a = Read-Host 'Uninstall BOTH agents? [y/N]'
                if ($a -notin @('y', 'Y')) { exit 1 }
            }
            Uninstall-All
        }
        default {
            Invoke-Preflight
            Install-SiemAgent
            Install-ForensicsClient
            Invoke-HealthCheck
        }
    }
    Write-Log '=== done ==='
} catch {
    Stop-WithError $_.Exception.Message
}
