#Requires -Version 5.1
# UNTESTED - no Windows agent in lab (2026-10-24). PowerShell port of the Linux ct-isolate-host active-response script; same stdin-JSON contract.
# CyberTitan SOAR advanced response: ct-isolate-host (Windows)
# ADD: isolates this host - enables the Windows Firewall on all profiles,
# adds allow rules for the SIEM manager this agent is enrolled to (read
# from ossec.conf; 10.0.2.51 fallback) (in + out, any port) and
# loopback, THEN sets the default policy to block inbound + block outbound.
# A state marker is written FIRST (<WazuhHome>\quarantine\isolation-state.txt)
# so ct-unisolate-host (or action=delete on this script) can restore the
# defaults (blockinbound,allowoutbound) and remove the allow rules.
# Refuses to run if the manager IP exception cannot be established.
# NOTE on scope: loopback traffic is not filtered by Windows Firewall, so
# loopback stays reachable by design; the explicit manager allow rules are
# the load-bearing exception and are created BEFORE the policy flip.
$ErrorActionPreference = 'Continue'
$ScriptName = 'ct-isolate-host'
$ManagerIp = '10.0.2.51'
$WazuhHome = $null
foreach ($cand in @($env:WAZUH_HOME, 'C:\Program Files (x86)\ossec-agent', 'C:\Program Files\ossec-agent')) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $WazuhHome = $cand; break }
}
if (-not $WazuhHome) { $WazuhHome = 'C:\Program Files (x86)\ossec-agent' }
# Manager exception: prefer the manager this agent is actually enrolled to
# (ossec.conf <client><server><address>); the literal is only a fallback for
# the reference deployment. (Defect found 2026-10-27: the hardcoded value
# made isolation cut the agent off from any other manager.)
try {
    $ossecConfPath = Join-Path $WazuhHome 'ossec.conf'
    if (Test-Path -LiteralPath $ossecConfPath) {
        $confText = Get-Content -LiteralPath $ossecConfPath -Raw -ErrorAction SilentlyContinue
        if ($confText -and $confText -match '<server>\s*<address>([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)</address>') { $ManagerIp = $Matches[1] }
    }
} catch {}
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

function Invoke-Unisolate([string]$Reason) {
    # Restore half, shared by action=delete here and ct-unisolate-host.ps1.
    & netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound 2>$null | Out-Null
    & netsh advfirewall firewall delete rule name="$RuleIn" 2>$null | Out-Null
    & netsh advfirewall firewall delete rule name="$RuleOut" 2>$null | Out-Null
    Remove-Item -LiteralPath $StateFile -Force -ErrorAction SilentlyContinue
    Write-CtLog "unisolation applied ($Reason): default policy restored to blockinbound,allowoutbound; manager allow rules removed"
}

try {
    if ($Action -eq 'delete') {
        Invoke-Unisolate 'delete action on ct-isolate-host'
        exit 0
    }
    # Safety rail: never isolate without the manager exception in place.
    if ($ManagerIp -notmatch '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$') {
        Write-CtLog "REFUSED: manager IP '$ManagerIp' is not a valid IPv4 address; isolation aborted"
        exit 0
    }
    if (-not (Test-Path -LiteralPath $Vault)) {
        New-Item -ItemType Directory -Path $Vault -Force -ErrorAction SilentlyContinue | Out-Null
    }
    if (Test-Path -LiteralPath $StateFile) {
        Write-CtLog 'host already isolated (state marker present); noop'
        exit 0
    }
    # 1) Save the state marker FIRST so unisolate can always find its way back.
    $stateLines = @("isolated_at=$((Get-Date).ToString('o'))", "manager_ip=$ManagerIp", "host=$env:COMPUTERNAME", "by=$ScriptName", "previous_policy=blockinbound,allowoutbound (Windows default; assumed - see WINDOWS_INSTALL.md)")
    # Snapshot the per-profile firewall STATE (on/off) so unisolate can restore
    # it exactly. Defect found 2026-10-27: step 2 below turns all profiles ON;
    # without this snapshot a host whose firewall was OFF stays ON after
    # unisolate (default Block inbound then silently kills the host's normal
    # inbound services - observed live: SMB/WMI admin plane dead after the
    # isolate->unisolate round trip on a firewall-off host).
    try {
        foreach ($prof in (Get-NetFirewallProfile -ErrorAction Stop)) {
            $stateLines += "profile_state_$($prof.Name)=$($prof.Enabled)"
        }
    } catch {}
    Set-Content -LiteralPath $StateFile -Value $stateLines -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $StateFile)) {
        Write-CtLog 'REFUSED: could not write isolation state marker; isolation aborted'
        exit 0
    }
    # 2) Firewall on, all profiles.
    & netsh advfirewall set allprofiles state on 2>$null | Out-Null
    # 3) Allow rules for the manager BEFORE the default policy flips to block.
    & netsh advfirewall firewall delete rule name="$RuleIn" 2>$null | Out-Null
    & netsh advfirewall firewall delete rule name="$RuleOut" 2>$null | Out-Null
    & netsh advfirewall firewall add rule name="$RuleIn" dir=in action=allow remoteip="$ManagerIp" 2>$null | Out-Null
    $addInRc = $LASTEXITCODE
    & netsh advfirewall firewall add rule name="$RuleOut" dir=out action=allow remoteip="$ManagerIp" 2>$null | Out-Null
    $addOutRc = $LASTEXITCODE
    if ($addInRc -ne 0 -or $addOutRc -ne 0) {
        Write-CtLog "REFUSED: manager allow rule creation failed (in rc=$addInRc, out rc=$addOutRc); policy NOT flipped, removing partial rules"
        & netsh advfirewall firewall delete rule name="$RuleIn" 2>$null | Out-Null
        & netsh advfirewall firewall delete rule name="$RuleOut" 2>$null | Out-Null
        Remove-Item -LiteralPath $StateFile -Force -ErrorAction SilentlyContinue
        exit 0
    }
    Write-CtLog "manager allow rules created for $ManagerIp (in + out, any port); loopback is not firewall-filtered on Windows"
    # 4) Flip the default policy: block inbound, block outbound.
    & netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) {
        Write-CtLog 'ERROR: firewallpolicy flip failed; host state uncertain - check netsh advfirewall show allprofiles'
        exit 1
    }
    Write-CtLog "host isolated: allprofiles firewallpolicy=blockinbound,blockoutbound except manager $ManagerIp and loopback"
    exit 0
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
