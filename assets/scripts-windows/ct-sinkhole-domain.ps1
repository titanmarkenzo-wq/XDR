#Requires -Version 5.1
# UNTESTED - no Windows agent in lab (2026-10-24). PowerShell port of the Linux ct-sinkhole-domain active-response script; same stdin-JSON contract.
# CyberTitan SOAR wave-2 custom active response: ct-sinkhole-domain (Windows)
# ADD: sinkholes a domain on this endpoint - appends "0.0.0.0 <domain>" to
# C:\Windows\System32\drivers\etc\hosts and adds Windows Firewall block rules
# (in + out, named ct-sinkhole-<domain>-in / ct-sinkhole-<domain>-out) for
# every public IP the domain resolves to. Resolved IPs are recorded in
# <WazuhHome>\quarantine\sinkhole-<domain>.ips so DELETE undoes precisely.
# DELETE: removes the hosts line, the firewall rules and the state file.
# ipconfig /flushdns runs after every hosts change. Mirrors the Linux version
# (iptables in/out DROP becomes netsh advfirewall block rules in/out).
$ErrorActionPreference = 'Continue'
$ScriptName = 'ct-sinkhole-domain'
$WazuhHome = $null
foreach ($cand in @($env:WAZUH_HOME, 'C:\Program Files (x86)\ossec-agent', 'C:\Program Files\ossec-agent')) {
    if ($cand -and (Test-Path -LiteralPath $cand)) { $WazuhHome = $cand; break }
}
if (-not $WazuhHome) { $WazuhHome = 'C:\Program Files (x86)\ossec-agent' }
$LogFile = Join-Path $WazuhHome 'active-responses.log'
$Vault = Join-Path $WazuhHome 'quarantine'
$HostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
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

function Test-PublicIPv4([string]$Ip) {
    if ($Ip -notmatch '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$') { return $false }
    $o = $Ip -split '\.'
    $a = [int]$o[0]; $b = [int]$o[1]
    if ($a -eq 127 -or $a -eq 10 -or $a -eq 0) { return $false }
    if ($a -eq 192 -and $b -eq 168) { return $false }
    if ($a -eq 172 -and $b -ge 16 -and $b -le 31) { return $false }
    if ($a -eq 169 -and $b -eq 254) { return $false }
    if ($a -ge 224) { return $false }
    if ($Ip -eq '255.255.255.255') { return $false }
    return $true
}
function Resolve-Ips([string]$Domain) {
    $ips = @()
    try {
        $recs = Resolve-DnsName -Name $Domain -Type A -ErrorAction SilentlyContinue
        foreach ($r in $recs) { if ($r.IPAddress) { $ips += [string]$r.IPAddress } }
    } catch {}
    if ($ips.Count -eq 0) {
        try {
            $addrs = [System.Net.Dns]::GetHostAddresses($Domain)
            foreach ($addr in $addrs) {
                if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) { $ips += $addr.ToString() }
            }
        } catch {}
    }
    return @($ips | Where-Object { $_ -match '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' } | Select-Object -Unique)
}

try {
    $Domain = ''
    foreach ($tok in $Tokens) {
        if ($tok -eq $Action) { continue }
        if ($tok -eq 'add' -or $tok -eq 'delete' -or $tok -eq '-') { continue }
        if ($tok -match '[\\/]') { continue }
        if ($tok -match '^[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9\-]*[a-zA-Z0-9])?)+$') { $Domain = $tok.ToLower() }
    }
    if (-not $Domain) { Write-CtLog 'no domain target in input; noop'; exit 0 }
    if ($Domain -eq 'localhost' -or $Domain.EndsWith('.localhost')) {
        Write-CtLog "REFUSED: local domain $Domain"; exit 0
    }
    $stateFile = Join-Path $Vault "sinkhole-$Domain.ips"
    $ruleIn = "ct-sinkhole-$Domain-in"
    $ruleOut = "ct-sinkhole-$Domain-out"

    if ($Action -eq 'delete') {
        # Remove the hosts sinkhole line (exact "0.0.0.0 <domain>" entry).
        $hostLines = @()
        if (Test-Path -LiteralPath $HostsFile) { $hostLines = @(Get-Content -LiteralPath $HostsFile -ErrorAction SilentlyContinue) }
        $kept = @($hostLines | Where-Object { $_ -notmatch ("^0\.0\.0\.0\s+" + [regex]::Escape($Domain) + "(\s|$)") })
        if ($kept.Count -ne $hostLines.Count) {
            Set-Content -LiteralPath $HostsFile -Value $kept -ErrorAction SilentlyContinue
            Write-CtLog "removed hosts sinkhole entry for $Domain"
        } else {
            Write-CtLog "no hosts sinkhole entry for $Domain"
        }
        $ips = @()
        if (Test-Path -LiteralPath $stateFile) { $ips = @(Get-Content -LiteralPath $stateFile -ErrorAction SilentlyContinue) }
        if ($ips.Count -eq 0) { $ips = @(Resolve-Ips $Domain) }
        foreach ($ip in $ips) {
            if (-not (Test-PublicIPv4 $ip)) { continue }
            Write-CtLog "recorded IP $ip for $Domain (firewall rules are removed by name below)"
        }
        & netsh advfirewall firewall delete rule name="$ruleIn" 2>$null | Out-Null
        & netsh advfirewall firewall delete rule name="$ruleOut" 2>$null | Out-Null
        Write-CtLog "removed firewall block rules $ruleIn / $ruleOut ($Domain)"
        Remove-Item -LiteralPath $stateFile -Force -ErrorAction SilentlyContinue
        & ipconfig /flushdns 2>$null | Out-Null
        Write-CtLog "unsinkholed domain $Domain"
        exit 0
    }

    # ADD path
    if (-not (Test-Path -LiteralPath $Vault)) {
        New-Item -ItemType Directory -Path $Vault -Force -ErrorAction SilentlyContinue | Out-Null
    }
    $resolved = @(Resolve-Ips $Domain)
    $public = @()
    foreach ($ip in $resolved) {
        if (Test-PublicIPv4 $ip) { $public += $ip } else { Write-CtLog "skip non-public resolved IP $ip ($Domain)" }
    }
    if ($public.Count -gt 0) {
        $ipList = ($public -join ',')
        & netsh advfirewall firewall delete rule name="$ruleIn" 2>$null | Out-Null
        & netsh advfirewall firewall delete rule name="$ruleOut" 2>$null | Out-Null
        & netsh advfirewall firewall add rule name="$ruleIn" dir=in action=block remoteip="$ipList" 2>$null | Out-Null
        & netsh advfirewall firewall add rule name="$ruleOut" dir=out action=block remoteip="$ipList" 2>$null | Out-Null
        foreach ($ip in $public) { Write-CtLog "firewall BLOCK in/out for $ip ($Domain)" }
        Set-Content -LiteralPath $stateFile -Value ($public | Sort-Object -Unique) -ErrorAction SilentlyContinue
    } else {
        Write-CtLog "WARNING: no public IPs resolved for $Domain (hosts sinkhole still applied)"
    }
    $existing = @()
    if (Test-Path -LiteralPath $HostsFile) { $existing = @(Get-Content -LiteralPath $HostsFile -ErrorAction SilentlyContinue) }
    $already = $false
    foreach ($ln in $existing) {
        if ($ln -match ("(^|\s)" + [regex]::Escape($Domain) + "(\s|$)")) { $already = $true }
    }
    if ($already) {
        Write-CtLog "hosts already contains $Domain; hosts entry unchanged"
    } else {
        Add-Content -LiteralPath $HostsFile -Value "0.0.0.0 $Domain" -ErrorAction SilentlyContinue
        Write-CtLog "added hosts sinkhole: 0.0.0.0 $Domain"
    }
    & ipconfig /flushdns 2>$null | Out-Null
    $ipSummary = ' none'
    if ($public.Count -gt 0) { $ipSummary = ' ' + ($public -join ' ') }
    Write-CtLog "sinkholed domain $Domain (ips:$ipSummary)"
    exit 0
} catch {
    Write-CtLog "ERROR: unhandled: $($_.Exception.Message)"
    exit 0
}
