<#
.SYNOPSIS
  Checks the domain controller's scored services from ANOTHER team machine (a teammate's workstation), the way the scorer
  sees them from outside. Standalone: Windows PowerShell 5.1, nothing installed, nothing changed on either machine.
.DESCRIPTION
  Bulwark's own probes run ON the DC with your credentials, so they cannot see a network path problem (a router or firewall
  rule in front of the DC, NAT, a block rule that only applies to remote traffic). This script runs the scorer's three AD
  checks from a peer: ICMP echo, DNS (UDP and TCP) with the expected answer, and WinRM (TCP 5985 open, WS-Man identify, and an
  authenticated command when you pass -Credential, e.g. one account from the scorer's list).
  Writes peer-check-<time>.json next to the script, prints a table, exit code 0 = all passed, 1 = something failed.
.EXAMPLE
  .\Test-BulwarkFromPeer.ps1 -Target 172.20.240.100 -DnsName ccdc-ad.ad.ccdc.test -ExpectedAnswer 172.20.240.100
.EXAMPLE
  .\Test-BulwarkFromPeer.ps1 -Target 172.25.21.100 -DnsName ccdc-ad.ad.ccdc.test -ExpectedAnswer 172.20.240.100 -Credential (Get-Credential CCDC\kiosk1) -Repeat 10
  # every 60 s for 10 rounds, like the scorer
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Target,
    [string]$DnsName,
    [string[]]$ExpectedAnswer,
    [int]$WinRMPort = 5985,
    [pscredential]$Credential,
    [int]$Repeat = 1,
    [int]$IntervalSeconds = 60,
    [string]$OutDir = $PSScriptRoot
)
$ErrorActionPreference = 'Continue'

function Test-Tcp([string]$HostName, [int]$Port, [int]$TimeoutMs = 3000) {
    $c = New-Object Net.Sockets.TcpClient
    try { $ok = $c.ConnectAsync($HostName, $Port).Wait($TimeoutMs) -and $c.Connected; $ok } catch { $false } finally { $c.Close() }
}

function Invoke-PeerRound {
    $res = New-Object System.Collections.ArrayList
    $add = { param($check, [bool]$ok, $detail, [int]$ms) [void]$res.Add([pscustomobject]@{ check = $check; ok = $ok; ms = $ms; detail = "$detail" }) }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ping = try { Test-Connection -ComputerName $Target -Count 2 -Quiet -ErrorAction Stop } catch { $false }
    & $add 'ICMP echo' $ping $(if ($ping) { 'reply' } else { 'no reply' }) $sw.ElapsedMilliseconds
    if ($DnsName) {
        foreach ($mode in 'UDP', 'TCP') {
            $sw.Restart()
            try {
                $q = @{ Name = $DnsName; Server = $Target; DnsOnly = $true; NoHostsFile = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
                if ($mode -eq 'TCP') { $q.TcpOnly = $true }
                $ans = @(Resolve-DnsName @q | Where-Object { $_.IPAddress } | ForEach-Object IPAddress)
                $ok = $ans.Count -gt 0 -and (!$ExpectedAnswer -or ((@($ans | Sort-Object) -join ',') -eq (@($ExpectedAnswer | Sort-Object) -join ',')))
                & $add "DNS $mode $DnsName" $ok "answer: $($ans -join ', ')$(if ($ExpectedAnswer -and !$ok) { " (expected $($ExpectedAnswer -join ', '))" })" $sw.ElapsedMilliseconds
            } catch { & $add "DNS $mode $DnsName" $false $_.Exception.Message $sw.ElapsedMilliseconds }
        }
    }
    $sw.Restart(); $open = Test-Tcp $Target $WinRMPort
    & $add "TCP $WinRMPort open" $open $(if ($open) { 'connected' } else { 'no connection (filtered, closed or routed away)' }) $sw.ElapsedMilliseconds
    if ($open) {
        $sw.Restart()
        try { $null = Test-WSMan -ComputerName $Target -Port $WinRMPort -ErrorAction Stop; & $add 'WinRM identify' $true 'WS-Management answered' $sw.ElapsedMilliseconds }
        catch { & $add 'WinRM identify' $false $_.Exception.Message $sw.ElapsedMilliseconds }
        if ($Credential) {
            $sw.Restart()
            try {
                $opt = New-PSSessionOption -OpenTimeout 8000 -OperationTimeout 10000 -NoMachineProfile -SkipCACheck -SkipCNCheck
                # Negotiate falls back to NTLM, like Quotient. A peer outside the domain needs the DC in TrustedHosts for NTLM.
                $out = Invoke-Command -ComputerName $Target -Port $WinRMPort -Credential $Credential -Authentication Negotiate -SessionOption $opt -ScriptBlock { "$env:COMPUTERNAME|$(whoami)" } -ErrorAction Stop
                & $add "WinRM command as $($Credential.UserName)" $true "ran on $out" $sw.ElapsedMilliseconds
            } catch {
                $msg = $_.Exception.Message -replace '\s+', ' '
                # Windows' own client refuses explicit credentials to a bare IP unless it is in TrustedHosts (0x8009030e /
                # TrustedHosts). That is a limit of THIS client, not of the DC (the scorer's NTLM client has no such rule):
                # retry by DNS name, which uses Kerberos, and say which way worked.
                if ($DnsName -and $Target -match '^[\d.]+$' -and $msg -match '8009030e|TrustedHosts') {
                    try {
                        $out = Invoke-Command -ComputerName $DnsName -Port $WinRMPort -Credential $Credential -Authentication Negotiate -SessionOption $opt -ScriptBlock { "$env:COMPUTERNAME|$(whoami)" } -ErrorAction Stop
                        & $add "WinRM command as $($Credential.UserName)" $true "ran on $out (by name $DnsName; by IP this Windows client needs $Target in TrustedHosts for NTLM)" $sw.ElapsedMilliseconds
                    } catch { & $add "WinRM command as $($Credential.UserName)" $false "by IP: $msg | by name: $($_.Exception.Message -replace '\s+', ' ')" $sw.ElapsedMilliseconds }
                } else { & $add "WinRM command as $($Credential.UserName)" $false $msg $sw.ElapsedMilliseconds }
            }
        }
    }
    [ordered]@{ time = (Get-Date).ToString('o'); from = $env:COMPUTERNAME; target = $Target; ok = -not ($res | Where-Object { -not $_.ok }); checks = @($res) }
}

$all = @()
for ($i = 1; $i -le [Math]::Max(1, $Repeat); $i++) {
    $r = Invoke-PeerRound
    $all += $r
    Write-Host ("Round {0} at {1}: {2}" -f $i, (Get-Date).ToString('HH:mm:ss'), $(if ($r.ok) { 'ALL UP' } else { 'PROBLEM' })) -ForegroundColor $(if ($r.ok) { 'Green' } else { 'Red' })
    $r.checks | ForEach-Object { Write-Host ("  {0,-5} {1,-38} {2,6} ms  {3}" -f $(if ($_.ok) { 'OK' } else { 'FAIL' }), $_.check, $_.ms, $_.detail) -ForegroundColor $(if ($_.ok) { 'Gray' } else { 'Red' }) }
    if ($i -lt $Repeat) { Start-Sleep -Seconds $IntervalSeconds }
}
$file = Join-Path $OutDir ("peer-check-{0}.json" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
try { [IO.File]::WriteAllText($file, (@($all) | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false))); Write-Host "Saved $file" } catch {}
if (@($all | Where-Object { -not $_.ok }).Count) { exit 1 } else { exit 0 }
