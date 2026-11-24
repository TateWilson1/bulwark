<#
  Lab only, runs IN the AD guest as the lab domain admin. Exercises Bulwark the way the team would on competition day while
  Watch-QuotientRounds.ps1 (on the laptop) records every scoring round. Every step is logged with a UTC timestamp to
  C:\BulwarkSoak\soak.log so each scored round can be matched to what was happening on the DC.
  Uses the real install path (C:\Bulwark) and data folder (C:\ProgramData\Bulwark), like the runbook.
#>
param([string]$Zip = 'C:\Windows\Temp\bulwark-release.zip', [int]$Gap = 125, [ValidateSet('main', 'rotate', 'final')][string]$Phase = 'main')
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$dir = 'C:\BulwarkSoak'; New-Item -ItemType Directory $dir -Force | Out-Null
$log = Join-Path $dir 'soak.log'
function L([string]$s) { $l = "$((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))Z $s"; Add-Content $log $l }
function Step([string]$Name) { L "=== STEP $Name" }
function Pause-Rounds([int]$s = $Gap) { L "    (waiting $s s so scoring rounds settle)"; Start-Sleep -Seconds $s }
if ($Phase -eq 'main') { Remove-Item $log -ErrorAction SilentlyContinue }; Add-Content $log "Bulwark scoring soak ($Phase) on $env:COMPUTERNAME, guest UTC $((Get-Date).ToUniversalTime().ToString('o'))"
Import-Module ActiveDirectory, DnsServer -ErrorAction SilentlyContinue

if ($Phase -eq 'rotate') {
    Import-Module C:\Bulwark\engine\Bulwark.psd1 -Force -DisableNameChecking
    Step 'ROTATE: new passwords for every account the account policy selects by default (scoring/service/protected/you excluded)'
    $pol = @(Get-BwRotationCandidates)
    $sel = @($pol | Where-Object default | ForEach-Object user)
    L "    default selection ($($sel.Count)): $($sel -join ', ')"
    L "    excluded: $(@($pol | Where-Object { !$_.default } | ForEach-Object { "$($_.user)[$($_.kind)]" }) -join ', ')"
    $r = Invoke-BwPasswordRotation -Users $sel
    Copy-Item $r.file (Join-Path $dir 'pcr.csv') -Force
    L "    rotated $($r.count); outcome $($r.outcome); CSV copied for PCR; rotation finished at $((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))Z"
    return
}
if ($Phase -eq 'final') {
    Import-Module C:\Bulwark\engine\Bulwark.psd1 -Force -DisableNameChecking
    Step 'final scan, probes, scorer discovery, recovery status'
    $s = Invoke-BwScan; $p = Invoke-BwProbes
    L "    fail $($s.summary.fail) warn $($s.summary.warn) pass $($s.summary.pass); local probes $($p.passed)/$($p.total); failing: $(@($p.probes | Where-Object { -not $_.ok } | ForEach-Object name) -join '; ')"
    $sr = Get-BwScorerReport
    L "    scorer address(es) learned: $(@($sr.scorerIps) -join ', '); accounts seen over WinRM: $(@($sr.users | ForEach-Object { "$($_.user)(x$($_.count) from $(@($_.ips) -join '/'); candidate=$($_.candidate))" }) -join ', ')"
    $r = Get-BwRecoveryStatus (Get-BwJournal)
    L "    recovery: ok=$($r.ok) attention=$(@($r.attention | ForEach-Object { "$($_.title)=$($_.outcome)" }) -join '; ')"
    L '=== DONE'
    return
}

Step 'install release to C:\Bulwark and verify before import'
Remove-Item C:\Bulwark -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive $Zip C:\Bulwark -Force
Get-ChildItem C:\Bulwark -Recurse | Unblock-File
$v = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Bulwark\tools\Test-BulwarkRelease.ps1 | Out-String
L "    $($v.Trim() -replace "`r?`n", ' | ')"
Import-Module C:\Bulwark\engine\Bulwark.psd1 -Force -DisableNameChecking
Initialize-BwDataRoot -Deep | Out-Null
Resolve-BwInflight
$t = (Get-BwContext).Target
L "    target $($t.host)/$($t.domain) canChange=$($t.canChange) problems=$(@($t.problems) -join ' ')"
$p = Invoke-BwProbes; L "    local probes $($p.passed)/$($p.total)"
Pause-Rounds 70

Step 'full scan'
$sw = [Diagnostics.Stopwatch]::StartNew(); $s = Invoke-BwScan; $sw.Stop()
L "    $([int]$sw.Elapsed.TotalSeconds) s: fail $($s.summary.fail) warn $($s.summary.warn) pass $($s.summary.pass) error $($s.summary.error)"
Pause-Rounds 70

Step 'Harden-Firewall.ps1 (all steps: services, tamper, scored rules, profiles default-block, broad allows, logging, lateral rules, DC GPO, Sentinel)'
$hf = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Bulwark\Harden-Firewall.ps1 *>&1 | Out-String
foreach ($line in ($hf -split "`r?`n" | Where-Object { $_.Trim() })) { L "    $line" }
Pause-Rounds

Step 'Fix all safe (every failing check with an automated fix, scoring risk none/low, not review-first, not irreversible)'
Import-Module C:\Bulwark\engine\Bulwark.psd1 -Force -DisableNameChecking
$cat = @{}; foreach ($c in Get-BwCatalog) { $cat[$c.id] = $c }
$s = Invoke-BwScan
$safe = @($s.results | Where-Object { $_.status -eq 'fail' -and $cat[$_.id].canFix -and $cat[$_.id].scoring -in 'none', 'low' -and !$cat[$_.id].irreversible -and !$cat[$_.id].review } | Sort-Object { - $_.priority })
L "    $($safe.Count) safe fix(es): $(@($safe | ForEach-Object id) -join ', ')"
foreach ($r in $safe) {
    try { $f = Invoke-BwFix -Id $r.id; L ("    {0,-28} {1,-26} probes {2} -> {3}  {4}" -f $r.id, $f.outcome, $f.preProbes, $f.postProbes, ("$($f.message)" -replace '\s+', ' ').Substring(0, [Math]::Min(150, "$($f.message)".Length))) }
    catch { L "    $($r.id) EXCEPTION $($_.Exception.Message)" }
}
Pause-Rounds

Step 'Evict red team with the default selections (processes, sessions, persistence; no passwords, no krbtgt, no DC machine reset)'
$plan = Get-BwEvictPlan
$a = [ordered]@{ op = 'run'; steps = @('processes', 'sessions', 'persistence'); pids = @($plan.processes | ForEach-Object pid)
    sessions = @($plan.sessions | Where-Object close); checks = @($plan.persistence | Where-Object { !$_.review } | ForEach-Object id); users = @(); disable = @() }
L "    plan: $(@($a.pids).Count) process(es), $(@($a.sessions).Count) session(s) to close (kept: $(@($plan.sessions | Where-Object skip | ForEach-Object { "$($_.user)=$($_.skip)" }) -join ', ')), checks: $($a.checks -join ', ')"
$e = Invoke-BwEvict ([pscustomobject]$a)
L "    outcome $($e.outcome); actions $(@($e.status.Keys | ForEach-Object { "$_=$($e.status[$_])" }) -join ', '); probes $($e.preProbes) -> $($e.postProbes)"
Pause-Rounds

Step 'restart WinRM service (a change that needs a restart)'
$t0 = Get-Date; Restart-Service WinRM -Force
for ($i = 0; $i -lt 60; $i++) { try { Test-WSMan -ErrorAction Stop | Out-Null; break } catch { Start-Sleep -Milliseconds 500 } }
L "    WinRM answering again after $([int]((Get-Date) - $t0).TotalSeconds) s"
Pause-Rounds

Step 'restart DNS service'
$t0 = Get-Date; Restart-Service DNS -Force
for ($i = 0; $i -lt 120; $i++) { try { Resolve-DnsName ccdc-ad.ad.ccdc.test -Server 127.0.0.1 -DnsOnly -QuickTimeout -ErrorAction Stop | Out-Null; break } catch { Start-Sleep -Milliseconds 500 } }
L "    DNS answering again after $([int]((Get-Date) - $t0).TotalSeconds) s"
Pause-Rounds

Step 'group policy refresh (gpupdate /force) with the Bulwark GPOs linked'
$t0 = Get-Date; & gpupdate.exe /target:computer /force /wait:120 | Out-Null; L "    gpupdate exit $LASTEXITCODE in $([int]((Get-Date) - $t0).TotalSeconds) s"
Pause-Rounds 70

Step 'ATTACK: stop the DNS service (Sentinel should restart it)'
$st = Get-BwSentinelStatus; L "    Sentinel installed=$($st.installed) state=$($st.state) healthy=$($st.healthy) collectionHealthy=$($st.collectionHealthy)"
$t0 = Get-Date; Stop-Service DNS -Force
for ($i = 0; $i -lt 300; $i++) { if ((Get-Service DNS).Status -eq 'Running') { break }; Start-Sleep -Seconds 1 }
L "    DNS back to Running after $([int]((Get-Date) - $t0).TotalSeconds) s ($(if ((Get-Service DNS).Status -eq 'Running') { 'restarted' } else { 'NOT restarted' }))"
Pause-Rounds

Step 'ATTACK: stop WinRM (Sentinel should restart it)'
$t0 = Get-Date; Stop-Service WinRM -Force
for ($i = 0; $i -lt 300; $i++) { if ((Get-Service WinRM).Status -eq 'Running') { break }; Start-Sleep -Seconds 1 }
L "    WinRM back to Running after $([int]((Get-Date) - $t0).TotalSeconds) s ($(if ((Get-Service WinRM).Status -eq 'Running') { 'restarted' } else { 'NOT restarted' }))"
if ((Get-Service WinRM).Status -ne 'Running') { Start-Service WinRM; L '    started WinRM by hand' }
Pause-Rounds

Step 'ATTACK: block rule for WinRM 5985 from any (then Bulwark SCORE-FIREWALL-EXPOSURE fix)'
New-NetFirewallRule -Name 'Soak-Attacker-Block' -DisplayName 'svchost update' -Direction Inbound -Action Block -Protocol TCP -LocalPort 5985 -Profile Any | Out-Null
$t0 = Get-Date; L '    block rule added'
Start-Sleep -Seconds 65
$st = Get-NetFirewallRule -Name 'Soak-Attacker-Block' -ErrorAction SilentlyContinue
L "    after 65 s the block rule is $(if ($st) { "still there (enabled=$($st.Enabled))" } else { 'gone (Sentinel removed it)' })"
if ($st -and "$($st.Enabled)" -eq 'True') { $f = Invoke-BwFix -Id 'SCORE-FIREWALL-EXPOSURE'; L "    SCORE-FIREWALL-EXPOSURE fix: $($f.outcome) $($f.message)" }
L "    WinRM path unblocked $([int]((Get-Date) - $t0).TotalSeconds) s after the attack"
Remove-NetFirewallRule -Name 'Soak-Attacker-Block' -ErrorAction SilentlyContinue
Pause-Rounds

Step 'ATTACK: turn every firewall profile off (Sentinel should turn it back on; scoring should not notice)'
Set-NetFirewallProfile -All -Enabled False
$t0 = Get-Date
for ($i = 0; $i -lt 180; $i++) { if (@(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' }).Count -eq 0) { break }; Start-Sleep -Seconds 1 }
L "    firewall back on after $([int]((Get-Date) - $t0).TotalSeconds) s ($(if (@(Get-NetFirewallProfile | Where-Object { "$($_.Enabled)" -ne 'True' }).Count) { 'NOT re-enabled' } else { 're-enabled' }))"
Set-NetFirewallProfile -All -Enabled True
Pause-Rounds

L '=== MAIN DONE'

