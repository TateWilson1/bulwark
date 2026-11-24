<#
.SYNOPSIS
  One-shot, scoring-safe firewall hardening for the domain controller.
.DESCRIPTION
  Runs these Bulwark fixes in order, each behind the scoring guard (probes before/after, automatic rollback):
    1. FW-SERVICES             restore MpsSvc/BFE
    2. FW-TAMPER-PERSISTENCE   neutralise tasks/services/Run keys/WMI/policy values that keep turning the firewall off
    3. SCORE-FIREWALL-EXPOSURE allow-from-any rules for every scored port and ICMP (no knife-edge)
    4. FW-PROFILES             all profiles on, default inbound block, outbound allow
    5. FW-BROAD-ALLOW          disable wide-open allow rules
    6. FW-LOGGING              log dropped packets
    7. FW-LATERAL-RULES        close remote-management rule groups (skip with -KeepRemoteManagement)
    8. GPO-BULWARK-DC          enforce it all by GPO so local "firewall off" no longer sticks (skip with -NoGpo)
    9. EDR-SENTINEL            watchdog that re-enables the firewall within a minute (skip with -NoSentinel)
  Steps 4-8 depend on steps 1-3 (the firewall service running and the scored allow rules in place). If a prerequisite fails,
  is rolled back or regresses scoring, every step that depends on it is SKIPPED: enforcing a default-block policy by GPO
  without verified allow rules could block scoring. EDR-SENTINEL does not depend on them and still runs.
  Refuses to run unless this is a writable DC matching the profile (or accepted for it). Use -WhatIf to only report.
  Exit code: 0 all completed, 1 something failed or was skipped.
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$KeepRemoteManagement, [switch]$NoGpo, [switch]$NoSentinel)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'engine\Bulwark.psd1') -Force -DisableNameChecking
$ctx = Get-BwContext
$t = $ctx.Target
Write-Host "Target: $($t.host) / $($t.domain)  profile '$($t.profile)' (expects $($t.profileHost) / $($t.profileDomain))" -ForegroundColor Cyan
if (!$WhatIfPreference) { Assert-BwTarget $ctx 'harden the firewall' }

# id -> prerequisites that must have completed (verified/mitigated/already OK) for it to run.
$prereq = @{
    'FW-SERVICES' = @(); 'FW-TAMPER-PERSISTENCE' = @('FW-SERVICES'); 'SCORE-FIREWALL-EXPOSURE' = @('FW-SERVICES')
    'FW-PROFILES' = @('FW-SERVICES', 'SCORE-FIREWALL-EXPOSURE'); 'FW-BROAD-ALLOW' = @('SCORE-FIREWALL-EXPOSURE'); 'FW-LOGGING' = @('FW-SERVICES')
    'FW-LATERAL-RULES' = @('SCORE-FIREWALL-EXPOSURE'); 'GPO-BULWARK-DC' = @('FW-SERVICES', 'FW-TAMPER-PERSISTENCE', 'SCORE-FIREWALL-EXPOSURE', 'FW-PROFILES'); 'EDR-SENTINEL' = @()
}
$steps = @('FW-SERVICES', 'FW-TAMPER-PERSISTENCE', 'SCORE-FIREWALL-EXPOSURE', 'FW-PROFILES', 'FW-BROAD-ALLOW', 'FW-LOGGING')
if (!$KeepRemoteManagement) { $steps += 'FW-LATERAL-RULES' }
if (!$NoGpo) { $steps += 'GPO-BULWARK-DC' }
if (!$NoSentinel) { $steps += 'EDR-SENTINEL' }
$before = Invoke-BwProbes $ctx
Write-Host "Scoring probes before (local): $($before.passed)/$($before.total)" -ForegroundColor Cyan
$result = [ordered]@{}   # id -> completed | failed | skipped | note | todo
foreach ($id in $steps) {
    $blocked = @($prereq[$id] | Where-Object { $result.Contains($_) -and $result[$_] -notin 'completed', 'note' })
    if ($blocked.Count) { $result[$id] = 'skipped'; Write-Host ("  SKIP  {0,-26} prerequisite did not complete: {1}" -f $id, ($blocked -join ', ')) -ForegroundColor Red; continue }
    try { $r = (Invoke-BwScan -Ids $id).results[0] } catch { $result[$id] = 'failed'; Write-Host ("  FAIL  {0,-26} check error: {1}" -f $id, $_.Exception.Message) -ForegroundColor Red; continue }
    if ($r.status -eq 'pass') { $result[$id] = 'completed'; Write-Host ("  OK    {0,-26} {1}" -f $id, $r.summary) -ForegroundColor Green; continue }
    if ($r.status -in 'warn', 'info' -and $id -ne 'FW-LATERAL-RULES') { $result[$id] = 'note'; Write-Host ("  NOTE  {0,-26} {1}" -f $id, $r.summary) -ForegroundColor DarkYellow; continue }
    if ($r.status -eq 'error') { $result[$id] = 'failed'; Write-Host ("  FAIL  {0,-26} {1}" -f $id, $r.summary) -ForegroundColor Red; continue }
    if (!$PSCmdlet.ShouldProcess($id, 'Apply fix')) { $result[$id] = 'todo'; Write-Host ("  TODO  {0,-26} {1}" -f $id, $r.summary) -ForegroundColor Yellow; continue }
    try { $f = Invoke-BwFix -Id $id } catch { $result[$id] = 'failed'; Write-Host ("  FAIL  {0,-26} {1}" -f $id, $_.Exception.Message) -ForegroundColor Red; continue }
    $result[$id] = if ($f.outcome -in 'verified', 'mitigated', 'noop') { 'completed' } else { 'failed' }   # rolled back counts as failed: the change is not in place
    $label = switch ($f.outcome) { 'rolled-back' { 'ROLLED BACK (recovered)' } 'rolled-back-still-broken' { 'ROLLED BACK, STILL BROKEN' } 'rollback-failed' { 'ROLLBACK FAILED' } default { $f.outcome.ToUpper() } }
    $color = if ($result[$id] -eq 'completed') { 'Green' } else { 'Red' }
    Write-Host ("  {0} {1}: {2}  (probes {3} -> {4}, journal {5})" -f $label, $id, $f.message, $f.preProbes, $f.postProbes, $f.journalId) -ForegroundColor $color
}
$after = Invoke-BwProbes
Write-Host ''
Write-Host 'Actions:' -ForegroundColor Cyan
foreach ($k in 'completed', 'note', 'todo', 'failed', 'skipped') { $ids = @($result.Keys | Where-Object { $result[$_] -eq $k }); if ($ids.Count) { Write-Host ("  {0,-9} {1}" -f $k, ($ids -join ', ')) -ForegroundColor $(if ($k -in 'failed', 'skipped') { 'Red' } elseif ($k -eq 'completed') { 'Green' } else { 'Yellow' }) } }
# Scoring is reported on its own, whatever happened to the actions.
Write-Host "Scoring probes (local) before: $($before.passed)/$($before.total)   after: $($after.passed)/$($after.total)" -ForegroundColor Cyan
$after.probes | Where-Object { -not $_.ok } | ForEach-Object { Write-Host "  $($_.state.ToUpper()) $($_.name): $($_.detail)" -ForegroundColor Red }
Write-Host 'These are local checks. Confirm on the Quotient scoreboard that the next round is green.' -ForegroundColor DarkGray
if (@($result.Values | Where-Object { $_ -in 'failed', 'skipped' }).Count) { exit 1 }
