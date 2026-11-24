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
  Use -WhatIf to only report.
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$KeepRemoteManagement, [switch]$NoGpo, [switch]$NoSentinel)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'engine\Bulwark.psd1') -Force -DisableNameChecking
$steps = @('FW-SERVICES', 'FW-TAMPER-PERSISTENCE', 'SCORE-FIREWALL-EXPOSURE', 'FW-PROFILES', 'FW-BROAD-ALLOW', 'FW-LOGGING')
if (!$KeepRemoteManagement) { $steps += 'FW-LATERAL-RULES' }
if (!$NoGpo) { $steps += 'GPO-BULWARK-DC' }
if (!$NoSentinel) { $steps += 'EDR-SENTINEL' }
$before = Invoke-BwProbes
Write-Host "Scoring probes before: $($before.passed)/$($before.total)" -ForegroundColor Cyan
foreach ($id in $steps) {
    $r = (Invoke-BwScan -Ids $id).results[0]
    if ($r.status -eq 'pass') { Write-Host ("  OK    {0,-26} {1}" -f $id, $r.summary) -ForegroundColor Green; continue }
    if ($r.status -in 'warn', 'info' -and $id -ne 'FW-LATERAL-RULES') { Write-Host ("  NOTE  {0,-26} {1}" -f $id, $r.summary) -ForegroundColor DarkYellow; continue }
    if (!$PSCmdlet.ShouldProcess($id, 'Apply fix')) { Write-Host ("  TODO  {0,-26} {1}" -f $id, $r.summary) -ForegroundColor Yellow; continue }
    $f = Invoke-BwFix -Id $id
    $color = switch -Regex ($f.outcome) { '^verified$' { 'Green' } '^roll|^error|^regression' { 'Red' } default { 'Yellow' } }
    Write-Host ("  {0,-5} {1,-26} {2}  (probes {3} -> {4})" -f $f.outcome.ToUpper().Substring(0, [Math]::Min(5, $f.outcome.Length)), $id, $f.message, $f.preProbes, $f.postProbes) -ForegroundColor $color
}
$after = Invoke-BwProbes
Write-Host "Scoring probes after:  $($after.passed)/$($after.total)" -ForegroundColor Cyan
$after.probes | Where-Object { -not $_.ok } | ForEach-Object { Write-Host "  FAIL $($_.name): $($_.detail)" -ForegroundColor Red }
