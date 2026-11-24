<#
.SYNOPSIS
  Headless Bulwark commands for the DC (no browser needed).
.EXAMPLE
  .\Invoke-Bulwark.ps1 scan            # full scan, prioritized table of open findings
  .\Invoke-Bulwark.ps1 probe           # scoring probes
  .\Invoke-Bulwark.ps1 fix PROTO-SPOOLER
  .\Invoke-Bulwark.ps1 verify ID-PRIV-GROUPS
  .\Invoke-Bulwark.ps1 undo <journalId>
  .\Invoke-Bulwark.ps1 baseline "After first pass"
  .\Invoke-Bulwark.ps1 drift           # newest baseline vs live system
  .\Invoke-Bulwark.ps1 journal
  .\Invoke-Bulwark.ps1 dropflag        # mark competition start
  .\Invoke-Bulwark.ps1 target          # show host, domain and profile, and whether changes are allowed here
  .\Invoke-Bulwark.ps1 accept-target   # accept this DC for the loaded profile when its host/domain differ
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory, Position = 0)][ValidateSet('scan', 'probe', 'fix', 'verify', 'undo', 'baseline', 'drift', 'journal', 'dropflag', 'list', 'target', 'accept-target')][string]$Command,
    [Parameter(Position = 1)][string]$Target
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'engine\Bulwark.psd1') -Force -DisableNameChecking
try { Resolve-BwInflight } catch {}
$tg = (Get-BwContext).Target
Write-Host "Target: $($tg.host) / $($tg.domain) | profile '$($tg.profile)' expects $($tg.profileHost) / $($tg.profileDomain) | changes $(if ($tg.canChange) { 'ALLOWED' } else { 'BLOCKED' })" -ForegroundColor $(if ($tg.canChange) { 'Cyan' } else { 'Yellow' })
foreach ($p in @($tg.problems)) { Write-Host "  $p" -ForegroundColor Yellow }
$cat = @{}; foreach ($c in Get-BwCatalog) { $cat[$c.id] = $c }
function Show-Results($Results) {
    $Results | Where-Object { $_.status -in 'fail', 'warn', 'error' } | Sort-Object { - $_.priority } | ForEach-Object {
        $p = if ($_.priority -ge 90) { 'P1' } elseif ($_.priority -ge 60) { 'P2' } elseif ($_.priority -ge 30) { 'P3' } else { 'P4' }
        [pscustomobject]@{ Pri = $p; Status = $_.status; Id = $_.id; Fix = $(if ($cat[$_.id].canFix) { 'auto' } else { 'guided' }); Risk = $cat[$_.id].scoring; Summary = $_.summary }
    } | Format-Table -AutoSize -Wrap
}
switch ($Command) {
    'scan' { $s = Invoke-BwScan; "Posture $($s.summary.posture)%  fail $($s.summary.fail)  warn $($s.summary.warn)  pass $($s.summary.pass)"; Show-Results $s.results }
    'probe' { $p = Invoke-BwProbes; "Scoring probes $($p.passed)/$($p.total)"; $p.probes | ForEach-Object { [pscustomobject]@{ OK = $_.ok; Service = $_.service; Probe = $_.name; Detail = $_.detail } } | Format-Table -AutoSize -Wrap }
    'fix' { $f = Invoke-BwFix -Id $Target; "$($f.outcome): $($f.message)"; "Probes $($f.preProbes) -> $($f.postProbes)   journal id $($f.journalId)" }
    'verify' { $r = (Invoke-BwScan -Ids $Target).results[0]; "$($r.id): $($r.status) - $($r.summary)"; $r.items }
    'undo' { $u = Invoke-BwUndo -JournalId $Target; "$($u.outcome)"; $u.log }
    'baseline' { $b = New-BwBaseline -Name $Target; "Saved baseline $($b.id) '$($b.name)'" }
    'drift' {
        $d = Get-BwDiff -To live; "$($d.changes) change(s) since '$($d.from.name)'"
        foreach ($k in $d.sections.Keys) { $s = $d.sections[$k]; foreach ($e in $s.added) { "+ [$k] $($e.k)" }; foreach ($e in $s.removed) { "- [$k] $($e.k)" }; foreach ($e in $s.changed) { "~ [$k] $($e.k): $($e.old) -> $($e.new)" } }
    }
    'journal' { Get-BwJournal | ForEach-Object { [pscustomobject]@{ Time = $_.time; Type = $_.type; Id = $_.journalId; Check = $_.checkId; Outcome = $_.outcome; Message = $_.message } } | Format-Table -AutoSize -Wrap }
    'target' { $tg }
    'accept-target' { $a = Set-BwTargetAccepted; "Accepted. Changes allowed: $($a.canChange)" }
    'dropflag' { $s = Set-BwSession; "Session start set to $($s.start)" }
    'list' { Get-BwCatalog | ForEach-Object { [pscustomobject]@{ Phase = $_.phase; Id = $_.id; Severity = $_.severity; Fix = $(if ($_.canFix) { 'auto' } else { 'guided' }); Risk = $_.scoring; Title = $_.title } } | Sort-Object Phase, Id | Format-Table -AutoSize }
}
