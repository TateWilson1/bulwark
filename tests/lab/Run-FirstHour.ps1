<#
  Lab only, runs IN the AD guest on a fresh competition-start DC (Initialize-CompetitionStart.ps1) with Bulwark copied to
  C:\Bulwark. Runs the dashboard's first-hour steps in order through the SAME server actions the dashboard buttons call
  (Invoke-BwAction), and logs every step's outcome plus the DC's own scoring checks after it to C:\BulwarkSoak\firsthour.jsonl.
    -Part A : 1 start clock, 2 check everything, 3 fix scoring, 4 back up DNS, 5 lock the doors, 6 create team admin
    -Part B : 7 Administrator password, 8 remove extra admins, 9 safe fixes, 10 everyone's passwords (CSV for PCR)
    -Part C : 11 snapshot, then a Red Team foothold: what the dashboard shows, then Evict
  Part A runs as the lab's Administrator; B and C as the team admin A created (A changes nothing that logs us out; B does).
  Secrets go to files under C:\BulwarkSoak for the laptop to collect, never to the log.
#>
param([Parameter(Mandatory)][ValidateSet('A', 'B', 'C')][string]$Part, [string]$AdminName = 'blue.jordan')
$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'
$dir = 'C:\BulwarkSoak'; $log = Join-Path $dir 'firsthour.jsonl'
Import-Module C:\Bulwark\engine\Bulwark.psd1 -Force -DisableNameChecking
function Act([string]$A, $O = @{}) { Invoke-BwAction -Action $A -ArgsJson ($O | ConvertTo-Json -Depth 8 -Compress) }
function Probes { $p = Act 'probe'; "$($p.passed)/$($p.total)" + $(if (!$p.ok) { ' FAILING: ' + (@($p.probes | Where-Object { -not $_.ok } | ForEach-Object { "$($_.name) ($($_.detail))" }) -join '; ') }) }
function Step([string]$Name, [scriptblock]$Body) {
    $t0 = Get-Date; $ok = $true
    try { $r = & $Body } catch { $ok = $false; $r = "ERROR: $($_.Exception.Message)" }
    $pr = try { Probes } catch { "probe error: $($_.Exception.Message)" }
    $line = [ordered]@{ step = $Name; startUtc = $t0.ToUniversalTime().ToString('HH:mm:ss'); seconds = [int]((Get-Date) - $t0).TotalSeconds; ok = $ok; result = $r; scoringChecksAfter = $pr }
    Add-Content $log ($line | ConvertTo-Json -Compress -Depth 6)
    Write-Output ("[{0}] {1} ({2}s) ok={3} checks={4}`n    {5}" -f $line.startUtc, $Name, $line.seconds, $ok, $pr, (($r | Out-String).Trim() -replace "`r?`n", "`n    "))
}
function Results { $s = Act 'state'; $res = @{}; foreach ($r in @($s.latest.results)) { $res[$r.id] = $r }; @{ cat = @($s.catalog); res = $res } }
function FixAll([string[]]$Ids) { foreach ($id in $Ids) { $e = Act 'fix' @{ id = $id }; "$id -> $($e.outcome): $($e.message)" } }

if ($Part -eq 'A') {
    Remove-Item $log -ErrorAction SilentlyContinue
    Add-Content $log (@{ start = (Get-Date).ToUniversalTime().ToString('o'); before = (Probes) } | ConvertTo-Json -Compress)
    Step '1 Start the competition clock' { $x = Act 'session'; "session start $($x.start)" }
    Step '2 Check the whole server' { $x = Act 'scan'; $r = @($x.results); "$($r.Count) checks: $(@($r | Where-Object status -eq 'fail').Count) fail, $(@($r | Where-Object status -eq 'warn').Count) warn" }
    Step '3 Make sure you are scoring' {
        $s = Results; $ids = @($s.cat | Where-Object { $_.phase -eq 0 -and $_.canFix -and $s.res[$_.id].status -eq 'fail' } | ForEach-Object id)
        if (!$ids.Count) { 'nothing to fix: every phase-0 check passes' } else { FixAll $ids }
    }
    Step '4 Back up DNS' { $x = Act 'dns' @{ op = 'backup' }; $y = Act 'scan' @{ ids = @('DNS-BACKUP') }; "backup: $($x.message)$($x.path) | check: $(@($y.results)[0].status)" }
    Step '5 Lock the doors' {
        $lock = 'BW-INTEGRITY', 'FW-SERVICES', 'FW-TAMPER-PERSISTENCE', 'SCORE-FIREWALL-EXPOSURE', 'FW-PROFILES', 'GPO-BULWARK-DC', 'AV-ASR-RULES', 'LOG-SYSMON', 'EDR-SENTINEL'
        $s = Results; FixAll @($lock | Where-Object { $s.res[$_] -and $s.res[$_].status -ne 'pass' -and !($s.res[$_].status -eq 'warn' -and $_ -eq 'FW-TAMPER-PERSISTENCE') })
    }
    Step "6 Make your own admin ($AdminName)" {
        $x = Act 'admins' @{ op = 'create'; name = $AdminName }
        Set-Content (Join-Path $dir 'teamadmin.txt') "$($x.user),$($x.password)"
        "created $($x.user); password file $($x.file); in admin lock: $($x.locked) $($x.lockError)"
    }
}
if ($Part -eq 'B') {
    Step '7 Change the Administrator password' {
        $x = Act 'rotate' @{ users = @('Administrator'); acknowledge = @('Administrator'); length = 16 }
        $line = @("$($x.csv)" -split "`r?`n" | Where-Object { $_ -match '^Administrator,' })[0]
        if ($line) { Set-Content (Join-Path $dir 'adminpw.txt') $line; "changed ($($x.outcome))" } else { "NOT changed: $(@($x.failed) + @($x.excluded) -join '; ')" }
    }
    Step '8 Take admin rights from everyone else' {
        $x = Act 'admins'; $groups = @{}; $removed = @()
        foreach ($g in @($x.groups)) { $keep = @(); foreach ($m in @($g.members)) { if ($m.keep) { $keep += $m.name } else { $removed += "$($g.group): $($m.name)" } }; foreach ($k in @($g.keep)) { if ($keep -notcontains $k) { $keep += $k } }; $groups[$g.group] = $keep }
        $r = Act 'admins' @{ op = 'lock'; groups = $groups }
        $v = Act 'scan' @{ ids = @('ID-ADMIN-LOCK', 'ID-PRIV-GROUPS', 'SCORE-SCORER-ACCESS') }
        "removed: $($removed -join ', ') | dropped: $(@($r.dropped) -join ', ') | drift: $(@($r.drift) -join ', ') | checks: $(@($v.results | ForEach-Object { "$($_.id)=$($_.status)" }) -join ' ')"
    }
    Step '9 Fix everything that is safe to fix' {
        $s = Results
        $ids = @($s.cat | Where-Object { $r = $s.res[$_.id]; $r -and $r.status -eq 'fail' -and $_.canFix -and $_.scoring -in 'none', 'low' -and !$_.irreversible -and !$_.review } | Sort-Object { - [int]$s.res[$_.id].priority } | ForEach-Object id)
        "$($ids.Count) safe fixes"; FixAll $ids
    }
    Step "10 Change everyone's passwords" {
        $list = @(Act 'rotate-preview'); $users = @($list | Where-Object default | ForEach-Object user)
        $x = Act 'rotate' @{ users = $users; length = 16 }
        Set-Content (Join-Path $dir 'pcr.csv') $x.csv
        $skipped = @($list | Where-Object { !$_.default } | ForEach-Object { "$($_.user) [$($_.kind)]" })
        "changed $($x.count) of $($users.Count) ($($x.outcome)); not in the default set: $($skipped -join ', ') | failed: $(@($x.failed) -join '; ')"
    }
}
if ($Part -eq 'C') {
    Step '11 Take a snapshot of the clean server' { $x = Act 'baseline' @{ name = 'Clean after lockdown' }; "baseline $($x.name)" }
    Step 'Red Team plants a foothold' { & (Join-Path $dir 'Evict-PlantRedTeam.ps1') | Out-String }
    Start-Sleep -Seconds 75
    Step 'What the dashboard shows (Signs of the Red Team)' {
        $v = Act 'live'
        $al = @(Get-BwAlerts | Where-Object { [datetime]$_.time -gt (Get-Date).AddMinutes(-10) -and $_.severity -in 'high', 'critical' -and "$($_.response)" -notmatch '^(Expected|Made by Bulwark)' })
        @($v.signs | ForEach-Object { "SIGN $($_.what) | $(@($_.why) -join '; ')" }) + @($al | ForEach-Object { "ALERT $($_.rule): $($_.title)$(if ($_.response) { ' -> ' + $_.response })" }) + "known: scoring checks now $($v.known.scorerChecks); team $(@($v.known.team) -join ',')"
    }
    Step 'Kick out the Red Team (Evict)' {
        $p = Act 'evict' @{ op = 'plan' }
        $r = Act 'evict' @{ op = 'run'; steps = @('processes', 'sessions', 'persistence', 'disable'); pids = @($p.processes | ForEach-Object pid); sessions = @($p.sessions | Where-Object { $_.close -and $_.kind -ne 'Interactive/RDP' }); checks = @($p.persistence | ForEach-Object id); disable = @('rt.evil') }
        "outcome $($r.outcome); probes $($r.preProbes) -> $($r.postProbes); " + (@($r.status.Keys | ForEach-Object { "$_=$($r.status[$_])" }) -join ' ') + " | " + (@($r.steps.Values | ForEach-Object { $_ }) -join ' | ')
    }
    Step 'Anything left?' { $v = Act 'live'; "signs left: $(@($v.signs).Count); rt.evil enabled: $((Get-ADUser rt.evil -ErrorAction SilentlyContinue).Enabled); planted task: $((Get-ScheduledTask OneDriveSyncHelper -ErrorAction SilentlyContinue).State)" }
}
