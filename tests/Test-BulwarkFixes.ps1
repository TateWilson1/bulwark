<#
  Lab-only test harness for the fix/review-safety branch. Run elevated on the lab DC (Windows PowerShell 5.1):
      powershell -ExecutionPolicy Bypass -File "\\vmware-host\Shared Folders\bulwark-test\Test-BulwarkFixes.ps1"
  Copies .\bulwark to C:\BulwarkTest, uses a separate data folder (C:\ProgramData\BulwarkTest), and writes results.txt
  next to this script. Everything it creates (registry key, firewall rules, DNS zone) is removed at the end.
#>
$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory, DnsServer -ErrorAction SilentlyContinue
$ProgressPreference = 'SilentlyContinue'
$src = Split-Path -Parent $MyInvocation.MyCommand.Path
$log = Join-Path $src 'results.txt'
$script:pass = 0; $script:fail = 0
function Log([string]$s) { $line = "$(Get-Date -Format HH:mm:ss) $s"; Add-Content -LiteralPath $log -Value $line; Write-Host $line }
function T([string]$Name, [scriptblock]$Body) {
    try {
        $r = & $Body
        if ($r -is [array] -and $r.Count -eq 1) { $r = $r[0] }
        if ($r -eq $true) { $script:pass++; Log "PASS $Name" } else { $script:fail++; Log "FAIL $Name :: $r" }
    } catch { $script:fail++; Log "FAIL $Name :: EXCEPTION $($_.Exception.Message) (line $($_.InvocationInfo.ScriptLineNumber))" }
}
Set-Content -LiteralPath $log -Value "Bulwark fix tests on $env:COMPUTERNAME at $(Get-Date -Format o) as $env:USERDOMAIN\$env:USERNAME"

$dst = 'C:\BulwarkTest'
Remove-Item $dst -Recurse -Force -ErrorAction SilentlyContinue
& robocopy.exe (Join-Path $src 'bulwark') $dst /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
Log "copied to $dst ($(@(Get-ChildItem $dst -Recurse -File).Count) files)"

# ---------------------------------------------------------------- 0. every script parses
$perr = @()
foreach ($f in Get-ChildItem $dst -Recurse -Include *.ps1, *.psm1, *.psd1) {
    $tok = $null; $e = $null
    [void][Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tok, [ref]$e)
    foreach ($x in @($e)) { $perr += "$($f.Name):$($x.Extent.StartLineNumber) $($x.Message)" }
}
T 'all scripts parse' { if ($perr.Count) { $perr -join ' | ' } else { $true } }
if ($perr.Count) { Log "SUMMARY pass=$script:pass fail=$script:fail (stopped: parse errors)"; Log 'DONE'; return }

# ---------------------------------------------------------------- 1. data folder is secured before use
$env:BULWARK_DATA = 'C:\ProgramData\BulwarkTest'
Remove-Item $env:BULWARK_DATA -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory "$env:BULWARK_DATA\exports" -Force | Out-Null
& icacls.exe $env:BULWARK_DATA /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null
& icacls.exe "$env:BULWARK_DATA\exports" /grant '*S-1-1-0:(OI)(CI)R' | Out-Null
Set-Content "$env:BULWARK_DATA\exports\old.txt" 'pre-existing'
Import-Module "$dst\engine\Bulwark.psd1" -Force -DisableNameChecking
$m = Get-Module Bulwark
T 'pre-existing open data folder is locked down on first use' { & $m { $null = Get-BwPath 'session.json'; $o = @(Get-BwDataRootExposure -Deep); if ($o.Count) { $o -join '; ' } else { $script:DataRootState -eq 'secure' } } }
T 'no Users/Everyone/Authenticated Users access left anywhere in data folder' {
    $items = @(Get-Item $env:BULWARK_DATA) + @(Get-ChildItem $env:BULWARK_DATA -Recurse -Force)
    $bad = @(foreach ($i in $items) { (Get-Acl $i.FullName).Access | Where-Object { "$($_.IdentityReference)" -match 'Users|Everyone' } | ForEach-Object { "$($i.Name): $($_.IdentityReference)" } })
    if ($bad.Count) { $bad -join '; ' } else { $true }
}

# ---------------------------------------------------------------- 2. scorer discovery
T 'review-first checks are flagged (kept out of Fix all safe)' {
    $cat = @(& $m { Get-BwCatalog })
    $miss = @('SCORE-SCORER-ACCESS', 'PERSIST-STAGED-TOOLS', 'PERSIST-SCHEDULED-TASKS', 'PROTO-LSA-PACKAGES' | Where-Object { $id = $_; -not (@($cat | Where-Object { $_.id -eq $id })[0].review) })
    if ($miss.Count) { "not flagged: $($miss -join ', ')" } else { $true }
}
T 'addressless logons are not scorer candidates; candidates are not trusted until confirmed' {
    & $m {
        $now = (Get-Date).ToString('o')
        Save-BwScorerDb @{ lastScan = $now; users = @{}; rejected = @(); confirmed = @(); ipSeen = @{ '203.0.113.50' = 10 } }
        $sip = @(Get-BwScorerIps (Get-BwContext) (Get-BwScorerDb))[0]
        Save-BwScorerDb @{ lastScan = $now; rejected = @(); confirmed = @(); ipSeen = @{ '203.0.113.50' = 10 }
            users = @{ 'evilwinrm' = @{ first = $now; last = $now; count = 3; ips = @{ 'unknown' = 3 } }; 'scoreuser' = @{ first = $now; last = $now; count = 5; ips = @{ "$sip" = 5 } } } }
        $ctx = Get-BwContext
        $c = @(Get-BwObservedScorers $ctx)
        $e = @()
        if ($c -contains 'evilwinrm') { $e += 'addressless-only account became a candidate' }
        if ($c -notcontains 'scoreuser') { $e += "account seen from scorer $sip is not a candidate" }
        if (@($ctx.Profile.scoringAccounts) -contains 'scoreuser') { $e += 'candidate trusted without confirmation' }
        if (@($ctx.ScorerCandidates) -notcontains 'scoreuser') { $e += 'ScorerCandidates missing it' }
        $db = Get-BwScorerDb; $db.confirmed = @('scoreuser'); Save-BwScorerDb $db
        if (@((Get-BwContext).Profile.scoringAccounts) -notcontains 'scoreuser') { $e += 'confirmed account not trusted' }
        Save-BwScorerDb @{ lastScan = $null; users = @{}; rejected = @(); confirmed = @(); ipSeen = @{} }
        if ($e.Count) { $e -join '; ' } else { $true }
    }
}

# ---------------------------------------------------------------- 3. target validation on the real DC
$tgt = & $m { (Get-BwContext).Target }
Log "  target: host=$($tgt.host) domain=$($tgt.domain) role=$($tgt.domainRole) ntds=$($tgt.ntds) writable=$($tgt.writable) profile expects $($tgt.profileHost)/$($tgt.profileDomain) match=$($tgt.match)"
T 'real DC is recognised by OS role (DomainRole 4/5, NTDS running, writable)' { if ($tgt.isDC -and $tgt.domainRole -in 4, 5 -and $tgt.ntds -eq 'Running' -and $tgt.writable -ne $false) { $true } else { "isDC=$($tgt.isDC) role=$($tgt.domainRole) ntds=$($tgt.ntds) writable=$($tgt.writable)" } }
if (!$tgt.match) {
    T 'profile mismatch blocks fixes until accepted' { $blocked = try { & $m { Invoke-BwFix -Id 'FW-LOGGING' } | Out-Null; $false } catch { $_.Exception.Message -match 'Refusing' }; if ($blocked) { $true } else { 'fix ran on a mismatched host' } }
    & $m { Set-BwTargetAccepted } | Out-Null
    Log '  (lab host differs from config\profile.json; accepted it for this test data folder only)'
}
T 'changes allowed on the matched/accepted DC' { if ((& $m { (Get-BwContext).Target }).canChange) { $true } else { 'canChange false' } }

# ---------------------------------------------------------------- 4. a fix that throws part-way is journaled and undoable
$key = 'HKLM:\SOFTWARE\BulwarkTest'
Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
& $m {
    Add-BwCheck @{ Id = 'TEST-PARTIAL'; Title = 'test partial'; Category = 'Test'; Severity = 'low'; Test = { param($c, $d) New-BwResult -Status fail -Summary 'test' }
        Fix = { param($c, $d, $r) Set-BwReg 'HKLM:\SOFTWARE\BulwarkTest' 'A' 1 | Out-Null; Set-BwReg 'HKLM:\SOFTWARE\BulwarkTest' 'B' 2 | Out-Null; throw 'boom after two changes' } }
}
$e3 = & $m { Invoke-BwFix -Id 'TEST-PARTIAL' -NoGuard }
T 'partial fix: outcome error with both changes journaled' { if ($e3.outcome -eq 'error' -and @($e3.undo).Count -eq 2) { $true } else { "outcome=$($e3.outcome) undo=$(@($e3.undo).Count) msg=$($e3.message)" } }
$u3 = & $m { param($j) Invoke-BwUndo $j } $e3.journalId
T 'partial fix: Undo reverts both changes and re-runs the probes' { $p = Get-ItemProperty $key -ErrorAction SilentlyContinue; if ($u3.outcome -eq 'undone' -and $null -eq $p.A -and $null -eq $p.B -and $u3.postProbes) { $true } else { "undo=$($u3.outcome) A=$($p.A) B=$($p.B) probes=$($u3.postProbes)" } }

# A real process killed in the middle of a fix (console closed / crash).
$killScript = Join-Path $env:TEMP 'bw-kill-test.ps1'
Set-Content $killScript @"
`$env:BULWARK_DATA = '$env:BULWARK_DATA'
Import-Module '$dst\engine\Bulwark.psd1' -DisableNameChecking
& (Get-Module Bulwark) {
    if (!(Get-BwContext).Target.match) { Set-BwTargetAccepted | Out-Null }
    Add-BwCheck @{ Id = 'TEST-KILL'; Title = 'test killed fix'; Category = 'Test'; Severity = 'low'; Test = { New-BwResult -Status fail -Summary 't' }
        Fix = { Set-BwReg 'HKLM:\SOFTWARE\BulwarkTest' 'K' 7 | Out-Null; Start-Sleep -Seconds 300 } }
    Invoke-BwFix -Id 'TEST-KILL' -NoGuard
}
"@
$kp = Start-Process powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $killScript -PassThru -WindowStyle Hidden
for ($i = 0; $i -lt 90 -and $null -eq (Get-ItemProperty $key -Name K -ErrorAction SilentlyContinue); $i++) { Start-Sleep -Seconds 1 }
Start-Sleep -Seconds 2
Stop-Process -Id $kp.Id -Force
& $m { Resolve-BwInflight }
$ki = @(& $m { Get-BwJournal }) | Where-Object { $_.checkId -eq 'TEST-KILL' } | Select-Object -Last 1
T 'killed mid-fix: next start journals it as interrupted with its undo record' { if ($ki.outcome -eq 'interrupted' -and @($ki.undo).Count -eq 1) { $true } else { "entry=$($ki.outcome) undo=$(@($ki.undo).Count) K=$((Get-ItemProperty $key -Name K -ErrorAction SilentlyContinue).K)" } }
if ($ki) { $uk = & $m { param($j) Invoke-BwUndo $j } $ki.journalId }
T 'killed mid-fix: Undo removes the change' { if ($uk.outcome -eq 'undone' -and $null -eq (Get-ItemProperty $key -Name K -ErrorAction SilentlyContinue)) { $true } else { "undo=$($uk.outcome)" } }
Remove-Item $killScript -ErrorAction SilentlyContinue

# ---------------------------------------------------------------- 5. rollback reporting (scoring probes simulated)
& $m {
    $script:FakeProbeCall = 0
    function script:Invoke-BwProbes($Ctx) {
        $script:FakeProbeCall++; $ok = ($script:FakeProbeCall -eq 1)
        [ordered]@{ time = (Get-Date).ToString('o'); ok = $ok; passed = [int]$ok; total = 1; probes = @([ordered]@{ id = 'fake'; service = 'test'; name = 'fake scored probe'; ok = $ok; state = 'x'; detail = 'simulated' }) }
    }
    Add-BwCheck @{ Id = 'TEST-ROLLFAIL'; Title = 'test rollback fail'; Category = 'Test'; Severity = 'low'; Test = { param($c, $d) New-BwResult -Status fail -Summary 'test' }
        Fix = { param($c, $d, $r) $a = Set-BwReg 'HKLM:\SOFTWARE\BulwarkTest' 'C' 1; @{ undo = @($a, [ordered]@{ kind = 'no-such-kind'; name = 'cannot be undone' }); message = 'changed' } } }
    Add-BwCheck @{ Id = 'TEST-ROLLSTILL'; Title = 'test rollback still broken'; Category = 'Test'; Severity = 'low'; Test = { param($c, $d) New-BwResult -Status fail -Summary 'test' }
        Fix = { param($c, $d, $r) $a = Set-BwReg 'HKLM:\SOFTWARE\BulwarkTest' 'D' 1; @{ undo = @($a); message = 'changed' } } }
}
$e4 = & $m { Invoke-BwFix -Id 'TEST-ROLLFAIL' }
T 'failed undo step => rollback-failed (not rolled-back), only failed step kept for retry' {
    $p = Get-ItemProperty $key -ErrorAction SilentlyContinue
    if ($e4.outcome -eq 'rollback-failed' -and !$e4.undone -and @($e4.undo).Count -eq 1 -and @($e4.undo)[0].kind -eq 'no-such-kind' -and $null -eq $p.C) { $true } else { "outcome=$($e4.outcome) undone=$($e4.undone) undo=$(@($e4.undo).Count) C=$($p.C) msg=$($e4.message)" }
}
$e4b = & $m { $script:FakeProbeCall = 0; Invoke-BwFix -Id 'TEST-ROLLSTILL' }
T 'rollback that does not restore probes => rolled-back-still-broken' { $p = Get-ItemProperty $key -ErrorAction SilentlyContinue; if ($e4b.outcome -eq 'rolled-back-still-broken' -and $null -eq $p.D) { $true } else { "outcome=$($e4b.outcome) D=$($p.D) msg=$($e4b.message)" } }
T 'recovery status lists the rollback-failed change' { $r = & $m { Get-BwRecoveryStatus (Get-BwJournal) }; if (!$r.ok -and @($r.attention | Where-Object outcome -eq 'rollback-failed').Count) { $true } else { "ok=$($r.ok)" } }
Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
Import-Module "$dst\engine\Bulwark.psd1" -Force -DisableNameChecking   # drop the simulated probes
$m = Get-Module Bulwark

# ---------------------------------------------------------------- 6. real scoring probes (local evidence) and expected ids
$sw = [Diagnostics.Stopwatch]::StartNew(); $pr = & $m { Invoke-BwProbes }; $sw.Stop()
Log "  probes: $($pr.passed)/$($pr.total) missing=$($pr.missing) unknown=$($pr.unknown) in $([int]$sw.Elapsed.TotalMilliseconds) ms; failing: $(@($pr.probes | Where-Object { -not $_.ok } | ForEach-Object { "$($_.id)[$($_.state)]: $($_.detail)" }) -join ' | ')"
Log "  firewall profile used: $(@($pr.probes | Where-Object id -like 'fw-*' | Select-Object -First 1).detail)"
T 'probes: every expected probe reported (none missing) and marked local' { if (!$pr.missing -and $pr.kind -eq 'local') { $true } else { "missing=$($pr.missing) kind=$($pr.kind)" } }

# ---------------------------------------------------------------- 7. weak-password check is passive
$fail0 = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625, 4771, 4776; StartTime = (Get-Date).AddSeconds(-1) } -ErrorAction SilentlyContinue).Count
$t0 = Get-Date
$v = & $m { Invoke-BwScan -Ids 'ID-WEAK-PASSWORDS' }
Start-Sleep -Seconds 3
$fails = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4625, 4771; StartTime = $t0 } -ErrorAction SilentlyContinue | Where-Object { $_.Properties.Count })
T 'Verify of ID-WEAK-PASSWORDS makes no failed logon' { $r = @($v.results)[0]; Log "  weak-password check: $($r.status) - $($r.summary)"; if (!$fails.Count) { $true } else { "$($fails.Count) failed-logon event(s) during the check" } }

# ---------------------------------------------------------------- 8. account policy on real AD
$sess = & $m { Get-BwSession }
foreach ($n in 'bwtest-svc', 'bwtest-plain') { try { Remove-ADUser -Identity $n -Confirm:$false -ErrorAction Stop } catch {} }
& $m { Set-BwSession 'test drop flag' } | Out-Null
Start-Sleep -Seconds 2
$pw0 = ConvertTo-SecureString ('Bw-' + [guid]::NewGuid().ToString('N') + '!Aa1') -AsPlainText -Force
New-ADUser -Name 'bwtest-svc' -SamAccountName 'bwtest-svc' -AccountPassword $pw0 -Enabled $true -ServicePrincipalNames 'HTTP/bwtest.invalid'
New-ADUser -Name 'bwtest-plain' -SamAccountName 'bwtest-plain' -AccountPassword $pw0 -Enabled $true
$pol = @(& $m { Get-BwAccountPolicy (Get-BwContext) })
$ps = $pol | Where-Object user -eq 'bwtest-svc'; $pp = $pol | Where-Object user -eq 'bwtest-plain'; $pk = $pol | Where-Object user -eq 'krbtgt'
$sc = $pol | Where-Object { $_.scored } | Select-Object -First 1
T 'policy: new SPN account is explicit-only (exclusion before "new"), new plain account default, krbtgt blocked, scoring explicit' {
    if ($ps.default -or !$ps.explicit -or !$ps.isNew) { "svc default=$($ps.default) explicit=$($ps.explicit) new=$($ps.isNew)" } elseif (!$pp.default) { 'plain not default' } elseif ($pk -and !$pk.blocked) { 'krbtgt selectable' } elseif ($sc -and $sc.default) { "scoring $($sc.user) default" } else { $true }
}
$set0 = (Get-ADUser 'bwtest-svc' -Properties pwdLastSet).pwdLastSet
$rot = & $m { Invoke-BwPasswordRotation -Users @('bwtest-svc', 'bwtest-plain') }
$set1 = (Get-ADUser 'bwtest-svc' -Properties pwdLastSet).pwdLastSet
T 'rotation: unacknowledged service account untouched, plain account reset, ledger on disk' { if ($set1 -ne $set0) { 'service account was reset' } elseif ($rot.count -ne 1 -or !(Test-Path $rot.ledger)) { "count=$($rot.count) ledger=$($rot.ledger)" } else { $true } }
$acl = @((Get-Acl (Split-Path $rot.ledger)).Access | Where-Object { "$($_.IdentityReference)" -match 'Users|Everyone' })
T 'secrets folder holding the ledger is admin-only' { if (!$acl.Count) { $true } else { ($acl | ForEach-Object IdentityReference) -join ',' } }
Remove-ADUser -Identity 'bwtest-svc' -Confirm:$false; Remove-ADUser -Identity 'bwtest-plain' -Confirm:$false

# ---------------------------------------------------------------- 9. existing GPO: values and link state recorded and restored
$gname = 'Bulwark - TEST existing'
Remove-GPO -Name $gname -ErrorAction SilentlyContinue
$g = New-GPO -Name $gname
Set-GPRegistryValue -Guid $g.Id -Key 'HKLM\SOFTWARE\Policies\BulwarkTest' -ValueName 'V' -Type DWord -Value 1 | Out-Null
$dn = (Get-ADDomain).DistinguishedName
New-GPLink -Guid $g.Id -Target $dn -LinkEnabled No -Order 1 | Out-Null
$gr = & $m {
    param($n)
    $script:BwGpoDefs['Domain'] = @{ Name = $n; Comment = 'test'; Target = 'Domain'; Firewall = $false; Audit = $false; Enforce = $false; Values = @(, @('HKLM\SOFTWARE\Policies\BulwarkTest', 'V', 'DWord', 2)) }
    $script:BwPendingUndo = New-Object System.Collections.ArrayList
    try { $u = @(Install-BwHardeningGpo (Get-BwContext) 'Domain') } finally { $script:BwPendingUndo = $null }
    $mid = (Get-GPRegistryValue -Name $n -Key 'HKLM\SOFTWARE\Policies\BulwarkTest' -ValueName 'V').Value
    $midLink = @((Get-GPInheritance -Target (Get-ADDomain).DistinguishedName).GpoLinks | Where-Object DisplayName -eq $n)[0].Enabled
    $log = Undo-BwRecords $u
    [ordered]@{ kinds = @($u | ForEach-Object kind); mid = $mid; midLink = "$midLink"; failed = @($script:BwUndoFailures).Count; log = ($log -join '; ') }
} $gname
$after = (Get-GPRegistryValue -Name $gname -Key 'HKLM\SOFTWARE\Policies\BulwarkTest' -ValueName 'V').Value
$afterLink = @((Get-GPInheritance -Target $dn).GpoLinks | Where-Object DisplayName -eq $gname)[0]
T 'existing GPO: change applied, then Undo restores the old value and the disabled link' {
    if ($gr.kinds -contains 'gpo-created') { 'treated as new' } elseif ($gr.mid -ne 2 -or $gr.midLink -ne 'True') { "change not applied: V=$($gr.mid) link=$($gr.midLink)" }
    elseif ($gr.failed -or $after -ne 1 -or "$($afterLink.Enabled)" -ne 'False') { "after undo V=$after link=$($afterLink.Enabled) failed=$($gr.failed) log=$($gr.log)" } else { $true }
}
Remove-GPLink -Guid $g.Id -Target $dn -ErrorAction SilentlyContinue | Out-Null; Remove-GPO -Guid $g.Id -ErrorAction SilentlyContinue
Import-Module "$dst\engine\Bulwark.psd1" -Force -DisableNameChecking; $m = Get-Module Bulwark

# ---------------------------------------------------------------- 10. firewall model and scored-rule repair
T 'address matching (CIDR, mask, range, single, mapped IPv6, keyword)' {
    & $m {
        $cases = @(@('10.1.2.3', '10.0.0.0/8', $true), @('10.1.2.3', '10.1.0.0/255.255.0.0', $true), @('10.2.2.3', '10.1.0.0/255.255.0.0', $false), @('10.0.0.7', '10.0.0.5-10.0.0.9', $true),
            @('10.0.0.10', '10.0.0.5-10.0.0.9', $false), @('::ffff:192.0.2.1', '192.0.2.1', $true), @('192.0.2.1', 'LocalSubnet', $true), @('192.0.2.1', '198.51.100.0/24', $false), @('192.0.2.1', '0.0.0.0/0', $true))
        $bad = @(foreach ($c in $cases) { if ((Test-BwAddrInRule $c[0] @($c[1])) -ne $c[2]) { "$($c[0]) in $($c[1]) expected $($c[2])" } })
        if ($bad.Count) { $bad -join '; ' } else { $true }
    }
}
Remove-NetFirewallRule -Name 'Bulwark-Test-Block', 'Bulwark-Test-Scored' -ErrorAction SilentlyContinue
New-NetFirewallRule -Name 'Bulwark-Test-Block' -DisplayName 'Bulwark TEST block' -Direction Inbound -Action Block -Protocol TCP -LocalPort 5985 -RemoteAddress '198.51.100.0/24' -Profile Any | Out-Null
$exp = & $m {
    $out = @{}
    foreach ($case in @(@('hit', @('198.51.100.7')), @('miss', @('192.0.2.1')), @('none', @()))) {
        $script:TestScorer = $case[1]
        function script:Get-BwScorerIps($Ctx, $Db) { @($script:TestScorer) }
        $ctx = Get-BwContext; $ctx.Cache.Remove('Firewall')
        $e = Get-BwExposure (Get-BwFirewallModel $ctx) 'TCP' 5985
        $out[$case[0]] = "$($e.state)|$(@($e.blockRules) -join ',')"
    }
    $out
}
Remove-NetFirewallRule -Name 'Bulwark-Test-Block' -ErrorAction SilentlyContinue
T 'block scoped to the scorer address => blocked' { if ($exp.hit -like 'blocked|*Bulwark-Test-Block*') { $true } else { $exp.hit } }
T 'block scoped elsewhere => not blocked' { if ($exp.miss -notlike 'blocked*' -and $exp.miss -notlike 'unknown*') { $true } else { $exp.miss } }
T 'scoped block with unknown scorer address => unknown, not open' { if ($exp.none -like 'unknown*') { $true } else { $exp.none } }
New-NetFirewallRule -Name 'Bulwark-Test-Scored' -DisplayName 'Bulwark TEST scored' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 59999 -RemoteAddress '10.9.9.9' -Profile Domain -Enabled False | Out-Null
$rec = & $m { Set-BwScoredRule -Name 'Bulwark-Test-Scored' -DisplayName 'Bulwark TEST scored' -Protocol TCP -Port 59999 }
$ul = & $m { param($r) Undo-BwRecords @($r) } $rec
$r2 = Get-NetFirewallRule -Name 'Bulwark-Test-Scored'; $a2 = $r2 | Get-NetFirewallAddressFilter
T 'scored-rule repair and its undo restore the previous rule definition' { if ("$($r2.Enabled)" -eq 'False' -and "$($r2.Profile)" -eq 'Domain' -and "$(@($a2.RemoteAddress) -join ',')" -eq '10.9.9.9') { $true } else { "enabled=$($r2.Enabled) profile=$($r2.Profile) remote=$($a2.RemoteAddress) log=$($ul -join ';')" } }
Remove-NetFirewallRule -Name 'Bulwark-Test-Scored' -ErrorAction SilentlyContinue
Import-Module "$dst\engine\Bulwark.psd1" -Force -DisableNameChecking; $m = Get-Module Bulwark

# ---------------------------------------------------------------- 11. DNS backup/restore with NS records and zone scope
$zone = 'bwtest-zone.lab'   # this DNS server rejects .invalid zone names (WIN32 123)
try {
    try { Remove-DnsServerZone -Name $zone -Force -ErrorAction Stop } catch {}   # DNS cmdlets throw "not found" even with SilentlyContinue
    Add-DnsServerPrimaryZone -Name $zone -ReplicationScope Domain -DynamicUpdate Secure
    Add-DnsServerResourceRecordA -ZoneName $zone -Name 'host1' -IPv4Address 192.0.2.10
    Add-DnsServerResourceRecord -ZoneName $zone -Name 'sub' -NS -NameServer 'ns1.bwtest-zone.lab.'
    $b = & $m { New-BwDnsBackup }
    Remove-DnsServerZone -Name $zone -Force; Start-Sleep -Seconds 2
    $rs = & $m { param($i) Restore-BwDnsRecords $i } $b.id; Start-Sleep -Seconds 2
    $z = Get-DnsServerZone -Name $zone -ErrorAction SilentlyContinue
    $ns = @(Get-DnsServerResourceRecord -ZoneName $zone -Name 'sub' -RRType NS -ErrorAction SilentlyContinue)
    $a = @(Get-DnsServerResourceRecord -ZoneName $zone -Name 'host1' -RRType A -ErrorAction SilentlyContinue)
    T 'deleted AD zone is recreated with its replication scope, NS and A records' { if ($z -and "$($z.ReplicationScope)" -eq 'Domain' -and $ns.Count -and $a.Count) { $true } else { "zone=$([bool]$z) scope=$($z.ReplicationScope) ns=$($ns.Count) a=$($a.Count)" } }
} catch { $script:fail++; Log "FAIL DNS restore :: EXCEPTION $($_.Exception.Message)" }
finally { try { Remove-DnsServerZone -Name $zone -Force -ErrorAction Stop } catch {} }

# ---------------------------------------------------------------- 12. Sentinel: bookmarks, backlog over one batch, collection health
& $m {
    $c = Get-BwSentinelConfig
    foreach ($k in @($c.Keys)) { if ($c[$k] -is [bool]) { $c[$k] = $false } elseif ($c[$k] -is [int]) { $c[$k] = 0 } }
    $script:TestCfg = $c
    function script:Get-BwSentinelConfig { $script:TestCfg }
}
$p0 = & $m { Invoke-BwSentinelPass }   # establishes bookmarks
# Process-creation auditing (4688) is turned on for this test only and put back afterwards.
$pcGuid = '{0CCE922B-69AE-11D9-BED3-505054503030}'
function Get-PcAudit { "$(@(& auditpol.exe /get /subcategory:$pcGuid | Select-String 'Process Creation')[0])" }   # /r output ends with a blank line
$pcWas = Get-PcAudit
& auditpol.exe /set /subcategory:$pcGuid /success:enable | Out-Null
$audit4688 = (Get-PcAudit) -match 'Success'
if ($audit4688) {
    $mark = (Get-WinEvent -LogName Security -MaxEvents 1).RecordId
    1..2300 | ForEach-Object { [Diagnostics.Process]::Start((New-Object Diagnostics.ProcessStartInfo('cmd.exe', '/c exit') -Property @{ WindowStyle = 'Hidden'; CreateNoWindow = $true; UseShellExecute = $false })).WaitForExit() }
    $gen = @(Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4688) and (EventRecordID > $mark)]]" -ErrorAction SilentlyContinue).Count
    $sw = [Diagnostics.Stopwatch]::StartNew(); $p1 = & $m { Invoke-BwSentinelPass }; $sw.Stop()
    $bm1 = (& $m { Read-BwJson (Get-BwPath 'sentinel-state.json') }).bookmarks
    $k = @($bm1.PSObject.Properties | Where-Object { $_.Name -like 'Security|*' })[0]
    $v1 = [int64]$k.Value
    $p2 = & $m { Invoke-BwSentinelPass }
    $p3 = & $m { Invoke-BwSentinelPass }
    $v3 = [int64](& $m { Read-BwJson (Get-BwPath 'sentinel-state.json') }).bookmarks.($k.Name)
    $newest = (Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4688)]]" -MaxEvents 1).RecordId
    Log "  sentinel backlog: generated $gen 4688 events; pass1 $([int]$sw.Elapsed.TotalSeconds)s, bookmark $v1 -> $v3 (newest 4688 $newest); pass1 collection: $(@($p1.heartbeat.collection) -join ' / ')"
    T 'Sentinel: a backlog over one batch is reported and read on the following passes (nothing skipped)' {
        if (!(@($p1.heartbeat.collection) -match 'over 2000')) { 'backlog not reported' } elseif ($v1 -ge $newest) { 'first pass claims to have read everything' } elseif ($v3 -lt $newest) { "bookmark $v3 never reached newest $newest" } else { $true }
    }
    $st = & $m { Get-BwSentinelStatus }
    T 'Sentinel status separates collection health from liveness' { if ($null -ne $st.collectionHealthy -and $st.Contains('collectionIssues')) { $true } else { 'fields missing' } }
} else { Log '  SKIP Sentinel backlog test: process-creation auditing (4688) could not be enabled' }
if ($pcWas -notmatch 'Success') { & auditpol.exe /set /subcategory:$pcGuid /success:disable | Out-Null }
Log "  process-creation auditing restored to: $((Get-PcAudit).Trim())"

# ---------------------------------------------------------------- 13. krbtgt workflow on the real (single-DC) domain
$kLast = (Get-ADUser krbtgt -Properties PasswordLastSet).PasswordLastSet
if ($kLast -gt (Get-Date).AddHours(-12)) { Log "  SKIP krbtgt workflow: krbtgt was already reset at $kLast (an earlier run); not resetting the lab domain again" } else {
$k0 = (Get-ADUser krbtgt -Properties pwdLastSet).pwdLastSet
$w1 = & $m { Invoke-BwKrbtgtStep (Get-BwContext) $false 60 }
$k1 = (Get-ADUser krbtgt -Properties pwdLastSet).pwdLastSet
$w2 = & $m { Invoke-BwKrbtgtStep (Get-BwContext) $false 60 }
$k2 = (Get-ADUser krbtgt -Properties pwdLastSet).pwdLastSet
Log "  krbtgt: step1 $($w1.state) | step2 $($w2.state) due $($w2.due) | $(@($w1.log + $w2.log) -join ' ')"
T 'krbtgt: one reset, confirmed on every DC, second reset scheduled by ticket lifetime and not repeated' { if ($k1 -le $k0) { 'reset 1 did not happen' } elseif ($k2 -ne $k1) { 'a second reset ran before the ticket lifetime' } elseif ($w1.state -ne 'round1-done' -or $w2.state -ne 'scheduled') { "states $($w1.state)/$($w2.state)" } else { $true } }
}

# ---------------------------------------------------------------- 14. batch scripts
$hf = & powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "`$env:BULWARK_DATA='$env:BULWARK_DATA'; & '$dst\Harden-Firewall.ps1' -WhatIf *>&1" | Out-String
T 'Harden-Firewall -WhatIf runs, shows the target and the action summary' { if ($hf -match 'Target:' -and $hf -match 'Actions:' -and $hf -match 'Scoring probes') { $true } else { ($hf -split "`n" | Select-Object -Last 6) -join ' / ' } }
$plan = & $m { Get-BwEvictPlan }
T 'Evict plan: krbtgt workflow status present, account list from the shared policy' { if ($plan.krbtgt.workflow -and @($plan.accounts | Where-Object { $null -ne $_.explicit }).Count) { $true } else { 'missing fields' } }

# ---------------------------------------------------------------- 15. release integrity (the exact archive) and pre-import check
& $m { param($d) Protect-BwFolder $d } $dst
$rc = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$dst\tools\Test-BulwarkRelease.ps1" | Out-String; $rcode = $LASTEXITCODE
T 'Test-BulwarkRelease (no engine loaded) verifies the copied release' { if ($rcode -eq 0) { $true } else { $rc } }
T 'BW-INTEGRITY: nothing modified, added or missing' { & $m { $r = Invoke-BwCheckTest (Get-BwCheckDef 'BW-INTEGRITY') (Get-BwContext); $mod = @($r.items | Where-Object { $_ -match 'MODIFIED|UNEXPECTED|MISSING' }); if (!$mod.Count) { $true } else { ($mod | Select-Object -First 5) -join '; ' } } }
Log "  fingerprint: $(& $m { Get-BwReleaseFingerprint })"

# ---------------------------------------------------------------- 16. console: background worker keeps alerts responsive; resource use
$port = 8657
$cp = Start-Process powershell.exe -ArgumentList '-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "`$env:BULWARK_DATA='$env:BULWARK_DATA'; & '$dst\Start-Bulwark.ps1' -NoBrowser -Port $port *> '$env:BULWARK_DATA\console.log'" -PassThru -WindowStyle Hidden
$url = $null; for ($i = 0; $i -lt 90 -and !$url; $i++) { Start-Sleep -Seconds 1; $f = Join-Path $env:BULWARK_DATA 'console-url.txt'; if (Test-Path $f) { $url = Get-Content $f } }
if ($url) {
    $h = @{ 'X-Bulwark-Token' = ($url -split 't=')[1] }
    Start-Sleep -Seconds 5
    $idle = Get-Process -Id $cp.Id; $idleCpu0 = $idle.TotalProcessorTime.TotalSeconds; Start-Sleep -Seconds 30; $idle.Refresh()
    Log ("  console idle: {0:N0} MB working set, {1:N2}% CPU over 30 s" -f ($idle.WorkingSet64 / 1MB), (100 * ($idle.TotalProcessorTime.TotalSeconds - $idleCpu0) / 30 / [Environment]::ProcessorCount))
    $t0 = Get-Date
    $op = Invoke-RestMethod "http://localhost:$port/api/scan" -Method Post -Headers $h -Body '{}' -ContentType 'application/json'
    $lat = @(); $peak = 0; $res = $null
    while (!$res) {
        $s = [Diagnostics.Stopwatch]::StartNew(); $null = Invoke-RestMethod "http://localhost:$port/api/alerts" -Headers $h; $s.Stop(); $lat += $s.ElapsedMilliseconds
        $cp.Refresh(); if ($cp.WorkingSet64 -gt $peak) { $peak = $cp.WorkingSet64 }
        try { $r = Invoke-WebRequest "http://localhost:$port/api/op?id=$($op.__pending)" -Headers $h -UseBasicParsing; if ($r.StatusCode -eq 200) { $res = $r.Content | ConvertFrom-Json } } catch { $res = "error $($_.Exception.Message)" }
        if (((Get-Date) - $t0).TotalMinutes -gt 10) { $res = 'timeout' }
        Start-Sleep -Milliseconds 500
    }
    $dur = [int]((Get-Date) - $t0).TotalSeconds
    $lat = @($lat | Sort-Object)
    Log ("  full scan via worker: {0} s, {1} results, peak console working set {2:N0} MB; /api/alerts during the scan: median {3} ms, max {4} ms over {5} calls" -f $dur, @($res.results).Count, ($peak / 1MB), $lat[[int]($lat.Count / 2)], $lat[-1], $lat.Count)
    T 'scan runs in the background worker and the console answers alerts meanwhile (<2 s)' { if (@($res.results).Count -gt 50 -and $lat[-1] -lt 2000) { $true } else { "results=$(@($res.results).Count) max latency $($lat[-1]) ms res=$res" } }
} else { $script:fail++; Log "FAIL console did not start: $(Get-Content "$env:BULWARK_DATA\console.log" -Raw -ErrorAction SilentlyContinue)" }
Stop-Process -Id $cp.Id -Force -ErrorAction SilentlyContinue
$sz = (Get-ChildItem $env:BULWARK_DATA -Recurse -File | Measure-Object Length -Sum).Sum
Log ("  data folder after the whole run: {0:N1} MB; journal {1:N0} KB; alerts {2:N0} KB" -f ($sz / 1MB), ((Get-Item "$env:BULWARK_DATA\journal.jsonl" -ErrorAction SilentlyContinue).Length / 1KB), ((Get-Item "$env:BULWARK_DATA\alerts.jsonl" -ErrorAction SilentlyContinue).Length / 1KB))
$os = Get-CimInstance Win32_OperatingSystem
Log ("  VM: {0} vCPU, {1:N1} GB RAM, {2:N1} GB free now" -f [Environment]::ProcessorCount, ($os.TotalVisibleMemorySize / 1MB), ($os.FreePhysicalMemory / 1MB))

# ---------------------------------------------------------------- cleanup
& $m { Set-BwSession 'restored after test' } | Out-Null
Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item $env:BULWARK_DATA -Recurse -Force -ErrorAction SilentlyContinue
Log "SUMMARY pass=$script:pass fail=$script:fail"
Log 'DONE'
