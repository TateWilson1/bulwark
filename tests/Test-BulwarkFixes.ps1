<#
  Lab-only test harness for the fix/codex-review-safety branch. Run elevated on the lab DC (Windows PowerShell 5.1):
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

# ---------------------------------------------------------------- 3. a fix that throws part-way is journaled and undoable
$key = 'HKLM:\SOFTWARE\BulwarkTest'
Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
& $m {
    Add-BwCheck @{ Id = 'TEST-PARTIAL'; Title = 'test partial'; Category = 'Test'; Severity = 'low'; Test = { param($c, $d) New-BwResult -Status fail -Summary 'test' }
        Fix = { param($c, $d, $r) Set-BwReg 'HKLM:\SOFTWARE\BulwarkTest' 'A' 1 | Out-Null; Set-BwReg 'HKLM:\SOFTWARE\BulwarkTest' 'B' 2 | Out-Null; throw 'boom after two changes' } }
}
$e3 = & $m { Invoke-BwFix -Id 'TEST-PARTIAL' -NoGuard }
T 'partial fix: outcome error with both completed changes journaled' { if ($e3.outcome -eq 'error' -and @($e3.undo).Count -eq 2) { $true } else { "outcome=$($e3.outcome) undo=$(@($e3.undo).Count) msg=$($e3.message)" } }
$u3 = & $m { param($j) Invoke-BwUndo $j } $e3.journalId
T 'partial fix: Undo reverts both changes' { $p = Get-ItemProperty $key -ErrorAction SilentlyContinue; if ($u3.outcome -eq 'undone' -and $null -eq $p.A -and $null -eq $p.B) { $true } else { "undo=$($u3.outcome) A=$($p.A) B=$($p.B) log=$(@($u3.log) -join ';')" } }

# ---------------------------------------------------------------- 4. rollback reporting (scoring probes simulated)
& $m {
    $script:FakeProbeCall = 0
    function script:Invoke-BwProbes($Ctx) {
        $script:FakeProbeCall++; $ok = ($script:FakeProbeCall -eq 1)
        [ordered]@{ time = (Get-Date).ToString('o'); ok = $ok; passed = [int]$ok; total = 1; probes = @([ordered]@{ id = 'fake'; service = 'test'; name = 'fake scored probe'; ok = $ok; detail = 'simulated' }) }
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
T 'a passing probe that disappears counts as a regression' {
    & $m { $pre = @{ probes = @(@{ id = 'p1'; name = 'p1'; ok = $true }) }; $post = @{ probes = @() }; $r = @(Compare-BwProbes $pre $post); if ($r.Count -eq 1) { $true } else { "regressions=$($r.Count)" } }
}
Remove-Item $key -Recurse -Force -ErrorAction SilentlyContinue
Import-Module "$dst\engine\Bulwark.psd1" -Force -DisableNameChecking   # drop the simulated probes
$m = Get-Module Bulwark

# ---------------------------------------------------------------- 5. weak-password audit is opt-in
T 'full scans do not guess passwords (ID-WEAK-PASSWORDS returns info)' { & $m { $c = Get-BwContext; $r = Invoke-BwCheckTest (Get-BwCheckDef 'ID-WEAK-PASSWORDS') $c; if ($r.status -eq 'info') { $true } else { "status=$($r.status) $($r.summary)" } } }
$locked0 = @(Search-ADAccount -LockedOut -UsersOnly | ForEach-Object SamAccountName)
$sw = [Diagnostics.Stopwatch]::StartNew()
$v = & $m { Invoke-BwScan -Ids 'ID-WEAK-PASSWORDS' }
$sw.Stop()
$locked1 = @(Search-ADAccount -LockedOut -UsersOnly | ForEach-Object SamAccountName)
T 'Verify runs the audit and locks nobody out' {
    $r = @($v.results)[0]; $newLocks = @($locked1 | Where-Object { $locked0 -notcontains $_ })
    Log "  audit: $($r.status) - $($r.summary) [$([int]$sw.Elapsed.TotalSeconds)s]"
    if ($r.status -ne 'info' -and !$newLocks.Count) { $true } else { "status=$($r.status) newly locked: $($newLocks -join ', ')" }
}

# ---------------------------------------------------------------- 6. firewall model and scored-rule repair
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
T 'block scoped to the scorer address => blocked (and listed for the fix)' { if ($exp.hit -like 'blocked|*Bulwark-Test-Block*') { $true } else { $exp.hit } }
T 'block scoped elsewhere => not blocked' { if ($exp.miss -notlike 'blocked*' -and $exp.miss -notlike 'unknown*') { $true } else { $exp.miss } }
T 'scoped block with unknown scorer address => unknown, not open' { if ($exp.none -like 'unknown*') { $true } else { $exp.none } }
T 'scorer address is on the never-block list and mapped-IPv6 spelling is refused' {
    & $m {
        $script:TestScorer = @('198.51.100.7'); function script:Get-BwScorerIps($Ctx, $Db) { @($script:TestScorer) }
        $nb = @(Get-BwNeverBlock (Get-BwContext))
        $refused = try { Invoke-BwResponse @{ op = 'block'; ip = '::ffff:198.51.100.7'; reason = 'test' } | Out-Null; $false } catch { $_.Exception.Message -match 'Refusing' }
        if ($nb -contains '198.51.100.7' -and $refused) { $true } else { "neverBlock has it: $($nb -contains '198.51.100.7'); refused: $refused" }
    }
}
Remove-NetFirewallRule -Name 'Bulwark-Test-Block' -ErrorAction SilentlyContinue
New-NetFirewallRule -Name 'Bulwark-Test-Scored' -DisplayName 'Bulwark TEST scored' -Direction Inbound -Action Allow -Protocol TCP -LocalPort 59999 -RemoteAddress '10.9.9.9' -Profile Domain -Enabled False | Out-Null
$rec = & $m { Set-BwScoredRule -Name 'Bulwark-Test-Scored' -DisplayName 'Bulwark TEST scored' -Protocol TCP -Port 59999 }
$r1 = Get-NetFirewallRule -Name 'Bulwark-Test-Scored'; $a1 = $r1 | Get-NetFirewallAddressFilter
T 'disabled/narrowed scored rule is repaired (enabled, Any profile, any address)' { if ("$($r1.Enabled)" -eq 'True' -and "$($r1.Profile)" -eq 'Any' -and "$(@($a1.RemoteAddress) -join ',')" -eq 'Any' -and $rec.kind -eq 'fwrule-props') { $true } else { "enabled=$($r1.Enabled) profile=$($r1.Profile) remote=$($a1.RemoteAddress) rec=$($rec.kind)" } }
$ul = & $m { param($r) Undo-BwRecords @($r) } $rec
$r2 = Get-NetFirewallRule -Name 'Bulwark-Test-Scored'; $a2 = $r2 | Get-NetFirewallAddressFilter
T 'repair undo restores the previous rule definition' { if ("$($r2.Enabled)" -eq 'False' -and "$($r2.Profile)" -eq 'Domain' -and "$(@($a2.RemoteAddress) -join ',')" -eq '10.9.9.9') { $true } else { "enabled=$($r2.Enabled) profile=$($r2.Profile) remote=$($a2.RemoteAddress) log=$($ul -join ';')" } }
Remove-NetFirewallRule -Name 'Bulwark-Test-Scored' -ErrorAction SilentlyContinue
Import-Module "$dst\engine\Bulwark.psd1" -Force -DisableNameChecking
$m = Get-Module Bulwark

# ---------------------------------------------------------------- 7. DNS backup/restore with NS records and zone scope
$zone = 'bwtest.invalid'
try {
    Remove-DnsServerZone -Name $zone -Force -ErrorAction SilentlyContinue
    Add-DnsServerPrimaryZone -Name $zone -ReplicationScope Domain -DynamicUpdate Secure
    Add-DnsServerResourceRecordA -ZoneName $zone -Name 'host1' -IPv4Address 192.0.2.10
    Add-DnsServerResourceRecord -ZoneName $zone -Name 'sub' -NS -NameServer 'ns1.bwtest.invalid.'
    $b = & $m { New-BwDnsBackup }
    Remove-DnsServerZone -Name $zone -Force
    Start-Sleep -Seconds 2
    $rs = & $m { param($i) Restore-BwDnsRecords $i } $b.id
    Start-Sleep -Seconds 2
    $z = Get-DnsServerZone -Name $zone -ErrorAction SilentlyContinue
    $ns = @(Get-DnsServerResourceRecord -ZoneName $zone -Name 'sub' -RRType NS -ErrorAction SilentlyContinue)
    $a = @(Get-DnsServerResourceRecord -ZoneName $zone -Name 'host1' -RRType A -ErrorAction SilentlyContinue)
    T 'deleted AD zone is recreated with its replication scope, NS and A records' { if ($z -and "$($z.ReplicationScope)" -eq 'Domain' -and $ns.Count -and $a.Count) { $true } else { "zone=$([bool]$z) scope=$($z.ReplicationScope) ns=$($ns.Count) a=$($a.Count) log=$(@($rs.log) -join '; ')" } }
} catch { $script:fail++; Log "FAIL DNS restore :: EXCEPTION $($_.Exception.Message)" }
finally { Remove-DnsServerZone -Name $zone -Force -ErrorAction SilentlyContinue }

# ---------------------------------------------------------------- 8. Sentinel event bookmarks (auto-responses switched off for the test)
& $m {
    $c = Get-BwSentinelConfig
    foreach ($k in @($c.Keys)) { if ($c[$k] -is [bool]) { $c[$k] = $false } elseif ($c[$k] -is [int]) { $c[$k] = 0 } }
    $script:TestCfg = $c
    function script:Get-BwSentinelConfig { $script:TestCfg }
}
T 'Sentinel pass reads logs by bookmark and reports collection issues' {
    & $m {
        $p1 = Invoke-BwSentinelPass
        $st = Read-BwJson (Get-BwPath 'sentinel-state.json')
        $bm = @($st.bookmarks.PSObject.Properties)
        $p2 = Invoke-BwSentinelPass
        $st2 = Read-BwJson (Get-BwPath 'sentinel-state.json')
        $sec = @($st2.bookmarks.PSObject.Properties | Where-Object { $_.Name -like 'Security|*' })
        $script:SentinelInfo = "bookmarks=$($bm.Count) security=$(@($sec | ForEach-Object { "$($_.Name.Substring(0, [Math]::Min(30, $_.Name.Length)))=$($_.Value)" }) -join ',') pass1 $($p1.heartbeat.ms)ms alerts=$($p1.heartbeat.newAlerts) collection=$(@($p2.heartbeat.collection) -join ' / ')"
        if ($bm.Count -and $sec.Count) { $true } else { $script:SentinelInfo }
    }
}
Log "  sentinel: $(& $m { $script:SentinelInfo })"

# ---------------------------------------------------------------- 9. release integrity
& $m { param($d) Protect-BwFolder $d } $dst
T 'BW-INTEGRITY: every file matches release.json' {
    & $m { $r = Invoke-BwCheckTest (Get-BwCheckDef 'BW-INTEGRITY') (Get-BwContext); $mod = @($r.items | Where-Object { $_ -match 'MODIFIED|UNEXPECTED' }); if (!$mod.Count) { $true } else { ($mod | Select-Object -First 5) -join '; ' } }
}
Log "  fingerprint: $(& $m { Get-BwReleaseFingerprint })"

Log "SUMMARY pass=$script:pass fail=$script:fail"
Log 'DONE'
