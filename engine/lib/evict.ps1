# "Evict red team": one guided pass that removes footholds and invalidates every stolen credential, without breaking scoring.
# Order matters: kill implants and sessions -> remove persistence -> rotate passwords -> krbtgt twice -> DC machine password -> verify scoring.
# Scoring safety: scoring accounts and service accounts are never rotated by default (their passwords live in Quotient or in services
# on other machines), WinRM shells owned by scoring accounts are never closed, every persistence fix runs through the scoring guard,
# and scoring probes run before and after.

$script:BwEvictChecks = @('PERSIST-SERVICE-KILLERS', 'FW-TAMPER-PERSISTENCE', 'PERSIST-SCHEDULED-TASKS', 'PERSIST-SERVICES', 'PERSIST-HIDDEN-SERVICES',
    'PERSIST-AUTORUNS', 'PERSIST-HOOKS', 'PERSIST-WMI', 'PERSIST-IFEO', 'PERSIST-PORTPROXY', 'PERSIST-ACTIVE-SETUP', 'PERSIST-STAGED-TOOLS', 'REG-DANGEROUS-VALUES',
    'PROTO-WINLOGON', 'PROTO-LSA-PACKAGES', 'PROTO-DSRM-LOGON', 'ID-PRIV-GROUPS', 'ID-DCSYNC-ACL', 'ID-ADMINSDHOLDER-ACL', 'ID-RBCD', 'ID-SIDHISTORY',
    'AV-DEFENDER-ON', 'AV-EXCLUSIONS', 'AV-PASSIVE-MODE', 'FW-PROFILES', 'FW-SERVICES', 'FW-BROAD-ALLOW', 'FW-EGRESS-LOLBINS', 'DNS-PLUGIN-DLL',
    'SCORE-SERVICES', 'SCORE-ACCOUNTS', 'SCORE-DNS-RECORDS')

function Get-BwEvictAccounts($Ctx) {
    # Same server-side policy as the Passwords tab (Get-BwAccountPolicy): exclusions first, "new after drop flag" is only a note.
    @(Get-BwAccountPolicy $Ctx | Where-Object { !$_.blocked -or $_.current })
}

function Get-BwEvictPlan {
    $ctx = Get-BwContext
    if (!$ctx.IsDC) { throw 'Not a domain controller.' }
    $me = [Diagnostics.Process]::GetCurrentProcess()
    $live = Get-BwLiveView
    $mySession = $me.SessionId
    $scorers = @($ctx.Profile.scoringAccounts)
    $procs = @(foreach ($p in @($live.processes)) {
            $why = @($p.suspicious | Where-Object { $_ })
            if (!$why.Count -or $p.pid -eq $me.Id -or "$($p.cmd)" -match $script:SelfPattern) { continue }
            [ordered]@{ pid = $p.pid; name = $p.name; path = $p.path; cmd = $p.cmd; why = ($why -join '; ') }
        })
    $sessions = @(foreach ($s in @($live.sessions)) {
            $user = "$($s.user)"; $bare = (($user -split '\\')[-1])
            $skip = $null
            $own = @('127.0.0.1', '::1', "$($ctx.Profile.dc.internalIp)") + @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object IPAddress)
            if ($s.kind -eq 'Interactive/RDP' -and "$($s.id)" -eq "$mySession") { $skip = 'your session' }
            elseif ($bare -match '\$$') { $skip = 'a computer account (domain machines, Group Policy, replication)' }
            elseif ($s.kind -eq 'SMB' -and ($own -contains (ConvertTo-BwIp "$($s.clientIp)") -or $own -contains "$($s.clientIp)")) { $skip = 'this DC itself' }
            elseif ($s.kind -eq 'WinRM' -and $s.scorerLike) { $skip = 'behaves like a scoring check (seconds old, plain commands only)' }
            [ordered]@{ kind = $s.kind; user = $user; id = "$($s.id)"; detail = $s.detail; close = -not $skip; skip = $skip }
        })
    $scan = @((Invoke-BwScan -Ids $script:BwEvictChecks).results | Where-Object { $_.status -in 'fail', 'warn' })
    $persist = @(foreach ($r in $scan) { $d = Get-BwCheckDef $r.id; if ($d.Fix -and $r.status -eq 'fail') { [ordered]@{ id = $r.id; title = $d.Title; review = [bool]$d.Review; summary = $r.summary; items = @($r.items | Select-Object -First 6) } } })
    $k = Get-ADUser krbtgt -Properties PasswordLastSet
    $dc = Get-ADComputer $env:COMPUTERNAME -Properties PasswordLastSet
    [ordered]@{
        time = (Get-Date).ToString('o')
        processes = $procs; sessions = $sessions; persistence = $persist
        accounts = @(Get-BwEvictAccounts $ctx)
        krbtgt = [ordered]@{ lastSet = $(if ($k.PasswordLastSet) { $k.PasswordLastSet.ToString('s') }); dcs = @(Get-ADDomainController -Filter * | ForEach-Object HostName); workflow = (Get-BwKrbtgtStatus $ctx) }
        dcMachine = [ordered]@{ name = "$env:COMPUTERNAME`$"; lastSet = $(if ($dc.PasswordLastSet) { $dc.PasswordLastSet.ToString('s') }); workflow = (Read-BwJson (Get-BwPath 'dcmachine-workflow.json')) }
        target = $ctx.Target
        scoring = @(
            'AD WinRM: the scorer may log in with ANY domain account from its list. WinRM shells are judged by what they do, not by address or account (the Red Team can share the scorer''s address and accounts): a shell seconds old that ran only plain commands looks like a scoring check and is left open; one open for minutes or running more is closed. Rotated passwords must go to Quotient PCR right away: until PCR has them, a round that picks a rotated account fails. NTLM logons are not affected by a krbtgt reset.',
            'krbtgt and DC machine resets are separate recovery actions, OFF by default. Choose them only when you believe the domain keys were stolen (DCSync, NTDS.dit, ZeroLogon).',
            'DNS and ICMP: not affected by any step. Scored services are restarted and re-verified at the end.',
            'Other scored boxes: domain members lose their old Kerberos tickets after the krbtgt reset and silently get new ones; local scoring accounts on other boxes are untouched.',
            'Rotated users: submit the CSV on Quotient > PCR right away if any of them is used by a scored service on another box.')
    }
}

function Get-BwKerberosPolicy($Ctx) {
    # Effective ticket lifetime from the Default Domain Policy ([Kerberos Policy] MaxTicketAge hours, MaxClockSkew minutes).
    $h = 10; $skew = 5; $src = 'Windows default (policy not readable)'
    try {
        $inf = Join-Path (Get-SmbShare -Name SYSVOL -ErrorAction Stop).Path "$($Ctx.Domain.DNSRoot)\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
        $k = (Read-BwInf $inf)['Kerberos Policy']
        if ($k) {
            if ($k['MaxTicketAge'] -match '^\d+$' -and [int]$k['MaxTicketAge'] -gt 0) { $h = [int]$k['MaxTicketAge'] }
            if ($k['MaxClockSkew'] -match '^\d+$') { $skew = [int]$k['MaxClockSkew'] }
            $src = 'Default Domain Policy'
        }
    } catch {}
    [ordered]@{ maxTicketHours = $h; clockSkewMinutes = $skew; source = $src }
}

function Get-BwDcHosts { @(Get-ADDomainController -Filter * | ForEach-Object HostName) }

function Get-BwPwdStamp([string]$Sam, [string]$Server, [switch]$Computer) {
    # pwdLastSet as the raw FILETIME (100 ns UTC ticks): exact, so one reset can never be mistaken for another.
    $o = if ($Computer) { Get-ADComputer -Identity $Sam -Server $Server -Properties pwdLastSet -ErrorAction Stop } else { Get-ADUser -Identity $Sam -Server $Server -Properties pwdLastSet -ErrorAction Stop }
    [int64]$o.pwdLastSet
}

function Get-BwResetBehind([string]$Sam, [int64]$Value, [switch]$Computer) {
    # DCs that have NOT yet seen this specific reset (their pwdLastSet is older than the value this reset wrote, or unreadable).
    @(foreach ($d in Get-BwDcHosts) {
            $v = try { Get-BwPwdStamp $Sam $d -Computer:$Computer } catch { $null }
            if ($null -eq $v -or $v -lt $Value) { $d }
        })
}

function Wait-BwResetReplicated([string]$Sam, [int64]$Value, [int]$Seconds = 90, [switch]$Computer) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    do {
        $behind = @(Get-BwResetBehind $Sam $Value -Computer:$Computer)
        if (!$behind.Count) { return @() }
        foreach ($d in $behind) { & repadmin.exe /syncall $d /AdeP 2>&1 | Out-Null }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    @(Get-BwResetBehind $Sam $Value -Computer:$Computer)
}

function Get-BwKrbtgtWorkflow {
    $w = Read-BwJson (Get-BwPath 'krbtgt-workflow.json')
    if (!$w) { return $null }
    $w
}

function Save-BwKrbtgtWorkflow($W) { Write-BwJson $W (Get-BwPath 'krbtgt-workflow.json') }

function Get-BwKrbtgtStatus($Ctx) {
    # Where the two-reset workflow stands, and what the next run would do. Read-only.
    $pol = Get-BwKerberosPolicy $Ctx
    $w = Get-BwKrbtgtWorkflow
    $rounds = @($w.rounds | Where-Object { $_ })
    $s = [ordered]@{ policy = $pol; started = $w.started; rounds = $rounds; complete = [bool]$w.complete; next = 'round1'; due = $null; note = '' }
    if (!$w -or $w.complete) { $s.next = 'round1'; $s.note = $(if ($w.complete) { "Last workflow completed $($w.completed). Running it again starts a new two-reset workflow." } else { 'No krbtgt workflow in progress.' }); return $s }
    $last = $rounds[-1]
    if ($last.state -ne 'replicated') { $s.next = "confirm-round$($last.round)"; $s.note = "Reset $($last.round) done; waiting until every DC has it (running again re-checks; it does NOT reset again)."; return $s }
    if ($rounds.Count -ge 2) { $s.next = 'done'; return $s }
    $due = ([datetime]::Parse($last.time)).AddHours($pol.maxTicketHours).AddMinutes($pol.clockSkewMinutes)
    $s.due = $due.ToString('o'); $s.next = 'round2'
    $s.note = if ((Get-Date) -lt $due) { "Reset 1 replicated. Reset 2 is due at $($due.ToString('g')) (ticket lifetime $($pol.maxTicketHours) h + $($pol.clockSkewMinutes) min clock skew, from $($pol.source)). Running earlier needs the accelerated incident decision." } else { 'Reset 1 replicated and the ticket lifetime has passed: reset 2 can run now.' }
    $s
}

function Invoke-BwKrbtgtStep($Ctx, [bool]$Accelerated, [int]$WaitSeconds = 90) {
    # Resumable two-reset krbtgt workflow. State is saved BEFORE and AFTER each reset (krbtgt-workflow.json), each reset is
    # identified by the exact pwdLastSet value it wrote on this DC, and a reset counts as replicated only when every DC shows
    # that value or newer. A retry after partial replication re-checks instead of resetting again. Reset 2 waits for the
    # domain's ticket lifetime unless the team makes the accelerated incident decision.
    $log = @()
    $toH = { param($o) $h = [ordered]@{}; foreach ($p in @($o.PSObject.Properties)) { $h[$p.Name] = $p.Value }; $h }
    $w0 = Get-BwKrbtgtWorkflow
    $w = if (!$w0 -or $w0.complete) { [ordered]@{ started = (Get-Date).ToString('o'); rounds = @(); complete = $false } } else { & $toH $w0 }
    $rounds = New-Object System.Collections.ArrayList
    if ($w0 -and !$w0.complete) { foreach ($r in @($w0.rounds | Where-Object { $_ })) { [void]$rounds.Add((& $toH $r)) } }
    $local = $env:COMPUTERNAME
    $last = if ($rounds.Count) { $rounds[$rounds.Count - 1] } else { $null }
    # Interrupted between "about to reset" and "reset recorded": decide from AD whether the reset happened.
    if ($last -and $last.state -eq 'resetting') {
        $now = Get-BwPwdStamp 'krbtgt' $local
        if ($now -gt [int64]$last.before) { $last.state = 'reset'; $last.value = $now; $last.time = ([datetime]::FromFileTimeUtc($now)).ToLocalTime().ToString('o'); $log += "Reset $($last.round) had completed before the interruption." }
        else { $rounds.RemoveAt($rounds.Count - 1); $last = if ($rounds.Count) { $rounds[$rounds.Count - 1] } else { $null }; $log += 'The interrupted reset never happened; it will run now.' }
        $w.rounds = @($rounds); Save-BwKrbtgtWorkflow $w
    }
    if ($last -and $last.state -eq 'reset') {
        $behind = @(Wait-BwResetReplicated 'krbtgt' ([int64]$last.value) $WaitSeconds)
        if ($behind.Count) { $log += "Reset $($last.round) is not yet on $($behind -join ', '). Not resetting again; run this step later to re-check."; return [ordered]@{ ok = $false; state = 'waiting-replication'; rounds = $rounds.Count; log = $log } }
        $last.state = 'replicated'; $last.replicated = (Get-Date).ToString('o'); $w.rounds = @($rounds); Save-BwKrbtgtWorkflow $w
        $log += "Reset $($last.round) confirmed on every DC."
    }
    if ($rounds.Count -ge 2) {
        $w.complete = $true; $w.completed = (Get-Date).ToString('o'); Save-BwKrbtgtWorkflow $w
        return [ordered]@{ ok = $true; state = 'complete'; rounds = 2; log = $log + 'Both resets are complete and replicated.' }
    }
    if ($rounds.Count -eq 1) {
        $pol = Get-BwKerberosPolicy $Ctx
        $due = ([datetime]::Parse($last.time)).AddHours($pol.maxTicketHours).AddMinutes($pol.clockSkewMinutes)
        if ((Get-Date) -lt $due -and !$Accelerated) {
            return [ordered]@{ ok = $true; state = 'scheduled'; rounds = 1; due = $due.ToString('o'); log = $log + "Reset 2 not run: it is due at $($due.ToString('g')) (ticket lifetime $($pol.maxTicketHours) h). Run this step again then, or choose accelerated invalidation as an incident decision." }
        }
        if ((Get-Date) -lt $due) { $log += "ACCELERATED: reset 2 runs before the $($pol.maxTicketHours) h ticket lifetime has passed (incident decision by $env:USERDOMAIN\$env:USERNAME)." }
    }
    $n = $rounds.Count + 1
    $rec = [ordered]@{ round = $n; state = 'resetting'; before = (Get-BwPwdStamp 'krbtgt' $local); time = (Get-Date).ToString('o'); accelerated = ($n -eq 2 -and $Accelerated) }
    [void]$rounds.Add($rec); $w.rounds = @($rounds); Save-BwKrbtgtWorkflow $w
    Set-ADAccountPassword -Identity krbtgt -Server $local -Reset -NewPassword (ConvertTo-SecureString (New-BwPassword 32) -AsPlainText -Force)
    $rec.value = Get-BwPwdStamp 'krbtgt' $local
    if ($rec.value -le [int64]$rec.before) { throw "krbtgt reset $n did not change pwdLastSet on $local." }
    $rec.state = 'reset'; $rec.time = (Get-Date).ToString('o'); Save-BwKrbtgtWorkflow $w
    $log += "Reset $n done on $local."
    $behind = @(Wait-BwResetReplicated 'krbtgt' ([int64]$rec.value) $WaitSeconds)
    if ($behind.Count) { return [ordered]@{ ok = $false; state = 'waiting-replication'; rounds = $n; log = $log + "Not yet replicated to $($behind -join ', '). Run this step again later to confirm; it will not reset again." } }
    $rec.state = 'replicated'; $rec.replicated = (Get-Date).ToString('o')
    if ($n -ge 2) { $w.complete = $true; $w.completed = (Get-Date).ToString('o') }
    Save-BwKrbtgtWorkflow $w
    $log += "Reset $n confirmed on every DC."
    if ($n -eq 1) { $st = Get-BwKrbtgtStatus $Ctx; $log += $st.note }
    [ordered]@{ ok = $true; state = $(if ($n -ge 2) { 'complete' } else { 'round1-done' }); rounds = $n; log = $log }
}

function Invoke-BwDcMachineStep([int]$WaitSeconds = 90) {
    # Invalidates silver tickets forged with the DC's machine key. Resumable: a pending reset is re-checked, not repeated.
    $path = Get-BwPath 'dcmachine-workflow.json'
    $w = Read-BwJson $path
    $sam = "$env:COMPUTERNAME"
    $local = $env:COMPUTERNAME
    $log = @()
    if (!$w -or $w.state -eq 'replicated') {
        $before = Get-BwPwdStamp $sam $local -Computer
        $w = [ordered]@{ state = 'resetting'; before = $before; time = (Get-Date).ToString('o') }
        Write-BwJson $w $path
        Write-BwJson ([ordered]@{ time = (Get-Date).ToString('o') }) (Get-BwPath 'dc-reset.json')   # Sentinel: this anonymous-looking 4742 is ours
        try { Reset-ComputerMachinePassword -ErrorAction Stop; $log += 'Reset-ComputerMachinePassword succeeded.' } catch { $log += "Reset-ComputerMachinePassword: $($_.Exception.Message)" }
        Start-Sleep -Seconds 2
        $after = Get-BwPwdStamp $sam $local -Computer
        if ($after -le $before) {
            $out = & nltest.exe "/sc_change_pwd:$((Get-ADDomain).DNSRoot)" 2>&1
            $log += "nltest /sc_change_pwd (exit $LASTEXITCODE): $(($out | Select-Object -Last 2) -join ' ')"
            Start-Sleep -Seconds 2
            $after = Get-BwPwdStamp $sam $local -Computer
        }
        if ($after -le $before) { $w = $null; Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue; return [ordered]@{ ok = $false; state = 'failed'; log = $log + 'The machine password did NOT change.' } }
        $w = [ordered]@{ state = 'reset'; before = $before; value = $after; time = (Get-Date).ToString('o') }
        Write-BwJson $w $path
        $log += "Machine password changed on $local."
    } elseif ($w.state -eq 'resetting') {
        $now = Get-BwPwdStamp $sam $local -Computer
        if ($now -le [int64]$w.before) { Remove-Item -LiteralPath $path -Force; return [ordered]@{ ok = $false; state = 'failed'; log = @('An earlier reset was interrupted before it changed anything. Run this step again.') } }
        $w = [ordered]@{ state = 'reset'; before = $w.before; value = $now; time = (Get-Date).ToString('o') }; Write-BwJson $w $path
    } else { $log += 'Re-checking replication of the earlier reset (not resetting again).' }
    $behind = @(Wait-BwResetReplicated $sam ([int64]$w.value) $WaitSeconds -Computer)
    if ($behind.Count) { return [ordered]@{ ok = $false; state = 'waiting-replication'; log = $log + "Not yet on $($behind -join ', '). Run this step again later; it will not reset again." } }
    $w.state = 'replicated'; Write-BwJson $w $path
    [ordered]@{ ok = $true; state = 'replicated'; lastSet = ([datetime]::FromFileTimeUtc([int64]$w.value)).ToLocalTime().ToString('s'); log = $log + 'Confirmed on every DC.' }
}

function Invoke-BwEvict($A) {
    $ctx = Get-BwContext
    if (!$ctx.IsDC) { throw 'Not a domain controller.' }
    Assert-BwTarget $ctx 'evict'
    $steps = @($A.steps)
    # Every action gets a status: done | failed | skipped | partial. The overall outcome is never "verified" if any failed.
    $out = [ordered]@{ time = (Get-Date).ToString('o'); steps = [ordered]@{}; status = [ordered]@{} }
    $pre = Invoke-BwProbes $ctx
    $out.preProbes = "$($pre.passed)/$($pre.total)"
    $out.preFailing = @($pre.probes | Where-Object { -not $_.ok } | ForEach-Object name)
    $note = { param($k, $v, $st) $out.steps[$k] = $v; $out.status[$k] = $st }

    if ($steps -contains 'processes') {
        $bad = 0
        $r = @(foreach ($p in @($A.pids)) { try { $x = Invoke-BwResponse @{ op = 'kill'; pid = [int]$p }; "killed: $($x.title)" } catch { $bad++; "FAILED pid ${p}: $($_.Exception.Message)" } })
        & $note 'processes' $r $(if (!$bad) { 'done' } elseif ($bad -lt @($A.pids).Count) { 'partial' } else { 'failed' })
    }
    if ($steps -contains 'sessions') {
        $scorers = @($ctx.Profile.scoringAccounts); $bad = 0
        $r = @(foreach ($s in @($A.sessions)) {
                if ($s.kind -eq 'WinRM' -and ($w = Test-BwScorerShell $ctx $s)) { "kept WinRM shell of $($s.user): $w"; continue }
                try { $x = Invoke-BwResponse @{ op = 'logoff'; kind = $s.kind; id = $s.id; user = $s.user }; $x.title } catch { $bad++; "FAILED $($s.kind) $($s.user): $($_.Exception.Message)" }
            })
        & $note 'sessions' $r $(if ($bad) { 'partial' } else { 'done' })
    }
    if ($steps -contains 'persistence') {
        $bad = 0
        $r = @(foreach ($id in @($A.checks)) {
                if ($script:BwEvictChecks -notcontains $id) { continue }
                try { $f = Invoke-BwFix -Id $id; if ($f.outcome -notin 'verified', 'mitigated', 'noop') { $bad++ }; "$id -> $($f.outcome): $($f.message)" } catch { $bad++; "$id -> error: $($_.Exception.Message)" }
            })
        & $note 'persistence' $r $(if ($bad) { 'partial' } else { 'done' })
    }
    if ($steps -contains 'disable' -and @($A.disable).Count) {
        $pol = @{}; foreach ($x in @(Get-BwAccountPolicy $ctx)) { $pol[$x.user.ToLower()] = $x }
        $bad = 0; $disabledNow = @()
        $r = @(foreach ($u in @($A.disable)) {
                $x = $pol["$u".ToLower()]
                if (!$x) { $bad++; "${u}: not found"; continue }
                if ($x.blocked -or $x.scored -or $x.candidate -or $x.explicit) { "kept $u (excluded by account policy: $($x.note))"; continue }
                try {
                    $o = Get-ADUser -Identity $u
                    $rec = [ordered]@{ kind = 'adenabled'; dn = $o.DistinguishedName; old = $true }
                    Disable-ADAccount -Identity $o
                    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'response'; checkId = 'LIVE'; title = "Disabled new account $u"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = 'done'; undo = @($rec) })
                    $disabledNow += "$u".ToLower()
                    "disabled $u"
                } catch { $bad++; "FAILED ${u}: $($_.Exception.Message)" }
            })
        & $note 'disable' $r $(if ($bad) { 'partial' } else { 'done' })
    }
    if ($steps -contains 'passwords' -and @($A.users).Count) {
        # The server re-applies the account policy: explicit-only accounts are reset only when acknowledged. Accounts this run
        # just disabled are skipped (a disabled account cannot log in; resetting it would only report a failure).
        $rotUsers = @($A.users | Where-Object { @($disabledNow) -notcontains "$_".ToLower() })
        $rot = Invoke-BwPasswordRotation -Users $rotUsers -Acknowledge @($A.acknowledge)
        foreach ($u in @($A.users | Where-Object { @($disabledNow) -contains "$_".ToLower() })) { $rot.excluded = @($rot.excluded) + "${u}: disabled by this evict" }
        $out.passwords = $rot
        & $note 'passwords' (@("Reset $($rot.count) account(s); CSV $($rot.file); recovery ledger $($rot.ledger)") + @($rot.failed | ForEach-Object { "FAILED $_" }) + @($rot.excluded | ForEach-Object { "kept $_" }) + @($rot.notAttempted | ForEach-Object { "NOT ATTEMPTED $_" })) $(if ($rot.outcome -eq 'partial') { 'partial' } else { 'done' })
    }
    if ($steps -contains 'krbtgt') {
        try {
            $k = Invoke-BwKrbtgtStep $ctx ([bool]$A.krbtgtAccelerated)
            & $note 'krbtgt' $k.log $(if (!$k.ok) { 'partial' } else { 'done' })
            Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'fix'; checkId = 'ID-KRBTGT-AGE'; title = "krbtgt workflow: $($k.state)"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = $(if ($k.state -eq 'complete') { 'verified' } elseif ($k.ok) { 'in-progress' } else { 'partial' }); message = ($k.log -join ' ') })
        } catch { & $note 'krbtgt' @("FAILED: $($_.Exception.Message)") 'failed' }
    }
    if ($steps -contains 'dcmachine') {
        try {
            $m = Invoke-BwDcMachineStep
            & $note 'dcmachine' $m.log $(if ($m.ok) { 'done' } elseif ($m.state -eq 'waiting-replication') { 'partial' } else { 'failed' })
            Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'fix'; checkId = 'EVICT'; title = "DC machine account password reset: $($m.state)"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = $(if ($m.ok) { 'verified' } elseif ($m.state -eq 'waiting-replication') { 'partial' } else { 'error' }); message = ($m.log -join ' ') })
        } catch { & $note 'dcmachine' @("FAILED: $($_.Exception.Message)") 'failed' }
    }
    foreach ($s in 'processes', 'sessions', 'persistence', 'disable', 'passwords', 'krbtgt', 'dcmachine') { if (!$out.status.Contains($s)) { $out.status[$s] = 'skipped' } }
    # Make sure scored services are up, then compare scoring probes. Scoring before/after is reported on its own, independent of
    # whether the actions themselves succeeded.
    $svc = Invoke-BwCheckTest (Get-BwCheckDef 'SCORE-SERVICES') $ctx
    if ($svc.status -eq 'fail') { try { $sf = Invoke-BwFix -Id 'SCORE-SERVICES'; $out.serviceRepair = "$($sf.outcome): $($sf.message)" } catch { $out.serviceRepair = "error: $($_.Exception.Message)" } }
    $post = Invoke-BwProbesSettled (Get-BwContext) $pre
    $out.postProbes = "$($post.passed)/$($post.total)"
    $out.postFailing = @($post.probes | Where-Object { -not $_.ok } | ForEach-Object name)
    $out.regressions = @(Compare-BwProbes $pre $post)
    $failedSteps = @($out.status.Keys | Where-Object { $out.status[$_] -in 'failed', 'partial' })
    $out.scoringOk = !$out.regressions.Count -and !$out.postFailing.Count
    $out.actionsOk = !$failedSteps.Count
    $out.ok = $out.scoringOk -and $out.actionsOk
    $out.outcome = if ($out.regressions.Count) { 'regression' } elseif ($failedSteps.Count) { 'incomplete' } elseif ($out.postFailing.Count) { 'done-scoring-already-failing' } else { 'verified' }
    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'evict'; checkId = 'EVICT'; title = "Evict red team: $(@($out.steps.Keys) -join ', ')"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = $out.outcome
            message = "Actions: $(@($out.status.Keys | ForEach-Object { "$_=$($out.status[$_])" }) -join ', '). Scoring probes $($out.preProbes) before, $($out.postProbes) after." + $(if ($out.regressions.Count) { ' Regressed: ' + (@($out.regressions | ForEach-Object name) -join '; ') } else { '' }) + $(if ($out.postFailing.Count) { ' Still failing: ' + ($out.postFailing -join '; ') } else { '' }) })
    $out
}

function Get-BwDeletedUsers {
    $rb = [bool](Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'" | Where-Object { @($_.EnabledScopes).Count })
    $items = @(Get-ADObject -Filter "isDeleted -eq `$true -and objectClass -eq 'user'" -IncludeDeletedObjects -Properties sAMAccountName, whenChanged, lastKnownParent -ErrorAction SilentlyContinue |
            Where-Object { $_.sAMAccountName -and $_.sAMAccountName -notmatch '\$$' } | Sort-Object whenChanged -Descending |
            ForEach-Object { [ordered]@{ guid = "$($_.ObjectGUID)"; user = $_.sAMAccountName; deleted = $_.whenChanged.ToString('s'); parent = "$($_.lastKnownParent)" } })
    [ordered]@{ recycleBin = $rb; users = $items }
}

function Restore-BwDeletedUser([string]$Guid) {
    $o = Get-ADObject -Identity $Guid -IncludeDeletedObjects -Properties sAMAccountName
    Restore-ADObject -Identity $Guid
    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'response'; checkId = 'LIVE'; title = "Restored deleted account $($o.sAMAccountName)"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = 'done' })
    [ordered]@{ restored = $o.sAMAccountName }
}
