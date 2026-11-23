# "Evict red team": one guided pass that removes footholds and invalidates every stolen credential, without breaking scoring.
# Order matters: kill implants and sessions -> remove persistence -> rotate passwords -> krbtgt twice -> DC machine password -> verify scoring.
# Scoring safety: scoring accounts and service accounts are never rotated by default (their passwords live in Quotient or in services
# on other machines), WinRM shells owned by scoring accounts are never closed, every persistence fix runs through the scoring guard,
# and scoring probes run before and after.

$script:BwEvictChecks = @('PERSIST-SERVICE-KILLERS', 'FW-TAMPER-PERSISTENCE', 'PERSIST-SCHEDULED-TASKS', 'PERSIST-SERVICES', 'PERSIST-HIDDEN-SERVICES',
    'PERSIST-AUTORUNS', 'PERSIST-WMI', 'PERSIST-IFEO', 'PERSIST-PORTPROXY', 'PERSIST-ACTIVE-SETUP', 'PERSIST-STAGED-TOOLS', 'REG-DANGEROUS-VALUES',
    'PROTO-WINLOGON', 'PROTO-LSA-PACKAGES', 'PROTO-DSRM-LOGON', 'ID-PRIV-GROUPS', 'ID-DCSYNC-ACL', 'ID-ADMINSDHOLDER-ACL', 'ID-RBCD', 'ID-SIDHISTORY',
    'AV-DEFENDER-ON', 'AV-EXCLUSIONS', 'AV-PASSIVE-MODE', 'FW-PROFILES', 'FW-SERVICES', 'FW-BROAD-ALLOW', 'FW-EGRESS-LOLBINS', 'DNS-PLUGIN-DLL',
    'SCORE-SERVICES', 'SCORE-ACCOUNTS', 'SCORE-DNS-RECORDS')

function Get-BwEvictAccounts($Ctx) {
    $p = $Ctx.Profile
    $svcUsers = @{}
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) { $n = "$($s.StartName)"; if ($n -and $n -notmatch '(?i)^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\)') { $svcUsers[(($n -split '\\')[-1] -split '@')[0].ToLower()] = $s.Name } }
    $keep = @(@($p.doNotRotate) + @($p.adminLock.keepDomainAdmins) | Where-Object { $_ })
    $team = @(Get-BwTeamAdmins)
    $spn = @{}; foreach ($u in @(Get-ADUser -LDAPFilter '(servicePrincipalName=*)' -Properties servicePrincipalName)) { $spn[$u.SamAccountName.ToLower()] = 1 }
    # Accounts created after drop flag (Bulwark session start) that are not Bulwark team admins: likely red team backdoors.
    $since = try { [datetime]::Parse((Get-BwSession).start) } catch { $null }
    $created = @{}; foreach ($u in @(Get-ADUser -Filter 'Enabled -eq $true' -Properties whenCreated)) { $created[$u.SamAccountName.ToLower()] = $u.whenCreated }
    foreach ($c in @(Get-BwRotationCandidates)) {
        $u = $c.user; $l = $u.ToLower()
        $why = $null
        $c.created = $(if ($created[$l]) { $created[$l].ToString('s') })
        $c.isNew = [bool]($since -and $created[$l] -and $created[$l] -gt $since -and $team -notcontains $u -and !$c.scored)
        if ($c.isNew -and !$c.current) { $c.default = $true; $c.note = "Created $($c.created), after drop flag, and not a Bulwark team admin: if your team did not make it, also tick it under 'Disable new accounts'."; $c.kind = 'new'; $c; continue }
        if ($c.scored) { $why = 'SCORING account: the scorer logs in with it. Rotate only together with a Quotient PCR submission.' }
        elseif ($c.candidate) { $why = 'Possible scoring account (seen logging in over WinRM from the scorer''s address, not confirmed). Confirm or reject it on the Passwords tab.' }
        elseif ($c.current) { $why = 'Your current login: change it yourself so you are not locked out.' }
        elseif ($keep -contains $u) { $why = 'Listed in profile (doNotRotate / adminLock.keepDomainAdmins): probably a service account used elsewhere.' }
        elseif ($svcUsers[$l]) { $why = "Runs the $($svcUsers[$l]) service on this DC: update the service with the new password if you rotate it." }
        elseif ($spn[$l] -or $u -match '(?i)^(svc|sql|srv|service|sa)[-_.]') { $why = 'Looks like a service account (SPN or svc- name): services on other machines may use this password.' }
        $c.default = -not $why
        $c.note = if ($why) { $why } elseif ($team -contains $u) { 'Bulwark team admin: give the owner the new password.' } else { '' }
        $c.kind = if ($c.scored) { 'scoring' } elseif ($why -and $why -match 'service') { 'service' } elseif ($team -contains $u) { 'team' } else { 'user' }
        $c
    }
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
            if ($s.kind -eq 'Interactive/RDP' -and "$($s.id)" -eq "$mySession") { $skip = 'your session' }
            elseif ($s.kind -eq 'WinRM' -and $scorers -contains $bare) { $skip = 'scoring account' }
            elseif ($s.kind -eq 'WinRM' -and $bare -eq $env:USERNAME) { $skip = 'your account' }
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
        krbtgt = [ordered]@{ lastSet = $(if ($k.PasswordLastSet) { $k.PasswordLastSet.ToString('s') }); dcs = @(Get-ADDomainController -Filter * | ForEach-Object HostName) }
        dcMachine = [ordered]@{ name = "$env:COMPUTERNAME`$"; lastSet = $(if ($dc.PasswordLastSet) { $dc.PasswordLastSet.ToString('s') }) }
        scoring = @(
            'AD WinRM: the scoring account is not rotated and its WinRM shells are left open; it authenticates with NTLM, which the krbtgt reset does not touch.',
            'DNS and ICMP: not affected by any step. Scored services are restarted and re-verified at the end.',
            'Other scored boxes: domain members lose their old Kerberos tickets after the krbtgt reset and silently get new ones; local scoring accounts on other boxes are untouched.',
            'Rotated users: submit the CSV on Quotient > PCR right away if any of them is used by a scored service on another box.')
    }
}

function Wait-BwKrbtgtReplicated([datetime]$After, [int]$Seconds = 90) {
    $dcs = @(Get-ADDomainController -Filter * | ForEach-Object HostName)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        $behind = @($dcs | Where-Object { $u = Get-ADUser krbtgt -Server $_ -Properties PasswordLastSet -ErrorAction SilentlyContinue; !$u -or $u.PasswordLastSet -lt $After.AddSeconds(-2) })
        if (!$behind.Count) { return @() }
        foreach ($d in $behind) { & repadmin.exe /syncall $d /AdeP 2>&1 | Out-Null }
        Start-Sleep -Seconds 5
    }
    $behind
}

function Reset-BwKrbtgt {
    # Two resets invalidate every forged (golden) and stolen TGT. The second waits until the first has reached every DC.
    $log = @()
    foreach ($round in 1, 2) {
        $t = Get-Date
        Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword (ConvertTo-SecureString (New-BwPassword 32) -AsPlainText -Force)
        $behind = @(Wait-BwKrbtgtReplicated $t)
        if ($behind.Count) { $log += "Reset $round done but not yet replicated to $($behind -join ', '). Run the second reset after replication (Evict again with only krbtgt ticked)."; return [ordered]@{ ok = $false; rounds = $round; log = $log } }
        $log += "Reset $round done and replicated to all DCs."
    }
    [ordered]@{ ok = $true; rounds = 2; log = $log }
}

function Reset-BwDcMachinePassword {
    # Invalidates silver tickets forged with the DC's machine key (and the old key ZeroLogon/DCSync would have stolen).
    $before = (Get-ADComputer $env:COMPUTERNAME -Properties pwdLastSet).pwdLastSet
    Write-BwJson ([ordered]@{ time = (Get-Date).ToString('o') }) (Get-BwPath 'dc-reset.json')   # Sentinel: this anonymous-looking 4742 is ours
    $log = @()
    try { Reset-ComputerMachinePassword -ErrorAction Stop; $log += 'Reset-ComputerMachinePassword succeeded.' } catch { $log += "Reset-ComputerMachinePassword: $($_.Exception.Message)" }
    Start-Sleep -Seconds 2
    $after = (Get-ADComputer $env:COMPUTERNAME -Properties pwdLastSet).pwdLastSet
    if ($after -eq $before) {
        $out = & nltest.exe "/sc_change_pwd:$((Get-ADDomain).DNSRoot)" 2>&1
        $log += "nltest /sc_change_pwd: $(($out | Select-Object -Last 2) -join ' ')"
        Start-Sleep -Seconds 2
        $after = (Get-ADComputer $env:COMPUTERNAME -Properties pwdLastSet).pwdLastSet
    }
    [ordered]@{ ok = ($after -ne $before); log = $log; lastSet = ([datetime]::FromFileTime($after)).ToString('s') }
}

function Invoke-BwEvict($A) {
    $ctx = Get-BwContext
    if (!$ctx.IsDC) { throw 'Not a domain controller.' }
    $steps = @($A.steps)
    $out = [ordered]@{ time = (Get-Date).ToString('o'); steps = [ordered]@{} }
    $pre = Invoke-BwProbes $ctx
    $out.preProbes = "$($pre.passed)/$($pre.total)"
    $note = { param($k, $v) $out.steps[$k] = $v }

    if ($steps -contains 'processes') {
        $r = @(foreach ($p in @($A.pids)) { try { $x = Invoke-BwResponse @{ op = 'kill'; pid = [int]$p }; "killed: $($x.title)" } catch { "pid ${p}: $($_.Exception.Message)" } })
        & $note 'processes' $r
    }
    if ($steps -contains 'sessions') {
        $scorers = @($ctx.Profile.scoringAccounts)
        $r = @(foreach ($s in @($A.sessions)) {
                if ($s.kind -eq 'WinRM' -and $scorers -contains ((("$($s.user)") -split '\\')[-1])) { "kept scoring session $($s.user)"; continue }
                try { $x = Invoke-BwResponse @{ op = 'logoff'; kind = $s.kind; id = $s.id; user = $s.user }; $x.title } catch { "$($s.kind) $($s.user): $($_.Exception.Message)" }
            })
        & $note 'sessions' $r
    }
    if ($steps -contains 'persistence') {
        $r = @(foreach ($id in @($A.checks)) {
                if ($script:BwEvictChecks -notcontains $id) { continue }
                try { $f = Invoke-BwFix -Id $id; "$id -> $($f.outcome): $($f.message)" } catch { "$id -> error: $($_.Exception.Message)" }
            })
        & $note 'persistence' $r
    }
    if ($steps -contains 'disable' -and @($A.disable).Count) {
        $protect = @(@($ctx.Profile.scoringAccounts) + @($ctx.Profile.protectedAccounts) + $env:USERNAME)
        $r = @(foreach ($u in @($A.disable)) {
                if ($protect -contains $u) { "kept $u (protected/scoring/you)"; continue }
                try {
                    $o = Get-ADUser -Identity $u
                    Disable-ADAccount -Identity $o
                    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'response'; checkId = 'LIVE'; title = "Disabled new account $u"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = 'done'; undo = @((Register-BwUndo ([ordered]@{ kind = 'adenabled'; dn = $o.DistinguishedName; old = $true }))) })
                    "disabled $u"
                } catch { "${u}: $($_.Exception.Message)" }
            })
        & $note 'disable' $r
    }
    if ($steps -contains 'passwords' -and @($A.users).Count) {
        $scorers = @($ctx.Profile.scoringAccounts)
        $users = @($A.users | Where-Object { $_ -and $_ -ne 'krbtgt' -and $_ -ne $env:USERNAME -and ($A.includeScoring -or $scorers -notcontains $_) })
        $rot = Invoke-BwPasswordRotation -Users $users -Length 16
        $out.passwords = $rot
        & $note 'passwords' (@("Rotated $($rot.count) account(s); CSV saved to $($rot.file)") + @($rot.failed))
    }
    if ($steps -contains 'krbtgt') {
        $k = Reset-BwKrbtgt
        & $note 'krbtgt' $k.log
        Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'fix'; checkId = 'ID-KRBTGT-AGE'; title = "krbtgt password reset x$($k.rounds)"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = $(if ($k.ok) { 'verified' } else { 'partial' }); message = ($k.log -join ' ') })
    }
    if ($steps -contains 'dcmachine') {
        $m = Reset-BwDcMachinePassword
        & $note 'dcmachine' (@($m.log) + @("DC machine password last set: $($m.lastSet) ($(if ($m.ok) { 'changed' } else { 'NOT changed' }))"))
        Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'fix'; checkId = 'EVICT'; title = 'DC machine account password reset'; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = $(if ($m.ok) { 'verified' } else { 'error' }); message = ($m.log -join ' ') })
    }
    # Always finish by making sure scored services are up, then compare scoring probes.
    $svc = Invoke-BwCheckTest (Get-BwCheckDef 'SCORE-SERVICES') $ctx
    if ($svc.status -eq 'fail') { try { Invoke-BwFix -Id 'SCORE-SERVICES' | Out-Null } catch {} }
    $post = Invoke-BwProbesSettled (Get-BwContext) $pre
    $out.postProbes = "$($post.passed)/$($post.total)"
    $out.regressions = @(Compare-BwProbes $pre $post)
    $out.ok = !$out.regressions.Count
    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'evict'; checkId = 'EVICT'; title = "Evict red team: $(@($out.steps.Keys) -join ', ')"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = $(if ($out.ok) { 'verified' } else { 'regression' }); message = "Scoring probes $($out.preProbes) before, $($out.postProbes) after." + $(if ($out.regressions.Count) { ' Regressed: ' + (@($out.regressions | ForEach-Object name) -join '; ') } else { '' }) })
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
