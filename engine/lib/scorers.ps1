# Scoring-account discovery. Quotient's WinRM check logs in with a RANDOM row of a credential list each round, so the
# accounts the scorer uses are not known up front. Every WinRM login is logged on the DC (WinRM/Operational 169, with the
# source address in Security 4624), so Bulwark watches for them. The log cannot prove WHO made an addressless NTLM logon (a Red
# Team evil-winrm session looks the same), so observed accounts are only CANDIDATES: they are left out of default password
# rotation, but they are never protected from detection, re-enabled, unlocked or granted WinRM until the team confirms them
# (or lists them in profile.json scoringAccounts).

$script:BwRmuSid = 'S-1-5-32-580'   # BUILTIN\Remote Management Users: lets a non-admin use the default WinRM endpoint

function Get-BwScorerDb {
    $d = Read-BwJson (Get-BwPath 'scorers.json')
    $db = @{ lastScan = $null; users = @{}; rejected = @(); confirmed = @(); ipSeen = @{} }
    if ($d) {
        $db.lastScan = $d.lastScan; $db.rejected = @($d.rejected | Where-Object { $_ }); $db.confirmed = @($d.confirmed | Where-Object { $_ })
        foreach ($i in @($d.ipSeen.PSObject.Properties)) { $db.ipSeen[$i.Name] = [int]$i.Value }
        foreach ($p in @($d.users.PSObject.Properties)) {
            $ips = @{}; foreach ($i in @($p.Value.ips.PSObject.Properties)) { $ips[$i.Name] = [int]$i.Value }
            $db.users[$p.Name] = @{ first = $p.Value.first; last = $p.Value.last; count = [int]$p.Value.count; ips = $ips }
        }
    }
    $db
}

function Save-BwScorerDb($Db) {
    $users = [ordered]@{}
    foreach ($k in @($Db.users.Keys | Sort-Object)) { $u = $Db.users[$k]; $users[$k] = [ordered]@{ first = $u.first; last = $u.last; count = $u.count; ips = $u.ips } }
    Write-BwJson ([ordered]@{ lastScan = $Db.lastScan; users = $users; rejected = @($Db.rejected); confirmed = @($Db.confirmed); ipSeen = $Db.ipSeen }) (Get-BwPath 'scorers.json')
}

function Update-BwObservedScorers($Ctx) { Invoke-BwLocked 'scorers' { Update-BwObservedScorersCore $Ctx } }

function Update-BwObservedScorersCore($Ctx) {
    # WinRM over HTTP leaves a recognisable logon: type 3, NTLM, NtLmSsp, and NO source address (http.sys does not pass it).
    # SMB and other NTLM network logons carry the client address, so they are not counted. The scorer's address is taken from
    # the connections to the WinRM port itself (they linger in TIME_WAIT for minutes).
    if (!$Ctx) { $Ctx = Get-BwContext }
    $db = Get-BwScorerDb
    $since = if ($db.lastScan) { [datetime]::Parse($db.lastScan).AddSeconds(-10) } else { (Get-Date).AddHours(-24) }
    $now = Get-Date
    $nets = @(Get-BwInternalNets $Ctx)
    $ips = @(Get-NetTCPConnection -LocalPort 5985, 5986 -ErrorAction SilentlyContinue | Where-Object { $_.State -ne 'Listen' } | ForEach-Object { "$($_.RemoteAddress)" -replace '^::ffff:' } |
            Where-Object { $_ -and !(Test-BwIpInternal $_ $nets) } | Select-Object -Unique)
    foreach ($ip in $ips) { $db.ipSeen[$ip] = [int]$db.ipSeen[$ip] + 1 }
    $tag = if ($ips.Count -eq 1) { $ips[0] } elseif ($ips.Count) { 'several: ' + ($ips -join '/') } else { 'unknown' }
    foreach ($e in @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $since } -MaxEvents 20000 -ErrorAction Stop } catch { @() })) {
        $x = [xml]$e.ToXml(); $h = @{}; foreach ($dd in $x.Event.EventData.Data) { $h[$dd.Name] = "$($dd.'#text')" }
        if ($h.LogonType -ne '3' -or $h.AuthenticationPackageName -ne 'NTLM' -or $h.IpAddress -notin '-', '' -or $h.TargetUserName -match '\$$' -or $h.TargetUserName -in 'ANONYMOUS LOGON', '') { continue }
        $k = $h.TargetUserName.ToLower()
        if (!$db.users[$k]) { $db.users[$k] = @{ first = $e.TimeCreated.ToString('o'); last = $e.TimeCreated.ToString('o'); count = 0; ips = @{} } }
        $u = $db.users[$k]; $u.count++
        if ($e.TimeCreated -gt [datetime]::Parse($u.last)) { $u.last = $e.TimeCreated.ToString('o') }
        if ($e.TimeCreated -lt [datetime]::Parse($u.first)) { $u.first = $e.TimeCreated.ToString('o') }
        # The current WinRM connections only say who is connected NOW (TIME_WAIT lingers a few minutes). Older logons, e.g. the
        # 24-hour backfill on the first run, cannot be tied to an address: they are recorded as 'unknown', never as the scorer.
        $t = if (($now - $e.TimeCreated).TotalMinutes -le 4) { $tag } else { 'unknown' }
        $u.ips[$t] = [int]$u.ips[$t] + 1
    }
    $db.lastScan = $now.ToString('o')
    Save-BwScorerDb $db
    $db
}

function Get-BwScorerIps($Ctx, $Db) {
    # profile.quotient.scorerIps wins; otherwise the outside address seen most on the WinRM port (the scorer connects every round).
    $cfg = @($Ctx.Profile.quotient.scorerIps | Where-Object { $_ }); if ($cfg.Count) { return $cfg }
    $top = $Db.ipSeen.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1
    if ($top -and $top.Value -ge 1) { @($top.Name) } else { @() }
}

function Get-BwObservedScorers($Ctx) {
    # CANDIDATE scoring accounts: logged in over WinRM-HTTP while only the scorer's address was connected to the WinRM port.
    # An account whose logins were only ever seen with no outside connection ('unknown') or alongside several addresses is not
    # a candidate: nothing ties those logons to the scorer. Accounts the team marked "not a scorer" are excluded.
    $db = Get-BwScorerDb
    $ips = @(Get-BwScorerIps $Ctx $db)
    if (!$ips.Count) { return @() }
    @(foreach ($k in $db.users.Keys) {
            $u = $db.users[$k]
            $fromScorer = @($u.ips.Keys | Where-Object { $ips -contains $_ })
            $other = @($u.ips.Keys | Where-Object { $_ -ne 'unknown' -and $ips -notcontains $_ -and $_ -notlike 'several:*' })
            if ($db.rejected -notcontains $k -and $fromScorer.Count -and !$other.Count) { $k }
        })
}

function Get-BwConfirmedScorers {
    # Accounts the team confirmed in the console. Only these (plus profile.json scoringAccounts) are trusted as scoring accounts.
    $db = Get-BwScorerDb
    @($db.confirmed | Where-Object { $_ -and $db.rejected -notcontains $_ })
}

function Get-BwScorerReport {
    $ctx = Get-BwContext
    $db = Update-BwObservedScorers $ctx
    $ips = @(Get-BwScorerIps $ctx $db)
    $access = @(Get-BwWinRMAccessGaps $ctx)
    $cands = @(Get-BwObservedScorers $ctx)
    $trusted = @($ctx.Profile.scoringAccounts | ForEach-Object { "$_".ToLower() })
    [ordered]@{
        scorerIps = $ips; configured = @($ctx.Profile.configuredScoringAccounts | Where-Object { $_ }); rejected = @($db.rejected); confirmed = @($db.confirmed)
        users = @(foreach ($k in @($db.users.Keys | Sort-Object)) {
                $u = $db.users[$k]
                [ordered]@{ user = $k; count = $u.count; first = $u.first; last = $u.last; ips = @($u.ips.Keys | ForEach-Object { "$_ ($($u.ips[$_]))" })
                    scorer = ($trusted -contains $k); candidate = (($cands -contains $k) -and ($trusted -notcontains $k)); gap = @($access | Where-Object { $_.user -eq $k } | ForEach-Object why) -join '; ' }
            })
    }
}

function Set-BwScorerRejected([string]$User, [bool]$Rejected) {
    # Ticked in the console = confirmed scoring account (trusted everywhere); unticked = not a scorer.
    Invoke-BwLocked 'scorers' {
        $db = Get-BwScorerDb
        $l = $User.ToLower()
        $db.rejected = @(@($db.rejected | Where-Object { $_ -ne $l }) + $(if ($Rejected) { $l }))
        $db.confirmed = @(@($db.confirmed | Where-Object { $_ -ne $l }) + $(if (!$Rejected) { $l }))
        Save-BwScorerDb $db
    }
    Get-BwScorerReport
}

function Test-BwWinRMAllowed($User) {
    # Default endpoint: Administrators or Remote Management Users (nested membership counts).
    $u = Get-ADUser -Identity $User -Properties Enabled, LockedOut -ErrorAction Stop
    $all = @(Get-ADGroup -LDAPFilter "(member:1.2.840.113556.1.4.1941:=$($u.DistinguishedName))" | ForEach-Object { "$($_.SID.Value)" })   # transitive membership
    $admin = $all -contains 'S-1-5-32-544'
    $rmu = $all -contains $script:BwRmuSid
    $epOk = $false
    $w = @((Get-BwProfile).scored | Where-Object { $_.id -eq 'winrm' })[0]
    if ($w -and $w.endpointGroup) { $g = Get-ADGroup -Filter "Name -eq '$($w.endpointGroup)'" -ErrorAction SilentlyContinue; if ($g -and $all -contains "$($g.SID.Value)") { $epOk = $true } }
    [pscustomobject]@{ user = $u.SamAccountName; enabled = $u.Enabled; locked = $u.LockedOut; admin = $admin; rmu = $rmu; endpoint = $epOk; winrm = ($admin -or $epOk -or ($rmu -and (Test-BwRmuShellAccess))) }
}

function Get-BwWinRMAccessGaps($Ctx) {
    foreach ($n in @($Ctx.Profile.scoringAccounts | Where-Object { $_ } | Select-Object -Unique)) {
        try {
            $t = Test-BwWinRMAllowed $n
            $why = @()
            if (!$t.enabled) { $why += 'disabled' }
            if ($t.locked) { $why += 'locked out' }
            if (!$t.winrm) { $why += $(if ($t.rmu) { 'in Remote Management Users, but the WinRM service does not let that group run commands (Quotient uses the WinRM shell)' } else { 'not allowed to use WinRM (not an admin, not in Remote Management Users)' }) }
            if ($why.Count) { [pscustomobject]@{ user = $t.user; why = ($why -join ', '); enabled = $t.enabled; locked = $t.locked; winrm = $t.winrm } }
        } catch { [pscustomobject]@{ user = $n; why = 'account not found'; enabled = $false; locked = $false; winrm = $false } }
    }
    # The group-wide right: losing it locks out every non-admin scorer account at once while WinRM itself still answers.
    # Restoring it grants nobody anything new (only accounts already in the group), so it is safe to repair automatically.
    if ((Test-BwRmuNeeded) -and !(Test-BwRmuShellAccess)) {
        [pscustomobject]@{ user = 'Remote Management Users'; why = 'the group can no longer run commands over WinRM (its entry is missing from the WinRM root SDDL): every non-admin scorer account in it fails to log in'; enabled = $true; locked = $false; winrm = $false; rmuShell = $true }
    }
}

function Test-BwRmuNeeded {
    # Remote Management Users has enabled user members: the scorer's random non-admin accounts depend on the group's WinRM right.
    [bool]@(Get-ADGroupMember -Identity $script:BwRmuSid -Recursive -ErrorAction SilentlyContinue | Where-Object { $_.objectClass -eq 'user' }).Count
}

function Test-BwRmuShellAccess {
    "$((Get-Item WSMan:\localhost\Service\RootSDDL).Value)" -match '\(A;;[A-Z]*G[AX][A-Z]*;;;(S-1-5-32-580|RM)\)'
}

function Grant-BwRmuShellAccess {
    # Lets Remote Management Users run commands through the WinRM shell (what Quotient's WinRM check uses). Returns an undo record.
    if (Test-BwRmuShellAccess) { return }
    $old = "$((Get-Item WSMan:\localhost\Service\RootSDDL).Value)"
    $new = $old -replace '^(O:[^D]*D:P?)', '$1(A;;GXGR;;;S-1-5-32-580)'
    Set-Item WSMan:\localhost\Service\RootSDDL -Value $new -Force
    (Register-BwUndo ([ordered]@{ kind = 'wsman'; path = 'WSMan:\localhost\Service\RootSDDL'; old = $old }))
}

function Grant-BwScorerWinRM([string[]]$Users) {
    # Keeps scoring accounts able to log in over WinRM without admin rights. Returns undo records.
    $rmu = Get-ADGroup -Identity $script:BwRmuSid
    if (@($Users | Where-Object { $_ }).Count) { Grant-BwRmuShellAccess }
    $have = @(Get-ADGroupMember -Identity $rmu | ForEach-Object { "$($_.SamAccountName)".ToLower() })
    foreach ($n in @($Users | Where-Object { $_ } | Select-Object -Unique)) {
        if ($have -contains $n.ToLower()) { continue }
        $u = Get-ADUser -Identity $n -ErrorAction SilentlyContinue
        if (!$u) { continue }
        Add-ADGroupMember -Identity $rmu -Members $u
        (Register-BwUndo ([ordered]@{ kind = 'groupmember-added'; group = $rmu.DistinguishedName; member = $u.DistinguishedName; name = "Remote Management Users: $n" }))
    }
}

Add-BwCheck @{
    Id = 'SCORE-SCORER-ACCESS'; Title = 'Accounts the scorer logs in with can still use WinRM'; Category = 'Scoring'; Severity = 'critical'; Phase = 0
    Scoring = 'none'; Review = $true; Attack = @('T1531')
    Description = 'Quotient''s WinRM check logs in with a random account from its credential list every round, so any domain user may be a scoring account. Bulwark lists accounts it sees logging in over WinRM from the scorer''s address as candidates on the Passwords tab; a Red Team WinRM session can look the same, so only accounts in profile.json scoringAccounts or ticked there as confirmed are restored. Each must be enabled, unlocked, and in Administrators or Remote Management Users, or that round''s check fails.'
    Manual = 'Add-ADGroupMember "Remote Management Users" <user>; Unlock-ADAccount <user>; Enable-ADAccount <user>. If you change a scoring account''s password, submit it on Quotient > PCR right away.'
    FixLabel = 'Restore WinRM access'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $db = Update-BwObservedScorers $Ctx
        $obs = @(Get-BwObservedScorers $Ctx)
        $gaps = @(Get-BwWinRMAccessGaps $Ctx)
        $cand = @($obs | Where-Object { @($Ctx.Profile.scoringAccounts) -notcontains $_ })
        $info = @("Scoring accounts (configured or confirmed): $(@($Ctx.Profile.scoringAccounts | Select-Object -Unique) -join ', ')", "Unconfirmed candidates from WinRM logins (not restored until confirmed on the Passwords tab): $(if ($cand.Count) { $cand -join ', ' } else { 'none' })")
        if ($gaps.Count) { New-BwResult -Status fail -Summary "$($gaps.Count) scoring account(s) cannot use WinRM." -Items (@($gaps | ForEach-Object { "$($_.user): $($_.why)" }) + $info) -Data @($gaps | ForEach-Object { [ordered]@{ user = $_.user; rmuShell = [bool]$_.rmuShell; enabled = $_.enabled; locked = $_.locked; winrm = $_.winrm } }) }
        else { New-BwResult -Status pass -Summary "$(@($Ctx.Profile.scoringAccounts | Select-Object -Unique).Count) scoring account(s) can log in over WinRM." -Items $info }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($g in @($Result.data)) {
            if ($g.rmuShell) { $undo += @(Grant-BwRmuShellAccess); continue }
            $u = Get-ADUser -Identity $g.user -Properties Enabled, LockedOut -ErrorAction SilentlyContinue
            if (!$u) { continue }
            if (!$u.Enabled) { Enable-ADAccount $u; $undo += (Register-BwUndo ([ordered]@{ kind = 'adenabled'; dn = $u.DistinguishedName; old = $false })) }
            if ($u.LockedOut) { Unlock-ADAccount $u }
            if (!$g.winrm) { $undo += @(Grant-BwScorerWinRM @($g.user)) }
        }
        @{ undo = $undo; message = "Restored WinRM access for $(@($Result.data).Count) scoring account(s) (Remote Management Users, enabled, unlocked)." }
    }
}
