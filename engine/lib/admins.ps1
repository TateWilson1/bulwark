# Admin group lock (Restricted Groups in a dedicated GPO) and team admin accounts.
#
# The lock writes the exact membership of each privileged group into "Bulwark - Admin Group Lock" (linked, Enforced,
# to the Domain Controllers OU). With the reprocessing setting in "Bulwark - DC Hardening" the DC re-applies it every
# Group Policy refresh (5 minutes), so a backdoor admin the Red Team adds is removed automatically. Accounts that are
# removed from a group keep existing and keep working; they just lose the admin rights.

$script:BwLockGpoName = 'Bulwark - Admin Group Lock'
$script:BwSecCse = '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
$script:BwLockGroups = @(
    @{ name = 'Domain Admins'; rid = 512 }, @{ name = 'Enterprise Admins'; rid = 519 }, @{ name = 'Schema Admins'; rid = 518 },
    @{ name = 'Administrators'; sid = 'S-1-5-32-544' }, @{ name = 'Account Operators'; sid = 'S-1-5-32-548' }, @{ name = 'Server Operators'; sid = 'S-1-5-32-549' },
    @{ name = 'Print Operators'; sid = 'S-1-5-32-550' }, @{ name = 'Backup Operators'; sid = 'S-1-5-32-551' }, @{ name = 'Group Policy Creator Owners'; rid = 520 },
    @{ name = 'Key Admins'; rid = 526 }, @{ name = 'Enterprise Key Admins'; rid = 527 }, @{ name = 'DnsAdmins' }
)
$script:BwTeamAdminTag = 'Bulwark team admin'

function Get-BwLockGroupSid($Ctx, $G) {
    if ($G.sid) { return $G.sid }
    if ($G.rid) { return "$($Ctx.Domain.DomainSID.Value)-$($G.rid)" }
    $o = Get-ADGroup -Filter "Name -eq '$($G.name)'" -ErrorAction SilentlyContinue
    if ($o) { "$($o.SID.Value)" }
}

function Get-BwTeamAdmins { @(Get-ADUser -Filter "Description -like '$($script:BwTeamAdminTag)*'" -Properties Description, Enabled | ForEach-Object SamAccountName) }

function Get-BwAdminLockDefaults($Ctx) {
    $exists = { param($n) [bool](Get-ADObject -Filter "sAMAccountName -eq '$n'" -ErrorAction SilentlyContinue) }
    $extra = @()
    $cfg = $Ctx.Profile.adminLock
    if ($cfg -and $cfg.keepDomainAdmins) { $extra = @($cfg.keepDomainAdmins) }
    $da = @(@('Administrator') + @(Get-BwTeamAdmins) + $extra | Where-Object { $_ -and (& $exists $_) } | Select-Object -Unique)
    @{
        'Domain Admins' = $da; 'Enterprise Admins' = @('Administrator'); 'Schema Admins' = @('Administrator')
        'Administrators' = @('Administrator', 'Domain Admins', 'Enterprise Admins'); 'Group Policy Creator Owners' = @('Administrator')
    }
}

function Get-BwAdminLockSaved {
    $s = Read-BwJson (Get-BwPath 'adminlock.json')
    $h = @{}
    if ($s -and $s.groups) { foreach ($p in $s.groups.PSObject.Properties) { $h[$p.Name] = @($p.Value | Where-Object { $_ }) } }
    $h
}

function Get-BwAdminLockPlan {
    $ctx = Get-BwContext
    if (!$ctx.IsDC) { throw 'Not a domain controller.' }
    $saved = Get-BwAdminLockSaved; $defaults = Get-BwAdminLockDefaults $ctx
    $gpo = Get-GPO -Name $script:BwLockGpoName -ErrorAction SilentlyContinue
    $groups = @(foreach ($g in $script:BwLockGroups) {
            $sid = Get-BwLockGroupSid $ctx $g; if (!$sid) { continue }
            $members = @(try { Get-ADGroupMember -Identity $sid -ErrorAction Stop } catch { })
            $keep = if ($saved.ContainsKey($g.name)) { @($saved[$g.name]) } elseif ($defaults.ContainsKey($g.name)) { @($defaults[$g.name]) } else { @() }
            [ordered]@{
                group = $g.name; sid = $sid; keep = @($keep)
                members = @($members | ForEach-Object { [ordered]@{ name = $_.SamAccountName; sid = "$($_.SID.Value)"; type = "$($_.objectClass)"; keep = (@($keep) -contains $_.SamAccountName) } })
            }
        })
    [ordered]@{
        groups = $groups; teamAdmins = @(Get-BwTeamAdmins); me = $env:USERNAME; saved = [bool]$saved.Count
        gpo = $(if ($gpo) { $l = @((Get-GPInheritance -Target $ctx.Domain.DomainControllersContainer).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id }); [ordered]@{ exists = $true; linked = [bool]$l.Count; enforced = ($l.Count -and "$($l[0].Enforced)" -eq 'True'); modified = $gpo.ModificationTime.ToString('s') } } else { [ordered]@{ exists = $false } })
    }
}

function Get-BwGptTmplPath($Ctx, $Gpo) { Join-Path (Get-SmbShare -Name SYSVOL).Path "$($Ctx.Domain.DNSRoot)\Policies\{$($Gpo.Id)}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf" }

function Restore-BwGptTmpl($R) {
    $ctx = Get-BwContext; $gpo = Get-GPO -Guid $R.guid -ErrorAction SilentlyContinue
    if (!$gpo) { return }
    $p = Get-BwGptTmplPath $ctx $gpo
    if ($R.old) { [IO.File]::WriteAllBytes($p, [Convert]::FromBase64String($R.old)) } elseif (Test-Path $p) { Remove-Item $p -Force }
    Update-BwGpoVersion $ctx $gpo $script:BwSecCse
    & gpupdate.exe /target:computer /force /wait:120 | Out-Null
}

# $Groups: hashtable/object of group name -> account or group names to keep. Groups not listed are emptied.
function Set-BwAdminLock($Groups, [switch]$AllowSelfRemoval) {
    $ctx = Get-BwContext
    if (!$ctx.IsDC) { throw 'Not a domain controller.' }
    $want = @{}
    if ($Groups -is [hashtable]) { foreach ($k in $Groups.Keys) { $want[$k] = @($Groups[$k] | Where-Object { $_ }) } }
    else { foreach ($p in $Groups.PSObject.Properties) { $want[$p.Name] = @($p.Value | Where-Object { $_ }) } }
    # Resolve every name first. A name that no longer exists (an account deleted since the list was saved) cannot be kept
    # anyway: it is dropped from the list and reported instead of blocking the whole lock. The checks below still refuse to
    # leave Domain Admins without a user or Administrators without Domain Admins.
    $resolved = @{}; $errors = @(); $dropped = @()
    foreach ($g in $want.Keys) {
        $resolved[$g] = @(foreach ($n in $want[$g]) {
                $o = Get-ADObject -Filter "sAMAccountName -eq '$($n -replace "'", "''")'" -Properties objectSid, objectClass -ErrorAction SilentlyContinue | Select-Object -First 1
                if (!$o) { $dropped += "${g}: '$n' (no longer exists)"; continue }
                [ordered]@{ name = $n; sid = "$($o.objectSid.Value)"; dn = $o.DistinguishedName; cls = "$($o.objectClass)" }
            })
    }
    if ($errors.Count) { throw "Nothing changed. $($errors -join '; ')" }
    $da = @($resolved['Domain Admins'] | Where-Object { $_.cls -eq 'user' })
    if (!$da.Count) { throw 'Nothing changed. Domain Admins must keep at least one user account.' }
    if (!(@($resolved['Administrators'] | ForEach-Object name) -contains 'Domain Admins')) { throw 'Nothing changed. Administrators must keep Domain Admins, or every admin loses rights on the DC.' }
    if (!$AllowSelfRemoval -and $env:USERNAME -ne 'SYSTEM' -and !($da | Where-Object { $_.name -eq $env:USERNAME })) { throw "Nothing changed. Your own account ($env:USERNAME) is not in the Domain Admins keep list; add it or log in as an account that is." }

    $undo = @()
    # Members that will be removed, recorded first so an undo re-adds them after the GPO is taken away.
    $removed = @()
    foreach ($g in $script:BwLockGroups) {
        $sid = Get-BwLockGroupSid $ctx $g; if (!$sid) { continue }
        $keepSids = @($resolved[$g.name] | ForEach-Object sid)
        $grp = Get-ADGroup -Identity $sid
        foreach ($m in @(Get-ADGroupMember -Identity $sid -ErrorAction SilentlyContinue)) {
            if ($keepSids -notcontains "$($m.SID.Value)") { $undo += (Register-BwUndo ([ordered]@{ kind = 'groupmember'; group = $grp.DistinguishedName; member = $m.distinguishedName; name = "$($g.name): $($m.SamAccountName)" })); $removed += "$($g.name): $($m.SamAccountName)" }
        }
    }
    # Scoring accounts losing admin rights keep WinRM through Remote Management Users, or their scoring rounds would fail.
    $scorers = @($ctx.Profile.scoringAccounts | ForEach-Object { "$_".ToLower() })
    $losing = @($removed | ForEach-Object { ($_ -split ': ', 2)[1] } | Where-Object { $scorers -contains "$_".ToLower() } | Select-Object -Unique)
    if ($losing.Count) { $undo = @(Grant-BwScorerWinRM $losing) + $undo }
    $gpo = Get-GPO -Name $script:BwLockGpoName -ErrorAction SilentlyContinue
    $created = $false
    if (!$gpo) { $gpo = New-GPO -Name $script:BwLockGpoName -Comment 'Created by Bulwark. Restricted Groups: exact membership of privileged groups on domain controllers, re-applied every refresh. Edit it from Bulwark > Passwords & admins.'; $created = $true }
    $path = Get-BwGptTmplPath $ctx $gpo
    $old = if (Test-Path $path) { [Convert]::ToBase64String([IO.File]::ReadAllBytes($path)) } else { $null }
    $lines = @('[Unicode]', 'Unicode=yes', '[Version]', 'signature="$CHICAGO$"', 'Revision=1', '[Group Membership]')
    foreach ($g in $script:BwLockGroups) {
        $sid = Get-BwLockGroupSid $ctx $g; if (!$sid) { continue }
        $lines += "*${sid}__Memberof ="
        $lines += "*${sid}__Members = " + (@($resolved[$g.name] | ForEach-Object { "*$($_.sid)" }) -join ',')
    }
    New-Item -ItemType Directory -Path (Split-Path $path) -Force | Out-Null
    [IO.File]::WriteAllText($path, ($lines -join "`r`n") + "`r`n", [Text.Encoding]::Unicode)
    Update-BwGpoVersion $ctx $gpo $script:BwSecCse
    if ($created) { $undo += (Register-BwUndo ([ordered]@{ kind = 'gpo-created'; guid = "$($gpo.Id)"; name = $script:BwLockGpoName })) }
    else { $undo += (Register-BwUndo ([ordered]@{ kind = 'gpo-gpttmpl'; guid = "$($gpo.Id)"; old = $old; name = $script:BwLockGpoName })) }
    $link = @(Set-BwGpoLinked $ctx $gpo 'DC')
    if (!$created) { $undo += $link }
    $saveObj = [ordered]@{ time = (Get-Date).ToString('o'); by = "$env:USERDOMAIN\$env:USERNAME"; groups = [ordered]@{} }
    foreach ($g in $script:BwLockGroups) { $saveObj.groups[$g.name] = @($resolved[$g.name] | ForEach-Object name) }
    Write-BwJson $saveObj (Get-BwPath 'adminlock.json')
    & gpupdate.exe /target:computer /force /wait:120 | Out-Null
    # Verify the DC actually enforced it.
    $drift = @(Get-BwAdminLockDrift $ctx)
    $entry = [ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'fix'; checkId = 'ID-ADMIN-LOCK'; title = 'Locked privileged group membership'; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"
        outcome = $(if ($drift.Count) { 'applied-unverified' } else { 'verified' }); message = "Removed: $(if ($removed.Count) { $removed -join '; ' } else { 'nobody' }). $(if ($drift.Count) { 'Not yet enforced: ' + ($drift -join '; ') })"; undo = $undo
    }
    Add-BwJournal $entry
    [ordered]@{ journalId = $entry.journalId; removed = $removed; drift = $drift; gpo = $script:BwLockGpoName; dropped = $dropped }
}

# Differences between the saved lock and real membership (empty = enforced).
function Get-BwAdminLockDrift($Ctx) {
    $saved = Get-BwAdminLockSaved
    if (!$saved.Count) { return }
    foreach ($g in $script:BwLockGroups) {
        $sid = Get-BwLockGroupSid $Ctx $g; if (!$sid) { continue }
        $keep = @($saved[$g.name])
        $have = @(Get-ADGroupMember -Identity $sid -ErrorAction SilentlyContinue | ForEach-Object SamAccountName)
        foreach ($x in $have) { if ($keep -notcontains $x) { "$($g.name) has extra member $x" } }
        foreach ($x in $keep) { if ($have -notcontains $x) { "$($g.name) is missing $x" } }
    }
}

function New-BwTeamAdmin([string]$Name, [int]$Length = 16) {
    $ctx = Get-BwContext
    if (!$ctx.IsDC) { throw 'Not a domain controller.' }
    if ($Name -notmatch '^[A-Za-z][A-Za-z0-9._-]{2,19}$') { throw 'Use 3-20 letters, digits, dot, dash or underscore, starting with a letter.' }
    if (Get-ADObject -Filter "sAMAccountName -eq '$Name'") { throw "'$Name' already exists." }
    $pw = New-BwPassword ([Math]::Max(14, $Length))
    # The password is saved and the change journaled BEFORE anything that could fail, so Sentinel labels the resulting
    # "account created / added to Domain Admins" events as ours and the password is never lost.
    $file = Get-BwPath "secrets\team-admin-$Name-$((Get-Date).ToString('yyyyMMdd-HHmmss')).csv"
    [IO.File]::WriteAllText($file, "$Name,$pw`r`n", (New-Object Text.UTF8Encoding($false)))
    $entry = [ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'response'; checkId = 'ID-ADMIN-LOCK'; title = "Created team admin $Name"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = 'done'; message = "Domain Admin $Name created; password saved to $file." }
    Add-BwJournal $entry
    New-ADUser -Name $Name -SamAccountName $Name -UserPrincipalName "$Name@$($ctx.Domain.DNSRoot)" -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -Enabled $true -Description "$($script:BwTeamAdminTag) (created $((Get-Date).ToString('yyyy-MM-dd HH:mm')) by $env:USERNAME)"
    $u = Get-ADUser -Identity $Name
    Add-ADGroupMember -Identity "$($ctx.Domain.DomainSID.Value)-512" -Members $u
    $undo = @((Register-BwUndo ([ordered]@{ kind = 'aduser-created'; sid = "$($u.SID.Value)"; name = $Name })))
    # Keep the lock in step, otherwise the next refresh would strip the new admin straight back out.
    $locked = $false
    $saved = Get-BwAdminLockSaved
    if ($saved.Count -or (Get-GPO -Name $script:BwLockGpoName -ErrorAction SilentlyContinue)) {
        $plan = if ($saved.Count) { $saved } else { Get-BwAdminLockDefaults $ctx }
        $plan['Domain Admins'] = @(@($plan['Domain Admins']) + $Name | Select-Object -Unique)
        try { Set-BwAdminLock $plan -AllowSelfRemoval | Out-Null; $locked = $true }
        catch { $lockError = $_.Exception.Message }
    }
    [ordered]@{ user = $Name; password = $pw; file = $file; locked = $locked; lockError = $lockError; journalId = $entry.journalId }
}

Add-BwCheck @{
    Id = 'ID-ADMIN-LOCK'; Title = 'Privileged group membership is locked by Group Policy'; Category = 'Identity'; Severity = 'high'; Phase = 2
    Scoring = 'low'; ScoringNote = 'Only changes who is an administrator. Scoring accounts are not in these groups (the AD WinRM check uses its own group). Removed accounts keep working as normal users.'
    Attack = @('T1098', 'T1078.002')
    Description = 'Restricted Groups in "Bulwark - Admin Group Lock" set the exact members of Domain Admins, Enterprise Admins, Schema Admins, Administrators, the Operators groups, DnsAdmins and Key Admins. Every refresh (5 minutes on a DC) removes anyone the Red Team added. Choose who stays on Passwords & admins.'
    Manual = 'Passwords & admins > Admin group lock: tick who stays an admin, then Lock. To add an admin later, add them there (adding directly in AD is undone at the next refresh).'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $gpo = Get-GPO -Name $script:BwLockGpoName -ErrorAction SilentlyContinue
        if (!$gpo) { return New-BwResult -Status warn -Summary 'Admin groups are not locked; a backdoor admin stays until someone notices.' }
        $bad = @()
        $l = @((Get-GPInheritance -Target $Ctx.Domain.DomainControllersContainer).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id })
        if (!$l.Count -or "$($l[0].Enabled)" -ne 'True') { $bad += 'Lock GPO is not linked to Domain Controllers' } elseif ("$($l[0].Enforced)" -ne 'True') { $bad += 'Lock GPO link is not Enforced' }
        $bad += @(Get-BwAdminLockDrift $Ctx)
        if ($bad.Count) { New-BwResult -Status fail -Summary 'Admin group lock is not fully enforced (Group Policy refreshes every 5 minutes; run gpupdate /force to apply now).' -Items $bad }
        else { New-BwResult -Status pass -Summary 'Privileged groups match the lock.' -Items @(foreach ($p in (Get-BwAdminLockSaved).GetEnumerator()) { if (@($p.Value).Count) { "$($p.Key): $(@($p.Value) -join ', ')" } }) }
    }
}
