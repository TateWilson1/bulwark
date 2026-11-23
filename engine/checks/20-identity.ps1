# Identity: credentials, privileged groups, Kerberos abuse paths, dangerous directory ACLs.

Add-BwCheck @{
    Id = 'ID-DEFAULT-PASSWORDS'; Title = 'Admin and packet-default accounts have new passwords'; Category = 'Accounts & Kerberos'; Severity = 'critical'; Phase = 1
    Scoring = 'medium'; ScoringNote = 'Changing a password the scorer uses (e.g. the WinRM account) breaks that check until you submit the new value on the Quotient PCR tab. Do not change the account you are logged in with from the lab bridge.'
    Attack = @('T1078.001', 'T1078.002')
    Description = 'Every team starts with the published sysadmin:Changeme1! style credentials, and the Red Team knows them. Any enabled privileged account whose password was last set before the competition session started is treated as unchanged.'
    Manual = "1. Set-ADAccountPassword -Identity <user> -Reset -NewPassword (Read-Host -AsSecureString)`n2. For any account the scorer uses, immediately submit 'username,password' on Quotient > PCR.`n3. Record new passwords on paper (printed materials are allowed; electronic media are not).`n4. Use 'Mark drop flag' in the console at competition start so this check measures from the right time."
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $start = $Ctx.SessionStart
        $names = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)
        foreach ($n in @($Ctx.Profile.packetDefaultAccounts)) { [void]$names.Add($n) }
        foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Administrators', 'Schema Admins') {
            try { foreach ($m in @(Get-ADGroupMember -Identity $g -Recursive -ErrorAction Stop | Where-Object objectClass -eq 'user')) { [void]$names.Add($m.SamAccountName) } } catch {}
        }
        $users = @(Get-BwUsers $Ctx | Where-Object { $_.Enabled -and $names.Contains($_.SamAccountName) })
        $stale = @($users | Where-Object { !$_.PasswordLastSet -or $_.PasswordLastSet -lt $start })
        $items = @($stale | ForEach-Object { "$($_.SamAccountName): last set $(if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('yyyy-MM-dd HH:mm') } else { 'never' })" + $(if (@($Ctx.Profile.scoringAccounts) -contains $_.SamAccountName) { '  [SCORED - submit PCR]' } else { '' }) })
        if ($stale.Count) { New-BwResult -Status fail -Summary "$($stale.Count) privileged account(s) unchanged since session start $($start.ToString('yyyy-MM-dd HH:mm'))." -Items $items }
        else { New-BwResult -Status pass -Summary "All $($users.Count) privileged accounts changed since session start." }
    }
}

Add-BwCheck @{
    Id = 'ID-PRIV-GROUPS'; Title = 'Privileged groups contain only expected members'; Category = 'Accounts & Kerberos'; Severity = 'critical'; Phase = 1
    Scoring = 'medium'; ScoringNote = 'protectedAccounts are never removed. Scoring accounts (configured or learned from WinRM logins) lose admin rights but are added to Remote Management Users first so the scorer can still log in. Remote Management Users itself is never emptied. Review the list first; an inject may have asked for a new admin.'
    Attack = @('T1098', 'T1078.002')
    Description = 'Unexpected members of Domain Admins, Enterprise Admins, Administrators, DnsAdmins, Backup/Server/Account Operators and similar groups are the most common Red Team persistence on a DC. Expected members come from privilegedAllowlist in profile.json.'
    FixLabel = 'Remove unexpected members'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $items = @(); $data = @()
        # Once the admin group lock is set, its list is the source of truth; team admins Bulwark created are always expected.
        $saved = Get-BwAdminLockSaved; $team = @(Get-BwTeamAdmins)
        foreach ($prop in $Ctx.Profile.privilegedAllowlist.PSObject.Properties) {
            $grp = Get-ADGroup -Filter "Name -eq '$($prop.Name)'" -Properties member
            if (!$grp) { continue }
            $allowed = if ($saved.ContainsKey($prop.Name)) { @($saved[$prop.Name]) } else { @($prop.Value) + $(if ($prop.Name -eq 'Domain Admins') { $team } else { @() }) }
            foreach ($m in @($grp.member)) {
                $o = Get-ADObject -Identity $m -Properties sAMAccountName
                $n = if ($o.sAMAccountName) { $o.sAMAccountName } else { $o.Name }
                if ($allowed -notcontains $n) {
                    # Remote Management Users is how scoring accounts reach WinRM: report it, never empty it automatically.
                    $review = $prop.Name -eq 'Remote Management Users'
                    $items += "$(if ($review) { 'review ' })$($prop.Name): $n$(if (@($Ctx.Profile.scoringAccounts) -contains $n) { ' (scoring account)' })"
                    if (!$review) { $data += [ordered]@{ group = $grp.DistinguishedName; groupName = $prop.Name; member = $m; name = $n } }
                }
            }
        }
        if ($data.Count) { New-BwResult -Status fail -Summary "$($data.Count) unexpected privileged membership(s)." -Items $items -Data $data }
        elseif ($items.Count) { New-BwResult -Status warn -Summary "$($items.Count) Remote Management Users member(s) to review (the scorer may log in with them)." -Items $items }
        else { New-BwResult -Status pass -Summary 'All privileged groups match the allowlist.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $keep = @($Ctx.Profile.protectedAccounts)
        $scorers = @($Ctx.Profile.scoringAccounts)
        $undo = @(); $skipped = @()
        # Scoring accounts lose admin rights but keep WinRM (Remote Management Users), so the scorer still logs in.
        $undo += @(Grant-BwScorerWinRM @($Result.data | Where-Object { $scorers -contains $_.name } | ForEach-Object name))
        foreach ($d in @($Result.data)) {
            if ($keep -contains $d.name) { $skipped += $d.name; continue }
            Set-ADGroup -Identity $d.group -Remove @{ member = $d.member }
            $undo += (Register-BwUndo ([ordered]@{ kind = 'groupmember'; group = $d.group; member = $d.member; name = "$($d.groupName)\$($d.name)" }))
        }
        @{ undo = $undo; message = "Removed $($undo.Count) membership(s)." + $(if ($skipped.Count) { " Kept protected: $($skipped -join ', ')." } else { '' }) }
    }
}

Add-BwCheck @{
    Id = 'ID-DCSYNC-ACL'; Title = 'No unexpected principal holds DCSync or full control on the domain'; Category = 'Accounts & Kerberos'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; Attack = @('T1003.006', 'T1222.001')
    Description = 'Replication rights (DS-Replication-Get-Changes[-All]) or GenericAll/WriteDacl on the domain head let an attacker dump every hash at will. A classic persistence after initial compromise.'
    FixLabel = 'Remove dangerous ACEs'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $aces = @(Get-BwDangerousAces $Ctx $Ctx.Domain.DistinguishedName)
        if ($aces.Count) { New-BwResult -Status fail -Summary "$($aces.Count) dangerous ACE(s) on the domain object." -Items ($aces | ForEach-Object { "$($_.name): $($_.why)" }) -Data $aces }
        else { New-BwResult -Status pass -Summary 'Only default principals hold replication or control rights on the domain.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(Remove-BwAces $Ctx $Ctx.Domain.DistinguishedName $Result.data)
        @{ undo = $undo; message = "Removed $($undo.Count) ACE(s) from the domain head." }
    }
}

Add-BwCheck @{
    Id = 'ID-ADMINSDHOLDER-ACL'; Title = 'AdminSDHolder has no backdoor permissions'; Category = 'Accounts & Kerberos'; Severity = 'high'; Phase = 1
    Scoring = 'low'; Attack = @('T1098', 'T1222.001')
    Description = 'SDProp copies the AdminSDHolder ACL onto every protected account and group every 60 minutes, so a write ACE here silently re-grants control over Domain Admins.'
    FixLabel = 'Remove dangerous ACEs'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $dn = "CN=AdminSDHolder,CN=System,$($Ctx.Domain.DistinguishedName)"
        $aces = @(Get-BwDangerousAces $Ctx $dn)
        if ($aces.Count) { New-BwResult -Status fail -Summary "$($aces.Count) dangerous ACE(s) on AdminSDHolder." -Items ($aces | ForEach-Object { "$($_.name): $($_.why)" }) -Data $aces }
        else { New-BwResult -Status pass -Summary 'AdminSDHolder ACL contains only default principals.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $dn = "CN=AdminSDHolder,CN=System,$($Ctx.Domain.DistinguishedName)"
        $undo = @(Remove-BwAces $Ctx $dn $Result.data)
        @{ undo = $undo; message = "Removed $($undo.Count) ACE(s). Protected objects are corrected at the next SDProp run (within 60 minutes)." }
    }
}

Add-BwUacCheck -Id 'ID-ASREP-ROAST' -Title 'Kerberos pre-authentication is required for every account' -Severity high -Phase 1 -Flag 0x400000 -FailText 'do not require Kerberos pre-authentication (AS-REP roastable)' -Attack 'T1558.004' -Description 'Accounts with DONT_REQ_PREAUTH hand out crackable AS-REP hashes to anyone on the network without credentials.'
Add-BwUacCheck -Id 'ID-PASSWD-NOTREQD' -Title 'No enabled account is allowed an empty password' -Severity high -Phase 1 -Flag 0x20 -FailText 'have PASSWD_NOTREQD (may have a blank password)' -Attack 'T1078' -Description 'PASSWD_NOTREQD lets an account exist with no password regardless of policy.'
Add-BwUacCheck -Id 'ID-REVERSIBLE' -Title 'No account stores its password with reversible encryption' -Severity high -Phase 2 -Flag 0x80 -FailText 'store passwords with reversible encryption' -Attack 'T1003.006' -Description 'Reversibly encrypted passwords can be recovered in clear text from the directory. The flag takes effect at the next password change.'
Add-BwUacCheck -Id 'ID-DES-ONLY' -Title 'No account is restricted to DES Kerberos keys' -Severity medium -Phase 2 -Flag 0x200000 -FailText 'use DES-only Kerberos keys' -Attack 'T1558' -Description 'DES keys are trivially brute-forced.'
Add-BwUacCheck -Id 'ID-UNCONSTRAINED-DELEG' -Title 'No non-DC account is trusted for unconstrained delegation' -Severity high -Phase 1 -Flag 0x80000 -FailText 'are trusted for unconstrained delegation' -Attack 'T1558', 'T1187' -IncludeComputers -Scoring 'medium' -ScoringNote 'A service that legitimately delegates (rare in CCDC images) may stop forwarding credentials.' -Description 'Combined with print-spooler or PetitPotam coercion, any host with unconstrained delegation captures the DC machine TGT and owns the domain.'
Add-BwUacCheck -Id 'ID-PROTOCOL-TRANSITION' -Title 'Constrained delegation with protocol transition is reviewed' -Severity medium -Phase 2 -Flag 0x1000000 -FailText 'can impersonate any user (TRUSTED_TO_AUTH_FOR_DELEGATION)' -Attack 'T1558' -IncludeComputers -FailStatus warn -Scoring 'medium' -ScoringNote 'May be required by an application; review before clearing.' -Description 'S4U2Self/S4U2Proxy lets the account obtain tickets as any user to its allowed services.'

Add-BwCheck @{
    Id = 'ID-RBCD'; Title = 'No resource-based constrained delegation backdoors'; Category = 'Accounts & Kerberos'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; Attack = @('T1134', 'T1558')
    Description = 'msDS-AllowedToActOnBehalfOfOtherIdentity on a computer (especially a DC) lets the listed principal impersonate any user to it. Rarely legitimate in CCDC images.'
    FixLabel = 'Clear the attribute'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $hits = @(@(Get-BwComputers $Ctx) + @(Get-BwUsers $Ctx) | Where-Object { $_.'msDS-AllowedToActOnBehalfOfOtherIdentity' })
        if ($hits.Count) {
            $items = @($hits | ForEach-Object {
                $sd = $_.'msDS-AllowedToActOnBehalfOfOtherIdentity'
                $who = try { @($sd.Access | ForEach-Object { $_.IdentityReference.Value }) -join ', ' } catch { 'unknown' }
                "$($_.SamAccountName) trusts: $who"
            })
            New-BwResult -Status fail -Summary "$($hits.Count) object(s) carry an RBCD entry." -Items $items -Data @($hits | ForEach-Object { $_.DistinguishedName })
        } else { New-BwResult -Status pass -Summary 'No RBCD entries found.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($dn in @($Result.data)) {
            $o = Get-ADObject -Identity $dn -Properties 'msDS-AllowedToActOnBehalfOfOtherIdentity'
            $bytes = $o.'msDS-AllowedToActOnBehalfOfOtherIdentity'.GetSecurityDescriptorBinaryForm()
            Set-ADObject -Identity $dn -Clear 'msDS-AllowedToActOnBehalfOfOtherIdentity'
            $undo += (Register-BwUndo ([ordered]@{ kind = 'adbinary'; dn = $dn; attr = 'msDS-AllowedToActOnBehalfOfOtherIdentity'; old = [Convert]::ToBase64String($bytes) }))
        }
        @{ undo = $undo; message = "Cleared RBCD on $($undo.Count) object(s)." }
    }
}

Add-BwCheck @{
    Id = 'ID-KERBEROAST-PRIV'; Title = 'Privileged accounts are not Kerberoastable'; Category = 'Accounts & Kerberos'; Severity = 'high'; Phase = 2
    Scoring = 'medium'; ScoringNote = 'Removing an SPN breaks Kerberos to that service. Prefer a 25+ character password.'
    Attack = @('T1558.003')
    Description = 'Any domain user can request a service ticket for an account with an SPN and crack it offline. Privileged accounts (adminCount=1) with SPNs are a direct path to Domain Admin.'
    Manual = 'Give each listed account a long random password (25+ chars), or remove unneeded SPNs with Set-ADUser <user> -ServicePrincipalNames @{Remove="<spn>"}.'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $spn = @(Get-BwUsers $Ctx | Where-Object { $_.Enabled -and $_.servicePrincipalName -and $_.SamAccountName -ne 'krbtgt' })
        $priv = @($spn | Where-Object { $_.adminCount -eq 1 })
        $items = @($spn | ForEach-Object { "$($_.SamAccountName)$(if ($_.adminCount -eq 1) { ' [PRIVILEGED]' }): $(@($_.servicePrincipalName)[0])" })
        if ($priv.Count) { New-BwResult -Status fail -Summary "$($priv.Count) privileged account(s) have SPNs." -Items $items }
        elseif ($spn.Count) { New-BwResult -Status warn -Summary "$($spn.Count) user account(s) are Kerberoastable; ensure long passwords." -Items $items }
        else { New-BwResult -Status pass -Summary 'No user accounts with SPNs.' }
    }
}

Add-BwCheck @{
    Id = 'ID-SIDHISTORY'; Title = 'No account carries SID history'; Category = 'Accounts & Kerberos'; Severity = 'high'; Phase = 2
    Attack = @('T1134.005')
    Description = 'SID history injection grants hidden privileges (e.g. Domain Admins SID) that do not appear in group membership.'
    Manual = 'Get-ADUser <user> -Properties sIDHistory; then Set-ADUser <user> -Remove @{sIDHistory="<sid>"}'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $hits = @(Get-ADObject -LDAPFilter '(sIDHistory=*)' -Properties sIDHistory, sAMAccountName)
        if ($hits.Count) { New-BwResult -Status fail -Summary "$($hits.Count) object(s) with sIDHistory." -Items ($hits | ForEach-Object { "$($_.sAMAccountName): $(@($_.sIDHistory) -join ', ')" }) }
        else { New-BwResult -Status pass -Summary 'No sIDHistory values present.' }
    }
}

Add-BwCheck @{
    Id = 'ID-GUEST'; Title = 'Guest account is disabled'; Category = 'Accounts & Kerberos'; Severity = 'medium'; Phase = 1
    Attack = @('T1078.001'); Description = 'An enabled Guest account gives unauthenticated-equivalent access.'
    FixLabel = 'Disable Guest'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $g = Get-ADUser -Identity "$($Ctx.DomainSid)-501"
        if ($g.Enabled) { New-BwResult -Status fail -Summary "$($g.SamAccountName) is enabled." -Data $g.DistinguishedName } else { New-BwResult -Status pass -Summary 'Guest is disabled.' }
    }
    Fix = { param($Ctx, $Def, $Result); Disable-ADAccount -Identity $Result.data; @{ undo = @((Register-BwUndo ([ordered]@{ kind = 'adenabled'; dn = $Result.data; old = $true }))); message = 'Guest disabled.' } }
}

Add-BwCheck @{
    Id = 'ID-PRE2000'; Title = 'Pre-Windows 2000 Compatible Access excludes Everyone and Anonymous'; Category = 'Accounts & Kerberos'; Severity = 'high'; Phase = 2
    Scoring = 'low'; Attack = @('T1087.002')
    Description = 'Everyone or Anonymous Logon in this group allows unauthenticated enumeration of users and groups.'
    FixLabel = 'Remove Everyone / Anonymous'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $g = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member
        $bad = @($g.member | Where-Object { $_ -match '^CN=(S-1-1-0|S-1-5-7),' })
        if ($bad.Count) { New-BwResult -Status fail -Summary 'Anonymous-equivalent principals are members.' -Items $bad -Data @($bad | ForEach-Object { [ordered]@{ group = $g.DistinguishedName; member = $_ } }) }
        else { New-BwResult -Status pass -Summary "Members: $(@($g.member | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ', ')" }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($d in @($Result.data)) { Set-ADGroup -Identity $d.group -Remove @{ member = $d.member }; (Register-BwUndo ([ordered]@{ kind = 'groupmember'; group = $d.group; member = $d.member })) })
        @{ undo = $undo; message = "Removed $($undo.Count) member(s)." }
    }
}

Add-BwCheck @{
    Id = 'ID-MACHINE-QUOTA'; Title = 'Users cannot join computers to the domain (MachineAccountQuota = 0)'; Category = 'Accounts & Kerberos'; Severity = 'medium'; Phase = 2
    Scoring = 'low'; Attack = @('T1136.002')
    Description = 'The default quota of 10 lets any user create machine accounts, a prerequisite for RBCD and noPac-style attacks.'
    FixLabel = 'Set quota to 0'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $q = (Get-ADObject -Identity $Ctx.Domain.DistinguishedName -Properties 'ms-DS-MachineAccountQuota').'ms-DS-MachineAccountQuota'
        if ([int]$q -gt 0) { New-BwResult -Status fail -Summary "ms-DS-MachineAccountQuota is $q." -Data $q } else { New-BwResult -Status pass -Summary 'Quota is 0.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        Set-ADObject -Identity $Ctx.Domain.DistinguishedName -Replace @{ 'ms-DS-MachineAccountQuota' = 0 }
        @{ undo = @((Register-BwUndo ([ordered]@{ kind = 'adattr'; dn = $Ctx.Domain.DistinguishedName; attr = 'ms-DS-MachineAccountQuota'; old = [int]$Result.data }))); message = 'Quota set to 0.' }
    }
}

Add-BwCheck @{
    Id = 'ID-PASSWORD-POLICY'; Title = 'Domain password policy enforces complexity and length'; Category = 'Accounts & Kerberos'; Severity = 'medium'; Phase = 2
    Scoring = 'low'; ScoringNote = 'Passwords you later submit through Quotient PCR must satisfy the new policy.'
    Attack = @('T1110')
    Description = 'Complexity on, minimum length 12, reversible encryption off. Affects new passwords only.'
    FixLabel = 'Apply policy'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $p = Get-ADDefaultDomainPasswordPolicy
        $bad = @()
        if (!$p.ComplexityEnabled) { $bad += 'Complexity disabled' }
        if ($p.MinPasswordLength -lt 12) { $bad += "Minimum length $($p.MinPasswordLength) (want 12)" }
        if ($p.ReversibleEncryptionEnabled) { $bad += 'Reversible encryption enabled' }
        if ($bad.Count) { New-BwResult -Status warn -Summary 'Password policy is weaker than recommended.' -Items $bad } else { New-BwResult -Status pass -Summary "Complexity on, minimum length $($p.MinPasswordLength)." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $p = Get-ADDefaultDomainPasswordPolicy; $d = $Ctx.Domain.DNSRoot; $undo = @()
        if (!$p.ComplexityEnabled) { Set-ADDefaultDomainPasswordPolicy -Identity $d -ComplexityEnabled $true; $undo += (Register-BwUndo ([ordered]@{ kind = 'adpolicy'; domain = $d; prop = 'ComplexityEnabled'; old = $false })) }
        if ($p.MinPasswordLength -lt 12) { Set-ADDefaultDomainPasswordPolicy -Identity $d -MinPasswordLength 12; $undo += (Register-BwUndo ([ordered]@{ kind = 'adpolicy'; domain = $d; prop = 'MinPasswordLength'; old = $p.MinPasswordLength })) }
        if ($p.ReversibleEncryptionEnabled) { Set-ADDefaultDomainPasswordPolicy -Identity $d -ReversibleEncryptionEnabled $false; $undo += (Register-BwUndo ([ordered]@{ kind = 'adpolicy'; domain = $d; prop = 'ReversibleEncryptionEnabled'; old = $true })) }
        @{ undo = $undo; message = 'Password policy updated.' }
    }
}

Add-BwCheck @{
    Id = 'ID-LOCKOUT-WEAPON'; Title = 'Account lockout cannot be weaponised against scoring'; Category = 'Accounts & Kerberos'; Severity = 'medium'; Phase = 1
    Scoring = 'high'; ScoringNote = 'A low lockout threshold lets the Red Team lock out scoring and mail users on purpose by spraying bad passwords.'
    Attack = @('T1110.003', 'T1531')
    Description = 'In CCDC a lockout policy usually hurts the defenders: scored logins (WinRM, IMAP/POP3 with AD usernames) fail while the account is locked. Prefer no lockout plus monitoring of 4625/4771 bursts, or a high threshold with a short duration.'
    Manual = 'Set-ADDefaultDomainPasswordPolicy -Identity <domain> -LockoutThreshold 0   (or e.g. 25 with -LockoutDuration 00:01:00 -LockoutObservationWindow 00:01:00)'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $p = Get-ADDefaultDomainPasswordPolicy
        $locked = @(Search-ADAccount -LockedOut -UsersOnly | ForEach-Object SamAccountName)
        $items = @("Threshold $($p.LockoutThreshold), duration $($p.LockoutDuration), window $($p.LockoutObservationWindow)") + @($locked | ForEach-Object { "Currently locked: $_" })
        if ($p.LockoutThreshold -gt 0 -and $p.LockoutThreshold -lt 15) { New-BwResult -Status warn -Summary "Lockout after $($p.LockoutThreshold) bad attempts can be abused to break scored logins." -Items $items }
        elseif ($locked.Count) { New-BwResult -Status warn -Summary "$($locked.Count) account(s) are locked out right now." -Items $items }
        else { New-BwResult -Status pass -Summary "Lockout threshold $($p.LockoutThreshold) is not easily weaponised." -Items $items }
    }
    FixLabel = 'Turn off lockout and unlock accounts'
    Fix = {
        param($Ctx, $Def, $Result)
        $p = Get-ADDefaultDomainPasswordPolicy
        $undo = @()
        if ($p.LockoutThreshold -gt 0 -and $p.LockoutThreshold -lt 15) {
            Set-ADDefaultDomainPasswordPolicy -Identity $Ctx.Domain.DNSRoot -LockoutThreshold 0
            $undo += (Register-BwUndo ([ordered]@{ kind = 'adpolicy'; domain = $Ctx.Domain.DNSRoot; prop = 'LockoutThreshold'; old = [int]$p.LockoutThreshold }))
        }
        $locked = @(Search-ADAccount -LockedOut -UsersOnly); foreach ($u in $locked) { Unlock-ADAccount $u }
        @{ undo = $undo; message = "Lockout threshold set to 0 (watch the spray alerts instead); unlocked $($locked.Count) account(s)." }
    }
}

Add-BwCheck @{
    Id = 'ID-PASSWORD-IN-DESCRIPTION'; Title = 'No passwords stored in account descriptions'; Category = 'Accounts & Kerberos'; Severity = 'high'; Phase = 1
    Attack = @('T1552'); Description = 'Descriptions are readable by every authenticated user and are a favourite quick win for the Red Team.'
    Manual = 'Set-ADUser <user> -Description "<clean text>" and change that password.'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $hits = @(Get-BwUsers $Ctx | Where-Object { $_.Description -match '(?i)(pass|pwd|pw\s*[:=]|cred|kennwort|secret)' })
        if ($hits.Count) { New-BwResult -Status fail -Summary "$($hits.Count) description(s) look like they contain credentials." -Items ($hits | ForEach-Object { "$($_.SamAccountName): $($_.Description)" }) }
        else { New-BwResult -Status pass -Summary 'No credential-like descriptions.' }
    }
    FixLabel = 'Remove passwords from descriptions'
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($u in @(Get-ADUser -Filter * -Properties Description | Where-Object { $_.Description -match '(?i)(pass|pwd|pw\s*[:=]|cred|kennwort|secret)' })) {
                Set-ADUser $u -Description 'Cleared by Bulwark - old text is in the change journal'
                (Register-BwUndo ([ordered]@{ kind = 'adattr'; dn = $u.DistinguishedName; attr = 'description'; old = $u.Description }))
            })
        @{ undo = $undo; message = "Cleaned $($undo.Count) description(s). Those passwords are exposed: change them (and submit on Quotient PCR if the scorer uses the account)." }
    }
}

Add-BwCheck @{
    Id = 'ID-KRBTGT-AGE'; Title = 'krbtgt password has been rotated'; Category = 'Accounts & Kerberos'; Severity = 'medium'; Phase = 3
    Scoring = 'low'; ScoringNote = 'Existing Kerberos tickets become invalid; services re-authenticate within seconds. Rotate twice (10+ hours apart in multi-DC domains) to fully evict a golden ticket.'
    Attack = @('T1558.001'); Irreversible = $true
    Description = 'If the Red Team dumped NTDS.dit they can forge golden tickets until krbtgt is reset. Rotate after any suspected domain compromise.'
    FixLabel = 'Reset krbtgt password once'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $k = Get-ADUser krbtgt -Properties PasswordLastSet
        $age = [int]((Get-Date) - $k.PasswordLastSet).TotalDays
        if ($k.PasswordLastSet -lt $Ctx.SessionStart) { New-BwResult -Status warn -Summary "krbtgt last set $($k.PasswordLastSet.ToString('yyyy-MM-dd')) ($age days), before this session." }
        else { New-BwResult -Status pass -Summary "krbtgt rotated $($k.PasswordLastSet.ToString('yyyy-MM-dd HH:mm'))." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $chars = [char[]]'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^&*-_=+'
        $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider; $b = New-Object byte[] 64; $rng.GetBytes($b)
        $pw = -join ($b | ForEach-Object { $chars[$_ % $chars.Length] })
        Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword (ConvertTo-SecureString $pw -AsPlainText -Force)
        $pw = $null
        @{ undo = @(); message = 'krbtgt reset once with a random password. Run again later for a second rotation.' }
    }
}

Add-BwCheck @{
    Id = 'ID-RECYCLE-BIN'; Title = 'AD Recycle Bin is enabled'; Category = 'Recovery'; Severity = 'medium'; Phase = 1
    Scoring = 'none'; Irreversible = $true; Attack = @('T1485', 'T1531')
    Description = 'Snapshots and scrubs are not available during the invitational (packet p.17 rule 10). The Recycle Bin lets you restore a deleted scoring user, OU or group with all attributes in seconds: Get-ADObject -Filter "isDeleted -eq $true" -IncludeDeletedObjects | Restore-ADObject.'
    FixLabel = 'Enable Recycle Bin (permanent)'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $f = Get-ADOptionalFeature -Filter "Name -eq 'Recycle Bin Feature'"
        if (@($f.EnabledScopes).Count) { New-BwResult -Status pass -Summary 'Recycle Bin enabled.' } else { New-BwResult -Status fail -Summary 'Recycle Bin is disabled; deleted objects lose most attributes.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        Enable-ADOptionalFeature -Identity 'Recycle Bin Feature' -Scope ForestOrConfigurationSet -Target $Ctx.Forest.Name -Confirm:$false
        @{ undo = @(); message = 'AD Recycle Bin enabled (cannot be disabled).' }
    }
}
