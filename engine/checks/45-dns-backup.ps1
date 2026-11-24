# DNS recovery readiness and zone permission integrity.

Add-BwCheck @{
    Id = 'DNS-BACKUP'; Title = 'DNS zones are backed up since the drop flag'; Category = 'Recovery'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Attack = @('T1485', 'T1565.002')
    Description = 'DNS is scored on this DC and snapshots are not allowed during the competition. A backup taken early (zone files plus a record-level copy) lets Bulwark restore deleted records or a deleted zone in seconds. The Changes & baselines page lists backups with a Restore button.'
    Manual = 'Export-DnsServerZone -Name <zone> -FileName <zone>.bak  (written to %SystemRoot%\System32\dns). To restore a zone file: dnscmd /zoneadd <zone> /primary /file <file>.'
    FixLabel = 'Back up DNS now'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $b = @(Get-BwDnsBackups)
        $recent = @($b | Where-Object { [datetime]::Parse($_.time) -ge $Ctx.SessionStart })
        if ($recent.Count) {
            $c = Compare-BwDnsBackup $recent[0].id
            $items = @("Latest backup $($recent[0].id): $(@($recent[0].zones | ForEach-Object { "$($_.zone) ($($_.records))" }) -join ', ')") + @($c.zonesGone | ForEach-Object { "ZONE MISSING since backup: $_" }) + @($c.missing | Select-Object -First 15 | ForEach-Object { "MISSING since backup: $($_.zone) $($_.name) $($_.type) $($_.data)" })
            if (@($c.zonesGone).Count -or @($c.missing).Count) { return New-BwResult -Status fail -Summary "$(@($c.missing).Count) record(s) and $(@($c.zonesGone).Count) zone(s) deleted since the last backup. Restore from Changes & baselines." -Items $items }
            New-BwResult -Status pass -Summary "Backed up $(([datetime]::Parse($recent[0].time)).ToString('HH:mm')); nothing deleted since." -Items $items
        } else { New-BwResult -Status fail -Summary $(if ($b.Count) { 'The last DNS backup is from before the drop flag.' } else { 'No DNS backup yet.' }) }
    }
    Fix = { param($Ctx, $Def, $Result); $b = New-BwDnsBackup; @{ undo = @(); message = "DNS backup $($b.id): $(@($b.zones | ForEach-Object { "$($_.zone) $($_.records) records" }) -join '; ')." } }
}

Add-BwCheck @{
    Id = 'DNS-ZONE-ACL'; Title = 'DNS zone permissions do not lock out administrators'; Category = 'DNS'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; Attack = @('T1222.001', 'T1565.002')
    Description = 'Red Teams have changed DNS zone ACLs at CCDC so administrators are denied and cannot repair records, or granted themselves full control. Flags any Deny entry and any non-default principal with full control, permission or delete rights on AD-integrated zones.'
    FixLabel = 'Remove deny and rogue entries'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $p = @(Get-BwDnsAclProblems $Ctx)
        if ($p.Count) { New-BwResult -Status fail -Summary "$($p.Count) suspicious permission(s) on DNS zones." -Items ($p | ForEach-Object { "$($_.zone): $($_.name) $($_.why)" }) -Data $p }
        else { New-BwResult -Status pass -Summary 'Zone permissions contain no deny entries or rogue control rights.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($g in @($Result.data | Group-Object dn)) {
            $acl = Get-Acl -Path "AD:$($g.Name)"
            foreach ($bad in $g.Group) {
                foreach ($a in @($acl.Access)) {
                    if ($a.IsInherited) { continue }
                    try { $sid = $a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = "$($a.IdentityReference)" }
                    if ($sid -eq $bad.sid -and "$($a.ActiveDirectoryRights)" -eq $bad.rights -and "$($a.AccessControlType)" -eq $bad.type -and "$($a.ObjectType)" -eq $bad.objectType) {
                        [void]$acl.RemoveAccessRuleSpecific($a)
                        $undo += (Register-BwUndo ([ordered]@{ kind = 'adace'; dn = $g.Name; sid = $bad.sid; rights = $bad.rights; type = $bad.type; objectType = $bad.objectType; inheritance = $bad.inheritance; inheritedObjectType = $bad.inheritedObjectType; name = $bad.name }))
                    }
                }
            }
            Set-Acl -Path "AD:$($g.Name)" -AclObject $acl
        }
        @{ undo = $undo; message = "Removed $($undo.Count) entr(ies) from DNS zone permissions." }
    }
}
