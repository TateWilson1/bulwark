# DNS zone backup/restore and zone ACL protection. DNS is scored; Red Teams delete records and change
# zone permissions so administrators are denied.

$script:DnsTypes = @('A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'TXT', 'SRV')

function Get-BwDnsZones { @(Get-DnsServerZone | Where-Object { !$_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' }) }

function ConvertTo-BwDnsData($r) {
    switch ($r.RecordType) {
        'A' { "$($r.RecordData.IPv4Address)" } 'AAAA' { "$($r.RecordData.IPv6Address)" } 'CNAME' { "$($r.RecordData.HostNameAlias)" }
        'MX' { "$($r.RecordData.Preference) $($r.RecordData.MailExchange)" } 'NS' { "$($r.RecordData.NameServer)" } 'PTR' { "$($r.RecordData.PtrDomainName)" }
        'TXT' { "$($r.RecordData.DescriptiveText)" } 'SRV' { "$($r.RecordData.Priority) $($r.RecordData.Weight) $($r.RecordData.Port) $($r.RecordData.DomainName)" }
    }
}

function Get-BwDnsZoneDn($Zone) {
    $z = Get-DnsServerZone -Name $Zone
    if (!$z.IsDsIntegrated) { return $null }
    "$($z.DistinguishedName)"
}

function New-BwDnsBackup {
    $id = (Get-Date).ToString('yyyyMMdd-HHmmss')
    $zones = @(foreach ($z in Get-BwDnsZones) {
            $records = @(Get-DnsServerResourceRecord -ZoneName $z.ZoneName -ErrorAction SilentlyContinue | Where-Object { $script:DnsTypes -contains $_.RecordType -and $_.HostName -ne '@' -or ($_.HostName -eq '@' -and $_.RecordType -in 'A', 'MX', 'TXT') } | ForEach-Object {
                    [ordered]@{ name = $_.HostName; type = "$($_.RecordType)"; data = (ConvertTo-BwDnsData $_); ttl = [int]$_.TimeToLive.TotalSeconds; static = !$_.Timestamp }
                })
            $file = "bulwark-$($z.ZoneName)-$id.dns"
            $exportError = $null
            try { Export-DnsServerZone -Name $z.ZoneName -FileName $file -ErrorAction Stop } catch { $exportError = $_.Exception.Message }
            $dn = Get-BwDnsZoneDn $z.ZoneName
            $sddl = if ($dn) { try { (Get-Acl -Path "AD:$dn").Sddl } catch { $null } } else { $null }
            [ordered]@{ zone = $z.ZoneName; ad = [bool]$z.IsDsIntegrated; dynamicUpdate = "$($z.DynamicUpdate)"; replicationScope = "$($z.ReplicationScope)"; directoryPartition = "$($z.DirectoryPartitionName)"; exportError = $exportError; secureSecondaries = "$($z.SecureSecondaries)"; dn = $dn; sddl = $sddl; zoneFile = "$env:SystemRoot\System32\dns\$file"; records = $records }
        })
    $b = [ordered]@{ id = $id; time = (Get-Date).ToString('o'); zones = $zones }
    Write-BwJson $b (Get-BwPath "dns\$id.json")
    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'dns-backup'; title = "DNS backup $id"; time = $b.time; user = "$env:USERDOMAIN\$env:USERNAME"; outcome = $(if (@($zones | Where-Object { $_.exportError }).Count) { 'partial' } else { 'saved' }); exportErrors = @($zones | Where-Object { $_.exportError } | ForEach-Object { "$($_.zone): $($_.exportError)" }); message = "$($zones.Count) zone(s), $((@($zones | ForEach-Object { @($_.records).Count }) | Measure-Object -Sum).Sum) record(s); zone files in %SystemRoot%\System32\dns" })
    [ordered]@{ id = $id; time = $b.time; zones = @($zones | ForEach-Object { [ordered]@{ zone = $_.zone; records = @($_.records).Count; exportError = $_.exportError } }) }
}

function Get-BwDnsBackups { @(Get-ChildItem -LiteralPath (Get-BwPath 'dns') -Filter '*.json' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object { $b = Read-BwJson $_.FullName; [ordered]@{ id = $b.id; time = $b.time; zones = @($b.zones | ForEach-Object { [ordered]@{ zone = $_.zone; records = @($_.records).Count } }) } }) }

function Compare-BwDnsBackup([string]$Id) {
    if (!$Id) { $Id = @(Get-BwDnsBackups)[0].id }
    if (!$Id) { throw 'No DNS backup yet.' }
    $b = Read-BwJson (Get-BwPath "dns\$Id.json")
    $missing = @(); $extra = @(); $zonesGone = @()
    foreach ($z in @($b.zones)) {
        if (!(Get-DnsServerZone -Name $z.zone -ErrorAction SilentlyContinue)) { $zonesGone += $z.zone; continue }
        $live = @{}; foreach ($r in @(Get-DnsServerResourceRecord -ZoneName $z.zone -ErrorAction SilentlyContinue)) { $live["$($r.HostName)|$($r.RecordType)|$(ConvertTo-BwDnsData $r)".ToLower()] = 1 }
        $back = @{}
        foreach ($r in @($z.records)) {
            $k = "$($r.name)|$($r.type)|$($r.data)".ToLower(); $back[$k] = 1
            if (!$live.ContainsKey($k)) { $missing += [ordered]@{ zone = $z.zone; name = $r.name; type = $r.type; data = $r.data; ttl = $r.ttl } }
        }
        foreach ($k in $live.Keys) { $p = $k -split '\|', 3; if (!$back.ContainsKey($k) -and $script:DnsTypes -contains $p[1].ToUpper() -and $p[1] -in 'a', 'cname', 'mx', 'txt') { $extra += [ordered]@{ zone = $z.zone; name = $p[0]; type = $p[1].ToUpper(); data = $p[2] } } }
    }
    [ordered]@{ backup = $Id; time = $b.time; zonesGone = $zonesGone; missing = $missing; extra = $extra }
}

function Restore-BwDnsRecords([string]$Id) {
    $c = Compare-BwDnsBackup $Id
    $b = Read-BwJson (Get-BwPath "dns\$($c.backup).json")
    $done = @(); $failed = @()
    foreach ($zn in @($c.zonesGone)) {
        $z = @($b.zones | Where-Object zone -eq $zn)[0]
        try {
            # Recreate with the zone's original replication scope (backups from before this field fall back to Domain).
            $scope = if ($z.replicationScope -in 'Forest', 'Domain', 'Legacy', 'Custom') { $z.replicationScope } else { 'Domain' }
            if ($z.ad -and $scope -eq 'Custom' -and $z.directoryPartition) { Add-DnsServerPrimaryZone -Name $zn -ReplicationScope Custom -DirectoryPartitionName $z.directoryPartition -DynamicUpdate Secure }
            elseif ($z.ad) { Add-DnsServerPrimaryZone -Name $zn -ReplicationScope $(if ($scope -eq 'Custom') { 'Domain' } else { $scope }) -DynamicUpdate Secure }
            else { Add-DnsServerPrimaryZone -Name $zn -ZoneFile "$zn.dns" }
            # Put back the zone's saved AD permissions so a recreated zone is not left with default (or attacker) ACLs.
            if ($z.ad -and $z.sddl) { try { $dn = Get-BwDnsZoneDn $zn; if ($dn) { $acl = Get-Acl -Path "AD:$dn"; $acl.SetSecurityDescriptorSddlForm($z.sddl); Set-Acl -Path "AD:$dn" -AclObject $acl; $done += "restored permissions on zone $zn" } } catch { $failed += "zone ${zn} permissions: $($_.Exception.Message)" } }
            $done += "recreated zone $zn"
            foreach ($r in @($z.records)) { $c.missing += [ordered]@{ zone = $zn; name = $r.name; type = $r.type; data = $r.data; ttl = $r.ttl } }
        } catch { $failed += "zone ${zn}: $($_.Exception.Message)" }
    }
    foreach ($m in @($c.missing)) {
        try {
            $ttl = New-TimeSpan -Seconds $(if ($m.ttl) { $m.ttl } else { 3600 })
            switch ($m.type) {
                'A' { Add-DnsServerResourceRecordA -ZoneName $m.zone -Name $m.name -IPv4Address $m.data -TimeToLive $ttl }
                'AAAA' { Add-DnsServerResourceRecordAAAA -ZoneName $m.zone -Name $m.name -IPv6Address $m.data -TimeToLive $ttl }
                'CNAME' { Add-DnsServerResourceRecordCName -ZoneName $m.zone -Name $m.name -HostNameAlias $m.data -TimeToLive $ttl }
                'PTR' { Add-DnsServerResourceRecordPtr -ZoneName $m.zone -Name $m.name -PtrDomainName $m.data -TimeToLive $ttl }
                'MX' { $p = $m.data -split ' ', 2; Add-DnsServerResourceRecordMX -ZoneName $m.zone -Name $m.name -Preference ([int]$p[0]) -MailExchange $p[1] -TimeToLive $ttl }
                'TXT' { Add-DnsServerResourceRecord -ZoneName $m.zone -Name $m.name -Txt -DescriptiveText $m.data -TimeToLive $ttl }
                'SRV' { $p = $m.data -split ' '; Add-DnsServerResourceRecord -ZoneName $m.zone -Name $m.name -Srv -Priority ([int]$p[0]) -Weight ([int]$p[1]) -Port ([int]$p[2]) -DomainName $p[3] -TimeToLive $ttl }
                'NS' { Add-DnsServerResourceRecord -ZoneName $m.zone -Name $m.name -NS -NameServer $m.data -TimeToLive $ttl }
                default { throw "no restore handler for $($m.type) records" }
            }
            $done += "$($m.zone): $($m.name) $($m.type) $($m.data)"
        } catch { $failed += "$($m.zone): $($m.name) $($m.type): $($_.Exception.Message)" }
    }
    Clear-DnsServerCache -Force -ErrorAction SilentlyContinue
    $e = [ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'dns-restore'; title = "DNS restore from $($c.backup)"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = $(if ($failed.Count) { 'partial' } else { 'done' }); message = "Restored $($done.Count) item(s). Extra records left in place for review: $(@($c.extra).Count)."; log = @($done + $failed) }
    Add-BwJournal $e
    $e
}

# Zone/container ACEs that deny administrators or give non-default principals control.
function Get-BwDnsAclProblems($Ctx) {
    $out = @()
    $ds = $Ctx.DomainSid
    $dnsAdmins = try { (Get-ADGroup DnsAdmins).SID.Value } catch { $null }
    $ok = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-9', 'S-1-3-0', 'S-1-5-10', "$ds-512", "$ds-516", "$ds-519", "$((Get-ADDomain $Ctx.Forest.RootDomain).DomainSID.Value)-519", $dnsAdmins)
    $targets = @(foreach ($z in Get-BwDnsZones) { $dn = Get-BwDnsZoneDn $z.ZoneName; if ($dn) { @{ zone = $z.ZoneName; dn = $dn } } })
    foreach ($t in $targets) {
        $acl = Get-Acl -Path "AD:$($t.dn)"
        foreach ($a in $acl.Access) {
            if ($a.IsInherited) { continue }
            try { $sid = $a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = "$($a.IdentityReference)" }
            $rights = "$($a.ActiveDirectoryRights)"
            $why = $null
            if ("$($a.AccessControlType)" -eq 'Deny' -and $rights -match 'GenericAll|WriteDacl|WriteProperty|Delete|GenericWrite|ReadProperty|GenericRead|ListChildren|CreateChild') { $why = "DENY $rights" }
            elseif ("$($a.AccessControlType)" -eq 'Allow' -and $ok -notcontains $sid -and $rights -match 'GenericAll|WriteDacl|WriteOwner|GenericWrite|Delete\b') { $why = "allow $rights" }
            if ($why) { $out += [pscustomobject]@{ zone = $t.zone; dn = $t.dn; name = "$($a.IdentityReference)"; sid = $sid; why = $why; rights = $rights; type = "$($a.AccessControlType)"; objectType = "$($a.ObjectType)"; inheritance = "$($a.InheritanceType)"; inheritedObjectType = "$($a.InheritedObjectType)" } }
        }
    }
    $out
}
