# DNS server hardening (DNS is a scored service on this box).

Add-BwCheck @{
    Id = 'DNS-DYNAMIC-UPDATE'; Title = 'Zones accept only secure dynamic updates'; Category = 'DNS'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; ScoringNote = 'Domain-joined clients keep registering through Kerberos-secured updates. Non-domain hosts can no longer register themselves.'
    Attack = @('T1565.002', 'T1557')
    Description = 'With non-secure updates anyone on the network can overwrite the scored A record or add a WPAD record. One nsupdate from Kali breaks DNS scoring.'
    FixLabel = 'Set zones to secure-only'
    Test = {
        param($Ctx, $Def)
        $z = @(Get-DnsServerZone | Where-Object { !$_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.ZoneName -ne 'TrustAnchors' -and $_.DynamicUpdate -eq 'NonsecureAndSecure' })
        if ($z.Count) { New-BwResult -Status fail -Summary "$($z.Count) zone(s) accept non-secure updates." -Items ($z | ForEach-Object { "$($_.ZoneName) (AD-integrated: $($_.IsDsIntegrated))" }) -Data @($z | ForEach-Object { [ordered]@{ zone = $_.ZoneName; ad = $_.IsDsIntegrated } }) }
        else { New-BwResult -Status pass -Summary 'No zone accepts non-secure updates.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($d in @($Result.data)) {
            Set-DnsServerPrimaryZone -Name $d.zone -DynamicUpdate $(if ($d.ad) { 'Secure' } else { 'None' })
            (Register-BwUndo ([ordered]@{ kind = 'dnszone-dyn'; zone = $d.zone; old = 'NonsecureAndSecure' }))
        })
        @{ undo = $undo; message = "Secured $($undo.Count) zone(s)." }
    }
}

Add-BwCheck @{
    Id = 'DNS-ZONE-TRANSFER'; Title = 'Zone transfers are not open to any server'; Category = 'DNS'; Severity = 'high'; Phase = 1
    Scoring = 'none'; ScoringNote = 'Scoring performs normal lookups, never AXFR.'
    Attack = @('T1590.002')
    Description = 'An open AXFR hands the Red Team a full map of every host in the zone.'
    FixLabel = 'Disable zone transfers'
    Test = {
        param($Ctx, $Def)
        $z = @(Get-DnsServerZone | Where-Object { !$_.IsAutoCreated -and $_.ZoneType -eq 'Primary' -and $_.SecureSecondaries -eq 'TransferAnyServer' })
        if ($z.Count) { New-BwResult -Status fail -Summary "$($z.Count) zone(s) allow AXFR to any server." -Items ($z | ForEach-Object ZoneName) -Data @($z | ForEach-Object ZoneName) }
        else { New-BwResult -Status pass -Summary 'Zone transfers are restricted.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($n in @($Result.data)) { Set-DnsServerPrimaryZone -Name $n -SecureSecondaries NoTransfer; (Register-BwUndo ([ordered]@{ kind = 'dnszone-xfer'; zone = $n; old = 'TransferAnyServer' })) })
        @{ undo = $undo; message = "Disabled transfers on $($undo.Count) zone(s)." }
    }
}

Add-BwCheck @{
    Id = 'DNS-PLUGIN-DLL'; Title = 'No DNS ServerLevelPluginDll is registered'; Category = 'Persistence'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; ScoringNote = 'The fix restarts the DNS service (a few seconds of resolution outage). The scoring guard re-checks DNS afterwards.'
    Attack = @('T1574.002', 'T1543.003')
    Description = 'DnsAdmins members can make dns.exe (SYSTEM) load an arbitrary DLL at service start: a well-known DnsAdmins-to-Domain-Admin path and persistence.'
    FixLabel = 'Remove plugin and restart DNS'
    Test = {
        param($Ctx, $Def)
        $v = Get-BwReg 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'ServerLevelPluginDll'
        if ($v) { New-BwResult -Status fail -Summary "DNS loads plugin $v" -Items @($v) } else { New-BwResult -Status pass -Summary 'No DNS plugin DLL configured.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $u = Remove-BwReg 'HKLM:\SYSTEM\CurrentControlSet\Services\DNS\Parameters' 'ServerLevelPluginDll'
        Restart-Service DNS -Force
        @{ undo = @($u); message = 'Plugin removed and DNS restarted. Preserve the DLL for the incident report before deleting it.' }
    }
}

Add-BwCheck @{
    Id = 'DNS-AUDIT-LOG'; Title = 'DNS Server audit log is enabled'; Category = 'Logging'; Severity = 'low'; Phase = 2
    Scoring = 'none'; Attack = @('T1565.002')
    Description = 'Microsoft-Windows-DNSServer/Audit records zone and record changes (who altered the scored record and when).'
    FixLabel = 'Enable audit channel'
    Test = {
        param($Ctx, $Def)
        $l = Get-WinEvent -ListLog 'Microsoft-Windows-DNSServer/Audit' -ErrorAction SilentlyContinue
        if (!$l) { New-BwResult -Status skip -Summary 'Channel not present.' } elseif ($l.IsEnabled) { New-BwResult -Status pass -Summary 'DNS audit channel enabled.' } else { New-BwResult -Status fail -Summary 'DNS audit channel disabled.' }
    }
    Fix = { param($Ctx, $Def, $Result); & wevtutil.exe sl 'Microsoft-Windows-DNSServer/Audit' /e:true | Out-Null; @{ undo = @((Register-BwUndo ([ordered]@{ kind = 'evtenabled'; log = 'Microsoft-Windows-DNSServer/Audit'; old = 'false' }))); message = 'Enabled.' } }
}

Add-BwCheck @{
    Id = 'DNS-RECURSION'; Title = 'DNS recursion and forwarders reviewed'; Category = 'DNS'; Severity = 'info'; Phase = 3
    Scoring = 'high'; ScoringNote = 'Do not disable recursion: workstations and servers use this DC to resolve internet names for patches and injects.'
    Attack = @('T1071.004')
    Description = 'Informational. Lists forwarders so you notice if the Red Team redirected them to a resolver they control.'
    Test = {
        param($Ctx, $Def)
        $r = Get-DnsServerRecursion; $f = Get-DnsServerForwarder
        New-BwResult -Status info -Summary "Recursion $(if ($r.Enable) { 'enabled' } else { 'disabled' }); forwarders: $(@($f.IPAddress | ForEach-Object { $_.IPAddressToString }) -join ', ')" -Items @("Forwarder timeout $($f.Timeout)s, UseRootHint $($f.UseRootHint)")
    }
}

Add-BwCheck @{
    Id = 'DNS-QUERY-BLOCKLIST'; Title = 'DNS global query block list protects WPAD and ISATAP'; Category = 'DNS'; Severity = 'low'; Phase = 3
    Scoring = 'none'; Attack = @('T1557')
    Description = 'Prevents a registered "wpad" record from hijacking proxy auto-discovery for every client.'
    Test = {
        param($Ctx, $Def)
        $b = Get-DnsServerGlobalQueryBlockList
        if ($b.Enable -and (@($b.List) -contains 'wpad')) { New-BwResult -Status pass -Summary "Block list enabled: $(@($b.List) -join ', ')" } else { New-BwResult -Status fail -Summary 'Global query block list is disabled or missing wpad.' }
    }
    Fix = { param($Ctx, $Def, $Result); Set-DnsServerGlobalQueryBlockList -Enable $true -List @('wpad', 'isatap'); @{ undo = @(); message = 'Block list enabled with wpad and isatap.' } }
    Irreversible = $true
}
