# Visibility (logging) and host defenses (firewall, Defender). Feeds the 20% incident-response score.

$script:AuditWanted = [ordered]@{
    'Credential Validation' = 'Success and Failure'; 'Kerberos Authentication Service' = 'Success and Failure'; 'Kerberos Service Ticket Operations' = 'Success and Failure'
    'Logon' = 'Success and Failure'; 'Special Logon' = 'Success'; 'Account Lockout' = 'Failure'
    'User Account Management' = 'Success and Failure'; 'Security Group Management' = 'Success'; 'Computer Account Management' = 'Success'; 'Other Account Management Events' = 'Success'
    'Directory Service Changes' = 'Success'; 'Directory Service Access' = 'Success and Failure'
    'Process Creation' = 'Success'; 'Audit Policy Change' = 'Success'; 'Authentication Policy Change' = 'Success'
    'Sensitive Privilege Use' = 'Success and Failure'; 'Security System Extension' = 'Success'; 'System Integrity' = 'Success and Failure'; 'Security State Change' = 'Success'
    'Other Object Access Events' = 'Success and Failure'; 'Registry' = 'Success'
}

function Get-BwAuditGaps {
    $rows = @(& auditpol.exe /get /category:* /r | ConvertFrom-Csv)
    foreach ($name in $script:AuditWanted.Keys) {
        $row = $rows | Where-Object { $_.Subcategory -eq $name } | Select-Object -First 1
        if (!$row) { continue }
        $want = $script:AuditWanted[$name]; $have = $row.'Inclusion Setting'
        $needS = $want -match 'Success'; $needF = $want -match 'Failure'
        if (($needS -and $have -notmatch 'Success') -or ($needF -and $have -notmatch 'Failure')) {
            [pscustomobject]@{ name = $name; guid = $row.'Subcategory GUID'; have = $have; want = $want }
        }
    }
}

Add-BwCheck @{
    Id = 'LOG-AUDIT-POLICY'; Title = 'Advanced audit policy captures logons, Kerberos, account and process events'; Category = 'Logging'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Attack = @('T1562.002')
    Description = 'Without these subcategories you cannot write the incident reports (source IP, timeline, accounts used) that earn incident-response points. Enables only; never turns auditing off.'
    FixLabel = 'Enable missing subcategories'
    Test = {
        param($Ctx, $Def)
        $gaps = @(Get-BwAuditGaps)
        $legacy = Get-BwReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy'
        $items = @($gaps | ForEach-Object { "$($_.name): $($_.have) (want $($_.want))" })
        if ($legacy -ne 1) { $items += 'SCENoApplyLegacyAuditPolicy is not 1 (legacy category policy can override subcategories)' }
        if ($items.Count) { New-BwResult -Status fail -Summary "$($gaps.Count) audit subcategories are not collecting." -Items $items } else { New-BwResult -Status pass -Summary "All $($script:AuditWanted.Count) key subcategories are audited." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        $u = Set-BwReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'SCENoApplyLegacyAuditPolicy' 1
        if ($u.old -ne 1) { $undo += $u }
        foreach ($g in @(Get-BwAuditGaps)) {
            $s = if ($g.want -match 'Success' -or $g.have -match 'Success') { 'enable' } else { 'disable' }
            $f = if ($g.want -match 'Failure' -or $g.have -match 'Failure') { 'enable' } else { 'disable' }
            & auditpol.exe /set /subcategory:"$($g.guid)" /success:$s /failure:$f | Out-Null
            $undo += (Register-BwUndo ([ordered]@{ kind = 'auditpol'; guid = $g.guid; name = $g.name; old = $g.have }))
        }
        @{ undo = $undo; message = "Enabled auditing on $($undo.Count) item(s)." }
    }
}

Add-BwRegCheck -Id 'LOG-CMDLINE' -Title 'Process creation events include the command line' -Category 'Logging' -Severity high -Phase 1 -Scoring none -Attack 'T1059' `
    -Description 'Event 4688 with command lines shows exactly what the attacker ran (encoded PowerShell, net user /add, etc.).' `
    -Settings @(@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'; Name = 'ProcessCreationIncludeCmdLine_Enabled'; Value = 1 })

Add-BwRegCheck -Id 'LOG-POWERSHELL' -Title 'PowerShell script block and module logging are on' -Category 'Logging' -Severity high -Phase 1 -Scoring none -Attack 'T1059.001' `
    -Description 'Event 4104 records de-obfuscated script content, the single best source for PowerShell-based attacks.' `
    -Settings @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'; Name = 'EnableScriptBlockLogging'; Value = 1 },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'; Name = 'EnableModuleLogging'; Value = 1 },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames'; Name = '*'; Value = '*'; Type = 'String' })

Add-BwCheck @{
    Id = 'LOG-SIZES'; Title = 'Security and PowerShell logs are large enough to keep evidence'; Category = 'Logging'; Severity = 'medium'; Phase = 1
    Scoring = 'none'; Attack = @('T1070.001')
    Description = 'Default sizes roll over within minutes on a busy DC, destroying evidence before you write the incident report.'
    FixLabel = 'Increase log sizes'
    Test = {
        param($Ctx, $Def)
        $want = @{ 'Security' = 1GB; 'Microsoft-Windows-PowerShell/Operational' = 256MB; 'System' = 128MB; 'Directory Service' = 128MB }
        $bad = @(foreach ($n in $want.Keys) { $l = Get-WinEvent -ListLog $n -ErrorAction SilentlyContinue; if ($l -and $l.MaximumSizeInBytes -lt $want[$n]) { "$n is $([int]($l.MaximumSizeInBytes / 1MB)) MB (want $([int]($want[$n] / 1MB)) MB)" } })
        $cleared = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 1102 } -MaxEvents 5 -ErrorAction SilentlyContinue | ForEach-Object { "Security log CLEARED at $($_.TimeCreated)" })
        if ($cleared.Count) { return New-BwResult -Status fail -Summary 'The Security log has been cleared (event 1102).' -Items ($cleared + $bad) }
        if ($bad.Count) { New-BwResult -Status fail -Summary 'Logs are undersized.' -Items $bad } else { New-BwResult -Status pass -Summary 'Log sizes are adequate.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $want = @{ 'Security' = 1GB; 'Microsoft-Windows-PowerShell/Operational' = 256MB; 'System' = 128MB; 'Directory Service' = 128MB }
        $undo = @(foreach ($n in $want.Keys) { $l = Get-WinEvent -ListLog $n -ErrorAction SilentlyContinue; if ($l -and $l.MaximumSizeInBytes -lt $want[$n]) { & wevtutil.exe sl $n /ms:$($want[$n]) | Out-Null; (Register-BwUndo ([ordered]@{ kind = 'evtlog'; log = $n; old = $l.MaximumSizeInBytes })) } })
        @{ undo = $undo; message = "Resized $($undo.Count) log(s)." }
    }
}

Add-BwCheck @{
    Id = 'FW-PROFILES'; Title = 'Windows Firewall is on for all profiles with default-deny inbound'; Category = 'Firewall'; Severity = 'critical'; Phase = 1
    Scoring = 'medium'; ScoringNote = 'Before turning the firewall on, the fix adds allow-from-any rules for every scored port and ICMP so scoring keeps working. The scoring guard re-tests and rolls back on any regression.'
    Attack = @('T1562.004')
    Description = 'A disabled firewall exposes every DC service (RPC, SMB, LDAP, and anything the Red Team starts listening on). DC role rules (AD DS, DNS, Kerberos) are pre-created and enabled by promotion.'
    FixLabel = 'Protect scored ports, then enable firewall'
    Test = {
        param($Ctx, $Def)
        $bad = @(foreach ($p in Get-NetFirewallProfile -PolicyStore ActiveStore) { if ("$($p.Enabled)" -ne 'True') { "$($p.Name): disabled" } elseif ("$($p.DefaultInboundAction)" -eq 'Allow') { "$($p.Name): default inbound Allow" } })
        if ($bad.Count) { New-BwResult -Status fail -Summary 'Firewall is not enforcing on every profile.' -Items $bad } else { New-BwResult -Status pass -Summary 'All profiles enabled with inbound block by default.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($svc in @($Ctx.Profile.scored)) {
            foreach ($p in @($svc.ports)) {
                if (!$p) { continue }
                $name = "Bulwark-Scored-$($p.protocol)-$($p.port)"
                if (!(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
                    New-NetFirewallRule -Name $name -DisplayName "Bulwark Scored $($svc.name) $($p.protocol)/$($p.port) (any source)" -Direction Inbound -Action Allow -Protocol $p.protocol -LocalPort $p.port -Profile Any -RemoteAddress Any | Out-Null
                    $undo += (Register-BwUndo ([ordered]@{ kind = 'fwrule-created'; name = $name }))
                }
            }
        }
        if (!(Get-NetFirewallRule -Name 'Bulwark-Scored-ICMPv4-Echo' -ErrorAction SilentlyContinue)) {
            New-NetFirewallRule -Name 'Bulwark-Scored-ICMPv4-Echo' -DisplayName 'Bulwark Scored ICMPv4 echo (any source)' -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -Profile Any -RemoteAddress Any | Out-Null
            $undo += (Register-BwUndo ([ordered]@{ kind = 'fwrule-created'; name = 'Bulwark-Scored-ICMPv4-Echo' }))
        }
        foreach ($p in Get-NetFirewallProfile) {
            $undo += (Register-BwUndo ([ordered]@{ kind = 'fwprofile'; profile = "$($p.Name)"; enabled = "$($p.Enabled)"; inbound = "$($p.DefaultInboundAction)"; outbound = "$($p.DefaultOutboundAction)"; logBlocked = "$($p.LogBlocked)"; logAllowed = "$($p.LogAllowed)"; logMax = $p.LogMaxSizeKilobytes }))
        }
        Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
        @{ undo = $undo; message = 'Scored ports protected and firewall enabled on all profiles.' }
    }
}

Add-BwCheck @{
    Id = 'FW-LOGGING'; Title = 'Firewall logs dropped packets'; Category = 'Firewall'; Severity = 'low'; Phase = 2
    Scoring = 'none'; Attack = @('T1046')
    Description = 'pfirewall.log shows Red Team scans and blocked connection attempts with source IPs for incident reports.'
    FixLabel = 'Enable drop logging'
    Test = {
        param($Ctx, $Def)
        $bad = @(foreach ($p in Get-NetFirewallProfile -PolicyStore ActiveStore) { if ("$($p.LogBlocked)" -ne 'True') { "$($p.Name): LogBlocked $($p.LogBlocked)" } })
        if ($bad.Count) { New-BwResult -Status fail -Summary 'Dropped packets are not logged.' -Items $bad } else { New-BwResult -Status pass -Summary 'Dropped packets are logged.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($p in Get-NetFirewallProfile) { (Register-BwUndo ([ordered]@{ kind = 'fwprofile'; profile = "$($p.Name)"; enabled = "$($p.Enabled)"; inbound = "$($p.DefaultInboundAction)"; outbound = "$($p.DefaultOutboundAction)"; logBlocked = "$($p.LogBlocked)"; logAllowed = "$($p.LogAllowed)"; logMax = $p.LogMaxSizeKilobytes })) })
        Set-NetFirewallProfile -Profile Domain, Private, Public -LogBlocked True -LogMaxSizeKilobytes 32767
        @{ undo = $undo; message = 'Drop logging enabled (%SystemRoot%\System32\LogFiles\Firewall\pfirewall.log).' }
    }
}

Add-BwCheck @{
    Id = 'AV-DEFENDER-ON'; Title = 'Microsoft Defender real-time protection is on'; Category = 'Host defense'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; Attack = @('T1562.001')
    Description = 'Red Teams disable Defender (preferences or policy keys) before dropping tools. Defender is built in and free.'
    FixLabel = 'Re-enable Defender protections'
    Test = {
        param($Ctx, $Def)
        $bad = @()
        try {
            $st = Get-MpComputerStatus -ErrorAction Stop; $mp = Get-MpPreference
            if (!$st.AMServiceEnabled) { $bad += 'Antimalware service disabled' }
            if (!$st.RealTimeProtectionEnabled) { $bad += 'Real-time protection off' }
            foreach ($n in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableScriptScanning') { if ($mp.$n) { $bad += "$n = True" } }
            $age = if ($st.AntivirusSignatureLastUpdated) { [int]((Get-Date) - $st.AntivirusSignatureLastUpdated).TotalDays } else { -1 }
        } catch { $bad += "Defender unavailable: $($_.Exception.Message)" }
        foreach ($k in @(@{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; n = 'DisableAntiSpyware' }, @{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; n = 'DisableAntiVirus' }, @{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; n = 'DisableRealtimeMonitoring' })) {
            if ((Get-BwReg $k.p $k.n) -eq 1) { $bad += "Policy $($k.n) = 1" }
        }
        if ($bad.Count) { New-BwResult -Status fail -Summary 'Defender protection is degraded.' -Items $bad } else { New-BwResult -Status pass -Summary "Real-time protection on; signatures $age day(s) old." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($k in @(@{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; n = 'DisableAntiSpyware' }, @{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender'; n = 'DisableAntiVirus' }, @{ p = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection'; n = 'DisableRealtimeMonitoring' })) {
            if ((Get-BwReg $k.p $k.n) -eq 1) { $undo += Remove-BwReg $k.p $k.n }
        }
        $mp = Get-MpPreference
        foreach ($n in 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection', 'DisableScriptScanning') {
            if ($mp.$n) { $p = @{ $n = $false }; Set-MpPreference @p; $undo += (Register-BwUndo ([ordered]@{ kind = 'mppref'; name = $n; old = $true })) }
        }
        $svc = Get-Service WinDefend -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -ne 'Running') { try { Start-Service WinDefend } catch {} }
        @{ undo = $undo; message = 'Defender protections re-enabled.' }
    }
}

Add-BwCheck @{
    Id = 'AV-EXCLUSIONS'; Title = 'No Defender exclusions hide attacker tools'; Category = 'Host defense'; Severity = 'high'; Phase = 1
    Scoring = 'low'; Attack = @('T1562.001')
    Description = 'Exclusions such as C:\Windows\Temp or *.ps1 are a cheap way to make Defender ignore malware. AD DS automatic exclusions are not listed here and are unaffected.'
    FixLabel = 'Remove exclusions'
    Test = {
        param($Ctx, $Def)
        $mp = Get-MpPreference
        $items = @(@($mp.ExclusionPath | Where-Object { $_ } | ForEach-Object { "path: $_" }) + @($mp.ExclusionProcess | Where-Object { $_ } | ForEach-Object { "process: $_" }) + @($mp.ExclusionExtension | Where-Object { $_ } | ForEach-Object { "extension: $_" }))
        if ($items.Count) { New-BwResult -Status fail -Summary "$($items.Count) Defender exclusion(s) configured." -Items $items } else { New-BwResult -Status pass -Summary 'No manual Defender exclusions.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $mp = Get-MpPreference; $undo = @()
        foreach ($x in @($mp.ExclusionPath | Where-Object { $_ })) { Remove-MpPreference -ExclusionPath $x; $undo += (Register-BwUndo ([ordered]@{ kind = 'mpexclusion'; type = 'path'; value = $x })) }
        foreach ($x in @($mp.ExclusionProcess | Where-Object { $_ })) { Remove-MpPreference -ExclusionProcess $x; $undo += (Register-BwUndo ([ordered]@{ kind = 'mpexclusion'; type = 'process'; value = $x })) }
        foreach ($x in @($mp.ExclusionExtension | Where-Object { $_ })) { Remove-MpPreference -ExclusionExtension $x; $undo += (Register-BwUndo ([ordered]@{ kind = 'mpexclusion'; type = 'extension'; value = $x })) }
        @{ undo = $undo; message = "Removed $($undo.Count) exclusion(s)." }
    }
}

Add-BwCheck @{
    Id = 'FW-NETWORK-PROFILE'; Title = 'DC network is classified as the Domain profile'; Category = 'Firewall'; Severity = 'medium'; Phase = 1
    Scoring = 'medium'; ScoringNote = 'Changing the active profile changes which firewall rules apply. Scored-port exposure is re-evaluated by SCORE-FIREWALL-EXPOSURE for whatever profile is active; run it right after.'
    Attack = @('T1562.004')
    Description = 'DCs often come up on the Public profile when Network Location Awareness starts before AD DS. Domain-scoped rules (including many AD DS rules) then do not apply, and Public-only rules unexpectedly do.'
    Manual = "Restart-Service NlaSvc -Force   (wait 10 s, then Get-NetConnectionProfile)`nIf it stays Public, confirm the NIC's DNS server is the DC itself and that the gateway is reachable, then restart NlaSvc again.`nRe-run SCORE-FIREWALL-EXPOSURE and the scoring probes afterwards."
    Test = {
        param($Ctx, $Def)
        $p = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue)
        $items = @($p | ForEach-Object { "$($_.InterfaceAlias): $($_.NetworkCategory) (IPv4 $($_.IPv4Connectivity))" })
        if ($Ctx.IsDC -and @($p | Where-Object { "$($_.NetworkCategory)" -ne 'DomainAuthenticated' }).Count) { New-BwResult -Status warn -Summary 'The DC NIC is not on the Domain profile.' -Items $items }
        else { New-BwResult -Status pass -Summary 'Domain profile active.' -Items $items }
    }
}

Add-BwCheck @{
    Id = 'AV-DETECTIONS'; Title = 'No Defender detections since the session started'; Category = 'Drift & detection'; Severity = 'high'; Phase = 4
    Scoring = 'none'; Attack = @('T1204', 'T1546.008')
    Description = 'Defender detections are direct evidence of Red Team activity (tool drops, sticky-keys attempts, credential dumpers). Each one is an incident report opportunity: time, process, file or registry path.'
    Manual = 'Get-MpThreatDetection | Sort InitialDetectionTime -Descending | Format-List *   then correlate with Security 4624/4688 around that time for the source IP and account.'
    Test = {
        param($Ctx, $Def)
        $d = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $Ctx.SessionStart } | Sort-Object InitialDetectionTime -Descending)
        if (!$d.Count) { return New-BwResult -Status pass -Summary 'No detections since session start.' }
        $names = @{}; foreach ($t in @(Get-MpThreat -ErrorAction SilentlyContinue)) { $names["$($t.ThreatID)"] = $t.ThreatName }
        $items = @($d | Select-Object -First 25 | ForEach-Object { "$($_.InitialDetectionTime.ToString('MM-dd HH:mm:ss')) $($names["$($_.ThreatID)"]) action=$($_.ThreatStatusID) :: $(@($_.Resources) -join ' ; ')" })
        New-BwResult -Status fail -Summary "$($d.Count) Defender detection(s) since session start." -Items $items
    }
}
