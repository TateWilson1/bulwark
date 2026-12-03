# Group Policy: audit every GPO and deploy Bulwark's hardening GPOs.

Add-BwCheck @{
    Id = 'GPO-DANGEROUS-SETTINGS'; Title = 'No GPO disables defenses, pushes scripts/tasks or grants dangerous rights'; Category = 'Group Policy'; Severity = 'critical'; Phase = 1
    Scoring = 'medium'; ScoringNote = 'The fix disables (does not delete) only non-default, non-Bulwark GPOs that carry critical findings. An inject-required GPO would stop applying; review the list first.'
    Attack = @('T1484.001', 'T1562.004', 'T1053.005')
    Description = 'Reads every GPO directly from SYSVOL (Registry.pol, GptTmpl.inf, scripts.ini, Group Policy Preferences): firewall or Defender turned off by policy, startup/logon scripts, GPP scheduled tasks, local admin group changes, dangerous user rights (SeDebug/SeBackup to Everyone or Domain Users), weak NTLM/SMB/LDAP options and reversible passwords. A Red Team with Domain Admin often hides persistence here because it re-applies every 5 minutes on DCs.'
    Manual = 'Open the Group Policy tab for details per GPO. To neutralise: Set-GPLink -Name <gpo> -Target <ou> -LinkEnabled No, or (Get-GPO -Name <gpo>).GpoStatus = "AllSettingsDisabled". Preserve a report first: Get-GPOReport -Name <gpo> -ReportType Html -Path C:\ProgramData\Bulwark\exports\<gpo>.html'
    FixLabel = 'Disable malicious GPOs'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $a = @(Get-BwGpoAnalysis $Ctx)
        $items = @(); $data = @(); $worst = 'pass'
        foreach ($g in $a) {
            if (!$g.active) { foreach ($f in @($g.findings | Where-Object { $_.severity -in 'critical', 'high' })) { $items += "[neutralised: GPO disabled or unlinked] $($g.name): $($f.text)" }; continue }
            foreach ($f in @($g.findings | Where-Object { $_.severity -in 'critical', 'high', 'medium' })) {
                $items += "[$($f.severity)] $($g.name): $($f.text)"
                if ($f.severity -in 'critical', 'high') { $worst = 'fail' } elseif ($worst -eq 'pass') { $worst = 'warn' }
            }
            if ($g.active -and !$g.isDefault -and !$g.isBulwark -and @($g.findings | Where-Object severity -eq 'critical').Count -and $g.status -ne 'AllSettingsDisabled') { $data += [ordered]@{ guid = $g.id.Trim('{}'); name = $g.name; status = $g.status } }
        }
        if ($worst -eq 'pass' -and $items.Count) { New-BwResult -Status warn -Summary 'Dangerous GPOs are neutralised (disabled/unlinked); delete them after saving evidence.' -Items $items }
        elseif ($worst -eq 'pass') { New-BwResult -Status pass -Summary "$($a.Count) GPO(s) reviewed; no dangerous settings." -Items @($a | ForEach-Object { "$($_.name): $(@($_.links).Count) link(s), modified $($_.modified)" }) }
        else { New-BwResult -Status $worst -Summary "$(@($items).Count) risky setting(s) across $($a.Count) GPO(s)." -Items $items -Data $data }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($g in @($Result.data)) { $rec = Register-BwUndo ([ordered]@{ kind = 'gpo-status'; guid = $g.guid; old = $g.status; name = $g.name }); $o = Get-GPO -Guid $g.guid; $o.GpoStatus = 'AllSettingsDisabled'; (Complete-BwUndo $rec) })
        & gpupdate.exe /target:computer /force /wait:120 | Out-Null
        @{ undo = $undo; message = "Disabled $($undo.Count) GPO(s) and refreshed policy. Default-GPO findings must be corrected by hand (see guided steps)." }
    }
}

Add-BwCheck @{
    Id = 'GPO-EDIT-RIGHTS'; Title = 'Only Domain/Enterprise Admins can edit GPOs'; Category = 'Group Policy'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; Attack = @('T1484.001')
    Description = 'Edit rights on a GPO linked to the domain or the Domain Controllers OU are equivalent to Domain Admin: the holder can push a scheduled task to every machine.'
    FixLabel = 'Reduce to read'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $hits = @(foreach ($g in @(Get-BwGpoAnalysis $Ctx)) { foreach ($e in @($g.editors)) { [ordered]@{ guid = $g.id.Trim('{}'); gpo = $g.name; name = $e.name; type = $e.type; level = $e.level } } })
        if ($hits.Count) { New-BwResult -Status fail -Summary "$($hits.Count) unexpected GPO editor(s)." -Items ($hits | ForEach-Object { "$($_.gpo): $($_.name) ($($_.level))" }) -Data $hits }
        else { New-BwResult -Status pass -Summary 'No unexpected GPO edit rights.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($h in @($Result.data)) {
            $tt = if ($h.type -match 'Group') { 'Group' } elseif ($h.type -match 'Computer') { 'Computer' } else { 'User' }
            $short = ($h.name -split '\\')[-1]
            Set-GPPermission -Guid $h.guid -TargetName $short -TargetType $tt -PermissionLevel GpoRead -Replace | Out-Null
            $undo += (Register-BwUndo ([ordered]@{ kind = 'gpo-perm'; guid = $h.guid; target = $short; targetType = $tt; old = $h.level; name = "$($h.gpo)\$short" }))
        }
        @{ undo = $undo; message = "Reduced $($undo.Count) principal(s) to read." }
    }
}

Add-BwCheck @{
    Id = 'GPO-BULWARK-DC'; Title = 'Bulwark DC hardening GPO is linked and applied'; Category = 'Group Policy'; Severity = 'high'; Phase = 2
    Scoring = 'low'; ScoringNote = 'Adds scored-port allow rules to the GPO and locally before enforcing the firewall; the guard re-tests DNS/WinRM/ICMP after gpupdate. Registry values outside Policies keys (WDigest, Spooler, SMB) remain if the GPO is later removed.'
    Attack = @('T1562.004', 'T1562.001', 'T1003.001')
    Description = 'Puts the DC hardening into a GPO linked to the Domain Controllers OU so it re-applies every 5 minutes. Policy-enforced firewall and Defender settings override local changes: a Red Team "netsh advfirewall set allprofiles state off" or Set-MpPreference no longer sticks. Includes advanced audit policy, PowerShell/command-line logging, LLMNR off, WDigest off, SMB1 off and signing on, Spooler disabled, Zerologon enforcement, RDP NLA, larger logs and Defender DisableLocalAdminMerge (local exclusions ignored).'
    FixLabel = 'Create, link and apply GPO'
    Test = { param($Ctx, $Def); if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }; Test-BwHardeningGpo $Ctx 'DC' }
    Fix = { param($Ctx, $Def, $Result); $u = @(Install-BwHardeningGpo $Ctx 'DC'); @{ undo = $u; message = 'Bulwark - DC Hardening created/updated, linked to Domain Controllers and applied (gpupdate).' } }
}

Add-BwCheck @{
    Id = 'GPO-BULWARK-DOMAIN'; Title = 'Bulwark domain baseline GPO is linked'; Category = 'Group Policy'; Severity = 'medium'; Phase = 2
    Scoring = 'medium'; ScoringNote = 'Applies to the SQL server and Windows 11 too. It only changes logging and credential protection (no firewall state, ports or services), but Bulwark can probe only this DC: watch the SQL checks in Quotient for two rounds afterwards.'
    Attack = @('T1003.001', 'T1557.001', 'T1059.001')
    Description = 'Domain-wide logging (PowerShell, command line, advanced audit), LLMNR off, WDigest off, no LM hashes, Defender real-time protection enforced. Gives you evidence from member servers for incident reports.'
    FixLabel = 'Create and link domain GPO'
    Test = { param($Ctx, $Def); if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }; Test-BwHardeningGpo $Ctx 'Domain' }
    Fix = { param($Ctx, $Def, $Result); $u = @(Install-BwHardeningGpo $Ctx 'Domain'); @{ undo = $u; message = 'Bulwark - Domain Baseline created/updated and linked to the domain. Members apply it within ~90 minutes or on gpupdate /force.' } }
}

Add-BwCheck @{
    Id = 'LOG-MEMBER-FORWARDING'; Title = 'Sentinel also sees the member servers (SQL, Windows 11)'; Category = 'Drift & detection'; Severity = 'high'; Phase = 1
    Scoring = 'low'; ScoringNote = 'Logging only on the members (no firewall, ports, scored services or passwords). On this DC it starts the Windows Event Collector, which Windows already registers on the WinRM 5985 address; the WinRM listener, its authentication and the scoring endpoint are not changed, and the guard re-tests WinRM. Members connect out to this DC; nothing new listens on them.'
    Attack = @('T1562.002', 'T1059.001', 'T1136.001', 'T1543.003')
    Description = 'Windows Event Forwarding: the SQL server and Windows 11 push their security events (process creation, PowerShell, new accounts and admins, services, tasks, logons, Defender, firewall, Sysmon if installed) to this DC, where Sentinel runs them through the same rules and labels each alert with the machine it came from. Sets up the collector on this DC (Windows Event Collector service, ForwardedEvents log, subscription "Bulwark-Members") and the GPO "Bulwark - Member Monitoring", which applies to Domain Computers only. If a member stops reporting, Sentinel raises MEMBER-SILENT. See docs/member-monitoring.md.'
    Manual = 'Nothing to do on the members: Group Policy does it all, and each member joins at its next background refresh (within 90 minutes) or reboot. Only if you want it immediately: gpupdate /target:computer /force on that member. Check on this DC: wecutil gr Bulwark-Members (each member Active with a recent heartbeat). On a member: Get-WinEvent Microsoft-Windows-Forwarding/Operational -MaxEvents 5.'
    FixLabel = 'Turn on member monitoring'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $w = Get-BwWefStatus
        $bad = @()
        if ($w.service -ne 'Running' -or $w.startMode -ne 'Auto') { $bad += "Windows Event Collector service is $($w.service) / $($w.startMode) (needs Running / Automatic)" }
        if (!$w.logEnabled) { $bad += 'The ForwardedEvents log is turned off' }
        $acl = Get-BwWsmanUrlAcl
        if ($acl.reserved -and !$acl.wec) { $bad += "The WinRM address $($script:BwWsmanUrl) is not shared with the Event Collector (known Server 2016+ issue): members could not deliver their events" }
        if (!$w.subscription) { $bad += "Subscription $($script:BwWefSub) does not exist" } elseif (!$w.current) { $bad += "Subscription $($script:BwWefSub) is disabled or out of date" }
        $g = Test-BwHardeningGpo $Ctx 'Members'
        if ($g.status -ne 'pass') { $bad += "$($g.summary) $(@($g.items) -join '; ')".Trim() }
        if ($bad.Count) { return New-BwResult -Status fail -Summary 'Member servers are not monitored: Sentinel sees only this DC.' -Items $bad }
        $now = Get-Date
        $src = @($w.sources)
        $items = @(); $missing = @()
        foreach ($m in @(Get-BwWefExpectedMembers)) {
            $s = $src | Where-Object { $_.host -ieq $m.fqdn -or ($_.host -split '\.')[0] -ieq $m.name } | Select-Object -First 1
            $age = if ($s -and $s.lastHeartbeat) { [int]($now - $s.lastHeartbeat).TotalSeconds } else { $null }
            if ($s -and $s.status -eq 'Active' -and $null -ne $age -and $age -lt 600) { $items += "$($m.name): reporting (last heard $age s ago)" }
            elseif ($s) { $missing += $m.name; $items += "$($m.name): NOT reporting ($($s.status)$(if ($null -ne $age) { ", last heard $([math]::Round($age / 60)) min ago" })$(if ($s.lastError -and $s.lastError -ne '0') { ", error $($s.lastError)" })). On it: Start-Service WinRM; gpupdate /target:computer /force" }
            else { $missing += $m.name; $items += "$($m.name): not reporting yet; it joins at its next Group Policy refresh (within 90 minutes) or reboot, nothing to do on it" }
        }
        if ($missing.Count) { New-BwResult -Status warn -Summary "Set up; not reporting yet: $($missing -join ', ')." -Items $items }
        else { New-BwResult -Status pass -Summary "Every member server is sending its events to Sentinel ($(@($items).Count))." -Items $items }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $u = @(Install-BwWefCollector $Ctx) + @(Install-BwHardeningGpo $Ctx 'Members')
        @{ undo = $u; message = "Collector and subscription $($script:BwWefSub) ready on this DC; GPO '$($script:BwGpoDefs.Members.Name)' linked for Domain Computers. Nothing to do on the members: each joins at its next Group Policy refresh (within 90 minutes) or reboot." }
    }
}

Add-BwCheck @{
    Id = 'EDR-SENTINEL'; Title = 'Sentinel EDR is installed and reporting'; Category = 'Drift & detection'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Attack = @('T1562.001')
    Description = 'Sentinel runs every minute as SYSTEM: detects credential dumping, DCSync, Kerberoasting, spray, new admins/tasks/services, log clearing, Defender and firewall tampering, offensive PowerShell and scored-DNS tampering, and automatically re-enables the firewall/Defender, removes IFEO backdoors, disables malicious new tasks and repairs the scored DNS record. If the Red Team disables the task this check fails.'
    FixLabel = 'Install / repair Sentinel'
    Test = {
        param($Ctx, $Def)
        $s = Get-BwSentinelStatus
        if ($s.healthy -and !(Test-BwSentinelFastTrigger)) { New-BwResult -Status fail -Summary 'Sentinel runs only once a minute: it was installed without the instant triggers (service stopped, firewall rule changed). Repair it.' }
        elseif ($s.healthy) { New-BwResult -Status pass -Summary "Sentinel healthy; last pass $($s.ageSeconds)s ago; reacts at once to scored-service and firewall changes." }
        elseif ($s.starting) { New-BwResult -Status warn -Summary 'Sentinel is starting: its first pass reads the existing event logs and takes a few minutes. Check again shortly.' }
        elseif ($s.installed) {
            $a = $s.ageSeconds
            $ago = if ($null -eq $a) { 'never' } elseif ($a -lt 90) { "$a s ago" } elseif ($a -lt 5400) { "$([math]::Round($a / 60)) min ago" } else { "$([math]::Round($a / 3600)) h ago" }
            if ("$($s.state)" -eq 'Disabled') { New-BwResult -Status fail -Summary "Sentinel task is disabled; last report $ago." }
            else { New-BwResult -Status fail -Summary "Sentinel is stalled: its task is $("$($s.state)".ToLower()) but it $(if ($null -eq $a) { 'has never reported' } else { "last reported $ago" }). Repair it." }
        }
        else { New-BwResult -Status fail -Summary 'Sentinel is not installed.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $existed = [bool](Get-ScheduledTask -TaskName 'Bulwark Sentinel' -ErrorAction SilentlyContinue)
        Install-BwSentinel | Out-Null
        Start-Sleep -Seconds 20
        @{ undo = $(if (!$existed) { @((Register-BwUndo ([ordered]@{ kind = 'sentinel-installed'; name = 'Bulwark Sentinel' }))) } else { @() }); message = 'Sentinel installed and started (runs every minute as SYSTEM).' }
    }
}
