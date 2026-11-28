# Firewall hardening and anti-tamper. Red Teams turn the firewall off and plant something that keeps turning it off.

$script:FwTamperPattern = '(?i)(netsh(\.exe)?["'']?\s+(adv)?firewall\s+(set\s+\S+\s+state\s+off|set\s+opmode\s+(mode=)?disable|reset|delete\s+rule)|set-netfirewallprofile[^|;]*-enabled\s+(\$?false|0|"?false"?)|disable-netfirewallrule|remove-netfirewallrule|(sc(\.exe)?|stop-service|set-service)[^|;]*\b(mpssvc|bfe)\b|net\s+stop\s+(mpssvc|bfe)|windowsfirewall[^|;]*enablefirewall[^|;]*\b0\b|\\services\\(mpssvc|bfe)[^|;]*start|new-netfirewallrule[^|;]*-action\s+allow[^|;]*-localport\s+(any|\*|0-65535))'

function Get-BwDecodedText([string]$Text) {
    # Adds the decoded form of any -EncodedCommand payload so obfuscated commands are matched too.
    $out = $Text
    foreach ($m in [regex]::Matches($Text, '(?i)-e(nc|ncodedcommand|c)?\s+([A-Za-z0-9+/=]{16,})')) {
        try { $out += ' ' + [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($m.Groups[2].Value)) } catch {}
    }
    $out
}

function Invoke-BwNeutralize($Items) {
    # Disables tasks/services, removes Run values and WMI consumers found by Find-BwPlanted. Returns undo records.
    foreach ($f in @($Items)) {
        switch ($f.type) {
            'task' { if ($f.enabled) { Disable-ScheduledTask -TaskPath $f.path -TaskName $f.name | Out-Null; (Register-BwUndo ([ordered]@{ kind = 'task'; path = $f.path; name = $f.name; wasEnabled = $true })) } }
            'service' { Set-BwServiceState -Name $f.name -StartType Disabled -Status Stopped }
            'reg' { $u = Remove-BwReg $f.path $f.name; if ($u) { $u } }
            'wmi' {
                foreach ($b in @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding | Where-Object { "$($_.Consumer)" -match [regex]::Escape($f.name) })) { Remove-CimInstance -InputObject $b }
                Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | Where-Object Name -eq $f.name | Remove-CimInstance
                (Register-BwUndo ([ordered]@{ kind = 'note'; name = "removed WMI consumer $($f.name)" }))
            }
        }
    }
}

function Find-BwFirewallTamper { Find-BwPlanted $script:FwTamperPattern -FirewallPolicy }

function Find-BwPlanted([string]$Pattern, [switch]$FirewallPolicy) {
    # Every execution point the Red Team uses to keep re-doing something (turning the firewall off, stopping DNS...).
    $hits = New-Object System.Collections.ArrayList
    $add = { param($where, $name, $text, $fix, $active = $true) [void]$hits.Add([pscustomobject]@{ where = $where; name = $name; text = "$text"; fix = $fix; active = [bool]$active }) }
    foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue)) {
        $act = (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ')
        if ((Get-BwDecodedText $act) -match $Pattern) { & $add 'Scheduled task' "$($t.TaskPath)$($t.TaskName)" $act ([ordered]@{ type = 'task'; path = $t.TaskPath; name = $t.TaskName; enabled = ("$($t.State)" -ne 'Disabled') }) ("$($t.State)" -ne 'Disabled') }
    }
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) {
        if ((Get-BwDecodedText "$($s.PathName)") -match $Pattern) { & $add 'Service' $s.Name $s.PathName ([ordered]@{ type = 'service'; name = $s.Name }) }
    }
    foreach ($a in @(Get-BwAutoruns)) {
        if ((Get-BwDecodedText $a.value) -match $Pattern) { & $add 'Autorun' "$($a.key)\$($a.name)" $a.value $(if ($a.key -ne 'StartupFolder') { [ordered]@{ type = 'reg'; path = $a.key; name = $a.name } } else { $null }) }
    }
    foreach ($c in @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue)) {
        $txt = "$($c.CommandLineTemplate) $($c.ScriptText)"
        if ((Get-BwDecodedText $txt) -match $Pattern) { & $add 'WMI consumer' $c.Name $txt ([ordered]@{ type = 'wmi'; name = $c.Name }) }
    }
    $sysvol = (Get-SmbShare -Name SYSVOL -ErrorAction SilentlyContinue).Path
    if ($sysvol) {
        $gpoActive = @{}
        foreach ($g in @(Get-GPO -All -ErrorAction SilentlyContinue)) {
            $linked = @(Get-ADObject -LDAPFilter "(gPLink=*{$($g.Id)}*)" -Properties gPLink -ErrorAction SilentlyContinue | Where-Object { "$($_.gPLink)" -match "(?i)\{$($g.Id)\}[^;]*;[02]\]" }).Count
            $gpoActive["{$($g.Id.ToString().ToUpper())}"] = ($linked -gt 0 -and "$($g.GpoStatus)" -ne 'AllSettingsDisabled')
        }
        foreach ($f in @(Get-ChildItem -LiteralPath $sysvol -Recurse -File -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.ps1', '.bat', '.cmd', '.vbs', '.js', '.xml', '.ini' -and $_.Length -lt 2MB })) {
            $txt = try { [IO.File]::ReadAllText($f.FullName) } catch { '' }
            if ((Get-BwDecodedText $txt) -match $Pattern) { $gid = [regex]::Match($f.FullName, '\{[0-9A-Fa-f-]{36}\}').Value.ToUpper(); $act = if ($gid -and $gpoActive.ContainsKey($gid)) { $gpoActive[$gid] } else { $true }; & $add $(if ($act) { 'SYSVOL / GPO script' } else { 'SYSVOL script in disabled/unlinked GPO' }) $f.FullName.Substring($sysvol.Length) ($Matches[0]) $null $act }
        }
    }
    if ($FirewallPolicy) { foreach ($p in 'DomainProfile', 'PrivateProfile', 'PublicProfile', 'StandardProfile') {
        $k = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$p"
        if ((Get-BwReg $k 'EnableFirewall') -eq 0) { & $add 'Policy registry' "$p\EnableFirewall" '0 (firewall forced OFF by policy - check GPOs and local policy)' ([ordered]@{ type = 'reg'; path = $k; name = 'EnableFirewall' }) }
    } }
    @($hits)
}

Add-BwCheck @{
    Id = 'FW-TAMPER-PERSISTENCE'; Title = 'Nothing is planted to keep turning the firewall off'; Category = 'Firewall'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; Attack = @('T1562.004', 'T1053.005', 'T1546.003', 'T1547.001')
    Description = 'Classic CCDC move: disable the firewall, then plant a scheduled task, service, Run key, WMI subscription, GPO script or policy value that turns it off again every few minutes. Hunts all of them (including base64-encoded PowerShell) for netsh/Set-NetFirewallProfile/MpsSvc tampering.'
    Manual = 'For GPO scripts: open the GPO named by the GUID in the path (Get-GPO -Guid <guid>) and remove the script. Then enable the Sentinel watchdog so any future disable is reverted within a minute.'
    FixLabel = 'Neutralise tamper persistence'
    Test = {
        param($Ctx, $Def)
        $all = @(Find-BwFirewallTamper); $h = @($all | Where-Object active); $dormant = @($all | Where-Object { !$_.active })
        if (!$h.Count -and $dormant.Count) { return New-BwResult -Status warn -Summary "$($dormant.Count) tamper item(s) neutralised (disabled) but still present; export as evidence, then delete." -Items ($dormant | ForEach-Object { "NEUTRALISED $($_.where): $($_.name) => $($_.text)" }) }
        if ($h.Count) { New-BwResult -Status fail -Summary "$($h.Count) firewall-tampering execution point(s) found." -Items ($h | ForEach-Object { "$($_.where): $($_.name) => $($_.text)" }) -Data @($h | Where-Object fix | ForEach-Object fix) }
        else { New-BwResult -Status pass -Summary 'No tasks, services, autoruns, WMI consumers, SYSVOL scripts or policy values tamper with the firewall.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(Invoke-BwNeutralize $Result.data)
        @{ undo = $undo; message = "Neutralised $($undo.Count) item(s). SYSVOL/GPO scripts must be removed from their GPO (see guided steps)." }
    }
}

Add-BwCheck @{
    Id = 'FW-SERVICES'; Title = 'Firewall services (MpsSvc, BFE) are running and automatic'; Category = 'Firewall'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; Attack = @('T1562.004')
    Description = 'Stopping or disabling the Windows Defender Firewall service (MpsSvc) or Base Filtering Engine (BFE) silently removes all filtering.'
    FixLabel = 'Restore and start services'
    Test = {
        param($Ctx, $Def)
        $bad = @(foreach ($n in 'BFE', 'MpsSvc') { $s = Get-CimInstance Win32_Service -Filter "Name='$n'"; if (!$s -or $s.State -ne 'Running' -or $s.StartMode -ne 'Auto') { "$n is $($s.State) / $($s.StartMode)" } })
        if ($bad.Count) { New-BwResult -Status fail -Summary 'Firewall plumbing is stopped or disabled.' -Items $bad } else { New-BwResult -Status pass -Summary 'BFE and MpsSvc running, automatic.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($n in 'BFE', 'MpsSvc') {
            $k = "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
            if ((Get-BwReg $k 'Start') -ne 2) { $undo += Set-BwReg $k 'Start' 2 }
            if ((Get-Service $n).Status -ne 'Running') { Start-Service $n }
        }
        @{ undo = $undo; message = 'Firewall services restored.' }
    }
}

Add-BwCheck @{
    Id = 'FW-BROAD-ALLOW'; Title = 'No wide-open inbound allow rules'; Category = 'Firewall'; Severity = 'high'; Phase = 1
    Scoring = 'low'; ScoringNote = 'Bulwark-Scored-* rules and rules that serve a scored port are never touched.'
    Attack = @('T1562.004')
    Description = 'An enabled inbound rule allowing any protocol, any port, any program from any address (e.g. "Allow All" or a rule for a backdoor port) defeats the firewall without turning it off.'
    FixLabel = 'Disable wide-open rules'
    Test = {
        param($Ctx, $Def)
        $fw = Get-BwFirewallModel $Ctx
        $odd = @($fw.Rules | Where-Object {
                # Rules limited to a Windows app package (Start, Search, account pages) only apply to that app: not wide open.
                $_.Action -eq 'Allow' -and $_.Name -notlike 'Bulwark-*' -and !$_.Package -and $_.RemoteAddress -contains 'Any' -and $_.Program -eq 'Any' -and $_.Service -eq 'Any' -and
                ($_.Protocol -eq 'Any' -or ($_.LocalPort -contains 'Any' -and $_.Protocol -in 'TCP', 'UDP', '6', '17'))
            })
        if ($odd.Count) { New-BwResult -Status fail -Summary "$($odd.Count) wide-open allow rule(s)." -Items ($odd | ForEach-Object { "$($_.DisplayName) [$($_.Name)] $($_.Protocol)/$($_.LocalPort -join ',') profile $($_.Profile)" }) -Data @($odd | ForEach-Object Name) }
        else { New-BwResult -Status pass -Summary 'No any-port/any-program allow rules.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($n in @($Result.data)) { Disable-NetFirewallRule -Name $n; (Register-BwUndo ([ordered]@{ kind = 'fwrule-disabled'; name = $n })) })
        @{ undo = $undo; message = "Disabled $($undo.Count) rule(s)." }
    }
}

Add-BwCheck @{
    Id = 'FW-LATERAL-RULES'; Title = 'Remote-administration rule groups used for lateral movement are closed'; Category = 'Firewall'; Severity = 'medium'; Phase = 2
    Scoring = 'low'; ScoringNote = 'Not used by any scored check. Your team manages the DC through the NETLAB console, so remote MMC/event-log/task management is not needed.'
    Attack = @('T1021.003', 'T1047', 'T1053.005', 'T1569.002')
    Description = 'Remote Event Log, Scheduled Task, Service and Volume management plus WMI/DCOM inbound rules make wmiexec, atexec and remote service creation easier.'
    FixLabel = 'Disable lateral-movement rule groups'
    Test = {
        param($Ctx, $Def)
        $groups = '@FirewallAPI.dll,-29502', '@FirewallAPI.dll,-33002', '@FirewallAPI.dll,-29002', '@FirewallAPI.dll,-34501', '@FirewallAPI.dll,-34251'
        $names = @('Remote Event Log Management', 'Remote Scheduled Tasks Management', 'Remote Service Management', 'Remote Volume Management', 'Windows Management Instrumentation (WMI)')
        $on = @(Get-NetFirewallRule -Direction Inbound -Enabled True -ErrorAction SilentlyContinue | Where-Object { $names -contains $_.DisplayGroup })
        if ($on.Count) { New-BwResult -Status warn -Summary "$($on.Count) remote-management rule(s) enabled." -Items ($on | ForEach-Object { "$($_.DisplayGroup): $($_.DisplayName)" }) -Data @($on | ForEach-Object Name) }
        else { New-BwResult -Status pass -Summary 'Remote management rule groups are closed.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($n in @($Result.data)) { Disable-NetFirewallRule -Name $n; (Register-BwUndo ([ordered]@{ kind = 'fwrule-disabled'; name = $n })) })
        @{ undo = $undo; message = "Disabled $($undo.Count) rule(s)." }
    }
}
