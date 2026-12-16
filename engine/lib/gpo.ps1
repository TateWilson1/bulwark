# GPO audit (every GPO: dangerous settings, scripts, preferences, edit rights) and Bulwark hardening GPOs.

function Read-BwRegistryPol([string]$Path) {
    if (!(Test-Path -LiteralPath $Path)) { return @() }
    $b = [IO.File]::ReadAllBytes($Path)
    if ($b.Length -lt 8 -or [Text.Encoding]::ASCII.GetString($b, 0, 4) -ne 'PReg') { return @() }
    $i = 8; $out = New-Object System.Collections.ArrayList
    while ($i + 2 -le $b.Length) {
        if ($b[$i] -ne 0x5B) { break }; $i += 2
        $start = $i; while ($i + 1 -lt $b.Length -and ($b[$i] -ne 0 -or $b[$i + 1] -ne 0)) { $i += 2 }
        $key = [Text.Encoding]::Unicode.GetString($b, $start, $i - $start); $i += 2; $i += 2
        $start = $i; while ($i + 1 -lt $b.Length -and ($b[$i] -ne 0 -or $b[$i + 1] -ne 0)) { $i += 2 }
        $name = [Text.Encoding]::Unicode.GetString($b, $start, $i - $start); $i += 2; $i += 2
        $type = [BitConverter]::ToUInt32($b, $i); $i += 4; $i += 2
        $size = [BitConverter]::ToUInt32($b, $i); $i += 4; $i += 2
        $data = if ($size -gt 0 -and $i + $size -le $b.Length) {
            switch ($type) { 4 { [BitConverter]::ToUInt32($b, $i) } 11 { [BitConverter]::ToUInt64($b, $i) } { $_ -in 1, 2, 7 } { ([Text.Encoding]::Unicode.GetString($b, $i, $size)).TrimEnd([char]0) -replace "`0", '|' } default { 'binary' } }
        } else { $null }
        $i += $size; $i += 2
        [void]$out.Add([pscustomobject]@{ key = $key; name = $name; type = $type; data = $data })
    }
    @($out)
}

function Read-BwInf([string]$Path) {
    $h = @{}
    if (!(Test-Path -LiteralPath $Path)) { return $h }
    $sec = ''
    foreach ($l in [IO.File]::ReadAllLines($Path)) {
        if ($l -match '^\s*\[(.+)\]\s*$') { $sec = $Matches[1]; $h[$sec] = [ordered]@{}; continue }
        if ($sec -and $l -match '^\s*([^=]+?)\s*=\s*(.*)$') { $h[$sec][$Matches[1]] = $Matches[2] }
    }
    $h
}

function Resolve-BwSid([string]$S) {
    $s = $S.Trim().TrimStart('*')
    if ($s -notmatch '^S-1-') { return $s }
    try { (New-Object Security.Principal.SecurityIdentifier($s)).Translate([Security.Principal.NTAccount]).Value } catch { $s }
}

function Get-BwGpoAnalysis($Ctx) {
    if ($Ctx -and $Ctx.Cache.Gpo) { return $Ctx.Cache.Gpo }
    $domain = $Ctx.Domain.DNSRoot; $dsid = $Ctx.DomainSid
    $polRoot = Join-Path (Get-SmbShare -Name SYSVOL).Path "$domain\Policies"
    $links = @{}
    foreach ($o in @(@(Get-ADObject -LDAPFilter '(gPLink=*)' -Properties gPLink) + @(Get-ADObject -Identity $Ctx.Domain.DistinguishedName -Properties gPLink) | Sort-Object DistinguishedName -Unique)) {
        foreach ($m in [regex]::Matches("$($o.gPLink)", '\[LDAP://cn=(\{[^}]+\}),[^;]+;(\d)\]', 'IgnoreCase')) {
            $g = $m.Groups[1].Value.ToUpper(); if (!$links[$g]) { $links[$g] = @() }
            $links[$g] += "$($o.DistinguishedName)$(if ($m.Groups[2].Value -in '1','3') { ' (link disabled)' })"
        }
    }
    $broad = @('S-1-1-0', 'S-1-5-11', 'S-1-5-32-545', 'S-1-5-7', 'S-1-5-32-546', "$dsid-513", "$dsid-514", "$dsid-515")
    $dangerPriv = @('SeDebugPrivilege', 'SeBackupPrivilege', 'SeRestorePrivilege', 'SeTakeOwnershipPrivilege', 'SeLoadDriverPrivilege', 'SeTcbPrivilege', 'SeCreateTokenPrivilege', 'SeAssignPrimaryTokenPrivilege', 'SeSecurityPrivilege', 'SeEnableDelegationPrivilege', 'SeImpersonatePrivilege', 'SeInteractiveLogonRight', 'SeRemoteInteractiveLogonRight')
    $okEditors = @('S-1-5-18', "$dsid-512", "$((Get-ADDomain $Ctx.Forest.RootDomain).DomainSID.Value)-519")
    $result = foreach ($gpo in @(Get-GPO -All | Sort-Object DisplayName)) {
        $id = "{$($gpo.Id.ToString().ToUpper())}"; $dir = Join-Path $polRoot $id
        $f = New-Object System.Collections.ArrayList
        $add = { param($sev, $text) [void]$f.Add([ordered]@{ severity = $sev; text = $text }) }
        $settings = New-Object System.Collections.ArrayList
        foreach ($scope in 'Machine', 'User') {
            foreach ($r in @(Read-BwRegistryPol (Join-Path $dir "$scope\Registry.pol"))) {
                $k = $r.key.ToLower(); $v = "$($r.data)"
                [void]$settings.Add("$scope\$($r.key)\$($r.name) = $v")
                if ($k -match 'policies\\microsoft\\windowsfirewall\\\w*profile$' -and $r.name -eq 'EnableFirewall' -and $v -eq '0') { & $add 'critical' "Turns Windows Firewall OFF ($(Split-Path $r.key -Leaf))" }
                if ($k -match 'windowsfirewall\\firewallrules$' -and $v -match 'Action=Allow' -and $v -match 'Dir=In') {
                    $lp = [regex]::Match($v, 'LPort=([^|]+)').Groups[1].Value; $app = [regex]::Match($v, 'App=([^|]+)').Groups[1].Value; $nm = [regex]::Match($v, 'Name=([^|]+)').Groups[1].Value
                    if (!$lp -and !$app -and $v -notmatch 'Protocol=1\|') { & $add 'critical' "Firewall rule '$nm' allows ALL inbound traffic" } else { & $add 'info' "Firewall rule '$nm' allows inbound $lp $app" }
                }
                if ($k -match 'windows defender' -and $r.name -in 'DisableAntiSpyware', 'DisableAntiVirus', 'DisableRealtimeMonitoring', 'DisableBehaviorMonitoring', 'DisableIOAVProtection' -and $v -eq '1') { & $add 'critical' "Disables Microsoft Defender ($($r.name))" }
                if ($k -match 'windows defender\\exclusions') { & $add 'high' "Defender exclusion $($r.name)" }
                if ($k -match 'wdigest' -and $r.name -eq 'UseLogonCredential' -and $v -eq '1') { & $add 'high' 'Enables WDigest clear-text credential caching' }
                if ($k -match 'control\\lsa$' -and $r.name -eq 'LmCompatibilityLevel' -and [int]$v -lt 3) { & $add 'high' "Allows LM/NTLMv1 (LmCompatibilityLevel=$v)" }
                if ($k -match 'powershell\\scriptblocklogging' -and $r.name -eq 'EnableScriptBlockLogging' -and $v -eq '0') { & $add 'medium' 'Disables PowerShell script block logging' }
                if ($k -match 'winrm\\(service|client)' -and $r.name -eq 'AllowBasic' -and $v -eq '1') { & $add 'medium' "WinRM $($r.name) enabled" }
                if ($k -match 'terminal services' -and $r.name -eq 'UserAuthentication' -and $v -eq '0') { & $add 'medium' 'RDP Network Level Authentication disabled' }
                if ($k -match 'lanmanserver\\parameters' -and $r.name -eq 'SMB1' -and $v -eq '1') { & $add 'high' 'Enables SMBv1' }
                if ($k -match 'currentversion\\(run|runonce)$|explorer\\run$') { & $add $(if ((Get-BwDecodedText $v) -match "$($script:SuspiciousCmd)|$($script:FwTamperPattern)") { 'critical' } else { 'high' }) "Run-key autorun via policy: $($r.name) = $v" }
                if ($v -and (Get-BwDecodedText $v) -match $script:FwTamperPattern) { & $add 'critical' "Firewall tampering value: $($r.key)\$($r.name)" }
            }
            foreach ($ini in 'scripts.ini', 'psscripts.ini') {
                $p = Join-Path $dir "$scope\Scripts\$ini"
                if (Test-Path -LiteralPath $p) {
                    $raw = try { [IO.File]::ReadAllText($p) } catch { '' }
                    foreach ($m in [regex]::Matches($raw, '(?im)^\d+CmdLine=(.*)$')) {
                        $cmd = $m.Groups[1].Value.Trim()
                        $file = Get-ChildItem -LiteralPath (Join-Path $dir "$scope\Scripts") -Recurse -File -ErrorAction SilentlyContinue | Where-Object Name -eq (Split-Path $cmd -Leaf) | Select-Object -First 1
                        $body = if ($file) { try { [IO.File]::ReadAllText($file.FullName) } catch { '' } } else { '' }
                        [void]$settings.Add("$scope script: $cmd")
                        & $add $(if ((Get-BwDecodedText "$cmd $body") -match "$($script:SuspiciousCmd)|$($script:FwTamperPattern)") { 'critical' } else { 'high' }) "$scope $(if ($ini -eq 'psscripts.ini') { 'PowerShell ' })startup/logon script: $cmd"
                    }
                }
            }
            $prefs = Join-Path $dir "$scope\Preferences"
            foreach ($x in @(Get-ChildItem -LiteralPath $prefs -Recurse -Filter *.xml -ErrorAction SilentlyContinue)) {
                $raw = try { [IO.File]::ReadAllText($x.FullName) } catch { '' }
                $kind = $x.Directory.Name
                if ($raw -match 'cpassword="[^"]+') { & $add 'critical' "GPP $kind stores a reversible password (cpassword)" }
                switch ($kind) {
                    'ScheduledTasks' { foreach ($m in [regex]::Matches($raw, '(?s)<Command>(.*?)</Command>(?:.*?<Arguments>(.*?)</Arguments>)?')) { $c = "$($m.Groups[1].Value) $($m.Groups[2].Value)"; [void]$settings.Add("GPP task: $c"); & $add $(if ((Get-BwDecodedText $c) -match "$($script:SuspiciousCmd)|$($script:FwTamperPattern)") { 'critical' } else { 'high' }) "GPP scheduled task pushed to machines: $c" } }
                    'Groups' { foreach ($m in [regex]::Matches($raw, '<Member name="([^"]+)" action="ADD"')) { & $add 'high' "GPP adds $($m.Groups[1].Value) to a local group" } }
                    'Services' { foreach ($m in [regex]::Matches($raw, 'serviceName="([^"]+)"[^>]*startupType="([^"]+)"')) { & $add $(if ($m.Groups[1].Value -match '(?i)mpssvc|bfe|windefend|eventlog') { 'critical' } else { 'info' }) "GPP sets service $($m.Groups[1].Value) to $($m.Groups[2].Value)" } }
                    default { [void]$settings.Add("GPP $kind item") }
                }
            }
        }
        $inf = Read-BwInf (Join-Path $dir 'Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf')
        if ($inf['Privilege Rights']) {
            foreach ($p in $inf['Privilege Rights'].Keys) {
                $sids = @($inf['Privilege Rights'][$p] -split ',' | ForEach-Object { $_.Trim().TrimStart('*') } | Where-Object { $_ })
                [void]$settings.Add("User right ${p}: $(@($sids | ForEach-Object { Resolve-BwSid $_ }) -join ', ')")
                if ($dangerPriv -contains $p) { foreach ($s in $sids) { if ($broad -contains $s -or $s -in 'Everyone', 'Authenticated Users', 'Domain Users', 'Users') { & $add 'critical' "Grants $p to $(Resolve-BwSid $s)" } } }
            }
        }
        if ($inf['Group Membership']) {
            foreach ($k in $inf['Group Membership'].Keys) {
                $v = $inf['Group Membership'][$k]; if (!$v) { continue }
                $grp = Resolve-BwSid ($k -replace '__(Members|Memberof)$')
                # Bulwark's own admin group lock is expected; show it as a setting, not a finding.
                if ($gpo.DisplayName -eq $script:BwLockGpoName) { [void]$settings.Add("Restricted Groups: $grp = $(@($v -split ',' | ForEach-Object { Resolve-BwSid $_ }) -join ', ')"); continue }
                & $add 'high' "Restricted Groups: $grp $(if ($k -match 'Memberof$') { 'is made member of' } else { 'members set to' }) $(@($v -split ',' | ForEach-Object { Resolve-BwSid $_ }) -join ', ')"
            }
        }
        if ($inf['Registry Values']) {
            foreach ($k in $inf['Registry Values'].Keys) {
                $val = ($inf['Registry Values'][$k] -split ',')[-1]
                if ($k -match 'Lsa\\LmCompatibilityLevel$' -and [int]$val -lt 3) { & $add 'high' "Security option allows LM/NTLMv1 (LmCompatibilityLevel=$val)" }
                if ($k -match 'LanManServer\\Parameters\\RequireSecuritySignature$' -and $val -eq '0') { & $add 'medium' 'Security option disables required SMB signing' }
                if ($k -match 'NTDS\\Parameters\\LDAPServerIntegrity$' -and $val -eq '0') { & $add 'medium' 'Security option disables LDAP signing' }
                if ($k -match 'Lsa\\RestrictAnonymous$' -and $val -eq '0') { & $add 'low' 'Anonymous enumeration allowed' }
            }
        }
        if ($inf['System Access']) {
            $sa = $inf['System Access']
            foreach ($k in $sa.Keys) { [void]$settings.Add("Account policy $k = $($sa[$k])") }
            if ($sa['ClearTextPassword'] -eq '1') { & $add 'high' 'Stores passwords with reversible encryption' }
            if ($sa['LockoutBadCount'] -and [int]$sa['LockoutBadCount'] -gt 0 -and [int]$sa['LockoutBadCount'] -lt 15) { & $add 'medium' "Lockout after $($sa['LockoutBadCount']) attempts can be weaponised against scoring accounts" }
            if ($sa['EnableGuestAccount'] -eq '1') { & $add 'high' 'Enables the Guest account' }
        }
        $editors = @()
        try {
            foreach ($perm in @(Get-GPPermission -Guid $gpo.Id -All -ErrorAction Stop)) {
                if ("$($perm.Permission)" -notin 'GpoEdit', 'GpoEditDeleteModifySecurity', 'GpoCustom') { continue }
                $sid = "$($perm.Trustee.Sid.Value)"
                if ($okEditors -notcontains $sid -and !($perm.Trustee.Name -eq 'CREATOR OWNER')) { $editors += [ordered]@{ name = $perm.Trustee.Name; sid = $sid; type = "$($perm.Trustee.SidType)"; level = "$($perm.Permission)" } }
            }
        } catch {}
        foreach ($e in $editors) { & $add 'critical' "$($e.name) ($($e.type)) has $($e.level) on this GPO (GPO abuse)" }
        $isDefault = $id -in '{31B2F340-016D-11D2-945F-00C04FB984F9}', '{6AC1786C-016F-11D2-945F-00C04FB984F9}'
        [ordered]@{
            name = $gpo.DisplayName; id = $id; status = "$($gpo.GpoStatus)"; created = $gpo.CreationTime.ToString('s'); modified = $gpo.ModificationTime.ToString('s')
            active = (@($links[$id] | Where-Object { $_ -notmatch 'link disabled' }).Count -gt 0 -and "$($gpo.GpoStatus)" -ne 'AllSettingsDisabled'); isDefault = $isDefault; isBulwark = $gpo.DisplayName -like 'Bulwark - *'; links = @($links[$id]); settings = @($settings); findings = @($f); editors = $editors
        }
    }
    $r = @($result)
    if ($Ctx) { $Ctx.Cache.Gpo = $r }
    $r
}

# ---------------------------------------------------------------- Bulwark hardening GPOs

# "Process even if the Group Policy objects have not changed" for registry, security (incl. Restricted Groups) and
# advanced audit policy. Without it a GPO is only re-applied when the GPO itself changes, so a Red Team edit to a
# policy value (firewall off, Defender off, audit cleared, member added to Domain Admins) survives until then.
# With it, every background refresh (5 minutes on a DC) puts the GPO's own settings back. Settings the GPO does not
# define (local firewall rules you add, other registry values) are left alone.
$script:BwCse = [ordered]@{ Registry = '{35378EAC-683F-11D2-A89A-00C04FBBCFA2}'; Security = '{827D319E-6EAC-11D2-A4EA-00C04F79F83A}'; Audit = '{F3CCC681-B74C-4060-9F26-CD84525DCA2A}' }
$script:BwReprocess = @(foreach ($g in $script:BwCse.Values) {
        , @("HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\$g", 'NoGPOListChanges', 'DWord', 0)
        , @("HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\$g", 'NoBackgroundPolicy', 'DWord', 0)
    })

$script:BwGpoDefs = @{
    DC = @{
        Name = 'Bulwark - DC Hardening'; Comment = 'Created by Bulwark. Enforces firewall (with scored ports open), Defender, logging and credential protection on domain controllers. Remove-GPO to roll back.'
        Target = 'DC'; Firewall = $true; Audit = $true; Enforce = $true
        Values = @(
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile', 'EnableFirewall', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile', 'DefaultInboundAction', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile', 'DefaultOutboundAction', 'DWord', 0),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'EnableFirewall', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'DefaultInboundAction', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile', 'DefaultOutboundAction', 'DWord', 0),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'EnableFirewall', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'DefaultInboundAction', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile', 'DefaultOutboundAction', 'DWord', 0),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogDroppedPackets', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogFileSize', 'DWord', 32767),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogDroppedPackets', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging', 'LogFileSize', 'DWord', 32767),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogDroppedPackets', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging', 'LogFileSize', 'DWord', 32767),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableRealtimeMonitoring', 'DWord', 0), @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableBehaviorMonitoring', 'DWord', 0),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableIOAVProtection', 'DWord', 0), @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableScriptScanning', 'DWord', 0),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender', 'DisableLocalAdminMerge', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR', 'ExploitGuard_ASR_Rules', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2', 'String', '1'),
             @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', 'e6db77e5-3df2-4cf1-b95a-636979351e5b', 'String', '1'),
             @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '56a863a9-875e-4185-98a7-b882c64b5ce5', 'String', '1'),
             @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '33ddedf1-c6e0-47cb-833e-de6133960387', 'String', '1'),
             @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', 'd3e037e1-3eb8-44c8-a917-57927947596d', 'String', '1'),
             @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4', 'String', '1'),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', 'd1e49aac-8f56-4280-b9ba-993a6d77406c', 'String', '2'),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules', '5beb7efe-fd9a-4556-801d-275e5ffc04cc', 'String', '2'),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging', 'EnableModuleLogging', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames', '*', 'String', '*'),
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', 'DWord', 0),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths', '\\*\NETLOGON', 'String', 'RequireMutualAuthentication=1, RequireIntegrity=1'), @('HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths', '\\*\SYSVOL', 'String', 'RequireMutualAuthentication=1, RequireIntegrity=1'),
            @('HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 'DWord', 0),
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'SCENoApplyLegacyAuditPolicy', 'DWord', 1), @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'NoLMHash', 'DWord', 1),
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'RestrictAnonymous', 'DWord', 1), @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'RestrictAnonymousSAM', 'DWord', 1),
            @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'SMB1', 'DWord', 0), @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters', 'RequireSecuritySignature', 'DWord', 1),
            @('HKLM\SYSTEM\CurrentControlSet\Services\Spooler', 'Start', 'DWord', 4),
            @('HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'FullSecureChannelProtection', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services', 'UserAuthentication', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security', 'MaxSize', 'DWord', 1048576), @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System', 'MaxSize', 'DWord', 131072),
            # Credentials and NTLM: NTLMv2 only, audit every NTLM logon (event 8004 shows pass-the-hash sources), LSASS as a protected process (after reboot).
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'LmCompatibilityLevel', 'DWord', 5),
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0', 'AuditReceivingNTLMTraffic', 'DWord', 2), @('HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters', 'AuditNTLMInDomain', 'DWord', 7),
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'RunAsPPL', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender', 'PUAProtection', 'DWord', 1),
            @('HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters', 'RequireSecuritySignature', 'DWord', 1),
            # The team manages the DC from the console; RDP is not scored on AD (it is on the SQL box, which this GPO does not touch).
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services', 'fDenyTSConnections', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription', 'EnableTranscripting', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription', 'EnableInvocationHeader', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription', 'OutputDirectory', 'String', 'C:\ProgramData\Bulwark\transcripts')
        ) + $script:BwReprocess
    }
    Domain = @{
        Name = 'Bulwark - Domain Baseline'; Comment = 'Created by Bulwark. Scoring-safe baseline for every domain machine: logging and credential protection only. Does not touch firewall state or service ports.'
        Target = 'Domain'; Firewall = $false; Audit = $true; Enforce = $false
        Values = @(
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging', 'DWord', 1), @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging', 'EnableModuleLogging', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames', '*', 'String', '*'),
            @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient', 'EnableMulticast', 'DWord', 0),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths', '\\*\NETLOGON', 'String', 'RequireMutualAuthentication=1, RequireIntegrity=1'), @('HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths', '\\*\SYSVOL', 'String', 'RequireMutualAuthentication=1, RequireIntegrity=1'),
            @('HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest', 'UseLogonCredential', 'DWord', 0),
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'NoLMHash', 'DWord', 1), @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'SCENoApplyLegacyAuditPolicy', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection', 'DisableRealtimeMonitoring', 'DWord', 0),
            @('HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging', 'LogDroppedPackets', 'DWord', 1),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security', 'MaxSize', 'DWord', 524288),
            @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'LmCompatibilityLevel', 'DWord', 5),
            @('HKLM\SOFTWARE\Policies\Microsoft\Windows Defender', 'PUAProtection', 'DWord', 1)
        ) + $script:BwReprocess
    }
}

# Member monitoring (LOG-MEMBER-FORWARDING, docs/member-monitoring.md): members push their security events to this DC.
# Logging only: no firewall, ports, scored services, authentication or passwords. Security filtering applies it to Domain
# Computers only, so it never applies to a domain controller (Set-BwGpoMembersOnly).
$script:BwGpoDefs.Members = @{
    Name = 'Bulwark - Member Monitoring'; Comment = 'Created by Bulwark. Member servers send their security events to the DC (Windows Event Forwarding) for Sentinel. Logging only. Remove-GPO to roll back.'
    Target = 'Domain'; Firewall = $false; Audit = $true; Enforce = $false; MembersOnly = $true; StartServices = @('WinRM')
    Values = @(
        # The forwarder runs as NETWORK SERVICE: the Security log's default access plus read for it (S-1-5-20).
        @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security', 'ChannelAccess', 'String', 'O:BAG:SYD:(A;;0xf0005;;;SY)(A;;0x5;;;BA)(A;;0x1;;;S-1-5-32-573)(A;;0x1;;;S-1-5-20)'),
        @('HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging', 'EnableScriptBlockLogging', 'DWord', 1),
        @('HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit', 'ProcessCreationIncludeCmdLine_Enabled', 'DWord', 1),
        @('HKLM\SYSTEM\CurrentControlSet\Control\Lsa', 'SCENoApplyLegacyAuditPolicy', 'DWord', 1)
    ) + $script:BwReprocess
    # Where to send: this DC's WinRM (5985, Kerberos). Refresh=60: members re-read the subscription every minute.
    Dynamic = { param($Ctx) , @('HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager', '1', 'String', "Server=http://$($env:COMPUTERNAME).$($Ctx.Domain.DNSRoot):5985/wsman/SubscriptionManager/WEC,Refresh=60") }
}

function Get-BwGpoValues($Ctx, $Def) { @($Def.Values) + @(if ($Def.Dynamic) { & $Def.Dynamic $Ctx }) }

function Get-BwGpoTarget($Ctx, [string]$Target) { if ($Target -eq 'DC') { $Ctx.Domain.DomainControllersContainer } else { $Ctx.Domain.DistinguishedName } }

function Set-BwGpoAudit($Ctx, $Gpo, [bool]$Record = $true) {
    $domain = $Ctx.Domain.DNSRoot
    $dir = Join-Path (Get-SmbShare -Name SYSVOL).Path "$domain\Policies\{$($Gpo.Id)}\Machine\Microsoft\Windows NT\Audit"
    $file = Join-Path $dir 'audit.csv'
    $rows = @(& auditpol.exe /get /category:* /r | ConvertFrom-Csv)
    $lines = @('Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value')
    foreach ($n in $script:AuditWanted.Keys) {
        $row = $rows | Where-Object Subcategory -eq $n | Select-Object -First 1; if (!$row) { continue }
        $w = $script:AuditWanted[$n]; $val = if ($w -eq 'Success and Failure') { 3 } elseif ($w -eq 'Failure') { 2 } else { 1 }
        $lines += ",System,Audit $n,$($row.'Subcategory GUID'),$w,,$val"
    }
    $text = ($lines -join "`r`n") + "`r`n"
    $oldBytes = if (Test-Path -LiteralPath $file) { [IO.File]::ReadAllBytes($file) } else { $null }
    if ($oldBytes -and [Text.Encoding]::UTF8.GetString($oldBytes).TrimStart([char]0xFEFF) -eq $text) { return }
    # Existing GPO: keep the audit settings it had, so Undo can put them back.
    $rec = if ($Record) { Register-BwUndo ([ordered]@{ kind = 'gpo-file'; guid = "$($Gpo.Id)"; path = $file; old = $(if ($oldBytes) { [Convert]::ToBase64String($oldBytes) } else { $null }); cse = '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'; name = "$($Gpo.DisplayName) audit.csv" }) }
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    [IO.File]::WriteAllText($file, $text, (New-Object Text.UTF8Encoding($false)))
    Update-BwGpoVersion $Ctx $Gpo '[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'
    if ($rec) { Complete-BwUndo $rec }
}

function Restore-BwGpoFile($R) {
    # Puts a GPO file (audit.csv) back exactly as it was, or removes it if Bulwark created it, then bumps the GPO version.
    $ctx = Get-BwContext; $gpo = Get-GPO -Guid $R.guid -ErrorAction SilentlyContinue
    if (!$gpo) { return }
    if ($R.old) { [IO.File]::WriteAllBytes($R.path, [Convert]::FromBase64String($R.old)) } elseif (Test-Path -LiteralPath $R.path) { Remove-Item -LiteralPath $R.path -Force }
    Update-BwGpoVersion $ctx $gpo $R.cse
    Invoke-BwGpUpdate
}

# GPO writes in SYSVOL can lose a race with Defender or DFSR, which open Registry.pol without delete sharing for a moment.
# Set-GPRegistryValue then throws E_ACCESSDENIED (0x80070005) and leaves Registry.tmp; a full lock gives 0x80070020. Both are
# transient (reproduced in the lab: the retry succeeds and removes the .tmp), so retry them for ~10 s before failing the fix.
function Invoke-BwGpoWrite([scriptblock]$Write) {
    for ($i = 1; ; $i++) {
        try { return (& $Write) }
        catch {
            $e = $_.Exception; while ($e.InnerException -and !($e -is [UnauthorizedAccessException] -or $e -is [IO.IOException])) { $e = $e.InnerException }
            $transient = $e -is [UnauthorizedAccessException] -or $e -is [IO.IOException] -or ($e.HResult -band 0xFFFF) -in 5, 32
            if (!$transient -or $i -ge 6) { throw }
            Start-Sleep -Milliseconds (500 * $i)
        }
    }
}

function Install-BwHardeningGpo($Ctx, [ValidateSet('DC', 'Domain', 'Members')][string]$Kind) {
    # New GPO: one 'gpo-created' record (undo deletes the whole GPO). Existing GPO: every overwritten registry value, the audit
    # settings, each firewall rule added to it, the security template and the link's previous enabled/enforced/order state are
    # recorded BEFORE they change, so Undo restores the GPO as it was instead of leaving Bulwark's settings in it.
    $def = $script:BwGpoDefs[$Kind]
    $undo = @()
    $gpo = Get-GPO -Name $def.Name -ErrorAction SilentlyContinue
    $existing = [bool]$gpo
    if (!$gpo) {
        $rec = Register-BwUndo ([ordered]@{ kind = 'gpo-created'; guid = $null; name = $def.Name })
        $gpo = New-GPO -Name $def.Name -Comment $def.Comment
        $rec.guid = "$($gpo.Id)"; $undo += (Complete-BwUndo $rec)
    }
    foreach ($v in (Get-BwGpoValues $Ctx $def)) {
        if ($existing) {
            $cur = try { Get-GPRegistryValue -Guid $gpo.Id -Key $v[0] -ValueName $v[1] -ErrorAction Stop } catch { $null }
            if ($cur -and "$($cur.Value)" -eq "$($v[3])" -and "$($cur.Type)" -eq "$($v[2])") { continue }
            $rec = Register-BwUndo ([ordered]@{ kind = 'gpo-regvalue'; guid = "$($gpo.Id)"; key = $v[0]; valueName = $v[1]; existed = [bool]$cur; old = $(if ($cur) { $cur.Value }); type = $(if ($cur) { "$($cur.Type)" }); name = "$($def.Name): $($v[1])" })
            Invoke-BwGpoWrite { Set-GPRegistryValue -Guid $gpo.Id -Key $v[0] -ValueName $v[1] -Type $v[2] -Value $v[3] | Out-Null }
            $undo += (Complete-BwUndo $rec)
        } else { Invoke-BwGpoWrite { Set-GPRegistryValue -Guid $gpo.Id -Key $v[0] -ValueName $v[1] -Type $v[2] -Value $v[3] | Out-Null } }
    }
    if ($def.Firewall) {
        $store = "$($Ctx.Domain.DNSRoot)\$($def.Name)"
        $have = @(Get-NetFirewallRule -PolicyStore $store -ErrorAction SilentlyContinue | ForEach-Object Name)
        $add = {
            param($n, [hashtable]$p)
            if ($have -contains $n) { return }
            $r = if ($existing) { Register-BwUndo ([ordered]@{ kind = 'gpo-fwrule-created'; store = $store; name = $n }) }
            Invoke-BwGpoWrite { New-NetFirewallRule -PolicyStore $store -Name $n @p | Out-Null }
            if ($r) { Complete-BwUndo $r }
        }
        foreach ($svc in @($Ctx.Profile.scored)) {
            foreach ($p in @($svc.ports)) {
                if (!$p) { continue }
                $undo += @(& $add "Bulwark-GPO-Scored-$($p.protocol)-$($p.port)" @{ DisplayName = "Bulwark GPO Scored $($svc.name) $($p.protocol)/$($p.port) (any source)"; Direction = 'Inbound'; Action = 'Allow'; Protocol = $p.protocol; LocalPort = $p.port; Profile = 'Any'; RemoteAddress = 'Any' })
            }
        }
        $undo += @(& $add 'Bulwark-GPO-Scored-ICMPv4' @{ DisplayName = 'Bulwark GPO Scored ICMPv4 echo (any source)'; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'ICMPv4'; IcmpType = 8; Profile = 'Any'; RemoteAddress = 'Any' })
        Install-BwScoredRules $Ctx | ForEach-Object { $undo += $_ }
    }
    if ($def.Audit) { Set-BwGpoAudit $Ctx $gpo $existing }
    if ($def.StartServices) { $undo += @(Set-BwGpoServiceStart $Ctx $gpo @($def.StartServices) $existing) }
    if ($def.MembersOnly) { $undo += @(Set-BwGpoMembersOnly $gpo $existing) }
    # Security-option values (LSA, NTLM, SMB, Netlogon, LDAP) also go into the GPO's security template: the Security
    # extension runs after the Registry one, so another GPO's security option (e.g. Default Domain Controllers Policy
    # LDAPServerIntegrity=1) would otherwise overwrite them on every refresh.
    if ($def.Enforce) { $undo += @(Set-BwGpoSecurityValues $Ctx $gpo @($def.Values | Where-Object { $_[0] -like 'HKLM\SYSTEM\*' -and $_[2] -eq 'DWord' })) }
    $undo += @(Set-BwGpoLinked $Ctx $gpo $def.Target $def.Enforce)
    Invoke-BwGpUpdate
    @($undo | Where-Object { $_ })
}

# Link enabled, first in order and Enforced, so a Red Team GPO linked lower down (or one that blocks inheritance) cannot override it.
function Set-BwGpoLinked($Ctx, $Gpo, [string]$Target, [bool]$Enforce = $true) {
    $t = Get-BwGpoTarget $Ctx $Target
    $linked = @((Get-GPInheritance -Target $t).GpoLinks | Where-Object { $_.GpoId -eq $Gpo.Id })
    if (!$linked.Count) {
        $rec = Register-BwUndo ([ordered]@{ kind = 'gpo-link'; guid = "$($Gpo.Id)"; target = $t })
        New-GPLink -Guid $Gpo.Id -Target $t -LinkEnabled Yes -Enforced $(if ($Enforce) { 'Yes' } else { 'No' }) -Order 1 | Out-Null
        return (Complete-BwUndo $rec)
    }
    $l = $linked[0]
    # Only the DC GPO is enforced: two enforced links let the higher one (the domain) win, so an enforced domain baseline would override the DC GPO.
    $want = if ($Enforce) { 'True' } else { 'False' }
    if ("$($l.Enabled)" -eq 'True' -and "$($l.Enforced)" -eq $want -and [int]$l.Order -eq 1) { return }
    $rec = Register-BwUndo ([ordered]@{ kind = 'gpo-link-state'; guid = "$($Gpo.Id)"; target = $t; enabled = "$($l.Enabled)"; enforced = "$($l.Enforced)"; order = [int]$l.Order; name = "$($Gpo.DisplayName) link" })
    if ("$($l.Enabled)" -ne 'True') { Set-GPLink -Guid $Gpo.Id -Target $t -LinkEnabled Yes | Out-Null }
    if ("$($l.Enforced)" -ne $want) { Set-GPLink -Guid $Gpo.Id -Target $t -Enforced $(if ($Enforce) { 'Yes' } else { 'No' }) | Out-Null }
    if ([int]$l.Order -ne 1) { Set-GPLink -Guid $Gpo.Id -Target $t -Order 1 | Out-Null }
    Complete-BwUndo $rec
}

# Merges DWORD security options into the GPO's GptTmpl.inf [Registry Values]. $Values: @(@(path, name, 'DWord', value), ...)
function Set-BwGpoSecurityValues($Ctx, $Gpo, $Values) {
    if (!@($Values).Count) { return }
    $path = Join-Path (Get-SmbShare -Name SYSVOL).Path "$($Ctx.Domain.DNSRoot)\Policies\{$($Gpo.Id)}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
    $oldBytes = if (Test-Path $path) { [IO.File]::ReadAllBytes($path) } else { $null }
    $text = if ($oldBytes) { [IO.File]::ReadAllText($path) } else { "[Unicode]`r`nUnicode=yes`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n" }
    $lines = New-Object System.Collections.Generic.List[string]; foreach ($l in ($text -split "`r?`n")) { if ($l -ne '') { $lines.Add($l) } }
    if (!($lines -contains '[Registry Values]')) { $lines.Add('[Registry Values]') }
    $changed = $false
    foreach ($v in @($Values)) {
        $key = 'MACHINE\' + ($v[0] -replace '^HKLM:?\\', '') + '\' + $v[1]
        $line = "$key=4,$([int64]$v[3])"
        $i = -1; for ($j = 0; $j -lt $lines.Count; $j++) { if ($lines[$j] -like "$key=*") { $i = $j; break } }
        if ($i -ge 0) { if ($lines[$i] -ne $line) { $lines[$i] = $line; $changed = $true } }
        else { $lines.Insert($lines.IndexOf('[Registry Values]') + 1, $line); $changed = $true }
    }
    if (!$changed) { return }
    # Recorded before the template is rewritten.
    $rec = Register-BwUndo ([ordered]@{ kind = 'gpo-gpttmpl'; guid = "$($Gpo.Id)"; old = $(if ($oldBytes) { [Convert]::ToBase64String($oldBytes) } else { $null }); name = $Gpo.DisplayName })
    New-Item -ItemType Directory -Path (Split-Path $path) -Force | Out-Null
    [IO.File]::WriteAllText($path, ($lines -join "`r`n") + "`r`n", [Text.Encoding]::Unicode)
    Update-BwGpoVersion $Ctx $Gpo '[{827D319E-6EAC-11D2-A4EA-00C04F79F83A}{803E14A0-B4FB-11D0-A0D0-00A0C90F574B}]'
    Complete-BwUndo $rec
}

# Used by registry fixes on a DC: when "Bulwark - DC Hardening" exists, a security option is also written into it so a
# conflicting GPO (Default Domain Controllers Policy, or a Red Team GPO) cannot revert the fix at the next refresh.
function Set-BwDcPolicyValue($Ctx, [string]$Path, [string]$Name, $Value) {
    if (!$Ctx.IsDC -or ($Path -notlike 'HKLM:\SYSTEM\*' -and $Path -notlike 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\*')) { return }
    $gpo = Get-GPO -Name $script:BwGpoDefs.DC.Name -ErrorAction SilentlyContinue
    if (!$gpo) { return }
    $r = Set-BwGpoSecurityValues $Ctx $gpo @(, @($Path, $Name, 'DWord', $Value))
    if ($r) { & gpupdate.exe /target:computer /force /wait:120 | Out-Null; $r }
}

# Registers a client-side extension on the GPO and bumps its version (AD and GPT.INI) so clients re-read it.
function Update-BwGpoVersion($Ctx, $Gpo, [string]$CsePair) {
    $dn = "CN={$($Gpo.Id)},CN=Policies,CN=System,$($Ctx.Domain.DistinguishedName)"
    $o = Get-ADObject -Identity $dn -Properties gPCMachineExtensionNames, versionNumber
    $ext = "$($o.gPCMachineExtensionNames)"
    if ($CsePair -and $ext.IndexOf($CsePair, [StringComparison]::OrdinalIgnoreCase) -lt 0) {
        $parts = @([regex]::Matches($ext + $CsePair, '\[[^\]]+\]') | ForEach-Object Value | Sort-Object -Unique)
        Set-ADObject -Identity $dn -Replace @{ gPCMachineExtensionNames = ($parts -join '') }
    }
    # Machine version lives in the low 16 bits; keep the user half.
    $ver = [int]$o.versionNumber + 1
    Set-ADObject -Identity $dn -Replace @{ versionNumber = $ver }
    $ini = Join-Path (Get-SmbShare -Name SYSVOL).Path "$($Ctx.Domain.DNSRoot)\Policies\{$($Gpo.Id)}\GPT.INI"
    [IO.File]::WriteAllText($ini, "[General]`r`nVersion=$ver`r`n", [Text.Encoding]::ASCII)
}

function Test-BwHardeningGpo($Ctx, [string]$Kind) {
    $def = $script:BwGpoDefs[$Kind]
    $gpo = Get-GPO -Name $def.Name -ErrorAction SilentlyContinue
    if (!$gpo) { return New-BwResult -Status fail -Summary "$($def.Name) does not exist." }
    $target = Get-BwGpoTarget $Ctx $def.Target
    $link = @((Get-GPInheritance -Target $target).GpoLinks | Where-Object { $_.GpoId -eq $gpo.Id })
    $bad = @()
    if (!$link.Count -or "$($link[0].Enabled)" -ne 'True') { $bad += "Not linked (enabled) to $target" }
    elseif ($def.Enforce -and "$($link[0].Enforced)" -ne 'True') { $bad += "Link to $target is not Enforced (a GPO linked closer to the DC could override it)" }
    elseif (!$def.Enforce -and "$($link[0].Enforced)" -eq 'True') { $bad += "Link to $target is Enforced, so it overrides the DC hardening GPO on conflicting settings" }
    if ($def.Enforce) {
        $tmpl = Join-Path (Get-SmbShare -Name SYSVOL).Path "$($Ctx.Domain.DNSRoot)\Policies\{$($gpo.Id)}\Machine\Microsoft\Windows NT\SecEdit\GptTmpl.inf"
        $have = if (Test-Path $tmpl) { [IO.File]::ReadAllText($tmpl) } else { '' }
        $sec = @($def.Values | Where-Object { $_[0] -like 'HKLM\SYSTEM\*' -and $_[2] -eq 'DWord' } | Where-Object { $have.IndexOf("MACHINE\$($_[0] -replace '^HKLM\\')\$($_[1])=4,$($_[3])", [StringComparison]::OrdinalIgnoreCase) -lt 0 })
        if ($sec.Count) { $bad += "$($sec.Count) security option(s) missing from the GPO security template (another GPO could override them)" }
    }
    if ("$($gpo.GpoStatus)" -ne 'AllSettingsEnabled') { $bad += "GPO status is $($gpo.GpoStatus)" }
    $vals = Get-BwGpoValues $Ctx $def
    $missing = @(foreach ($v in $vals) { try { $r = Get-GPRegistryValue -Guid $gpo.Id -Key $v[0] -ValueName $v[1] -ErrorAction Stop; if ("$($r.Value)" -ne "$($v[3])") { "$($v[0])\$($v[1])" } } catch { "$($v[0])\$($v[1])" } })
    if ($missing.Count) { $bad += "$($missing.Count) setting(s) missing or changed: $(@($missing | Select-Object -First 4) -join '; ')" }
    if ($def.MembersOnly) {
        $f = Get-BwGpoFilter $gpo
        if ($f.au -eq 'GpoApply' -or $f.dc -ne 'GpoApply') { $bad += 'Security filtering is not "Domain Computers only": it could apply to the domain controller' }
    }
    if ($def.StartServices) {
        $sx = Join-Path (Get-SmbShare -Name SYSVOL).Path "$($Ctx.Domain.DNSRoot)\Policies\{$($gpo.Id)}\Machine\Preferences\Services\Services.xml"
        $have = if (Test-Path -LiteralPath $sx) { [IO.File]::ReadAllText($sx) } else { '' }
        foreach ($n in @($def.StartServices)) { if ($have -notmatch "serviceName=`"$n`"[^>]*serviceAction=`"START`"") { $bad += "Does not start the $n service on members" } }
    }
    # Prove it actually applies on this DC (policy keys present in the registry). The member GPO never applies here.
    $probe = if ($def.MembersOnly) { $null } else { $def.Values | Where-Object { $_[0] -like 'HKLM\SOFTWARE\Policies\*' } | Select-Object -First 1 }
    if ($probe -and (Get-BwReg ($probe[0] -replace '^HKLM\\', 'HKLM:\') $probe[1]) -ne $probe[3]) { $bad += 'Policy not yet applied on this DC (run gpupdate /force)' }
    if ($bad.Count) { New-BwResult -Status fail -Summary "$($def.Name) is not fully in force." -Items $bad }
    else { New-BwResult -Status pass -Summary "$($def.Name) linked, complete$(if (!$def.MembersOnly) { ' and applied' }) ($($vals.Count) settings)." -Items @("Linked to $target", "Modified $($gpo.ModificationTime)") }
}

# Security filtering "Domain Computers only": Authenticated Users keep Read (needed since MS16-072), Domain Computers get Apply.
# Domain controllers are in Domain Controllers, not Domain Computers, so the GPO never applies to them.
function Get-BwGpoFilter($Gpo) {
    $p = { param($n) $x = Get-GPPermission -Guid $Gpo.Id -TargetName $n -TargetType Group -ErrorAction SilentlyContinue; if ($x) { "$($x.Permission)" } else { 'None' } }
    @{ au = (& $p 'Authenticated Users'); dc = (& $p 'Domain Computers') }
}

function Set-BwGpoMembersOnly($Gpo, [bool]$Record = $true) {
    $f = Get-BwGpoFilter $Gpo; $undo = @()
    if ($f.dc -ne 'GpoApply') {
        $rec = if ($Record) { Register-BwUndo ([ordered]@{ kind = 'gpo-perm'; guid = "$($Gpo.Id)"; target = 'Domain Computers'; targetType = 'Group'; old = $f.dc; name = "$($Gpo.DisplayName)\Domain Computers" }) }
        Set-GPPermission -Guid $Gpo.Id -TargetName 'Domain Computers' -TargetType Group -PermissionLevel GpoApply -Replace | Out-Null
        if ($rec) { $undo += (Complete-BwUndo $rec) }
    }
    if ($f.au -eq 'GpoApply') {
        $rec = if ($Record) { Register-BwUndo ([ordered]@{ kind = 'gpo-perm'; guid = "$($Gpo.Id)"; target = 'Authenticated Users'; targetType = 'Group'; old = 'GpoApply'; name = "$($Gpo.DisplayName)\Authenticated Users" }) }
        Set-GPPermission -Guid $Gpo.Id -TargetName 'Authenticated Users' -TargetType Group -PermissionLevel GpoRead -Replace | Out-Null
        if ($rec) { $undo += (Complete-BwUndo $rec) }
    }
    $undo
}

# Group Policy Preferences: set services to Automatic and start them at the next refresh (WinRM is Manual on Windows 11, and
# the event forwarder runs inside it). Starting WinRM opens no port: there is no listener unless one is configured.
function Set-BwGpoServiceStart($Ctx, $Gpo, [string[]]$Names, [bool]$Record = $true) {
    $file = Join-Path (Get-SmbShare -Name SYSVOL).Path "$($Ctx.Domain.DNSRoot)\Policies\{$($Gpo.Id)}\Machine\Preferences\Services\Services.xml"
    $oldBytes = if (Test-Path -LiteralPath $file) { [IO.File]::ReadAllBytes($file) } else { $null }
    if ($oldBytes) { $old = [Text.Encoding]::UTF8.GetString($oldBytes); if (@($Names | Where-Object { $old -notmatch "serviceName=`"$_`"[^>]*serviceAction=`"START`"" }).Count -eq 0) { return } }
    $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $items = foreach ($n in $Names) { "<NTService clsid=`"{AB6F0B67-341F-4e51-92F9-005FBFBA1A43}`" name=`"$n`" image=`"2`" changed=`"$stamp`" uid=`"{$(([guid]::NewGuid()).ToString().ToUpper())}`"><Properties startupType=`"AUTOMATIC`" serviceName=`"$n`" serviceAction=`"START`" timeout=`"30`"/></NTService>" }
    $text = "<?xml version=`"1.0`" encoding=`"utf-8`"?>`r`n<NTServices clsid=`"{2CFB484A-4E96-4b5d-A0B6-093D2F91E6AE}`">$($items -join '')</NTServices>`r`n"
    $cse = '[{91FBB303-0CD5-4055-BF42-E512A681B325}{CC5746A9-9B74-4BE5-AE2E-64379C86E0E4}]'
    $rec = if ($Record) { Register-BwUndo ([ordered]@{ kind = 'gpo-file'; guid = "$($Gpo.Id)"; path = $file; old = $(if ($oldBytes) { [Convert]::ToBase64String($oldBytes) } else { $null }); cse = $cse; name = "$($Gpo.DisplayName) Services.xml" }) }
    New-Item -ItemType Directory -Path (Split-Path $file) -Force | Out-Null
    [IO.File]::WriteAllText($file, $text, (New-Object Text.UTF8Encoding($false)))
    Update-BwGpoVersion $Ctx $Gpo $cse
    if ($rec) { Complete-BwUndo $rec }
}
