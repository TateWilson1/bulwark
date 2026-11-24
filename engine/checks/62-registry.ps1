# Registry security: who can write the keys that run code, dangerous values Red Teams plant, remote registry exposure,
# and change auditing (SACLs) on persistence keys so event 4657 names who changed them.

$script:BwRegLow = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-32-545' = 'Users'; 'S-1-5-4' = 'INTERACTIVE'; 'S-1-5-7' = 'ANONYMOUS LOGON'; 'S-1-5-2' = 'NETWORK'; 'S-1-5-32-546' = 'Guests' }
# SetValue | CreateSubKey | Delete | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL
$script:BwRegWriteMask = 0x2 -bor 0x4 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000
$script:BwRegSensitive = @(
    'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit',
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug', 'SOFTWARE\Microsoft\NetSh',
    'SYSTEM\CurrentControlSet\Control\Lsa', 'SYSTEM\CurrentControlSet\Control\SecurityProviders', 'SYSTEM\CurrentControlSet\Control\Session Manager',
    'SYSTEM\CurrentControlSet\Control\Print\Monitors', 'SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders', 'SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg',
    'SOFTWARE\Policies\Microsoft\WindowsFirewall', 'SOFTWARE\Policies\Microsoft\Windows Defender', 'SOFTWARE\Microsoft\Windows Defender', 'SYSTEM\CurrentControlSet\Services'
)
# Keys whose changes are worth an audited event with the user name (Sysmon also sees them, but can be stopped).
$script:BwRegAuditKeys = @(
    'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
    'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options', 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug',
    'SOFTWARE\Microsoft\NetSh', 'SYSTEM\CurrentControlSet\Control\Lsa', 'SYSTEM\CurrentControlSet\Control\SecurityProviders', 'SYSTEM\CurrentControlSet\Control\Print\Monitors',
    'SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders', 'SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg',
    # Hooks hunted by PERSIST-HOOKS: a change here makes Sentinel re-run that hunt at once.
    'SOFTWARE\Microsoft\Command Processor', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders', 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders',
    'SYSTEM\CurrentControlSet\Control\LsaExtensionConfig'
)
# Everyone: SetValue | CreateSubKey | Delete | WRITE_DAC | WRITE_OWNER, success, this key and subkeys.
$script:BwRegAuditRights = [System.Security.AccessControl.RegistryRights]'SetValue, CreateSubKey, Delete, ChangePermissions, TakeOwnership'

function Open-BwHklm([string]$Sub, [System.Security.AccessControl.RegistryRights]$Rights = 'ReadPermissions') {
    try { [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($Sub, [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, $Rights) } catch { $null }
}

function Restore-BwRegSddl([string]$Path, [string]$Sddl, [bool]$Audit) {
    $sub = $Path -replace '^HKLM:\\', ''
    $sections = if ($Audit) { [System.Security.AccessControl.AccessControlSections]::Audit } else { [System.Security.AccessControl.AccessControlSections]::Access }
    $k = Open-BwHklm $sub $(if ($Audit) { 'ReadPermissions, ChangePermissions' } else { 'ReadPermissions, ChangePermissions' })
    if (!$k) { throw "Cannot open $Path" }
    $sec = New-Object System.Security.AccessControl.RegistrySecurity
    $sec.SetSecurityDescriptorSddlForm($Sddl, $sections)
    $k.SetAccessControl($sec); $k.Close()
}

function Get-BwRegAclProblems($Ctx) {
    $domainSid = if ($Ctx.IsDC) { "$($Ctx.Domain.DomainSID.Value)" } else { '' }
    $okDomainRids = '500', '512', '518', '519', '516', '498', '521'
    $keys = New-Object System.Collections.Generic.List[string]
    foreach ($s in $script:BwRegSensitive) { $keys.Add($s) }
    $svc = Open-BwHklm 'SYSTEM\CurrentControlSet\Services' 'ReadKey'
    if ($svc) { foreach ($n in $svc.GetSubKeyNames()) { $keys.Add("SYSTEM\CurrentControlSet\Services\$n") }; $svc.Close() }
    foreach ($sub in $keys) {
        $k = Open-BwHklm $sub; if (!$k) { continue }
        try { $acl = $k.GetAccessControl() } catch { $k.Close(); continue }
        $k.Close()
        $owner = "$($acl.GetOwner([System.Security.Principal.SecurityIdentifier]).Value)"
        if ($script:BwRegLow[$owner] -or ($domainSid -and $owner.StartsWith("$domainSid-") -and $okDomainRids -notcontains $owner.Split('-')[-1])) {
            [pscustomobject]@{ key = "HKLM\$sub"; who = $(try { (New-Object System.Security.Principal.SecurityIdentifier($owner)).Translate([System.Security.Principal.NTAccount]).Value } catch { $owner }); sid = $owner; rights = 'Owner'; inherited = $false }
        }
        foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($r.AccessControlType -ne 'Allow' -or !([int64]$r.RegistryRights -band $script:BwRegWriteMask)) { continue }
            $sid = "$($r.IdentityReference.Value)"
            $low = $script:BwRegLow[$sid] -or ($domainSid -and $sid.StartsWith("$domainSid-") -and $okDomainRids -notcontains $sid.Split('-')[-1])
            if (!$low) { continue }
            [pscustomobject]@{ key = "HKLM\$sub"; who = $(try { $r.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value } catch { $sid }); sid = $sid; rights = "$($r.RegistryRights)"; inherited = $r.IsInherited }
        }
    }
}

Add-BwCheck @{
    Id = 'REG-KEY-PERMISSIONS'; Title = 'Non-admins cannot write services, autorun or security registry keys'; Category = 'Persistence'; Severity = 'critical'; Phase = 1
    Scoring = 'none'; Attack = @('T1574.011', 'T1547.001', 'T1222.001')
    Description = 'If Users, Everyone, Domain Users or a planted account can write a service key, it can change ImagePath and get SYSTEM; writable Run, Winlogon, IFEO, LSA or firewall/Defender policy keys give the same. Red Teams loosen these ACLs as a quiet way back in. Checks every service key plus the sensitive keys (about 600 keys, under a second).'
    Manual = "Inspect: (Get-Acl 'HKLM:\SYSTEM\CurrentControlSet\Services\<name>').Access`nFix: regedit > key > Permissions > remove the non-admin entry (or: Bulwark fix)."
    FixLabel = 'Remove the non-admin write entries'
    Test = {
        param($Ctx, $Def)
        $p = @(Get-BwRegAclProblems $Ctx)
        if ($p.Count) { New-BwResult -Status fail -Summary "$($p.Count) registry permission problem(s) on sensitive keys." -Items @($p | ForEach-Object { "$($_.key): $($_.who) has $($_.rights)$(if ($_.inherited) { ' (inherited)' })" }) -Data @($p) }
        else { New-BwResult -Status pass -Summary 'Only SYSTEM, Administrators, TrustedInstaller and service identities can write these keys.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(); $skipped = @()
        foreach ($g in @($Result.data | Group-Object key)) {
            $sub = $g.Name -replace '^HKLM\\', ''
            $k = Open-BwHklm $sub 'ReadPermissions, ChangePermissions, TakeOwnership'
            if (!$k) { $skipped += $g.Name; continue }
            $acl = $k.GetAccessControl()
            $undo += (Register-BwUndo ([ordered]@{ kind = 'regacl'; path = "HKLM:\$sub"; sddl = $acl.GetSecurityDescriptorSddlForm('Access, Owner'); name = $g.Name }))
            foreach ($p in $g.Group) {
                if ($p.rights -eq 'Owner') { $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544'))); continue }
                if ($p.inherited) { $skipped += "$($g.Name) ($($p.who), inherited: fixed on the parent)"; continue }
                $acl.PurgeAccessRules((New-Object System.Security.Principal.SecurityIdentifier($p.sid)))
            }
            $k.SetAccessControl($acl); $k.Close()
        }
        @{ undo = $undo; message = "Fixed permissions on $($undo.Count) key(s).$(if ($skipped.Count) { ' Skipped: ' + ($skipped -join '; ') })" }
    }
}

$script:BwRegDangerous = {
    param($Ctx)
    $out = New-Object System.Collections.ArrayList
    $add = { param($text, $fix) [void]$out.Add([pscustomobject]@{ text = $text; fix = $fix }) }
    $reg = { param($p, $n) Get-BwReg $p $n }
    # Installer: any user can install an MSI as SYSTEM.
    if ((& $reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' 'AlwaysInstallElevated') -eq 1) { & $add 'AlwaysInstallElevated = 1 (any user can run an MSI as SYSTEM)' @{ op = 'remove'; path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer'; name = 'AlwaysInstallElevated' } }
    foreach ($sid in @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object PSChildName)) {
        $p = "Registry::HKEY_USERS\$sid\Software\Policies\Microsoft\Windows\Installer"
        if ((& $reg $p 'AlwaysInstallElevated') -eq 1) { & $add "AlwaysInstallElevated = 1 for $sid" @{ op = 'remove'; path = $p; name = 'AlwaysInstallElevated' } }
    }
    # Autologon with a clear-text password in the registry.
    $wl = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    if ("$(& $reg $wl 'AutoAdminLogon')" -eq '1') { & $add "AutoAdminLogon = 1 (user $(& $reg $wl 'DefaultUserName'))" @{ op = 'set'; path = $wl; name = 'AutoAdminLogon'; value = '0'; type = 'String' } }
    foreach ($n in 'DefaultPassword', 'AltDefaultPassword') { if ($null -ne (& $reg $wl $n)) { & $add "Winlogon $n is stored in clear text" @{ op = 'remove'; path = $wl; name = $n } } }
    # Logon and UAC protections.
    $lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
    if ((& $reg $lsa 'LimitBlankPasswordUse') -eq 0) { & $add 'LimitBlankPasswordUse = 0 (blank-password accounts can log on over the network)' @{ op = 'set'; path = $lsa; name = 'LimitBlankPasswordUse'; value = 1 } }
    $sys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    if ((& $reg $sys 'EnableLUA') -eq 0) { & $add 'EnableLUA = 0 (UAC fully off; takes effect after reboot)' @{ op = 'set'; path = $sys; name = 'EnableLUA'; value = 1 } }
    if ((& $reg $sys 'LocalAccountTokenFilterPolicy') -eq 1) { & $add 'LocalAccountTokenFilterPolicy = 1 (local admin pass-the-hash over the network)' @{ op = 'remove'; path = $sys; name = 'LocalAccountTokenFilterPolicy' } }
    $sm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    if ((& $reg $sm 'SafeDllSearchMode') -eq 0) { & $add 'SafeDllSearchMode = 0 (DLL hijacking from the current directory)' @{ op = 'remove'; path = $sm; name = 'SafeDllSearchMode' } }
    $be = @(& $reg $sm 'BootExecute')
    if (@($be | Where-Object { $_ -and "$_" -notmatch '^autocheck autochk ' }).Count) { & $add "BootExecute runs extra programs at boot: $($be -join ' | ')" @{ op = 'set'; path = $sm; name = 'BootExecute'; value = @('autocheck autochk *'); type = 'MultiString' } }
    $acd = "$sm\AppCertDlls"
    if (Test-Path $acd) { foreach ($n in (Get-Item $acd).GetValueNames()) { if ($n) { & $add "AppCertDlls loads $(& $reg $acd $n) into every process that starts programs" @{ op = 'remove'; path = $acd; name = $n } } } }
    # Null sessions.
    $ls = 'HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters'
    $okPipes = @('', 'netlogon', 'samr', 'lsarpc')
    $pipes = @(& $reg $ls 'NullSessionPipes')
    $extra = @($pipes | Where-Object { $okPipes -notcontains "$_".ToLower() })
    if ($extra.Count) { & $add "Anonymous (null session) access to extra pipes: $($extra -join ', ')" @{ op = 'set'; path = $ls; name = 'NullSessionPipes'; value = @($pipes | Where-Object { $okPipes -contains "$_".ToLower() }); type = 'MultiString' } }
    $shares = @(& $reg $ls 'NullSessionShares' | Where-Object { $_ })
    if ($shares.Count) { & $add "Anonymous access to shares: $($shares -join ', ')" @{ op = 'set'; path = $ls; name = 'NullSessionShares'; value = [string[]]@(); type = 'MultiString' } }
    if ((& $reg $ls 'RestrictNullSessAccess') -eq 0) { & $add 'RestrictNullSessAccess = 0 (null sessions not restricted)' @{ op = 'set'; path = $ls; name = 'RestrictNullSessAccess'; value = 1 } }
    # Code-loading persistence that Autoruns-style checks often miss.
    $ae = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\AeDebug'
    $dbg = "$(& $reg $ae 'Debugger')"
    if ($dbg -and ("$(& $reg $ae 'Auto')" -eq '1' -or !(Test-BwTrustedBinary $dbg))) { & $add "AeDebug debugger runs on every crash: $dbg" @{ op = 'remove'; path = $ae; name = 'Debugger' } }
    $ns = 'HKLM:\SOFTWARE\Microsoft\NetSh'
    if (Test-Path $ns) {
        foreach ($n in (Get-Item $ns).GetValueNames()) {
            $dll = "$(& $reg $ns $n)"; if (!$dll) { continue }
            $full = if ($dll -match '\\') { [Environment]::ExpandEnvironmentVariables($dll) } else { Join-Path $env:windir "System32\$dll" }
            if (!(Test-BwTrustedBinary "`"$full`"")) { & $add "Netsh helper DLL '$n' = $dll is not a signed Microsoft DLL (runs whenever netsh runs)" @{ op = 'remove'; path = $ns; name = $n } }
        }
    }
    $tp = 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders'
    foreach ($k in @(Get-ChildItem $tp -ErrorAction SilentlyContinue)) {
        $dll = "$($k.GetValue('DllName'))"
        if ($dll -and $k.GetValue('Enabled') -eq 1 -and !(Test-BwTrustedBinary "`"$([Environment]::ExpandEnvironmentVariables($dll))`"")) { & $add "Time provider '$($k.PSChildName)' loads unsigned $dll into the Windows Time service" @{ op = 'set'; path = "$tp\$($k.PSChildName)"; name = 'Enabled'; value = 0 } }
    }
    $pm = 'HKLM:\SYSTEM\CurrentControlSet\Control\Print\Monitors'
    foreach ($k in @(Get-ChildItem $pm -ErrorAction SilentlyContinue)) {
        $dll = "$($k.GetValue('Driver'))"
        $full = if ($dll -match '\\') { $dll } else { Join-Path $env:windir "System32\$dll" }
        if ($dll -and !(Test-BwTrustedBinary "`"$full`"")) { & $add "Print monitor '$($k.PSChildName)' loads $dll into the spooler as SYSTEM (delete the key $($k.Name) after confirming)" $null }
    }
    $sp = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders'
    $prov = @("$(& $reg $sp 'SecurityProviders')" -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $odd = @($prov | Where-Object { $_ -notin 'credssp.dll', 'pwdssp.dll' })
    if ($odd.Count) { & $add "Extra security support providers loaded by LSA: $($odd -join ', ')" @{ op = 'set'; path = $sp; name = 'SecurityProviders'; value = (@($prov | Where-Object { $_ -in 'credssp.dll', 'pwdssp.dll' }) -join ', '); type = 'String' } }
    $os = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\OSConfig'
    $osp = @(& $reg $os 'Security Packages' | Where-Object { $_ })
    if ($osp.Count) { & $add "LSA OSConfig loads extra security packages: $($osp -join ', ')" @{ op = 'remove'; path = $os; name = 'Security Packages' } }
    # SAM/SYSTEM/SECURITY hive files readable by Users (HiveNightmare, CVE-2021-36934).
    $hive = Get-Acl "$env:windir\System32\config\SAM" -ErrorAction SilentlyContinue
    if ($hive -and @($hive.Access | Where-Object { "$($_.IdentityReference)" -match 'Users$' -and "$($_.FileSystemRights)" -match 'Read' }).Count) { & $add 'SAM/SYSTEM/SECURITY hive files are readable by Users (HiveNightmare): any user can copy password hashes from shadow copies' @{ op = 'hiveacl' } }
    $out.ToArray()
}

Add-BwCheck @{
    Id = 'REG-DANGEROUS-VALUES'; Title = 'No dangerous registry settings or hidden code-loading entries'; Category = 'Persistence'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Attack = @('T1548.002', 'T1552.002', 'T1546.007', 'T1547.003', 'T1547.010', 'T1547.005', 'T1546.009')
    Description = 'Finds values that give away SYSTEM or passwords (AlwaysInstallElevated, autologon passwords, blank-password network logons, UAC off, LocalAccountTokenFilterPolicy) and code-loading entries Red Teams use for persistence: netsh helper DLLs, time providers, print monitors, AppCertDlls, AeDebug, BootExecute, extra LSA security providers, null-session pipes and readable hive files.'
    Manual = "Values live under HKLM\SOFTWARE\Microsoft\NetSh, HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders, ...\Control\Print\Monitors, ...\Session Manager (BootExecute, AppCertDlls), ...\Winlogon, ...\Policies\Microsoft\Windows\Installer."
    FixLabel = 'Reset the dangerous values'
    Test = {
        param($Ctx, $Def)
        $f = @(& $script:BwRegDangerous $Ctx)
        if ($f.Count) { New-BwResult -Status fail -Summary "$($f.Count) dangerous registry setting(s)." -Items @($f | ForEach-Object text) -Data @($f | ForEach-Object { $_.fix } | Where-Object { $_ }) }
        else { New-BwResult -Status pass -Summary 'No dangerous values or unexpected code-loading entries.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(); $msg = @()
        foreach ($x in @($Result.data)) {
            switch ($x.op) {
                'remove' { $r = Remove-BwReg $x.path $x.name; if ($r) { $undo += $r } }
                'set' { $v = if ($x.type -eq 'MultiString') { [string[]]@($x.value) } else { $x.value }; $undo += Set-BwReg $x.path $x.name $v $(if ($x.type) { $x.type } else { 'DWord' }) }
                'hiveacl' { & icacls.exe "$env:windir\System32\config\*.*" /inheritance:e | Out-Null; $msg += 'Hive file permissions reset (delete old shadow copies made before this fix: vssadmin list shadows).' }
            }
        }
        @{ undo = $undo; message = "Reset $($undo.Count) value(s). $($msg -join ' ')" }
    }
}

$script:BwWinregDefaults = @{
    AllowedExactPaths = @('System\CurrentControlSet\Control\ProductOptions', 'System\CurrentControlSet\Control\Server Applications', 'Software\Microsoft\Windows NT\CurrentVersion')
    AllowedPaths      = @('System\CurrentControlSet\Control\Print\Printers', 'System\CurrentControlSet\Services\Eventlog', 'Software\Microsoft\OLAP Server', 'Software\Microsoft\Windows NT\CurrentVersion\Print', 'Software\Microsoft\Windows NT\CurrentVersion\Windows', 'System\CurrentControlSet\Control\ContentIndex', 'System\CurrentControlSet\Control\Terminal Server', 'System\CurrentControlSet\Control\Terminal Server\UserConfig', 'System\CurrentControlSet\Control\Terminal Server\DefaultUserConfiguration', 'Software\Microsoft\Windows NT\CurrentVersion\Perflib', 'System\CurrentControlSet\Services\SysmonLog', 'System\CurrentControlSet\Services\CertSvc', 'System\CurrentControlSet\Services\WINS')
}

Add-BwCheck @{
    Id = 'REG-REMOTE-ACCESS'; Title = 'Remote registry access is off and not widened'; Category = 'Protocols'; Severity = 'medium'; Phase = 2
    Scoring = 'none'; ScoringNote = 'Nothing scored uses remote registry. Local tools (Bulwark, regedit) are unaffected.'
    Attack = @('T1012', 'T1003.002', 'T1112')
    Description = 'The Remote Registry service lets an admin credential read and write the DC registry over SMB: remote hive dumps (secretsdump), remote persistence and remote firewall/Defender changes. Paths added to the winreg AllowedPaths lists are readable remotely without admin rights.'
    Manual = 'Set-Service RemoteRegistry -StartupType Disabled; Stop-Service RemoteRegistry'
    FixLabel = 'Disable Remote Registry and reset allowed paths'
    Test = {
        param($Ctx, $Def)
        $bad = @(); $data = @()
        $s = Get-CimInstance Win32_Service -Filter "Name='RemoteRegistry'"
        if ($s -and ($s.StartMode -ne 'Disabled' -or $s.State -eq 'Running')) { $bad += "Remote Registry service is $($s.State) / $($s.StartMode)"; $data += [ordered]@{ op = 'service' } }
        foreach ($n in 'AllowedExactPaths', 'AllowedPaths') {
            $p = "HKLM:\SYSTEM\CurrentControlSet\Control\SecurePipeServers\winreg\$n"
            $have = @(Get-BwReg $p 'Machine' | Where-Object { $_ })
            $extra = @($have | Where-Object { $script:BwWinregDefaults[$n] -notcontains $_ })
            if ($extra.Count) { $bad += "winreg $n has non-default entries: $($extra -join ', ')"; $data += [ordered]@{ op = 'paths'; path = $p; keep = @($have | Where-Object { $script:BwWinregDefaults[$n] -contains $_ }) } }
        }
        if ($bad.Count) { New-BwResult -Status $(if ($data | Where-Object op -eq 'paths') { 'fail' } else { 'warn' }) -Summary 'Remote registry is reachable or widened.' -Items $bad -Data $data }
        else { New-BwResult -Status pass -Summary 'Remote Registry disabled; winreg paths are default.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($x in @($Result.data)) {
            if ($x.op -eq 'service') { $undo += Set-BwServiceState -Name RemoteRegistry -StartType Disabled -Status Stopped }
            elseif ($x.op -eq 'paths') { $undo += Set-BwReg $x.path 'Machine' ([string[]]@($x.keep)) 'MultiString' }
        }
        @{ undo = $undo; message = 'Remote Registry disabled / allowed paths reset.' }
    }
}

function Test-BwRegAuditSacl([string]$Sub) {
    $k = Open-BwHklm $Sub 'ReadPermissions'
    if (!$k) { return $null }
    try { $acl = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Audit) } catch { $k.Close(); return $false }
    $k.Close()
    $want = [int64]$script:BwRegAuditRights
    [bool](@($acl.GetAuditRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { "$($_.IdentityReference.Value)" -eq 'S-1-1-0' -and ("$($_.AuditFlags)" -match 'Success') -and (([int64]$_.RegistryRights -band $want) -eq $want) -and ("$($_.InheritanceFlags)" -match 'ContainerInherit') }).Count)
}

Add-BwCheck @{
    Id = 'REG-AUDIT'; Title = 'Changes to persistence registry keys are audited (event 4657)'; Category = 'Logging'; Severity = 'medium'; Phase = 2
    Scoring = 'none'; ScoringNote = 'Adds a few events per change to these keys only; quiet on a normal DC.'
    Attack = @('T1112', 'T1547.001', 'T1562.002')
    Description = 'Puts an audit entry (SACL) on Run/RunOnce, Winlogon, IFEO, AeDebug, NetSh, LSA, security providers, print monitors, time providers and winreg, and turns on "Audit Registry". Every change then logs Security event 4657 with the account and process that made it, even if the Red Team kills Sysmon. Sentinel alerts on them.'
    Manual = "auditpol /set /subcategory:Registry /success:enable`nregedit > key > Permissions > Advanced > Auditing > Add Everyone: Set Value, Create Subkey, Delete, Write DAC, Write Owner (Success)."
    FixLabel = 'Turn on registry change auditing'
    Test = {
        param($Ctx, $Def)
        $bad = @()
        $row = @(& auditpol.exe /get /subcategory:Registry /r | ConvertFrom-Csv) | Select-Object -First 1
        if ("$($row.'Inclusion Setting')" -notmatch 'Success') { $bad += "Audit Registry is '$($row.'Inclusion Setting')' (want Success)" }
        $missing = @(foreach ($s in $script:BwRegAuditKeys) { $t = Test-BwRegAuditSacl $s; if ($t -eq $false) { "HKLM\$s" } })
        if ($missing.Count) { $bad += "No audit entry on $($missing.Count) key(s): $(@($missing | Select-Object -First 5) -join '; ')$(if ($missing.Count -gt 5) { ' ...' })" }
        if ($bad.Count) { New-BwResult -Status fail -Summary 'Registry persistence changes are not audited.' -Items $bad -Data @($missing) }
        else { New-BwResult -Status pass -Summary "Registry auditing on for $($script:BwRegAuditKeys.Count) persistence keys." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        $row = @(& auditpol.exe /get /subcategory:Registry /r | ConvertFrom-Csv) | Select-Object -First 1
        if ("$($row.'Inclusion Setting')" -notmatch 'Success') {
            & auditpol.exe /set /subcategory:Registry /success:enable | Out-Null
            $undo += (Register-BwUndo ([ordered]@{ kind = 'auditpol'; guid = $row.'Subcategory GUID'; old = "$($row.'Inclusion Setting')"; name = 'Registry' }))
        }
        foreach ($s in $script:BwRegAuditKeys) {
            if ((Test-BwRegAuditSacl $s) -ne $false) { continue }
            $k = Open-BwHklm $s 'ReadPermissions, ChangePermissions'
            if (!$k) { continue }
            $acl = $k.GetAccessControl([System.Security.AccessControl.AccessControlSections]::Audit)
            $undo += (Register-BwUndo ([ordered]@{ kind = 'regsacl'; path = "HKLM:\$s"; sddl = $acl.GetSecurityDescriptorSddlForm('Audit'); name = "HKLM\$s" }))
            $rule = New-Object System.Security.AccessControl.RegistryAuditRule((New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')), $script:BwRegAuditRights, 'ContainerInherit', 'None', 'Success')
            $acl.AddAuditRule($rule)
            $k.SetAccessControl($acl); $k.Close()
        }
        @{ undo = $undo; message = "Registry auditing enabled on $(@($undo | Where-Object kind -eq 'regsacl').Count) key(s)." }
    }
}
