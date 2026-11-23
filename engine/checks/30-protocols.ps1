# Protocol and credential-protection hardening for the DC.

$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'

Add-BwRegCheck -Id 'PROTO-WDIGEST' -Title 'WDigest does not cache clear-text passwords' -Category 'Credential protection' -Severity high -Phase 1 -Scoring none -Attack 'T1003.001' `
    -Description 'UseLogonCredential=1 makes LSASS keep plain-text passwords that credential dumpers read directly; Red Teams set it after landing.' `
    -Settings @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest'; Name = 'UseLogonCredential'; Value = 0; MissingOk = $true }) -PassText 'WDigest credential caching is off.'

Add-BwRegCheck -Id 'PROTO-LSA-PPL' -Title 'LSASS runs as a protected process (RunAsPPL)' -Category 'Credential protection' -Severity medium -Phase 2 -Scoring low -Reboot -Attack 'T1003.001' `
    -ScoringNote 'Takes effect after reboot. Plan the reboot between scoring checks; DNS and WinRM are down for 1-2 minutes.' `
    -Description 'LSA protection blocks unsigned code (most credential dumpers) from reading LSASS memory.' `
    -Settings @(@{ Path = $lsa; Name = 'RunAsPPL'; Value = 1 })

Add-BwRegCheck -Id 'PROTO-NTLM-LEVEL' -Title 'Only NTLMv2 is accepted (LmCompatibilityLevel 5)' -Category 'Protocols' -Severity high -Phase 2 -Scoring medium -Attack 'T1557.001', 'T1550.002' `
    -ScoringNote 'Very old clients that only speak LM/NTLMv1 stop authenticating. The lab scorer uses NTLMv2 for WinRM.' `
    -Description 'LM and NTLMv1 responses are cracked or relayed trivially.' `
    -Settings @(@{ Path = $lsa; Name = 'LmCompatibilityLevel'; Value = 5 }, @{ Path = $lsa; Name = 'NoLMHash'; Value = 1; MissingOk = $true })

Add-BwRegCheck -Id 'PROTO-ANON-ENUM' -Title 'Anonymous enumeration of accounts and shares is restricted' -Category 'Protocols' -Severity medium -Phase 2 -Scoring low -Attack 'T1087.002', 'T1135' `
    -Description 'Blocks null-session SAM and share enumeration used for target discovery.' `
    -Settings @(@{ Path = $lsa; Name = 'RestrictAnonymous'; Value = 1 }, @{ Path = $lsa; Name = 'RestrictAnonymousSAM'; Value = 1 }, @{ Path = $lsa; Name = 'EveryoneIncludesAnonymous'; Value = 0; MissingOk = $true })

Add-BwRegCheck -Id 'PROTO-LDAP-SIGNING' -Title 'LDAP server requires signing' -Category 'Protocols' -Severity high -Phase 2 -Scoring medium -Attack 'T1557' `
    -ScoringNote 'Applications that perform simple binds over plain LDAP 389 (for example a mail server authenticating IMAP/POP3 users against AD) fail until they use LDAPS or SASL signing. Watch the mail checks in Quotient after applying.' `
    -Description 'Unsigned LDAP binds can be relayed (ntlmrelayx) to add users, RBCD entries or DCSync rights.' `
    -Settings @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'; Name = 'LDAPServerIntegrity'; Value = 2 })

Add-BwRegCheck -Id 'PROTO-LDAP-CHANNEL-BINDING' -Title 'LDAPS channel binding is enforced' -Category 'Protocols' -Severity medium -Phase 3 -Scoring medium -Attack 'T1557' `
    -ScoringNote 'Old LDAPS clients without channel binding token support fail to bind.' `
    -Description 'Prevents relaying NTLM to LDAPS.' `
    -Settings @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters'; Name = 'LdapEnforceChannelBinding'; Value = 2 })

Add-BwCheck @{
    Id = 'PROTO-LDAP-UNSIGNED-CLIENTS'; Title = 'Know which clients still use unsigned LDAP before requiring signing'; Category = 'Protocols'; Severity = 'low'; Phase = 2
    Scoring = 'none'; Attack = @('T1557')
    Description = 'Turns on LDAP interface diagnostics so the DC logs event 2889 (client IP and account) for every unsigned or clear-text bind. If none appear for a few scoring rounds, requiring LDAP signing (PROTO-LDAP-SIGNING) will not break a scored service such as webmail or an app that logs users in against AD.'
    Manual = "reg add HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics /v `"16 LDAP Interface Events`" /t REG_DWORD /d 2 /f`nGet-WinEvent -FilterHashtable @{LogName='Directory Service';Id=2889}"
    FixLabel = 'Turn on unsigned-bind logging'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $lvl = Get-BwReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics' '16 LDAP Interface Events'
        $ev = @(try { Get-WinEvent -FilterHashtable @{ LogName = 'Directory Service'; Id = 2889; StartTime = (Get-Date).AddHours(-12) } -MaxEvents 300 -ErrorAction Stop } catch { })
        $clients = @($ev | ForEach-Object { $x = [xml]$_.ToXml(); $d = @($x.Event.EventData.Data | ForEach-Object { "$($_.'#text')" }); "$($d[0] -replace ':\d+$','') as $($d[1])" } | Group-Object | ForEach-Object { "$($_.Name) ($($_.Count)x)" })
        $signing = (Get-BwReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' 'LDAPServerIntegrity') -eq 2
        if ($clients.Count) { New-BwResult -Status warn -Summary "$($clients.Count) client(s) used unsigned LDAP in the last 12 hours$(if ($signing) { ' (signing is now required: these will fail)' } else { '; requiring signing would break them' })." -Items $clients }
        elseif ([int]$lvl -lt 2) { New-BwResult -Status warn -Summary 'Unsigned-bind logging is off, so you cannot tell whether requiring LDAP signing is safe.' }
        else { New-BwResult -Status pass -Summary "Logging on; no unsigned LDAP binds in the last 12 hours$(if (!$signing) { ': requiring signing looks safe' })." }
    }
    Fix = { param($Ctx, $Def, $Result); @{ undo = @(Set-BwReg 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics' '16 LDAP Interface Events' 2); message = 'Event 2889 logging on. Re-check after a few scoring rounds.' } }
}

Add-BwRegCheck -Id 'PROTO-KERBEROS-AES' -Title 'Kerberos uses AES only (no RC4/DES tickets)' -Category 'Protocols' -Severity medium -Phase 3 -Scoring medium -Attack 'T1558.003' `
    -ScoringNote 'Anything that only has RC4 keys stops getting Kerberos tickets: Linux keytabs made with RC4, very old service accounts whose password predates AES. NTLM logons (the scorer''s WinRM check uses NTLM) are unaffected. Tested in the lab without scoring impact; watch the next Quotient round.' `
    -Description 'RC4 service tickets are what Kerberoasting cracks quickly. Restricting the DC to AES makes roasted tickets far slower to crack and blocks RC4 downgrade tricks (Microsoft is removing RC4 by default in 2026).' `
    -Settings @(@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'; Name = 'SupportedEncryptionTypes'; Value = 2147483640 })

Add-BwRegCheck -Id 'PROTO-ZEROLOGON' -Title 'Netlogon secure channel is fully enforced (Zerologon)' -Category 'Protocols' -Severity critical -Phase 1 -Scoring low -Attack 'T1210' `
    -Description 'FullSecureChannelProtection=0 or a VulnerableChannelAllowList re-opens CVE-2020-1472 (instant domain takeover from the network).' `
    -Settings @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; Name = 'FullSecureChannelProtection'; Value = 1; MissingOk = $true }, @{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'; Name = 'VulnerableChannelAllowList'; Compare = 'absent' })

Add-BwRegCheck -Id 'PROTO-DSRM-LOGON' -Title 'DSRM administrator cannot log on over the network' -Category 'Credential protection' -Severity high -Phase 1 -Scoring none -Attack 'T1098' `
    -Description 'DsrmAdminLogonBehavior=2 turns the local DSRM password into a permanent backdoor admin account.' `
    -Settings @(@{ Path = $lsa; Name = 'DsrmAdminLogonBehavior'; Value = 0; MissingOk = $true })

Add-BwRegCheck -Id 'PROTO-LLMNR' -Title 'LLMNR is disabled' -Category 'Protocols' -Severity medium -Phase 2 -Scoring none -Attack 'T1557.001' `
    -Description 'Multicast name resolution responses are poisoned by Responder to capture hashes.' `
    -Settings @(@{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'; Name = 'EnableMulticast'; Value = 0 })

Add-BwRegCheck -Id 'PROTO-RDP-NLA' -Title 'RDP requires Network Level Authentication' -Category 'Protocols' -Severity medium -Phase 2 -Scoring none -Attack 'T1021.001' `
    -Description 'NLA forces authentication before a session is created and blocks several pre-auth RDP exploits.' `
    -Settings @(@{ Path = 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'; Name = 'UserAuthentication'; Value = 1 })

Add-BwRegCheck -Id 'PROTO-WINLOGON' -Title 'Winlogon Userinit and Shell are default' -Category 'Persistence' -Severity critical -Phase 1 -Scoring none -Attack 'T1547.004' `
    -Description 'Appending a binary to Userinit or Shell runs it at every interactive logon.' `
    -Settings @(@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; Name = 'Userinit'; Value = 'C:\Windows\system32\userinit.exe,'; Type = 'String' }, @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'; Name = 'Shell'; Value = 'explorer.exe'; Type = 'String' })

Add-BwRegCheck -Id 'PROTO-APPINIT' -Title 'AppInit DLL loading is disabled' -Category 'Persistence' -Severity high -Phase 1 -Scoring none -Attack 'T1546.010' `
    -Description 'AppInit_DLLs injects a DLL into every process that loads user32.dll.' `
    -Settings @(@{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows'; Name = 'LoadAppInit_DLLs'; Value = 0; MissingOk = $true }, @{ Path = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows'; Name = 'LoadAppInit_DLLs'; Value = 0; MissingOk = $true })

Add-BwCheck @{
    Id = 'PROTO-SMB1'; Title = 'SMBv1 server is disabled'; Category = 'Protocols'; Severity = 'high'; Phase = 1
    Scoring = 'low'; ScoringNote = 'Only SMBv1-only clients (Windows XP era) are affected.'; Attack = @('T1210')
    Description = 'SMBv1 is the EternalBlue attack surface and offers no signing guarantees.'
    FixLabel = 'Disable SMBv1'
    Test = { param($Ctx, $Def); if ((Get-SmbServerConfiguration).EnableSMB1Protocol) { New-BwResult -Status fail -Summary 'SMBv1 is enabled.' } else { New-BwResult -Status pass -Summary 'SMBv1 is disabled.' } }
    Fix = { param($Ctx, $Def, $Result); Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false; @{ undo = @((Register-BwUndo ([ordered]@{ kind = 'smb'; prop = 'EnableSMB1Protocol'; old = $true }))); message = 'SMBv1 disabled.' } }
}

Add-BwCheck @{
    Id = 'PROTO-SMB-SIGNING'; Title = 'SMB server requires signing'; Category = 'Protocols'; Severity = 'high'; Phase = 1
    Scoring = 'low'; Attack = @('T1557.001')
    Description = 'Required signing prevents NTLM relay to the DC over SMB.'
    FixLabel = 'Require signing'
    Test = { param($Ctx, $Def); if ((Get-SmbServerConfiguration).RequireSecuritySignature) { New-BwResult -Status pass -Summary 'Signing required.' } else { New-BwResult -Status fail -Summary 'Signing is not required.' } }
    Fix = { param($Ctx, $Def, $Result); Set-SmbServerConfiguration -RequireSecuritySignature $true -Force -Confirm:$false; @{ undo = @((Register-BwUndo ([ordered]@{ kind = 'smb'; prop = 'RequireSecuritySignature'; old = $false }))); message = 'SMB signing required.' } }
}

Add-BwCheck @{
    Id = 'PROTO-SPOOLER'; Title = 'Print Spooler is stopped and disabled on the DC'; Category = 'Protocols'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Attack = @('T1187', 'T1068')
    Description = 'The spooler enables PrinterBug coercion (DC machine-account relay) and PrintNightmare. A DC never needs to print.'
    FixLabel = 'Stop and disable Spooler'
    Test = {
        param($Ctx, $Def)
        $s = Get-CimInstance Win32_Service -Filter "Name='Spooler'"
        if (!$s) { New-BwResult -Status pass -Summary 'Spooler not installed.' }
        elseif ($s.State -eq 'Running' -or $s.StartMode -ne 'Disabled') { New-BwResult -Status fail -Summary "Spooler is $($s.State) / $($s.StartMode)." }
        else { New-BwResult -Status pass -Summary 'Spooler is stopped and disabled.' }
    }
    Fix = { param($Ctx, $Def, $Result); @{ undo = @(Set-BwServiceState -Name Spooler -StartType Disabled -Status Stopped); message = 'Spooler stopped and disabled.' } }
}

Add-BwCheck @{
    Id = 'PROTO-PSV2'; Title = 'PowerShell 2.0 engine is removed'; Category = 'Protocols'; Severity = 'medium'; Phase = 2
    Scoring = 'none'; Attack = @('T1059.001', 'T1562.001')
    Description = 'powershell -version 2 bypasses script block logging and antimalware script scanning.'
    FixLabel = 'Remove PowerShell 2.0 feature'
    Test = {
        param($Ctx, $Def)
        $f = Get-WindowsFeature -Name PowerShell-V2 -ErrorAction SilentlyContinue
        if ($f -and $f.Installed) { New-BwResult -Status fail -Summary 'PowerShell-V2 feature is installed.' } else { New-BwResult -Status pass -Summary 'PowerShell 2.0 is not available.' }
    }
    Fix = { param($Ctx, $Def, $Result); Uninstall-WindowsFeature -Name PowerShell-V2 | Out-Null; @{ undo = @((Register-BwUndo ([ordered]@{ kind = 'feature-removed'; name = 'PowerShell-V2' }))); message = 'PowerShell 2.0 removed.' } }
}

Add-BwCheck @{
    Id = 'PROTO-WINRM-CONFIG'; Title = 'WinRM refuses Basic auth and accepts what the scorer needs'; Category = 'Protocols'; Severity = 'high'; Phase = 0
    Scoring = 'low'; ScoringNote = 'Quotient''s built-in WinRM check (github.com/dbaseqp/Quotient) logs in with NTLM over plain HTTP 5985 without message encryption. With AllowUnencrypted=false the DC answers "401 invalid content type" and every WinRM round fails. Tested in the lab with the exact upstream engine. Keep it allowed unless profile.json says the scorer encrypts (scored winrm "allowUnencrypted": false).'
    Attack = @('T1021.006', 'T1040')
    Description = 'Basic auth over HTTP sends passwords in clear text, so it stays off: the scorer uses NTLM, which never sends the password. Unencrypted WinRM must stay ALLOWED while WinRM is scored with Quotient''s built-in check, or the scorer cannot log in.'
    FixLabel = 'Basic off, allow what the scorer needs'
    Test = {
        param($Ctx, $Def)
        $need = Get-BwWinRMNeedsUnencrypted $Ctx
        $bad = @()
        $unenc = (Get-Item WSMan:\localhost\Service\AllowUnencrypted).Value -eq 'true'
        if ($need -and !$unenc) { $bad += 'AllowUnencrypted = false: Quotient''s WinRM check (NTLM over HTTP) fails every round' }
        if (!$need -and $unenc) { $bad += 'AllowUnencrypted = true (profile says the scorer encrypts)' }
        if ((Get-Item WSMan:\localhost\Service\Auth\Basic).Value -eq 'true') { $bad += 'Basic auth = true (passwords in clear text)' }
        $pol = Get-BwReg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' 'AllowUnencryptedTraffic'
        if ($need -and "$pol" -eq '0') { $bad += 'A GPO forces AllowUnencryptedTraffic = 0: find it on the Group Policy page and remove that setting' }
        if ($bad.Count) { New-BwResult -Status fail -Summary 'WinRM is not set the way the scorer needs.' -Items $bad }
        else { New-BwResult -Status pass -Summary $(if ($need) { 'Basic auth off; unencrypted NTLM allowed for the scorer.' } else { 'Basic auth off; encryption required.' }) }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $need = Get-BwWinRMNeedsUnencrypted $Ctx
        $undo = @()
        $p = 'WSMan:\localhost\Service\AllowUnencrypted'; $old = (Get-Item $p).Value
        if (($need -and $old -ne 'true') -or (!$need -and $old -eq 'true')) { Set-Item -Path $p -Value $need -Force; $undo += (Register-BwUndo ([ordered]@{ kind = 'wsman'; path = $p; old = $old })) }
        $p = 'WSMan:\localhost\Service\Auth\Basic'; $old = (Get-Item $p).Value
        if ($old -eq 'true') { Set-Item -Path $p -Value $false -Force; $undo += (Register-BwUndo ([ordered]@{ kind = 'wsman'; path = $p; old = $old })) }
        @{ undo = $undo; message = "Basic auth off; AllowUnencrypted = $need." }
    }
}

function Get-BwWinRMNeedsUnencrypted($Ctx) {
    $w = @($Ctx.Profile.scored | Where-Object { $_.id -eq 'winrm' })[0]
    if (!$w) { return $false }
    if ($null -eq $w.allowUnencrypted) { return $true }   # default: Quotient built-in check (NTLM over HTTP)
    [bool]$w.allowUnencrypted
}

Add-BwCheck @{
    Id = 'PROTO-LSA-PACKAGES'; Title = 'LSA authentication and security packages are default'; Category = 'Persistence'; Severity = 'critical'; Phase = 1
    Scoring = 'none'; Review = $true; Reboot = $true; Attack = @('T1547.002', 'T1547.005', 'T1556.002')
    Description = 'Extra entries (e.g. mimilib, custom password filters) load attacker DLLs into LSASS and capture every password change.'
    FixLabel = 'Remove unknown packages'
    Test = {
        param($Ctx, $Def)
        $known = @('', 'kerberos', 'msv1_0', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'scecli', 'rassfm', 'cloudap', 'negoexts', 'livessp')
        $bad = @(); $data = @()
        foreach ($n in 'Security Packages', 'Authentication Packages', 'Notification Packages') {
            $v = @(Get-BwReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' $n)
            $odd = @($v | Where-Object { $known -notcontains "$_".ToLower().Trim('"') })
            if ($odd.Count) { $bad += "${n}: $($odd -join ', ')"; $data += [ordered]@{ name = $n; keep = @($v | Where-Object { $known -contains "$_".ToLower().Trim('"') }) } }
        }
        if ($bad.Count) { New-BwResult -Status fail -Summary 'Unknown LSA packages are registered.' -Items $bad -Data $data } else { New-BwResult -Status pass -Summary 'Only known LSA packages are registered.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($d in @($Result.data)) { Set-BwReg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' $d.name ([string[]]@($d.keep)) 'MultiString' })
        @{ undo = $undo; message = 'Removed unknown LSA packages. Reboot to unload them from LSASS.' }
    }
}

Add-BwRegCheck -Id 'PROTO-UNC-HARDENING' -Title 'NETLOGON and SYSVOL use hardened UNC paths' -Category 'Protocols' -Severity medium -Phase 2 -Scoring none -Attack 'T1557', 'T1484.001' `
    -Description 'Requires mutual authentication and integrity when the DC and members read Group Policy and logon scripts (MS15-011). Without it, a man-in-the-middle can serve tampered GPOs or scripts.' `
    -Settings @(
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'; Name = '\\*\NETLOGON'; Value = 'RequireMutualAuthentication=1, RequireIntegrity=1'; Type = 'String' },
        @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'; Name = '\\*\SYSVOL'; Value = 'RequireMutualAuthentication=1, RequireIntegrity=1'; Type = 'String' })
