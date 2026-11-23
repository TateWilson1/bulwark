# Shared check builders. Dot-sourced into the Bulwark module scope.

function Test-BwRegSetting($s) {
    $cur = Get-BwReg $s.Path $s.Name
    $cmp = if ($s.Compare) { $s.Compare } else { 'eq' }
    if ($cmp -eq 'absent') { return ($null -eq $cur) }
    if ($null -eq $cur) { return [bool]$s.MissingOk }
    switch ($cmp) {
        'eq' { "$cur" -eq "$($s.Value)" }
        'ge' { [int64]$cur -ge [int64]$s.Value }
        'le' { [int64]$cur -le [int64]$s.Value }
        'absent' { $false }
    }
}

$script:RegTest = {
    param($Ctx, $Def)
    $bad = @(foreach ($s in $Def.Settings) {
        if (!(Test-BwRegSetting $s)) {
            $cur = Get-BwReg $s.Path $s.Name
            $want = if ($s.Compare -eq 'absent') { 'absent' } elseif ($s.Compare -eq 'ge') { ">= $($s.Value)" } elseif ($s.Compare -eq 'le') { "<= $($s.Value)" } else { "$($s.Value)" }
            "$($s.Path -replace '^HKLM:\\','HKLM\')\$($s.Name) = $(if ($null -eq $cur) { '(not set)' } else { "$cur" }) (want $want)"
        }
    })
    if ($bad.Count) { New-BwResult -Status $Def.FailStatus -Summary $Def.FailText -Items $bad }
    else { New-BwResult -Status pass -Summary $Def.PassText }
}

$script:RegFix = {
    param($Ctx, $Def, $Result)
    $undo = @(foreach ($s in $Def.Settings) {
        if (!(Test-BwRegSetting $s)) {
            if ($s.Compare -eq 'absent') { Remove-BwReg $s.Path $s.Name }
            else {
                Set-BwReg $s.Path $s.Name $s.Value $(if ($s.Type) { $s.Type } else { 'DWord' })
                # With Group Policy re-applied every refresh, a conflicting GPO would undo a local-only change; pin it in the DC GPO too.
                if (!$s.Type -or $s.Type -eq 'DWord') { Set-BwDcPolicyValue $Ctx $s.Path $s.Name $s.Value }
            }
        }
    })
    @{ undo = $undo; message = "Set $($undo.Count) registry value(s)." + $(if ($Def.Reboot) { ' A reboot is required for full effect.' } else { '' }) }
}

function Add-BwRegCheck {
    param([string]$Id, [string]$Title, [string]$Category, [string]$Severity, [int]$Phase = 2, [string]$Scoring = 'low', [string]$ScoringNote = '',
        [string[]]$Attack = @(), [string]$Description, [string]$Manual = '', [switch]$Reboot, [hashtable[]]$Settings,
        [string]$PassText = 'Configured as recommended.', [string]$FailText = 'Not configured as recommended.', [string]$FailStatus = 'fail')
    Add-BwCheck @{
        Id = $Id; Title = $Title; Category = $Category; Severity = $Severity; Phase = $Phase; Scoring = $Scoring; ScoringNote = $ScoringNote
        Attack = $Attack; Description = $Description; Manual = $Manual; Reboot = [bool]$Reboot; Settings = $Settings
        PassText = $PassText; FailText = $FailText; FailStatus = $FailStatus; Test = $script:RegTest; Fix = $script:RegFix; FixLabel = 'Apply registry setting'
    }
}

# userAccountControl flag checks for enabled accounts.
$script:UacTest = {
    param($Ctx, $Def)
    if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
    $objs = @(Get-BwUsers $Ctx)
    if ($Def.IncludeComputers) { $objs += @(Get-BwComputers $Ctx | Where-Object { $_.primaryGroupID -ne 516 -and $_.primaryGroupID -ne 521 }) }
    $hits = @($objs | Where-Object { $_.Enabled -and ($_.userAccountControl -band $Def.Flag) -and ($Def.Exclude -notcontains $_.SamAccountName) })
    if ($hits.Count) { New-BwResult -Status $Def.FailStatus -Summary "$($hits.Count) account(s) $($Def.FailText)" -Items ($hits | ForEach-Object { $_.SamAccountName }) -Data @($hits | ForEach-Object { $_.DistinguishedName }) }
    else { New-BwResult -Status pass -Summary "No enabled account $($Def.FailText)" }
}

$script:UacFix = {
    param($Ctx, $Def, $Result)
    $protected = @($Ctx.Profile.protectedAccounts)
    $undo = @()
    foreach ($dn in @($Result.data)) {
        $o = Get-ADObject -Identity $dn -Properties userAccountControl, sAMAccountName
        $old = [int]$o.userAccountControl
        Set-ADObject -Identity $dn -Replace @{ userAccountControl = ($old -band (-bnot $Def.Flag)) }
        $undo += (Register-BwUndo ([ordered]@{ kind = 'aduac'; dn = $dn; old = $old; name = $o.sAMAccountName }))
    }
    @{ undo = $undo; message = "Cleared the flag on $($undo.Count) account(s)." }
}

function Add-BwUacCheck {
    param([string]$Id, [string]$Title, [string]$Severity, [int]$Phase = 2, [int]$Flag, [string]$FailText, [string[]]$Attack, [string]$Description,
        [string]$Scoring = 'low', [string]$ScoringNote = '', [switch]$IncludeComputers, [string[]]$Exclude = @(), [string]$FailStatus = 'fail', [switch]$NoFix, [string]$Manual = '')
    $d = @{
        Id = $Id; Title = $Title; Category = 'Accounts & Kerberos'; Severity = $Severity; Phase = $Phase; Flag = $Flag; FailText = $FailText
        Attack = $Attack; Description = $Description; Scoring = $Scoring; ScoringNote = $ScoringNote; IncludeComputers = [bool]$IncludeComputers
        Exclude = $Exclude; FailStatus = $FailStatus; Test = $script:UacTest; Manual = $Manual
    }
    if (!$NoFix) { $d.Fix = $script:UacFix; $d.FixLabel = 'Clear flag on listed accounts' }
    Add-BwCheck $d
}

# Dangerous ACEs on a directory object (DCSync rights, full control, DACL/owner rights).
$script:ReplGuids = @('1131f6aa-9c07-11d1-f79f-00c04fc2dcd2', '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2', '89e95b76-444d-4c62-991a-0facbeda640c')

function Get-BwDangerousAces($Ctx, [string]$Dn) {
    $ds = $Ctx.DomainSid
    $rootSid = (Get-ADDomain $Ctx.Forest.RootDomain).DomainSID.Value
    $ok = @('S-1-5-18', 'S-1-5-32-544', 'S-1-5-9', 'S-1-3-0', "$ds-512", "$ds-516", "$ds-521", "$rootSid-519", "$rootSid-498")
    $acl = Get-Acl -Path "AD:$Dn"
    foreach ($ace in $acl.Access) {
        if ("$($ace.AccessControlType)" -ne 'Allow' -or $ace.IsInherited) { continue }
        try { $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = "$($ace.IdentityReference)" }
        if ($ok -contains $sid) { continue }
        $rights = "$($ace.ActiveDirectoryRights)"
        $ot = "$($ace.ObjectType)"
        $why = $null
        if ($rights -match 'GenericAll') { $why = 'GenericAll (full control)' }
        elseif ($rights -match 'WriteDacl') { $why = 'WriteDacl (can grant itself anything)' }
        elseif ($rights -match 'WriteOwner') { $why = 'WriteOwner' }
        elseif ($rights -match 'GenericWrite') { $why = 'GenericWrite' }
        elseif ($rights -match 'ExtendedRight' -and ($script:ReplGuids -contains $ot -or $ot -eq '00000000-0000-0000-0000-000000000000')) { $why = 'Directory replication (DCSync)' }
        elseif ($rights -match 'WriteProperty' -and $ot -eq '00000000-0000-0000-0000-000000000000') { $why = 'Write all properties' }
        if ($why) {
            $name = try { $ace.IdentityReference.Value } catch { $sid }
            [pscustomobject]@{ name = $name; sid = $sid; why = $why; rights = $rights; type = "$($ace.AccessControlType)"; objectType = $ot; inheritance = "$($ace.InheritanceType)"; inheritedObjectType = "$($ace.InheritedObjectType)" }
        }
    }
}

function Remove-BwAces($Ctx, [string]$Dn, $Aces) {
    $acl = Get-Acl -Path "AD:$Dn"
    $undo = @()
    foreach ($bad in @($Aces)) {
        foreach ($ace in @($acl.Access)) {
            if ($ace.IsInherited) { continue }
            try { $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $sid = "$($ace.IdentityReference)" }
            if ($sid -eq $bad.sid -and "$($ace.ActiveDirectoryRights)" -eq $bad.rights -and "$($ace.ObjectType)" -eq $bad.objectType -and "$($ace.AccessControlType)" -eq 'Allow') {
                [void]$acl.RemoveAccessRuleSpecific($ace)
                $undo += (Register-BwUndo ([ordered]@{ kind = 'adace'; dn = $Dn; sid = $bad.sid; rights = $bad.rights; type = 'Allow'; objectType = $bad.objectType; inheritance = $bad.inheritance; inheritedObjectType = $bad.inheritedObjectType; name = $bad.name }))
            }
        }
    }
    if ($undo.Count) { Set-Acl -Path "AD:$Dn" -AclObject $acl }
    $undo
}

$script:SuspiciousCmd = '(?i)(\\(temp|tmp|users\\public|perflogs|appdata)\\|\\windows\\tasks\\|-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{20,}|frombase64string|downloadstring|downloadfile|invoke-webrequest|\biwr\b|\biex\b|invoke-expression|bitsadmin|certutil[^|]*-urlcache|mshta|regsvr32[^|]*(/i:|scrobj)|rundll32[^|]*javascript|\bnc(at)?(\.exe)?\s+-|\bsocat\b|net\s+user\s+\S+\s+\S+\s+/add|reverse|meterpreter|cobalt|beacon)'

function Test-BwTrustedBinary([string]$CommandLine) {
    # True when the executable is signed by Microsoft or VMware (filters noise such as Edge/VMware Tools updaters).
    $exe = $CommandLine.Trim()
    if ($exe.StartsWith('"')) { $exe = $exe.Substring(1, $exe.IndexOf('"', 1) - 1) }
    else { $mm = [regex]::Match($exe, '^(.+?\.(exe|com))(\s|$)', 'IgnoreCase'); if ($mm.Success) { $exe = $mm.Groups[1].Value } }
    $exe = [Environment]::ExpandEnvironmentVariables($exe)
    if (!(Test-Path -LiteralPath $exe -PathType Leaf)) { return $false }
    $sig = Get-AuthenticodeSignature -LiteralPath $exe
    $sig.Status -eq 'Valid' -and "$($sig.SignerCertificate.Subject)" -match 'O=(Microsoft Corporation|VMware, Inc\.|Broadcom Inc\.)'
}
