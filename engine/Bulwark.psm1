# Bulwark - CCDC Blue Team defense engine for Windows Server domain controllers.
# Windows PowerShell 5.1 compatible. No external dependencies.
Set-StrictMode -Off
$ErrorActionPreference = 'Stop'

$script:EngineRoot = $PSScriptRoot
$script:DataRoot = if ($env:BULWARK_DATA) { $env:BULWARK_DATA } else { Join-Path $env:ProgramData 'Bulwark' }
$script:Checks = New-Object System.Collections.ArrayList
$script:SevWeight = @{ critical = 100; high = 70; medium = 40; low = 15; info = 0 }
$script:EngineVersion = '1.0.0'

# ---------------------------------------------------------------- storage

function Get-BwPath([string]$Child) {
    # The data folder holds the console token, password exports and code that SYSTEM runs: secure it before anything is written.
    if (!$script:DataRootState) { Initialize-BwDataRoot | Out-Null }
    $path = Join-Path $script:DataRoot $Child
    $dir = if ([IO.Path]::HasExtension($path)) { Split-Path -Parent $path } else { $path }
    if (!(Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    $path
}

$script:DataRootState = $null   # $null = not checked in this process, 'secure', or 'insecure' (only reachable with -AllowInsecure)
$script:BwAdminSids = @('S-1-5-18', 'S-1-5-32-544')

function Get-BwDataRootExposure([switch]$Deep) {
    # Every access rule on the data folder (and, with -Deep, every explicit rule below it) that is not SYSTEM/Administrators.
    $out = @()
    $items = @(Get-Item -LiteralPath $script:DataRoot -Force)
    $items += @(Get-ChildItem -LiteralPath $script:DataRoot -Force -Recurse:$Deep -ErrorAction SilentlyContinue)
    foreach ($i in $items) {
        $acl = Get-Acl -LiteralPath $i.FullName
        $isRoot = $i.FullName.TrimEnd('\') -eq $script:DataRoot.TrimEnd('\')
        if ($isRoot -and !$acl.AreAccessRulesProtected) { $out += "$($i.FullName): inherits permissions from its parent" }
        try { $owner = (New-Object System.Security.Principal.NTAccount($acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { $owner = "$($acl.Owner)" }
        if ($script:BwAdminSids -notcontains $owner) { $out += "$($i.FullName): owned by $($acl.Owner)" }
        foreach ($r in $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])) {
            if ($r.AccessControlType -ne 'Allow' -or $script:BwAdminSids -contains $r.IdentityReference.Value) { continue }
            if (!$isRoot -and $r.IsInherited) { continue }   # inherited rules come from the root, checked above
            $name = try { $r.IdentityReference.Translate([System.Security.Principal.NTAccount]).Value } catch { $r.IdentityReference.Value }
            $out += "$($i.FullName): $name has $($r.FileSystemRights)"
        }
    }
    $out
}

function Initialize-BwDataRoot([switch]$AllowInsecure, [switch]$Deep) {
    # Creates the data folder if needed, restricts it (and anything already in it) to SYSTEM and Administrators, and verifies.
    # Throws if it cannot be secured, so no secret is written and no SYSTEM-run code is installed into an open folder.
    if (!(Test-Path -LiteralPath $script:DataRoot)) { New-Item -ItemType Directory -Path $script:DataRoot -Force | Out-Null }
    $err = $null
    $open = @(Get-BwDataRootExposure -Deep:$Deep)
    if ($open.Count) {
        try { Protect-BwDataRoot } catch { $err = $_.Exception.Message }
        $open = @(Get-BwDataRootExposure -Deep:$Deep)
    }
    if (!$err -and !$open.Count) { $script:DataRootState = 'secure'; return [ordered]@{ ok = $true; path = $script:DataRoot } }
    $msg = "Bulwark data folder $($script:DataRoot) could not be restricted to SYSTEM/Administrators: " + ((@($err) + $open | Where-Object { $_ } | Select-Object -First 5) -join '; ')
    if ($AllowInsecure) { $script:DataRootState = 'insecure'; Write-Warning $msg; return [ordered]@{ ok = $false; path = $script:DataRoot; message = $msg } }
    throw $msg
}

function Protect-BwDataRoot {
    # Restrict the data folder (token, journal, password exports, tools) to SYSTEM and Administrators, owned by Administrators,
    # and reset everything already inside it to inherit only those rules (removes explicit rules a pre-existing folder kept).
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in $script:BwAdminSids) {
        $id = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    $acl.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    Set-Acl -LiteralPath $script:DataRoot -AclObject $acl
    if (@(Get-ChildItem -LiteralPath $script:DataRoot -Force -ErrorAction SilentlyContinue).Count) {
        & icacls.exe (Join-Path $script:DataRoot '*') /setowner '*S-1-5-32-544' /T /C /Q | Out-Null
        & icacls.exe (Join-Path $script:DataRoot '*') /reset /T /C /Q | Out-Null
    }
}

function Write-BwJson($Object, [string]$Path) {
    $json = $Object | ConvertTo-Json -Depth 12
    $tmp = "$Path.tmp"
    [IO.File]::WriteAllText($tmp, $json, (New-Object Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $Path -Force
}

function Read-BwJson([string]$Path) {
    if (!(Test-Path -LiteralPath $Path)) { return $null }
    # Background scanners rewrite their files while the console reads them; retry briefly instead of failing the page.
    for ($i = 0; $i -lt 10; $i++) {
        try {
            $share = [IO.FileShare]([int][IO.FileShare]::ReadWrite -bor [int][IO.FileShare]::Delete)
            $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, $share)
            try { $txt = (New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)).ReadToEnd() } finally { $fs.Dispose() }
            if ($txt.Trim()) { return ($txt | ConvertFrom-Json) }
        } catch [IO.IOException] { } catch [ArgumentException] { }
        Start-Sleep -Milliseconds 200
    }
    $null
}

function Get-BwProfile {
    $candidates = @((Join-Path $script:DataRoot 'profile.json'), (Join-Path $script:EngineRoot '..\config\profile.json'))
    foreach ($p in $candidates) { if (Test-Path -LiteralPath $p) { return Read-BwJson $p } }
    throw 'No Bulwark profile.json was found.'
}

function Get-BwSession {
    $path = Get-BwPath 'session.json'
    $s = Read-BwJson $path
    if (!$s) {
        $s = [ordered]@{ start = (Get-Date).ToString('o'); note = 'Created on first Bulwark run. Reset it at drop flag.' }
        Write-BwJson $s $path
        $s = Read-BwJson $path
    }
    $s
}

function Set-BwSession([string]$Note = 'Competition start (drop flag)') {
    $s = [ordered]@{ start = (Get-Date).ToString('o'); note = $Note }
    Write-BwJson $s (Get-BwPath 'session.json')
    $s
}

function Add-BwJournal($Entry) {
    $line = $Entry | ConvertTo-Json -Depth 12 -Compress
    [IO.File]::AppendAllText((Get-BwPath 'journal.jsonl'), $line + "`r`n", (New-Object Text.UTF8Encoding($false)))
    # Remember when Bulwark itself changed something, so Sentinel can label the resulting events "made by Bulwark".
    if ($Entry.type -in 'fix', 'auto', 'response', 'rotate', 'undo', 'sentinel', 'evict' -and $Entry.outcome -ne 'noop') {
        try {
            $t = if ($Entry.time) { [datetime]::Parse($Entry.time) } else { Get-Date }
            $names = @(@($Entry.undo) | ForEach-Object { "$($_.name) $($_.member) $($_.dn)" }) -join ' '
            $w = [ordered]@{ start = $t.AddMinutes(-4).ToString('o'); end = $t.AddSeconds(90).ToString('o'); title = "$($Entry.title)"; text = "$($Entry.title) $($Entry.message) $names $(@($Entry.log) -join ' ')" }
            [IO.File]::AppendAllText((Get-BwPath 'activity.jsonl'), ($w | ConvertTo-Json -Compress) + "`r`n", (New-Object Text.UTF8Encoding($false)))
        } catch {}
    }
}

function Get-BwActivityWindows {
    $p = Get-BwPath 'activity.jsonl'
    if (!(Test-Path -LiteralPath $p)) { return @() }
    $cut = (Get-Date).AddHours(-2)
    @([IO.File]::ReadAllLines($p) | Select-Object -Last 300 | ForEach-Object { try { $w = $_ | ConvertFrom-Json; $e = [datetime]::Parse($w.end); if ($e -gt $cut) { [pscustomobject]@{ start = [datetime]::Parse($w.start); end = $e; title = $w.title; text = "$($w.text)" } } } catch {} })
}

function Get-BwJournal([int]$Last = 0) {
    $path = Get-BwPath 'journal.jsonl'
    if (!(Test-Path -LiteralPath $path)) { return @() }
    $lines = @([IO.File]::ReadAllLines($path) | Where-Object { $_.Trim() })
    if ($Last -gt 0 -and $lines.Count -gt $Last) { $lines = $lines[($lines.Count - $Last)..($lines.Count - 1)] }
    @($lines | ForEach-Object { $_ | ConvertFrom-Json })
}

# ---------------------------------------------------------------- check registry

function Add-BwCheck([hashtable]$Def) {
    foreach ($k in 'Id', 'Title', 'Category', 'Severity', 'Test') { if (!$Def.ContainsKey($k)) { throw "Check is missing $k" } }
    $defaults = @{ Phase = 2; Scoring = 'none'; ScoringNote = ''; Attack = @(); Description = ''; Manual = ''; Irreversible = $false; Review = $false; Reboot = $false; Fix = $null; FixLabel = 'Apply fix' }
    foreach ($k in $defaults.Keys) { if (!$Def.ContainsKey($k)) { $Def[$k] = $defaults[$k] } }
    [void]$script:Checks.Add($Def)
}

function Get-BwCheckDef([string]$Id) {
    $d = $script:Checks | Where-Object { $_.Id -eq $Id } | Select-Object -First 1
    if (!$d) { throw "Unknown check '$Id'." }
    $d
}

function Get-BwCatalog {
    @($script:Checks | ForEach-Object {
        [ordered]@{
            id = $_.Id; title = $_.Title; category = $_.Category; severity = $_.Severity; phase = $_.Phase
            scoring = $_.Scoring; scoringNote = $_.ScoringNote; attack = @($_.Attack); description = $_.Description
            manual = $_.Manual; canFix = [bool]$_.Fix; fixLabel = $_.FixLabel; irreversible = [bool]$_.Irreversible; review = [bool]$_.Review; reboot = [bool]$_.Reboot
        }
    })
}

function New-BwResult {
    param([ValidateSet('pass', 'fail', 'warn', 'info', 'error', 'skip')][string]$Status, [string]$Summary, $Items = @(), $Data = $null)
    [ordered]@{ status = $Status; summary = $Summary; items = @($Items | ForEach-Object { "$_" }); data = $Data }
}

function Get-BwPriority($Def, [string]$Status) {
    $mul = @{ fail = 1.0; warn = 0.55; error = 0.35; info = 0; pass = 0; skip = 0 }[$Status]
    if (!$mul) { return 0 }
    $p = $script:SevWeight[$Def.Severity] * $mul
    if ($Def.Category -eq 'Scoring') { $p += 60 }
    if ($Def.Phase -le 1) { $p += 15 }
    if ($Def.Fix -and $Def.Scoring -in 'none', 'low' -and !$Def.Irreversible -and !$Def.Review) { $p += 8 }
    [int][math]::Round($p)
}

# ---------------------------------------------------------------- context

function Get-BwContext {
    $ctx = @{ Profile = Get-BwProfile; IsDC = $false; Domain = $null; Session = Get-BwSession; Cache = @{} }
    try {
        Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false 4>$null
        $ctx.Domain = Get-ADDomain
        $ctx.Forest = Get-ADForest
        $ctx.DomainSid = $ctx.Domain.DomainSID.Value
        $ctx.IsDC = $true
    } catch {}
    try { Import-Module DnsServer -ErrorAction Stop -Verbose:$false 4>$null } catch {}
    $ctx.SessionStart = [datetime]::Parse($ctx.Session.start)
    # Trusted scoring accounts = profile.json + accounts the team confirmed in the console. Accounts merely SEEN logging in over
    # WinRM are candidates only (an attacker's evil-winrm logon looks the same): kept out of default password rotation, never
    # granted access, re-enabled, unlocked or hidden from detection.
    $ctx.Profile | Add-Member -NotePropertyName configuredScoringAccounts -NotePropertyValue @($ctx.Profile.scoringAccounts | Where-Object { $_ }) -Force
    $ctx.ScorerCandidates = @()
    if ($ctx.IsDC) {
        try { $conf = @(Get-BwConfirmedScorers); if ($conf.Count) { $ctx.Profile.scoringAccounts = @(@($ctx.Profile.scoringAccounts) + $conf | Where-Object { $_ } | Select-Object -Unique) } } catch {}
        try { $ctx.ScorerCandidates = @(Get-BwObservedScorers $ctx | Where-Object { @($ctx.Profile.scoringAccounts) -notcontains $_ }) } catch {}
    }
    $ctx
}

function Get-BwUsers($Ctx) {
    if (!$Ctx.Cache.Users) {
        $Ctx.Cache.Users = @(Get-ADUser -Filter * -Properties userAccountControl, servicePrincipalName, adminCount, PasswordLastSet, LastLogonDate, whenCreated, Description, LockedOut, AccountExpirationDate, PasswordExpired, memberOf, 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity', sIDHistory)
    }
    $Ctx.Cache.Users
}

function Get-BwComputers($Ctx) {
    if (!$Ctx.Cache.Computers) {
        $Ctx.Cache.Computers = @(Get-ADComputer -Filter * -Properties userAccountControl, primaryGroupID, OperatingSystem, servicePrincipalName, 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity', whenCreated)
    }
    $Ctx.Cache.Computers
}

function Get-BwInventoryCached($Ctx) {
    if (!$Ctx.Cache.Inventory) { $Ctx.Cache.Inventory = Get-BwInventory $Ctx }
    $Ctx.Cache.Inventory
}

function Get-BwBaselineForCtx($Ctx) {
    if (!$Ctx.Cache.ContainsKey('Baseline')) { $Ctx.Cache.Baseline = Get-BwLatestBaseline }
    $Ctx.Cache.Baseline
}

# ---------------------------------------------------------------- registry helpers + undo records

# While a fix runs, every undo record it creates is also collected here, so changes made before a later step throws are
# still journaled (and can be undone) even though the fix never returned its own undo list.
$script:BwPendingUndo = $null
function Register-BwUndo($Rec) {
    if ($null -ne $Rec -and $null -ne $script:BwPendingUndo) { [void]$script:BwPendingUndo.Add($Rec) }
    $Rec
}

function Get-BwReg([string]$Path, [string]$Name) {
    try { (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name } catch { $null }
}

function Set-BwReg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    $existed = $false; $old = $null; $oldType = $null
    if (Test-Path -LiteralPath $Path) {
        $key = Get-Item -LiteralPath $Path
        if ($key.GetValueNames() -contains $Name) {
            $existed = $true; $old = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames'); $oldType = $key.GetValueKind($Name).ToString()
        }
    }
    # Recorded before the change, so a failure part-way through a multi-step fix still leaves an undo record.
    $rec = Register-BwUndo ([ordered]@{ kind = 'reg'; path = $Path; name = $Name; existed = $existed; old = $old; oldType = $oldType })
    if (!(Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    $rec
}

function Remove-BwReg([string]$Path, [string]$Name) {
    if (!(Test-Path -LiteralPath $Path)) { return $null }
    $key = Get-Item -LiteralPath $Path
    if ($key.GetValueNames() -notcontains $Name) { return $null }
    $old = $key.GetValue($Name, $null, 'DoNotExpandEnvironmentNames'); $oldType = $key.GetValueKind($Name).ToString()
    $rec = Register-BwUndo ([ordered]@{ kind = 'reg'; path = $Path; name = $Name; existed = $true; old = $old; oldType = $oldType })
    Remove-ItemProperty -LiteralPath $Path -Name $Name -Force
    $rec
}

function Set-BwServiceState([string]$Name, [string]$StartType, [ValidateSet('Running', 'Stopped')][string]$Status) {
    $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'"
    if (!$svc) { throw "Service $Name not found." }
    $rec = Register-BwUndo ([ordered]@{ kind = 'service'; name = $Name; startMode = $svc.StartMode; state = $svc.State })
    $map = @{ Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled'; Automatic = 'Automatic' }
    if ($StartType) { Set-Service -Name $Name -StartupType $map[$StartType] }
    if ($Status -eq 'Stopped' -and $svc.State -ne 'Stopped') { Stop-Service -Name $Name -Force }
    if ($Status -eq 'Running' -and $svc.State -ne 'Running') { Start-Service -Name $Name }
    $rec
}

function Undo-BwRecords($Records) {
    # Returns a log line per record; the records that could NOT be undone are left in $script:BwUndoFailures for retry.
    $script:BwUndoFailures = @()
    $log = @()
    $list = @($Records)
    [array]::Reverse($list)
    foreach ($r in $list) {
        try {
            switch ($r.kind) {
                'reg' {
                    if ($r.existed) {
                        $value = $r.old
                        if ($r.oldType -eq 'MultiString') { $value = [string[]]@($r.old) }
                        if ($r.oldType -eq 'Binary') { $value = [byte[]]@($r.old) }
                        if (!(Test-Path -LiteralPath $r.path)) { New-Item -Path $r.path -Force | Out-Null }
                        New-ItemProperty -LiteralPath $r.path -Name $r.name -Value $value -PropertyType $r.oldType -Force | Out-Null
                    } else { Remove-ItemProperty -LiteralPath $r.path -Name $r.name -Force -ErrorAction SilentlyContinue }
                }
                'service' {
                    $map = @{ Auto = 'Automatic'; Manual = 'Manual'; Disabled = 'Disabled' }
                    Set-Service -Name $r.name -StartupType $map[$r.startMode]
                    if ($r.state -eq 'Running') { Start-Service -Name $r.name } elseif ($r.state -eq 'Stopped') { Stop-Service -Name $r.name -Force }
                }
                'aduac' { Set-ADObject -Identity $r.dn -Replace @{ userAccountControl = [int]$r.old } }
                'adenabled' { if ($r.old) { Enable-ADAccount -Identity $r.dn } else { Disable-ADAccount -Identity $r.dn } }
                'adattr' {
                    if ($null -eq $r.old -or "$($r.old)" -eq '') { Set-ADObject -Identity $r.dn -Clear $r.attr }
                    else { Set-ADObject -Identity $r.dn -Replace @{ $r.attr = $r.old } }
                }
                'adbinary' { Set-ADObject -Identity $r.dn -Replace @{ $r.attr = [byte[]][Convert]::FromBase64String($r.old) } }
                'groupmember' { Set-ADGroup -Identity $r.group -Add @{ member = $r.member } }
                'adace' {
                    $acl = Get-Acl -Path "AD:$($r.dn)"
                    $sid = New-Object System.Security.Principal.SecurityIdentifier($r.sid)
                    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule($sid, [System.DirectoryServices.ActiveDirectoryRights]$r.rights, [System.Security.AccessControl.AccessControlType]$r.type, [guid]$r.objectType, [System.DirectoryServices.ActiveDirectorySecurityInheritance]$r.inheritance, [guid]$r.inheritedObjectType)
                    $acl.AddAccessRule($rule); Set-Acl -Path "AD:$($r.dn)" -AclObject $acl
                }
                'adpolicy' { $p = @{ Identity = $r.domain; $r.prop = $r.old }; Set-ADDefaultDomainPasswordPolicy @p }
                'smb' { $p = @{ $r.prop = [bool]$r.old; Force = $true; Confirm = $false }; Set-SmbServerConfiguration @p }
                'auditpol' {
                    $s = if ($r.old -match 'Success') { 'enable' } else { 'disable' }
                    $f = if ($r.old -match 'Failure') { 'enable' } else { 'disable' }
                    & auditpol.exe /set /subcategory:"$($r.guid)" /success:$s /failure:$f | Out-Null
                }
                'evtlog' { & wevtutil.exe sl $r.log /ms:$($r.old) | Out-Null }
                'evtenabled' { & wevtutil.exe sl $r.log /e:$("$($r.old)".ToLower()) | Out-Null }
                'fwprofile' {
                    Set-NetFirewallProfile -Profile $r.profile -Enabled $r.enabled -DefaultInboundAction $r.inbound -DefaultOutboundAction $r.outbound -LogBlocked $r.logBlocked -LogAllowed $r.logAllowed -LogMaxSizeKilobytes $r.logMax
                }
                'fwrule-created' { Remove-NetFirewallRule -Name $r.name -ErrorAction SilentlyContinue }
                'fwrule-disabled' { Enable-NetFirewallRule -Name $r.name }
                'mpexclusion' {
                    switch ($r.type) { 'path' { Add-MpPreference -ExclusionPath $r.value } 'process' { Add-MpPreference -ExclusionProcess $r.value } 'extension' { Add-MpPreference -ExclusionExtension $r.value } }
                }
                'mppref' { $p = @{ $r.name = [bool]$r.old }; Set-MpPreference @p }
                'dnszone-xfer' { Set-DnsServerPrimaryZone -Name $r.zone -SecureSecondaries $r.old }
                'dnszone-dyn' { Set-DnsServerPrimaryZone -Name $r.zone -DynamicUpdate $r.old }
                'dnsrecord-added' { Remove-DnsServerResourceRecord -ZoneName $r.zone -Name $r.name -RRType A -RecordData $r.data -Force }
                'dnsrecord-removed' { Add-DnsServerResourceRecordA -ZoneName $r.zone -Name $r.name -IPv4Address $r.data }
                'task' { if ($r.wasEnabled) { Enable-ScheduledTask -TaskPath $r.path -TaskName $r.name | Out-Null } }
                'feature-removed' { Install-WindowsFeature -Name $r.name | Out-Null }
                'wsman' { Set-Item -Path $r.path -Value $r.old -Force }
                'gpo-created' { Remove-GPO -Guid $r.guid -Confirm:$false; & gpupdate.exe /target:computer /force | Out-Null }
                'gpo-link' { Remove-GPLink -Guid $r.guid -Target $r.target | Out-Null; & gpupdate.exe /target:computer /force | Out-Null }
                'gpo-status' { $o = Get-GPO -Guid $r.guid; $o.GpoStatus = $r.old }
                'gpo-perm' { Set-GPPermission -Guid $r.guid -TargetName $r.target -TargetType $r.targetType -PermissionLevel $r.old -Replace | Out-Null }
                'sentinel-installed' { Uninstall-BwSentinel | Out-Null }
                'fwrule-blockip' { Remove-NetFirewallRule -Name $r.name -ErrorAction SilentlyContinue }
                'sysmon-installed' { Start-Process -FilePath $r.path -ArgumentList '-u', 'force' -Wait -NoNewWindow -RedirectStandardOutput ([IO.Path]::GetTempFileName()) -RedirectStandardError ([IO.Path]::GetTempFileName()) }
                'asr' { if ($null -eq $r.old -or "$($r.old)" -eq '') { Remove-MpPreference -AttackSurfaceReductionRules_Ids $r.id } else { Add-MpPreference -AttackSurfaceReductionRules_Ids $r.id -AttackSurfaceReductionRules_Actions ([int]$r.old) } }
                'aduser-created' { Remove-ADUser -Identity $r.sid -Confirm:$false }
                'gpo-gpttmpl' { Restore-BwGptTmpl $r }
                'regacl' { Restore-BwRegSddl $r.path $r.sddl $false }
                'regsacl' { Restore-BwRegSddl $r.path $r.sddl $true }
                'file-created' { Remove-Item -LiteralPath $r.path -Force -ErrorAction SilentlyContinue }
                'file-moved' { New-Item -ItemType Directory -Path (Split-Path $r.from) -Force | Out-Null; Move-Item -LiteralPath $r.to -Destination $r.from -Force }
                'fwrule-scope' { Set-NetFirewallRule -Name $r.name -RemoteAddress @($r.old) }
                'fwrule-props' {
                    Set-NetFirewallRule -Name $r.name -Enabled $r.enabled -Action $r.action -Direction $r.direction -Profile $r.profile -RemoteAddress @($r.remote) -LocalAddress @($r.local)
                    if ($r.protocol -in 'ICMPv4', '1') { Set-NetFirewallRule -Name $r.name -Protocol $r.protocol -IcmpType @($r.icmpType) } else { Set-NetFirewallRule -Name $r.name -Protocol $r.protocol -LocalPort @($r.localPort) }
                }
                'svc-sddl' { & sc.exe sdset $r.name $r.old | Out-Null }
                'portproxy' { & netsh.exe interface portproxy add $r.type listenport=$($r.listenport) listenaddress=$($r.listenaddress) connectport=$($r.connectport) connectaddress=$($r.connectaddress) | Out-Null }
                'smbaccess' { Grant-SmbShareAccess -Name $r.share -AccountName $r.account -AccessRight $r.right -Force | Out-Null }
                'groupmember-added' { Set-ADGroup -Identity $r.group -Remove @{ member = $r.member } }
                'note' { }
                default { throw "No undo handler for '$($r.kind)'." }
            }
            $log += "undone: $($r.kind) $($r.name)$($r.path)$($r.dn)$($r.member)"
        } catch { $log += "UNDO FAILED: $($r.kind) $($r.name)$($r.path)$($r.dn): $($_.Exception.Message)"; $script:BwUndoFailures += , $r }
    }
    $log
}

# ---------------------------------------------------------------- firewall model

function Get-BwActiveFirewallProfile {
    $cats = @(Get-NetConnectionProfile -ErrorAction SilentlyContinue | ForEach-Object { "$($_.NetworkCategory)" })
    if ($cats -contains 'DomainAuthenticated') { 'Domain' } elseif ($cats -contains 'Private') { 'Private' } else { 'Public' }
}

function Get-BwFirewallModel($Ctx) {
    if ($Ctx -and $Ctx.Cache.Firewall) { return $Ctx.Cache.Firewall }
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -ErrorAction SilentlyContinue | Where-Object { $_.Enabled -eq 'True' })
    $ports = @{}; foreach ($f in @(Get-NetFirewallPortFilter -All -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $ports[$f.InstanceID] = $f }
    $addrs = @{}; foreach ($f in @(Get-NetFirewallAddressFilter -All -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $addrs[$f.InstanceID] = $f }
    $apps = @{}; foreach ($f in @(Get-NetFirewallApplicationFilter -All -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $apps[$f.InstanceID] = $f }
    $svcs = @{}; foreach ($f in @(Get-NetFirewallServiceFilter -All -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $svcs[$f.InstanceID] = $f }
    $secs = @{}; foreach ($f in @(Get-NetFirewallSecurityFilter -All -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $secs[$f.InstanceID] = $f }
    $ifs = @{}; foreach ($f in @(Get-NetFirewallInterfaceTypeFilter -All -PolicyStore ActiveStore -ErrorAction SilentlyContinue)) { $ifs[$f.InstanceID] = $f }
    $scorerIps = @()
    if ($Ctx) { try { $scorerIps = @(Get-BwScorerIps $Ctx (Get-BwScorerDb) | ForEach-Object { ConvertTo-BwIp $_ } | Where-Object { $_ }) } catch {} }
    $model = @{
        ScorerIps = $scorerIps
        Profile = Get-BwActiveFirewallProfile
        Profiles = @{}
        Rules = @(foreach ($r in $rules) {
            $pf = $ports[$r.Name]; $af = $addrs[$r.Name]
            [pscustomobject]@{
                Name = $r.Name; DisplayName = $r.DisplayName; Action = "$($r.Action)"; Profile = "$($r.Profile)"
                Protocol = "$($pf.Protocol)"; LocalPort = @($pf.LocalPort | ForEach-Object { "$_" }); IcmpType = @($pf.IcmpType | ForEach-Object { "$_" })
                RemoteAddress = @($af.RemoteAddress | ForEach-Object { "$_" })
                LocalAddress = @($(if ($af) { $af.LocalAddress } else { 'Any' }) | ForEach-Object { "$_" })
                RemotePort = @($(if ($pf) { $pf.RemotePort } else { 'Any' }) | ForEach-Object { "$_" })
                IPsec = [bool]($secs[$r.Name] -and ("$($secs[$r.Name].Authentication)" -notin '', 'NotRequired' -or "$($secs[$r.Name].Encryption)" -notin '', 'NotRequired'))
                InterfaceType = $(if ($ifs[$r.Name]) { "$($ifs[$r.Name].InterfaceType)" } else { 'Any' })
                Program = $(if ($apps[$r.Name]) { "$($apps[$r.Name].Program)" } else { 'Any' }); Service = $(if ($svcs[$r.Name]) { "$($svcs[$r.Name].Service)" } else { 'Any' })
            }
        })
    }
    foreach ($p in @(Get-NetFirewallProfile -PolicyStore ActiveStore)) {
        $model.Profiles["$($p.Name)"] = @{ Enabled = ("$($p.Enabled)" -eq 'True'); DefaultInbound = "$($p.DefaultInboundAction)" }
    }
    if ($Ctx) { $Ctx.Cache.Firewall = $model }
    $model
}

function Test-BwPortMatch($Rule, [string]$Protocol, [int]$Port) {
    $proto = $Rule.Protocol
    $protoOk = $proto -eq 'Any' -or $proto -eq $Protocol -or ($Protocol -eq 'TCP' -and $proto -eq '6') -or ($Protocol -eq 'UDP' -and $proto -eq '17')
    if (!$protoOk) { return $false }
    foreach ($lp in $Rule.LocalPort) {
        if ($lp -eq 'Any' -or $lp -eq "$Port") { return $true }
        if ($lp -match '^(\d+)-(\d+)$' -and $Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2]) { return $true }
    }
    $false
}

function Test-BwIcmpMatch($Rule) {
    if ($Rule.Protocol -notin 'ICMPv4', '1', 'Any') { return $false }
    if ($Rule.Protocol -eq 'Any') { return $true }
    foreach ($t in $Rule.IcmpType) { if ($t -eq 'Any' -or $t -eq '8' -or $t -like '8:*') { return $true } }
    $false
}

function Test-BwRuleProfile($Rule, [string]$Profile) { $Rule.Profile -eq 'Any' -or $Rule.Profile -match $Profile }

# The process that actually receives traffic for a port: firewall rules scoped to another program or service do not apply to it.
function Get-BwListener([string]$Protocol, [int]$Port, [switch]$Icmp) {
    if ($Icmp) { return @{ pid = 4; path = 'System'; services = @() } }
    $procId = if ($Protocol -eq 'UDP') { @(Get-NetUDPEndpoint -LocalPort $Port -ErrorAction SilentlyContinue)[0].OwningProcess } else { @(Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)[0].OwningProcess }
    if ($null -eq $procId) { return $null }
    $path = if ($procId -eq 4) { 'System' } else { try { (Get-Process -Id $procId -ErrorAction Stop).Path } catch { $null } }
    $services = @(Get-CimInstance Win32_Service -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue | ForEach-Object Name)
    @{ pid = $procId; path = $path; services = $services }
}

function Test-BwRuleApplies($Rule, $Listener) {
    $prog = $Rule.Program; $svc = $Rule.Service
    if ($prog -ne 'Any') {
        if (!$Listener) { return $false }
        $exp = [Environment]::ExpandEnvironmentVariables($prog)
        $isSystem = $Listener.pid -eq 4 -and $prog -eq 'System'
        if (!$isSystem -and $exp -ne $Listener.path) { return $false }
    }
    if ($svc -ne 'Any') {
        if (!$Listener) { return $false }
        if ($svc -eq '*') { if (!@($Listener.services).Count) { return $false } }
        elseif (@($Listener.services) -notcontains $svc) { return $false }
    }
    $true
}

function ConvertTo-BwIp([string]$Ip) {
    # Canonical form for comparisons: strips IPv4-mapped IPv6 (::ffff:a.b.c.d), zone ids and leading zeros.
    $t = "$Ip".Trim() -replace '^::ffff:', '' -replace '%.*$', ''
    $a = $null
    if ([Net.IPAddress]::TryParse($t, [ref]$a)) { if ($a.IsIPv4MappedToIPv6) { $a = $a.MapToIPv4() }; return $a.ToString() }
    $null
}

function ConvertTo-BwIpNumber([string]$Ip) {
    $a = [Net.IPAddress]::Parse($Ip).GetAddressBytes(); [Array]::Reverse($a); [BitConverter]::ToUInt32($a, 0)
}

function Test-BwAddrInRule([string]$Ip, $Specs) {
    # True if $Ip falls inside any firewall address spec (Any, single address, CIDR, a.b.c.d/mask, range, or keyword).
    # Keywords (LocalSubnet, Internet, Intranet, DNS, ...) cannot be resolved here, so they count as a match (conservative).
    $ip = ConvertTo-BwIp $Ip
    if (!$ip) { return $true }
    foreach ($s in @($Specs)) {
        $s = "$s".Trim()
        if (!$s -or $s -eq 'Any') { return $true }
        if ($s -notmatch '^[0-9a-fA-F:.\/-]+$') { return $true }
        if ($ip -notmatch '^\d+\.\d+\.\d+\.\d+$') { if ((ConvertTo-BwIp $s) -eq $ip) { return $true } else { continue } }
        try {
            $n = ConvertTo-BwIpNumber $ip
            if ($s -match '^(.+)-(.+)$') { if ($n -ge (ConvertTo-BwIpNumber $Matches[1]) -and $n -le (ConvertTo-BwIpNumber $Matches[2])) { return $true }; continue }
            if ($s -match '^(.+)/(.+)$') {
                $net = ConvertTo-BwIpNumber $Matches[1]
                $mask = if ($Matches[2] -match '^\d+$') { if ([int]$Matches[2] -eq 0) { [uint32]0 } else { [uint32]([uint64][uint32]::MaxValue - ([math]::Pow(2, 32 - [int]$Matches[2]) - 1)) } } else { ConvertTo-BwIpNumber $Matches[2] }
                if (($n -band $mask) -eq ($net -band $mask)) { return $true }; continue
            }
            if ((ConvertTo-BwIp $s) -eq $ip) { return $true }
        } catch { return $true }
    }
    $false
}

function Set-BwScoredRule([string]$Name, [string]$DisplayName, [string]$Protocol, $Port, [switch]$Icmp) {
    # Makes the Bulwark allow rule for a scored port exist AND be correct (enabled, Allow, inbound, all profiles, any remote and
    # local address, right protocol/port). An existing rule that was disabled, narrowed or flipped to Block is repaired, and its
    # previous definition is recorded for undo.
    $r = Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue
    if (!$r) {
        if ($Icmp) { New-NetFirewallRule -Name $Name -DisplayName $DisplayName -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -Profile Any -RemoteAddress Any | Out-Null }
        else { New-NetFirewallRule -Name $Name -DisplayName $DisplayName -Direction Inbound -Action Allow -Protocol $Protocol -LocalPort $Port -Profile Any -RemoteAddress Any | Out-Null }
        return (Register-BwUndo ([ordered]@{ kind = 'fwrule-created'; name = $Name }))
    }
    $pf = $r | Get-NetFirewallPortFilter; $af = $r | Get-NetFirewallAddressFilter
    $portOk = if ($Icmp) { "$($pf.Protocol)" -in 'ICMPv4', '1' -and (@($pf.IcmpType) -join ',') -in '8', 'Any' } else { "$($pf.Protocol)" -eq $Protocol -and (@($pf.LocalPort) -join ',') -eq "$Port" }
    $ok = "$($r.Enabled)" -eq 'True' -and "$($r.Action)" -eq 'Allow' -and "$($r.Direction)" -eq 'Inbound' -and "$($r.Profile)" -eq 'Any' -and (@($af.RemoteAddress) -join ',') -eq 'Any' -and (@($af.LocalAddress) -join ',') -eq 'Any' -and $portOk
    if ($ok) { return }
    $rec = Register-BwUndo ([ordered]@{ kind = 'fwrule-props'; name = $Name; enabled = "$($r.Enabled)"; action = "$($r.Action)"; direction = "$($r.Direction)"; profile = "$($r.Profile)"
            remote = @($af.RemoteAddress | ForEach-Object { "$_" }); local = @($af.LocalAddress | ForEach-Object { "$_" }); protocol = "$($pf.Protocol)"; localPort = @($pf.LocalPort | ForEach-Object { "$_" }); icmpType = @($pf.IcmpType | ForEach-Object { "$_" }) })
    Set-NetFirewallRule -Name $Name -Enabled True -Action Allow -Direction Inbound -Profile Any -RemoteAddress Any -LocalAddress Any
    if (!$portOk) { if ($Icmp) { Set-NetFirewallRule -Name $Name -Protocol ICMPv4 -IcmpType 8 } else { Set-NetFirewallRule -Name $Name -Protocol $Protocol -LocalPort $Port } }
    $rec
}

# Returns one of: open | firewall-off | restricted | blocked | unknown, plus the rules involved.
function Get-BwExposure($Model, [string]$Protocol, [int]$Port, [switch]$Icmp) {
    $profile = $Model.Profile
    $state = $Model.Profiles[$profile]
    $listener = Get-BwListener $Protocol $Port -Icmp:$Icmp
    $matching = @($Model.Rules | Where-Object {
        (Test-BwRuleProfile $_ $profile) -and ($(if ($Icmp) { Test-BwIcmpMatch $_ } else { Test-BwPortMatch $_ $Protocol $Port })) -and (Test-BwRuleApplies $_ $listener)
    })
    $blocks = @($matching | Where-Object Action -eq 'Block')
    $allows = @($matching | Where-Object Action -eq 'Allow')
    $label = if ($Icmp) { 'ICMPv4 echo' } else { "$Protocol/$Port" }
    # Block rules beat allow rules in Windows Firewall. A block scoped to some addresses still blocks the scorer if it covers
    # the scorer's address; with no known scorer address that cannot be ruled out, so it is reported, not assumed harmless.
    $scorer = @($Model.ScorerIps)
    $anyBlocks = @($blocks | Where-Object { $_.RemoteAddress -contains 'Any' })
    $narrow = @($blocks | Where-Object { $_.RemoteAddress -notcontains 'Any' })
    $hitsScorer = @($narrow | Where-Object { $rule = $_; @($scorer | Where-Object { Test-BwAddrInRule $_ $rule.RemoteAddress }).Count })
    # Only an allow with no extra conditions (remote/local address, remote port, IPsec, interface type) proves "from any source".
    $plain = @($allows | Where-Object { $_.RemoteAddress -contains 'Any' -and @($_.LocalAddress) -join ',' -in 'Any', '' -and @($_.RemotePort) -join ',' -in 'Any', '' -and !$_.IPsec -and $_.InterfaceType -in 'Any', '' })
    $fmt = { param($x) "$($x.DisplayName) [$($x.RemoteAddress -join ',')]" + $(if (@($x.LocalAddress) -join ',' -notin 'Any', '') { " local=$($x.LocalAddress -join ',')" }) + $(if (@($x.RemotePort) -join ',' -notin 'Any', '') { " rport=$($x.RemotePort -join ',')" }) + $(if ($x.IPsec) { ' IPsec-required' }) + $(if ($x.InterfaceType -notin 'Any', '') { " if=$($x.InterfaceType)" }) }
    $r = @{ label = $label; profile = $profile; allows = @($allows | Sort-Object { if ($plain -contains $_) { 0 } else { 1 } } | ForEach-Object { & $fmt $_ }); blocks = @($blocks | ForEach-Object { & $fmt $_ })
        blockRules = @(@($anyBlocks) + @($hitsScorer) | ForEach-Object Name); scorerIps = $scorer
        narrowBlocks = @($narrow | Where-Object { $hitsScorer -notcontains $_ } | ForEach-Object { & $fmt $_ }) }
    if (!$state.Enabled) { $r.state = 'firewall-off'; return $r }
    if ($anyBlocks.Count -or $hitsScorer.Count) { $r.state = 'blocked'; return $r }
    $r.listener = if ($listener) { "$($listener.path) $(@($listener.services) -join ',')".Trim() } else { 'not listening' }
    if ($narrow.Count -and !$scorer.Count) { $r.state = 'unknown'; $r.why = 'block rules for specific addresses apply and the scorer address is unknown (set quotient.scorerIps in profile.json)'; return $r }
    if ($plain.Count) { $r.state = 'open'; return $r }
    if ($state.DefaultInbound -eq 'Allow') { $r.state = 'open'; return $r }
    if ($allows.Count) { $r.state = 'restricted' } else { $r.state = 'blocked' }
    $r
}

# ---------------------------------------------------------------- scoring probes

function Invoke-BwProbes($Ctx) {
    if (!$Ctx) { $Ctx = Get-BwContext }
    $p = $Ctx.Profile
    $ip = $p.dc.internalIp
    $probes = New-Object System.Collections.ArrayList
    function Add-Probe($Id, $Service, $Name, [bool]$Ok, $Detail) { [void]$probes.Add([ordered]@{ id = $Id; service = $Service; name = $Name; ok = $Ok; detail = "$Detail" }) }
    $Ctx.Cache.Remove('Firewall')
    $fw = Get-BwFirewallModel $Ctx

    foreach ($svc in @($p.scored)) {
        foreach ($rec in @($svc.records)) {
            if (!$rec) { continue }
            foreach ($mode in 'UDP', 'TCP') {
                try {
                    $q = @{ Name = $rec.name; Type = $rec.type; Server = $ip; DnsOnly = $true; NoHostsFile = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
                    if ($mode -eq 'TCP') { $q.TcpOnly = $true }
                    $ans = @(Resolve-DnsName @q | Where-Object { $_.Type -eq $rec.type } | ForEach-Object { if ($_.IPAddress) { $_.IPAddress } else { $_.NameHost } })
                    $exp = @($rec.answer)
                    $ok = (@($ans | Sort-Object) -join ',') -eq (@($exp | Sort-Object) -join ',')
                    Add-Probe "dns-$mode-$($rec.name)" $svc.name "DNS $($rec.type) $($rec.name) over $mode" $ok ("answer: " + ($ans -join ', '))
                } catch { Add-Probe "dns-$mode-$($rec.name)" $svc.name "DNS $($rec.type) $($rec.name) over $mode" $false $_.Exception.Message }
            }
        }
        foreach ($port in @($svc.ports)) {
            if (!$port) { continue }
            $e = Get-BwExposure $fw $port.protocol ([int]$port.port)
            Add-Probe "fw-$($port.protocol)-$($port.port)" $svc.name "Firewall allows $($port.protocol)/$($port.port) from any source" ($e.state -in 'open', 'firewall-off') ("$($e.state) on $($e.profile) profile" + $(if ($e.why) { ": $($e.why)" }))
        }
        if ($svc.icmp) {
            $e = Get-BwExposure $fw -Icmp
            Add-Probe 'fw-icmp' $svc.name 'Firewall allows ICMPv4 echo from any source' ($e.state -in 'open', 'firewall-off') ("$($e.state) on $($e.profile) profile" + $(if ($e.why) { ": $($e.why)" }))
        }
        foreach ($s in @($svc.services)) {
            if (!$s) { continue }
            $o = Get-Service -Name $s -ErrorAction SilentlyContinue
            Add-Probe "svc-$s" $svc.name "Service $s running" ($o -and $o.Status -eq 'Running') $(if ($o) { $o.Status } else { 'missing' })
        }
        if ($svc.id -eq 'winrm') {
            try { Test-WSMan -ComputerName $ip -ErrorAction Stop | Out-Null; Add-Probe 'winrm-identify' $svc.name "WinRM answers on $ip`:5985" $true 'WS-Management identify succeeded' }
            catch { Add-Probe 'winrm-identify' $svc.name "WinRM answers on $ip`:5985" $false $_.Exception.Message }
            try {
                $fqdn = "$($p.dc.hostname).$($p.dc.domain)"
                $opt = New-PSSessionOption -OpenTimeout 8000 -OperationTimeout 10000 -NoMachineProfile
                $out = Invoke-Command -ComputerName $fqdn -SessionOption $opt -ScriptBlock { 'bulwark-ok' } -ErrorAction Stop
                Add-Probe 'winrm-exec' $svc.name 'Authenticated PowerShell remoting command' ("$out" -eq 'bulwark-ok') "Kerberos session to $fqdn returned '$out'"
            } catch { Add-Probe 'winrm-exec' $svc.name 'Authenticated PowerShell remoting command' $false $_.Exception.Message }
            if (Get-BwWinRMNeedsUnencrypted $Ctx) {
                $ue = "$((Get-Item WSMan:\localhost\Service\AllowUnencrypted).Value)" -eq 'true'
                Add-Probe 'winrm-unencrypted' $svc.name 'WinRM accepts the scorer''s NTLM-over-HTTP login (AllowUnencrypted)' $ue "AllowUnencrypted=$ue"
            }
            if ($svc.endpoint) {
                try {
                    $ep = Get-PSSessionConfiguration -Name $svc.endpoint -ErrorAction Stop
                    $ok = ("$($ep.Enabled)" -eq 'True') -and (!$svc.endpointGroup -or "$($ep.Permission)" -match [regex]::Escape($svc.endpointGroup))
                    Add-Probe 'winrm-endpoint' $svc.name "Endpoint $($svc.endpoint) registered for scoring group" $ok "$($ep.Permission)"
                } catch { Add-Probe 'winrm-endpoint' $svc.name "Endpoint $($svc.endpoint) registered for scoring group" $false 'endpoint missing' }
            }
        }
    }
    if ($Ctx.IsDC) {
        foreach ($acct in @($p.scoringAccounts)) {
            try {
                $u = Get-ADUser -Identity $acct -Properties LockedOut, Enabled, AccountExpirationDate, PasswordExpired, pwdLastSet
                $bad = @()
                if (!$u.Enabled) { $bad += 'disabled' }
                if ($u.LockedOut) { $bad += 'locked out' }
                if ($u.PasswordExpired -or $u.pwdLastSet -eq 0) { $bad += 'password expired / must change' }
                if ($u.AccountExpirationDate -and $u.AccountExpirationDate -lt (Get-Date)) { $bad += 'account expired' }
                Add-Probe "acct-$acct" 'Accounts' "Scoring account $acct usable" (!$bad.Count) $(if ($bad.Count) { $bad -join ', ' } else { 'enabled, unlocked, valid password' })
            } catch { Add-Probe "acct-$acct" 'Accounts' "Scoring account $acct usable" $false 'account not found' }
        }
    }
    foreach ($s in @($p.coreServices)) {
        $o = Get-Service -Name $s -ErrorAction SilentlyContinue
        if ($o) { Add-Probe "core-$s" 'Domain services' "Service $s running" ($o.Status -eq 'Running') $o.Status }
    }
    $list = @($probes)
    $out = [ordered]@{ time = (Get-Date).ToString('o'); ok = -not ($list | Where-Object { -not $_.ok }); passed = @($list | Where-Object ok).Count; total = $list.Count; probes = $list }
    try { Write-BwJson $out (Get-BwPath 'probes.json') } catch {}
    $out
}

# ---------------------------------------------------------------- scan

function Invoke-BwCheckTest($Def, $Ctx) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    try {
        $r = & $Def.Test $Ctx $Def
        if (!$r) { $r = New-BwResult -Status error -Summary 'Check returned no result.' }
    } catch { $r = New-BwResult -Status error -Summary ("Check error: " + $_.Exception.Message) }
    $sw.Stop()
    $r['id'] = $Def.Id
    $r['priority'] = Get-BwPriority $Def $r.status
    $r['ms'] = [int]$sw.ElapsedMilliseconds
    $r['time'] = (Get-Date).ToString('o')
    $r
}

function Get-BwSummary($Results) {
    $s = [ordered]@{ total = @($Results).Count }
    foreach ($k in 'pass', 'fail', 'warn', 'info', 'error', 'skip') { $s[$k] = @($Results | Where-Object { $_.status -eq $k }).Count }
    $scorable = $s.pass + $s.fail + $s.warn
    $s.posture = if ($scorable) { [int][math]::Round(100 * $s.pass / $scorable) } else { 0 }
    $s
}

function Invoke-BwScan([string[]]$Ids) {
    $ctx = Get-BwContext
    $ctx.ExplicitIds = @($Ids)   # checks with side effects (online password guessing) run only when asked for by id
    $defs = if ($Ids) { @($script:Checks | Where-Object { $Ids -contains $_.Id }) } else { @($script:Checks) }
    $results = @(foreach ($d in $defs) { Invoke-BwCheckTest $d $ctx })
    $latestPath = Get-BwPath 'scans\latest.json'
    if ($Ids) {
        $latest = Read-BwJson $latestPath
        if ($latest) {
            $merged = @(foreach ($old in @($latest.results)) { $n = $results | Where-Object { $_.id -eq $old.id }; if ($n) { $n } else { $old } })
            foreach ($n in $results) { if (!($merged | Where-Object { $_.id -eq $n.id })) { $merged += $n } }
            $latest.results = $merged
            $latest.summary = Get-BwSummary $merged
            $latest | Add-Member -NotePropertyName updated -NotePropertyValue (Get-Date).ToString('o') -Force
            Write-BwJson $latest $latestPath
        }
        return [ordered]@{ partial = $true; results = $results }
    }
    $scan = [ordered]@{
        id = (Get-Date).ToString('yyyyMMdd-HHmmss'); time = (Get-Date).ToString('o'); host = $env:COMPUTERNAME
        user = "$env:USERDOMAIN\$env:USERNAME"; engine = $script:EngineVersion; profile = $ctx.Profile.name
        domain = $(if ($ctx.Domain) { $ctx.Domain.DNSRoot } else { $null }); isDC = $ctx.IsDC
        results = $results; summary = Get-BwSummary $results
    }
    Write-BwJson $scan (Get-BwPath "scans\$($scan.id).json")
    Write-BwJson $scan $latestPath
    $scan
}

function Get-BwScanList {
    @(Get-ChildItem -LiteralPath (Get-BwPath 'scans') -Filter '2*.json' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {
        $s = Read-BwJson $_.FullName
        [ordered]@{ id = $s.id; time = $s.time; summary = $s.summary }
    })
}

# ---------------------------------------------------------------- fix / undo with scoring guard

function Compare-BwProbes($Pre, $Post) {
    # A probe that passed before counts as regressed if it now fails OR no longer reports at all (e.g. an endpoint vanished).
    @(foreach ($a in @($Pre.probes)) {
        $b = @($Post.probes) | Where-Object { $_.id -eq $a.id } | Select-Object -First 1
        if ($a.ok -and !$b) { [ordered]@{ id = $a.id; name = $a.name; detail = 'probe no longer reports after the change' } }
        elseif ($a.ok -and -not $b.ok) { [ordered]@{ id = $a.id; name = $a.name; detail = $b.detail } }
    })
}

function Invoke-BwProbesSettled($Ctx, $Pre) {
    # Services may need a few seconds after a change; retry before calling it a regression.
    $post = $null
    for ($i = 0; $i -lt 4; $i++) {
        Start-Sleep -Seconds $(if ($i -eq 0) { 2 } else { 4 })
        $post = Invoke-BwProbes $Ctx
        if (!(Compare-BwProbes $Pre $post).Count) { break }
    }
    $post
}

function Invoke-BwFix([string]$Id, [switch]$NoGuard) {
    $def = Get-BwCheckDef $Id
    if (!$def.Fix) { throw "$Id has no automated fix. Follow the guided steps." }
    $ctx = Get-BwContext
    if ($def.FixFromLastResult) {
        # Checks with side effects (online password guessing) are not re-run before the fix: it acts on the last Verify result.
        $last = @((Read-BwJson (Get-BwPath 'scans\latest.json')).results | Where-Object { $_.id -eq $Id })[0]
        if (!$last -or $last.status -ne 'fail') { throw "Run Verify on $Id first; its fix acts on that result." }
        $before = @{ status = $last.status; summary = $last.summary; items = @($last.items); data = $last.data }
    } else { $before = Invoke-BwCheckTest $def $ctx }
    $entry = [ordered]@{
        journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'fix'; checkId = $Id; title = $def.Title
        time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; before = $before.status
    }
    if ($before.status -eq 'pass') { $entry.outcome = 'noop'; $entry.message = 'Already compliant; nothing changed.'; return $entry }
    $pre = Invoke-BwProbes $ctx
    $entry.preProbes = "$($pre.passed)/$($pre.total)"
    # Probes already failing cannot detect a regression: say so instead of implying full protection.
    $entry.unguarded = @($pre.probes | Where-Object { -not $_.ok } | ForEach-Object { $_.name })
    $undo = @()
    $script:BwPendingUndo = New-Object System.Collections.ArrayList
    $failed = $false
    try {
        $fx = & $def.Fix $ctx $def $before
        $undo = @($fx.undo | Where-Object { $_ })
        $entry.message = $fx.message
    } catch {
        $failed = $true
        # Everything the fix changed before it threw, from the records it registered along the way.
        $undo = @($script:BwPendingUndo | Where-Object { $_ })
        $entry.message = "Fix failed part-way: $($_.Exception.Message)" + $(if ($undo.Count) { " $($undo.Count) change(s) were already made and are journaled (Undo reverts them)." } else { ' No change was recorded.' })
        $entry.outcome = 'error'
    } finally { $script:BwPendingUndo = $null }
    $entry.undo = $undo
    $post = Invoke-BwProbesSettled (Get-BwContext) $pre
    $entry.postProbes = "$($post.passed)/$($post.total)"
    $regressions = @(Compare-BwProbes $pre $post)
    $entry.regressions = $regressions
    $names = ($regressions | ForEach-Object { $_.name }) -join '; '
    if ($regressions.Count -and !$NoGuard) {
        if ($undo.Count) {
            $entry.undoLog = @(Undo-BwRecords $undo)
            $left = @($script:BwUndoFailures)
            # Confirm the rollback actually restored scoring instead of assuming it did.
            $recheck = Invoke-BwProbesSettled (Get-BwContext) $pre
            $entry.postRollbackProbes = "$($recheck.passed)/$($recheck.total)"
            $still = @(Compare-BwProbes $pre $recheck)
            if ($left.Count) {
                $entry.outcome = 'rollback-failed'
                $entry.undo = $left   # only what is still changed, so Undo can retry it
                $entry.message = "ROLLBACK FAILED for $($left.Count) of $($undo.Count) step(s); those changes are still in place. Scoring regressed: $names. Use Undo to retry, or fix by hand."
            } elseif ($still.Count) {
                $entry.outcome = 'rolled-back-still-broken'
                $entry.undone = $true
                $entry.message = "Scoring guard rolled this change back, but these probes still fail: " + (($still | ForEach-Object { $_.name }) -join '; ')
            } else {
                $entry.outcome = 'rolled-back'
                $entry.undone = $true
                $entry.message = "Scoring guard rolled this change back and scoring probes recovered: $names"
            }
        } else {
            $entry.outcome = 'regression'
            $entry.message = "WARNING: scoring probes regressed and this change cannot be undone automatically: $names"
        }
    }
    $after = Invoke-BwCheckTest $def (Get-BwContext)
    $entry.after = $after.status
    if (!$entry.outcome) { $entry.outcome = if ($after.status -eq 'pass') { 'verified' } elseif ($after.status -in 'warn', 'info' -and $before.status -eq 'fail') { 'mitigated' } else { 'applied-unverified' } }
    if (@($entry.unguarded).Count -and $entry.outcome -notmatch 'roll|regression') { $entry.message = "$($entry.message) Not guarded (already failing before the change): $(@($entry.unguarded) -join '; ')." }
    Add-BwJournal $entry
    Update-BwLatestResult $after
    $entry.result = $after
    $entry
}

function Update-BwLatestResult($Result) {
    $path = Get-BwPath 'scans\latest.json'
    $latest = Read-BwJson $path
    if (!$latest) { return }
    $found = $false
    $latest.results = @(foreach ($r in @($latest.results)) { if ($r.id -eq $Result.id) { $found = $true; $Result } else { $r } })
    if (!$found) { $latest.results += $Result }
    $latest.summary = Get-BwSummary $latest.results
    Write-BwJson $latest $path
}

function Invoke-BwUndo([string]$JournalId) {
    $entries = @(Get-BwJournal)
    $e = $entries | Where-Object { $_.journalId -eq $JournalId -and $_.type -in 'fix', 'response', 'auto' } | Select-Object -Last 1
    if (!$e) { throw "Journal entry $JournalId not found." }
    $prior = @($entries | Where-Object { $_.type -eq 'undo' -and $_.target -eq $JournalId })
    if ($prior | Where-Object { $_.outcome -eq 'undone' }) { throw 'That change was already undone.' }
    if ($e.undone) { throw 'The scoring guard already rolled that change back.' }
    # After a partial undo, retry only the steps that failed last time.
    $records = if ($prior.Count) { @($prior[-1].failed) } else { @($e.undo) }
    if (!@($records | Where-Object { $_ }).Count) { throw 'That change recorded no undo data (irreversible or nothing changed).' }
    $log = @(Undo-BwRecords $records)
    $left = @($script:BwUndoFailures)
    $after = @{ status = 'n/a' }
    if ($e.checkId -and $e.checkId -ne 'LIVE') { $after = Invoke-BwCheckTest (Get-BwCheckDef $e.checkId) (Get-BwContext); Update-BwLatestResult $after }
    $u = [ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'undo'; target = $JournalId; checkId = $e.checkId; title = $e.title; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; log = $log; failed = $left; after = $after.status; outcome = $(if ($left.Count) { 'partial' } else { 'undone' }) }
    Add-BwJournal $u
    $u.result = $after
    $u
}

# ---------------------------------------------------------------- inventory, baselines, drift

function ConvertTo-BwPairs($Items, [scriptblock]$Key, [scriptblock]$Value) {
    @(foreach ($i in @($Items)) { if ($null -ne $i) { [ordered]@{ k = "$(& $Key $i)"; v = "$(& $Value $i)" } } })
}

function Get-BwInventory($Ctx) {
    if (!$Ctx) { $Ctx = Get-BwContext }
    $inv = [ordered]@{}
    $safe = { param($n, [scriptblock]$b) try { $inv[$n] = @(& $b) } catch { $inv[$n] = @([ordered]@{ k = '__error__'; v = $_.Exception.Message }) } }
    if ($Ctx.IsDC) {
        & $safe 'users' { ConvertTo-BwPairs (Get-BwUsers $Ctx) { $args[0].SamAccountName } { $u = $args[0]; "enabled=$($u.Enabled); uac=$($u.userAccountControl); spn=$(@($u.servicePrincipalName).Count); pwdLastSet=$(if ($u.PasswordLastSet) { $u.PasswordLastSet.ToString('s') })" } }
        & $safe 'privileged' {
            foreach ($g in @($Ctx.Profile.privilegedAllowlist.PSObject.Properties.Name) + 'Remote Management Users' | Select-Object -Unique) {
                $grp = Get-ADGroup -Filter "Name -eq '$g'" -Properties member
                if ($grp) { foreach ($m in @($grp.member)) { [ordered]@{ k = "$g\$(($m -split ',')[0] -replace '^CN=')"; v = $m } } }
            }
        }
        & $safe 'computers' { ConvertTo-BwPairs (Get-BwComputers $Ctx) { $args[0].Name } { "uac=$($args[0].userAccountControl); os=$($args[0].OperatingSystem)" } }
        & $safe 'gpos' { ConvertTo-BwPairs (Get-GPO -All) { $args[0].DisplayName } { $g = $args[0]; "id=$($g.Id); modified=$($g.ModificationTime.ToString('s')); user=$($g.User.DSVersion); computer=$($g.Computer.DSVersion)" } }
        & $safe 'dns' {
            foreach ($z in @(Get-DnsServerZone | Where-Object { !$_.IsAutoCreated -and $_.ZoneName -ne 'TrustAnchors' })) {
                foreach ($r in @(Get-DnsServerResourceRecord -ZoneName $z.ZoneName -ErrorAction SilentlyContinue | Where-Object { $_.RecordType -in 'A', 'AAAA', 'CNAME', 'NS', 'MX', 'PTR', 'TXT' })) {
                    $data = switch ($r.RecordType) { 'A' { $r.RecordData.IPv4Address } 'AAAA' { $r.RecordData.IPv6Address } 'CNAME' { $r.RecordData.HostNameAlias } 'NS' { $r.RecordData.NameServer } 'MX' { $r.RecordData.MailExchange } 'PTR' { $r.RecordData.PtrDomainName } 'TXT' { $r.RecordData.DescriptiveText } }
                    [ordered]@{ k = "$($z.ZoneName)|$($r.HostName)|$($r.RecordType)|$data"; v = "$data" }
                }
            }
        }
    }
    & $safe 'services' { ConvertTo-BwPairs (Get-CimInstance Win32_Service) { $args[0].Name } { $s = $args[0]; "start=$($s.StartMode); account=$($s.StartName); path=$($s.PathName)" } }
    & $safe 'tasks' { ConvertTo-BwPairs (Get-ScheduledTask) { "$($args[0].TaskPath)$($args[0].TaskName)" } { $t = $args[0]; "state=$($t.State); " + (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ') } }
    & $safe 'autoruns' { foreach ($a in Get-BwAutoruns) { [ordered]@{ k = "$($a.key)|$($a.name)"; v = $a.value } } }
    & $safe 'ports' { ConvertTo-BwPairs (Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -lt 49152 } | Sort-Object LocalPort -Unique) { "tcp/$($args[0].LocalPort)" } { $p = Get-Process -Id $args[0].OwningProcess -ErrorAction SilentlyContinue; "$($p.ProcessName)" } }
    & $safe 'firewall' { ConvertTo-BwPairs ((Get-BwFirewallModel $null).Rules) { $args[0].Name } { $r = $args[0]; "$($r.Action) $($r.Protocol)/$($r.LocalPort -join ',') from $($r.RemoteAddress -join ',') [$($r.Profile)] $($r.DisplayName)" } }
    & $safe 'shares' { ConvertTo-BwPairs (Get-SmbShare) { $args[0].Name } { $args[0].Path } }
    & $safe 'defender' { $mp = Get-MpPreference; foreach ($x in @($mp.ExclusionPath) + @($mp.ExclusionProcess) + @($mp.ExclusionExtension)) { if ($x) { [ordered]@{ k = $x; v = 'exclusion' } } } }
    & $safe 'wmi' { ConvertTo-BwPairs (Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue) { "$($args[0].CimClass.CimClassName)|$($args[0].Name)" } { $c = $args[0]; "$($c.CommandLineTemplate)$($c.ScriptText)" } }
    & $safe 'netlogon' {
        $root = (Get-SmbShare -Name NETLOGON -ErrorAction SilentlyContinue).Path
        if ($root) { foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)) { [ordered]@{ k = $f.FullName.Substring($root.Length); v = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash } } }
    }
    $inv
}

function Get-BwAutoruns {
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'
    )
    foreach ($sid in @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object PSChildName)) {
        $keys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\Run"
        $keys += "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion\RunOnce"
    }
    foreach ($k in $keys) {
        if (!(Test-Path -LiteralPath $k)) { continue }
        $item = Get-Item -LiteralPath $k
        foreach ($n in $item.GetValueNames()) { if ($n) { [pscustomobject]@{ key = $k; name = $n; value = "$($item.GetValue($n))" } } }
    }
    $startup = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\StartUp'
    foreach ($f in @(Get-ChildItem -LiteralPath $startup -File -ErrorAction SilentlyContinue | Where-Object Name -ne 'desktop.ini')) {
        [pscustomobject]@{ key = 'StartupFolder'; name = $f.Name; value = $f.FullName }
    }
}

function New-BwBaseline([string]$Name) {
    $ctx = Get-BwContext
    $id = (Get-Date).ToString('yyyyMMdd-HHmmss')
    if (!$Name) { $Name = "Baseline $id" }
    $b = [ordered]@{ id = $id; name = $Name; time = (Get-Date).ToString('o'); host = $env:COMPUTERNAME; inventory = Get-BwInventory $ctx }
    Write-BwJson $b (Get-BwPath "baselines\$id.json")
    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'baseline'; title = $Name; baselineId = $id; time = $b.time; user = "$env:USERDOMAIN\$env:USERNAME"; outcome = 'saved' })
    [ordered]@{ id = $id; name = $Name; time = $b.time; sections = @($b.inventory.Keys | ForEach-Object { [ordered]@{ name = $_; count = @($b.inventory[$_]).Count } }) }
}

function Get-BwBaselineList {
    @(Get-ChildItem -LiteralPath (Get-BwPath 'baselines') -Filter '*.json' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | ForEach-Object {
        $b = Read-BwJson $_.FullName
        [ordered]@{ id = $b.id; name = $b.name; time = $b.time }
    })
}

function Get-BwLatestBaseline {
    $f = Get-ChildItem -LiteralPath (Get-BwPath 'baselines') -Filter '*.json' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1
    if ($f) { Read-BwJson $f.FullName } else { $null }
}

function Get-BwSectionMap($Inventory, [string]$Section) {
    $h = @{}
    $arr = if ($Inventory -is [System.Collections.IDictionary]) { $Inventory[$Section] } else { $Inventory.$Section }
    foreach ($e in @($arr)) { if ($e -and $e.k -ne '__error__') { $h["$($e.k)"] = "$($e.v)" } }
    $h
}

function Get-BwSections($Inventory) {
    if ($Inventory -is [System.Collections.IDictionary]) { @($Inventory.Keys) } else { @($Inventory.PSObject.Properties.Name) }
}

function Compare-BwInventory($Old, $New, [string[]]$Sections) {
    if (!$Sections) { $Sections = @((Get-BwSections $Old) + (Get-BwSections $New) | Select-Object -Unique) }
    $out = [ordered]@{}
    foreach ($s in $Sections) {
        $a = Get-BwSectionMap $Old $s; $b = Get-BwSectionMap $New $s
        $added = @($b.Keys | Where-Object { !$a.ContainsKey($_) } | Sort-Object | ForEach-Object { [ordered]@{ k = $_; v = $b[$_] } })
        $removed = @($a.Keys | Where-Object { !$b.ContainsKey($_) } | Sort-Object | ForEach-Object { [ordered]@{ k = $_; v = $a[$_] } })
        $changed = @($a.Keys | Where-Object { $b.ContainsKey($_) -and $a[$_] -ne $b[$_] } | Sort-Object | ForEach-Object { [ordered]@{ k = $_; old = $a[$_]; new = $b[$_] } })
        $out[$s] = [ordered]@{ added = $added; removed = $removed; changed = $changed }
    }
    $out
}

function Get-BwDiff([string]$From, [string]$To) {
    $load = {
        param($id)
        if (!$id -or $id -eq 'live') { return [ordered]@{ id = 'live'; name = 'Live system'; time = (Get-Date).ToString('o'); inventory = Get-BwInventory (Get-BwContext) } }
        $b = Read-BwJson (Get-BwPath "baselines\$id.json")
        if (!$b) { throw "Baseline $id not found." }
        $b
    }
    if (!$From) { $f = @(Get-BwBaselineList); if (!$f.Count) { throw 'Save a baseline first.' }; $From = $f[0].id }
    $a = & $load $From; $b = & $load $To
    $d = Compare-BwInventory $a.inventory $b.inventory
    $count = 0; foreach ($k in $d.Keys) { $count += $d[$k].added.Count + $d[$k].removed.Count + $d[$k].changed.Count }
    [ordered]@{ from = [ordered]@{ id = $a.id; name = $a.name; time = $a.time }; to = [ordered]@{ id = $b.id; name = $b.name; time = $b.time }; changes = $count; sections = $d }
}

# ---------------------------------------------------------------- action dispatcher (used by the console and the lab bridge)

function Invoke-BwAction {
    param([Parameter(Mandatory)][string]$Action, [string]$ArgsJson = '{}')
    $a = if ($ArgsJson) { $ArgsJson | ConvertFrom-Json } else { $null }
    switch ($Action) {
        'state' {
            [ordered]@{
                engine = $script:EngineVersion; release = (Get-BwReleaseFingerprint); host = $env:COMPUTERNAME; user = "$env:USERDOMAIN\$env:USERNAME"; time = (Get-Date).ToString('o')
                session = Get-BwSession; profile = Get-BwProfile; catalog = Get-BwCatalog
                latest = Read-BwJson (Get-BwPath 'scans\latest.json'); probes = Read-BwJson (Get-BwPath 'probes.json'); journal = @(Get-BwJournal -Last 200)
                baselines = @(Get-BwBaselineList); scans = @(Get-BwScanList | Select-Object -First 30)
            }
        }
        'scan' { Invoke-BwScan -Ids @($a.ids | Where-Object { $_ }) }
        'fix' { Invoke-BwFix -Id $a.id -NoGuard:([bool]$a.noGuard) }
        'undo' { Invoke-BwUndo -JournalId $a.journalId }
        'probe' { Invoke-BwProbes }
        'baseline' { New-BwBaseline -Name $a.name }
        'diff' { Get-BwDiff -From $a.from -To $a.to }
        'session' { Set-BwSession }
        'profile' { Get-BwProfile }
        'dns' { switch ($a.op) { 'backup' { New-BwDnsBackup } 'compare' { Compare-BwDnsBackup $a.id } 'restore' { Restore-BwDnsRecords $a.id } default { @(Get-BwDnsBackups) } } }
        'tools' { if ($a.install) { Install-BwTool $a.install } else { @(Get-BwToolStatus) } }
        'alerts' { [ordered]@{ alerts = @(Get-BwAlerts -Last 400); sentinel = Get-BwSentinelStatus } }
        'ack' { Set-BwAlertAck -Ids @($a.ids) }
        'sentinel' {
            switch ($a.op) { 'install' { Install-BwSentinel } 'uninstall' { Uninstall-BwSentinel } 'run' { $r = Invoke-BwSentinelPass; [ordered]@{ newAlerts = @($r.alerts).Count; status = Get-BwSentinelStatus } } default { Get-BwSentinelStatus } }
        }
        'gpo' { $c = Get-BwContext; if (!$c.IsDC) { throw 'Not a domain controller.' }; @(Get-BwGpoAnalysis $c) }
        'live' { Get-BwLiveView }
        'testimo' { switch ($a.op) { 'run' { Start-BwTestimo -Mode $(if ($a.mode) { $a.mode } else { 'ccdc' }) -Sources @($a.sources) } default { Get-BwTestimoResults } } }
        'respond' { Invoke-BwResponse $a }
        'admins' {
            switch ($a.op) {
                'lock' { Set-BwAdminLock $a.groups }
                'create' { New-BwTeamAdmin -Name $a.name -Length $(if ($a.length) { [int]$a.length } else { 16 }) }
                'deleted' { Get-BwDeletedUsers }
                'scorers' { if ($a.user) { Set-BwScorerRejected -User $a.user -Rejected ([bool]$a.rejected) } else { Get-BwScorerReport } }
                'restore' { Restore-BwDeletedUser -Guid $a.guid }
                default { Get-BwAdminLockPlan }
            }
        }
        'evict' { if ($a.op -eq 'run') { Invoke-BwEvict $a } else { Get-BwEvictPlan } }
        'deepscan' { switch ($a.op) { 'install' { Install-BwDeepTools } 'run' { Start-BwDeepScan -Tools @($a.tools) } 'results' { Get-BwDeepScanResults } 'map' { Start-BwAttackMap } 'launch' { Start-BwHandTool $a.name } default { Get-BwDeepScanStatus } } }
        'rotate-preview' { @(Get-BwRotationCandidates) }
        'rotate' { Invoke-BwPasswordRotation -Users @($a.users) -Length $(if ($a.length) { [int]$a.length } else { 16 }) }
        'scan-get' { Read-BwJson (Get-BwPath "scans\$($a.id).json") }
        default { throw "Unknown action $Action" }
    }
}

# ---------------------------------------------------------------- load checks

foreach ($f in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'checks') -Filter '*.ps1' | Sort-Object Name) { . $f.FullName }
foreach ($f in Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'lib') -Filter '*.ps1' -ErrorAction SilentlyContinue | Sort-Object Name) { . $f.FullName }

Export-ModuleMember -Function Initialize-BwDataRoot, New-BwDnsBackup, Get-BwDnsBackups, Compare-BwDnsBackup, Restore-BwDnsRecords, Get-BwAlerts, Protect-BwFolder, Get-BwReleaseFingerprint, Install-BwTool, Get-BwToolStatus, Get-BwTestimoStatus, Start-BwTestimo, Get-BwTestimoResults, Invoke-BwSentinelPass, Install-BwSentinel, Uninstall-BwSentinel, Get-BwSentinelStatus, Get-BwAlerts, Get-BwGpoAnalysis, Get-BwLiveView, Invoke-BwResponse, Invoke-BwPasswordRotation, Get-BwRotationCandidates, Invoke-BwAction, Invoke-BwScan, Invoke-BwFix, Invoke-BwUndo, Invoke-BwProbes, New-BwBaseline, Get-BwDiff, Get-BwCatalog, Get-BwJournal, Get-BwContext, Get-BwInventory, Set-BwSession
