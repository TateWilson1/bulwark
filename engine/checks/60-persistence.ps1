# Persistence and compromise indicators (threat hunting on the DC).

$script:AccessibilityExes = @('sethc.exe', 'utilman.exe', 'osk.exe', 'Narrator.exe', 'Magnify.exe', 'DisplaySwitch.exe', 'AtBroker.exe')

Add-BwCheck @{
    Id = 'PERSIST-IFEO'; Title = 'No Image File Execution Options debugger hijacks'; Category = 'Persistence'; Severity = 'critical'; Phase = 1
    Scoring = 'none'; Attack = @('T1546.012', 'T1546.008')
    Description = 'A Debugger value on sethc.exe or utilman.exe gives a SYSTEM shell from the logon screen (sticky-keys backdoor). Any Debugger or SilentProcessExit monitor is suspicious on a DC.'
    FixLabel = 'Remove debugger values'
    Test = {
        param($Ctx, $Def)
        $base = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
        $hits = @(foreach ($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
            $d = $k.GetValue('Debugger'); if ($d) { [ordered]@{ path = "$base\$($k.PSChildName)"; name = 'Debugger'; exe = $k.PSChildName; value = "$d" } }
        })
        $spe = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit'
        foreach ($k in @(Get-ChildItem -LiteralPath $spe -ErrorAction SilentlyContinue)) {
            $m = $k.GetValue('MonitorProcess'); if ($m) { $hits += [ordered]@{ path = "$spe\$($k.PSChildName)"; name = 'MonitorProcess'; exe = $k.PSChildName; value = "$m" } }
        }
        if ($hits.Count) { New-BwResult -Status fail -Summary "$($hits.Count) execution hijack(s) found." -Items ($hits | ForEach-Object { "$($_.exe) -> $($_.value)" }) -Data $hits }
        else { New-BwResult -Status pass -Summary 'No IFEO debuggers or SilentProcessExit monitors.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($h in @($Result.data)) { Remove-BwReg $h.path $h.name })
        @{ undo = $undo; message = "Removed $($undo.Count) hijack value(s). Capture them in your incident report." }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-ACCESSIBILITY-BINARIES'; Title = 'Accessibility binaries are genuine'; Category = 'Persistence'; Severity = 'critical'; Phase = 1
    Scoring = 'none'; Attack = @('T1546.008')
    Description = 'Replacing sethc.exe/utilman.exe with cmd.exe gives a SYSTEM prompt at the lock screen (via RDP too).'
    Manual = 'Restore with: sfc /scanfile=C:\Windows\System32\sethc.exe (repeat per file). Take ownership first if ACLs were changed.'
    Test = {
        param($Ctx, $Def)
        $shells = @('cmd.exe', 'powershell.exe', 'explorer.exe', 'WindowsPowerShell\v1.0\powershell.exe') | ForEach-Object { $p = Join-Path "$env:SystemRoot\System32" $_; if (Test-Path $p) { (Get-FileHash $p -Algorithm SHA256).Hash } }
        $bad = @(foreach ($e in $script:AccessibilityExes) {
            $p = Join-Path "$env:SystemRoot\System32" $e
            if (!(Test-Path -LiteralPath $p)) { continue }
            $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
            $sig = Get-AuthenticodeSignature -LiteralPath $p
            if ($shells -contains $h) { "$e is a copy of a shell binary" }
            elseif ($sig.Status -ne 'Valid') { "$e signature status $($sig.Status) (Windows binaries are embedded- or catalog-signed)" }
        })
        if ($bad.Count) { New-BwResult -Status fail -Summary 'An accessibility binary has been replaced.' -Items $bad } else { New-BwResult -Status pass -Summary 'Accessibility binaries match no shell and carry valid signatures.' }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-SCHEDULED-TASKS'; Title = 'No suspicious scheduled tasks'; Category = 'Persistence'; Severity = 'high'; Phase = 1
    Scoring = 'low'; Review = $true; ScoringNote = 'Only tasks whose action matches attacker tradecraft are disabled (not deleted); third-party tasks are listed for review.'
    Attack = @('T1053.005')
    Description = 'Scheduled tasks are the most common Red Team callback mechanism in CCDC (beacons re-spawning every minute).'
    FixLabel = 'Disable suspicious tasks'
    Test = {
        param($Ctx, $Def)
        $tasks = @(Get-ScheduledTask)
        $sus = @(); $third = @()
        foreach ($t in $tasks) {
            $act = (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ')
            if ($act -match $script:SuspiciousCmd) { $sus += [ordered]@{ path = $t.TaskPath; name = $t.TaskName; action = $act; enabled = ("$($t.State)" -ne 'Disabled') } }
            elseif ($t.TaskPath -notlike '\Microsoft\*' -and @($t.Actions | Where-Object { !$_.Execute -or !(Test-BwTrustedBinary $_.Execute) }).Count) { $third += "$($t.TaskPath)$($t.TaskName): $act" }
        }
        $items = @($sus | ForEach-Object { "SUSPICIOUS $($_.path)$($_.name): $($_.action)" }) + @($third | ForEach-Object { "review $_" })
        $active = @($sus | Where-Object { $_.enabled })
        if ($active.Count) { New-BwResult -Status fail -Summary "$($active.Count) enabled task(s) run attacker-style commands." -Items $items -Data $active }
        elseif ($sus.Count) { New-BwResult -Status warn -Summary "$($sus.Count) suspicious task(s) are disabled; export for evidence, then delete." -Items $items }
        elseif ($third.Count) { New-BwResult -Status warn -Summary "$($third.Count) non-Microsoft task(s) to review." -Items $items }
        else { New-BwResult -Status pass -Summary 'Only Microsoft tasks present.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($t in @($Result.data)) { Disable-ScheduledTask -TaskPath $t.path -TaskName $t.name | Out-Null; (Register-BwUndo ([ordered]@{ kind = 'task'; path = $t.path; name = $t.name; wasEnabled = $t.enabled })) })
        @{ undo = $undo; message = "Disabled $($undo.Count) task(s). Export them (schtasks /query /xml) for evidence before deleting." }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-SERVICES'; Title = 'No services run from user-writable paths or shells'; Category = 'Persistence'; Severity = 'high'; Phase = 1
    Scoring = 'medium'; ScoringNote = 'The fix stops and disables only services that match attacker tradecraft. Never applied to scored or core services.'
    Attack = @('T1543.003', 'T1574.009')
    Description = 'Services launching cmd/powershell, binaries in Temp/Users/ProgramData, or unquoted paths with spaces are persistence or privilege-escalation vectors.'
    FixLabel = 'Stop and disable suspicious services'
    Test = {
        param($Ctx, $Def)
        $core = @($Ctx.Profile.coreServices)
        $sus = @(); $warn = @()
        foreach ($s in @(Get-CimInstance Win32_Service)) {
            $p = "$($s.PathName)"
            if (!$p) { continue }
            $userPath = $p -match '(?i)\\(temp|tmp|users|perflogs|programdata)\\' -and $p -notmatch '(?i)\\ProgramData\\Microsoft\\Windows Defender'
            if (($p -match $script:SuspiciousCmd -or $userPath -or $p -match '(?i)(cmd(\.exe)?\s+/c|powershell)') -and $core -notcontains $s.Name) {
                $sus += [ordered]@{ name = $s.Name; path = $p; state = $s.State; start = $s.StartMode }
            } elseif ($p -notmatch '^"' -and $p -match '^[A-Za-z]:\\[^"]* [^"]*\.exe' -and $p -notmatch '(?i)^C:\\Windows\\') { $warn += "$($s.Name): unquoted path $p" }
        }
        $active = @($sus | Where-Object { $_.start -ne 'Disabled' -or $_.state -ne 'Stopped' })
        $items = @($sus | ForEach-Object { "$(if ($active -contains $_) { 'SUSPICIOUS' } else { 'NEUTRALISED (disabled, keep as evidence)' }) $($_.name) [$($_.state)/$($_.start)]: $($_.path)" }) + $warn
        if ($active.Count) { New-BwResult -Status fail -Summary "$($active.Count) suspicious service(s)." -Items $items -Data $active }
        elseif ($sus.Count) { New-BwResult -Status warn -Summary "$($sus.Count) suspicious service(s) already stopped and disabled; export for evidence, then delete." -Items $items }
        elseif ($warn.Count) { New-BwResult -Status warn -Summary "$($warn.Count) unquoted service path(s)." -Items $items }
        else { New-BwResult -Status pass -Summary 'No suspicious service paths.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($s in @($Result.data)) { Set-BwServiceState -Name $s.name -StartType Disabled -Status Stopped })
        @{ undo = $undo; message = "Stopped and disabled $($undo.Count) service(s). Preserve the binaries as evidence." }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-AUTORUNS'; Title = 'Run keys and Startup folder contain nothing suspicious'; Category = 'Persistence'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Attack = @('T1547.001')
    Description = 'Run/RunOnce keys and the common Startup folder execute at every logon.'
    FixLabel = 'Remove suspicious Run values'
    Test = {
        param($Ctx, $Def)
        $all = @(Get-BwAutoruns)
        $sus = @($all | Where-Object { $v = Get-BwDecodedText $_.value; $v -match $script:SuspiciousCmd -or $v -match $script:FwTamperPattern -or $v -match '(?i)powershell[^|]*-w(indowstyle)?\s+hidden' -or ($_.key -eq 'StartupFolder') })
        $items = @($sus | ForEach-Object { "SUSPICIOUS $($_.key) | $($_.name) = $($_.value)" }) + @($all | Where-Object { $sus -notcontains $_ } | ForEach-Object { "review $($_.key -replace '^Registry::','') | $($_.name) = $($_.value)" })
        if ($sus.Count) { New-BwResult -Status fail -Summary "$($sus.Count) suspicious autorun(s)." -Items $items -Data @($sus | Where-Object { $_.key -ne 'StartupFolder' } | ForEach-Object { [ordered]@{ path = $_.key; name = $_.name } }) }
        elseif ($all.Count) { New-BwResult -Status info -Summary "$($all.Count) autorun entr(ies) present; none match attacker tradecraft." -Items $items }
        else { New-BwResult -Status pass -Summary 'No autoruns configured.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($r in @($Result.data)) { Remove-BwReg $r.path $r.name })
        @{ undo = $undo; message = "Removed $($undo.Count) Run value(s). Startup-folder files must be removed manually after evidence capture." }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-WMI'; Title = 'No WMI event subscription persistence'; Category = 'Persistence'; Severity = 'critical'; Phase = 1
    Scoring = 'none'; Irreversible = $true; Attack = @('T1546.003')
    Description = 'CommandLine and ActiveScript event consumers run code as SYSTEM on a trigger and are invisible to most tooling.'
    FixLabel = 'Remove malicious subscriptions'
    Test = {
        param($Ctx, $Def)
        $c = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer -ErrorAction SilentlyContinue | Where-Object { $_.CimClass.CimClassName -in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer' })
        if ($c.Count) { New-BwResult -Status fail -Summary "$($c.Count) executable WMI consumer(s)." -Items ($c | ForEach-Object { "$($_.CimClass.CimClassName) $($_.Name): $($_.CommandLineTemplate)$($_.ScriptText)" }) -Data @($c | ForEach-Object { $_.Name }) }
        else { New-BwResult -Status pass -Summary 'No executable WMI consumers.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $n = 0
        foreach ($name in @($Result.data)) {
            foreach ($b in @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding | Where-Object { "$($_.Consumer)" -match [regex]::Escape($name) })) { $f = $b.Filter; Remove-CimInstance -InputObject $b; try { Get-CimInstance -Namespace root\subscription -ClassName __EventFilter | Where-Object Name -eq $f.Name | Remove-CimInstance } catch {} }
            Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | Where-Object Name -eq $name | Remove-CimInstance; $n++
        }
        @{ undo = @((Register-BwUndo ([ordered]@{ kind = 'note'; name = "removed consumers: $(@($Result.items) -join ' || ')" }))); message = "Removed $n consumer(s) with their bindings. Details are kept in the journal." }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-GPP-PASSWORDS'; Title = 'No Group Policy Preference passwords in SYSVOL'; Category = 'Persistence'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; Attack = @('T1552.006')
    Description = 'cpassword values in SYSVOL XML are decryptable by any domain user with the published AES key.'
    Manual = 'Delete the preference item in the GPO (or the XML file), then change the exposed password.'
    Test = {
        param($Ctx, $Def)
        $root = (Get-SmbShare -Name SYSVOL -ErrorAction SilentlyContinue).Path
        if (!$root) { return New-BwResult -Status skip -Summary 'No SYSVOL share.' }
        $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue)
        $hits = @($files | Where-Object Extension -eq '.xml' | Select-String -Pattern 'cpassword="[^"]+' -List | ForEach-Object { $_.Path })
        $scripts = @($files | Where-Object { $_.Extension -in '.ps1', '.bat', '.cmd', '.vbs', '.psm1', '.js' } | Select-String -Pattern '(?i)(password|/p:|-p\s+\S+|convertto-securestring\s+.+-asplaintext)' -List | ForEach-Object { "script: $($_.Path):$($_.LineNumber)" })
        if ($hits.Count) { New-BwResult -Status fail -Summary "$($hits.Count) GPP file(s) contain cpassword." -Items ($hits + $scripts) -Data $hits }
        elseif ($scripts.Count) { New-BwResult -Status warn -Summary 'SYSVOL scripts reference passwords.' -Items $scripts }
        else { New-BwResult -Status pass -Summary 'No credentials found in SYSVOL.' }
    }
    FixLabel = 'Quarantine GPP password files'
    Fix = {
        param($Ctx, $Def, $Result)
        $q = Get-BwPath "quarantine\gpp-$((Get-Date).ToString('yyyyMMdd-HHmmss'))"; New-Item -ItemType Directory -Path $q -Force | Out-Null
        $undo = @(foreach ($f in @($Result.data)) { $to = Join-Path $q ("$([guid]::NewGuid().ToString('N').Substring(0, 6))-" + (Split-Path $f -Leaf)); Move-Item -LiteralPath $f -Destination $to -Force; (Register-BwUndo ([ordered]@{ kind = 'file-moved'; from = $f; to = $to })) })
        @{ undo = $undo; message = "Moved $($undo.Count) GPP file(s) out of SYSVOL to $q. That password is public: change it on every machine that used it." }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-LISTENERS'; Title = 'No unexpected listening TCP ports'; Category = 'Persistence'; Severity = 'high'; Phase = 1
    Scoring = 'low'; Attack = @('T1571', 'T1205')
    Description = 'Bind shells and implants listen on unusual ports. Expected DC ports come from expectedTcpPorts in profile.json; RPC dynamic ports (49152+) are ignored.'
    Manual = 'Identify the process: Get-Process -Id <pid> | Select Path; capture evidence, then Stop-Process and remove its persistence.'
    Test = {
        param($Ctx, $Def)
        $exp = @($Ctx.Profile.expectedTcpPorts | ForEach-Object { [int]$_ })
        $odd = @(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -lt 49152 -and $exp -notcontains $_.LocalPort -and $_.LocalAddress -notin '127.0.0.1', '::1' } | Sort-Object LocalPort -Unique)
        $items = @($odd | ForEach-Object { $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue; "tcp/$($_.LocalPort) on $($_.LocalAddress) by $($p.ProcessName) (pid $($_.OwningProcess)) $($p.Path)" })
        if ($items.Count) { New-BwResult -Status warn -Summary "$($items.Count) unexpected listening port(s)." -Items $items } else { New-BwResult -Status pass -Summary 'Only expected ports are listening.' }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-SHARES'; Title = 'No unexpected file shares on the DC'; Category = 'Persistence'; Severity = 'medium'; Phase = 2
    Scoring = 'low'; Attack = @('T1135', 'T1570')
    Description = 'Extra shares (especially writable by Everyone) are used to stage tools and exfiltrate data.'
    Manual = 'Remove-SmbShare -Name <share> after confirming no inject requires it.'
    Test = {
        param($Ctx, $Def)
        $odd = @(Get-SmbShare | Where-Object { !$_.Special -and $_.Name -notin 'SYSVOL', 'NETLOGON' })
        $items = @($odd | ForEach-Object { $acc = @(Get-SmbShareAccess -Name $_.Name | ForEach-Object { "$($_.AccountName):$($_.AccessRight)" }) -join ', '; "$($_.Name) -> $($_.Path) [$acc]" })
        $open = @(foreach ($sh in $odd) { foreach ($a in @(Get-SmbShareAccess -Name $sh.Name | Where-Object { $_.AccessControlType -eq 'Allow' -and "$($_.AccountName)" -match '(?i)^(Everyone|NT AUTHORITY\\Authenticated Users|NT AUTHORITY\\ANONYMOUS LOGON|BUILTIN\\Guests|BUILTIN\\Users|.*\\Domain Users)$' })) { [ordered]@{ share = $sh.Name; account = "$($a.AccountName)"; right = "$($a.AccessRight)" } } })
        if ($open.Count) { New-BwResult -Status fail -Summary "$($open.Count) share permission(s) open to everyone." -Items $items -Data $open }
        elseif ($items.Count) { New-BwResult -Status warn -Summary "$($items.Count) non-default share(s)." -Items $items } else { New-BwResult -Status pass -Summary 'Only SYSVOL, NETLOGON and administrative shares.' }
    }
    FixLabel = 'Remove everyone-access from shares'
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($o in @($Result.data)) { Revoke-SmbShareAccess -Name $o.share -AccountName $o.account -Force | Out-Null; (Register-BwUndo ([ordered]@{ kind = 'smbaccess'; share = $o.share; account = $o.account; right = $o.right })) })
        @{ undo = $undo; message = "Removed $($undo.Count) everyone-style permission(s). The shares still exist (an inject may need them); delete them with Remove-SmbShare if not." }
    }
}

Add-BwCheck @{
    Id = 'PATCH-AGE'; Title = 'Recent security updates are installed'; Category = 'Patching'; Severity = 'medium'; Phase = 3
    Scoring = 'medium'; ScoringNote = 'Installing updates usually requires a reboot (DNS and WinRM down for minutes). Schedule it deliberately.'
    Attack = @('T1190', 'T1210')
    Description = 'Lists the newest installed update and pending reboot state. Competition images are often months behind (Zerologon, noPac, PrintNightmare era).'
    Manual = 'Use Windows Update (internet is available for patches per packet Internet Usage rule 1). Reboot between scoring rounds.'
    Test = {
        param($Ctx, $Def)
        $hf = @(Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending)
        $ubr = Get-BwReg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR'
        $build = "$([Environment]::OSVersion.Version.Build).$ubr"
        $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
        $items = @("OS build $build") + @($hf | Select-Object -First 5 | ForEach-Object { "$($_.HotFixID) $($_.Description) $($_.InstalledOn.ToString('yyyy-MM-dd'))" })
        if ($pending) { $items += 'A reboot is pending.' }
        $age = if ($hf.Count) { [int]((Get-Date) - $hf[0].InstalledOn).TotalDays } else { 9999 }
        if ($age -gt 90) { New-BwResult -Status warn -Summary "Newest update is $age days old." -Items $items } else { New-BwResult -Status pass -Summary "Newest update installed $age day(s) ago." -Items $items }
    }
}
