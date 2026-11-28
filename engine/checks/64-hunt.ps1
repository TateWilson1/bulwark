# Persistence that published CCDC red team playbooks use and the older checks miss:
# hidden services, netsh port proxies, Active Setup, tools staged in world-writable folders, planted service killers,
# Defender forced into passive mode, and AD CS (golden certificates).

$script:BwDefaultServiceSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)S:(AU;FA;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;WD)'

function Get-BwHiddenServices {
    # A service whose DACL denies "list" to admins vanishes from Get-Service / services.msc / WMI but still runs. The registry still has it.
    $scm = @{}; foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) { $scm[$s.Name.ToLower()] = 1 }
    foreach ($s in @(Get-Service -ErrorAction SilentlyContinue)) { $scm[$s.Name.ToLower()] = 1 }
    $root = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    foreach ($n in $root.GetSubKeyNames()) {
        $k = $root.OpenSubKey($n)
        if (!$k) { continue }
        $type = $k.GetValue('Type'); $img = $k.GetValue('ImagePath', $null, 'DoNotExpandEnvironmentNames')
        $k.Close()
        if ($null -eq $type -or !$img) { continue }
        $t = [int]$type
        if (!($t -band 0x30) -or ($t -band 0x40)) { continue }   # Win32 services only; skip per-user service templates/instances
        if ($scm[$n.ToLower()]) { continue }
        $sddl = (& sc.exe sdshow $n 2>$null | Where-Object { $_ -match '^D:' }) -join ''
        [pscustomobject]@{ name = $n; image = "$img"; sddl = $sddl }
    }
    $root.Close()
}

Add-BwCheck @{
    Id = 'PERSIST-HIDDEN-SERVICES'; Title = 'No services hidden from the service list'; Category = 'Persistence'; Severity = 'critical'; Phase = 1
    Scoring = 'none'; Attack = @('T1543.003', 'T1564')
    Description = 'Red teams create a service and then deny everyone "list" rights on it (sc sdset), so it disappears from Get-Service, services.msc and WMI while it keeps running as SYSTEM. This compares the registry service list with what the Service Control Manager shows.'
    FixLabel = 'Unhide, stop and disable'
    Test = {
        param($Ctx, $Def)
        $h = @(Get-BwHiddenServices)
        if ($h.Count) { New-BwResult -Status fail -Summary "$($h.Count) hidden service(s)." -Items ($h | ForEach-Object { "$($_.name): $($_.image) [$($_.sddl)]" }) -Data @($h | ForEach-Object { [ordered]@{ name = $_.name; sddl = $_.sddl } }) }
        else { New-BwResult -Status pass -Summary 'Every registered service is visible to the Service Control Manager.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(); $log = @()
        foreach ($s in @($Result.data)) {
            $out = & sc.exe sdset $s.name $script:BwDefaultServiceSddl 2>&1
            if ($LASTEXITCODE -ne 0) { $log += "$($s.name): sdset failed ($($out -join ' '))"; continue }
            if ($s.sddl) { $undo += (Register-BwUndo ([ordered]@{ kind = 'svc-sddl'; name = $s.name; old = $s.sddl })) }
            try { $undo += Set-BwServiceState -Name $s.name -StartType Disabled -Status Stopped } catch { $log += "$($s.name): $($_.Exception.Message)" }
        }
        @{ undo = $undo; message = "Unhid and disabled $(@($Result.data).Count - $log.Count) service(s). $($log -join '; ') Keep the binary as evidence." }
    }
}

function Get-BwPortProxies {
    foreach ($type in 'v4tov4', 'v4tov6', 'v6tov4', 'v6tov6') {
        $k = "HKLM:\SYSTEM\CurrentControlSet\Services\PortProxy\$type\tcp"
        if (!(Test-Path $k)) { continue }
        $item = Get-Item $k
        foreach ($n in $item.GetValueNames()) {
            $la, $lp = $n -split '/'; $ca, $cp = "$($item.GetValue($n))" -split '/'
            [pscustomobject]@{ type = $type; listenaddress = $la; listenport = $lp; connectaddress = $ca; connectport = $cp }
        }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-PORTPROXY'; Title = 'No netsh port forwarding (portproxy)'; Category = 'Persistence'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Attack = @('T1090.001')
    Description = 'netsh interface portproxy turns the DC into a relay into the rest of the network or back to a red team box. It survives reboots and is not a firewall rule, so firewall reviews miss it.'
    FixLabel = 'Delete port proxies'
    Test = {
        param($Ctx, $Def)
        $p = @(Get-BwPortProxies)
        if ($p.Count) { New-BwResult -Status fail -Summary "$($p.Count) port proxy rule(s)." -Items ($p | ForEach-Object { "$($_.type) $($_.listenaddress):$($_.listenport) -> $($_.connectaddress):$($_.connectport)" }) -Data $p }
        else { New-BwResult -Status pass -Summary 'No port proxies.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($p in @($Result.data)) {
                & netsh.exe interface portproxy delete $p.type listenport=$($p.listenport) listenaddress=$($p.listenaddress) | Out-Null
                (Register-BwUndo ([ordered]@{ kind = 'portproxy'; type = $p.type; listenport = $p.listenport; listenaddress = $p.listenaddress; connectport = $p.connectport; connectaddress = $p.connectaddress }))
            })
        try { Restart-Service iphlpsvc -Force -ErrorAction Stop } catch {}
        @{ undo = $undo; message = "Deleted $($undo.Count) port proxy rule(s) and restarted IP Helper so the listeners close." }
    }
}

function Get-BwActiveSetup {
    foreach ($base in 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components') {
        foreach ($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
            $stub = $k.GetValue('StubPath', $null, 'DoNotExpandEnvironmentNames')
            if (!$stub) { continue }
            if ("$stub" -notmatch '[\\.]' -and "$stub" -notmatch $script:SuspiciousCmd) { continue }   # Windows ships inert stubs such as "U" and "/UserInstall"
            $cmd = [Environment]::ExpandEnvironmentVariables("$stub").Trim()
            if ($cmd -notmatch '^"?[A-Za-z]:\\') { $cmd = "$env:SystemRoot\System32\$($cmd.TrimStart('"'))" }   # bare names resolve from System32
            $why = @()
            if ((Get-BwDecodedText $cmd) -match $script:SuspiciousCmd) { $why += 'attacker-style command' }
            if ($cmd -match '(?i)(rundll32|regsvr32)(\.exe)?"?\s+"?([A-Za-z]:\\[^",]+\.(dll|ocx|cpl))' -and $Matches[3] -notmatch '(?i)^[A-Za-z]:\\Windows\\(System32|SysWOW64)\\') { $why += "loads DLL outside System32: $($Matches[3])" }
            elseif ($cmd -notmatch '(?i)^"?[A-Za-z]:\\Windows\\(System32|SysWOW64)\\(rundll32|regsvr32)' -and !(Test-BwTrustedBinary $cmd)) { $why += 'program is not Microsoft-signed' }
            [pscustomobject]@{ path = $k.PSPath -replace '^Microsoft\.PowerShell\.Core\\Registry::', 'Registry::'; id = $k.PSChildName; name = "$($k.GetValue(''))"; stub = "$stub"; why = $why }
        }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-ACTIVE-SETUP'; Title = 'Active Setup runs nothing unusual at logon'; Category = 'Persistence'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Attack = @('T1547.014')
    Description = 'Active Setup StubPath commands run once for every user who logs on (including admins). Red team playbooks add one next to Run keys and Winlogon so cleaning those is not enough.'
    FixLabel = 'Remove suspicious StubPath values'
    Test = {
        param($Ctx, $Def)
        $all = @(Get-BwActiveSetup); $bad = @($all | Where-Object { @($_.why).Count })
        if ($bad.Count) { New-BwResult -Status fail -Summary "$($bad.Count) suspicious Active Setup entr(ies)." -Items ($bad | ForEach-Object { "$($_.id) $($_.name): $($_.stub) ($($_.why -join '; '))" }) -Data @($bad | ForEach-Object { [ordered]@{ path = $_.path; name = 'StubPath' } }) }
        else { New-BwResult -Status pass -Summary "$($all.Count) Active Setup entr(ies), all Microsoft." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($r in @($Result.data)) { Remove-BwReg $r.path $r.name })
        @{ undo = $undo; message = "Removed $($undo.Count) StubPath value(s)." }
    }
}

$script:BwStagingDirs = @('C:\Temp', 'C:\Tmp', 'C:\Intel', 'C:\AMD', 'C:\Users\Public', 'C:\PerfLogs', "$env:SystemRoot\Temp", "$env:SystemRoot\Tasks", "$env:SystemRoot\Tracing", "$env:SystemRoot\System32\spool\drivers\color")

function Get-BwStagedFiles([hashtable]$Cache) {
    $bin = '.exe', '.dll', '.scr', '.sys', '.com', '.cpl', '.ocx'
    $scr = '.ps1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.hta', '.wsf', '.psm1'
    $roots = @($script:BwStagingDirs | Where-Object { Test-Path -LiteralPath $_ } | ForEach-Object { @{ path = $_; depth = 4 } })
    $roots += @{ path = $env:ProgramData; depth = 0 }
    foreach ($u in @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue)) { foreach ($d in 'AppData\Local\Temp', 'AppData\Roaming') { $p = Join-Path $u.FullName $d; if ($(try { Test-Path -LiteralPath $p } catch { $false })) { $roots += @{ path = $p; depth = 2 } } } }
    $n = 0
    foreach ($r in $roots) {
        foreach ($f in @(Get-ChildItem -LiteralPath $r.path -File -Recurse -Depth $r.depth -Force -ErrorAction SilentlyContinue)) {
            if ($f.FullName -match '(?i)\\Bulwark\\|\\Microsoft\\Windows Defender|\\VMware\\') { continue }
            $ext = $f.Extension.ToLower()
            if ($bin -notcontains $ext -and $scr -notcontains $ext) { continue }
            if (++$n -gt 3000) { return }
            if ($bin -contains $ext) {
                $t = Get-BwFileTrust $f.FullName $Cache
                if ($t -ne 'trusted') { [pscustomobject]@{ path = $f.FullName; kind = 'binary'; trust = $t; size = $f.Length; modified = $f.LastWriteTime.ToString('s') } }
                elseif (@($script:BwStagingDirs) -contains $r.path) {
                    # A Windows program copied out of System32 under another name (powershell.exe as svch0st.exe, a signed tool
                    # renamed nc64.exe): the signature is genuine, the disguise is the attack.
                    $orig = "$($f.VersionInfo.OriginalFilename)" -replace '(?i)\.mui$', ''
                    if ($orig -and $orig -ine $f.Name -and @(@("$env:WINDIR\System32", "$env:WINDIR\System32\WindowsPowerShell\v1.0", "$env:WINDIR\SysWOW64", $env:WINDIR, "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319") | Where-Object { Test-Path -LiteralPath (Join-Path $_ $orig) }).Count) {
                        [pscustomobject]@{ path = $f.FullName; kind = 'binary'; trust = 'renamed'; original = $orig; size = $f.Length; modified = $f.LastWriteTime.ToString('s') }
                    }
                }
            } elseif ($r.path -ne $env:ProgramData -and $f.FullName -notmatch '(?i)\\AppData\\Roaming\\') {
                [pscustomobject]@{ path = $f.FullName; kind = 'script'; trust = 'script'; size = $f.Length; modified = $f.LastWriteTime.ToString('s') }
            }
        }
    }
}

Add-BwCheck @{
    Id = 'PERSIST-STAGED-TOOLS'; Title = 'No attacker tools staged in world-writable folders'; Category = 'Persistence'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Review = $true; Attack = @('T1105', 'T1036.005')
    Description = 'Red teams drop implants and tools in C:\Temp, C:\Intel, C:\AMD, C:\Users\Public, PerfLogs and Windows\Temp, often with random names. Flags any executable there that is not signed by Microsoft/VMware, and scripts for review. Unsigned is not proof of malice (competition utilities and app components can be unsigned), so the fix is never part of Fix all safe: review the list first. It kills processes running those files; undo restores the files but not the processes.'
    FixLabel = 'Quarantine unsigned executables'
    Test = {
        param($Ctx, $Def)
        $f = @(Get-BwStagedFiles @{})
        $bin = @($f | Where-Object { $_.kind -eq 'binary' -and $_.trust -in 'unsigned', 'renamed' }); $other = @($f | Where-Object { $bin -notcontains $_ })
        $items = @($bin | ForEach-Object { if ($_.trust -eq 'renamed') { "RENAMED WINDOWS PROGRAM $($_.path) is really $($_.original) ($($_.modified))" } else { "UNSIGNED $($_.path) ($($_.size) bytes, $($_.modified))" } }) + @($other | ForEach-Object { "review $($_.trust) $($_.path)" })
        if ($bin.Count) { New-BwResult -Status fail -Summary "$($bin.Count) unsigned or disguised executable(s) in staging folders." -Items $items -Data @($bin | ForEach-Object path) }
        elseif ($other.Count) { New-BwResult -Status warn -Summary "$($other.Count) script(s) or third-party binaries to review." -Items $items }
        else { New-BwResult -Status pass -Summary 'No unsigned executables or scripts in staging folders.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $q = Get-BwPath "quarantine\$((Get-Date).ToString('yyyyMMdd-HHmmss'))"
        New-Item -ItemType Directory -Path $q -Force | Out-Null
        $undo = @(); $log = @()
        foreach ($p in @($Result.data | Where-Object { $_ })) {
            foreach ($proc in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object { $_.ExecutablePath -eq $p })) { $log += "killed pid $($proc.ProcessId) ($($proc.CommandLine))"; Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue }
            $dest = Join-Path $q (([IO.Path]::GetFileName($p)) + ".$([guid]::NewGuid().ToString('N').Substring(0, 6)).bwq")
            try { Move-Item -LiteralPath $p -Destination $dest -Force -ErrorAction Stop; $undo += (Register-BwUndo ([ordered]@{ kind = 'file-moved'; from = $p; to = $dest })) }
            catch { $log += "could not move ${p}: $($_.Exception.Message)" }
        }
        @{ undo = $undo; message = "Quarantined $($undo.Count) file(s) to $q (renamed .bwq so they cannot run). $($log -join '; ')" }
    }
}

function Get-BwServiceKillPattern($Ctx) {
    $names = @(@($Ctx.Profile.coreServices) + @($Ctx.Profile.scored | ForEach-Object { $_.services }) | Where-Object { $_ } | Select-Object -Unique | ForEach-Object { [regex]::Escape($_) })
    $alt = $names -join '|'
    "(?i)((net1?(\.exe)?\s+stop|sc(\.exe)?\s+(stop|config|delete)|stop-service|set-service|remove-service|suspend-service)[^|;]*\b($alt)\b|taskkill[^|;]*\b(dns|wsmprovhost|lsass)(\.exe)?\b|\\services\\($alt)\\?[^|;]*\bstart\b)"
}

function Find-BwServiceKillers($Ctx) { @(Find-BwPlanted (Get-BwServiceKillPattern $Ctx) | Where-Object { $_.name -notlike '*Bulwark*' }) }

Add-BwCheck @{
    Id = 'PERSIST-SERVICE-KILLERS'; Title = 'Nothing is planted to keep stopping scored or domain services'; Category = 'Persistence'; Severity = 'critical'; Phase = 1
    Scoring = 'low'; Attack = @('T1489', 'T1053.005')
    Description = 'Published CCDC red team scripts plant a scheduled task that stops DNS (and other scored services) every few minutes. Hunts tasks, services, Run keys, WMI consumers and SYSVOL scripts that stop, disable or delete DNS, WinRM, NTDS, Netlogon, KDC and the other core services.'
    FixLabel = 'Neutralise service killers'
    Test = {
        param($Ctx, $Def)
        $h = @(Find-BwServiceKillers $Ctx | Where-Object active)
        if ($h.Count) { New-BwResult -Status fail -Summary "$($h.Count) planted service killer(s)." -Items ($h | ForEach-Object { "$($_.where): $($_.name) => $($_.text)" }) -Data @($h | Where-Object fix | ForEach-Object fix) }
        else { New-BwResult -Status pass -Summary 'Nothing planted stops scored or domain services.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(Invoke-BwNeutralize $Result.data)
        @{ undo = $undo; message = "Neutralised $($undo.Count) item(s). SYSVOL/GPO scripts must be removed from their GPO." }
    }
}

Add-BwCheck @{
    Id = 'AV-PASSIVE-MODE'; Title = 'Defender is the active antivirus (not passive)'; Category = 'Host defense'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Attack = @('T1562.001')
    Description = 'Red team tools can register a fake antivirus or set ForceDefenderPassiveMode so Defender stops blocking while still showing "running". Real-time protection checks alone miss this.'
    FixLabel = 'Remove passive-mode settings'
    Reboot = $true
    Test = {
        param($Ctx, $Def)
        $bad = @()
        foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection', 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection') { if ((Get-BwReg $k 'ForceDefenderPassiveMode') -eq 1) { $bad += "$k\ForceDefenderPassiveMode = 1" } }
        try { $m = "$((Get-MpComputerStatus -ErrorAction Stop).AMRunningMode)"; if ($m -and $m -ne 'Normal') { $bad += "Defender running mode: $m" } } catch {}
        try { foreach ($av in @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct -ErrorAction Stop | Where-Object { $_.displayName -notmatch 'Windows Defender|Microsoft Defender' })) { $bad += "Registered antivirus: $($av.displayName) ($($av.pathToSignedProductExe))" } } catch {}
        if ($bad.Count) { New-BwResult -Status fail -Summary 'Defender is not the active antivirus.' -Items $bad } else { New-BwResult -Status pass -Summary 'Defender is in normal (active) mode.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($k in 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection', 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection') { if ((Get-BwReg $k 'ForceDefenderPassiveMode') -eq 1) { Remove-BwReg $k 'ForceDefenderPassiveMode' } })
        @{ undo = $undo; message = "Removed $($undo.Count) passive-mode value(s). Defender returns to active mode after a reboot; remove any fake antivirus program found." }
    }
}

Add-BwCheck @{
    Id = 'ADCS-PRESENT'; Title = 'AD Certificate Services: know whether certificate attacks apply'; Category = 'Accounts & Kerberos'; Severity = 'medium'; Phase = 2
    Scoring = 'none'; Attack = @('T1649')
    Description = 'With an enterprise CA in the forest, red teams use vulnerable templates (ESC1-ESC8) for instant Domain Admin and steal the CA key to forge certificates (golden certificate) that survive every password reset. Without a CA these attacks do not apply.'
    Manual = 'If a CA exists: Install-Module Locksmith -Scope CurrentUser; Invoke-Locksmith -Mode 4 (finds and fixes ESC1-ESC8). After an incident, revoke unknown certificates on the CA and consider the CA key compromised if the CA host was owned.'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $cfg = (Get-ADRootDSE).configurationNamingContext
        $cas = @(Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Filter "objectClass -eq 'pKIEnrollmentService'" -Properties dNSHostName, certificateTemplates -ErrorAction SilentlyContinue)
        if (!$cas.Count) { return New-BwResult -Status pass -Summary 'No enterprise CA in the forest: certificate template and golden-certificate attacks do not apply.' }
        $items = @($cas | ForEach-Object { "CA $($_.Name) on $($_.dNSHostName): $(@($_.certificateTemplates).Count) published template(s)" })
        if (Get-Service CertSvc -ErrorAction SilentlyContinue) { $items += 'The CA runs on THIS domain controller.' }
        New-BwResult -Status warn -Summary "$($cas.Count) enterprise CA(s) found: run Locksmith to check templates." -Items $items
    }
}
