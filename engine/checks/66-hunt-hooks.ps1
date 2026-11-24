# Code-loading hooks Red Teams use for persistence that the other checks do not cover (ideas from BLUESPAWN's T1546/T1547/T1197
# hunts): cmd.exe AutoRun, Startup-folder redirection, LSA extension DLLs, Winlogon Notify DLLs, per-user COM hijacks,
# PowerShell profiles, per-user screensaver hijacks and BITS jobs that run a command.
#
# Each finding carries a CERTAINTY (strong / moderate / weak: how rarely the location is used legitimately, raised when the
# file it points at is unsigned or user-writable) and is ASSOCIATED with that file's verdict (path, exists, signer, writable),
# so one finding says both "what is hooked" and "what it would run". Sentinel re-runs this hunt as soon as one of the audited
# keys changes (event 4657) instead of waiting for the next scan.

$script:BwUserWritable = '(?i)\\(temp|tmp|users\\public|perflogs|appdata|programdata\\(?!microsoft)|windows\\temp|windows\\tasks|windows\\tracing|recycle)'

function Resolve-BwReferencedPath([string]$Ref) {
    # The program or DLL a registry value / command line points at, expanded; bare names resolve against System32 / Windows.
    $t = [Environment]::ExpandEnvironmentVariables("$Ref").Trim()
    if (!$t) { return $null }
    if ($t.StartsWith('"')) { $e = $t.IndexOf('"', 1); $t = if ($e -gt 0) { $t.Substring(1, $e - 1) } else { $t.Trim('"') } }
    else { $mm = [regex]::Match($t, '^(.+?\.(exe|com|dll|ps1|bat|cmd|vbs|js|scr|cpl|ocx|hta))(\s|,|$)', 'IgnoreCase'); if ($mm.Success) { $t = $mm.Groups[1].Value } else { $t = ($t -split '\s+')[0] } }
    if ($t -notmatch '\\') { foreach ($d in "$env:windir\System32", $env:windir) { $c = Join-Path $d $t; if (Test-Path -LiteralPath $c -PathType Leaf) { return $c } }; if ($t -notmatch '\.\w+$') { $c = Join-Path "$env:windir\System32" "$t.dll"; if (Test-Path -LiteralPath $c) { return $c } } }
    $t
}

function Get-BwFileVerdict([string]$Ref) {
    # Association: the verdict on the file a hook points at. certainty: strong = unsigned/user-writable/missing target,
    # moderate = signed but not by Microsoft/VMware, weak = Microsoft-signed system file.
    $p = Resolve-BwReferencedPath $Ref
    $v = [ordered]@{ ref = "$Ref"; path = $p; exists = $false; signer = $null; trusted = $false; userWritable = $false; certainty = 'strong'; note = '' }
    if (!$p) { $v.note = 'no file referenced'; return $v }
    $v.userWritable = $p -match $script:BwUserWritable
    if (!(Test-Path -LiteralPath $p -PathType Leaf)) { $v.note = 'file not found (dangling or removed after use)'; return $v }
    $v.exists = $true
    if ($p -match '\.(ps1|bat|cmd|vbs|js|hta)$') { $v.note = 'script'; $v.certainty = 'strong'; return $v }
    try { $s = Get-AuthenticodeSignature -LiteralPath $p } catch { $s = $null }
    if ($s -and $s.Status -eq 'Valid') {
        $v.signer = ("$($s.SignerCertificate.Subject)" -replace '^.*?CN=([^,]+).*$', '$1')
        $v.trusted = "$($s.SignerCertificate.Subject)" -match 'O=(Microsoft Corporation|VMware, Inc\.|Broadcom Inc\.)'
    }
    $v.certainty = if ($v.userWritable -or !$v.signer) { 'strong' } elseif ($v.trusted) { 'weak' } else { 'moderate' }
    $v.note = if (!$v.signer) { 'unsigned' } elseif ($v.trusted) { "signed by $($v.signer)" } else { "signed by $($v.signer) (not Microsoft)" }
    $v
}

function Get-BwUserHives {
    @(Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue | Where-Object { $_.PSChildName -match '^S-1-5-21-[\d-]+$' } | ForEach-Object {
            $sid = $_.PSChildName
            $name = try { (New-Object System.Security.Principal.SecurityIdentifier($sid)).Translate([System.Security.Principal.NTAccount]).Value } catch { $sid }
            [pscustomobject]@{ sid = $sid; name = $name; root = "Registry::HKEY_USERS\$sid" }
        })
}

$script:BwCertRank = @{ strong = 3; moderate = 2; weak = 1 }
function Get-BwHigherCertainty([string]$A, [string]$B) { if ($script:BwCertRank[$A] -ge $script:BwCertRank[$B]) { $A } else { $B } }

function Find-BwCodeHooks {
    $out = New-Object System.Collections.ArrayList
    $add = {
        param([string]$Hunt, [string]$Attack, [string]$Where, [string]$Value, [string]$Base, $Verdict, $Fix)
        $c = if ($Verdict) { Get-BwHigherCertainty $Base $Verdict.certainty } else { $Base }
        # A weak base location pointing at a trusted Microsoft file stays weak; anything pointing at a bad file is raised.
        if ($Verdict -and $Verdict.certainty -eq 'weak' -and $Base -ne 'strong') { $c = 'weak' }
        $file = if ($Verdict -and $Verdict.path) { " -> $($Verdict.path) [$($Verdict.note)]" } else { '' }
        [void]$out.Add([pscustomobject]@{ hunt = $Hunt; attack = $Attack; where = $Where; value = $Value; certainty = $c; file = $Verdict; fix = $Fix
                text = "[$($c.ToUpper())] ${Hunt}: $Where = $Value$file" })
    }
    $reg = { param($p, $n) try { (Get-ItemProperty -LiteralPath $p -Name $n -ErrorAction Stop).$n } catch { $null } }
    $users = Get-BwUserHives

    # cmd.exe AutoRun runs on every cmd start (rarely legitimate): strong.
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Command Processor', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Command Processor') {
        $v = "$(& $reg $k 'AutoRun')"; if ($v.Trim()) { & $add 'cmd AutoRun' 'T1546' "$k\AutoRun" $v 'strong' (Get-BwFileVerdict $v) @{ op = 'remove'; path = $k; name = 'AutoRun' } }
    }
    foreach ($u in $users) {
        $k = "$($u.root)\Software\Microsoft\Command Processor"
        $v = "$(& $reg $k 'AutoRun')"; if ($v.Trim()) { & $add 'cmd AutoRun' 'T1546' "$($u.name): HKU\...\Command Processor\AutoRun" $v 'strong' (Get-BwFileVerdict $v) @{ op = 'remove'; path = $k; name = 'AutoRun' } }
    }

    # Startup folder redirected somewhere else (the files there run at logon, and the normal folder looks empty): moderate.
    $suffix = '\Microsoft\Windows\Start Menu\Programs\Startup'
    $ex = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
    foreach ($pair in @(@("$ex\User Shell Folders", 'ExpandString', '%ProgramData%\Microsoft\Windows\Start Menu\Programs\Startup'), @("$ex\Shell Folders", 'String', "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"))) {
        $v = "$(& $reg $pair[0] 'Common Startup')"
        if ($v -and !$v.TrimEnd('\').EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) { & $add 'Startup folder redirected' 'T1547.001' "$($pair[0])\Common Startup" $v 'moderate' $null @{ op = 'set'; path = $pair[0]; name = 'Common Startup'; value = $pair[2]; type = $pair[1] } }
    }
    foreach ($u in $users) {
        foreach ($pair in @(@("$($u.root)\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", 'ExpandString', '%USERPROFILE%\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'), @("$($u.root)\Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders", 'String', $null))) {
            $v = "$(& $reg $pair[0] 'Startup')"
            if ($v -and !$v.TrimEnd('\').EndsWith($suffix, [StringComparison]::OrdinalIgnoreCase)) { & $add 'Startup folder redirected' 'T1547.001' "$($u.name): $(Split-Path $pair[0] -Leaf)\Startup" $v 'moderate' $null $(if ($pair[2]) { @{ op = 'set'; path = $pair[0]; name = 'Startup'; value = $pair[2]; type = $pair[1] } }) }
        }
    }

    # LSA extension DLLs load into lsass (credential theft): flagged only when the DLL is not a trusted system file.
    $lx = 'HKLM:\SYSTEM\CurrentControlSet\Control\LsaExtensionConfig\Interfaces'
    foreach ($k in @(Get-ChildItem -LiteralPath $lx -ErrorAction SilentlyContinue)) {
        foreach ($dll in @($k.GetValue('Extensions') | Where-Object { $_ })) {
            $fv = Get-BwFileVerdict $dll
            if ($fv.certainty -ne 'weak') { & $add 'LSA extension DLL' 'T1547.002' "LsaExtensionConfig\Interfaces\$($k.PSChildName)\Extensions" $dll 'moderate' $fv $null }
        }
    }

    # Winlogon Notify packages (obsolete since Vista, so any entry is suspicious): moderate, strong if the DLL is bad.
    $wn = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify'
    foreach ($k in @(Get-ChildItem -LiteralPath $wn -ErrorAction SilentlyContinue)) {
        $dll = "$($k.GetValue('DllName'))"
        if ($dll) { & $add 'Winlogon Notify DLL' 'T1547.004' "Winlogon\Notify\$($k.PSChildName)\DllName" $dll 'moderate' (Get-BwFileVerdict $dll) $null }
    }

    # Per-user COM hijack: a CLSID registered under HKU that overrides the machine-wide one (loaded by explorer/Office/etc.).
    foreach ($u in $users) {
        $base = "$($u.root)\Software\Classes\CLSID"
        foreach ($k in @(Get-ChildItem -LiteralPath $base -ErrorAction SilentlyContinue)) {
            foreach ($srv in 'InprocServer32', 'LocalServer32') {
                $sk = Join-Path $k.PSPath $srv
                if (!(Test-Path -LiteralPath $sk)) { continue }
                $val = "$((Get-Item -LiteralPath $sk).GetValue(''))"
                if (!$val) { continue }
                # Per-user installers (Teams, updaters, shell extensions) register their OWN classes per user: normal. The
                # hijack is a per-user entry for a class that is registered machine-wide, pointing somewhere else.
                # .NET registry calls: the PowerShell provider takes ~0.75 s per HKLM\SOFTWARE\Classes lookup.
                $mc = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SOFTWARE\Classes\CLSID\$($k.PSChildName)")
                if (!$mc) { continue }
                $ms = $mc.OpenSubKey($srv); $mval = if ($ms) { "$($ms.GetValue(''))" } else { '' }
                if ($ms) { $ms.Close() }; $mc.Close()
                if ($mval -and ([Environment]::ExpandEnvironmentVariables($mval).Trim('"') -ieq [Environment]::ExpandEnvironmentVariables($val).Trim('"'))) { continue }
                & $add 'per-user COM hijack' 'T1546.015' "$($u.name): HKU\...\CLSID\$($k.PSChildName)\$srv overrides the machine-wide class ($(if ($mval) { $mval } else { 'no machine handler' }))" $val 'moderate' (Get-BwFileVerdict $val) $null
            }
        }
    }

    # PowerShell profiles run in every interactive PowerShell (WinRM remoting does not load them). Bulwark never creates one.
    $profiles = @("$env:windir\System32\WindowsPowerShell\v1.0\profile.ps1", "$env:windir\System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1", "$env:windir\System32\WindowsPowerShell\v1.0\Microsoft.PowerShellISE_profile.ps1",
        "$env:windir\SysWOW64\WindowsPowerShell\v1.0\profile.ps1", "$env:windir\SysWOW64\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1", "$env:ProgramFiles\PowerShell\7\profile.ps1", "$env:ProgramFiles\PowerShell\7\Microsoft.PowerShell_profile.ps1")
    foreach ($d in @(Get-ChildItem "$env:SystemDrive\Users" -Directory -Force -ErrorAction SilentlyContinue)) {
        foreach ($sub in 'Documents\WindowsPowerShell', 'Documents\PowerShell') { foreach ($n in 'profile.ps1', 'Microsoft.PowerShell_profile.ps1', 'Microsoft.PowerShellISE_profile.ps1') { $profiles += (Join-Path $d.FullName "$sub\$n") } }
    }
    foreach ($p in @($profiles | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })) {
        $txt = try { Get-BwDecodedText ([IO.File]::ReadAllText($p)) } catch { '' }
        $c = if ($txt -match $script:SuspiciousCmd -or $txt -match '(?i)iex|invoke-expression|downloadstring|frombase64string|net\.webclient|start-process|new-object\s+net\.sockets') { 'strong' } else { 'moderate' }
        $snip = ($txt -replace '\s+', ' ').Trim(); if ($snip.Length -gt 120) { $snip = $snip.Substring(0, 120) + '...' }
        & $add 'PowerShell profile' 'T1546.013' $p $snip $c $null @{ op = 'quarantine'; path = $p }
    }

    # Per-user screensaver: a non-system or unsigned .scr runs after idle (T1546.002): strong.
    foreach ($u in $users) {
        $k = "$($u.root)\Control Panel\Desktop"
        $v = "$(& $reg $k 'SCRNSAVE.EXE')"
        if ($v) { $fv = Get-BwFileVerdict $v; if ($fv.certainty -ne 'weak') { & $add 'screensaver hijack' 'T1546.002' "$($u.name): Control Panel\Desktop\SCRNSAVE.EXE" $v 'strong' $fv @{ op = 'remove'; path = $k; name = 'SCRNSAVE.EXE' } } }
    }

    # BITS jobs: a job with a notification command runs that command when it completes or errors (T1197): strong.
    $bits = try { @(& bitsadmin.exe /list /allusers /verbose 2>$null) } catch { @() }
    $job = $null
    foreach ($l in $bits) {
        if ($l -match "^GUID:\s*(\{[^}]+\})\s+DISPLAY:\s*'?(.*?)'?\s*$") { $job = @{ guid = $Matches[1]; name = $Matches[2] }; continue }
        if ($job -and $l -match '^NOTIFICATION COMMAND LINE:\s*(.+)$') {
            $cmd = $Matches[1].Trim()
            if ($cmd -and $cmd -notmatch "^(none|'')$") { & $add 'BITS job command' 'T1197' "BITS job $($job.name) $($job.guid)" $cmd 'strong' (Get-BwFileVerdict ($cmd.Trim("'"))) $null }
        }
    }
    $out.ToArray()
}

Add-BwCheck @{
    Id = 'PERSIST-HOOKS'; Title = 'No hidden code-loading hooks (cmd AutoRun, Startup redirection, LSA/Winlogon DLLs, COM hijacks, PowerShell profiles, screensaver, BITS)'
    Category = 'Persistence'; Severity = 'high'; Phase = 1
    Scoring = 'none'; Review = $true
    Attack = @('T1546', 'T1546.002', 'T1546.013', 'T1546.015', 'T1547.001', 'T1547.002', 'T1547.004', 'T1197')
    Description = 'Persistence spots that Run keys, services and tasks do not cover: cmd.exe AutoRun (machine and per user), a Startup folder redirected to another directory, LSA extension DLLs, Winlogon Notify DLLs, per-user COM class overrides, PowerShell profile scripts, per-user screensavers and BITS jobs with a notification command. Each finding shows a certainty (STRONG / MODERATE / WEAK: how rarely that location is used legitimately, raised when the file it points at is unsigned, missing or in a user-writable folder) and the file it would run. Sentinel re-runs this hunt within a minute when an audited key changes.'
    Manual = 'Check the referenced file first (Sigcheck, hash on VirusTotal from another box). Remove: reg delete "HKLM\SOFTWARE\Microsoft\Command Processor" /v AutoRun; restore Startup folder paths under ...\Explorer\User Shell Folders; delete Winlogon\Notify\<name>; delete HKU\<sid>\Software\Classes\CLSID\<clsid>; rename the PowerShell profile; bitsadmin /cancel <job>. LSA extension and Winlogon DLL changes take effect after a reboot.'
    FixLabel = 'Remove the registry hooks and quarantine profile scripts'
    Test = {
        param($Ctx, $Def)
        $f = @(Find-BwCodeHooks)
        $hi = @($f | Where-Object { $_.certainty -in 'strong', 'moderate' })
        $items = @($f | Sort-Object { - $script:BwCertRank[$_.certainty] } | ForEach-Object text)
        $manual = @($hi | Where-Object { !$_.fix }).Count
        $data = @($hi | Where-Object { $_.fix } | ForEach-Object { $_.fix })
        if ($hi.Count) { New-BwResult -Status fail -Summary "$($hi.Count) hook(s): $(@($hi | Where-Object certainty -eq 'strong').Count) strong, $(@($hi | Where-Object certainty -eq 'moderate').Count) moderate$(if ($manual) { "; $manual need manual removal (see guided steps)" })." -Items $items -Data $data }
        elseif ($f.Count) { New-BwResult -Status info -Summary "$($f.Count) low-certainty entr(ies) pointing at signed Microsoft files; review only." -Items $items }
        else { New-BwResult -Status pass -Summary 'No cmd AutoRun, Startup redirection, LSA/Winlogon hook DLLs, COM hijacks, PowerShell profiles, screensaver hijacks or BITS command jobs.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(); $n = 0
        foreach ($x in @($Result.data)) {
            switch ($x.op) {
                'remove' { $r = Remove-BwReg $x.path $x.name; if ($r) { $undo += $r; $n++ } }
                'set' { $undo += Set-BwReg $x.path $x.name $x.value $x.type; $n++ }
                'quarantine' {
                    if (!(Test-Path -LiteralPath $x.path)) { continue }
                    $q = Get-BwPath "quarantine\$((Get-Date).ToString('yyyyMMdd-HHmmss'))-$([IO.Path]::GetFileName($x.path))"
                    $rec = Register-BwUndo ([ordered]@{ kind = 'file-moved'; from = $x.path; to = $q; name = $x.path })
                    Move-Item -LiteralPath $x.path -Destination $q -Force
                    $undo += (Complete-BwUndo $rec); $n++
                }
            }
        }
        @{ undo = $undo; message = "Removed or reset $n hook(s); profile scripts moved to the Bulwark quarantine folder. LSA extension, Winlogon Notify, COM and BITS findings need the guided steps." }
    }
}
