# Live response (sessions, connections, processes; kill, log off, block IP) and bulk password rotation with Quotient PCR output.

function Get-BwLiveView {
    $ctx = Get-BwContext
    $svcByPid = @{}; foreach ($s in @(Get-CimInstance Win32_Service | Where-Object ProcessId)) { if (!$svcByPid[[int]$s.ProcessId]) { $svcByPid[[int]$s.ProcessId] = @() }; $svcByPid[[int]$s.ProcessId] += $s.Name }
    $procs = @{}; foreach ($p in @(Get-CimInstance Win32_Process)) { $procs[[int]$p.ProcessId] = $p }
    $flag = {
        param($p)
        $why = @()
        $cmd = Get-BwDecodedText "$($p.CommandLine)"
        if ($cmd -match $script:SuspiciousCmd) { $why += 'attacker-style command line' }
        if ($cmd -match $script:FwTamperPattern) { $why += 'firewall tampering' }
        if ("$($p.ExecutablePath)" -match '(?i)\\(temp|tmp|users\\public|perflogs|appdata|programdata\\(?!microsoft))\\') { $why += 'runs from user-writable path' }
        if ($script:ToolNamePattern -and $p.Name -match $script:ToolNamePattern) { $why += 'known attacker tool' }
        $parent = $procs[[int]$p.ParentProcessId]
        if ($p.Name -match '(?i)^(cmd|powershell|pwsh|rundll32|regsvr32|mshta|wscript|cscript)\.exe$' -and $parent -and $parent.Name -match '(?i)^(w3wp|sqlservr|dns|wmiprvse|spoolsv|services|winrshost|lsass)\.exe$') { $why += "shell spawned by $($parent.Name)" }
        $why
    }
    $processes = @(foreach ($p in $procs.Values) {
            $why = @(& $flag $p)
            [ordered]@{ pid = [int]$p.ProcessId; name = $p.Name; path = $p.ExecutablePath; cmd = "$($p.CommandLine)"; parent = [int]$p.ParentProcessId; parentName = $(if ($procs[[int]$p.ParentProcessId]) { $procs[[int]$p.ParentProcessId].Name }); started = $(if ($p.CreationDate) { $p.CreationDate.ToString('s') }); services = @($svcByPid[[int]$p.ProcessId]); suspicious = $why }
        }) | Sort-Object { - @($_.suspicious).Count }, name
    $conns = @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object { $_.RemoteAddress -notin '127.0.0.1', '::1' } | ForEach-Object {
            $p = $procs[[int]$_.OwningProcess]
            [ordered]@{ local = "$($_.LocalAddress):$($_.LocalPort)"; remote = "$($_.RemoteAddress):$($_.RemotePort)"; remoteIp = "$($_.RemoteAddress)"; pid = [int]$_.OwningProcess; process = $(if ($p) { $p.Name }); services = @($svcByPid[[int]$_.OwningProcess]); inbound = ($_.LocalPort -lt 49152 -and $_.RemotePort -ge 1024); suspicious = $(if ($p) { @(& $flag $p) } else { @() }) }
        })
    $sessions = @()
    try {
        $q = @(& quser.exe 2>$null | Select-Object -Skip 1)
        foreach ($l in $q) { $t = ($l.Trim() -replace '^>', '') -split '\s{2,}'; if ($t.Count -ge 4) { $sessions += [ordered]@{ kind = 'Interactive/RDP'; user = $t[0]; id = $(if ($t.Count -ge 5) { $t[2] } else { $t[1] }); detail = ($t -join ' | ') } } }
    } catch {}
    foreach ($s in @(Get-SmbSession -ErrorAction SilentlyContinue)) { $sessions += [ordered]@{ kind = 'SMB'; user = $s.ClientUserName; id = "$($s.SessionId)"; detail = "from $($s.ClientComputerName), $($s.NumOpens) open file(s)" } }
    try { foreach ($w in @(Get-WSManInstance -ResourceURI shell -Enumerate -ErrorAction Stop)) { $sessions += [ordered]@{ kind = 'WinRM'; user = $w.Owner; id = $w.ShellId; detail = "from $($w.ClientIP), idle $($w.ShellInactivity)" } } } catch {}
    [ordered]@{ time = (Get-Date).ToString('o'); processes = $processes; connections = $conns; sessions = $sessions; neverBlock = @(Get-BwNeverBlock $ctx) }
}

function Get-BwNeverBlock($Ctx) {
    $p = $Ctx.Profile
    $list = @('127.0.0.1', '::1', $p.dc.internalIp, $p.dc.publicIp) + @($p.neverBlock)
    $o = 20 + [int]$p.team
    $list += "172.31.$o.1", "172.31.$o.2", '172.20.240.254', '172.20.240.200'
    # The scoring engine: configured quotient.scorerIps, or the outside address seen connecting to WinRM every round.
    try { $list += @(Get-BwScorerIps $Ctx (Get-BwScorerDb)) } catch {}
    @($list | Where-Object { $_ } | ForEach-Object { $n = ConvertTo-BwIp $_; if ($n) { $n } else { "$_" } } | Select-Object -Unique)
}

function Invoke-BwResponse($A) {
    $ctx = Get-BwContext
    $entry = [ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'response'; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = 'done' }
    switch ($A.op) {
        'kill' {
            $p = Get-CimInstance Win32_Process -Filter "ProcessId=$([int]$A.pid)"
            if (!$p) { throw 'Process not found.' }
            $crit = @('lsass.exe', 'csrss.exe', 'wininit.exe', 'winlogon.exe', 'services.exe', 'smss.exe', 'dns.exe', 'System')
            if ($crit -contains $p.Name) { throw "Refusing to kill $($p.Name): it would crash the DC or stop a scored service." }
            $svc = @(Get-CimInstance Win32_Service -Filter "ProcessId=$([int]$A.pid)" | ForEach-Object Name)
            if (@($svc | Where-Object { @($ctx.Profile.coreServices) -contains $_ }).Count) { throw "Refusing: PID $($A.pid) hosts core/scored service(s) $($svc -join ', ')." }
            $evidence = "$($p.Name) pid $($p.ProcessId) path $($p.ExecutablePath) cmd $($p.CommandLine)"
            Stop-Process -Id $p.ProcessId -Force
            $entry.title = "Killed $($p.Name) (pid $($p.ProcessId))"; $entry.message = $evidence; $entry.checkId = 'LIVE'
        }
        'logoff' {
            if ($A.kind -eq 'SMB') { Close-SmbSession -SessionId ([uint64]$A.id) -Force -ErrorAction SilentlyContinue; $entry.title = "Closed SMB session $($A.id) ($($A.user))" }
            elseif ($A.kind -eq 'WinRM') { Remove-WSManInstance -ResourceURI shell -SelectorSet @{ ShellId = $A.id }; $entry.title = "Closed WinRM shell of $($A.user)" }
            else { & logoff.exe $A.id; $entry.title = "Logged off session $($A.id) ($($A.user))" }
            $entry.checkId = 'LIVE'
        }
        'block' {
            $ip = ConvertTo-BwIp "$($A.ip)"
            if (!$ip) { throw "'$($A.ip)' is not an IP address." }
            if ((Get-BwNeverBlock $ctx) -contains $ip) { throw "Refusing to block ${ip}: it is the scoring path, the DC itself, or the firewall/router (packet rules 9 and 12)." }
            $name = "Bulwark-Block-$($ip -replace '[:.]', '_')"
            if (!(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
                New-NetFirewallRule -Name $name -DisplayName "Bulwark block malicious $ip" -Direction Inbound -Action Block -RemoteAddress $ip -Profile Any | Out-Null
                New-NetFirewallRule -Name "$name-out" -DisplayName "Bulwark block malicious $ip (out)" -Direction Outbound -Action Block -RemoteAddress $ip -Profile Any | Out-Null
            }
            $entry.title = "Blocked $ip (in+out)"; $entry.checkId = 'LIVE'; $entry.message = $A.reason
            $entry.undo = @([ordered]@{ kind = 'fwrule-blockip'; name = $name }, [ordered]@{ kind = 'fwrule-blockip'; name = "$name-out" })
        }
        default { throw "Unknown response $($A.op)" }
    }
    Add-BwJournal $entry
    $entry
}

# ---------------------------------------------------------------- password rotation

function Get-BwRotationCandidates {
    $ctx = Get-BwContext
    if (!$ctx.IsDC) { throw 'Not a domain controller.' }
    $me = $env:USERNAME
    $p = $ctx.Profile
    @(Get-ADUser -Filter 'Enabled -eq $true' -Properties PasswordLastSet, adminCount, memberOf, Description | Where-Object { $_.SamAccountName -ne 'krbtgt' } | Sort-Object SamAccountName | ForEach-Object {
            $scored = @($p.scoringAccounts) -contains $_.SamAccountName
            $cand = @($ctx.ScorerCandidates) -contains $_.SamAccountName
            [ordered]@{
                user = $_.SamAccountName; name = $_.Name; privileged = ($_.adminCount -eq 1); scored = $scored; candidate = $cand; current = ($_.SamAccountName -eq $me)
                lastSet = $(if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('s') }); default = -not ($scored -or $cand -or $_.SamAccountName -eq $me)
                note = $(if ($scored) { 'Scored: submit the new password through Quotient PCR immediately' } elseif ($cand) { 'Possible scoring account (seen logging in over WinRM from the scorer''s address): confirm or reject it on the Passwords tab' } elseif ($_.SamAccountName -eq $me) { 'Your current login: change it manually so you are not locked out' } else { '' })
            }
        })
}

function New-BwPassword([int]$Length = 16) {
    # CSV-safe (no comma or quotes), unambiguous characters, always meets complexity.
    $sets = 'ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '!@#$%^*-_=+?'
    $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
    $pick = { param($s) $b = New-Object byte[] 4; $rng.GetBytes($b); $s[[BitConverter]::ToUInt32($b, 0) % $s.Length] }
    $chars = @(foreach ($s in $sets) { & $pick $s })
    $all = -join $sets
    while ($chars.Count -lt $Length) { $chars += & $pick $all }
    -join ($chars | Sort-Object { $b = New-Object byte[] 4; $rng.GetBytes($b); [BitConverter]::ToUInt32($b, 0) })
}

function Invoke-BwPasswordRotation([string[]]$Users, [int]$Length = 16) {
    $ctx = Get-BwContext
    $rows = @(); $failed = @()
    foreach ($u in $Users) {
        if ($u -eq 'krbtgt') { continue }
        $pw = New-BwPassword $Length
        try {
            Set-ADAccountPassword -Identity $u -Reset -NewPassword (ConvertTo-SecureString $pw -AsPlainText -Force)
            $rows += [pscustomobject]@{ username = $u; password = $pw }
        } catch { $failed += "${u}: $($_.Exception.Message)" }
    }
    $csv = ($rows | ForEach-Object { "$($_.username),$($_.password)" }) -join "`r`n"
    $file = Get-BwPath "secrets\pcr-$((Get-Date).ToString('yyyyMMdd-HHmmss')).csv"
    [IO.File]::WriteAllText($file, $csv + "`r`n", (New-Object Text.UTF8Encoding($false)))
    $scored = @($rows | Where-Object { @($ctx.Profile.scoringAccounts) -contains $_.username } | ForEach-Object username)
    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'rotate'; checkId = 'ID-DEFAULT-PASSWORDS'; title = "Rotated $($rows.Count) password(s)"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = $(if ($failed.Count) { 'partial' } else { 'done' }); message = "Users: $(@($rows | ForEach-Object username) -join ', '). CSV saved to $file. Scored accounts needing PCR: $($scored -join ', ')"; log = $failed })
    [ordered]@{ count = $rows.Count; csv = $csv; file = $file; scored = $scored; failed = $failed }
}
