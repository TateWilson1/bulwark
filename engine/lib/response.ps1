# Live response (sessions, connections, processes; kill, log off, block IP) and bulk password rotation with Quotient PCR output.

function Get-BwLiveView {
    $ctx = Get-BwContext
    $svcByPid = @{}; foreach ($s in @(Get-CimInstance Win32_Service | Where-Object ProcessId)) { if (!$svcByPid[[int]$s.ProcessId]) { $svcByPid[[int]$s.ProcessId] = @() }; $svcByPid[[int]$s.ProcessId] += $s.Name }
    $procs = @{}; foreach ($p in @(Get-CimInstance Win32_Process)) { $procs[[int]$p.ProcessId] = $p }
    # Signed Microsoft/VMware programs that are not script hosts or LOLBins (Edge, Office, VMware Tools...) routinely have
    # AppData or Temp paths on their command line; that alone is not attacker tradecraft.
    $lolbin = '(?i)^(cmd|powershell|pwsh|powershell_ise|rundll32|regsvr32|mshta|wscript|cscript|certutil|bitsadmin|msiexec|wmic|msbuild|installutil|regasm|regsvcs|cmstp|forfiles|schtasks|sc|net|net1|reg|netsh)\.exe$'
    if (!$script:BwTrustCache) { $script:BwTrustCache = @{} }
    $trusted = { param($path) if (!$path) { return $false }; if (!$script:BwTrustCache.ContainsKey($path)) { $script:BwTrustCache[$path] = [bool](Test-BwTrustedBinary "`"$path`"") }; $script:BwTrustCache[$path] }
    $flag = {
        param($p)
        $why = @()
        $cmd = Get-BwDecodedText "$($p.CommandLine)"
        if ($cmd -match $script:SuspiciousCmd -and !($p.Name -notmatch $lolbin -and (& $trusted "$($p.ExecutablePath)"))) { $why += 'attacker-style command line' }
        if ($cmd -match $script:FwTamperPattern) { $why += 'firewall tampering' }
        if ("$($p.ExecutablePath)" -match '(?i)\\(temp|tmp|users\\public|perflogs|appdata|programdata\\(?!microsoft))\\') { $why += 'runs from user-writable path' }
        if ($script:ToolNamePattern -and $p.Name -match $script:ToolNamePattern) { $why += 'known attacker tool' }
        $parent = $procs[[int]$p.ParentProcessId]
        if ($p.Name -match '(?i)^(cmd|powershell|pwsh|rundll32|regsvr32|mshta|wscript|cscript)\.exe$' -and $parent -and $parent.Name -match '(?i)^(w3wp|sqlservr|dns|wmiprvse|spoolsv|services|lsass)\.exe$') { $why += "shell spawned by $($parent.Name)" }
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
    foreach ($s in @(Get-SmbSession -ErrorAction SilentlyContinue)) { $sessions += [ordered]@{ kind = 'SMB'; user = $s.ClientUserName; id = "$($s.SessionId)"; clientIp = "$($s.ClientComputerName)"; detail = "from $($s.ClientComputerName), $($s.NumOpens) open file(s)" } }
    try { foreach ($w in @(Get-WSManInstance -ResourceURI shell -Enumerate -ErrorAction Stop)) { $sessions += [ordered]@{ kind = 'WinRM'; user = $w.Owner; id = $w.ShellId; clientIp = "$($w.ClientIP)"; detail = "from $($w.ClientIP), idle $($w.ShellInactivity)" } } } catch {}
    # Who is this? Every remote address and every logged-on account is labelled, so the operator sees at a glance what does
    # NOT belong: an address that is not the team network, the scorer or the team's routers, and an account that is not the
    # team's, the scorer's or a computer.
    $who = Get-BwWhoMap $ctx
    foreach ($c in $conns) { $c.ipClass = Get-BwIpClass $who "$($c.remoteIp)" }
    foreach ($s in $sessions) { $s.userClass = Get-BwUserClass $who "$($s.user)"; if ($s.clientIp) { $s.ipClass = Get-BwIpClass $who "$($s.clientIp)" } }
    $unknown = @()
    foreach ($s in $sessions) { if ($s.userClass -eq 'unknown' -or $s.ipClass -eq 'unknown') { $unknown += [ordered]@{ kind = 'session'; what = "$($s.kind) session of $($s.user)$(if ($s.clientIp) { " from $($s.clientIp)" })"; user = $s.user; ip = $s.clientIp; id = $s.id; sessionKind = $s.kind; why = @($(if ($s.userClass -eq 'unknown') { 'account not known as your team, the scorer or a computer' }), $(if ($s.ipClass -eq 'unknown') { 'address outside your team network' })) | Where-Object { $_ } } } }
    foreach ($c in $conns) { if ($c.ipClass -eq 'unknown') { $unknown += [ordered]@{ kind = 'connection'; what = "$($c.remoteIp) connected $(if ($c.inbound) { 'in to' } else { 'out from' }) $($c.local) ($($c.process))"; ip = $c.remoteIp; pid = $c.pid; why = @('address outside your team network, not the scorer') } } }
    [ordered]@{ time = (Get-Date).ToString('o'); processes = $processes; connections = $conns; sessions = $sessions; neverBlock = @(Get-BwNeverBlock $ctx); unknown = $unknown; scorerIps = @($who.scorerIps) }
}

function Get-BwWhoMap($Ctx) {
    $p = $Ctx.Profile
    $db = try { Get-BwScorerDb } catch { $null }
    [ordered]@{
        nets = @(try { Get-BwInternalNets $Ctx } catch { @() })
        scorerIps = @(try { Get-BwScorerIps $Ctx $db | ForEach-Object { ConvertTo-BwIp $_ } } catch { @() })
        infra = @(Get-BwNeverBlock $Ctx)
        scorers = @(@($p.scoringAccounts) | Where-Object { $_ } | ForEach-Object { "$_".ToLower() })
        candidates = @(@($Ctx.ScorerCandidates) | Where-Object { $_ } | ForEach-Object { "$_".ToLower() })
        team = @(@(try { Get-BwTeamAdmins } catch { @() }) + @($p.protectedAccounts) + @($p.adminLock.keepDomainAdmins) + $env:USERNAME | Where-Object { $_ } | ForEach-Object { "$_".ToLower() })
    }
}

function Get-BwIpClass($Who, [string]$Ip) {
    $ip = ConvertTo-BwIp $Ip
    if (!$ip) { return 'local' }
    if (@($Who.scorerIps) -contains $ip) { return 'scorer' }
    if (@($Who.infra) -contains $ip) { return 'team-infra' }
    if (Test-BwIpInternal $ip $Who.nets) { return 'team' }
    'unknown'
}

function Get-BwUserClass($Who, [string]$User) {
    $u = (($User -split '\\')[-1] -split '@')[0].ToLower()
    if (!$u) { return 'none' }
    if ($u -match '\$$') { return 'computer' }
    if ($u -eq "$env:USERNAME".ToLower()) { return 'you' }
    if (@($Who.scorers) -contains $u) { return 'scorer' }
    if (@($Who.candidates) -contains $u) { return 'scorer-candidate' }
    if (@($Who.team) -contains $u) { return 'team' }
    'unknown'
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

function Test-BwScorerShell($Ctx, $S) {
    # Why a WinRM shell must be left alone, or $null. Any domain account may be on the scorer's credential list, so the
    # account name alone cannot clear a shell: one from the scorer's address, or owned by a configured, confirmed or
    # candidate scoring account, is kept.
    $bare = (("$($S.user)" -split '\\')[-1]).ToLower()
    $ip = ConvertTo-BwIp "$($S.clientIp)"
    if (!$ip -and "$($S.detail)" -match 'from\s+([0-9a-fA-F:.]+)') { $ip = ConvertTo-BwIp $Matches[1] }
    $scorerIps = @(try { Get-BwScorerIps $Ctx (Get-BwScorerDb) | ForEach-Object { ConvertTo-BwIp $_ } } catch { })
    if ($ip -and $scorerIps -contains $ip) { return "it comes from the scorer's address $ip" }
    if (@($Ctx.Profile.scoringAccounts | ForEach-Object { "$_".ToLower() }) -contains $bare) { return 'scoring account' }
    if (@($Ctx.ScorerCandidates | ForEach-Object { "$_".ToLower() }) -contains $bare) { return 'possible scoring account (seen over WinRM from the scorer)' }
    $null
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
            elseif ($A.kind -eq 'WinRM') {
                # The scorer logs in with a random account from its list: a shell from the scorer's address is the scorer.
                $why = Test-BwScorerShell $ctx $A
                if ($why -and !$A.force) { throw "Refusing to close this WinRM shell: $why. Closing it fails that scoring round." }
                Remove-WSManInstance -ResourceURI shell -SelectorSet @{ ShellId = $A.id }; $entry.title = "Closed WinRM shell of $($A.user)"
            }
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

function Get-BwAccountPolicy($Ctx) {
    # ONE account-selection policy for ordinary rotation, Evict, the weak-password fix and every preview, evaluated server-side
    # and enforced again when passwords are actually reset. Exclusions are applied FIRST; "created after drop flag" only adds a
    # note and never overrides an exclusion. Result per enabled user:
    #   blocked  - never reset here (krbtgt has its own workflow; your own login you change yourself)
    #   explicit - not selected by default; reset only when the operator ticks it and confirms (sent as 'acknowledge')
    #   default  - selected by default
    if (!$Ctx) { $Ctx = Get-BwContext }
    if (!$Ctx.IsDC) { throw 'Not a domain controller.' }
    $p = $Ctx.Profile
    $lc = { param($x) @($x | Where-Object { $_ } | ForEach-Object { "$_".ToLower() }) }
    $scoring = & $lc $p.scoringAccounts; $cand = & $lc $Ctx.ScorerCandidates
    $protected = & $lc $p.protectedAccounts; $keep = & $lc (@($p.doNotRotate) + @($p.adminLock.keepDomainAdmins))
    $team = & $lc (Get-BwTeamAdmins)
    $svcUsers = @{}
    foreach ($s in @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue)) { $n = "$($s.StartName)"; if ($n -and $n -notmatch '(?i)^(LocalSystem|NT AUTHORITY\\|NT SERVICE\\|\.\\)') { $svcUsers[(($n -split '\\')[-1] -split '@')[0].ToLower()] = $s.Name } }
    $since = try { [datetime]::Parse($Ctx.Session.start) } catch { $null }
    $me = "$env:USERNAME".ToLower()
    @(Get-ADUser -Filter 'Enabled -eq $true' -Properties PasswordLastSet, adminCount, whenCreated, servicePrincipalName, Description | Sort-Object SamAccountName | ForEach-Object {
            $u = $_.SamAccountName; $l = $u.ToLower()
            $why = @(); $kind = 'user'; $mode = 'default'
            if ($l -eq 'krbtgt') { $mode = 'blocked'; $why += 'krbtgt is reset only by the separate krbtgt recovery workflow.' }
            elseif ($l -eq $me) { $mode = 'explicit'; $kind = 'you'; $why += 'Your current login: you stay logged in, but you need the new password next time (it is shown once and saved to the secrets folder).' }
            else {
                if ($scoring -contains $l) { $kind = 'scoring'; $why += 'SCORING account (configured or confirmed): the scorer logs in with it. Rotate only together with a Quotient PCR submission.' }
                if ($cand -contains $l) { if ($kind -eq 'user') { $kind = 'candidate' }; $why += 'Possible scoring account (seen over WinRM from the scorer''s address, not confirmed).' }
                if ($svcUsers[$l]) { if ($kind -eq 'user') { $kind = 'service' }; $why += "Runs the $($svcUsers[$l]) service on this DC: that service stops working at its next restart unless you update its stored password." }
                if (@($_.servicePrincipalName).Count -or $u -match '(?i)^(svc|sql|srv|service|sa)[-_.]') { if ($kind -eq 'user') { $kind = 'service' }; $why += 'Service identity (SPN or service-style name): services on other machines may log on with this password; update them, and submit it on PCR if it is scored.' }
                if ($protected -contains $l) { $why += 'Listed in profile protectedAccounts.' }
                if ($keep -contains $l) { $why += 'Listed in profile doNotRotate / adminLock.keepDomainAdmins.' }
                if ($team -contains $l) { if ($kind -eq 'user') { $kind = 'team' }; $why += 'Bulwark team admin (already has a fresh random password): give the owner the new one if you rotate it.' }
                if ($why.Count) { $mode = 'explicit' }
            }
            $isNew = [bool]($since -and $_.whenCreated -and $_.whenCreated -gt $since -and $team -notcontains $l)
            $note = ($why -join ' ')
            if ($isNew) { $note = (@("Created $($_.whenCreated.ToString('s')), after drop flag, not a Bulwark team admin: if your team did not make it, also disable it.") + $note | Where-Object { $_ }) -join ' '; if ($kind -eq 'user') { $kind = 'new' } }
            [ordered]@{ user = $u; name = $_.Name; privileged = ($_.adminCount -eq 1); kind = $kind; mode = $mode; default = ($mode -eq 'default'); explicit = ($mode -eq 'explicit'); blocked = ($mode -eq 'blocked')
                scored = ($scoring -contains $l); candidate = ($cand -contains $l); current = ($l -eq $me); isNew = $isNew
                created = $(if ($_.whenCreated) { $_.whenCreated.ToString('s') }); lastSet = $(if ($_.PasswordLastSet) { $_.PasswordLastSet.ToString('s') }); note = $note }
        })
}

function Get-BwRotationCandidates { @(Get-BwAccountPolicy (Get-BwContext) | Where-Object { $_.user -ne 'krbtgt' }) }

function Test-BwSecretsSecure {
    # The recovery ledger and PCR CSV hold plaintext passwords: refuse to write them unless the data folder is admin-only.
    $dir = Get-BwPath 'secrets'
    $open = @(Get-BwDataRootExposure -Deep)
    if ($open.Count) { throw "Refusing to reset passwords: the Bulwark data folder is not admin-only ($(@($open | Select-Object -First 3) -join '; ')). Restart the console (it re-locks the folder) and try again." }
    $dir
}

function Write-BwDurableLine([string]$Path, [string]$Line) {
    $b = (New-Object Text.UTF8Encoding($false)).GetBytes($Line + "`r`n")
    $fs = New-Object IO.FileStream($Path, [IO.FileMode]::Append, [IO.FileAccess]::Write, [IO.FileShare]::Read, 4096, [IO.FileOptions]::WriteThrough)
    try { $fs.Write($b, 0, $b.Length); $fs.Flush($true) } finally { $fs.Dispose() }
}

function Invoke-BwPasswordRotation([string[]]$Users, [string[]]$Acknowledge = @(), [int]$Length = 16) {
    # Enforces the account policy again (the UI is not trusted): blocked accounts are never reset; 'explicit' accounts only when
    # listed in -Acknowledge. Before EACH reset the new password is written durably (write-through) to an admin-only ledger, so a
    # crash, full disk or retry never leaves an account with a password nobody has. A failed ledger write stops the run.
    $ctx = Get-BwContext
    Assert-BwTarget $ctx 'reset passwords'
    $dir = Test-BwSecretsSecure
    $pol = @{}; foreach ($x in @(Get-BwAccountPolicy $ctx)) { $pol[$x.user.ToLower()] = $x }
    $ack = @($Acknowledge | Where-Object { $_ } | ForEach-Object { "$_".ToLower() })
    $stamp = (Get-Date).ToString('yyyyMMdd-HHmmss-fff')
    $ledger = Join-Path $dir "rotation-$stamp.jsonl"
    $rows = @(); $failed = @(); $excluded = @(); $notAttempted = @()
    $todo = @($Users | Where-Object { $_ } | Select-Object -Unique)
    for ($i = 0; $i -lt $todo.Count; $i++) {
        $u = $todo[$i]; $x = $pol["$u".ToLower()]
        if (!$x) { $failed += "${u}: not an enabled account"; continue }
        if ($x.blocked) { $excluded += "${u}: $($x.note)"; continue }
        if ($x.explicit -and $ack -notcontains "$u".ToLower()) { $excluded += "${u}: needs explicit selection ($($x.note))"; continue }
        $pw = New-BwPassword $Length
        try { Write-BwDurableLine $ledger (([ordered]@{ user = $x.user; password = $pw; state = 'pending'; time = (Get-Date).ToString('o') }) | ConvertTo-Json -Compress) }
        catch { $notAttempted = @($todo[$i..($todo.Count - 1)]); $failed += "Stopped before resetting $($x.user): could not save the new password durably ($($_.Exception.Message))."; break }
        try {
            Set-ADAccountPassword -Identity $x.user -Reset -NewPassword (ConvertTo-SecureString $pw -AsPlainText -Force)
            $rows += [pscustomobject]@{ username = $x.user; password = $pw }
            try { Write-BwDurableLine $ledger (([ordered]@{ user = $x.user; state = 'done'; time = (Get-Date).ToString('o') }) | ConvertTo-Json -Compress) } catch {}
        } catch {
            $failed += "$($x.user): $($_.Exception.Message)"
            try { Write-BwDurableLine $ledger (([ordered]@{ user = $x.user; state = 'failed'; error = $_.Exception.Message; time = (Get-Date).ToString('o') }) | ConvertTo-Json -Compress) } catch {}
        }
    }
    $csv = ($rows | ForEach-Object { "$($_.username),$($_.password)" }) -join "`r`n"
    $file = Join-Path $dir "pcr-$stamp.csv"
    try { [IO.File]::WriteAllText($file, $csv + "`r`n", (New-Object Text.UTF8Encoding($false))) } catch { $failed += "PCR CSV not written ($($_.Exception.Message)); the passwords are in $ledger"; $file = $ledger }
    $scored = @($rows | Where-Object { $pol[$_.username.ToLower()].scored -or $pol[$_.username.ToLower()].candidate } | ForEach-Object username)
    $outcome = if ($failed.Count -or $notAttempted.Count) { 'partial' } elseif (!$rows.Count) { 'noop' } else { 'done' }
    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'rotate'; checkId = 'ID-DEFAULT-PASSWORDS'; title = "Rotated $($rows.Count) password(s)"; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = $outcome
            message = "Reset: $(@($rows | ForEach-Object username) -join ', '). CSV $file; recovery ledger $ledger. Excluded by policy: $(@($excluded).Count). Not attempted: $($notAttempted -join ', '). Scoring/candidate accounts needing PCR: $($scored -join ', ')"; log = @(@($failed) + @($excluded)) })
    [ordered]@{ count = $rows.Count; csv = $csv; file = $file; ledger = $ledger; scored = $scored; failed = $failed; excluded = $excluded; notAttempted = $notAttempted; outcome = $outcome }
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


