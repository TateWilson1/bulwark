# Sentinel: lightweight EDR for the DC. Runs every minute as SYSTEM (scheduled task "Bulwark Sentinel").
# Detects known attack patterns in event logs, watches critical state, and applies scoring-safe auto-responses.

$script:SentinelTask = 'Bulwark Sentinel'
$script:SelfPattern = '(?i)(\\Bulwark\\|Bulwark\.ps|Invoke-BwSentinelPass|Add-BwCheck|Run-Sentinel\.ps1|Start-Bulwark\.ps1|Invoke-Bulwark\.ps1|BwSentinel)'

$script:CmdRules = @()

$script:ScriptBlockRules = @()

# Signatures live in signatures.json (base64, UTF-16) so this script contains no attack-tool names for AMSI to flag.
foreach ($sig in @([IO.File]::ReadAllText((Join-Path $PSScriptRoot 'signatures.json')) | ConvertFrom-Json | ForEach-Object { $_ })) {
    $rx = if ($sig.ref) { (Get-Variable -Scope Script -Name $sig.ref).Value } else { [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($sig.re)) }
    try { $null = [regex]::new($rx) } catch { continue }   # one bad signature must never stop Sentinel
    $rule = @{ id = $sig.id; sev = $sig.sev; title = $sig.title; attack = $sig.attack; re = $rx }
    switch ($sig.kind) { 'cmd' { $script:CmdRules += $rule } 'ps' { $script:ScriptBlockRules += $rule } 'tool' { $script:ToolNamePattern = $rx } 'pipe' { $script:PipePattern = $rx } 'lolbin' { $script:LolbinPattern = $rx } }
}

$script:RegressionIds = @('SCORE-DNS-RECORDS', 'SCORE-SERVICES', 'SCORE-ACCOUNTS', 'SCORE-FIREWALL-EXPOSURE', 'FW-PROFILES', 'FW-SERVICES', 'FW-TAMPER-PERSISTENCE', 'FW-BROAD-ALLOW', 'AV-DEFENDER-ON', 'AV-EXCLUSIONS', 'ID-PRIV-GROUPS', 'ID-DCSYNC-ACL', 'ID-ADMINSDHOLDER-ACL', 'ID-RBCD', 'ID-ASREP-ROAST', 'PERSIST-IFEO', 'PERSIST-WMI', 'PERSIST-SCHEDULED-TASKS', 'PERSIST-SERVICES', 'PERSIST-AUTORUNS', 'GPO-DANGEROUS-SETTINGS', 'GPO-EDIT-RIGHTS', 'GPO-BULWARK-DC', 'PERSIST-HIDDEN-SERVICES', 'PERSIST-PORTPROXY', 'PERSIST-SERVICE-KILLERS', 'PERSIST-ACTIVE-SETUP', 'AV-PASSIVE-MODE', 'FW-EGRESS-LOLBINS', 'DNS-DYNAMIC-UPDATE', 'DNS-PLUGIN-DLL', 'PROTO-WDIGEST', 'PROTO-WINLOGON', 'PROTO-LSA-PACKAGES', 'LOG-AUDIT-POLICY', 'LOG-MEMBER-FORWARDING')

$script:PrivGroups = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Backup Operators', 'Server Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners', 'Key Admins', 'Enterprise Key Admins', 'Remote Management Users', 'Remote Desktop Users')

function Get-BwEventData($Event) {
    $h = @{}
    try { foreach ($d in ([xml]$Event.ToXml()).Event.EventData.Data) { if ($d.Name) { $h[$d.Name] = "$($d.'#text')" } } } catch {}
    $h
}

function Get-BwSentinelConfig {
    $p = Get-BwProfile
    $d = [ordered]@{ firewall = $true; defender = $true; sysmon = $true; maliciousTasks = $true; ifeo = $true; scoredDns = $true; scoredWinRM = $true; privilegedGroups = $false; scoredServices = $true; scoredFirewall = $true; egress = $true; timeTamper = $false; restoreAccounts = $true; hayabusaMinutes = 45 }
    if ($p.sentinel -and $p.sentinel.autoRespond) { foreach ($n in $p.sentinel.autoRespond.PSObject.Properties) { $d[$n.Name] = $(if ($n.Name -eq 'hayabusaMinutes') { [int]$n.Value } else { [bool]$n.Value }) } }
    $d
}

function Get-BwSentinelState {
    $s = Read-BwJson (Get-BwPath 'sentinel-state.json')
    $toHash = { param($o) $h = @{}; if ($o) { foreach ($p in $o.PSObject.Properties) { $h[$p.Name] = "$($p.Value)" } }; $h }
    if (!$s) { return @{ lastRun = (Get-Date).AddMinutes(-10).ToString('o'); seen = @(); priv = @(); tasks = @(); services = @(); remoteIps = @(); statuses = @{}; lastRegression = $null; listeners = @(); outSeen = @(); sigCache = @{}; throttle = @{}; timeFix = $null; members = @{}; memberLogs = @{}; fresh = $true } }
    @{ lastRun = $s.lastRun; seen = @($s.seen); priv = @($s.priv); tasks = @($s.tasks); services = @($s.services); remoteIps = @($s.remoteIps); statuses = (& $toHash $s.statuses); lastRegression = $s.lastRegression
        listeners = @($s.listeners | Where-Object { $_ }); outSeen = @($s.outSeen | Where-Object { $_ }); hayaSeen = @($s.hayaSeen | Where-Object { $_ }); sigCache = (& $toHash $s.sigCache); throttle = (& $toHash $s.throttle); timeFix = $s.timeFix; bookmarks = (& $toHash $s.bookmarks); backlog = (& $toHash $s.backlog); members = (& $toHash $s.members); memberLogs = (& $toHash $s.memberLogs) }
}

# Change-type alerts that line up with a change Bulwark itself just made are labelled and downgraded, not hidden.
$script:BwOursRules = '^(DIRECTORY-CHANGE|FIREWALL-RULE-ADDED|FIREWALL-RULE-DELETED|REGISTRY-PERSISTENCE|DNS-RECORD-CHANGE|AUDIT-POLICY-CHANGED|PRIV-GROUP-ADD|PRIV-GROUP-NEW-MEMBER|ACCOUNT-CREATED|PASSWORD-RESET|SERVICE-INSTALLED|SERVICE-NEW|TASK-CREATED|TASK-NEW|DEF-CONFIG-TAMPER|DC-ACCOUNT-CHANGED|SYSMON-CONFIG|EGRESS-RULES-REMOVED)$'
function Get-BwExpectedActivity([string]$Rule, $Details) {
    # Activity that looks like an attack but is the scorer, Windows itself, VMware Tools or Bulwark. Returns the reason (the
    # alert is kept, downgraded to info and hidden from the main view), or $null for a real alert.
    $d = $Details; $g = { param($k) if ($d -is [System.Collections.IDictionary]) { "$($d[$k])" } else { "$($d.$k)" } }
    switch -Regex ($Rule) {
        '^EXEC-ENCODED-PS$' {
            # Quotient's WinRM check (and pywinrm/evil-winrm alike) sends its command as powershell -EncodedCommand through
            # winrshost. Only a short, plain decoded command from the WinRM path counts as the scorer; anything that downloads,
            # runs nested code or matches attacker patterns stays an alert.
            $cl = "$(& $g 'commandLine') $(& $g 'match')"
            $dec = ''
            foreach ($m in [regex]::Matches($cl, '(?i)-e(nc|ncodedcommand|c)?\s+([A-Za-z0-9+/=]{16,})')) { try { $dec += [Text.Encoding]::Unicode.GetString([Convert]::FromBase64String($m.Groups[2].Value)) + ' ' } catch {} }
            $viaWinrm = "$(& $g 'parent') $cl" -match '(?i)winrshost\.exe'
            $user = ((& $g 'user') -split '\\')[-1].ToLower()
            $scorer = @($script:BwAlertScorers) -contains $user
            $plain = $dec -and $dec.Length -lt 200 -and $dec -notmatch $script:SuspiciousCmd -and $dec -notmatch '(?i)iex|invoke-expression|downloadstring|downloadfile|frombase64|webclient|invoke-webrequest|iwr |start-process|new-object|-enc|reflection|bypass|hidden|\[char\]'
            if ($plain -and ($viaWinrm -or $scorer)) { return "WinRM check command (decoded: $($dec.Trim()))$(if ($scorer) { ' run by scoring account ' + $user })" }
        }
        '^FIREWALL-RULE-(ADDED|DELETED)$' {
            if ((& $g 'rule') -like '@{*') { return 'Windows app (package) firewall rule, created by Windows at logon' }
            if ((& $g 'application') -match '(?i)\\Windows Defender\\MsMpEng\.exe$' -or (& $g 'rule') -match '(?i)service restriction rule for WinDefend') { return 'Defender rotating its own service restriction rules' }
        }
        '^SERVICE-(NEW|INSTALLED)$' {
            $n = & $g 'service'; $img = "$(& $g 'path')$(& $g 'image')"
            if ($n -match '^[A-Za-z0-9]+_[0-9a-f]{4,8}$' -and $img -match '(?i)^"?C:\\Windows\\system32\\svchost\.exe"? -k ') { return 'Windows per-user service instance (created at each logon)' }
            # Per-user services that run their own program: Windows copies a template service "<Name>" to "<Name>_<hex>" at
            # each logon. Expected only when that template exists and runs exactly the same program.
            if ($n -match '^([A-Za-z0-9]+)_[0-9a-f]{4,8}$') {
                $tpl = try { (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$($Matches[1])" -ErrorAction Stop).ImagePath } catch { $null }
                $norm = { param($x) ("$x" -replace '"', '').Trim().ToLower() }
                if ($tpl -and (& $norm ([Environment]::ExpandEnvironmentVariables("$tpl"))) -eq (& $norm $img)) { return "Windows per-user copy of the $($Matches[1]) service (created at each logon)" }
            }
        }
        '^NEW-LISTENER$' {
            $port = [int](& $g 'port')
            if ((& $g 'signature') -eq 'trusted' -and @($script:BwAlertPorts) -contains $port) { return "standard domain controller port $port (expected listener)" }
        }
        '^TASK-(CREATED|NEW)$' {
            $t = & $g 'task'
            if ($t -match '(?i)^\\(MicrosoftEdgeUpdateTask|GoogleUpdateTask|CreateExplorerShellUnelevatedTask|OneDrive |Microsoft\\Windows\\)' -and ((& $g 'by') -match '\$$|SYSTEM' -or (& $g 'action') -match '(?i)^"?C:\\(Windows|Program Files)')) { return 'Windows / browser updater task' }
        }
        '^INJECTION$' {
            if ((& $g 'source') -match '(?i)^C:\\Program Files\\VMware\\VMware Tools\\') { return 'VMware Tools (display/resolution helper)' }
        }
        '^ASR-BLOCK$' {
            if ((& $g 'process') -match '(?i)\\Bulwark\\tools\\') { return "Bulwark's own deep scan (blocked by ASR, harmless)" }
            if ((& $g 'process') -match '(?i)^C:\\Program Files\\VMware\\VMware Tools\\vmtoolsd\.exe$' -and (& $g 'path') -match '(?i)\\lsass\.exe$') { return 'VMware Tools logging a console/guest operation in (ASR blocked its lsass read, harmless)' }
        }
        '^PERSIST-FILE$' {
            if ((& $g 'file') -match '(?i)\\desktop\.ini$') { return 'desktop.ini written by Explorer' }
        }
        '^REGISTRY-PERSISTENCE$' {
            if ((& $g 'process') -match '(?i)\\lsass\.exe$' -and (& $g 'key') -match '(?i)\\Lsa\\SspiCache\\') { return 'LSA updating its own cache' }
        }
    }
    $null
}

function Add-BwAlert($List, [string]$Rule, [string]$Severity, [string]$Title, [string]$Attack, $Details, [string]$Time, [string]$Response = '') {
    # $script:BwEvHost is set while Sentinel handles an event forwarded from a member server: the alert names that machine.
    $evHost = $script:BwEvHost
    if ($evHost) { $Title = "[$evHost] $Title" }
    $expected = try { Get-BwExpectedActivity $Rule $Details } catch { $null }
    if ($expected) { $Severity = 'info'; if (!$Response) { $Response = "Expected: $expected" } }
    # Bulwark never changes a member, so its own-change windows only explain events on this DC.
    if ($Rule -match $script:BwOursRules -and $null -ne $script:BwOurWindows -and !$evHost) {
        $at = try { if ($Time) { [datetime]::Parse($Time) } else { Get-Date } } catch { Get-Date }
        $w = @($script:BwOurWindows | Where-Object { $at -ge $_.start -and $at -le $_.end })
        # Account alerts must name an account Bulwark itself touched; a rogue account made at the same moment stays an alert.
        if ($Rule -match '^(ACCOUNT-CREATED|PASSWORD-RESET|PRIV-GROUP-ADD|PRIV-GROUP-NEW-MEMBER|DC-ACCOUNT-CHANGED)$') {
            $who = @("$($Details.account)", "$($Details.member)") | Where-Object { $_ } | ForEach-Object { ((($_ -split ',')[0]) -replace '^CN=') -split '\\' | Select-Object -Last 1 }
            $w = @($w | Where-Object { $t = $_.text; @($who | Where-Object { $_ -and $t -match [regex]::Escape($_) }).Count })
        }
        $w = $w | Select-Object -Last 1
        if ($w) { $Severity = 'info'; if (!$Response) { $Response = "Made by Bulwark ($($w.title))" } }
    }
    [void]$List.Add([ordered]@{
            id = [guid]::NewGuid().ToString('N').Substring(0, 12); time = $(if ($Time) { $Time } else { (Get-Date).ToString('o') }); detected = (Get-Date).ToString('o')
            rule = $Rule; severity = $Severity; title = $Title; attack = $Attack; host = $(if ($evHost) { $evHost } else { $env:COMPUTERNAME }); details = $Details; response = $Response
        })
}

function Get-BwAlerts([int]$Last = 300) {
    $path = Get-BwPath 'alerts.jsonl'
    if (!(Test-Path -LiteralPath $path)) { return @() }
    $lines = @(Read-BwTail $path $Last)   # bounded: never the whole file
    $acks = @{}; $ap = Get-BwPath 'alert-acks.json'; if (Test-Path $ap) { foreach ($a in @((Read-BwJson $ap).ids)) { $acks[$a] = 1 } }
    # A damaged line (power loss mid-write) is skipped, not allowed to break the whole Alerts tab.
    @($lines | ForEach-Object { $a = try { $_ | ConvertFrom-Json } catch { return }; $a | Add-Member -NotePropertyName acked -NotePropertyValue ([bool]$acks[$a.id]) -Force; $a })
}

function Set-BwAlertAck([string[]]$Ids) {
    $ap = Get-BwPath 'alert-acks.json'
    Invoke-BwLocked 'alert-acks' {
        $cur = @(); if (Test-Path $ap) { $cur = @((Read-BwJson $ap).ids) }
        $all = @($cur + $Ids | Where-Object { $_ } | Select-Object -Unique | Select-Object -Last 20000)
        Write-BwJson ([ordered]@{ ids = $all }) $ap
        @{ acked = $all.Count }
    }
}

function Invoke-BwSentinelPass {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $ctx = Get-BwContext
    $cfg = Get-BwSentinelConfig
    $state = Get-BwSentinelState
    $since = [datetime]::Parse($state.lastRun).AddSeconds(-5)
    $now = Get-Date
    $seen = New-Object System.Collections.Generic.HashSet[string]; foreach ($x in $state.seen) { [void]$seen.Add("$x") }
    $newSeen = New-Object System.Collections.ArrayList
    $alerts = New-Object System.Collections.ArrayList
    # Forwarded events keep the member's own record numbers, so their key also names the machine.
    $isNew = { param($e) $k = if ("$($e.ContainerLog)" -eq 'ForwardedEvents') { "fwd|$($e.MachineName)|$($e.LogName)|$($e.RecordId)" } else { "$($e.LogName)|$($e.RecordId)" }; [void]$newSeen.Add($k); -not $seen.Contains($k) }
    # Each log query resumes after the last record it processed (bookmark), oldest first, in bounded batches, so a burst of
    # events (e.g. a password-spray flood) delays alerts instead of silently dropping the older ones. Collection errors,
    # backlogs and record-number resets (cleared log) are reported instead of looking like "no events".
    $bookmarks = if ($state.bookmarks) { $state.bookmarks } else { @{} }
    $collect = New-Object System.Collections.ArrayList
    # A log with over 2000 new events is CATCHING UP, not unreadable: the rest are read on the next passes (normal right after
    # Sysmon is installed). It only becomes a collection problem when it stays behind for 5 passes in a row, which looks like
    # the log is being flooded to hide activity.
    $backlogPrev = if ($state.backlog) { $state.backlog } else { @{} }
    $backlog = @{}
    $behind = New-Object System.Collections.ArrayList
    $get = {
        param([string]$Log, [int[]]$Ids)
        $key = "$Log|$($Ids -join ',')"
        $last = [int64]0; [void][int64]::TryParse("$($bookmarks[$key])", [ref]$last)
        $idx = (@($Ids) | ForEach-Object { "EventID=$_" }) -join ' or '
        if ($last -gt 0) {
            $newest = try { (Get-WinEvent -LogName $Log -MaxEvents 1 -ErrorAction Stop).RecordId } catch { $null }
            if ($null -ne $newest -and $newest -lt $last) { [void]$collect.Add("${Log}: record numbers restarted (log cleared or recreated); reading it from the start"); $last = 0 }
        }
        $xp = if ($last -gt 0) { "*[System[($idx) and (EventRecordID > $last)]]" } else { "*[System[($idx) and TimeCreated[timediff(@SystemTime) <= $([int64]((Get-Date) - $since).TotalMilliseconds)]]]" }
        $ev = @()
        try { $ev = @(Get-WinEvent -LogName $Log -FilterXPath $xp -Oldest -MaxEvents 2000 -ErrorAction Stop) }
        catch { if ("$($_.FullyQualifiedErrorId)" -notmatch 'NoMatchingEventsFound|NoMatchingLogsFound') { [void]$collect.Add("${Log}: could not read events: $($_.Exception.Message)") } }
        if ($ev.Count) { $bookmarks[$key] = "$($ev[-1].RecordId)" }
        if ($ev.Count -ge 2000) {
            $n = 1 + [int]("$($backlogPrev[$key])" -as [int]); $backlog[$key] = "$n"
            if ($n -ge 5) { [void]$collect.Add("${Log}: still over 2000 new events behind after $n passes in a row; the log may be flooded to hide activity") }
            else { [void]$behind.Add("${Log}: catching up on a backlog (pass $n)") }
        }
        $ev
    }
    # ---- Events forwarded by member servers (LOG-MEMBER-FORWARDING, docs/member-monitoring.md). They keep the member's own
    # record numbers, so instead of an EventRecordID bookmark this log resumes from an EventLogReader bookmark on its own
    # position, in the same bounded batches. Each event is then handled by the rule block of its original channel below.
    $fwdBy = @{}
    try {
        $bmType = [System.Diagnostics.Eventing.Reader.EventBookmark]; $nf = [Reflection.BindingFlags]'NonPublic,Instance'
        $bmTextOf = { param($r) $bmType.GetProperty('BookmarkText', $nf).GetValue($r.Bookmark) }
        $posOf = { param($t) $x = [regex]::Match("$t", "RecordId='(\d+)'"); if ($x.Success) { [int64]$x.Groups[1].Value } else { $null } }
        $bmText = "$($bookmarks['ForwardedEvents'])"
        $newest = try { Get-WinEvent -LogName ForwardedEvents -MaxEvents 1 -ErrorAction Stop } catch { $null }
        if ($bmText -and $newest -and (& $posOf (& $bmTextOf $newest)) -lt (& $posOf $bmText)) { [void]$collect.Add('ForwardedEvents: record numbers restarted (log cleared or recreated); reading it from the start'); $bmText = '' }
        if ($newest -or $bmText) {
            $xp = if ($bmText) { '*' } else { "*[System[TimeCreated[timediff(@SystemTime) <= $([int64]((Get-Date) - $since).TotalMilliseconds)]]]" }
            $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery('ForwardedEvents', [System.Diagnostics.Eventing.Reader.PathType]::LogName, $xp)
            $rdr = if ($bmText) { New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q, $bmType.GetConstructor($nf, $null, [type[]]@([string]), $null).Invoke(@($bmText))) } else { New-Object System.Diagnostics.Eventing.Reader.EventLogReader($q) }
            $n = 0; $lastRec = $null
            try {
                while ($n -lt 2000 -and ($r = $rdr.ReadEvent())) {
                    $n++; $lastRec = $r
                    # Forwarder bookmark records have no channel; a DC's own events (should one forward here) are read locally.
                    if (!$r.LogName -or ("$($r.MachineName)" -split '\.')[0] -ieq $env:COMPUTERNAME) { continue }
                    if (!$fwdBy.ContainsKey($r.LogName)) { $fwdBy[$r.LogName] = New-Object System.Collections.ArrayList }
                    [void]$fwdBy[$r.LogName].Add($r)
                }
            } finally { $rdr.Dispose() }
            if ($lastRec) { $bookmarks['ForwardedEvents'] = & $bmTextOf $lastRec }
            if ($n -ge 2000) {
                $c = 1 + [int]("$($backlogPrev['ForwardedEvents'])" -as [int]); $backlog['ForwardedEvents'] = "$c"
                if ($c -ge 5) { [void]$collect.Add("ForwardedEvents: still over 2000 new events behind after $c passes in a row; a member may be flooding its logs to hide activity") }
                else { [void]$behind.Add("ForwardedEvents: catching up on a backlog (pass $c)") }
            }
        }
    } catch { [void]$collect.Add("ForwardedEvents: could not read member events: $($_.Exception.Message)"); $bookmarks.Remove('ForwardedEvents') }
    # Newest event per member and channel, for the per-machine view (which logs come from which machine, and when).
    $memberLogs = if ($state.memberLogs) { $state.memberLogs } else { @{} }
    foreach ($ch in @($fwdBy.Keys)) {
        foreach ($g in @($fwdBy[$ch] | Group-Object { ("$($_.MachineName)" -split '\.')[0].ToUpper() })) {
            $t = ($g.Group | ForEach-Object TimeCreated | Measure-Object -Maximum).Maximum
            $k = "$($g.Name)|$ch"; $old = $null
            if ($memberLogs[$k]) { try { $old = [datetime]::Parse($memberLogs[$k]) } catch {} }
            if (!$old -or $t -gt $old) { $memberLogs[$k] = $t.ToString('o') }
        }
    }
    $fwdOf = { param([string]$Log, [int[]]$Ids) if ($fwdBy.ContainsKey($Log)) { @($fwdBy[$Log] | Where-Object { $Ids -contains $_.Id }) } }
    # Sets $script:BwEvHost (the member's short name) for a forwarded event, $null for this DC's own; returns $true for a member.
    $hostOf = { param($e) $script:BwEvHost = if ("$($e.ContainerLog)" -eq 'ForwardedEvents') { ("$($e.MachineName)" -split '\.')[0].ToUpper() } else { $null }; [bool]$script:BwEvHost }
    $script:BwEvHost = $null
    # Accounts the scorer uses on member servers (e.g. ccdc-rdp-score for RDP on SQL): their logons are not new-source alerts.
    $memberScorers = @(@($ctx.Profile.scoringAccounts) + @($ctx.Profile.members.scoringAccounts) | Where-Object { $_ })

    $privNames = @($script:PrivGroups)
    $dedupe = New-Object System.Collections.Generic.HashSet[string]
    $rehunt = $false
    $dirChanges = @{}
    $fwOff = New-Object System.Collections.ArrayList
    $scorers = @($ctx.Profile.scoringAccounts)

    $script:BwOurWindows = @(Get-BwActivityWindows)
    # For the expected-activity filter: who the scorer logs in as, and which ports a DC normally listens on.
    $script:BwAlertScorers = @(@($ctx.Profile.scoringAccounts) + @($ctx.ScorerCandidates) | Where-Object { $_ } | ForEach-Object { "$_".ToLower() })
    $script:BwAlertPorts = @(@($ctx.Profile.expectedTcpPorts) + 53, 88, 135, 139, 389, 445, 464, 593, 636, 3268, 3269, 5985, 5986, 9389, 47001 | Where-Object { $_ } | ForEach-Object { [int]$_ })
    # ---- Learn scoring accounts from WinRM logins (the scorer picks a random account from its list each round)
    if ($ctx.IsDC) { try { Update-BwObservedScorers $ctx | Out-Null } catch {} }

    # ---- Security log
    $sysSeen = New-Object System.Collections.Generic.HashSet[string]
    $privMembers = @($state.priv | ForEach-Object { (($_ -split '\|', 2)[1] -split ',')[0] -replace '^CN=' } | Select-Object -Unique)
    $dcAccount = "$env:COMPUTERNAME`$"
    $svcCrit = "(?i)psexesvc|%COMSPEC%|cmd(\.exe)?\s+/Q\s+/c|\\ADMIN\$\\|$($script:SuspiciousCmd)"
    # Member events: only what makes sense there (no DCSync, Kerberos, directory, registry-SACL, DC account or clock events).
    foreach ($e in @(& $get 'Security' @(4720, 4728, 4732, 4756, 4698, 4702, 4697, 1102, 4719, 4688, 4662, 4769, 4768, 4625, 4771, 4624, 5136, 4724, 4657, 4742, 4726, 4616)) + @(& $fwdOf 'Security' @(4720, 4732, 4698, 4702, 4697, 1102, 4719, 4688, 4624, 4724, 4726))) {
        if (!(& $isNew $e)) { continue }
        $remote = & $hostOf $e
        $d = Get-BwEventData $e; $t = $e.TimeCreated.ToString('o')
        $who = "$($d.SubjectDomainName)\$($d.SubjectUserName)"
        switch ($e.Id) {
            4720 { Add-BwAlert $alerts 'ACCOUNT-CREATED' 'high' "User account created: $($d.TargetUserName)" 'T1136.002' @{ account = $d.TargetUserName; by = $who } $t }
            { $_ -in 4728, 4732, 4756 } { if ($privNames -contains $d.TargetUserName) { if ("$($d.MemberName)" -in '', '-') { $d.MemberName = "local account $($d.MemberSid)" }; Add-BwAlert $alerts 'PRIV-GROUP-ADD' 'critical' "Added to privileged group $($d.TargetUserName): $($d.MemberName)" 'T1098' @{ group = $d.TargetUserName; member = $d.MemberName; memberSid = $d.MemberSid; by = $who } $t } }
            4657 {
                # Registry SACLs from REG-AUDIT. Group Policy (svchost) and servicing rewrite policy keys routinely.
                if ("$($d.ProcessName)" -match '(?i)\\(svchost|services|TrustedInstaller|TiWorker|MsMpEng|MpDefenderCoreService|gpupdate|Sysmon64|Sysmon)\.exe$') { break }
                $key = ("$($d.ObjectName)" -replace '^\\REGISTRY\\MACHINE', 'HKLM') + $(if ($d.ObjectValueName -and $d.ObjectValueName -ne '-') { "\$($d.ObjectValueName)" })
                if ($sysSeen.Add("reg|$key")) {
                    $op = switch ("$($d.OperationType)") { '%%1904' { 'created' } '%%1905' { 'modified' } '%%1906' { 'deleted' } default { 'changed' } }
                    Add-BwAlert $alerts 'REGISTRY-PERSISTENCE' 'high' "Registry $op by ${who}: $key" 'T1112' @{ key = $key; old = $d.OldValue; new = $d.NewValue; process = $d.ProcessName; user = $who } $t
                    $rehunt = $true
                }
            }
            4742 {
                # Computer account changed. ZeroLogon resets the DC's own machine password from an anonymous session.
                if ($d.TargetUserName -eq $dcAccount -and "$($d.PasswordLastSet)" -notin '', '-') {
                    $mark = Read-BwJson (Get-BwPath 'dc-reset.json')
                    $ours = $mark -and [math]::Abs(($e.TimeCreated - [datetime]::Parse($mark.time)).TotalMinutes) -lt 3
                    if ($ours) { }
                    elseif ($d.SubjectUserSid -eq 'S-1-5-7' -or $d.SubjectUserName -match '(?i)ANONYMOUS') { Add-BwAlert $alerts 'ZEROLOGON-EXPLOIT' 'critical' 'DC machine account password reset anonymously (ZeroLogon)' 'T1210' @{ account = $dcAccount; by = $who; passwordLastSet = $d.PasswordLastSet } $t 'Run "Evict red team" (resets the DC machine password and krbtgt) and check DCSync alerts.' }
                    elseif ($d.SubjectUserName -notmatch '\$$') { Add-BwAlert $alerts 'DC-ACCOUNT-CHANGED' 'high' "DC machine account password changed by $who" 'T1098' @{ account = $dcAccount; by = $who } $t }
                }
            }
            4726 {
                $n = "$($d.TargetUserName)"
                # A member's 4726 is a LOCAL account: no AD Recycle Bin restore.
                $important = !$remote -and (@($ctx.Profile.scoringAccounts) + @($ctx.Profile.protectedAccounts)) -contains $n
                $resp = ''
                if ($important -and $cfg.restoreAccounts) {
                    if (Get-ADUser -Filter "sAMAccountName -eq '$n'" -ErrorAction SilentlyContinue) { $resp = 'The account exists again (already restored).' }
                    else { try {
                        $obj = Get-ADObject -Filter "isDeleted -eq `$true -and sAMAccountName -eq '$n'" -IncludeDeletedObjects -Properties whenChanged -ErrorAction Stop | Sort-Object whenChanged | Select-Object -Last 1
                        if ($obj) {
                            Restore-ADObject -Identity $obj.ObjectGUID -ErrorAction Stop
                            $resp = 'Restored from the AD Recycle Bin (same SID, groups and password).'
                            Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'auto'; checkId = 'SCORE-ACCOUNTS'; title = "Sentinel restored deleted account $n"; time = (Get-Date).ToString('o'); user = 'Sentinel'; outcome = 'auto-response' })
                        } else { $resp = 'Not in the Recycle Bin (is it enabled? see ID-RECYCLE-BIN).' }
                    } catch { $resp = "Restore failed: $($_.Exception.Message)" } }
                }
                Add-BwAlert $alerts 'ACCOUNT-DELETED' $(if ($important) { 'critical' } else { 'high' }) "User account deleted: $n" 'T1531' @{ account = $n; by = $who } $t $resp
            }
            4616 {
                # System time changed. A skewed DC clock breaks Kerberos for every domain member.
                if ("$($d.ProcessName)" -match '(?i)\\(vmtoolsd|svchost)\.exe$') { break }
                $toUtc = { param($x) [datetime]::Parse(("$x" -replace '(\.\d{7})\d+', '$1'), $null, [Globalization.DateTimeStyles]::AdjustToUniversal) }
                try { $prev = & $toUtc $d.PreviousTime; $new = & $toUtc $d.NewTime } catch { break }
                $delta = ($new - $prev).TotalSeconds
                if ([math]::Abs($delta) -lt 120) { break }
                if ($state.timeFix -and [math]::Abs([double]$state.timeFix + $delta) -lt 10) { $state.timeFix = $null; break }
                $resp = ''
                if (!$cfg.timeTamper) { $resp = 'If your team did not do this, set the correct time (w32tm /resync, or Set-Date) - Kerberos breaks when the DC clock is off by more than 5 minutes.' }
                elseif ($state.fresh) { $resp = 'Not corrected automatically: Sentinel state was just reset, so this may be an old change. Check the clock (w32tm /query /status).' }
                elseif ($cfg.timeTamper) {
                    Set-Date -Adjust ([timespan]::FromSeconds(-$delta)) | Out-Null
                    $state.timeFix = "$(-$delta)"
                    $resp = "Clock set back to the right time (shifted $([int](-$delta)) s)."
                }
                Add-BwAlert $alerts 'TIME-CHANGED' 'high' "System time moved by $([int]$delta) s by $who" 'T1070.006' @{ previous = $d.PreviousTime; new = $d.NewTime; process = $d.ProcessName; by = $who } $t $resp
            }
            4724 { if ($d.SubjectUserName -notmatch '\$$') { Add-BwAlert $alerts 'PASSWORD-RESET' 'low' "Password reset: $($d.TargetUserName) by $who" 'T1098' @{ account = $d.TargetUserName; by = $who } $t } }
            { $_ -in 4698, 4702 } {
                $content = "$($d.TaskContent)"
                if ($content -match $script:SelfPattern -or "$($d.TaskName)" -like '*Bulwark*') { break }
                $bad = (Get-BwDecodedText $content) -match "$($script:SuspiciousCmd)|$($script:FwTamperPattern)"
                if (!$bad -and $e.Id -eq 4702 -and "$($d.TaskName)" -like '\Microsoft\*') { break }
                Add-BwAlert $alerts $(if ($bad) { 'TASK-MALICIOUS' } else { 'TASK-CREATED' }) $(if ($bad) { 'critical' } else { 'medium' }) "Scheduled task $(if ($e.Id -eq 4698) { 'created' } else { 'modified' }): $($d.TaskName)" 'T1053.005' @{ task = $d.TaskName; by = $who; command = ([regex]::Match($content, '(?s)<Command>(.*?)</Command>.*?(<Arguments>(.*?)</Arguments>)?').Value -replace '<[^>]+>', ' ').Trim() } $t
            }
            4697 { Add-BwAlert $alerts 'SERVICE-INSTALLED' $(if ("$($d.ServiceFileName)" -match $svcCrit) { 'critical' } elseif ("$($d.ServiceName)" -in 'Sysmon64', 'SysmonDrv', 'Sysmon') { 'low' } else { 'high' }) "Service installed: $($d.ServiceName)" 'T1543.003' @{ service = $d.ServiceName; image = $d.ServiceFileName; by = $who } $t }
            1102 { Add-BwAlert $alerts 'LOG-CLEARED' 'critical' "Security log cleared by $($d.SubjectUserName)" 'T1070.001' @{ by = "$($d.SubjectDomainName)\$($d.SubjectUserName)" } $t }
            4719 { if ($d.SubjectUserName -notmatch '\$$') { Add-BwAlert $alerts 'AUDIT-POLICY-CHANGED' 'high' "Audit policy changed by $who" 'T1562.002' @{ subcategory = $d.SubcategoryGuid; changes = $d.AuditPolicyChanges; by = $who } $t } }
            4688 {
                $cmd = "$($d.CommandLine)"; if (!$cmd) { $cmd = "$($d.NewProcessName)" }
                if ($cmd -match $script:SelfPattern -or "$($d.ParentProcessName)" -match '(?i)\\Bulwark') { break }
                $full = Get-BwDecodedText $cmd
                foreach ($r in $script:CmdRules) {
                    if ($full -match $r.re) { if ($dedupe.Add("$($r.id)|$($Matches[0])|$($e.TimeCreated.ToString('yyyyMMddHHmmss'))")) { Add-BwAlert $alerts $r.id $r.sev $r.title $r.attack @{ process = $d.NewProcessName; commandLine = $cmd; parent = $d.ParentProcessName; user = $who; match = $Matches[0] } $t }; break }
                }
            }
            4662 {
                $pwa = Read-BwJson (Get-BwPath 'pwaudit.json')
                $oursAudit = $pwa -and $e.TimeCreated -ge [datetime]::Parse($pwa.start) -and $e.TimeCreated -le [datetime]::Parse($pwa.end) -and "$($pwa.user)" -ieq $who
                if ($oursAudit -and "$($d.Properties)" -match '(?i)1131f6aa|1131f6ad|89e95b76') { if ($dedupe.Add('pwaudit')) { Add-BwAlert $alerts 'DCSYNC' 'info' "Bulwark password-quality audit read the password hashes (DSInternals) as $who" 'T1003.006' @{ by = $who } $t 'Made by Bulwark (password-quality audit)' }; break }
                if ("$($d.Properties)" -match '(?i)1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c' -and $d.SubjectUserName -notmatch '\$$') {
                    Add-BwAlert $alerts 'DCSYNC' 'critical' "Directory replication (DCSync) requested by $who" 'T1003.006' @{ by = $who; logonId = $d.SubjectLogonId } $t
                }
            }
            4769 {
                if ($d.TicketEncryptionType -eq '0x17' -and $d.ServiceName -notmatch '\$$' -and $d.ServiceName -ne 'krbtgt') {
                    Add-BwAlert $alerts 'KERBEROAST' 'high' "RC4 service ticket for $($d.ServiceName) (Kerberoasting)" 'T1558.003' @{ service = $d.ServiceName; account = $d.TargetUserName; sourceIp = ($d.IpAddress -replace '^::ffff:') } $t
                }
            }
            4768 { if ($d.PreAuthType -eq '0' -and $d.Status -eq '0x0') { Add-BwAlert $alerts 'ASREP-ROAST' 'high' "TGT issued without pre-authentication: $($d.TargetUserName)" 'T1558.004' @{ account = $d.TargetUserName; sourceIp = ($d.IpAddress -replace '^::ffff:') } $t } }
            5136 {
                $dn = "$($d.ObjectDN)"; $attr = "$($d.AttributeLDAPDisplayName)"
                if ($dn -match '(?i)CN=AdminSDHolder|CN=Policies,CN=System' -or $attr -in 'msDS-AllowedToActOnBehalfOfOtherIdentity', 'servicePrincipalName', 'userAccountControl', 'sIDHistory', 'msDS-KeyCredentialLink', 'gPCMachineExtensionNames', 'gPLink', 'nTSecurityDescriptor') {
                    if ($d.SubjectUserName -notmatch '\$$') { $key = $dn.ToLower(); if (!$dirChanges[$key]) { $dirChanges[$key] = @{ dn = $dn; attrs = @(); by = $who; time = $t; values = @() } }; $dirChanges[$key].attrs += $attr; if ($attr -in 'gPLink', 'member', 'displayName') { $dirChanges[$key].values += "$attr=$($d.AttributeValue)" } }
                }
            }
            4624 {
                $ipN = "$($d.IpAddress)" -replace '^::ffff:'
                $sc = if ($remote) { $memberScorers } else { $scorers }
                $tag = if ($remote) { "$($script:BwEvHost)|" } else { '' }
                if ($d.LogonType -eq '3' -and "$($d.AuthenticationPackageName)" -eq 'NTLM' -and $privMembers -contains $d.TargetUserName -and $ipN -and $ipN -notin '-', '127.0.0.1', '::1', $ctx.Profile.dc.internalIp -and $sc -notcontains $d.TargetUserName) {
                    $k = "${tag}ntlm:$($d.TargetUserName)"
                    if ($state.remoteIps -notcontains $k) { $state.remoteIps += $k; Add-BwAlert $alerts 'ADMIN-NTLM-LOGON' 'high' "Privileged account $($d.TargetUserName) logged on with NTLM from $ipN (pass-the-hash pattern)" 'T1550.002' @{ account = "$($d.TargetDomainName)\$($d.TargetUserName)"; sourceIp = $ipN; workstation = $d.WorkstationName; keyLength = $d.KeyLength; process = $d.LogonProcessName } $t }
                }
                if ($d.LogonType -in '3', '10' -and $d.IpAddress -and $d.IpAddress -notin '-', '127.0.0.1', '::1' -and $d.TargetUserName -notmatch '\$$' -and $sc -notcontains $d.TargetUserName) {
                    $ip = $d.IpAddress -replace '^::ffff:'
                    $key = "$tag$($d.TargetUserName)@$ip"
                    if ($state.remoteIps -notcontains $key) {
                        $state.remoteIps += $key
                        Add-BwAlert $alerts 'NEW-LOGON-SOURCE' $(if ($d.LogonType -eq '10') { 'high' } else { 'info' }) "$(if ($d.LogonType -eq '10') { 'RDP' } else { 'Network' }) logon by $($d.TargetUserName) from new source $ip" 'T1078' @{ account = "$($d.TargetDomainName)\$($d.TargetUserName)"; sourceIp = $ip; logonType = $d.LogonType; auth = $d.AuthenticationPackageName } $t
                    }
                }
            }
        }
    }
    $script:BwEvHost = $null
    # Password spray / brute force: aggregate failures in this window by source (member servers' failures included).
    $fails = @(@(& $get 'Security' @(4625, 4771)) + @(& $fwdOf 'Security' @(4625)) | Where-Object { & $isNew $_ } | ForEach-Object { $d = Get-BwEventData $_; [pscustomobject]@{ ip = ("$($d.IpAddress)" -replace '^::ffff:'); user = $d.TargetUserName; on = ("$($_.MachineName)" -split '\.')[0] } })
    # Bulwark's own weak-password audit runs from this DC (loopback); don't report it as a spray.
    $audit = Read-BwJson (Get-BwPath 'weakpw-audit.json')
    if ($audit -and ((Get-Date) - [datetime]::Parse($audit.end)).TotalMinutes -lt 15) { $own = @('-', '', '127.0.0.1', '::1') + @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object { "$($_.IPAddress)" }); $fails = @($fails | Where-Object { $own -notcontains $_.ip }) }
    foreach ($g in @($fails | Group-Object ip | Where-Object { $_.Count -ge 8 })) {
        $users = @($g.Group | ForEach-Object user | Select-Object -Unique)
        Add-BwAlert $alerts $(if ($users.Count -ge 4) { 'PASSWORD-SPRAY' } else { 'BRUTE-FORCE' }) 'high' "$($g.Count) failed logons from $($g.Name) against $($users.Count) account(s)" 'T1110' @{ sourceIp = $g.Name; accounts = ($users -join ', '); count = $g.Count; targets = (@($g.Group | ForEach-Object on | Select-Object -Unique) -join ', ') }
    }
    # Attackers rotate addresses, so a spray split across many sources stays under the per-address threshold: count all
    # failures in the window together too.
    $srcs = @($fails | Group-Object ip)
    $allUsers = @($fails | ForEach-Object user | Select-Object -Unique)
    if ($fails.Count -ge 15 -and $allUsers.Count -ge 6 -and $srcs.Count -ge 2 -and !@($srcs | Where-Object { $_.Count -ge 8 }).Count) {
        Add-BwAlert $alerts 'PASSWORD-SPRAY' 'high' "$($fails.Count) failed logons against $($allUsers.Count) account(s) from $($srcs.Count) rotating addresses" 'T1110.003' @{ sourceIp = '(several)'; sources = (@($srcs | ForEach-Object Name) -join ', '); accounts = (@($allUsers | Select-Object -First 20) -join ', '); count = $fails.Count }
    }

    # ---- System, Defender, PowerShell, firewall and DNS logs
    foreach ($e in @(& $get 'System' @(7045, 104, 7040, 7036, 5827, 5828, 5829, 5830, 5831)) + @(& $fwdOf 'System' @(7045, 104, 7040, 7036))) {
        if (!(& $isNew $e)) { continue }
        $null = & $hostOf $e
        $d = Get-BwEventData $e; $t = $e.TimeCreated.ToString('o')
        if ($e.Id -eq 7045) { Add-BwAlert $alerts 'SERVICE-INSTALLED' $(if ("$($d.ImagePath)" -match $svcCrit) { 'critical' } elseif ("$($d.ServiceName)" -in 'Sysmon64', 'SysmonDrv', 'Sysmon') { 'low' } else { 'high' }) "Service installed: $($d.ServiceName)" 'T1543.003' @{ service = $d.ServiceName; image = $d.ImagePath; account = $d.AccountName } $t }
        elseif ($e.Id -in 5827, 5828, 5829, 5830, 5831) {
            $msg = (("$($e.Message)" -split "`r?`n" | Where-Object { $_.Trim() }) | Select-Object -First 6) -join ' | '
            $blocked = $e.Id -in 5827, 5828
            Add-BwAlert $alerts $(if ($blocked) { 'ZEROLOGON-ATTEMPT' } else { 'ZEROLOGON-ALLOWED' }) 'critical' $(if ($blocked) { 'Vulnerable Netlogon connection denied (ZeroLogon attempt blocked)' } else { 'Vulnerable Netlogon connection ALLOWED (ZeroLogon exposure)' }) 'T1210' @{ eventId = $e.Id; detail = $msg } $t $(if ($blocked) { '' } else { 'Fix PROTO-ZEROLOGON now (remove the vulnerable-channel allow list).' })
        }
        elseif ($e.Id -eq 104) { Add-BwAlert $alerts 'LOG-CLEARED' 'critical' "Event log cleared: $($d.Channel)" 'T1070.001' @{ log = $d.Channel; by = "$($d.SubjectDomainName)\$($d.SubjectUserName)" } $t }
        elseif ("$($d.param1)" -match '(?i)Windows Defender Firewall|Base Filtering Engine|Microsoft Defender Antivirus Service' -and "$($d.param2)$($d.param3)" -match '(?i)stopped|disabled') { Add-BwAlert $alerts 'DEF-SERVICE-STOPPED' 'critical' "$($d.param1) $($d.param2) $($d.param3)".Trim() 'T1562' @{ service = $d.param1 } $t }
    }
    $script:BwEvHost = $null
    foreach ($e in @(& $get 'Microsoft-Windows-Windows Defender/Operational' @(1116, 1117, 5001, 5007, 5013, 1121, 1122)) + @(& $fwdOf 'Microsoft-Windows-Windows Defender/Operational' @(1116, 1117, 5001, 5007, 5013, 1121, 1122))) {
        if (!(& $isNew $e)) { continue }
        $null = & $hostOf $e
        $d = Get-BwEventData $e; $t = $e.TimeCreated.ToString('o')
        switch ($e.Id) {
            1116 { Add-BwAlert $alerts 'MALWARE-DETECTED' 'critical' "Defender detected $($d.'Threat Name')" 'T1204' @{ threat = $d.'Threat Name'; path = $d.Path; process = $d.'Process Name'; user = $d.'Detection User' } $t }
            1117 { Add-BwAlert $alerts 'MALWARE-ACTION' 'high' "Defender acted on $($d.'Threat Name'): $($d.'Action Name')" 'T1204' @{ threat = $d.'Threat Name'; path = $d.Path; action = $d.'Action Name' } $t }
            5001 { Add-BwAlert $alerts 'DEF-RTP-OFF' 'critical' 'Defender real-time protection was disabled' 'T1562.001' @{} $t }
            5007 { if ("$($d.'New Value')" -match '(?i)\\Exclusions\\|Disable(?!LocalAdminMerge)\w*\s*=\s*0x1\b') { Add-BwAlert $alerts 'DEF-CONFIG-TAMPER' 'high' 'Defender configuration weakened' 'T1562.001' @{ old = $d.'Old Value'; new = $d.'New Value' } $t } }
            1121 { Add-BwAlert $alerts 'ASR-BLOCK' 'high' "ASR blocked: $($d.Path)" 'T1562' @{ rule = $d.ID; path = $d.Path; process = $d.'Process Name'; user = $d.User } $t }
            1122 { Add-BwAlert $alerts 'ASR-AUDIT' 'medium' "ASR audit hit: $($d.Path)" 'T1562' @{ rule = $d.ID; path = $d.Path; process = $d.'Process Name'; user = $d.User } $t }
            5013 { Add-BwAlert $alerts 'DEF-TAMPER-BLOCKED' 'medium' 'Tamper protection blocked a Defender change' 'T1562.001' @{ value = $d.Value } $t }
        }
    }
    $script:BwEvHost = $null
    # ---- Sysmon (only if installed)
    $benignSrc = '(?i)\\(MsMpEng|wininit|csrss|svchost|lsm|services|wmiprvse|vmtoolsd|vm3dservice|MpDefenderCoreService|NisSrv|smss|Sysmon64|Sysmon)\.exe$'
    foreach ($e in @(& $get 'Microsoft-Windows-Sysmon/Operational' @(1, 3, 4, 6, 8, 10, 11, 12, 13, 16, 17, 18, 19, 20, 21, 25)) + @(& $fwdOf 'Microsoft-Windows-Sysmon/Operational' @(1, 3, 4, 6, 8, 10, 11, 12, 13, 16, 17, 18, 19, 20, 21, 25))) {
        if (!(& $isNew $e)) { continue }
        $null = & $hostOf $e; $hp = "$($script:BwEvHost)|"   # per-pass de-duplication is per machine
        $d = Get-BwEventData $e; $t = $e.TimeCreated.ToString('o')
        $img = "$($d.Image)$($d.SourceImage)"
        if ("$($d.CommandLine)" -match $script:SelfPattern) { continue }
        switch ($e.Id) {
            1 {
                $full = Get-BwDecodedText "$($d.CommandLine)"
                foreach ($r in $script:CmdRules) { if ($full -match $r.re) { if ($dedupe.Add("$($r.id)|$($Matches[0])|$($e.TimeCreated.ToString('yyyyMMddHHmmss'))")) { Add-BwAlert $alerts $r.id $r.sev $r.title $r.attack @{ process = $d.Image; commandLine = $d.CommandLine; parent = $d.ParentImage; user = $d.User; hashes = $d.Hashes; source = 'Sysmon 1' } $t }; break } }
            }
            3 {
                if ($script:LolbinPattern -and $d.Image -match $script:LolbinPattern -and $d.Initiated -eq 'true' -and $d.DestinationIp -notmatch '^(127\.|::1$|0:0:0:0:0:0:0:1|fe80:|169\.254\.)' -and $d.DestinationIp -ne $ctx.Profile.dc.internalIp -and $d.DestinationPort -notin '53', '88', '135', '389', '445', '464', '636', '3268', '3269', '5985', '9389') {
                    if ($sysSeen.Add("$hp3|$($d.Image)|$($d.DestinationIp)|$($d.DestinationPort)")) { Add-BwAlert $alerts 'C2-LOLBIN-NETWORK' 'high' "$(Split-Path $d.Image -Leaf) connected out to $($d.DestinationIp):$($d.DestinationPort)" 'T1071' @{ process = $d.Image; destination = "$($d.DestinationIp):$($d.DestinationPort)"; hostname = $d.DestinationHostname; user = $d.User; source = 'Sysmon 3' } $t }
                }
            }
            4 { if ("$($d.State)" -match '(?i)stopped') { Add-BwAlert $alerts 'SYSMON-STOPPED' 'critical' 'Sysmon service was stopped' 'T1562.006' @{ state = $d.State } $t } }
            16 { Add-BwAlert $alerts 'SYSMON-CONFIG' 'high' 'Sysmon configuration changed' 'T1562.006' @{ configuration = $d.Configuration; hash = $d.ConfigurationFileHash } $t }
            6 { if ($d.Signed -ne 'true' -or $d.SignatureStatus -ne 'Valid') { Add-BwAlert $alerts 'DRIVER-UNSIGNED' 'high' "Unsigned or invalid driver loaded: $($d.ImageLoaded)" 'T1068' @{ driver = $d.ImageLoaded; signature = "$($d.Signature) / $($d.SignatureStatus)"; hashes = $d.Hashes } $t } }
            8 { if ("$($d.SourceImage)" -notmatch $benignSrc) { Add-BwAlert $alerts 'INJECTION' $(if ($d.TargetImage -match '(?i)lsass\.exe$') { 'critical' } else { 'high' }) "Remote thread from $(Split-Path $d.SourceImage -Leaf) into $(Split-Path $d.TargetImage -Leaf)" 'T1055' @{ source = $d.SourceImage; target = $d.TargetImage; startFunction = $d.StartFunction; user = $d.SourceUser } $t } }
            10 {
                if ($d.TargetImage -match '(?i)\\lsass\.exe$' -and $d.SourceImage -notmatch $benignSrc -and $d.GrantedAccess -in '0x1010', '0x1410', '0x1438', '0x143a', '0x1fffff', '0x1f3fff', '0x40', '0x1418') {
                    if ($sysSeen.Add("$hp10|$($d.SourceImage)")) { Add-BwAlert $alerts 'CRED-LSASS-ACCESS' 'critical' "$(Split-Path $d.SourceImage -Leaf) opened LSASS memory (access $($d.GrantedAccess))" 'T1003.001' @{ source = $d.SourceImage; access = $d.GrantedAccess; user = $d.SourceUser; callTrace = "$($d.CallTrace)".Substring(0, [Math]::Min(200, "$($d.CallTrace)".Length)) } $t }
                }
            }
            11 { if ($d.TargetFilename -match '(?i)\\Start Menu\\Programs\\Startup\\|\\Windows\\System32\\Tasks\\|\\Windows\\Tasks\\|\\Windows\\SYSVOL\\.*\\Scripts\\' -and $d.Image -notmatch '(?i)\\svchost\.exe$|\\TiWorker\.exe$|\\dfsrs\.exe$') { Add-BwAlert $alerts 'PERSIST-FILE' 'medium' "File dropped in a persistence folder: $($d.TargetFilename)" 'T1547.001' @{ file = $d.TargetFilename; process = $d.Image; user = $d.User } $t } }
            { $_ -in 12, 13 } {
                if ($d.TargetObject -match '(?i)\\CurrentVersion\\Run(Once)?\\|Image File Execution Options\\.+\\Debugger$|SilentProcessExit\\|\\Winlogon\\(Userinit|Shell)$|\\Control\\Lsa\\(Security|Authentication|Notification) Packages$|\\WindowsFirewall\\.+\\EnableFirewall$|\\Services\\(MpsSvc|BFE|WinDefend|Sysmon64|SysmonDrv)\\Start$|\\Windows Defender\\.*(Disable|Exclusions)' -and $d.Image -notmatch '(?i)\\(svchost|services|msiexec|TrustedInstaller|TiWorker|MsMpEng)\.exe$' -and !("$($d.EventType)" -eq 'DeleteValue' -and $d.Image -match '(?i)powershell\.exe$')) {
                    if ($sysSeen.Add("$hpreg|$($d.TargetObject)")) { Add-BwAlert $alerts 'REGISTRY-PERSISTENCE' 'high' "Sensitive registry change: $($d.TargetObject)" 'T1547' @{ key = $d.TargetObject; value = $d.Details; process = $d.Image; user = $d.User; type = $d.EventType } $t }
                }
            }
            { $_ -in 17, 18 } { if ($script:PipePattern -and "$($d.PipeName)" -match $script:PipePattern -and "$($d.Image)" -notmatch '(?i)^C:\\Windows\\System32\\(services|lsass|svchost|spoolsv|wininit)\.exe$') { if ($sysSeen.Add("$hppipe|$($d.PipeName)")) { Add-BwAlert $alerts 'C2-NAMED-PIPE' 'critical' "Implant-style named pipe: $($d.PipeName)" 'T1071' @{ pipe = $d.PipeName; process = $d.Image; user = $d.User } $t } } }
            { $_ -in 19, 20, 21 } { if ("$($d.Operation)" -match '(?i)created' -and "$($d.Name)$($d.Consumer)" -notmatch '(?i)SCM Event Log|BVTFilter|TSLogonEvents|TSLogonFilter') { Add-BwAlert $alerts 'WMI-PERSISTENCE' 'critical' "WMI subscription created: $($d.Name)$($d.Consumer)" 'T1546.003' @{ name = $d.Name; consumer = $d.Consumer; filter = $d.Filter; destination = $d.Destination; query = $d.Query; user = $d.User } $t } }
            25 { Add-BwAlert $alerts 'PROCESS-TAMPERING' 'high' "Process tampering ($($d.Type)) in $($d.Image)" 'T1055.012' @{ process = $d.Image; type = $d.Type; user = $d.User } $t }
        }
    }
    $script:BwEvHost = $null
    foreach ($e in @(& $get 'Microsoft-Windows-PowerShell/Operational' @(4104)) + @(& $fwdOf 'Microsoft-Windows-PowerShell/Operational' @(4104))) {
        if (!(& $isNew $e)) { continue }
        $null = & $hostOf $e
        $d = Get-BwEventData $e
        $text = "$($d.ScriptBlockText)"
        if (!$text -or $text -match $script:SelfPattern -or "$($d.Path)" -match '(?i)\\Bulwark\\') { continue }
        foreach ($r in $script:ScriptBlockRules) {
            if ($text -match $r.re) { Add-BwAlert $alerts $r.id $r.sev $r.title $r.attack @{ match = $Matches[0]; path = $d.Path; snippet = $text.Substring(0, [Math]::Min(400, $text.Length)) } $e.TimeCreated.ToString('o'); break }
        }
    }
    $script:BwEvHost = $null
    foreach ($e in @(& $get 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' @(2003, 2082, 2004, 2097, 2005, 2099, 2006, 2052, 2033, 2059)) + @(& $fwdOf 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' @(2003, 2082, 2004, 2097))) {
        if (!(& $isNew $e)) { continue }
        $remote = & $hostOf $e
        $d = Get-BwEventData $e; $t = $e.TimeCreated.ToString('o'); $msg = "$($e.Message)"
        $by = "$($d.ModifyingApplication)"
        if ($remote) {
            # A member's firewall: alert only (Bulwark does not change members, and this DC's own state says nothing about it).
            if ($e.Id -in 2003, 2082) { if ("$($d.SettingValueString)$msg" -match '(?i)\bNo\b|Off|Disable') { Add-BwAlert $alerts 'FIREWALL-DISABLED' 'critical' 'Someone turned the firewall off' 'T1562.004' @{ detail = (("$msg" -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | '); application = $by; user = $(Resolve-BwSid "$($d.ModifyingUser)") } $t 'On that machine: Set-NetFirewallProfile -All -Enabled True, then find what turned it off.' } }
            elseif ("$($d.RuleName)" -notlike 'Bulwark*' -and "$($d.Direction)" -in '1', 'In', '' -and "$($d.Action)" -in '3', 'Allow', '') { Add-BwAlert $alerts 'FIREWALL-RULE-ADDED' 'high' "Inbound allow rule added: $($d.RuleName)" 'T1562.004' @{ rule = $d.RuleName; ports = $d.LocalPorts; remote = $d.RemoteAddresses; application = $by; user = $d.ModifyingUser } $t }
            continue
        }
        if ($e.Id -in 2003, 2082) {
            if ("$($d.SettingValueString)$msg" -match '(?i)\bNo\b|Off|Disable') { [void]$fwOff.Add(@{ time = $t; msg = ("$msg" -split "
?
" | Where-Object { $_.Trim() } | Select-Object -First 4) -join ' | '; app = $by; user = $d.ModifyingUser }) }
        } elseif ($e.Id -in 2004, 2097, 2005, 2099) {
            if ("$($d.RuleName)" -like 'Bulwark*' -or "$($d.RuleId)" -like 'Bulwark-*') { continue }
            $ra = @("$($d.RemoteAddresses)" -split ',' | Where-Object { $_ -and $_ -ne '*' })
            if ($e.Id -in 2005, 2099 -and $ra.Count -and !@($ra | Where-Object { $a = ($_ -split '[/-]')[0]; !(Test-BwIpInternal $a (Get-BwInternalNets $ctx)) }).Count) { continue }   # narrowed to the team network (FW-SCOPE-DC-PORTS)
            if ("$($d.Direction)" -in '1', 'In', '' -and "$($d.Action)" -in '3', 'Allow', '') { Add-BwAlert $alerts 'FIREWALL-RULE-ADDED' 'high' "Inbound allow rule $(if ($e.Id -in 2005, 2099) { 'modified' } else { 'added' }): $($d.RuleName)" 'T1562.004' @{ rule = $d.RuleName; ports = $d.LocalPorts; remote = $d.RemoteAddresses; application = $by; user = $d.ModifyingUser } $t }
        } elseif ($e.Id -in 2006, 2052, 2033, 2059) {
            if ("$($d.RuleName)" -like 'Bulwark*' -or "$($d.RuleId)" -like 'Bulwark-*') {
                if ($d.RuleId -and (Get-NetFirewallRule -Name $d.RuleId -ErrorAction SilentlyContinue)) { continue }   # re-created (Bulwark refreshes its own rules)
                Add-BwAlert $alerts 'FIREWALL-RULE-DELETED' 'critical' "Bulwark firewall rule deleted: $($d.RuleName)" 'T1562.004' @{ rule = $d.RuleName; application = $by; user = $d.ModifyingUser } $t }
            elseif ($e.Id -in 2006, 2052) { Add-BwAlert $alerts 'FIREWALL-RULE-DELETED' 'medium' "Firewall rule deleted: $($d.RuleName)" 'T1562.004' @{ rule = $d.RuleName; application = $by } $t }
        }
    }
    $script:BwEvHost = $null
    foreach ($e in & $get 'Microsoft-Windows-DNSServer/Audit' @(515, 516, 519, 520)) {
        if (!(& $isNew $e)) { continue }
        $d = Get-BwEventData $e
        $scored = @($ctx.Profile.scored | ForEach-Object { $_.records } | Where-Object { $_ } | ForEach-Object { $_.name.Split('.')[0] })
        $isScored = $scored -contains "$($d.NAME)".Split('.')[0]
        if ($isScored -or $e.Id -in 515, 516) { Add-BwAlert $alerts 'DNS-RECORD-CHANGE' $(if ($isScored) { 'critical' } else { 'low' }) "DNS record $(if ($e.Id -in 515, 519) { 'created' } else { 'deleted' }): $($d.NAME) in $($d.Zone)" 'T1565.002' @{ name = $d.NAME; zone = $d.Zone; data = $d.RDATA; type = $d.TYPE } $e.TimeCreated.ToString('o') }
    }

    foreach ($c in $dirChanges.Values) {
        $gname = $null
        if ($c.dn -match '(?i)CN=(\{[0-9a-f-]{36}\}),CN=Policies') { try { $gname = (Get-GPO -Guid $Matches[1].Trim('{}') -ErrorAction Stop).DisplayName } catch { $gname = $Matches[1] } }
        if ($gname -like 'Bulwark - *') { continue }
        $title = if ($gname) { "Group Policy object created/modified: $gname" } elseif ($c.attrs -contains 'gPLink') { "GPO link changed on $($c.dn)" } else { "Sensitive directory change on $($c.dn)" }
        Add-BwAlert $alerts 'DIRECTORY-CHANGE' $(if ($c.dn -match '(?i)AdminSDHolder' -or $c.attrs -contains 'msDS-AllowedToActOnBehalfOfOtherIdentity' -or $c.attrs -contains 'sIDHistory') { 'critical' } else { 'high' }) $title 'T1484.001' @{ object = $c.dn; attributes = (($c.attrs | Select-Object -Unique) -join ', '); values = $($v = (@($c.values | Select-Object -Unique) | Select-Object -Last 1) -join ' ; '; if ($v.Length -gt 300) { $v.Substring(0, 300) + '...' } else { $v }); by = $c.by } $c.time
    }
    if ($fwOff.Count) {
        $still = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' }).Count
        Add-BwAlert $alerts 'FIREWALL-DISABLED' 'critical' "Someone turned the firewall off ($($fwOff.Count) profile change(s))" 'T1562.004' @{ detail = $fwOff[0].msg; application = $fwOff[0].app; user = $(Resolve-BwSid "$($fwOff[0].user)"); effective = $(if ($still -eq 3) { 'Still ON: enforced by Group Policy' } else { 'Firewall effectively OFF' }) } $fwOff[0].time
    }

    # ---- State watchdogs with auto-response (scoring-safe)
    try {
        $off = @(Get-NetFirewallProfile -PolicyStore ActiveStore | Where-Object { "$($_.Enabled)" -ne 'True' } | ForEach-Object Name)
        $svcDown = @('MpsSvc', 'BFE' | Where-Object { (Get-Service $_ -ErrorAction SilentlyContinue).Status -ne 'Running' })
        if ($off.Count -or $svcDown.Count) {
            $resp = ''
            if ($cfg.firewall) {
                foreach ($n in $svcDown) { try { Set-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$n" Start 2; Start-Service $n } catch {} }
                Install-BwScoredRules $ctx | Out-Null
                foreach ($k in 'DomainProfile', 'PrivateProfile', 'PublicProfile', 'StandardProfile') { $pk = "HKLM:\SOFTWARE\Policies\Microsoft\WindowsFirewall\$k"; if ((Get-BwReg $pk 'EnableFirewall') -eq 0) { Remove-BwReg $pk 'EnableFirewall' | Out-Null } }
                Set-NetFirewallProfile -Profile Domain, Private, Public -Enabled True
                $resp = 'Firewall re-enabled (scored-port allow rules ensured first).'
            }
            $tamper = @(Find-BwFirewallTamper | ForEach-Object { "$($_.where): $($_.name)" })
            Add-BwAlert $alerts 'FIREWALL-OFF-STATE' 'critical' "Firewall found OFF ($(@($off + $svcDown) -join ', '))" 'T1562.004' @{ profiles = ($off -join ','); services = ($svcDown -join ','); suspectedPersistence = ($tamper -join ' | ') } '' $resp
        }
    } catch {}
    try {
        $st = Get-MpComputerStatus -ErrorAction Stop; $mp = Get-MpPreference
        if (!$st.RealTimeProtectionEnabled -or $mp.DisableRealtimeMonitoring) {
            $resp = ''
            if ($cfg.defender) { Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false -DisableIOAVProtection $false -DisableScriptScanning $false; $resp = 'Real-time protection re-enabled.' }
            Add-BwAlert $alerts 'DEF-RTP-OFF-STATE' 'critical' 'Defender real-time protection found OFF' 'T1562.001' @{} '' $resp
        }
    } catch {}
    $sm = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($sm -and $sm.Status -ne 'Running') {
        $resp = ''; if ($cfg.sysmon) { try { Set-Service $sm.Name -StartupType Automatic; Start-Service SysmonDrv -ErrorAction SilentlyContinue; Start-Service $sm.Name; $resp = 'Sysmon restarted.' } catch { $resp = "restart failed: $($_.Exception.Message)" } }
        Add-BwAlert $alerts 'SYSMON-STOPPED-STATE' 'critical' "Sysmon found $($sm.Status)" 'T1562.006' @{ service = $sm.Name } '' $resp
    }
    $ifeoBase = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    foreach ($k in @(Get-ChildItem -LiteralPath $ifeoBase -ErrorAction SilentlyContinue)) {
        $dbg = $k.GetValue('Debugger')
        if ($dbg) {
            $resp = ''
            if ($cfg.ifeo) { $u = Remove-BwReg "$ifeoBase\$($k.PSChildName)" 'Debugger'; Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'auto'; checkId = 'PERSIST-IFEO'; title = "Sentinel removed IFEO debugger on $($k.PSChildName)"; time = (Get-Date).ToString('o'); user = 'Sentinel'; outcome = 'auto-response'; undo = @($u) }); $resp = 'Debugger value removed.' }
            Add-BwAlert $alerts 'IFEO-HIJACK' 'critical' "IFEO debugger on $($k.PSChildName): $dbg" 'T1546.012' @{ exe = $k.PSChildName; debugger = "$dbg" } '' $resp
        }
    }
    if ($ctx.IsDC) {
        $privNow = @(foreach ($g in $privNames) { $grp = Get-ADGroup -Filter "Name -eq '$g'" -Properties member -ErrorAction SilentlyContinue; if ($grp) { foreach ($m in @($grp.member)) { "$g|$m" } } })
        if ($state.priv.Count) {
            foreach ($pm in @($privNow | Where-Object { $state.priv -notcontains $_ })) {
                $g, $m = $pm -split '\|', 2
                $name = ($m -split ',')[0] -replace '^CN='
                $resp = ''
                if ($cfg.privilegedGroups -and @($ctx.Profile.protectedAccounts) -notcontains $name) {
                    $grp = Get-ADGroup -Filter "Name -eq '$g'"; Set-ADGroup -Identity $grp -Remove @{ member = $m }
                    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'auto'; checkId = 'ID-PRIV-GROUPS'; title = "Sentinel removed $name from $g"; time = (Get-Date).ToString('o'); user = 'Sentinel'; outcome = 'auto-response'; undo = @((Register-BwUndo ([ordered]@{ kind = 'groupmember'; group = $grp.DistinguishedName; member = $m }))) })
                    $resp = "Removed from $g."; $privNow = @($privNow | Where-Object { $_ -ne $pm })
                }
                Add-BwAlert $alerts 'PRIV-GROUP-NEW-MEMBER' 'critical' "New member of ${g}: $name" 'T1098' @{ group = $g; member = $m } '' $resp
            }
        }
        $state.priv = $privNow
        if ($cfg.scoredDns) {
            $r = Invoke-BwCheckTest (Get-BwCheckDef 'SCORE-DNS-RECORDS') $ctx
            if ($r.status -eq 'fail' -and @($r.data).Count) {
                $fx = & (Get-BwCheckDef 'SCORE-DNS-RECORDS').Fix $ctx $null $r
                Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'auto'; checkId = 'SCORE-DNS-RECORDS'; title = 'Sentinel repaired scored DNS record'; time = (Get-Date).ToString('o'); user = 'Sentinel'; outcome = 'auto-response'; message = $fx.message; undo = @($fx.undo) })
                Add-BwAlert $alerts 'SCORED-DNS-TAMPER' 'critical' 'Scored DNS record was altered' 'T1565.002' @{ evidence = (@($r.items) -join ' | ') } '' $fx.message
            }
        }
        if ($cfg.scoredWinRM) {
            try {
                if ((Test-BwRmuNeeded) -and !(Test-BwRmuShellAccess)) {
                    $u = @(Grant-BwRmuShellAccess)
                    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'auto'; checkId = 'SCORE-SCORER-ACCESS'; title = 'Sentinel restored WinRM access for Remote Management Users'; time = (Get-Date).ToString('o'); user = 'Sentinel'; outcome = 'auto-response'; message = 'The group had been removed from the WinRM root SDDL, so the scorer''s non-admin accounts could not log in.'; undo = $u })
                    Add-BwAlert $alerts 'SCORED-WINRM-ACCESS' 'critical' 'The scorer''s accounts lost WinRM access (Remote Management Users removed from WinRM)' 'T1531' @{ group = 'Remote Management Users' } '' 'Restored the group''s WinRM access.'
                }
            } catch {}
        }
    }
    $tasksNow = @(Get-ScheduledTask -ErrorAction SilentlyContinue | ForEach-Object { "$($_.TaskPath)$($_.TaskName)" })
    if ($state.tasks.Count) {
        foreach ($tn in @($tasksNow | Where-Object { $state.tasks -notcontains $_ })) {
            $leaf = Split-Path $tn -Leaf; $path = $tn.Substring(0, $tn.Length - $leaf.Length)
            $t = Get-ScheduledTask -TaskPath $path -TaskName $leaf -ErrorAction SilentlyContinue
            $act = (@($t.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join ' | ')
            if ($act -match $script:SelfPattern) { continue }
            $bad = (Get-BwDecodedText $act) -match "$($script:SuspiciousCmd)|$($script:FwTamperPattern)"
            $resp = ''
            if ($bad -and $cfg.maliciousTasks -and "$($t.State)" -ne 'Disabled') {
                Disable-ScheduledTask -TaskPath $path -TaskName $leaf | Out-Null
                Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'auto'; checkId = 'PERSIST-SCHEDULED-TASKS'; title = "Sentinel disabled task $tn"; time = (Get-Date).ToString('o'); user = 'Sentinel'; outcome = 'auto-response'; undo = @((Register-BwUndo ([ordered]@{ kind = 'task'; path = $path; name = $leaf; wasEnabled = $true }))) })
                $resp = 'Task disabled (kept for evidence).'
            }
            Add-BwAlert $alerts $(if ($bad) { 'TASK-MALICIOUS' } else { 'TASK-NEW' }) $(if ($bad) { 'critical' } else { 'medium' }) "New scheduled task: $tn" 'T1053.005' @{ task = $tn; action = $act } '' $resp
        }
    }
    $state.tasks = $tasksNow
    $svcNow = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    if ($state.services.Count) {
        foreach ($sn in @($svcNow | Where-Object { $state.services -notcontains $_ })) {
            $s = Get-CimInstance Win32_Service -Filter "Name='$sn'"
            Add-BwAlert $alerts 'SERVICE-NEW' $(if ("$($s.PathName)" -match $svcCrit) { 'critical' } else { 'high' }) "New service: $sn" 'T1543.003' @{ service = $sn; path = $s.PathName; start = $s.StartMode; account = $s.StartName }
        }
    }
    $state.services = $svcNow

    # ---- Scored and core services: restart anything stopped or disabled, and neutralise whatever keeps stopping it.
    try {
        $want = @(@($ctx.Profile.coreServices) + @($ctx.Profile.scored | ForEach-Object { $_.services }) | Where-Object { $_ } | Select-Object -Unique)
        $down = @(foreach ($n in $want) {
                $s = Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue
                if (!$s) { [pscustomobject]@{ name = $n; state = 'missing'; mode = '' } }
                elseif ($s.State -ne 'Running' -or $s.StartMode -ne 'Auto') { [pscustomobject]@{ name = $n; state = "$($s.State)"; mode = "$($s.StartMode)" } }
            })
        if ($down.Count) {
            $killers = @(); try { $killers = @(Find-BwServiceKillers $ctx | Where-Object active) } catch {}
            $kResp = ''
            if ($killers.Count -and $cfg.maliciousTasks) {
                $u = @(Invoke-BwNeutralize @($killers | Where-Object fix | ForEach-Object fix))
                if ($u.Count) {
                    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'auto'; checkId = 'PERSIST-SERVICE-KILLERS'; title = "Sentinel neutralised $($u.Count) planted service killer(s)"; time = (Get-Date).ToString('o'); user = 'Sentinel'; outcome = 'auto-response'; undo = $u })
                    $kResp = " Neutralised $($u.Count) planted killer(s)."
                }
            }
            foreach ($s in $down) {
                $resp = ''
                if ($s.state -eq 'missing') { $resp = 'Service was deleted: recreate it (DNS: Install-WindowsFeature DNS, then restore zones from the DNS backup; WinRM: winrm quickconfig).' }
                elseif ($cfg.scoredServices) {
                    try {
                        $u = Set-BwServiceState -Name $s.name -StartType Automatic -Status Running
                        Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'auto'; checkId = 'SCORE-SERVICES'; title = "Sentinel restarted $($s.name)"; time = (Get-Date).ToString('o'); user = 'Sentinel'; outcome = 'auto-response'; undo = @($u) })
                        $resp = 'Set to Automatic and started.'
                    } catch { $resp = "Restart failed: $($_.Exception.Message)" }
                }
                Add-BwAlert $alerts 'SCORED-SERVICE-DOWN' 'critical' "$($s.name) was $($s.state) / $($s.mode)" 'T1489' @{ service = $s.name; state = $s.state; startMode = $s.mode; suspectedCause = (@($killers | ForEach-Object { "$($_.where): $($_.name) => $($_.text)" }) -join ' | ') } '' ($resp + $kResp)
            }
        }
    } catch {}

    # ---- Scored ports: a firewall block rule that stops the scorer (any-source, or covering the scorer's address) is DISABLED
    # at once: kept as evidence, journaled with Undo. Rules pushed by Group Policy cannot be disabled locally: alerted instead.
    if ($cfg.scoredFirewall) {
        try {
            $ctx.Cache.Remove('Firewall'); $fwm = Get-BwFirewallModel $ctx
            $hit = [ordered]@{}; $noAllow = @()
            foreach ($svc in @($ctx.Profile.scored)) {
                $checks = @(foreach ($p in @($svc.ports)) { if ($p) { , @($p.protocol, [int]$p.port, $false) } }); if ($svc.icmp) { $checks += , @('ICMP', 0, $true) }
                foreach ($c in $checks) {
                    $e = if ($c[2]) { Get-BwExposure $fwm -Icmp } else { Get-BwExposure $fwm $c[0] $c[1] }
                    if ($e.state -ne 'blocked') { continue }
                    if (@($e.blockRules).Count) { foreach ($n in @($e.blockRules)) { if (!$hit.Contains($n)) { $hit[$n] = @() }; $hit[$n] += $e.label } } else { $noAllow += $e.label }
                }
            }
            foreach ($n in @($hit.Keys)) {
                if ($n -like 'Bulwark-*') { continue }
                $local = Get-NetFirewallRule -Name $n -PolicyStore PersistentStore -ErrorAction SilentlyContinue
                $resp = ''
                if ($local -and "$($local.Enabled)" -eq 'True') {
                    $rec = [ordered]@{ kind = 'fwrule-disabled'; name = $n }
                    Disable-NetFirewallRule -Name $n -PolicyStore PersistentStore
                    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'auto'; checkId = 'SCORE-FIREWALL-EXPOSURE'; title = "Sentinel disabled block rule $n on scored $(@($hit[$n]) -join ', ')"; time = (Get-Date).ToString('o'); user = 'Sentinel'; outcome = 'auto-response'; undo = @($rec) })
                    $resp = 'Block rule disabled (kept for evidence; Undo in Changes).'
                } elseif (!$local) { $resp = 'This rule comes from Group Policy: find the GPO in the Group Policy tab and remove it there.' }
                Add-BwAlert $alerts 'SCORED-PORT-BLOCKED' 'critical' "Firewall rule blocks the scorer on $(@($hit[$n]) -join ', '): $n" 'T1562.004' @{ rule = $n; display = "$($local.DisplayName)"; ports = (@($hit[$n]) -join ', ') } '' $resp
            }
            if ($noAllow.Count) {
                $u = @(Install-BwScoredRules $ctx)
                if ($u.Count) { Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'auto'; checkId = 'SCORE-FIREWALL-EXPOSURE'; title = 'Sentinel restored scored-port allow rules'; time = (Get-Date).ToString('o'); user = 'Sentinel'; outcome = 'auto-response'; undo = $u }) }
                Add-BwAlert $alerts 'SCORED-PORT-BLOCKED' 'critical' "No allow rule for scored $($noAllow -join ', ')" 'T1562.004' @{ ports = ($noAllow -join ', ') } '' 'Allow-from-any rules recreated.'
            }
        } catch { [void]$collect.Add("scored-port firewall check failed: $($_.Exception.Message)") }
    }

    # ---- Egress block rules: put them back if someone deleted or disabled them.
    if ($cfg.egress -and (Test-Path -LiteralPath (Get-BwPath 'egress.json'))) {
        try {
            $expected = @($script:BwEgressPrograms | Where-Object { Test-Path ([Environment]::ExpandEnvironmentVariables($_)) }).Count
            $have = @(Get-NetFirewallRule -Name 'Bulwark-Egress-*' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' -and "$($_.Action)" -eq 'Block' }).Count
            if ($have -lt $expected) {
                $miss = @(Get-BwEgressMissing $ctx | Where-Object { $_.why -ne 'out of date (internal subnets changed)' })
                if ($miss.Count) { Install-BwEgressRules $ctx $miss | Out-Null; Add-BwAlert $alerts 'EGRESS-RULES-REMOVED' 'high' "$($miss.Count) egress block rule(s) were deleted or disabled" 'T1562.004' @{ rules = (@($miss | ForEach-Object { "$(Split-Path $_.program -Leaf) ($($_.why))" }) -join ', ') } '' 'Re-created.' }
            }
        } catch {}
    }

    # ---- Network: new listening ports and outbound connections leaving the team network (works without Sysmon).
    try {
        $nets = @(Get-BwInternalNets $ctx)
        $procs = @{}; foreach ($p in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) { $procs[[int]$p.ProcessId] = $p }
        $listen = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalAddress -notin '127.0.0.1', '::1' })
        $listenPorts = @{}; foreach ($l in $listen) { $listenPorts[[int]$l.LocalPort] = 1 }
        $lNow = @(foreach ($l in $listen) {
                $p = $procs[[int]$l.OwningProcess]; $path = if ($p) { "$($p.ExecutablePath)" } else { '' }
                if ([int]$l.LocalPort -ge 49152) { "high|$path" } else { "$($l.LocalPort)|$path" }
            }) | Select-Object -Unique
        if ($state.listeners.Count) {
            foreach ($k in @($lNow | Where-Object { $state.listeners -notcontains $_ })) {
                $port, $path = $k -split '\|', 2
                $trust = if ($path) { Get-BwFileTrust $path $state.sigCache } else { 'trusted' }
                if ($port -eq 'high' -and $trust -eq 'trusted') { continue }
                $l = $listen | Where-Object { $p = $procs[[int]$_.OwningProcess]; "$(if ($p) { $p.ExecutablePath })" -eq $path -and ($port -eq 'high' -or "$($_.LocalPort)" -eq $port) } | Select-Object -First 1
                Add-BwAlert $alerts 'NEW-LISTENER' $(if ($trust -ne 'trusted') { 'critical' } else { 'high' }) "New listening port tcp/$(if ($l) { $l.LocalPort } else { $port }) by $(if ($path) { Split-Path $path -Leaf } else { 'System' })" 'T1571' @{ port = $(if ($l) { $l.LocalPort } else { $port }); address = $(if ($l) { $l.LocalAddress }); process = $path; pid = $(if ($l) { $l.OwningProcess }); signature = $trust } '' 'Check it in Live response; kill it and remove its persistence if it is not yours.'
            }
        }
        $state.listeners = @($lNow)
        $lol = '(?i)^(powershell|powershell_ise|pwsh|cmd|rundll32|regsvr32|mshta|certutil|bitsadmin|wscript|cscript|msbuild|installutil|regasm|regsvcs|curl|wmic|msiexec|hh|ftp)\.exe$'
        foreach ($c in @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue)) {
            if ($listenPorts.ContainsKey([int]$c.LocalPort)) { continue }
            $rip = "$($c.RemoteAddress)"
            if (Test-BwIpInternal $rip $nets) { continue }
            $p = $procs[[int]$c.OwningProcess]; $path = "$($p.ExecutablePath)"
            $name = if ($p) { $p.Name } else { "pid $($c.OwningProcess)" }
            # Protected processes (Defender) and some service hosts hide their path: identify them by the service they run.
            if (!$path -and $p) { $path = "$(try { (Get-Process -Id $p.ProcessId -ErrorAction Stop).Path } catch { '' })" }
            if (!$path -and $p) {
                $img = @(Get-CimInstance Win32_Service -Filter "ProcessId=$([int]$p.ProcessId)" -ErrorAction SilentlyContinue | ForEach-Object PathName | Where-Object { $_ })[0]
                if ("$img" -match '^\s*"?([^"]+?\.exe)') { $cand = [Environment]::ExpandEnvironmentVariables($Matches[1]); if ((Split-Path $cand -Leaf) -ieq $name) { $path = $cand } }
            }
            # Protected Windows processes (services.exe, lsass.exe...) hide their path from everyone: an unreadable path plus a
            # program of that name in System32 means that program (a normal program, the Red Team's included, has a readable path).
            if (!$path -and $p -and (Test-Path -LiteralPath (Join-Path "$env:WINDIR\System32" $name))) { $path = Join-Path "$env:WINDIR\System32" $name }
            $trust = if ($path) { Get-BwFileTrust $path $state.sigCache } else { 'unknown' }
            $isLol = $name -match $lol
            if ($trust -eq 'trusted' -and !$isLol) { continue }
            $k = "$path|$rip|$($c.RemotePort)"
            if ($state.outSeen -contains $k) { continue }
            $state.outSeen += $k
            Add-BwAlert $alerts 'C2-OUTBOUND' $(if ($trust -ne 'trusted' -or $isLol) { 'critical' } else { 'high' }) "$name connected out to ${rip}:$($c.RemotePort)" 'T1071' @{ process = $path; pid = $c.OwningProcess; commandLine = "$($p.CommandLine)"; destination = "${rip}:$($c.RemotePort)"; signature = $trust } '' 'Use Live response to kill the process and block the address, then find how it started.'
        }
        if ($state.sigCache.Count -gt 2000) { $state.sigCache = @{} }
    } catch {}

    # ---- Hayabusa log hunt: Sigma rules over the event logs on a schedule; new high/critical detections become alerts.
    try {
        if ($cfg.hayabusaMinutes -gt 0 -and (Get-BwToolExe 'hayabusa')) {
            $hj = Read-BwJson (Join-Path (Get-BwDeepDir) 'hayabusa.json')
            if ($hj) {
                foreach ($f in @($hj.findings | Where-Object { $_.severity -in 'critical', 'high' })) {
                    $k = "$($f.id)|$($f.last)"
                    if (@($state.hayaSeen) -contains $k) { continue }
                    $state.hayaSeen = @(@($state.hayaSeen) + $k | Select-Object -Last 400)
                    Add-BwAlert $alerts 'HAYABUSA' $f.severity "Found in the logs: $($f.title)" 'Sigma' @{ count = $f.count; first = $f.first; last = $f.last; example = $f.detail; logs = $f.source } $f.last
                }
            }
            $ds = Get-BwDeepScanStatus
            $age = if ($hj -and $hj.time) { ((Get-Date) - [datetime]::Parse($hj.time)).TotalMinutes } else { 99999 }
            if ($ds.state -ne 'running' -and (Get-BwTestimoStatus).state -ne 'running' -and $age -ge $cfg.hayabusaMinutes) { Start-BwDeepScan -Tools @('hayabusa') | Out-Null }
        }
    } catch {}

    # ---- Regression watch: every 5 minutes re-verify the critical controls; alert when something that was OK breaks again.
    $regAt = if ($state.lastRegression) { [datetime]::Parse($state.lastRegression) } else { [datetime]::MinValue }
    if (($now - $regAt).TotalMinutes -ge 5) {
        try {
            $res = @((Invoke-BwScan -Ids $script:RegressionIds).results)
            foreach ($r in $res) {
                $was = $state.statuses[$r.id]
                if ($was -eq 'pass' -and $r.status -eq 'fail') {
                    $def = Get-BwCheckDef $r.id
                    Add-BwAlert $alerts 'REGRESSION' $(if ($def.Severity -in 'critical', 'high') { $def.Severity } else { 'medium' }) "Fixed control broke again: $($def.Title)" "$(@($def.Attack)[0])" @{ check = $r.id; now = $r.summary; evidence = ((@($r.items) | Select-Object -First 4) -join ' | ') }
                }
                $state.statuses[$r.id] = $r.status
            }
            $state.lastRegression = $now.ToString('o')
        } catch {}
    }

    # Event-driven hunt: an audited persistence key just changed, so look at every code-loading hook now (with what it would
    # run and how certain the finding is) instead of waiting for the next scan.
    if ($rehunt) {
        try {
            $hk = @(Find-BwCodeHooks | Where-Object { $_.certainty -in 'strong', 'moderate' })
            if ($hk.Count) { Add-BwAlert $alerts 'PERSISTENCE-HOOK' $(if (@($hk | Where-Object certainty -eq 'strong').Count) { 'high' } else { 'medium' }) "Hunt after a registry change: $($hk.Count) code-loading hook(s) ($(@($hk | Where-Object certainty -eq 'strong').Count) strong)" 'T1546' @{ findings = @($hk | ForEach-Object text) } (Get-Date).ToString('o') }
        } catch { [void]$collect.Add("PERSIST-HOOKS re-hunt failed: $($_.Exception.Message)") }
    }
    # ---- Member servers that stopped sending (the Red Team stopped WinRM or removed the policy there to hide what they do).
    # A member that has reported is "ok"; no heartbeat for 10 minutes makes it "silent" (one alert), and back again (one note).
    $memberHb = @()
    try {
        $wsrc = @(Get-BwWefSources)
        $prevM = if ($state.members) { $state.members } else { @{} }
        $nowM = @{}
        foreach ($m in $wsrc) {
            $h = ("$($m.host)" -split '\.')[0].ToUpper()
            $age = if ($m.lastHeartbeat) { [int]($now - $m.lastHeartbeat).TotalSeconds } else { $null }
            $alive = $m.status -eq 'Active' -and $null -ne $age -and $age -lt 600
            $memberHb += [ordered]@{ host = $h; reporting = $alive; status = $m.status; lastHeartbeat = $(if ($m.lastHeartbeat) { $m.lastHeartbeat.ToString('o') }); lastError = $m.lastError
                logs = @($memberLogs.Keys | Where-Object { $_ -like "$h|*" } | Sort-Object | ForEach-Object { [ordered]@{ log = ($_ -split '\|', 2)[1]; last = $memberLogs[$_] } }) }
            $script:BwEvHost = $h
            if ($alive) { if ($prevM[$h] -eq 'silent') { Add-BwAlert $alerts 'MEMBER-BACK' 'low' 'Sending its events to this DC again' 'T1562.002' @{ status = $m.status; lastHeartbeat = "$($m.lastHeartbeat)" } }; $nowM[$h] = 'ok' }
            elseif ($prevM[$h] -eq 'ok') { Add-BwAlert $alerts 'MEMBER-SILENT' 'high' "Stopped sending its events to this DC (last heard $(if ($null -ne $age) { "$([math]::Round($age / 60)) min ago" } else { 'never' }))" 'T1562.002' @{ status = $m.status; lastHeartbeat = "$($m.lastHeartbeat)"; lastError = $m.lastError } '' 'Sentinel cannot see this machine now. On it: Start-Service WinRM; gpupdate /target:computer /force.'; $nowM[$h] = 'silent' }
            elseif ($prevM[$h]) { $nowM[$h] = $prevM[$h] }
        }
        # A member that was reporting and has vanished from the subscription (deleted or recreated) is silent too.
        foreach ($h in @($prevM.Keys | Where-Object { $prevM[$_] -eq 'ok' -and !$nowM.ContainsKey($_) })) {
            $script:BwEvHost = $h; Add-BwAlert $alerts 'MEMBER-SILENT' 'high' 'Stopped sending its events to this DC (no longer in the subscription)' 'T1562.002' @{ status = 'missing' } '' 'Check LOG-MEMBER-FORWARDING on this DC, then on the member: Start-Service WinRM; gpupdate /target:computer /force.'; $nowM[$h] = 'silent'
        }
        $state.members = $nowM
        # Domain computers the collector is set up for that have never reported: shown red too (not silent: never heard).
        if ($wsrc.Count -or "$((Get-Service Wecsvc -ErrorAction SilentlyContinue).Status)" -eq 'Running') {
            $known = @($memberHb | ForEach-Object host)
            foreach ($x in @(Get-BwWefExpectedMembers)) { if ($known -notcontains $x.name.ToUpper()) { $memberHb += [ordered]@{ host = $x.name.ToUpper(); reporting = $false; status = 'never reported'; lastHeartbeat = $null; lastError = ''; logs = @() } } }
        }
    } catch { [void]$collect.Add("member forwarding status unreadable: $($_.Exception.Message)") }
    $script:BwEvHost = $null
    if ($collect.Count) { Add-BwAlert $alerts 'SENTINEL-COLLECTION' 'medium' "Sentinel could not read every event this pass ($($collect.Count) issue(s))" 'T1562.002' @{ issues = @($collect) } (Get-Date).ToString('o') }

    # ---- persist
    $path = Get-BwPath 'alerts.jsonl'
    foreach ($a in $alerts) { Add-BwLine $path ($a | ConvertTo-Json -Depth 6 -Compress) 20MB }   # rotated (kept) past 20 MB
    $keep = @($newSeen | Select-Object -Last 4000)
    Write-BwJson ([ordered]@{ lastRun = $now.ToString('o'); seen = $keep; priv = @($state.priv); tasks = @($state.tasks); services = @($state.services); remoteIps = @($state.remoteIps | Select-Object -Last 500); statuses = $state.statuses; lastRegression = $state.lastRegression; listeners = @($state.listeners); outSeen = @($state.outSeen | Select-Object -Last 500); hayaSeen = @($state.hayaSeen | Select-Object -Last 400); sigCache = $state.sigCache; throttle = $state.throttle; timeFix = $state.timeFix; bookmarks = $bookmarks; backlog = $backlog; members = $state.members; memberLogs = $memberLogs }) (Get-BwPath 'sentinel-state.json')
    $sw.Stop()
    $hb = [ordered]@{ lastRun = $now.ToString('o'); ms = [int]$sw.ElapsedMilliseconds; newAlerts = $alerts.Count; collection = @($collect); behind = @($behind); user = "$env:USERDOMAIN\$env:USERNAME"; engine = $script:EngineVersion; autoRespond = $cfg; host = $env:COMPUTERNAME; members = @($memberHb) }
    Write-BwJson $hb (Get-BwPath 'sentinel.json')
    [ordered]@{ heartbeat = $hb; alerts = @($alerts) }
}

function Install-BwScoredRules($Ctx) {
    # Creates or repairs (enabled, Allow, any address, right port) the allow-from-any rule for every scored port and ICMP echo.
    $made = @()
    foreach ($svc in @($Ctx.Profile.scored)) {
        foreach ($p in @($svc.ports)) {
            if (!$p) { continue }
            $made += @(Set-BwScoredRule -Name "Bulwark-Scored-$($p.protocol)-$($p.port)" -DisplayName "Bulwark Scored $($svc.name) $($p.protocol)/$($p.port) (any source)" -Protocol $p.protocol -Port $p.port)
        }
    }
    $made += @(Set-BwScoredRule -Name 'Bulwark-Scored-ICMPv4-Echo' -DisplayName 'Bulwark Scored ICMPv4 echo (any source)' -Icmp)
    @($made | Where-Object { $_ })
}

function Get-BwSentinelStatus {
    $t = Get-ScheduledTask -TaskName $script:SentinelTask -ErrorAction SilentlyContinue
    $hb = Read-BwJson (Get-BwPath 'sentinel.json')
    # Age from the END of the last pass: lastRun is when it started, and the first pass reads the whole event-log backlog
    # (227 s in the lab), so measuring from the start made a pass that had just finished look stale.
    $age = if ($hb) { [int]((Get-Date) - [datetime]::Parse($hb.lastRun).AddMilliseconds([double]("$($hb.ms)" -as [double]))).TotalSeconds } else { $null }
    # A pass in progress counts as alive: the heartbeat is only written when a pass ENDS, so during a long catch-up pass
    # (187 s after Sysmon was installed) the previous heartbeat aged past the limit and the watcher looked stalled.
    # The task's own 5-minute execution limit ends a hung pass, so "running for under 5 minutes" cannot hide a hang.
    $runningFor = $null
    if ($t -and "$($t.State)" -eq 'Running') {
        $last = try { (Get-ScheduledTaskInfo -InputObject $t -ErrorAction Stop).LastRunTime } catch { $null }
        if ($last) { $runningFor = ((Get-Date) - $last).TotalSeconds }
    }
    # First pass still running: nothing reported yet and the run started less than 10 minutes ago.
    $starting = !$hb -and $null -ne $runningFor -and $runningFor -lt 600
    $passInProgress = $null -ne $hb -and $null -ne $runningFor -and $runningFor -lt 300
    # Process liveness (task + recent heartbeat) and collection health (every log read without error or backlog) are separate:
    # a heartbeat that keeps ticking while a channel is unreadable or behind must not look like full coverage.
    $issues = @($hb.collection | Where-Object { $_ })
    [ordered]@{ installed = [bool]$t; state = $(if ($t) { "$($t.State)" } else { 'missing' }); heartbeat = $hb; ageSeconds = $age; starting = [bool]$starting; passInProgress = [bool]$passInProgress; healthy = ([bool]$t -and "$($t.State)" -ne 'Disabled' -and (($null -ne $age -and $age -lt 180) -or $passInProgress))
        collectionHealthy = ($null -ne $hb -and !$issues.Count); collectionIssues = $issues; config = Get-BwSentinelConfig }
}

function New-BwSentinelEventTrigger($Ctx) {
    try {
        $names = @(@($Ctx.Profile.coreServices) + @($Ctx.Profile.scored | ForEach-Object { $_.services }) + 'MpsSvc', 'BFE' | Where-Object { $_ } | Select-Object -Unique)
        $disp = @(foreach ($n in $names) { $s = Get-Service -Name $n -ErrorAction SilentlyContinue; if ($s) { $s.DisplayName -replace "'", '&apos;' } })
        $svcX = ($disp | ForEach-Object { "Data[@Name='param1']='$_'" }) -join ' or '
        $q = "<QueryList><Query Id='0'>" +
            "<Select Path='System'>*[System[Provider[@Name='Service Control Manager'] and (EventID=7036 or EventID=7031 or EventID=7034 or EventID=7040)]] and *[EventData[$svcX]]</Select>" +
            "<Select Path='Microsoft-Windows-Windows Firewall With Advanced Security/Firewall'>*[System[(EventID=2003 or EventID=2004 or EventID=2005 or EventID=2097 or EventID=2099)]]</Select>" +
            '</Query></QueryList>'
        $cls = Get-CimClass -Namespace Root/Microsoft/Windows/TaskScheduler -ClassName MSFT_TaskEventTrigger
        $t = New-CimInstance -CimClass $cls -ClientOnly
        $t.Enabled = $true; $t.Subscription = $q
        $t
    } catch { $null }
}

function Test-BwSentinelFastTrigger {
    $t = Get-ScheduledTask -TaskName $script:SentinelTask -ErrorAction SilentlyContinue
    [bool]($t -and @($t.Triggers | Where-Object { $_.CimClass.CimClassName -eq 'MSFT_TaskEventTrigger' }).Count)
}

function Install-BwSentinel {
    # Copies the engine into the admin-only data folder so the task keeps working even if the download folder is deleted.
    $app = Get-BwPath 'app'
    foreach ($d in 'engine', 'config') {
        $src = Join-Path (Split-Path -Parent $script:EngineRoot) $d
        $dst = Join-Path $app $d
        if ((Resolve-Path $src).Path -ne $dst) { if (Test-Path $dst) { Remove-Item $dst -Recurse -Force }; Copy-Item $src $dst -Recurse -Force }
    }
    $runner = Join-Path $app 'engine\Run-Sentinel.ps1'
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File `"$runner`""
    $t1 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 1) -RepetitionDuration (New-TimeSpan -Days 3650)
    $t2 = New-ScheduledTaskTrigger -AtStartup
    # Event triggers: run at once (not at the next minute) when a scored/core service stops or crashes, or a firewall rule or
    # profile setting changes. IgnoreNew keeps a burst of events to one pass at a time.
    $t3 = New-BwSentinelEventTrigger (Get-BwContext)
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 5) -MultipleInstances IgnoreNew -StartWhenAvailable
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $script:SentinelTask -Description 'Bulwark Blue Team EDR: detects known attacks and restores the firewall/Defender. Installed by your team.' -Action $action -Trigger @(@($t1, $t2, $t3) | Where-Object { $_ }) -Settings $settings -Principal $principal -Force | Out-Null
    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'sentinel'; title = 'Sentinel installed'; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = 'installed' })
    Start-ScheduledTask -TaskName $script:SentinelTask
    Get-BwSentinelStatus
}

function Uninstall-BwSentinel {
    Unregister-ScheduledTask -TaskName $script:SentinelTask -Confirm:$false -ErrorAction SilentlyContinue
    Add-BwJournal ([ordered]@{ journalId = [guid]::NewGuid().ToString('N').Substring(0, 12); type = 'sentinel'; title = 'Sentinel removed'; time = (Get-Date).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME"; outcome = 'removed' })
    Get-BwSentinelStatus
}
