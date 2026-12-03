# Deep scans: free third-party tools Bulwark runs headless, one at a time, in a separate process, and normalises into findings.
#   PingCastle  - ~100 AD misconfiguration rules (second opinion)          -> What to fix now
#   Trawler     - ~90 persistence locations                                -> What to fix now (noise filtered, new-vs-first-run)
#   Autoruns    - every autostart location, non-Microsoft only, signatures -> What to fix now
#   Locksmith   - AD Certificate Services ESC1-ESC17 (only if a CA exists) -> What to fix now
#   Hayabusa    - Sigma rules over the event logs (red team activity)      -> Sentinel alerts (Is anyone attacking?)

$script:BwDeepTools = @('pingcastle', 'locksmith', 'adalanche', 'passwords', 'hardeningkitty', 'privesccheck', 'memory', 'newfiles', 'autoruns', 'trawler', 'snaffler', 'nmap', 'patches', 'defender', 'hayabusa')
$script:BwBuiltinDeep = @('newfiles', 'defender', 'patches')   # need no download
$script:BwDeepToolFor = @{ passwords = 'dsinternals'; memory = 'hollowshunter' }   # scan name -> tool in tools.json
$script:BwHandTools = @('procexp', 'tcpview', 'procmon', 'accesschk', 'sigcheck')
$script:BwDeepTitles = @{ passwords = 'Password quality (DSInternals)'; memory = 'Memory implants (HollowsHunter)'; patches = 'Missing security patches'; newfiles = 'New files on C: since drop flag'; defender = 'Defender scan of C:'; pingcastle = 'PingCastle'; locksmith = 'Locksmith'; adalanche = 'Adalanche (attack map)'; hardeningkitty = 'HardeningKitty'; privesccheck = 'PrivescCheck'; snaffler = 'Snaffler'; autoruns = 'Autoruns'; trawler = 'Trawler'; nmap = 'Nmap'; hayabusa = 'Hayabusa' }
# Adalanche built-in queries that answer "who can take over the crown jewels" (start = target, end = who can reach it).
$script:BwAttackQueries = @(
    @{ name = 'Reach Domain Admin, Administrators and Enterprise Admins'; what = 'can become Domain Admin' }
    @{ name = 'Run DCsync'; what = 'can steal every password hash (DCSync)' }
    @{ name = 'Who can change GPOs?'; what = 'can change Group Policy (code on every machine)' }
    @{ name = 'Who can dump SAM/SYSTEM or your ntds.dit remotely or via RDP? (Server and Backup Operators)'; what = 'can copy the AD database (Server/Backup Operators)' }
)
$script:BwAdalanchePort = 8090

# PingCastle rule IDs -> Bulwark checks that fix the same thing (so a finding shows once, with Bulwark's fix button).
$script:BwPingCastleMap = @(
    @{ re = '^A-AuditDC|^A-AuditPowershell'; ids = @('LOG-AUDIT-POLICY') }
    @{ re = '^A-Krbtgt|^P-Krbtgt'; ids = @('ID-KRBTGT-AGE') }
    @{ re = '^P-RecycleBin'; ids = @('ID-RECYCLE-BIN') }
    @{ re = '^A-MinPwdLen|^A-PwdComplexity|^A-NoPwdHistory'; ids = @('ID-PASSWORD-POLICY') }
    @{ re = '^A-MachineAccountQuota|^S-MachineAccountQuota'; ids = @('ID-MACHINE-QUOTA') }
    @{ re = '^A-PreWin2000|^P-PreWin2000'; ids = @('ID-PRE2000') }
    @{ re = '^A-DCSpooler|^A-SpoolerDC'; ids = @('PROTO-SPOOLER') }
    @{ re = '^S-SMB-v1|^A-SMB2Signature|^A-SMBv1'; ids = @('PROTO-SMB1', 'PROTO-SMB-SIGNING') }
    @{ re = '^A-NoGPOLLMNR'; ids = @('PROTO-LLMNR') }
    @{ re = '^A-LMHash|^A-NTLMv1|^S-OldNtlm'; ids = @('PROTO-NTLM-LEVEL') }
    @{ re = '^A-DCLdapSign|^A-LDAPSigningDisabled'; ids = @('PROTO-LDAP-SIGNING') }
    @{ re = '^A-DCLdapsChannelBinding|^A-LdapsChannelBinding'; ids = @('PROTO-LDAP-CHANNEL-BINDING') }
    @{ re = '^S-PwdNotRequired'; ids = @('ID-PASSWD-NOTREQD') }
    @{ re = '^S-Reversible'; ids = @('ID-REVERSIBLE') }
    @{ re = '^S-DesEnabled'; ids = @('ID-DES-ONLY') }
    @{ re = '^S-AesNotEnabled'; ids = @('PROTO-KERBEROS-AES') }
    @{ re = '^P-Kerberoasting|^P-ServiceDomainAdmin'; ids = @('ID-KERBEROAST-PRIV') }
    @{ re = '^P-UnconstrainedDelegation|^P-DelegationKeyAdmin'; ids = @('ID-UNCONSTRAINED-DELEG') }
    @{ re = '^P-DCOwner|^P-DelegationDCt2a4d|^P-DelegationDCa2d2|^P-RODC'; ids = @('ID-RBCD') }
    @{ re = '^A-PwdGPO|^A-PwdGPP'; ids = @('PERSIST-GPP-PASSWORDS') }
    @{ re = '^A-HardenedPaths'; ids = @('PROTO-UNC-HARDENING') }
    @{ re = '^A-NullSession|^A-RootDseAnonBinding|^A-AnonymousAuthorizedGPO'; ids = @('PROTO-ANON-ENUM') }
    @{ re = '^A-DnsZoneUpdate|^A-DnsZoneAUCreateChild'; ids = @('DNS-DYNAMIC-UPDATE') }
    @{ re = '^A-DnsZoneTransfert|^A-DnsZoneTransfer'; ids = @('DNS-ZONE-TRANSFER') }
    @{ re = '^P-SchemaAdmin|^P-AdminNum|^P-DNSAdmin|^P-OperatorsEmpty|^P-AccountOperator|^P-ServerOperator|^P-BackupOperator|^P-PrintOperator'; ids = @('ID-PRIV-GROUPS') }
    @{ re = '^P-DCSync|^P-ControlPathIndirectEveryone|^P-DangerousExtendedRight'; ids = @('ID-DCSYNC-ACL') }
    @{ re = '^P-AdminSDHolder'; ids = @('ID-ADMINSDHOLDER-ACL') }
    @{ re = '^S-SIDHistory|^T-SIDHistory'; ids = @('ID-SIDHISTORY') }
    @{ re = '^A-Guest|^S-Guest'; ids = @('ID-GUEST') }
    @{ re = '^A-LAPS'; ids = @() }
    @{ re = '^A-DsHeuristicsAnonymous'; ids = @('PROTO-ANON-ENUM') }
    @{ re = '^S-DefenderASR'; ids = @('AV-ASR-RULES') }
)

function Get-BwDeepDir { Get-BwPath 'deepscan' }

function Get-BwToolExe([string]$Name) {
    $t = Get-BwToolManifest | Where-Object name -eq $Name
    if (!$t) { return $null }
    $files = Join-Path (Get-BwToolDir $Name) 'files'
    if (!(Test-Path -LiteralPath $files)) { return $null }
    @(Get-ChildItem -LiteralPath $files -Recurse -File -Filter $t.exe -ErrorAction SilentlyContinue)[0].FullName
}

function Get-BwDeepScanStatus {
    $st = Read-BwJson (Join-Path (Get-BwDeepDir) 'status.json')
    $state = if ($st) { $st.state } else { 'never-run' }
    if ($st -and $st.state -eq 'running' -and $st.pid -and !(Get-Process -Id $st.pid -ErrorAction SilentlyContinue)) { $state = 'stopped' }
    $tools = @(foreach ($n in $script:BwDeepTools) {
            $tn = if ($script:BwDeepToolFor[$n]) { $script:BwDeepToolFor[$n] } else { $n }
            $m = Read-BwJson (Join-Path (Get-BwToolDir $tn) 'bulwark-tool.json')
            $r = Read-BwJson (Join-Path (Get-BwDeepDir) "$n.json")
            $staged = Test-Path (Join-Path (Get-BwToolDir $tn) 'download')
            $builtin = $script:BwBuiltinDeep -contains $n
            [ordered]@{ name = $n; title = $script:BwDeepTitles[$n]; installed = ($builtin -or [bool]($m -and (Get-BwToolExe $tn))); staged = $staged; version = $(if ($builtin) { 'built in' } else { $m.version })
                lastRun = $r.time; seconds = $r.seconds; findings = @($r.findings).Count; note = $r.note; error = $r.error; status = $r.status
                lastGood = $(if ($r.lastGood) { [ordered]@{ time = $r.lastGood.time; status = $r.lastGood.status; findings = @($r.lastGood.findings).Count } }) }
        })
    $hand = @(foreach ($n in $script:BwHandTools) { $t = Get-BwToolManifest | Where-Object name -eq $n; [ordered]@{ name = $n; title = $t.title; installed = [bool](Get-BwToolExe $n) } })
    $q = Read-BwJson (Join-Path (Get-BwDeepDir) 'queued.json')
    [ordered]@{ state = $state; current = $st.current; started = $st.started; finished = $st.finished; tools = $tools; hand = $hand; queued = @($q.tools | Where-Object { $_ }) }
}

function Install-BwDeepTools {
    # Download (or use the staged copy), verify sha256 / Microsoft signature, unpack. Never fails the whole set for one tool.
    $optional = @(Get-BwToolManifest | Where-Object { $_.optional } | ForEach-Object name)   # e.g. Snaffler: Defender blocks it
    $names = @(@($script:BwDeepTools | Where-Object { $script:BwBuiltinDeep -notcontains $_ } | ForEach-Object { if ($script:BwDeepToolFor[$_]) { $script:BwDeepToolFor[$_] } else { $_ } }) + $script:BwHandTools | Where-Object { $optional -notcontains $_ })
    @(foreach ($n in $names) { try { $r = Install-BwTool $n; [ordered]@{ name = $n; ok = $true; verified = $r.verified } } catch { [ordered]@{ name = $n; ok = $false; error = $_.Exception.Message } } })
}

function Start-BwDeepScan([string[]]$Tools) {
    $s = Get-BwDeepScanStatus
    if ((Get-BwTestimoStatus).state -eq 'running') { throw 'Testimo is running; start the deep scan when it finishes (one heavy scan at a time on the DC).' }
    if (!$Tools -or !@($Tools | Where-Object { $_ }).Count) { $Tools = @($s.tools | Where-Object installed | ForEach-Object name) }
    $Tools = @($Tools | Where-Object { $script:BwDeepTools -contains $_ })
    if (!$Tools.Count) { throw 'No deep-scan tools are installed yet. Press "Install tools" first (needs internet, about 140 MB).' }
    $dir = Get-BwDeepDir; New-Item -ItemType Directory -Path $dir -Force | Out-Null
    # Already running (often Sentinel's scheduled Hayabusa hunt): queue these tools instead of refusing; Run-DeepScan.ps1
    # starts the queued run as soon as the current one finishes.
    if ($s.state -eq 'running') {
        $qPath = Join-Path $dir 'queued.json'
        $q = Read-BwJson $qPath
        $all = @(@($q.tools) + $Tools | Where-Object { $_ } | Select-Object -Unique)
        Write-BwJson ([ordered]@{ tools = $all; requested = (Get-Date).ToString('o') }) $qPath
        $r = Get-BwDeepScanStatus; $r.queued = $all; return $r
    }
    $req = Join-Path $dir 'request.json'
    Write-BwJson ([ordered]@{ tools = $Tools; requested = (Get-Date).ToString('o') }) $req
    $runner = Join-Path $script:EngineRoot 'Run-DeepScan.ps1'
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "`"$runner`"", '-Request', "`"$req`"") -WindowStyle Hidden -PassThru
    Write-BwJson ([ordered]@{ state = 'running'; pid = $p.Id; tools = $Tools; started = (Get-Date).ToString('o') }) (Join-Path $dir 'status.json')
    Get-BwDeepScanStatus
}

function Get-BwDeepScanResults {
    $out = [ordered]@{ status = Get-BwDeepScanStatus; findings = @() }
    # Latest attempt's findings; if that attempt did not complete, the last successful result's findings, marked with its time.
    $all = @(foreach ($n in $script:BwDeepTools) {
            $r = Read-BwJson (Join-Path (Get-BwDeepDir) "$n.json")
            if (!$r) { continue }
            if ($r.status -in 'timeout', 'failed' -and $r.lastGood) { foreach ($f in @($r.lastGood.findings)) { $f | Add-Member -NotePropertyName stale -NotePropertyValue "from the last successful run at $($r.lastGood.time); the latest attempt $($r.status)" -Force; $f } }
            else { @($r.findings) }
        })
    $out.findings = $all
    $pc = Read-BwJson (Join-Path (Get-BwDeepDir) 'pingcastle.json'); if ($pc) { $out.pingcastleScores = $pc.scores }
    $out
}

# ---------------------------------------------------------------- parsers (run inside Run-DeepScan.ps1)

function ConvertFrom-BwPingCastle([string]$XmlPath) {
    [xml]$x = [IO.File]::ReadAllText($XmlPath)
    $r = $x.DocumentElement
    $f = @(foreach ($rule in @($r.RiskRules.HealthcheckRiskRule)) {
            $pts = [int]$rule.Points
            if ($pts -le 0) { continue }   # 0-point rules are informational in PingCastle's own scoring
            $ids = @(); foreach ($m in $script:BwPingCastleMap) { if ($rule.RiskId -match $m.re) { $ids += $m.ids } }
            [ordered]@{ tool = 'PingCastle'; kind = 'misconfig'; id = "$($rule.RiskId)"; severity = $(if ($pts -ge 30) { 'critical' } elseif ($pts -ge 15) { 'high' } elseif ($pts -ge 10) { 'medium' } else { 'low' })
                title = "$($rule.Rationale)"; detail = "PingCastle rule $($rule.RiskId) ($($rule.Category), $pts points)"; bulwark = @($ids | Select-Object -Unique) }
        })
    @{ findings = $f; scores = [ordered]@{ global = [int]$r.GlobalScore; stale = [int]$r.StaleObjectsScore; privileged = [int]$r.PrivilegiedGroupScore; trust = [int]$r.TrustScore; anomaly = [int]$r.AnomalyScore } }
}

function Test-BwTrawlerNoise($d) {
    $m = "$($d.Meta)"
    if ($m -match '(?i)\\Bulwark\\|Bulwark Sentinel|Bulwark-') { return $true }
    switch -Regex ("$($d.Name)") {
        'File Association Hijack - Mismatch' { return $true }   # stock Server 2022 associations differ from Trawler's desktop list
        'InternetSettings LUI Error DLL' { return $true }
        'Non-Standard Scheduled Task Running as SYSTEM' {
            if ($m -match 'Task Executable: (.+?), Arguments' -and $Matches[1] -notmatch '(?i)(powershell|pwsh|cmd|rundll32|regsvr32|mshta|wscript|cscript)(\.exe)?$') { return ((Get-BwFileTrust ([Environment]::ExpandEnvironmentVariables($Matches[1].Trim('"'))) $null) -eq 'trusted') }
        }
        'File Association Hijack - Suspicious Keywords' { return ($m -match '(?i)Current Association: "?C:\\Windows\\system32\\rundll32\.exe"? "?C:\\Windows\\system32\\\w+\.dll') }
        'Non-Standard Time Providers DLL' { return ($m -match '(?i)\\(w32time|vmictimeprovider)\.dll') }
        'Non-Standard StubPath' { return ($m -match '(?i)StubPath: (C:\\Windows\\(System32|SysWOW64)\\|"?C:\\Program Files)') -or ($m -match '(?i)StubPath: (U|/UserInstall)\b') }
        'Anomalous File in Suspicious Location' {
            if ($m -match 'File: (.+?), Created') { return ((Get-BwFileTrust $Matches[1] $null) -eq 'trusted') }
        }
    }
    $false
}

function ConvertFrom-BwTrawler([string]$CsvPath, [string]$BaselinePath) {
    $rows = @(Import-Csv -LiteralPath $CsvPath)
    $base = @{}; if (Test-Path -LiteralPath $BaselinePath) { foreach ($k in @((Read-BwJson $BaselinePath).keys)) { $base["$k"] = 1 } }
    $first = !$base.Count
    $keys = New-Object System.Collections.ArrayList
    $f = @(foreach ($d in $rows) {
            $k = "$($d.Name)|$($d.Meta)"; [void]$keys.Add($k)
            if (Test-BwTrawlerNoise $d) { continue }
            $new = !$first -and !$base.ContainsKey($k)
            $sev = switch ("$($d.Risk)") { 'Very High' { 'critical' } 'High' { 'high' } 'Medium' { 'medium' } default { 'low' } }
            # First run: High and above. Later runs: anything new since the first run at Medium and above, plus High and above.
            if ($sev -in 'critical', 'high' -or ($new -and $sev -eq 'medium')) {
                [ordered]@{ tool = 'Trawler'; kind = 'persistence'; id = "$($d.Technique)"; severity = $sev; title = "$($d.Name)"; detail = ("$($d.Meta)" -replace '\s+', ' '); isNew = $new; bulwark = @() }
            }
        })
    if ($first) { Write-BwJson ([ordered]@{ time = (Get-Date).ToString('o'); keys = @($keys) }) $BaselinePath }
    @{ findings = $f; note = $(if ($first) { "First run: saved as the baseline ($($rows.Count) raw detections). Later runs also show anything new since." } else { "Compared with the baseline: $(@($f | Where-Object isNew).Count) new." }) }
}

function ConvertFrom-BwAutoruns([string]$CsvPath) {
    $rows = @(Import-Csv -LiteralPath $CsvPath | Where-Object { $_.Entry -and $_.'Image Path' -and $_.'Image Path' -notmatch '^File not found' })
    $f = @(foreach ($r in $rows) {
            if ("$($r.Signer)" -match '^\(Verified\)') { continue }
            $path = "$($r.'Image Path')"
            $user = $path -match '(?i)\\(temp|tmp|users\\public|perflogs|appdata|programdata\\(?!microsoft))\\'
            [ordered]@{ tool = 'Autoruns'; kind = 'persistence'; id = "$($r.Category)"; severity = $(if ($user) { 'critical' } else { 'high' })
                title = "Unsigned program starts automatically: $($r.Entry)"; detail = "$($r.Category) | $path | $($r.'Launch String') | signer: $(if ($r.Signer) { $r.Signer } else { 'none' })"; bulwark = @() }
        })
    @{ findings = $f }
}

function ConvertFrom-BwLocksmith([string]$CsvPath) {
    if (!(Test-Path -LiteralPath $CsvPath)) { return @{ findings = @(); note = 'No AD CS issues reported.' } }
    $f = @(foreach ($r in @(Import-Csv -LiteralPath $CsvPath)) {
            $risk = "$($r.RiskName)$($r.Risk)"
            [ordered]@{ tool = 'Locksmith'; kind = 'misconfig'; id = "$($r.Technique)"; severity = $(if ($risk -match '(?i)critical') { 'critical' } elseif ($risk -match '(?i)high') { 'high' } elseif ($risk -match '(?i)medium') { 'medium' } else { 'high' })
                title = "Certificate services $($r.Technique): $($r.Name)"; detail = "$($r.Issue)"; fix = "$($r.Fix)"; bulwark = @() }
        })
    @{ findings = $f }
}

function Get-BwTier0Expected {
    # Principals that legitimately control the domain; anything else with a path to tier 0 is a finding.
    $names = @('Domain Admins', 'Enterprise Admins', 'Administrators', 'Schema Admins', 'Domain Controllers', 'Enterprise Domain Controllers', 'Read-only Domain Controllers',
        'Enterprise Read-only Domain Controllers', 'Local System', 'SYSTEM', 'Administrator', 'krbtgt', 'Key Admins', 'Enterprise Key Admins', 'Creator Owner', 'CREATOR OWNER', 'Group Policy Creator Owners',
        'AdminSDHolder', 'Cert Publishers', 'Domain Controllers', 'Self', 'SELF', 'Principal Self', 'ENTERPRISE DOMAIN CONTROLLERS', 'Enterprise Domain Controllers')
    $names += @(Get-BwTeamAdmins)
    $saved = Get-BwAdminLockSaved
    foreach ($g in 'Domain Admins', 'Enterprise Admins', 'Administrators', 'Schema Admins') { if ($saved.ContainsKey($g)) { $names += @($saved[$g]) } }
    $names += @(Get-ADDomainController -Filter * | ForEach-Object { $_.Name; "$($_.Name)`$" })
    @($names | Where-Object { $_ } | ForEach-Object { "$_".ToLower() } | Select-Object -Unique)
}

function ConvertFrom-BwAdalanche($Resp, $Query, [string[]]$Expected) {
    $nodes = @{}; $out = @{}
    foreach ($el in @($Resp.elements)) {
        if ($el.group -eq 'nodes') { $nodes[$el.data.id] = $el.data }
        else { if (!$out[$el.data.source]) { $out[$el.data.source] = New-Object System.Collections.ArrayList }; [void]$out[$el.data.source].Add($el.data) }
    }
    $combos = @($Resp.edgecombos)
    $edgeName = { param($e) $ci = $e.combo; if ($null -eq $ci) { $ci = $e.edgecombo }; $v = @($(if ($null -ne $ci) { $cv = $combos[[int]$ci]; if ($null -ne $cv.value -and $cv -isnot [array]) { $cv.value } else { $cv } } else { $e.methods; $e.label }) | Where-Object { $_ }); $pick = @($v | Where-Object { $_ -in 'MemberOfGroup', 'GenericAll', 'WriteDACL', 'Owns', 'TakeOwnership', 'AddMember', 'WriteAll', 'DCsync', 'ResetPassword', 'ForceChangePassword', 'WriteSPN', 'AllExtendedRights', 'OverwritesACL', 'HasSession', 'LocalAdminRights' }); if (!$pick.Count) { $pick = $v }; ($pick | Select-Object -First 2) -join '/' }
    $f = @()
    foreach ($id in $nodes.Keys) {
        $n = $nodes[$id]
        if ($n.reference -ne 'end' -or $n.type -notin 'Person', 'Group', 'Computer') { continue }
        if ($Expected -contains "$($n.label)".ToLower()) { continue }
        if ($n.type -eq 'Group') {
            # A group nobody is in cannot be used by an attacker (yet); the drift checks will flag anyone added later.
            $gn = ("$($n.label)" -replace '^Builtin - ', '')
            $g = Get-ADGroup -Filter "Name -eq '$($gn -replace "'", "''")'" -ErrorAction SilentlyContinue
            if ($g -and !@(Get-ADGroupMember -Identity $g -Recursive -ErrorAction SilentlyContinue | Where-Object objectClass -eq 'user').Count) { continue }
        }
        # shortest path from this account to a target, following the attack edges
        $prev = @{ $id = $null }; $q = New-Object System.Collections.Queue; $q.Enqueue($id); $hit = $null
        while ($q.Count -and !$hit) { $c = $q.Dequeue(); foreach ($e in @($out[$c])) { if ($prev.ContainsKey($e.target)) { continue }; $prev[$e.target] = $e; if ($nodes[$e.target].reference -eq 'start') { $hit = $e.target; break }; $q.Enqueue($e.target) } }
        $path = if ($hit) { $steps = @(); $cur = $hit; while ($prev[$cur]) { $e = $prev[$cur]; $steps = @("-[$(& $edgeName $e)]-> $($nodes[$cur].label)") + $steps; $cur = $e.source }; "$($n.label) " + ($steps -join ' ') } else { "$($n.label) (path not drawn)" }
        $target = if ($hit) { $nodes[$hit].label } else { 'tier 0' }
        $f += [ordered]@{ tool = 'Adalanche'; kind = 'attackpath'; id = "$($Query.name)|$($n.label)"; severity = 'critical'; title = "$($n.label) $($Query.what)"; detail = "Attack path: $path"; target = $target; bulwark = @('ID-PRIV-GROUPS', 'ID-DCSYNC-ACL', 'GPO-EDIT-RIGHTS') | Where-Object { ($Query.name -match 'Domain Admin' -and $_ -eq 'ID-PRIV-GROUPS') -or ($Query.name -match 'DCsync' -and $_ -eq 'ID-DCSYNC-ACL') -or ($Query.name -match 'GPO' -and $_ -eq 'GPO-EDIT-RIGHTS') } }
    }
    $f
}

function ConvertFrom-BwHardeningKitty([string]$CsvPath) {
    $rows = @(Import-Csv -LiteralPath $CsvPath | Where-Object { $_.TestResult -eq 'Failed' })
    $high = @($rows | Where-Object { "$($_.SeverityFinding)" -eq 'High' -and "$($_.Category)" -notmatch '(?i)Internet Explorer|Microsoft Edge' })
    $f = @(foreach ($r in $high) { [ordered]@{ tool = 'HardeningKitty'; kind = 'hardening'; id = "$($r.ID)"; severity = 'high'; title = "Baseline: $($r.Name)"; detail = "$($r.Category) | now: $(if ("$($r.Result)") { $r.Result } else { 'not set' }) | Microsoft baseline: $($r.Recommended)"; bulwark = @() } })
    $rest = @($rows | Where-Object { $high -notcontains $_ })
    if ($rest.Count) {
        $top = ($rest | Group-Object { ("$($_.Category)" -split ':')[0..1] -join ':' } | Sort-Object Count -Descending | Select-Object -First 4 | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join '; '
        $f += [ordered]@{ tool = 'HardeningKitty'; kind = 'hardening'; id = 'rest'; severity = 'low'; title = "$($rest.Count) more settings differ from Microsoft's DC baseline (lower risk)"; detail = "Mostly: $top. Full list: Expert view > Deep scans."; bulwark = @() }
    }
    @{ findings = $f; note = "Microsoft Server 2022 DC baseline: $($rows.Count) setting(s) differ ($($high.Count) high)."; all = @($rows | ForEach-Object { [ordered]@{ severity = "$($_.SeverityFinding)".ToLower(); title = "$($_.Category): $($_.Name)"; now = "$($_.Result)"; want = "$($_.Recommended)" } }) }
}

function ConvertFrom-BwPrivescCheck([string]$CsvPath) {
    $rows = @(Import-Csv -LiteralPath $CsvPath)
    $low = @($rows | Where-Object { $_.Severity -eq 'Low' })
    $f = @(foreach ($r in @($rows | Where-Object { $_.Severity -match 'Medium|High|Critical' })) {
            $raw = ("$($r.ResultRawString)" -replace '\s+', ' ').Trim()
            [ordered]@{ tool = 'PrivescCheck'; kind = 'privesc'; id = "$($r.Id)"; severity = "$($r.Severity)".ToLower(); title = "$($r.DisplayName)"; detail = "$($r.Description) $(if ($raw) { '| ' + $raw.Substring(0, [Math]::Min(250, $raw.Length)) })"; bulwark = @() }
        })
    if ($low.Count) { $f += [ordered]@{ tool = 'PrivescCheck'; kind = 'privesc'; id = 'low'; severity = 'low'; title = "$($low.Count) low-risk hardening suggestions"; detail = (($low | ForEach-Object DisplayName) -join '; '); bulwark = @() } }
    @{ findings = $f }
}

function ConvertFrom-BwSnaffler([string[]]$Logs) {
    $f = @()
    foreach ($l in $Logs) {
        if (!(Test-Path -LiteralPath $l)) { continue }
        foreach ($line in [IO.File]::ReadAllLines($l)) {
            if ($line -notmatch '\t\[File\]\t') { continue }
            $p = $line -split "`t"
            $rating = "$($p[3])"; $rule = "$($p[4])"; $path = @($p | Where-Object { $_ -match '^[A-Za-z]:\\|^\\\\' })[0]; $ctx = "$($p[-1])"
            # Bulwark's own data/tools and Windows/Defender internals are not the Red Team's loot
            if ("$path" -match '(?i)\\(ProgramData|Users\\All Users)\\(Bulwark|Microsoft)\\|^C:\\Bulwark\\') { continue }
            $f += [ordered]@{ tool = 'Snaffler'; kind = 'secrets'; id = "$path"; severity = $(switch ($rating) { 'Black' { 'critical' } 'Red' { 'high' } 'Yellow' { 'medium' } default { 'low' } })
                title = "Possible secret in a share: $(Split-Path $path -Leaf)"; detail = "$path | rule $rule | $($ctx.Substring(0, [Math]::Min(200, $ctx.Length)))"; bulwark = @() }
        }
    }
    $seen = @{}
    @{ findings = @($f | Where-Object { $_.severity -ne 'low' } | Where-Object { $k = "$($_.id)".ToLower(); if ($seen[$k]) { $false } else { $seen[$k] = 1; $true } }) }
}

function ConvertFrom-BwNmap([string]$XmlPath) {
    [xml]$x = [IO.File]::ReadAllText($XmlPath)
    $f = @()
    foreach ($h in @($x.nmaprun.host)) {
        $ip = @($h.address | Where-Object { $_.addrtype -eq 'ipv4' })[0].addr
        $name = @($h.hostnames.hostname)[0].name
        $open = @($h.ports.port | Where-Object { $_.state.state -eq 'open' })
        if ($open.Count) { $f += [ordered]@{ tool = 'Nmap'; kind = 'exposure'; id = "$ip"; severity = 'low'; title = "What attackers see on $(if ($name) { $name } else { $ip })"; detail = "Open: " + (($open | ForEach-Object { "$($_.portid)/$($_.service.name)$(if ($_.service.product) { ' ' + $_.service.product })" }) -join ', '); bulwark = @() } }
        foreach ($s in @($h.hostscript.script) + @($open | ForEach-Object { $_.script })) {
            if (!$s) { continue }
            if ($s.id -eq 'smb2-security-mode' -and "$($s.output)" -match 'not required') { $f += [ordered]@{ tool = 'Nmap'; kind = 'exposure'; id = "$ip|smb-signing"; severity = 'medium'; title = "$(if ($name) { $name } else { $ip }) does not require SMB signing (relay attacks)"; detail = ("$($s.output)" -replace '\s+', ' ').Trim(); bulwark = @() } }
            if ($s.id -eq 'smb-vuln-ms17-010' -and "$($s.output)" -match 'VULNERABLE') { $f += [ordered]@{ tool = 'Nmap'; kind = 'exposure'; id = "$ip|ms17-010"; severity = 'critical'; title = "$(if ($name) { $name } else { $ip }) is vulnerable to EternalBlue (MS17-010)"; detail = 'Patch it (KB4013389 or later) or turn off SMBv1 on that machine now.'; bulwark = @() } }
        }
    }
    @{ findings = $f }
}

function Find-BwNewFiles([datetime]$Since, [hashtable]$Cache) {
    # Executables and scripts created or modified anywhere on C: since drop flag, minus Windows servicing and Microsoft-signed files.
    $ext = '.exe', '.dll', '.sys', '.scr', '.com', '.cpl', '.ocx', '.ps1', '.psm1', '.bat', '.cmd', '.vbs', '.vbe', '.js', '.jse', '.hta', '.wsf', '.lnk', '.msi', '.jar', '.py'
    $skip = '(?i)^C:\\(Windows\\(WinSxS|servicing|SoftwareDistribution|Installer|assembly|Microsoft\.NET\\assembly|Prefetch|System32\\(DriverStore|CatRoot2?|LogFiles|wbem\\Repository|Tasks_Migrated))|ProgramData\\Microsoft\\Windows Defender|ProgramData\\Bulwark|Bulwark|\$Recycle\.Bin|System Volume Information|Program Files( \(x86\))?\\(Windows Defender|Microsoft\\EdgeUpdate|Microsoft\\Edge)\\)'
    $out = New-Object System.Collections.ArrayList
    $stack = New-Object System.Collections.Stack; $stack.Push('C:\')
    $scanned = 0
    while ($stack.Count) {
        $d = $stack.Pop()
        if ($d -match $skip) { continue }
        try { $di = New-Object IO.DirectoryInfo($d); $subs = $di.GetDirectories(); $files = $di.GetFiles() } catch { continue }
        foreach ($s in $subs) { if (!($s.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $stack.Push($s.FullName) } }
        foreach ($f in $files) {
            $scanned++
            if ($ext -notcontains $f.Extension.ToLower()) { continue }
            if ($f.CreationTime -lt $Since -and $f.LastWriteTime -lt $Since) { continue }
            $trust = if ($f.Extension -match '(?i)^\.(exe|dll|sys|scr|com|cpl|ocx|msi)$') { Get-BwFileTrust $f.FullName $Cache } else { 'script' }
            if ($trust -eq 'trusted') { continue }
            [void]$out.Add([pscustomobject]@{ path = $f.FullName; trust = $trust; created = $f.CreationTime; modified = $f.LastWriteTime; size = $f.Length })
        }
    }
    @{ files = @($out); scanned = $scanned }
}

function Start-BwHandTool([string]$Name) {
    if ($script:BwHandTools -notcontains $Name) { throw "Unknown tool $Name." }
    $exe = Get-BwToolExe $Name
    if (!$exe) { Install-BwTool $Name | Out-Null; $exe = Get-BwToolExe $Name }
    if ($Name -in 'accesschk', 'sigcheck') { Start-Process 'powershell.exe' -ArgumentList @('-NoExit', '-Command', "Set-Location '$(Split-Path $exe)'; Write-Host '$Name is a command-line tool. Example: .\$(Split-Path $exe -Leaf) -accepteula /?' -ForegroundColor Cyan") }
    else { Start-Process $exe -ArgumentList '-accepteula' }
    [ordered]@{ started = $Name; path = $exe }
}

function Get-BwWeakPasswordList($Ctx) {
    $y = (Get-Date).Year
    $base = @('Password', 'Passw0rd', 'P@ssw0rd', 'P@ssword', 'Welcome', 'Changeme', 'Letmein', 'Qwerty', 'Admin', 'Administrator', 'Company', 'Spring', 'Summer', 'Fall', 'Autumn', 'Winter', 'Football', 'Baseball', 'Dragon', 'Monkey', 'Master', 'Shadow', 'Sunshine', 'Princess', 'Trustno', 'Iloveyou', 'Abc', 'Ccdc', 'Blueteam', 'Redteam')
    $sfx = @('', '1', '1!', '12', '123', '123!', '1234', '!', "$y", "$y!", "$($y - 1)", "$($y - 1)!", "@$y", '01', '2')
    $list = foreach ($b in $base) { foreach ($s in $sfx) { "$b$s"; "$($b.ToLower())$s" } }
    $list += @('123456', '12345678', '123456789', 'qwerty123', 'iloveyou', 'abc123', '1q2w3e4r', 'Qwerty123!', 'Password123!', 'Changeme1!', 'Changeme123!')
    $list += @($Ctx.Profile.weakPasswordGuesses | Where-Object { $_ })
    @($list | Select-Object -Unique)
}

function Start-BwAttackMap {
    # Serves the Adalanche attack map from the last deep scan on 127.0.0.1 only.
    $data = Join-Path (Get-BwDeepDir) 'adalanche-data'
    if (!(Test-Path -LiteralPath $data)) { throw 'No attack-map data yet: run the deep scans first (Adalanche).' }
    $exe = Get-BwToolExe 'adalanche'; if (!$exe) { throw 'Adalanche is not installed.' }
    $url = "http://127.0.0.1:$($script:BwAdalanchePort)/"
    $up = try { (Invoke-WebRequest "$($url)api/backend/status" -UseBasicParsing -TimeoutSec 2).StatusCode -eq 200 } catch { $false }
    if (!$up) {
        Start-Process -FilePath $exe -ArgumentList @('--datapath', "`"$data`"", 'analyze', '--bind', "127.0.0.1:$($script:BwAdalanchePort)", '--nobrowser') -WindowStyle Hidden | Out-Null
        for ($i = 0; $i -lt 30; $i++) { Start-Sleep -Milliseconds 700; try { if ((Invoke-WebRequest "$($url)api/backend/status" -UseBasicParsing -TimeoutSec 2).Content -match 'Ready') { break } } catch {} }
    }
    [ordered]@{ url = $url }
}

function Add-BwAuditHistory([string]$Start, [string]$End) {
    # Every password audit Bulwark ran (not only the last), so Hayabusa's look back over hours of logs can label them all.
    $p = Get-BwPath 'audit-history.json'
    $h = @(@(Read-BwJson $p) | Where-Object { $_ -and $_.start }) + @([ordered]@{ start = $Start; end = $End })
    Write-BwJson @($h | Select-Object -Last 100) $p
}

function Get-BwOwnAuditWindows {
    $src = @(foreach ($n in 'weakpw-audit.json', 'pwaudit.json') { Read-BwJson (Get-BwPath $n) }) + @(Read-BwJson (Get-BwPath 'audit-history.json'))
    @(foreach ($w in $src) { if ($w -and $w.start -and $w.end) { try { [pscustomobject]@{ start = [datetime]::Parse($w.start).AddMinutes(-1); end = [datetime]::Parse($w.end).AddMinutes(1) } } catch {} } })
}

function ConvertFrom-BwHayabusa([string]$JsonlPath) {
    $groups = @{}
    $audits = @(Get-BwOwnAuditWindows)
    $own = @('127.0.0.1', '::1') + @(Get-NetIPAddress -ErrorAction SilentlyContinue | ForEach-Object IPAddress)
    foreach ($line in [IO.File]::ReadLines($JsonlPath)) {
        if (!$line.Trim()) { continue }
        if ($line -match '(?i)\\\\Bulwark\\\\|Bulwark Sentinel|Bulwark-|Run-DeepScan|Run-Sentinel') { continue }   # our own tools, tasks and fixes
        try { $e = $line | ConvertFrom-Json } catch { continue }
        if ("$($e.RuleTitle)" -match '\(Sysmon Alert\)$') { continue }   # generic sysmon-modular tags; Sentinel reads Sysmon itself
        if ("$($e.RuleTitle)" -match '(?i)Explicit Logon Attempt|Failed Logon|Password Spray|Brute') {
            $ts = try { [datetime]::Parse("$($e.Timestamp)") } catch { $null }
            if ($ts -and @($audits | Where-Object { $ts -ge $_.start -and $ts -le $_.end }).Count) { continue }   # Bulwark's password audits
        }
        if ("$($e.RuleTitle)" -match '(?i)PowerShell Remot|WinRM|Remote PowerShell') {
            # the DC remoting into itself (Bulwark, admin consoles) is not lateral movement; only remote sources count
            $src = "$($e.Details.SrcIP)"; $tgt = "$($e.Details.TgtIP)"
            if ($src -and $own -contains $src -and (!$tgt -or $own -contains $tgt)) { continue }
        }
        $k = "$($e.RuleTitle)"
        if (!$groups[$k]) { $groups[$k] = @{ n = 0; level = "$($e.Level)"; first = "$($e.Timestamp)"; last = "$($e.Timestamp)"; sample = $e; eids = @{} } }
        $g = $groups[$k]; $g.n++; $g.last = "$($e.Timestamp)"; $g.eids["$($e.Channel) $($e.EventID)"] = 1
    }
    $f = @(foreach ($k in $groups.Keys) {
            $g = $groups[$k]; $s = $g.sample
            $det = if ($s.Details -is [string]) { $s.Details } else { (($s.Details.PSObject.Properties | ForEach-Object { "$($_.Name): $($_.Value)" }) -join ' | ') }
            # every scoring round opens a WinRM session, so this one is expected background, not an attack on its own
            if ($k -match '(?i)Remote PowerShell Session Host Process') { $g.level = 'low' }
            [ordered]@{ tool = 'Hayabusa'; kind = 'activity'; id = "$k"; severity = $(switch -Regex ($g.level) { '^crit' { 'critical' } '^high' { 'high' } '^med' { 'medium' } default { 'low' } })
                title = $k; count = $g.n; first = $g.first; last = $g.last; detail = "$det".Substring(0, [Math]::Min(400, "$det".Length)); source = (@($g.eids.Keys) -join ', '); bulwark = @() }
        })
    @{ findings = $f }
}
