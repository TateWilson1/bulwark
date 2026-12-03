# Runs Bulwark's deep-scan tools one after another in their own process and writes normalised results.
# Started by Start-BwDeepScan (console button or Sentinel's scheduled Hayabusa hunt).
param([Parameter(Mandatory)][string]$Request)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$dir = Split-Path -Parent $Request
$statusPath = Join-Path $dir 'status.json'
function Set-RunStatus($h) { [IO.File]::WriteAllText($statusPath, ($h | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false))) }
function Save($name, $obj) { [IO.File]::WriteAllText((Join-Path $dir "$name.json"), ($obj | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false))) }
function Invoke-Tool([string]$Exe, [string[]]$Arguments, [string]$Cwd, [int]$TimeoutSec) {
    # stdout/stderr go to this tool's work folder, never to $Cwd: some tools run from their own (hash-verified) folder, and
    # files written there would make the next launch fail its integrity check.
    $so = Join-Path $script:WorkDir 'stdout.txt'; $se = Join-Path $script:WorkDir 'stderr.txt'
    $p = Start-Process -FilePath $Exe -ArgumentList $Arguments -WorkingDirectory $Cwd -WindowStyle Hidden -PassThru -RedirectStandardOutput $so -RedirectStandardError $se
    $null = $p.Handle   # Windows PowerShell 5.1: without touching the handle now, ExitCode is empty after WaitForExit(timeout)
    if (!$p.WaitForExit($TimeoutSec * 1000)) { try { $p.Kill() } catch {}; $script:TimedOut = $true; throw "timed out after $TimeoutSec s" }
    $p.WaitForExit()
    # Exit codes and stderr are kept so a crashed or partial run is not reported as "no findings".
    $errTail = try { (@(Get-Content $se -Tail 3 -ErrorAction Stop) -join ' ').Trim() } catch { '' }
    $script:ToolRuns += , [ordered]@{ exe = (Split-Path $Exe -Leaf); code = $p.ExitCode; stderr = $errTail }
    $p.ExitCode
}
# Exit codes each adapter accepts as a completed run. Anything else is a failure (or partial if output was still produced).
# $null = the tool's exit code carries no success meaning (HollowsHunter returns a count); its required output decides.
$AcceptedCodes = @{ defender = @(0, 2); memory = $null; nmap = @(0); hayabusa = @(0); pingcastle = @(0); autoruns = @(0); default = @(0) }
function Assert-Output([string]$Path, [string]$What) { if (!(Test-Path -LiteralPath $Path)) { throw "$What was not produced (expected $Path)" } }
$req = [IO.File]::ReadAllText($Request) | ConvertFrom-Json
$started = (Get-Date).ToString('o')
Import-Module (Join-Path $PSScriptRoot 'Bulwark.psd1') -Force -DisableNameChecking
$m = Get-Module Bulwark
$domain = (Get-ADDomain).DNSRoot
foreach ($tool in @($req.tools)) {
    Set-RunStatus ([ordered]@{ state = 'running'; pid = $PID; tools = @($req.tools); current = $tool; started = $started })
    $work = Join-Path $dir "work-$tool"; Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue; New-Item -ItemType Directory -Path $work -Force | Out-Null
    $script:WorkDir = $work
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $res = $null; $err = $null; $integrity = $null; $script:ToolRuns = @(); $script:TimedOut = $false
    try {
        $toolName = (& $m { param($n) $f = $script:BwDeepToolFor[$n]; if ($f) { $f } else { $n } } $tool)
        $exe = & $m { param($n) Get-BwToolExe $n } $toolName
        if (!$exe -and $tool -notin 'newfiles', 'defender', 'patches') { throw 'not installed' }
        $integrity = if ($exe -and $tool -notin 'newfiles', 'defender', 'patches') { & $m { param($n) Assert-BwToolIntact $n } $toolName } else { 'built in' }
        switch ($tool) {
            'pingcastle' {
                Invoke-Tool $exe @('--healthcheck', '--server', $domain, '--level', 'Full', '--no-enum-limit') $work 900 | Out-Null
                $xml = @(Get-ChildItem $work -Filter 'ad_hc_*.xml')[0]; if (!$xml) { throw 'PingCastle wrote no report' }
                Copy-Item (Join-Path $work ($xml.BaseName + '.html')) (Join-Path (& $m { Get-BwPath 'exports' }) 'pingcastle.html') -Force -ErrorAction SilentlyContinue
                $res = & $m { param($p) ConvertFrom-BwPingCastle $p } $xml.FullName
            }
            'locksmith' {
                $cfg = (Get-ADRootDSE).configurationNamingContext
                $ca = @(Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$cfg" -Filter "objectClass -eq 'pKIEnrollmentService'" -ErrorAction SilentlyContinue)
                if (!$ca.Count) { $res = @{ findings = @(); note = 'No certificate authority in the forest: certificate attacks do not apply.' } }
                else {
                    Invoke-Tool 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$exe`"", '-Mode', '2', '-OutputPath', "`"$work`"") $work 900 | Out-Null
                    $res = & $m { param($p) ConvertFrom-BwLocksmith $p } (Join-Path $work 'ADCSIssues.CSV')
                }
            }
            'adalanche' {
                $data = Join-Path $dir 'adalanche-data'; Remove-Item $data -Recurse -Force -ErrorAction SilentlyContinue
                Invoke-Tool $exe @('--datapath', "`"$data`"", 'collect', 'activedirectory') $work 900 | Out-Null
                $port = & $m { $script:BwAdalanchePort }
                Get-Process adalanche -ErrorAction SilentlyContinue | Stop-Process -Force
                $srv = Start-Process -FilePath $exe -ArgumentList @('--datapath', "`"$data`"", 'analyze', '--bind', "127.0.0.1:$port", '--nobrowser') -WindowStyle Hidden -PassThru
                $base = "http://127.0.0.1:$port"
                try {
                    for ($i = 0; $i -lt 60; $i++) { Start-Sleep 2; try { if ((Invoke-WebRequest "$base/api/backend/status" -UseBasicParsing -TimeoutSec 3).Content -match 'Ready') { break } } catch {} }
                    $all = (Invoke-WebRequest "$base/api/backend/queries" -UseBasicParsing -TimeoutSec 30).Content | ConvertFrom-Json
                    $expected = & $m { Get-BwTier0Expected }
                    $found = @()
                    foreach ($q in (& $m { $script:BwAttackQueries })) {
                        $aql = @($all | Where-Object { $_.name -eq $q.name })[0]
                        if (!$aql) { continue }
                        $resp = (Invoke-WebRequest "$base/api/aql/analyze" -Method Post -ContentType 'application/json; charset=utf-8' -Body (@{ query = $aql.query } | ConvertTo-Json -Compress) -UseBasicParsing -TimeoutSec 300).Content | ConvertFrom-Json
                        $found += @(& $m { param($r, $qq, $ex) ConvertFrom-BwAdalanche $r $qq $ex } $resp $q $expected)
                    }
                    $res = @{ findings = $found; note = "Checked $(@(& $m { $script:BwAttackQueries }).Count) attack-path questions; $($found.Count) unexpected path(s). Open the attack map to see them." }
                } finally { try { $srv.Kill() } catch {} }
            }
            'hardeningkitty' {
                $list = Join-Path (Split-Path $exe) 'lists\finding_list_msft_security_baseline_windows_server_2022_21h2_dc_machine.csv'
                $csv = Join-Path $work 'hardeningkitty.csv'
                Invoke-Tool 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "Import-Module '$(Join-Path (Split-Path $exe) 'HardeningKitty.psd1')'; Invoke-HardeningKitty -Mode Audit -FileFindingList '$list' -Report -ReportFile '$csv'") $work 900 | Out-Null
                Assert-Output $csv 'HardeningKitty report'
                $res = & $m { param($p) ConvertFrom-BwHardeningKitty $p } $csv
            }
            'privesccheck' {
                Invoke-Tool 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "Set-Location '$work'; . '$exe'; Invoke-PrivescCheck -Extended -Audit -Report privesc -Format CSV") $work 900 | Out-Null
                Assert-Output (Join-Path $work 'privesc.csv') 'PrivescCheck report'
                $res = & $m { param($p) ConvertFrom-BwPrivescCheck $p } (Join-Path $work 'privesc.csv')
            }
            'snaffler' {
                # Where the Red Team looks for passwords: SYSVOL/NETLOGON and any extra share. Not the whole disk.
                $paths = @(@(Get-SmbShare | Where-Object { !$_.Special -or $_.Name -in 'SYSVOL', 'NETLOGON' } | Where-Object { $_.Path -and (Test-Path $_.Path) } | ForEach-Object Path) + @('C:\Users', 'C:\ProgramData', 'C:\inetpub', 'C:\Temp', 'C:\Scripts', 'C:\Backup', 'C:\Install') + @(Get-ChildItem C:\ -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -notin 'Windows', 'Program Files', 'Program Files (x86)', 'Users', 'ProgramData', 'PerfLogs', '$Recycle.Bin', 'System Volume Information', 'Recovery', 'Bulwark', 'Documents and Settings' } | ForEach-Object FullName) | Where-Object { Test-Path $_ } | Select-Object -Unique)
                $logs = @(); $k = 0
                foreach ($pth in $paths) {
                    $k++; $log = Join-Path $work "snaffler-$k.tsv"; $logs += $log
                    $sp = Start-Process -FilePath $exe -ArgumentList @('-s', '-y', '-o', "`"$log`"", '-i', "`"$pth`"") -WorkingDirectory $work -WindowStyle Hidden -PassThru -RedirectStandardOutput (Join-Path $work "sn-$k.out") -RedirectStandardError (Join-Path $work "sn-$k.err")
                    # Snaffler can idle after finishing; stop it once its log has not grown for 20 s (max 5 min per folder).
                    $last = -1; $quiet = 0; $t0 = Get-Date
                    while (!$sp.HasExited -and ((Get-Date) - $t0).TotalSeconds -lt 300) {
                        Start-Sleep 5
                        $len = if (Test-Path $log) { (Get-Item $log).Length } else { 0 }
                        if ($len -eq $last) { $quiet += 5 } else { $quiet = 0; $last = $len }
                        if ($quiet -ge 20 -and ((Get-Date) - $t0).TotalSeconds -ge 25) { break }
                    }
                    if (!$sp.HasExited) { try { $sp.Kill() } catch {} }
                }
                $res = & $m { param($p) ConvertFrom-BwSnaffler $p } $logs
                $res.note = "Searched $($paths.Count) share folder(s): $($paths -join ', ')"
            }
            'nmap' {
                $own = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object IPAddress)
                $targets = @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties IPv4Address, DNSHostName | Where-Object { $_.IPv4Address -and $own -notcontains $_.IPv4Address } | ForEach-Object IPv4Address | Select-Object -Unique)
                if (!$targets.Count) { $res = @{ findings = @(); note = 'No other domain machines with an IP in AD to scan (Nmap cannot scan the DC from itself without a driver).' } }
                else {
                    $xmlOut = Join-Path $work 'nmap.xml'
                    Invoke-Tool $exe (@('-sT', '-Pn', '-T4', '--top-ports', '200', '--open', '-sV', '--version-light', '--script', 'smb2-security-mode,smb-vuln-ms17-010', '-oX', "`"$xmlOut`"") + $targets) $work 1200 | Out-Null
                    Assert-Output $xmlOut 'Nmap XML report'
                    $res = & $m { param($p) ConvertFrom-BwNmap $p } $xmlOut
                    $res.note = "Scanned $($targets.Count) domain machine(s): $($targets -join ', ')"
                }
            }
            'passwords' {
                # Reads every account's hash over replication from this DC (same mechanism as DCSync) and tests it offline.
                # Only account names and the problem type leave this block; no password or hash is written anywhere.
                $weak = Join-Path $work 'weak.txt'
                [IO.File]::WriteAllLines($weak, [string[]](& $m { Get-BwWeakPasswordList (Get-BwContext) }))
                $mark = & $m { Get-BwPath 'pwaudit.json' }
                & $m { param($p) Write-BwJson ([ordered]@{ start = (Get-Date).AddSeconds(-5).ToString('o'); end = (Get-Date).AddMinutes(15).ToString('o'); user = "$env:USERDOMAIN\$env:USERNAME" }) $p } $mark
                $json = Join-Path $work 'quality.json'
                $cmd = "Import-Module '$exe'; `$r = Get-ADReplAccount -All -Server localhost | Test-PasswordQuality -WeakPasswordsFile '$weak'; " +
                    "`$o = [ordered]@{}; foreach (`$p in `$r.PSObject.Properties) { `$v = `$p.Value; if (`$p.Name -eq 'DuplicatePasswordGroups') { `$o[`$p.Name] = @(`$v | ForEach-Object { ,@(`$_) }) } else { `$o[`$p.Name] = @(`$v) } }; " +
                    "[IO.File]::WriteAllText('$json', (`$o | ConvertTo-Json -Depth 4))"
                try { Invoke-Tool 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', $cmd) $work 900 | Out-Null }
                finally { & $m { param($p) $x = Read-BwJson $p; Write-BwJson ([ordered]@{ start = $x.start; end = (Get-Date).AddSeconds(30).ToString('o'); user = $x.user }) $p; Add-BwAuditHistory $x.start (Get-Date).AddSeconds(30).ToString('o') } $mark }
                if (!(Test-Path $json)) { throw "DSInternals produced no result: $((Get-Content (Join-Path $work 'stderr.txt') -ErrorAction SilentlyContinue | Select-Object -First 3) -join ' ')" }
                $q = Get-Content $json -Raw | ConvertFrom-Json
                $map = @(
                    @{ k = 'EmptyPassword'; sev = 'critical'; t = 'Accounts with an EMPTY password'; b = 'ID-PASSWD-NOTREQD' }
                    @{ k = 'WeakPassword'; sev = 'critical'; t = 'Accounts with a weak, guessable password'; b = 'ID-WEAK-PASSWORDS' }
                    @{ k = 'DefaultComputerPassword'; sev = 'high'; t = 'Computer accounts with the default (name-based) password'; b = '' }
                    @{ k = 'ClearTextPassword'; sev = 'high'; t = 'Accounts storing the password with reversible encryption'; b = 'ID-REVERSIBLE' }
                    @{ k = 'LMHash'; sev = 'medium'; t = 'Accounts that still have an LM hash (cracks in seconds)'; b = 'PROTO-NTLM-LEVEL' }
                    @{ k = 'PasswordNotRequired'; sev = 'medium'; t = 'Accounts allowed to have no password'; b = 'ID-PASSWD-NOTREQD' }
                    @{ k = 'PreAuthNotRequired'; sev = 'high'; t = 'Accounts that can be AS-REP roasted'; b = 'ID-ASREP-ROAST' }
                    @{ k = 'DESEncryptionOnly'; sev = 'medium'; t = 'Accounts limited to DES Kerberos'; b = 'ID-DES-ONLY' }
                    @{ k = 'DelegatableAdmins'; sev = 'medium'; t = 'Admins whose credentials can be delegated'; b = '' }
                    @{ k = 'AESKeysMissing'; sev = 'low'; t = 'Accounts without AES Kerberos keys (password never changed since old OS)'; b = '' }
                )
                $f = @(foreach ($x in $map) { $v = @($q.($x.k) | Where-Object { $_ }); if ($v.Count) { [ordered]@{ tool = 'DSInternals'; kind = 'passwords'; id = $x.k; severity = $x.sev; title = "$($x.t): $($v.Count)"; detail = ($v -join ', '); bulwark = @($x.b | Where-Object { $_ }) } } })
                $g = 0; foreach ($grp in @($q.DuplicatePasswordGroups)) { $mem = @($grp | Where-Object { $_ }); if ($mem.Count -gt 1) { $g++; $f += [ordered]@{ tool = 'DSInternals'; kind = 'passwords'; id = "dup$g"; severity = $(if (@($mem | Where-Object { $_ -match '(?i)admin|svc' }).Count) { 'high' } else { 'medium' }); title = "$($mem.Count) accounts share the same password"; detail = ($mem -join ', '); bulwark = @() } } }
                $res = @{ findings = $f; note = "Tested every account's password offline against $(@(Get-Content $weak).Count) common passwords, plus blank, reused and default. No passwords or hashes are stored." }
                Remove-Item $weak, $json -Force -ErrorAction SilentlyContinue
            }
            'memory' {
                # /ofilter 2: report only, never write process dumps (they would hold the injected code on disk).
                Invoke-Tool $exe @('/dir', "`"$work`"", '/json', '/quiet', '/uniqd', '/ofilter', '2') $work 900 | Out-Null
                $txt = @(Get-ChildItem $work -Recurse -Filter 'summary.json' | Sort-Object LastWriteTime | Select-Object -Last 1 | ForEach-Object { Get-Content $_.FullName -Raw })[0]
                if (!$txt) { $so = Get-Content (Join-Path $work 'stdout.txt') -Raw -ErrorAction SilentlyContinue; if ($so -and $so.IndexOf('{') -ge 0) { $txt = $so.Substring($so.IndexOf('{'), $so.LastIndexOf('}') - $so.IndexOf('{') + 1) } }
                $sum = $null; if ($txt) { try { $sum = $txt | ConvertFrom-Json } catch {} }
                if (!$sum) { $err = 'HollowsHunter wrote no readable summary: the memory scan result is unknown, not clean.' }
                $f = @()
                if ($sum) {
                    $j = $sum
                    foreach ($p in @($j.suspicious | Where-Object { $_ })) {
                        $name = "$($p.name)"; $procPath = (Get-Process -Id $p.pid -ErrorAction SilentlyContinue).Path
                        # every non-zero indicator count (field names differ between versions)
                        $why = @(foreach ($pr in $p.PSObject.Properties) { if ($pr.Name -notmatch '^(pid|name|is_|.*_count$)' -and "$($pr.Value)" -match '^\d+$' -and [int]$pr.Value -gt 0) { $pr.Name } })
                        if (!$why.Count -or ($why -join ',') -match '^((patched|iat_hook\w*|hdr_mod\w*)(,|$))+$') { continue }   # hooks/patches alone are usually AV or .NET
                        $f += [ordered]@{ tool = 'HollowsHunter'; kind = 'memory'; id = "$($p.pid)"; severity = $(if ($why -match 'replaced|implanted_pe') { 'critical' } else { 'high' }); title = "Code injected into $name (pid $($p.pid))"; detail = "$($why -join ', ') | $procPath | Kill it in Live response, then find how it started."; bulwark = @() }
                    }
                }
                $res = @{ findings = $f; note = $(if ($sum) { "Scanned $($sum.scanned_count) running process(es) for hollowed or injected code; $([int]$sum.suspicious_count) flagged ($($f.Count) worth a look)." } else { 'Memory scan ran but wrote no summary.' }) }
            }
            'patches' {
                try {
                    $s = New-Object -ComObject Microsoft.Update.Session; $searcher = $s.CreateUpdateSearcher(); $searcher.Online = $true
                    $r = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
                    $f = @(foreach ($u in @($r.Updates)) {
                            $cves = @($u.CveIDs); $sev = "$($u.MsrcSeverity)"
                            [ordered]@{ tool = 'Windows Update'; kind = 'patch'; id = (@($u.KBArticleIDs) -join ','); severity = $(switch ($sev) { 'Critical' { 'critical' } 'Important' { 'high' } 'Moderate' { 'medium' } default { if ($u.Title -match '(?i)security|cumulative') { 'high' } else { 'low' } } })
                                title = "Missing: $($u.Title)"; detail = "KB$(@($u.KBArticleIDs) -join ', KB')$(if ($cves.Count) { ' | fixes ' + ($cves | Select-Object -First 12) -join ', ' })$(if ($u.RebootRequired) { ' | needs a reboot (DNS/WinRM down for a few minutes)' })"; bulwark = @('PATCH-AGE') }
                        })
                    $res = @{ findings = @($f | Where-Object { $_.severity -ne 'low' }); note = "Windows Update: $(@($r.Updates).Count) update(s) not installed. Install between scoring rounds; most need a reboot." }
                } catch { $res = @{ findings = @(); note = "Could not reach Windows Update ($($_.Exception.Message)). At the competition the DC has internet; check again there." } }
            }
            'newfiles' {
                $since = try { [datetime]::Parse((& $m { Get-BwSession }).start) } catch { (Get-Date).AddHours(-24) }
                $r = & $m { param($s) Find-BwNewFiles $s @{} } $since
                $f = @(foreach ($x in $r.files) {
                        $user = $x.path -match '(?i)\\(temp|tmp|users\\public|perflogs|intel|amd|appdata|programdata)\\'
                        [ordered]@{ tool = 'New files'; kind = 'newfile'; id = $x.path; severity = $(if ($x.trust -eq 'unsigned') { if ($user) { 'critical' } else { 'high' } } elseif ($x.trust -eq 'script') { 'medium' } else { 'low' })
                            title = "New $(if ($x.trust -eq 'script') { 'script' } else { "$($x.trust) program" }) since drop flag: $(Split-Path $x.path -Leaf)"; detail = "$($x.path) | created $($x.created) | changed $($x.modified) | $($x.size) bytes"; bulwark = @('PERSIST-STAGED-TOOLS') }
                    })
                $res = @{ findings = @($f | Where-Object { $_.severity -ne 'low' }); note = "Looked at $($r.scanned) files on C:; $($r.files.Count) new non-Microsoft program(s)/script(s) since $($since.ToString('g'))." }
            }
            'defender' {
                $before = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | ForEach-Object { "$($_.ThreatID)|$($_.InitialDetectionTime.Ticks)" })
                $mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
                Invoke-Tool $mp @('-Scan', '-ScanType', '3', '-File', 'C:\', '-DisableRemediation') $work 1800 | Out-Null
                # MpCmdRun exits 2 both when it finds threats and when the scan fails (e.g. 0x80070002): only its own
                # "Scan finished" line proves the scan completed.
                $so = try { Get-Content (Join-Path $work 'stdout.txt') -Raw -ErrorAction Stop } catch { '' }
                if ($so -notmatch 'Scan finished') { throw "MpCmdRun did not complete the scan (exit $(@($script:ToolRuns)[-1].code)): $((("$so" -replace '\s+', ' ').Trim() | ForEach-Object { $_.Substring(0, [Math]::Min(200, $_.Length)) }))" }
                $new = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $before -notcontains "$($_.ThreatID)|$($_.InitialDetectionTime.Ticks)" })
                $f = @(foreach ($d in $new) { $t = Get-MpThreat -ThreatID $d.ThreatID -ErrorAction SilentlyContinue
                        [ordered]@{ tool = 'Defender'; kind = 'malware'; id = "$($d.ThreatID)"; severity = 'critical'; title = "Defender found $($t.ThreatName)"; detail = (@($d.Resources) -join ' | '); bulwark = @('AV-DETECTIONS') } })
                $res = @{ findings = $f; note = "Scanned all of C: with Defender (detection only; open the Defender page to remove). MpCmdRun exit $(@($script:ToolRuns)[-1].code)." }
            }
            'autoruns' {
                $csv = Join-Path $work 'autoruns.csv'
                Invoke-Tool $exe @('-accepteula', '-nobanner', '-a', '*', '-c', '-h', '-s', '-m', '-o', "`"$csv`"") $work 900 | Out-Null
                Assert-Output $csv 'Autoruns CSV'
                $res = & $m { param($p) ConvertFrom-BwAutoruns $p } $csv
            }
            'trawler' {
                $csv = Join-Path $work 'detections.csv'
                Invoke-Tool 'powershell.exe' @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$exe`"", '-outpath', "`"$csv`"", '-Quiet') $work 900 | Out-Null
                Assert-Output $csv 'Trawler detections file'
                $res = & $m { param($p, $b) ConvertFrom-BwTrawler $p $b } $csv (Join-Path $dir 'trawler-baseline.json')
            }
            'hayabusa' {
                $out = Join-Path $work 'hayabusa.jsonl'
                $since = try { [datetime]::Parse((& $m { Get-BwSession }).start) } catch { (Get-Date).AddHours(-24) }
                $hours = [Math]::Max(1, [Math]::Min(72, [int][Math]::Ceiling(((Get-Date) - $since).TotalHours) + 1))
                Invoke-Tool $exe @('dfir-timeline', '-l', '-w', '-q', '-N', '-K', '-C', '-Q', '-m', 'medium', '-t', 'jsonl', '-o', "`"$out`"", '--time-offset', "${hours}h") (Split-Path $exe) 1200 | Out-Null
                if (!(Test-Path $out)) {
                    # No fake empty report: a clean exit without a results file is recorded as "completed, zero detections";
                    # a non-zero exit without one is a failure.
                    if (@($script:ToolRuns | Where-Object { $_.code -ne 0 }).Count) { throw 'Hayabusa failed and wrote no results file' }
                    $res = @{ findings = @(); note = "Completed with zero detections (Hayabusa exited 0 and wrote no results file) for the last $hours h of event logs." }
                } else {
                    $res = & $m { param($p) ConvertFrom-BwHayabusa $p } $out
                    $res.note = "Scanned the last $hours h of event logs."
                }
            }
        }
    } catch { $err = $_.Exception.Message }
    $sw.Stop()
    $ok = if ($AcceptedCodes.ContainsKey($tool)) { $AcceptedCodes[$tool] } else { $AcceptedCodes.default }
    $bad = if ($null -eq $ok) { @() } else { @($script:ToolRuns | Where-Object { $ok -notcontains $_.code }) }
    if (!$err -and $bad.Count) { $err = "exited with code $(@($bad | ForEach-Object code) -join ', '): results may be incomplete. $(@($bad | ForEach-Object stderr | Where-Object { $_ }) -join ' ')".Trim() }
    # timeout / failed (no usable result) / partial (result, but the run did not complete cleanly) / findings / clean (completed, zero findings)
    $status = if ($script:TimedOut) { 'timeout' } elseif ($err -and !$res) { 'failed' } elseif ($err) { 'partial' } elseif (@($res.findings).Count) { 'findings' } else { 'clean' }
    $obj = [ordered]@{ tool = $tool; time = (Get-Date).ToString('o'); seconds = [int]$sw.Elapsed.TotalSeconds; status = $status; integrity = $integrity; error = $err; runs = @($script:ToolRuns); note = $(if ($res) { $res.note }); findings = @($(if ($res) { $res.findings })) }
    if ($res -and $res.scores) { $obj.scores = $res.scores }
    # Keep the last SUCCESSFUL result (with its timestamp) when this attempt did not complete, so a failed retry never hides it.
    if ($status -in 'timeout', 'failed', 'partial') {
        $prevPath = Join-Path $dir "$tool.json"
        $prev = if (Test-Path -LiteralPath $prevPath) { try { [IO.File]::ReadAllText($prevPath) | ConvertFrom-Json } catch { $null } } else { $null }
        $good = if ($prev -and $prev.status -in 'clean', 'findings') { [ordered]@{ time = $prev.time; status = $prev.status; note = $prev.note; findings = @($prev.findings) } } elseif ($prev -and $prev.lastGood) { $prev.lastGood } else { $null }
        if ($good) { $obj.lastGood = $good }
    }
    Save $tool $obj
}
# A run was requested while this one was busy (Start-BwDeepScan queued it): start it now in a fresh runner.
$queuedPath = Join-Path $dir 'queued.json'
if (Test-Path -LiteralPath $queuedPath) {
    $q = try { [IO.File]::ReadAllText($queuedPath) | ConvertFrom-Json } catch { $null }
    Remove-Item -LiteralPath $queuedPath -Force -ErrorAction SilentlyContinue
    $next = @($q.tools | Where-Object { $_ })
    if ($next.Count) {
        $nextReq = Join-Path $dir 'request.json'
        [IO.File]::WriteAllText($nextReq, ([ordered]@{ tools = $next; requested = $q.requested } | ConvertTo-Json -Depth 3), (New-Object Text.UTF8Encoding($false)))
        $p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "`"$PSCommandPath`"", '-Request', "`"$nextReq`"") -WindowStyle Hidden -PassThru
        Set-RunStatus ([ordered]@{ state = 'running'; pid = $p.Id; tools = $next; started = (Get-Date).ToString('o') })
        return
    }
}
Set-RunStatus ([ordered]@{ state = 'done'; tools = @($req.tools); started = $started; finished = (Get-Date).ToString('o') })
