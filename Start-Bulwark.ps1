<#
.SYNOPSIS
  Starts the Bulwark defense console on this domain controller.
.DESCRIPTION
  Serves the console on http://localhost:<Port>/ only (never on a network interface), using a
  per-session token. Run from an elevated Windows PowerShell 5.1 prompt on the DC:
      powershell -ExecutionPolicy Bypass -File .\Start-Bulwark.ps1
.PARAMETER Port
  Local port for the console (default 8650).

.PARAMETER Preview
  Read-only training/preview mode: shows saved data (set BULWARK_DATA to a copied data folder) and refuses
  every action that would scan or change this machine. Does not require elevation.
.PARAMETER NoBrowser
  Do not open a browser automatically.
#>
[CmdletBinding()]
param([int]$Port = 8650, [switch]$NoBrowser, [switch]$Preview)

$ErrorActionPreference = 'Stop'
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (!$Preview -and !$principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Run Bulwark from an elevated (Run as administrator) PowerShell window.' }

$root = $PSScriptRoot
Import-Module (Join-Path $root 'engine\Bulwark.psd1') -Force -DisableNameChecking
if (!$Preview) { try { Protect-BwFolder $root } catch { Write-Warning "Could not lock $root to administrators: $($_.Exception.Message)" } }
# Lock the data folder (token, password exports, SYSTEM-run copies) before anything is written to it. Refuses to start if it
# cannot be restricted; preview mode only reads a copied folder, so it continues with a warning.
Initialize-BwDataRoot -Deep -AllowInsecure:$Preview | Out-Null
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$bytes = New-Object byte[] 24; (New-Object Security.Cryptography.RNGCryptoServiceProvider).GetBytes($bytes)
$token = ([Convert]::ToBase64String($bytes) -replace '[+/=]', '')
$script:Quotient = @{ Session = $null; Url = $null; User = $null; Cache = $null; CacheTime = [datetime]::MinValue }
$exports = Join-Path $(if ($env:BULWARK_DATA) { $env:BULWARK_DATA } else { Join-Path $env:ProgramData 'Bulwark' }) 'exports'

# ---------------------------------------------------------------- Quotient (scoring engine) connector

function Connect-Quotient([string]$Url, [string]$User, [string]$Password) {
    $Url = $Url.TrimEnd('/')
    $body = @{ username = $User; password = $Password } | ConvertTo-Json -Compress
    Invoke-RestMethod "$Url/api/login" -Method Post -ContentType 'application/json' -Body $body -SessionVariable s -TimeoutSec 10 | Out-Null
    $script:Quotient.Session = $s; $script:Quotient.Url = $Url; $script:Quotient.User = $User; $script:Quotient.Cache = $null
    Get-QuotientStatus -Force
}

function Get-QuotientJson([string]$Path) {
    # Windows PowerShell 5.1 returns a top-level JSON array as ONE object; unroll it explicitly.
    $raw = (Invoke-WebRequest "$($script:Quotient.Url)$Path" -WebSession $script:Quotient.Session -TimeoutSec 10 -UseBasicParsing).Content
    @($raw | ConvertFrom-Json | ForEach-Object { $_ })
}

function Get-QuotientStatus([switch]$Force) {
    $q = $script:Quotient
    if (!$q.Session) { return @{ connected = $false } }
    if (!$Force -and $q.Cache -and ((Get-Date) - $q.CacheTime).TotalSeconds -lt 15) { return $q.Cache }
    try {
        $teams = Get-QuotientJson '/api/teams'
        $profile = Invoke-BwAction -Action profile
        $wanted = $profile.quotient.teamName
        $team = @($teams | Where-Object { $_.Name -eq $wanted -or $_.Name -eq $q.User })[0]
        if (!$team) { $team = $teams[0] }
        $services = Get-QuotientJson "/api/services/$($team.ID)"
        $round = 0
        $list = @(foreach ($s in $services) {
            $rounds = @($s.Last10Rounds)
            $hist = @(foreach ($r in $rounds) {
                $c = @($r.Checks | Where-Object { $_.ServiceName -eq $s.ServiceName })[0]
                if ([int]$r.ID -gt $round) { $round = [int]$r.ID }
                [ordered]@{ round = $r.ID; time = $r.StartTime; up = $(if ($c) { [bool]$c.Result } else { $null }) }
            })
            $last = @($hist | Where-Object { $null -ne $_.up } | Sort-Object { [int]$_.round } -Descending)[0]
            [ordered]@{ name = $s.ServiceName; uptime = [math]::Round(100 * [double]$s.Uptime, 1); slas = $s.SlaCount; up = $(if ($last) { $last.up } else { $null }); lastRound = $(if ($last) { $last.round } else { $null }); history = $hist }
        })
        $q.Cache = [ordered]@{ connected = $true; url = $q.Url; user = $q.User; team = $team.Name; teamId = $team.ID; round = $round; filter = $profile.quotient.serviceFilter; services = $list; time = (Get-Date).ToString('o') }
        $q.CacheTime = Get-Date
        $q.Cache
    } catch { @{ connected = $true; url = $q.Url; error = $_.Exception.Message } }
}

# ---------------------------------------------------------------- exports

function Get-ExportData {
    $st = Invoke-BwAction -Action state
    $cat = @{}; foreach ($c in $st.catalog) { $cat[$c.id] = $c }
    $rows = @(foreach ($r in @($st.latest.results | Where-Object { $_ -and $_.id })) {
        $c = $cat[$r.id]; if (!$c) { continue }
        [pscustomobject][ordered]@{
            Priority = $r.priority; Status = $r.status; Id = $r.id; Title = $c.title; Category = $c.category; Severity = $c.severity; Phase = $c.phase
            ScoringRisk = $c.scoring; Summary = $r.summary; Evidence = (@($r.items) -join ' || '); Attack = (@($c.attack) -join ' '); AutoFix = $c.canFix; Checked = $r.time
        }
    }) | Sort-Object @{ Expression = 'Priority'; Descending = $true }, Id
    @{ state = $st; rows = $rows }
}

function New-HtmlReport($Data) {
    $st = $Data.state; $enc = { param($s) [Net.WebUtility]::HtmlEncode("$s") }
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("<!doctype html><html><head><meta charset='utf-8'><title>Bulwark report $($st.host)</title><style>body{font:13px Segoe UI,Arial,sans-serif;margin:24px;color:#111}h1{font-size:20px}h2{font-size:15px;margin-top:24px;border-bottom:1px solid #ccc}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:4px 6px;vertical-align:top;text-align:left}th{background:#eee}.fail{color:#b00020;font-weight:600}.warn{color:#9a5b00;font-weight:600}.pass{color:#1b6e20}small{color:#555}</style></head><body>")
    [void]$sb.Append("<h1>Bulwark security report: $(& $enc $st.host)</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') by $(& $enc $st.user). Profile: $(& $enc $st.profile.name). Last scan: $(& $enc $st.latest.time). Posture: $($st.latest.summary.posture)% ($($st.latest.summary.pass) pass, $($st.latest.summary.fail) fail, $($st.latest.summary.warn) warn).</p>")
    [void]$sb.Append('<h2>Open findings by priority</h2><table><tr><th>Pri</th><th>Status</th><th>Finding</th><th>Evidence</th><th>Scoring risk of fix</th><th>ATT&amp;CK</th></tr>')
    foreach ($r in @($Data.rows | Where-Object { $_.Status -in 'fail', 'warn', 'error' })) {
        [void]$sb.Append("<tr><td>$($r.Priority)</td><td class='$($r.Status)'>$($r.Status)</td><td><b>$(& $enc $r.Title)</b><br><small>$(& $enc $r.Id) &middot; $(& $enc $r.Category) &middot; $($r.Severity)</small><br>$(& $enc $r.Summary)</td><td><small>$((& $enc $r.Evidence) -replace ' \|\| ','<br>')</small></td><td>$($r.ScoringRisk)</td><td>$(& $enc $r.Attack)</td></tr>")
    }
    [void]$sb.Append('</table><h2>Change journal</h2><table><tr><th>Time</th><th>User</th><th>Action</th><th>Check</th><th>Outcome</th><th>Detail</th></tr>')
    foreach ($j in @($st.journal | Sort-Object time -Descending)) {
        [void]$sb.Append("<tr><td>$(& $enc $j.time)</td><td>$(& $enc $j.user)</td><td>$($j.type)</td><td>$(& $enc $j.title)</td><td>$(& $enc $j.outcome)</td><td><small>$(& $enc $j.message)</small></td></tr>")
    }
    [void]$sb.Append('</table><h2>Passing controls</h2><ul>')
    foreach ($r in @($Data.rows | Where-Object Status -eq 'pass')) { [void]$sb.Append("<li class='pass'>$(& $enc $r.Title) <small>($(& $enc $r.Summary))</small></li>") }
    [void]$sb.Append('</ul></body></html>')
    $sb.ToString()
}

function New-IncidentReport([string[]]$Ids, $State) {
    $enc = { param($s) [Net.WebUtility]::HtmlEncode("$s") }
    $all = @(Get-BwAlerts -Last 1000)
    $sel = @($all | Where-Object { $Ids -contains $_.id } | Sort-Object { [datetime]$_.time })
    if (!$sel.Count) { throw 'None of the selected alerts were found.' }
    $p = $State.profile; $dc = $p.dc
    $first = [datetime]$sel[0].time; $last = [datetime]$sel[-1].time
    $journal = @($State.journal | Where-Object { $_.time -and [datetime]$_.time -ge $first.AddMinutes(-2) -and $_.type -in 'fix', 'auto', 'response', 'undo', 'rotate', 'dns-restore' } | Sort-Object { [datetime]$_.time })
    $ips = @($sel | ForEach-Object { $_.details.sourceIp } | Where-Object { $_ -and $_ -ne '-' } | Select-Object -Unique)
    $accts = @($sel | ForEach-Object { $_.details.user; $_.details.by; $_.details.account; $_.details.member } | Where-Object { $_ } | Select-Object -Unique)
    $techs = @($sel | ForEach-Object { $_.attack } | Where-Object { $_ } | Select-Object -Unique)
    $host_ = if ($State.latest.host) { $State.latest.host } else { $State.host }
    $sb = New-Object Text.StringBuilder
    [void]$sb.Append("<!doctype html><html><head><meta charset='utf-8'><title>Incident report - Team $($p.team)</title><style>body{font:13px 'Segoe UI',Arial,sans-serif;margin:28px;color:#111;max-width:900px}h1{font-size:20px;margin:0}h2{font-size:15px;margin-top:22px;border-bottom:1px solid #bbb;padding-bottom:3px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:4px 6px;text-align:left;vertical-align:top;font-size:12px}th{background:#eee}.fill{background:#fff8d6;border:1px dashed #c9a400;padding:6px;min-height:40px;margin:4px 0}.k{color:#555;width:170px}.crit{color:#b00020;font-weight:700}code{font-family:Consolas,monospace;font-size:11px;word-break:break-all}@media print{.fill{border-color:#999}}</style></head><body>")
    [void]$sb.Append("<h1>Incident report &ndash; Team $($p.team)</h1><p>Prepared $(Get-Date -Format 'yyyy-MM-dd HH:mm') (CST) &middot; System: $(& $enc $host_) ($(& $enc $dc.internalIp), public $(& $enc $dc.publicIp)), domain $(& $enc $dc.domain)</p>")
    [void]$sb.Append("<h2>1. Summary</h2><table><tr><td class='k'>What was detected</td><td>$(@($sel | ForEach-Object { & $enc $_.title }) -join '<br>')</td></tr><tr><td class='k'>First / last activity</td><td>$($first.ToString('yyyy-MM-dd HH:mm:ss')) &ndash; $($last.ToString('HH:mm:ss'))</td></tr><tr><td class='k'>Techniques (MITRE ATT&amp;CK)</td><td>$(& $enc ($techs -join ', '))</td></tr><tr><td class='k'>Source IP(s)</td><td>$(if ($ips.Count) { & $enc ($ips -join ', ') } else { '<div class=fill>From Security 4624/4625 or the firewall log</div>' })</td></tr><tr><td class='k'>Destination</td><td>$(& $enc $dc.internalIp) ($(& $enc $host_))</td></tr><tr><td class='k'>Accounts involved</td><td>$(if ($accts.Count) { & $enc ($accts -join ', ') } else { '<div class=fill></div>' })</td></tr></table><div class='fill'>Narrative: what happened, in two or three sentences.</div>")
    [void]$sb.Append('<h2>2. Timeline and indicators</h2><table><tr><th>Time</th><th>Severity</th><th>Event</th><th>Evidence</th></tr>')
    foreach ($a in $sel) {
        $ev = @($a.details.PSObject.Properties | Where-Object { "$($_.Value)" } | ForEach-Object { "<b>$(& $enc $_.Name)</b>: <code>$(& $enc $_.Value)</code>" }) -join '<br>'
        [void]$sb.Append("<tr><td>$(([datetime]$a.time).ToString('HH:mm:ss'))</td><td class='$(if ($a.severity -eq 'critical') { 'crit' })'>$($a.severity)</td><td>$(& $enc $a.title)<br><small>$(& $enc $a.rule) &middot; $(& $enc $a.attack)</small></td><td>$ev</td></tr>")
    }
    [void]$sb.Append('</table>')
    [void]$sb.Append("<h2>3. Impact</h2><div class='fill'>Services affected (DNS/WinRM scoring?), data accessed, accounts or passwords exposed.</div>")
    [void]$sb.Append('<h2>4. Containment and remediation performed</h2><table><tr><th>Time</th><th>By</th><th>Action</th><th>Result</th></tr>')
    foreach ($a in $sel | Where-Object response) { [void]$sb.Append("<tr><td>$(([datetime]$a.detected).ToString('HH:mm:ss'))</td><td>Bulwark Sentinel</td><td>Automatic response to: $(& $enc $a.title)</td><td>$(& $enc $a.response)</td></tr>") }
    foreach ($j in $journal) { [void]$sb.Append("<tr><td>$(([datetime]$j.time).ToString('HH:mm:ss'))</td><td>$(& $enc $j.user)</td><td>$(& $enc $(if ($j.title) { $j.title } else { $j.checkId }))</td><td>$(& $enc $j.outcome)$(if ($j.message) { ': ' + (& $enc $j.message) })</td></tr>") }
    if (!$journal.Count -and !@($sel | Where-Object response).Count) { [void]$sb.Append("<tr><td colspan=4><div class='fill'>List what you did: removed accounts, disabled tasks, blocked IPs, changed passwords (and PCR submissions).</div></td></tr>") }
    [void]$sb.Append('</table>')
    [void]$sb.Append("<h2>5. Root cause and further plan</h2><div class='fill'>How did the attacker get in (default password, exposed service, reused credential)? What will you monitor or change to prevent recurrence?</div>")
    [void]$sb.Append("<p style='color:#777;font-size:11px'>Generated by Bulwark from Sentinel alerts and the change journal on $(& $enc $host_). Times are the DC's local time.</p></body></html>")
    $sb.ToString()
}

function Get-Export([string]$Format, [string]$Ids) {
    $d = Get-ExportData
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    switch ($Format) {
        'ir' { $body = New-IncidentReport @($Ids -split ',' | Where-Object { $_ }) $d.state; $type = 'text/html'; $name = "incident-report-$stamp.html" }
        'csv' { $body = ($d.rows | ConvertTo-Csv -NoTypeInformation) -join "`r`n"; $type = 'text/csv'; $name = "bulwark-findings-$stamp.csv" }
        'html' { $body = New-HtmlReport $d; $type = 'text/html'; $name = "bulwark-report-$stamp.html" }
        default { $body = ([ordered]@{ exported = (Get-Date).ToString('o'); host = $d.state.host; profile = $d.state.profile; scan = $d.state.latest; catalog = $d.state.catalog; journal = $d.state.journal; baselines = $d.state.baselines; quotient = (Get-QuotientStatus) } | ConvertTo-Json -Depth 14); $type = 'application/json'; $name = "bulwark-export-$stamp.json" }
    }
    if (!(Test-Path $exports)) { New-Item -ItemType Directory -Path $exports -Force | Out-Null }
    [IO.File]::WriteAllText((Join-Path $exports $name), $body, (New-Object Text.UTF8Encoding($false)))
    @{ body = $body; type = $type; name = $name }
}

# ---------------------------------------------------------------- HTTP plumbing
# A raw TCP listener bound to 127.0.0.1 only. (HttpListener/http.sys would hold the port open on every
# interface, and http.sys cannot be narrowed globally without affecting WinRM, which is scored.)

$script:Reasons = @{ 200 = 'OK'; 400 = 'Bad Request'; 401 = 'Unauthorized'; 403 = 'Forbidden'; 404 = 'Not Found'; 405 = 'Method Not Allowed'; 500 = 'Internal Server Error' }

function Send-Response($Ctx, [int]$Status, [string]$Body, [string]$Type = 'application/json', [string]$FileName) {
    $buf = [Text.Encoding]::UTF8.GetBytes($Body)
    $h = "HTTP/1.1 $Status $($script:Reasons[$Status])`r`nContent-Type: $Type; charset=utf-8`r`nContent-Length: $($buf.Length)`r`nConnection: close`r`n" +
        "Cache-Control: no-store`r`nX-Content-Type-Options: nosniff`r`nX-Frame-Options: DENY`r`nReferrer-Policy: no-referrer`r`n" +
        "Content-Security-Policy: default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:`r`n"
    if ($FileName) { $h += "Content-Disposition: attachment; filename=`"$FileName`"`r`n" }
    $hb = [Text.Encoding]::ASCII.GetBytes($h + "`r`n")
    $Ctx.Stream.Write($hb, 0, $hb.Length); $Ctx.Stream.Write($buf, 0, $buf.Length); $Ctx.Stream.Flush()
}

function Send-Json($Ctx, $Object, [int]$Status = 200) { Send-Response $Ctx $Status ($Object | ConvertTo-Json -Depth 14 -Compress) }

function Read-Request($Client) {
    $Client.ReceiveTimeout = 15000
    $stream = $Client.GetStream()
    $ms = New-Object IO.MemoryStream; $buf = New-Object byte[] 8192; $headerEnd = -1; $text = ''
    while ($headerEnd -lt 0) {
        $n = $stream.Read($buf, 0, $buf.Length); if ($n -le 0) { return $null }
        $ms.Write($buf, 0, $n)
        $text = [Text.Encoding]::ASCII.GetString($ms.ToArray()); $headerEnd = $text.IndexOf("`r`n`r`n")
        if ($ms.Length -gt 65536) { return $null }
    }
    $lines = $text.Substring(0, $headerEnd) -split "`r`n"
    $parts = $lines[0] -split ' '
    $headers = @{}
    foreach ($l in @($lines | Select-Object -Skip 1)) { $i = $l.IndexOf(':'); if ($i -gt 0) { $headers[$l.Substring(0, $i).Trim().ToLower()] = $l.Substring($i + 1).Trim() } }
    $all = $ms.ToArray(); $bodyStart = $headerEnd + 4
    $len = 0; if ($headers['content-length']) { $len = [int]$headers['content-length'] }
    if ($len -gt 1MB) { throw 'Request body too large.' }
    $body = New-Object IO.MemoryStream
    if ($all.Length -gt $bodyStart) { $body.Write($all, $bodyStart, $all.Length - $bodyStart) }
    while ($body.Length -lt $len) { $n = $stream.Read($buf, 0, $buf.Length); if ($n -le 0) { break }; $body.Write($buf, 0, $n) }
    $target = $parts[1]; $q = @{}; $path = $target
    $qi = $target.IndexOf('?')
    if ($qi -ge 0) {
        $path = $target.Substring(0, $qi)
        foreach ($kv in $target.Substring($qi + 1) -split '&') {
            $p = $kv -split '=', 2
            if ($p[0]) { $q[[Uri]::UnescapeDataString($p[0])] = $(if ($p.Count -gt 1) { [Uri]::UnescapeDataString($p[1].Replace('+', ' ')) } else { '' }) }
        }
    }
    @{ Method = $parts[0]; Path = $path; Query = $q; Headers = $headers; Body = [Text.Encoding]::UTF8.GetString($body.ToArray()); Stream = $stream }
}

$web = Join-Path $root 'web'
$static = @{ '/app.js' = 'application/javascript'; '/app2.js' = 'application/javascript'; '/app3.js' = 'application/javascript'; '/app4.js' = 'application/javascript'; '/app5.js' = 'application/javascript'; '/app6.js' = 'application/javascript'; '/app.css' = 'text/css' }

$listener = New-Object Net.Sockets.TcpListener([Net.IPAddress]::Loopback, $Port)
$listener.Start()
$url = "http://localhost:$Port/?t=$token"
try { if (!(Test-Path $exports)) { New-Item -ItemType Directory -Path $exports -Force | Out-Null }; [IO.File]::WriteAllText((Join-Path (Split-Path $exports) 'console-url.txt'), $url) } catch {}
Write-Host ''
Write-Host '  Bulwark defense console' -ForegroundColor Cyan
Write-Host "  $url" -ForegroundColor Green
Write-Host '  Bound to 127.0.0.1 only. Close this window or press Ctrl+C to stop.'
Write-Host ''
if (!$NoBrowser) { try { Start-Process $url } catch { Write-Host 'Open the URL above in Edge.' } }

try {
    while ($true) {
        while (!$listener.Pending()) { Start-Sleep -Milliseconds 150 }
        $client = $listener.AcceptTcpClient()
        $ctx = $null
        try {
            if (![Net.IPAddress]::IsLoopback($client.Client.RemoteEndPoint.Address)) { continue }
            $ctx = Read-Request $client
            if (!$ctx) { continue }
            $path = $ctx.Path; $method = $ctx.Method
            $hostHeader = ("$($ctx.Headers['host'])" -split ':')[0]
            if ($hostHeader -notin 'localhost', '127.0.0.1') { Send-Response $ctx 403 '{"error":"bad host"}'; continue }
            if ($path -eq '/' -or $path -eq '/index.html') {
                if ($ctx.Query['t'] -ne $token) { Send-Response $ctx 403 '<p>Open the tokenised URL printed in the Bulwark window.</p>' 'text/html'; continue }
                $html = [IO.File]::ReadAllText((Join-Path $web 'index.html')).Replace('__TOKEN__', $token)
                if ($Preview) { $html = $html.Replace('<body ', '<body data-preview="1" ') }
                Send-Response $ctx 200 $html 'text/html'; continue
            }
            if ($static.ContainsKey($path)) { Send-Response $ctx 200 ([IO.File]::ReadAllText((Join-Path $web $path.TrimStart('/')))) $static[$path]; continue }
            if (!$path.StartsWith('/api/')) { Send-Response $ctx 404 '{"error":"not found"}'; continue }
            if ($ctx.Headers['x-bulwark-token'] -ne $token -and $ctx.Query['t'] -ne $token) { Send-Response $ctx 401 '{"error":"missing token"}'; continue }
            $body = if ($method -eq 'POST' -and $ctx.Body) { $ctx.Body } else { '{}' }
            Write-Host ("{0} {1} {2}" -f (Get-Date -Format 'HH:mm:ss'), $method, $path)
            if ($Preview -and ($path -match '^/api/(scan|fix|undo|probe|baseline|session|ack|sentinel|gpo|live|respond|rotate-preview|rotate|tools|dns|admins|evict)$' -or ($path -eq '/api/diff' -and $body -match 'live') -or ($path -match '^/api/(testimo|deepscan)$' -and $body -notmatch '"op"\s*:\s*"(results|status)"'))) { Send-Json $ctx @{ error = 'Preview mode is read-only. Run Bulwark elevated on the DC to scan or change anything.' } 403; continue }
            switch -Regex ($path) {
                '^/api/(state|scan|fix|undo|probe|baseline|diff|session|scan-get|alerts|ack|sentinel|gpo|live|respond|rotate-preview|rotate|testimo|tools|dns|admins|evict|deepscan)$' {
                    if ($Matches[1] -notin 'state', 'alerts' -and $method -ne 'POST') { Send-Response $ctx 405 '{"error":"POST required"}'; break }
                    Send-Json $ctx (Invoke-BwAction -Action $Matches[1] -ArgsJson $body); break
                }
                '^/api/quotient$' { Send-Json $ctx (Get-QuotientStatus); break }
                '^/api/quotient/connect$' {
                    $a = $body | ConvertFrom-Json
                    try { Send-Json $ctx (Connect-Quotient $a.url $a.username $a.password) } catch { Send-Json $ctx @{ connected = $false; error = "Login failed: $($_.Exception.Message)" } }
                    break
                }
                '^/api/quotient/disconnect$' { $script:Quotient.Session = $null; Send-Json $ctx @{ connected = $false }; break }
                '^/api/testimo-report$' {
                    $st = Get-BwTestimoStatus
                    if (!$st.report -or !(Test-Path -LiteralPath $st.report)) { Send-Response $ctx 404 '{"error":"no Testimo report yet"}'; break }
                    Send-Response $ctx 200 ([IO.File]::ReadAllText($st.report)) 'text/html' (Split-Path $st.report -Leaf); break
                }
                '^/api/export$' { $e = Get-Export $ctx.Query['fmt'] $ctx.Query['ids']; Send-Response $ctx 200 $e.body $e.type $e.name; break }
                default { Send-Response $ctx 404 '{"error":"unknown endpoint"}' }
            }
        } catch {
            Write-Host "  error: $($_.Exception.Message)" -ForegroundColor Red
            if ($ctx) { try { Send-Json $ctx @{ error = $_.Exception.Message } 500 } catch {} }
        } finally { try { $client.Close() } catch {} }
    }
} finally { $listener.Stop() }
