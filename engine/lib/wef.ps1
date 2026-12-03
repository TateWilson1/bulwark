# Member-server monitoring: Windows Event Forwarding with this DC as the collector (docs/member-monitoring.md).
# Members push a filtered set of their events over WinRM (5985, Kerberos, machine accounts) into ForwardedEvents, and
# Sentinel runs them through the same rules as the DC's own logs. Nothing listens on the members and nothing is pulled.

$script:BwWefSub = 'Bulwark-Members'
$script:BwWefLogBytes = 134217728   # ForwardedEvents size (128 MB)

# What members send. Each optional channel is its own query: a member without Sysmon must not lose the rest.
function Get-BwWefQuery {
    $ids = { param([int[]]$n) '(' + (($n | ForEach-Object { "EventID=$_" }) -join ' or ') + ')' }
    $q = @(
        @(
            "<Select Path=`"Security`">*[System[$(& $ids @(4688, 4720, 4724, 4726, 4732, 4697, 4698, 4702, 1102, 4719, 4625))]]</Select>",
            "<Select Path=`"Security`">*[System[(EventID=4624)]] and *[EventData[Data[@Name='LogonType']='3' or Data[@Name='LogonType']='10']]</Select>",
            "<Select Path=`"System`">*[System[$(& $ids @(7045, 104, 7040))]]</Select>",
            "<Select Path=`"System`">*[System[Provider[@Name='Service Control Manager'] and (EventID=7036)]] and *[EventData[Data[@Name='param1']='Windows Defender Firewall' or Data[@Name='param1']='Base Filtering Engine' or Data[@Name='param1']='Microsoft Defender Antivirus Service']]</Select>",
            "<Select Path=`"Microsoft-Windows-PowerShell/Operational`">*[System[(EventID=4104)]]</Select>"
        ),
        @("<Select Path=`"Microsoft-Windows-Windows Defender/Operational`">*[System[$(& $ids @(1116, 1117, 5001, 5007, 5013, 1121, 1122))]]</Select>"),
        @("<Select Path=`"Microsoft-Windows-Windows Firewall With Advanced Security/Firewall`">*[System[$(& $ids @(2003, 2082, 2004, 2097))]]</Select>"),
        @("<Select Path=`"Microsoft-Windows-Sysmon/Operational`">*[System[$(& $ids @(1, 3, 4, 6, 8, 10, 11, 12, 13, 16, 17, 18, 19, 20, 21, 25))]]</Select>")
    )
    $i = 0
    '<QueryList>' + (($q | ForEach-Object { "<Query Id=`"$i`">$($_ -join '')</Query>"; $i++ }) -join '') + '</QueryList>'
}

function Get-BwWefSubscriptionXml {
    # Source-initiated, Domain Computers only (domain controllers are not in that group), HTTP 5985 with Kerberos. Events are
    # sent within 15 s; a heartbeat every minute lets Sentinel notice a member that went quiet.
    @"
<Subscription xmlns="http://schemas.microsoft.com/2006/03/windows/events/subscription">
  <SubscriptionId>$($script:BwWefSub)</SubscriptionId>
  <SubscriptionType>SourceInitiated</SubscriptionType>
  <Description>Bulwark: member servers send their security events to this DC for Sentinel. Created by your team.</Description>
  <Enabled>true</Enabled>
  <Uri>http://schemas.microsoft.com/wbem/wsman/1/windows/EventLog</Uri>
  <ConfigurationMode>Custom</ConfigurationMode>
  <Delivery Mode="Push"><Batching><MaxItems>50</MaxItems><MaxLatencyTime>15000</MaxLatencyTime></Batching><PushSettings><Heartbeat Interval="60000"/></PushSettings></Delivery>
  <Query><![CDATA[$(Get-BwWefQuery)]]></Query>
  <ReadExistingEvents>false</ReadExistingEvents>
  <TransportName>HTTP</TransportName>
  <ContentFormat>Events</ContentFormat>
  <Locale Language="en-US"/>
  <LogFile>ForwardedEvents</LogFile>
  <PublisherName>Microsoft-Windows-EventCollector</PublisherName>
  <AllowedSourceNonDomainComputers></AllowedSourceNonDomainComputers>
  <AllowedSourceDomainComputers>O:NSG:NSD:(A;;GA;;;DC)(A;;GA;;;NS)</AllowedSourceDomainComputers>
</Subscription>
"@
}

function Get-BwWefSubscriptionCurrent {
    $ErrorActionPreference = 'SilentlyContinue'   # native stderr (e.g. "subscription not found") must not throw under Stop
    # The live subscription as XML text, or $null when it does not exist (or the collector service is not running).
    $out = & wecutil.exe gs $script:BwWefSub /f:xml 2>$null
    if ($LASTEXITCODE -ne 0 -or !$out) { return $null }
    ($out -join "`r`n")
}

function Test-BwWefSubscriptionMatches([string]$Xml) {
    try { $x = [xml]$Xml } catch { return $false }
    $norm = { param($s) ("$s" -replace '\s+', '') }
    "$($x.Subscription.Enabled)" -eq 'true' -and (& $norm $x.Subscription.Query.'#cdata-section') -eq (& $norm (Get-BwWefQuery)) -and "$($x.Subscription.SubscriptionType)" -eq 'SourceInitiated'
}

function Get-BwWefLogInfo {
    $ErrorActionPreference = 'SilentlyContinue'   # native stderr (e.g. "subscription not found") must not throw under Stop
    $r = @{ enabled = $false; maxSize = 0 }
    foreach ($l in @(& wevtutil.exe gl ForwardedEvents 2>$null)) {
        if ($l -match '^\s*enabled:\s*(\w+)') { $r.enabled = $Matches[1] -eq 'true' }
        if ($l -match '^\s*maxSize:\s*(\d+)') { $r.maxSize = [int64]$Matches[1] }
    }
    $r
}

function Get-BwWefSources {
    $ErrorActionPreference = 'SilentlyContinue'   # native stderr (e.g. "subscription not found") must not throw under Stop
    # Members known to the subscription, from "wecutil gr": host, runtime status, last error and last heartbeat (local time).
    if ("$((Get-Service Wecsvc -ErrorAction SilentlyContinue).Status)" -ne 'Running') { return @() }   # not set up: no wecutil call
    $out = @(& wecutil.exe gr $script:BwWefSub 2>$null)
    if ($LASTEXITCODE -ne 0) { return @() }
    $list = New-Object System.Collections.ArrayList; $cur = $null; $inSources = $false
    foreach ($l in $out) {
        if ($l -match '^\s*EventSources:') { $inSources = $true; continue }
        if (!$inSources -or !$l.Trim()) { continue }
        # A source is a bare host name (no colon); its properties follow as "Name: value".
        if ($l -notmatch ':') { $cur = [ordered]@{ host = $l.Trim(); status = ''; lastError = ''; lastHeartbeat = $null }; [void]$list.Add($cur); continue }
        if ($cur -and $l -match '^\s*(RunTimeStatus|LastError|LastHeartbeatTime):\s*(.*)$') {
            switch ($Matches[1]) {
                'RunTimeStatus' { $cur.status = $Matches[2].Trim() }
                'LastError' { $cur.lastError = $Matches[2].Trim() }
                'LastHeartbeatTime' { $t = [datetime]::MinValue; if ([datetime]::TryParse($Matches[2].Trim(), [ref]$t)) { $cur.lastHeartbeat = $t } }
            }
        }
    }
    @($list)
}

function Get-BwWefStatus {
    $svc = Get-CimInstance Win32_Service -Filter "Name='Wecsvc'" -ErrorAction SilentlyContinue
    $log = Get-BwWefLogInfo
    $cur = if ($svc -and $svc.State -eq 'Running') { Get-BwWefSubscriptionCurrent } else { $null }
    [ordered]@{ service = "$($svc.State)"; startMode = "$($svc.StartMode)"; logEnabled = $log.enabled; logMax = $log.maxSize
        subscription = [bool]$cur; current = $(if ($cur) { Test-BwWefSubscriptionMatches $cur } else { $false }); sources = @(if ($cur) { Get-BwWefSources }) }
}

function Install-BwWefCollector($Ctx) {
    # Every step records the prior state first, so Undo puts the collector back exactly as it was.
    $undo = @()
    $svc = Get-CimInstance Win32_Service -Filter "Name='Wecsvc'"
    if (!$svc) { throw 'The Windows Event Collector service (Wecsvc) is missing on this DC.' }
    if ($svc.StartMode -ne 'Auto' -or $svc.State -ne 'Running') { $undo += Set-BwServiceState -Name 'Wecsvc' -StartType Automatic -Status Running }
    $acl = Get-BwWsmanUrlAcl
    if ($acl.reserved -and !$acl.wec -and $acl.sddl) {
        $rec = Register-BwUndo ([ordered]@{ kind = 'urlacl'; url = $script:BwWsmanUrl; old = $acl.sddl })
        Set-BwWsmanUrlAcl "D:(A;;GX;;;$($script:BwWinRmSid))(A;;GX;;;$($script:BwWecSid))"; $undo += Complete-BwUndo $rec
    }
    $log = Get-BwWefLogInfo
    if (!$log.enabled) {
        $rec = Register-BwUndo ([ordered]@{ kind = 'evtenabled'; log = 'ForwardedEvents'; old = 'false' })
        Invoke-BwNative 'wevtutil.exe' @('sl', 'ForwardedEvents', '/e:true'); $undo += Complete-BwUndo $rec
    }
    if ($log.maxSize -lt $script:BwWefLogBytes) {
        $rec = Register-BwUndo ([ordered]@{ kind = 'evtlog'; log = 'ForwardedEvents'; old = $log.maxSize })
        Invoke-BwNative 'wevtutil.exe' @('sl', 'ForwardedEvents', "/ms:$($script:BwWefLogBytes)"); $undo += Complete-BwUndo $rec
    }
    $cur = Get-BwWefSubscriptionCurrent
    if (!$cur -or !(Test-BwWefSubscriptionMatches $cur)) {
        $rec = Register-BwUndo ([ordered]@{ kind = 'wef-sub'; name = $script:BwWefSub; old = $cur })
        if ($cur) { Invoke-BwNative 'wecutil.exe' @('ds', $script:BwWefSub) }
        Set-BwWefSubscription (Get-BwWefSubscriptionXml)
        $undo += Complete-BwUndo $rec
    }
    @($undo | Where-Object { $_ })
}

# Known Server 2016+ issue: WinRM and the Event Collector run in separate service hosts, and the http.sys reservation for the
# WinRM address must include both, or members cannot deliver. Server 2022 already includes Wecsvc (seen in the lab). WinRM on
# the DC is SCORED: this only adds the collector's service SID next to WinRM's, records the old SDDL for Undo, and runs inside
# the fix's scoring guard.
$script:BwWsmanUrl = 'http://+:5985/wsman/'
$script:BwWinRmSid = 'S-1-5-80-569256582-2953403351-2909559716-1301513147-412116970'
$script:BwWecSid = 'S-1-5-80-4059739203-877974739-1245631912-527174227-2996563517'
function Get-BwWsmanUrlAcl {
    $ErrorActionPreference = 'SilentlyContinue'   # native stderr (e.g. "subscription not found") must not throw under Stop
    $o = @(& netsh.exe http show urlacl "url=$($script:BwWsmanUrl)" 2>$null) -join "`n"
    [ordered]@{ reserved = $o -match [regex]::Escape($script:BwWsmanUrl); wec = $o -match '(?i)NT SERVICE\Wecsvc' -or $o -match $script:BwWecSid; sddl = [regex]::Match($o, 'SDDL:\s*(\S+)').Groups[1].Value }
}
function Set-BwWsmanUrlAcl([string]$Sddl) {
    Invoke-BwNative 'netsh.exe' @('http', 'delete', 'urlacl', "url=$($script:BwWsmanUrl)")
    Invoke-BwNative 'netsh.exe' @('http', 'add', 'urlacl', "url=$($script:BwWsmanUrl)", "sddl=$Sddl")
}
function Undo-BwWsmanUrlAcl($R) { if ($R.old) { Set-BwWsmanUrlAcl "$($R.old)" } }

function Set-BwWefSubscription([string]$Xml) {
    $f = Join-Path ([IO.Path]::GetTempPath()) "bulwark-wef-$([guid]::NewGuid().ToString('N').Substring(0, 8)).xml"
    try { [IO.File]::WriteAllText($f, $Xml, (New-Object Text.UTF8Encoding($false))); Invoke-BwNative 'wecutil.exe' @('cs', $f) }
    finally { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
}

function Undo-BwWefSubscription($R) {
    $ErrorActionPreference = 'SilentlyContinue'   # native stderr (e.g. "subscription not found") must not throw under Stop
    & wecutil.exe ds $R.name 2>&1 | Out-Null   # absent already is fine
    if ($R.old) { Set-BwWefSubscription "$($R.old)" }
}

# Members expected to report: enabled domain computers (not DCs) that logged on to the domain in the last 30 days.
function Get-BwWefExpectedMembers {
    $cut = (Get-Date).AddDays(-30).ToFileTime()
    @(Get-ADComputer -Filter "Enabled -eq `$true -and primaryGroupID -eq 515" -Properties lastLogonTimestamp, DNSHostName -ErrorAction SilentlyContinue |
            Where-Object { [int64]"$($_.lastLogonTimestamp)" -ge $cut } | ForEach-Object { [pscustomobject]@{ name = $_.Name; fqdn = "$($_.DNSHostName)" } })
}
