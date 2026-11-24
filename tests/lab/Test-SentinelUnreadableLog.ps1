<#
  Lab only, runs IN the AD guest as Administrator. Makes one log Sentinel reads (DNS Server audit) unreadable for
  Administrators, creates DNS records while it is unreadable, and checks that Sentinel reports the collection gap, does not
  move its bookmark, and reads every one of those events once access is back. The log's original access list is restored.
  Uses a separate data folder; auto-responses are switched off for the test.
#>
param([string]$Root = 'C:\Bulwark')
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$out = 'C:\BulwarkSoak\sentinel-log.log'; New-Item -ItemType Directory C:\BulwarkSoak -Force | Out-Null; Remove-Item $out -ErrorAction SilentlyContinue
function L([string]$s) { Add-Content $out "$((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))Z $s" }
$pass = 0; $fail = 0
function T([string]$Name, [bool]$Ok, [string]$Detail) { if ($Ok) { $script:pass++; L "PASS $Name" } else { $script:fail++; L "FAIL $Name :: $Detail" } }
Import-Module DnsServer
$env:BULWARK_DATA = 'C:\ProgramData\BulwarkSentinelTest'
Remove-Item $env:BULWARK_DATA -Recurse -Force -ErrorAction SilentlyContinue
Import-Module "$Root\engine\Bulwark.psd1" -Force -DisableNameChecking
$m = Get-Module Bulwark
& $m { $c = Get-BwSentinelConfig; foreach ($k in @($c.Keys)) { if ($c[$k] -is [bool]) { $c[$k] = $false } elseif ($c[$k] -is [int]) { $c[$k] = 0 } }; $script:TestCfg = $c; function script:Get-BwSentinelConfig { $script:TestCfg } }

$ch = 'Microsoft-Windows-DNSServer/Audit'; $zone = 'ad.ccdc.test'
$key = "$ch|515,516,519,520"
$orig = ((& wevtutil.exe gl $ch) | Select-String '^channelAccess:').ToString().Split(':', 2)[1].Trim()
L "original channel access: $orig"
$names = @()
function New-Rec([string]$n) { Add-DnsServerResourceRecordA -ZoneName $zone -Name $n -IPv4Address 192.0.2.99; $script:names += $n }
try {
    New-Rec "bwsent-0-$(Get-Random -Maximum 9999)"
    $null = & $m { Invoke-BwSentinelPass }
    $bm0 = [int64](& $m { Read-BwJson (Get-BwPath 'sentinel-state.json') }).bookmarks.$key
    L "pass 0: bookmark for $ch = $bm0"
    # Deny read to Administrators (SYSTEM keeps access, so the real Sentinel task is unaffected).
    $deny = $orig -replace '^(O:[^D]*D:)', '$1(D;;0x1;;;BA)'
    & wevtutil.exe sl $ch "/ca:$deny"
    $canRead = try { Get-WinEvent -LogName $ch -MaxEvents 1 -ErrorAction Stop | Out-Null; $true } catch { $false }
    L "log locked (Administrators denied read): readable now = $canRead"
    1..5 | ForEach-Object { New-Rec "bwsent-$_-$(Get-Random -Maximum 9999)" }
    $p1 = & $m { Invoke-BwSentinelPass }
    $bm1 = [int64](& $m { Read-BwJson (Get-BwPath 'sentinel-state.json') }).bookmarks.$key
    $st1 = & $m { Get-BwSentinelStatus }
    L "pass 1 (locked): bookmark $bm1; collection: $(@($p1.heartbeat.collection) -join ' / '); collectionHealthy=$($st1.collectionHealthy)"
    T 'unreadable log is reported as a collection issue (not silently "no events")' ([bool]@(@($p1.heartbeat.collection) -match [regex]::Escape($ch)).Count) "collection: $(@($p1.heartbeat.collection) -join ' / ')"
    T 'bookmark does not move while the log is unreadable' ($bm1 -eq $bm0) "bm0=$bm0 bm1=$bm1"
    T 'status shows collection unhealthy (separate from liveness)' ($st1.collectionHealthy -eq $false) "collectionHealthy=$($st1.collectionHealthy)"
    T 'a SENTINEL-COLLECTION alert was raised' (@($p1.alerts | Where-Object rule -eq 'SENTINEL-COLLECTION').Count -gt 0) 'no alert'
} finally {
    & wevtutil.exe sl $ch "/ca:$orig"
    L "channel access restored: $(((& wevtutil.exe gl $ch) | Select-String '^channelAccess:').ToString().Split(':', 2)[1].Trim() -eq $orig)"
}
$p2 = & $m { Invoke-BwSentinelPass }
$bm2 = [int64](& $m { Read-BwJson (Get-BwPath 'sentinel-state.json') }).bookmarks.$key
$seen = @($p2.alerts | Where-Object { $_.rule -match 'DNS' } | ForEach-Object { "$($_.title) $($_.details | ConvertTo-Json -Compress)" })
$missed = @($names | Select-Object -Skip 1 | Where-Object { $n = $_; !@($seen | Where-Object { $_ -match [regex]::Escape($n) }).Count })
L "pass 2 (restored): bookmark $bm2; DNS alerts: $($seen.Count); collection: $(@($p2.heartbeat.collection) -join ' / ')"
T 'after access is back, every record created while locked is read (nothing skipped)' ($bm2 -gt $bm1 -and !$missed.Count) "bm1=$bm1 bm2=$bm2 missed: $($missed -join ', ')"
T 'collection healthy again' ((& $m { Get-BwSentinelStatus }).collectionHealthy -eq $true -or !@($p2.heartbeat.collection | Where-Object { $_ -match [regex]::Escape($ch) }).Count) "collection: $(@($p2.heartbeat.collection) -join ' / ')"
foreach ($n in $names) { Remove-DnsServerResourceRecord -ZoneName $zone -Name $n -RRType A -Force -ErrorAction SilentlyContinue }
Remove-Module Bulwark; Remove-Item $env:BULWARK_DATA -Recurse -Force -ErrorAction SilentlyContinue
L "SUMMARY pass=$pass fail=$fail"
