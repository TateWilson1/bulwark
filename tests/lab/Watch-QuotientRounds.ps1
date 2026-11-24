<#
  Lab only: records every Quotient scoring round for the AD checks while Bulwark is exercised on the DC.
  Writes rounds.csv (round, start time UTC, per-check result and error) next to this script until stop.flag appears
  or -Minutes elapse. Uses the team login in state\secrets (DPAPI).
#>
param([int]$Minutes = 90, [string]$Filter = 'Windows AD')
$ErrorActionPreference = 'Continue'
$here = $PSScriptRoot
$lab = Split-Path -Parent $here
$out = Join-Path $here 'rounds.csv'
$stop = Join-Path $here 'stop.flag'
Remove-Item $stop -ErrorAction SilentlyContinue
$c = Import-Clixml (Join-Path $lab 'state\secrets\quotient-team1.clixml')
$base = 'http://192.168.126.2'
function Connect { Invoke-RestMethod "$base/api/login" -Method Post -ContentType 'application/json' -Body (@{ username = $c.UserName; password = $c.GetNetworkCredential().Password } | ConvertTo-Json -Compress) -SessionVariable s -TimeoutSec 10 | Out-Null; $s }
$sess = Connect
$seen = @{}
if (!(Test-Path $out)) { 'round,startUtc,service,result,error' | Set-Content $out }
$end = (Get-Date).AddMinutes($Minutes)
while ((Get-Date) -lt $end -and !(Test-Path $stop)) {
    try {
        $svc = @((Invoke-WebRequest "$base/api/services/1" -WebSession $sess -UseBasicParsing -TimeoutSec 15).Content | ConvertFrom-Json | ForEach-Object { $_ })
        $byRound = @{}
        foreach ($x in @($svc | Where-Object { $_.ServiceName -like "$Filter*" })) {
            foreach ($r in @($x.Last10Rounds)) {
                $ck = @($r.Checks | Where-Object { $_.ServiceName -eq $x.ServiceName })[0]
                if (!$ck) { continue }
                $k = "$($r.ID)|$($x.ServiceName)"
                if ($seen[$k]) { continue }
                # A round is final once a newer round exists; record only those so in-progress results are not frozen.
                $newest = ($x.Last10Rounds | ForEach-Object { [int]$_.ID } | Measure-Object -Maximum).Maximum
                if ([int]$r.ID -ge $newest) { continue }
                $seen[$k] = 1
                $err = ("$($ck.Error)" -replace '[\r\n,]', ' ').Trim()
                if ($err.Length -gt 160) { $err = $err.Substring(0, 160) }
                Add-Content $out ("{0},{1},{2},{3},{4}" -f $r.ID, ([datetime]$r.StartTime).ToUniversalTime().ToString('s'), $x.ServiceName, $(if ($ck.Result) { 'UP' } else { 'DOWN' }), $err)
            }
        }
    } catch { try { $sess = Connect } catch {} }
    Start-Sleep -Seconds 15
}
