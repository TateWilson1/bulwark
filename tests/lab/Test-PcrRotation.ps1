<#
  Lab only, runs on the LAPTOP. Rotates every account on the scorer's credential list with Bulwark (explicit acknowledgement,
  as the team would have to), submits the CSV to Quotient PCR right away, and records the timestamps so the scoring rounds
  (Watch-QuotientRounds.ps1) show how long the scorer used stale passwords. Keeps state\secrets\ad-credlist.clixml current.
#>
$ErrorActionPreference = 'Stop'
$lab = 'C:\Users\Steve\Documents\CCDC-VMware-Lab'
$log = Join-Path $lab 'bulwark-test\pcr-test.log'
function W([string]$s) { $l = "$((Get-Date).ToUniversalTime().ToString('HH:mm:ss.fff'))Z $s"; Add-Content $log $l; Write-Host $l }
$vmrun = Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Workstation\vmrun.exe'; $vmx = "$lab\vms\ad\ad.vmx"
$cred = Import-Clixml "$lab\state\secrets\ad-admin.clixml"; $auth = @('-T', 'ws', '-gu', $cred.UserName, '-gp', $cred.GetNetworkCredential().Password)
$users = @((Import-Clixml "$lab\state\secrets\ad-credlist.clixml") | ForEach-Object UserName)
Set-Content $log "PCR rotation test $((Get-Date).ToUniversalTime().ToString('o'))"
# Log in to Quotient first so the PCR submission is a single request after the rotation.
$c = Import-Clixml "$lab\state\secrets\quotient-team1.clixml"
Invoke-RestMethod 'http://192.168.126.2/api/login' -Method Post -ContentType 'application/json' -Body (@{ username = $c.UserName; password = $c.GetNetworkCredential().Password } | ConvertTo-Json -Compress) -SessionVariable q -TimeoutSec 10 | Out-Null
$list = ($users | ForEach-Object { "'$_'" }) -join ','
$guest = "Import-Module C:\Bulwark\engine\Bulwark.psd1 -DisableNameChecking; `$t0 = (Get-Date).ToUniversalTime().ToString('HH:mm:ss.fff'); `$r = Invoke-BwPasswordRotation -Users @($list) -Acknowledge @($list); `$t1 = (Get-Date).ToUniversalTime().ToString('HH:mm:ss.fff'); Copy-Item `$r.file C:\BulwarkSoak\pcr.csv -Force; Set-Content C:\BulwarkSoak\pcr-times.txt ""rotation start `${t0}Z end `${t1}Z count `$(`$r.count) outcome `$(`$r.outcome) excluded `$(@(`$r.excluded).Count)"""
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($guest))
W "rotating $($users.Count) scorer-list account(s) on the DC: $($users -join ', ')"
& $vmrun @auth runProgramInGuest $vmx 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -ExecutionPolicy Bypass -EncodedCommand $enc | Out-Null
$csv = Join-Path $env:TEMP 'bw-pcr.csv'; $tt = Join-Path $env:TEMP 'bw-pcr-times.txt'
& $vmrun @auth CopyFileFromGuestToHost $vmx 'C:\BulwarkSoak\pcr.csv' $csv
W "guest: $((& $vmrun @auth CopyFileFromGuestToHost $vmx 'C:\BulwarkSoak\pcr-times.txt' $tt) | Out-Null; Get-Content $tt)"
$rows = @(Get-Content $csv | Where-Object { $_ -match ',' } | ForEach-Object { $i = $_.IndexOf(','); [pscustomobject]@{ u = $_.Substring(0, $i); p = $_.Substring($i + 1) } })
$body = @{ team_id = '1'; credlist_id = 'ad-users.credlist'; usernames = @($rows.u); passwords = @($rows.p) } | ConvertTo-Json -Compress
$r = Invoke-RestMethod 'http://192.168.126.2/api/pcrs/submit' -Method Post -ContentType 'application/json' -Body $body -WebSession $q -TimeoutSec 15
W "PCR submitted for $($rows.Count) row(s): $($r | ConvertTo-Json -Compress)"
$new = foreach ($u in $users) { $row = $rows | Where-Object u -eq $u | Select-Object -First 1; New-Object pscredential($u, (ConvertTo-SecureString $row.p -AsPlainText -Force)) }
$new | Export-Clixml "$lab\state\secrets\ad-credlist.clixml"
Remove-Item $csv, $tt -ErrorAction SilentlyContinue
& $vmrun @auth runProgramInGuest $vmx 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -Command "Remove-Item C:\BulwarkSoak\pcr.csv, C:\BulwarkSoak\pcr-times.txt -Force" | Out-Null
W 'done (lab credlist secret updated)'
