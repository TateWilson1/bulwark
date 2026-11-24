<#
  Lab only: full-chain scoring soak. Copies the release zip and Invoke-ScoringSoak.ps1 into the AD VM, runs the main phase,
  the password rotation phase, submits the rotated passwords to Quotient PCR (from the laptop, like the team would), waits,
  then runs the final phase. Watch-QuotientRounds.ps1 must be running to record the rounds. Host events go to host-events.log.
#>
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot; $lab = Split-Path -Parent $here
$vmrun = Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Workstation\vmrun.exe'
$vmx = Join-Path $lab 'vms\ad\ad.vmx'
$cred = Import-Clixml (Join-Path $lab 'state\secrets\ad-admin.clixml')
$auth = @('-T', 'ws', '-gu', $cred.UserName, '-gp', $cred.GetNetworkCredential().Password)
$hlog = Join-Path $here 'host-events.log'
function Write-HostEvent([string]$s) { $l = "$((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))Z $s"; Add-Content $hlog $l; Write-Host $l }
function Run-Phase([string]$Phase) {
    $cmd = "& C:\Windows\Temp\Invoke-ScoringSoak.ps1 -Phase $Phase *>> C:\BulwarkSoak\console-$Phase.txt"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("New-Item -ItemType Directory C:\BulwarkSoak -Force | Out-Null; $cmd"))
    & $vmrun @auth runProgramInGuest $vmx 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -ExecutionPolicy Bypass -EncodedCommand $enc | Out-Null
}
Set-Content $hlog "Host events, scoring soak $((Get-Date).ToUniversalTime().ToString('o'))"
& $vmrun @auth CopyFileFromHostToGuest $vmx (Join-Path $here 'bulwark-release.zip') 'C:\Windows\Temp\bulwark-release.zip'
& $vmrun @auth CopyFileFromHostToGuest $vmx (Join-Path $here 'Invoke-ScoringSoak.ps1') 'C:\Windows\Temp\Invoke-ScoringSoak.ps1'
Write-HostEvent 'main phase start'; Run-Phase 'main'; Write-HostEvent 'main phase end'
Start-Sleep -Seconds 60
Write-HostEvent 'rotate phase start'; Run-Phase 'rotate'; Write-HostEvent 'rotate phase end (passwords changed on the DC)'
$csv = Join-Path $here 'pcr.csv'
& $vmrun @auth CopyFileFromGuestToHost $vmx 'C:\BulwarkSoak\pcr.csv' $csv
$rows = @(Get-Content $csv | Where-Object { $_ -match ',' } | ForEach-Object { $i = $_.IndexOf(','); [pscustomobject]@{ u = $_.Substring(0, $i); p = $_.Substring($i + 1) } })
$c = Import-Clixml (Join-Path $lab 'state\secrets\quotient-team1.clixml')
Invoke-RestMethod 'http://192.168.126.2/api/login' -Method Post -ContentType 'application/json' -Body (@{ username = $c.UserName; password = $c.GetNetworkCredential().Password } | ConvertTo-Json -Compress) -SessionVariable q -TimeoutSec 10 | Out-Null
$body = @{ team_id = '1'; credlist_id = 'ad-users.credlist'; usernames = @($rows.u); passwords = @($rows.p) } | ConvertTo-Json -Compress
$r = Invoke-RestMethod 'http://192.168.126.2/api/pcrs/submit' -Method Post -ContentType 'application/json' -Body $body -WebSession $q -TimeoutSec 15
Write-HostEvent "PCR submitted: $($rows.Count) row(s); response: $($r | ConvertTo-Json -Compress)"
# Keep the lab credlist secret in step with the new passwords (only the scorer-list users).
$keep = Import-Clixml (Join-Path $lab 'state\secrets\ad-credlist.clixml')
$new = foreach ($k in $keep) { $row = $rows | Where-Object u -eq $k.UserName | Select-Object -First 1; if ($row) { New-Object pscredential($k.UserName, (ConvertTo-SecureString $row.p -AsPlainText -Force)) } else { $k } }
$new | Export-Clixml (Join-Path $lab 'state\secrets\ad-credlist.clixml')
Remove-Item $csv
Start-Sleep -Seconds 300
Write-HostEvent 'final phase start'; Run-Phase 'final'; Write-HostEvent 'final phase end'
& $vmrun @auth CopyFileFromGuestToHost $vmx 'C:\BulwarkSoak\soak.log' (Join-Path $here 'soak.log')
Write-HostEvent 'done'
