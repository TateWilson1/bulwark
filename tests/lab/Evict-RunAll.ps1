<#
  Lab only, runs IN the AD guest after Evict-PlantRedTeam.ps1. Builds the Evict plan exactly like the console does, selects
  every step (processes, sessions, persistence, disable, passwords, krbtgt, DC machine account), runs it, then checks on the
  DC itself that each planted item is really gone. Writes C:\BulwarkSoak\evict.json and C:\BulwarkSoak\pcr.csv.
  -Credlist: scorer credential-list accounts to rotate as well (acknowledged, as the team would); their CSV goes to PCR.
  Interactive sessions are only closed for rt.evil so the operator at the console is never logged off by the test.
#>
param([string[]]$Credlist = @())
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$dir = 'C:\BulwarkSoak'
Import-Module C:\Bulwark\engine\Bulwark.psd1 -Force -DisableNameChecking
$plant = Get-Content "$dir\plant.json" -Raw | ConvertFrom-Json
$t0 = Get-Date
$plan = Get-BwEvictPlan
$procs = @($plan.processes)
$sess = @($plan.sessions | Where-Object { $_.close -and ($_.kind -ne 'Interactive/RDP' -or $_.user -match 'rt\.evil') })
$checks = @($plan.persistence | ForEach-Object id)
$acct = @($plan.accounts)
$users = @($acct | Where-Object { $_.default } | ForEach-Object user) + $Credlist | Select-Object -Unique
$ack = @($Credlist)
$body = [ordered]@{ steps = @('processes', 'sessions', 'persistence', 'disable', 'passwords', 'krbtgt', 'dcmachine')
    pids = @($procs | ForEach-Object pid); sessions = $sess; checks = $checks; disable = @('rt.evil'); users = $users; acknowledge = $ack; krbtgtAccelerated = $false }
$r = Invoke-BwEvict $body
$t1 = Get-Date
if ($r.passwords -and $r.passwords.file -and (Test-Path $r.passwords.file)) { Copy-Item $r.passwords.file "$dir\pcr.csv" -Force }

# Independent verification on the DC.
Start-Sleep -Seconds 5
$rt = Get-ADUser rt.evil -Properties Enabled, MemberOf -ErrorAction SilentlyContinue
$verify = [ordered]@{
    beaconGone = !(Get-Process -Id $plant.beaconPid -ErrorAction SilentlyContinue)
    anySvch0st = @(Get-CimInstance Win32_Process -Filter "Name='svch0st.exe'").Count
    rtShellsLeft = @(Get-WSManInstance -ResourceURI shell -Enumerate -ErrorAction SilentlyContinue | Where-Object { $_.Owner -match 'rt\.evil' }).Count
    rtDisabled = ($rt -and -not $rt.Enabled)
    rtStillDA = [bool](Get-ADGroupMember 'Domain Admins' | Where-Object SamAccountName -eq 'rt.evil')
    taskState = "$((Get-ScheduledTask -TaskName OneDriveSyncHelper -ErrorAction SilentlyContinue).State)"
    runKeyLeft = [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name SyncHelper -ErrorAction SilentlyContinue)
    stagedToolLeft = (Test-Path 'C:\Users\Public\nc64.exe')
    krbtgtChanged = ((Get-ADUser krbtgt -Properties PasswordLastSet).PasswordLastSet.ToString('o') -ne $plant.krbtgtLastSet)
    dcChanged = ((Get-ADComputer $env:COMPUTERNAME -Properties PasswordLastSet).PasswordLastSet.ToString('o') -ne $plant.dcLastSet)
}
[ordered]@{ startUtc = $t0.ToUniversalTime().ToString('o'); endUtc = $t1.ToUniversalTime().ToString('o')
    plan = [ordered]@{ processes = @($procs | ForEach-Object { "$($_.pid) $($_.name): $($_.why)" }); sessions = @($plan.sessions | ForEach-Object { "$($_.kind) $($_.user) close=$($_.close) $($_.skip)" }); persistence = $checks; defaultUsers = @($acct | Where-Object default).Count }
    outcome = $r.outcome; status = $r.status; steps = $r.steps; preProbes = $r.preProbes; postProbes = $r.postProbes; postFailing = $r.postFailing; regressions = $r.regressions; serviceRepair = $r.serviceRepair
    rotated = $(if ($r.passwords) { $r.passwords.count }); excluded = $(if ($r.passwords) { $r.passwords.excluded }); failed = $(if ($r.passwords) { $r.passwords.failed })
    verify = $verify } | ConvertTo-Json -Depth 6 | Set-Content "$dir\evict.json"
