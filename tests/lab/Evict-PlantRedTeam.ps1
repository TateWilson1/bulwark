<#
  Lab only, runs IN the AD guest as a domain admin. Plants a small, harmless "Red Team" so every Evict step has something
  real to act on: a rogue Domain Admin (rt.evil), a hidden process from a user-writable folder with an encoded command,
  a scheduled task and a Run key that start it, a staged tool, and a WinRM shell held open by rt.evil.
  Writes C:\BulwarkSoak\plant.json (what was planted) for Test-EvictAll.ps1.
#>
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$dir = 'C:\BulwarkSoak'; New-Item -ItemType Directory $dir -Force | Out-Null
Import-Module ActiveDirectory
$pw = 'Rt!' + [guid]::NewGuid().ToString('N').Substring(0, 14) + 'x9'
$sec = ConvertTo-SecureString $pw -AsPlainText -Force
if (!(Get-ADUser -Filter "SamAccountName -eq 'rt.evil'")) { New-ADUser -Name 'rt.evil' -SamAccountName 'rt.evil' -AccountPassword $sec -Enabled $true -PasswordNeverExpires $true }
else { Enable-ADAccount rt.evil; Set-ADAccountPassword rt.evil -Reset -NewPassword $sec }
Add-ADGroupMember 'Domain Admins' -Members rt.evil
Add-ADGroupMember 'Remote Management Users' -Members rt.evil -ErrorAction SilentlyContinue

# Beacon: a copy of PowerShell in a user-writable folder running an encoded sleep loop (harmless, looks like a C2 stager).
$bin = 'C:\Users\Public\svch0st.exe'
Copy-Item "$env:WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" $bin -Force
$enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes('while ($true) { Start-Sleep -Seconds 30 }'))
$p = Start-Process $bin -ArgumentList "-nop -w hidden -enc $enc" -PassThru -WindowStyle Hidden

# Persistence that restarts it: a scheduled task (as SYSTEM, at logon and every 5 minutes) and an HKLM Run key.
$a = New-ScheduledTaskAction -Execute $bin -Argument "-nop -w hidden -enc $enc"
$t = @((New-ScheduledTaskTrigger -AtLogOn), (New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Minutes 5)))
Register-ScheduledTask -TaskName 'OneDriveSyncHelper' -Action $a -Trigger $t -User 'SYSTEM' -RunLevel Highest -Force | Out-Null
Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name 'SyncHelper' -Value "`"$bin`" -nop -w hidden -enc $enc"

# Staged tool where attackers drop them.
Copy-Item "$env:WINDIR\System32\whoami.exe" 'C:\Users\Public\nc64.exe' -Force

# WinRM shell held open by rt.evil (from this DC to itself), in its own background process.
$hold = "`$c = New-Object pscredential('$env:USERDOMAIN\rt.evil', (ConvertTo-SecureString '$pw' -AsPlainText -Force)); `$s = New-PSSession -ComputerName localhost -Credential `$c; Invoke-Command -Session `$s { Start-Sleep -Seconds 1800 }"
$h = Start-Process powershell.exe -ArgumentList '-NoProfile', '-EncodedCommand', ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($hold))) -PassThru -WindowStyle Hidden
Start-Sleep -Seconds 8
$shells = @(Get-WSManInstance -ResourceURI shell -Enumerate -ErrorAction SilentlyContinue | Where-Object { $_.Owner -match 'rt\.evil' })

[ordered]@{ time = (Get-Date).ToString('o'); beaconPid = $p.Id; holderPid = $h.Id; rtShells = $shells.Count
    rtInDA = [bool](Get-ADGroupMember 'Domain Admins' | Where-Object SamAccountName -eq 'rt.evil')
    task = [bool](Get-ScheduledTask -TaskName OneDriveSyncHelper -ErrorAction SilentlyContinue); runKey = [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -Name SyncHelper -ErrorAction SilentlyContinue)
    krbtgtLastSet = (Get-ADUser krbtgt -Properties PasswordLastSet).PasswordLastSet.ToString('o'); dcLastSet = (Get-ADComputer $env:COMPUTERNAME -Properties PasswordLastSet).PasswordLastSet.ToString('o')
} | ConvertTo-Json | Set-Content "$dir\plant.json"
Get-Content "$dir\plant.json"
