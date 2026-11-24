<#
  Lab only, runs IN the AD guest. Re-tests the attacks that cost scoring rounds, with the Sentinel instant triggers and
  scored-port auto-unblock, and tests PERSIST-HOOKS (plus Sentinel's event-driven re-hunt) on the real DC.
#>
param([string]$Zip = 'C:\Windows\Temp\bulwark-release.zip', [int]$Gap = 125)
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$dir = 'C:\BulwarkSoak'; New-Item -ItemType Directory $dir -Force | Out-Null
$log = Join-Path $dir 'attack.log'; Remove-Item $log -ErrorAction SilentlyContinue
function L([string]$s) { Add-Content $log "$((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))Z $s" }
function Step([string]$n) { L "=== STEP $n" }
function Wait-Until([scriptblock]$Cond, [int]$Max = 240) { $t0 = Get-Date; for ($i = 0; $i -lt $Max * 2; $i++) { if (& $Cond) { return [int]((Get-Date) - $t0).TotalSeconds }; Start-Sleep -Milliseconds 500 }; -1 }

Step 'install new release, reinstall Sentinel with instant triggers'
Remove-Item C:\Bulwark -Recurse -Force -ErrorAction SilentlyContinue
Expand-Archive $Zip C:\Bulwark -Force; Get-ChildItem C:\Bulwark -Recurse | Unblock-File
$v = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Bulwark\tools\Test-BulwarkRelease.ps1 | Out-String; L "    $($v.Trim() -replace "`r?`n", ' | ')"
Import-Module C:\Bulwark\engine\Bulwark.psd1 -Force -DisableNameChecking
$f = Invoke-BwFix -Id 'EDR-SENTINEL'; Start-Sleep -Seconds 5; L "    EDR-SENTINEL fix: $($f.outcome) - $($f.message)"
$tr = Get-ScheduledTask -TaskName 'Bulwark Sentinel' | Select-Object -ExpandProperty Triggers
L "    task triggers: $(@($tr | ForEach-Object { $_.CimClass.CimClassName }) -join ', ')"
$f = Invoke-BwFix -Id 'REG-AUDIT'; L "    REG-AUDIT fix (SACLs on the new hook keys): $($f.outcome) - $($f.message)"
Start-Sleep -Seconds 70

Step 'ATTACK: stop the DNS service'
Stop-Service DNS -Force; $sec = Wait-Until { (Get-Service DNS).Status -eq 'Running' }; L "    DNS running again after $sec s"
Start-Sleep -Seconds $Gap
Step 'ATTACK: stop WinRM'
Stop-Service WinRM -Force; $sec = Wait-Until { (Get-Service WinRM).Status -eq 'Running' }; L "    WinRM running again after $sec s"
if ((Get-Service WinRM).Status -ne 'Running') { Start-Service WinRM }
Start-Sleep -Seconds $Gap
Step 'ATTACK: block rule on WinRM 5985 from any'
New-NetFirewallRule -Name 'Soak-Attacker-Block' -DisplayName 'svchost update' -Direction Inbound -Action Block -Protocol TCP -LocalPort 5985 -Profile Any | Out-Null
$sec = Wait-Until { "$((Get-NetFirewallRule -Name 'Soak-Attacker-Block' -ErrorAction SilentlyContinue).Enabled)" -ne 'True' }
L "    block rule disabled by Sentinel after $sec s"
Remove-NetFirewallRule -Name 'Soak-Attacker-Block' -ErrorAction SilentlyContinue
Start-Sleep -Seconds $Gap
Step 'ATTACK: disable DNS (start type) and stop it'
Set-Service DNS -StartupType Disabled; Stop-Service DNS -Force
$sec = Wait-Until { (Get-Service DNS).Status -eq 'Running' }; L "    DNS running again after $sec s (start type now $((Get-CimInstance Win32_Service -Filter "Name='DNS'").StartMode))"
Start-Sleep -Seconds $Gap
$st = Get-BwSentinelStatus; L "    Sentinel healthy=$($st.healthy) collectionHealthy=$($st.collectionHealthy) last pass $($st.heartbeat.ms) ms"
L '=== DONE'
