<#
.SYNOPSIS
  Lab only: copies Bulwark into the running AD VM at C:\Bulwark through VMware Tools.
.DESCRIPTION
  The isolated lab DC has no internet, so this stands in for the competition step of downloading
  Bulwark from your public repository. Uses state\secrets\ad-admin.clixml (DPAPI); prompts once if missing.
#>
[CmdletBinding()]
param([string]$Vm = 'ad', [string]$Destination = 'C:\Bulwark')
$ErrorActionPreference = 'Stop'
$lab = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$vmrun = Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Workstation\vmrun.exe'
$vmx = Join-Path $lab "vms\$Vm\$Vm.vmx"
if (@(& $vmrun -T ws list) -notcontains $vmx) { throw "The $Vm VM is not running. Start it with .\lab.ps1 start $Vm -Single" }
$credPath = Join-Path $lab "state\secrets\$Vm-admin.clixml"
if (!(Test-Path $credPath)) { Get-Credential -Message "Domain admin for the $Vm VM (e.g. CCDC\Administrator)" | Export-Clixml $credPath }
$cred = Import-Clixml $credPath
$auth = @('-T', 'ws', '-gu', $cred.UserName, '-gp', $cred.GetNetworkCredential().Password)
$zip = Join-Path $env:TEMP "bulwark-$([guid]::NewGuid().ToString('N')).zip"
try {
    Compress-Archive -Path (Join-Path $lab 'bulwark\*') -DestinationPath $zip
    & $vmrun @auth CopyFileFromHostToGuest $vmx $zip 'C:\Windows\Temp\bulwark.zip' | Out-Null
    if ($LASTEXITCODE) { throw 'VMware Tools could not copy the package into the guest.' }
    $cmd = "Expand-Archive C:\Windows\Temp\bulwark.zip '$Destination' -Force; Remove-Item C:\Windows\Temp\bulwark.zip"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    & $vmrun @auth runProgramInGuest $vmx 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -EncodedCommand $enc | Out-Null
    if ($LASTEXITCODE) { throw 'Extraction inside the guest failed.' }
    Write-Host "Bulwark copied to $Destination on $Vm. In the VM console, double-click $Destination\Bulwark.cmd."
} finally { Remove-Item $zip -ErrorAction SilentlyContinue }
