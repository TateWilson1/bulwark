<#
.SYNOPSIS
  Lab only: downloads Testimo and its dependencies on the laptop (Save-Module from the PowerShell Gallery)
  and copies them into the AD VM's module folder through VMware Tools. The isolated lab DC has no internet.
#>
[CmdletBinding()]
param([string]$Vm = 'ad')
$ErrorActionPreference = 'Stop'
$lab = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$stage = Join-Path $env:TEMP "testimo-stage-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    # Testimo's package omits PSSharedGoods/PSWriteColor; without them half its tests fail with 'Input data not provided'.
    # Same pinned versions as tools\Install-Testimo.ps1 (its -OfflinePath accepts this folder).
    Save-Module -Name Testimo -RequiredVersion '0.0.95' -Path $stage -Repository PSGallery
    Save-Module -Name PSSharedGoods -RequiredVersion '0.0.313' -Path $stage -Repository PSGallery
    Save-Module -Name PSWriteColor -RequiredVersion '1.0.7' -Path $stage -Repository PSGallery
    Write-Host ("Saved: " + ((Get-ChildItem $stage -Directory | ForEach-Object { "$($_.Name) $((Get-ChildItem $_.FullName -Directory).Name)" }) -join ', '))
    $zip = "$stage.zip"; Compress-Archive -Path "$stage\*" -DestinationPath $zip
    Write-Host ("Package size: {0:N1} MB" -f ((Get-Item $zip).Length / 1MB))
    $vmrun = Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Workstation\vmrun.exe'
    $vmx = Join-Path $lab "vms\$Vm\$Vm.vmx"
    $cred = Import-Clixml (Join-Path $lab "state\secrets\$Vm-admin.clixml")
    $auth = @('-T', 'ws', '-gu', $cred.UserName, '-gp', $cred.GetNetworkCredential().Password)
    & $vmrun @auth CopyFileFromHostToGuest $vmx $zip 'C:\Windows\Temp\testimo.zip' | Out-Null
    if ($LASTEXITCODE) { throw 'Copy into the guest failed.' }
    $cmd = "Expand-Archive C:\Windows\Temp\testimo.zip 'C:\Program Files\WindowsPowerShell\Modules' -Force; Remove-Item C:\Windows\Temp\testimo.zip; Get-ChildItem 'C:\Program Files\WindowsPowerShell\Modules' -Recurse -File | Unblock-File"
    & $vmrun @auth runProgramInGuest $vmx 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))) | Out-Null
    if ($LASTEXITCODE) { throw 'Extraction in the guest failed.' }
    Write-Host "Testimo installed in the $Vm VM."
} finally { Remove-Item $stage, "$stage.zip" -Recurse -Force -ErrorAction SilentlyContinue }
