<#
.SYNOPSIS
  Lab only: downloads every pinned tool in config\tools.json on the laptop, verifies its SHA-256 and copies it
  into the AD VM's Bulwark tool cache (C:\ProgramData\Bulwark\tools\<name>\download). The DC then installs it
  offline with the same verification (TOOLS-VERIFIED / LOG-SYSMON fixes). At the competition the DC downloads directly.
#>
[CmdletBinding()]
param([string]$Vm = 'ad')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$lab = Split-Path -Parent $root
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$ProgressPreference = 'SilentlyContinue'
$tools = @(([IO.File]::ReadAllText((Join-Path $root 'config\tools.json')) | ConvertFrom-Json).tools | ForEach-Object { $_ })
$stage = Join-Path $env:TEMP "bw-tools-$([guid]::NewGuid().ToString('N'))"
New-Item -ItemType Directory -Path $stage | Out-Null
$vmrun = Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Workstation\vmrun.exe'
$vmx = Join-Path $lab "vms\$Vm\$Vm.vmx"
$cred = Import-Clixml (Join-Path $lab "state\secrets\$Vm-admin.clixml")
$auth = @('-T', 'ws', '-gu', $cred.UserName, '-gp', $cred.GetNetworkCredential().Password)
try {
    foreach ($t in $tools) {
        $dir = Join-Path $stage "$($t.name)\download"; New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $file = Join-Path $dir $t.file
        Invoke-WebRequest -Uri $t.url -OutFile $file -UseBasicParsing
        $h = (Get-FileHash $file -Algorithm SHA256).Hash
        Write-Host ("{0,-14} {1,10:N0} bytes  {2}" -f $t.name, (Get-Item $file).Length, $(if ($h -eq $t.sha256) { 'sha256 OK' } else { "sha256 CHANGED ($h) - the DC will require a Microsoft signature" }))
    }
    $zip = "$stage.zip"; Compress-Archive -Path "$stage\*" -DestinationPath $zip
    & $vmrun @auth CopyFileFromHostToGuest $vmx $zip 'C:\Windows\Temp\bw-tools.zip' | Out-Null
    if ($LASTEXITCODE) { throw 'Copy into the guest failed.' }
    $cmd = "New-Item -ItemType Directory C:\ProgramData\Bulwark\tools -Force | Out-Null; Expand-Archive C:\Windows\Temp\bw-tools.zip C:\ProgramData\Bulwark\tools -Force; Remove-Item C:\Windows\Temp\bw-tools.zip"
    & $vmrun @auth runProgramInGuest $vmx 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))) | Out-Null
    Write-Host "Staged $($tools.Count) tool(s) in the $Vm VM. Apply TOOLS-VERIFIED or LOG-SYSMON in the console to verify and install."
} finally { Remove-Item $stage, "$stage.zip" -Recurse -Force -ErrorAction SilentlyContinue }
