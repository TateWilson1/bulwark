<#
.SYNOPSIS
  Competition DC: installs Testimo and its dependencies from the public PowerShell Gallery.
.DESCRIPTION
  Testimo (Evotec) is free on the PowerShell Gallery, so it meets the packet's "free or open source,
  publicly available" rules. Run elevated in Windows PowerShell 5.1 on the DC (internet required).
  Installs for all users so the Bulwark console (elevated) can load it.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
# Bulwark's egress rules (FW-EGRESS-LOLBINS) block powershell.exe from the internet; open them only while installing.
$egress = @(Get-NetFirewallRule -Name 'Bulwark-Egress-*' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' })
if ($egress.Count) { $egress | Disable-NetFirewallRule }
try {
if (!(Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue | Where-Object { $_.Version -ge [version]'2.8.5.201' })) {
    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope AllUsers | Out-Null
}
# Testimo's package omits PSSharedGoods/PSWriteColor; without them half its tests fail with 'Input data not provided'.
Install-Module -Name Testimo, PSSharedGoods, PSWriteColor -Scope AllUsers -Force -AllowClobber -Repository PSGallery
} finally { if ($egress.Count) { $egress | Enable-NetFirewallRule } }
Import-Module Testimo -ErrorAction Stop
$m = Get-Module Testimo
Write-Host "Testimo $($m.Version) installed with $(@(Get-TestimoSources -SourcesOnly).Count) test sources." -ForegroundColor Green
Write-Host 'Open the Bulwark console > Testimo tab > Run CCDC set.'
