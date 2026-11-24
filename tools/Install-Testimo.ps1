<#
.SYNOPSIS
  Competition DC: installs Testimo and its dependencies from the public PowerShell Gallery.
.DESCRIPTION
  Testimo (Evotec) is free on the PowerShell Gallery, so it meets the packet's "free or open source,
  publicly available" rules. Run elevated in Windows PowerShell 5.1 on the DC (internet required).
  Installs for all users so the Bulwark console (elevated) can load it.
#>
[CmdletBinding()]
param([string]$OfflinePath)
# Pinned versions (tested together). Change only after re-testing Testimo in the lab.
$pins = [ordered]@{ Testimo = '0.0.95'; PSSharedGoods = '0.0.313'; PSWriteColor = '1.0.7' }
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
# Bulwark's egress rules (FW-EGRESS-LOLBINS) block powershell.exe from the internet; open them only while installing.
if ($OfflinePath) {
    # Offline (preferred on competition day): a folder made with Save-Module -RequiredVersion (tools\Stage-TestimoForLab.ps1).
    $dest = Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules'
    foreach ($n in $pins.Keys) {
        $src = Join-Path $OfflinePath "$n\$($pins[$n])"
        if (!(Test-Path -LiteralPath (Join-Path $src "$n.psd1"))) { throw "Offline copy of $n $($pins[$n]) not found under $OfflinePath." }
        New-Item -ItemType Directory -Path (Join-Path $dest $n) -Force | Out-Null
        Copy-Item -LiteralPath $src -Destination (Join-Path $dest $n) -Recurse -Force
    }
    Import-Module Testimo -RequiredVersion $pins.Testimo -ErrorAction Stop
    Write-Host "Testimo $($pins.Testimo) installed offline from $OfflinePath." -ForegroundColor Green
    return
}
$egress = @(Get-NetFirewallRule -Name 'Bulwark-Egress-*' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' })
if ($egress.Count) { $egress | Disable-NetFirewallRule }
try {
if (!(Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue | Where-Object { $_.Version -ge [version]'2.8.5.201' })) {
    Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Force -Scope AllUsers | Out-Null
}
# Testimo's package omits PSSharedGoods/PSWriteColor; without them half its tests fail with 'Input data not provided'.
foreach ($n in $pins.Keys) { Install-Module -Name $n -RequiredVersion $pins[$n] -Scope AllUsers -Force -AllowClobber -Repository PSGallery }
} finally { if ($egress.Count) { $egress | Enable-NetFirewallRule } }
Import-Module Testimo -ErrorAction Stop
$m = Get-Module Testimo
Write-Host "Testimo $($m.Version) installed with $(@(Get-TestimoSources -SourcesOnly).Count) test sources." -ForegroundColor Green
Write-Host 'Open the Bulwark console > Testimo tab > Run CCDC set.'
