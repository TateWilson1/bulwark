<#
.SYNOPSIS
  Creates release.json (SHA-256 of every Bulwark file) before you publish Bulwark to your public repository.
.DESCRIPTION
  BW-INTEGRITY compares the running copy against this manifest. Write the printed fingerprint on your
  printed runbook: at the competition, the console header must show the same fingerprint.
#>
[CmdletBinding()]
param([string]$Version = (Get-Date -Format 'yyyy.MM.dd-HHmm'))
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$files = [ordered]@{}
foreach ($f in Get-ChildItem -LiteralPath $root -Recurse -File -Include *.ps1, *.psm1, *.psd1, *.json, *.js, *.html, *.css, *.cmd | Sort-Object FullName) {
    $rel = $f.FullName.Substring($root.Length).TrimStart('\').Replace('\', '/')
    if ($rel -in 'release.json') { continue }
    $files[$rel] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash
}
$manifest = [ordered]@{ version = $Version; created = (Get-Date).ToString('o'); files = $files }
$out = Join-Path $root 'release.json'
[IO.File]::WriteAllText($out, ($manifest | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
$fp = (Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash.Substring(0, 16)
Write-Host "release.json written for $($files.Count) files, version $Version" -ForegroundColor Green
Write-Host "Fingerprint: $fp   <- write this on your printed runbook" -ForegroundColor Cyan
