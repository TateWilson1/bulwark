<#
.SYNOPSIS
  Verifies a Bulwark folder against its release.json BEFORE any Bulwark code is imported.
.DESCRIPTION
  Standalone: it does not load the Bulwark engine, so a tampered engine cannot hide itself. Checks both directions:
    - every file listed in release.json exists and matches (MISSING / MODIFIED)
    - every file present is listed (UNEXPECTED)
  config/profile.json is the editable competition profile: a difference is reported as EDITED (expected), not as tampering.
  Hashes fold CRLF to LF, so a git checkout (CRLF) and the GitHub ZIP of the same commit verify the same; any other byte
  change fails. Compare the printed fingerprint with the one on your printed runbook.
  Run it from the extracted folder:  powershell -ExecutionPolicy Bypass -File .\tools\Test-BulwarkRelease.ps1
  Exit code 0 = verified, 1 = problems, 2 = no manifest.
#>
[CmdletBinding()]
param([string]$Root, [switch]$Quiet)
$ErrorActionPreference = 'Stop'
# $PSScriptRoot is empty in a param default under Windows PowerShell 5.1: resolve the folder here.
if (!$Root) { $Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }

function Get-BwReleaseHash([string]$Path) {
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $bytes = $latin1.GetBytes($latin1.GetString([IO.File]::ReadAllBytes($Path)).Replace("`r`n", "`n"))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('X2') }) } finally { $sha.Dispose() }
}

function Test-BwReleaseFolder([string]$Root) {
    $Root = (Resolve-Path -LiteralPath $Root).Path.TrimEnd('\')
    $manifest = Join-Path $Root 'release.json'
    if (!(Test-Path -LiteralPath $manifest)) { return [ordered]@{ ok = $false; noManifest = $true; problems = @('No release.json: this copy cannot be verified.'); notes = @() } }
    $rel = [IO.File]::ReadAllText($manifest) | ConvertFrom-Json
    $expected = @{}; foreach ($p in $rel.files.PSObject.Properties) { $expected[$p.Name] = $p.Value }
    $editable = @($rel.editable | Where-Object { $_ }); if (!$editable.Count) { $editable = @('config/profile.json') }
    $problems = New-Object System.Collections.ArrayList; $notes = New-Object System.Collections.ArrayList
    $present = @{}
    foreach ($f in @(Get-ChildItem -LiteralPath $Root -Recurse -File -Force)) {
        $rp = $f.FullName.Substring($Root.Length).TrimStart('\').Replace('\', '/')
        if ($rp -eq 'release.json' -or $rp -match '^\.git/') { continue }
        $present[$rp] = 1
        if (!$expected.ContainsKey($rp)) { [void]$problems.Add("UNEXPECTED: $rp"); continue }
        if ((Get-BwReleaseHash $f.FullName) -ne $expected[$rp]) {
            if ($editable -contains $rp) { [void]$notes.Add("EDITED (expected for the competition profile): $rp") } else { [void]$problems.Add("MODIFIED: $rp") }
        }
    }
    foreach ($k in $expected.Keys) { if (!$present.ContainsKey($k)) { [void]$problems.Add("MISSING: $k") } }
    [ordered]@{ ok = ($problems.Count -eq 0); version = $rel.version; source = $rel.source; files = $expected.Count; fingerprint = (Get-BwReleaseHash $manifest).Substring(0, 16); problems = @($problems); notes = @($notes) }
}

$r = Test-BwReleaseFolder $Root
if (!$Quiet) {
    if ($r.noManifest) { Write-Host $r.problems[0] -ForegroundColor Yellow }
    else {
        Write-Host "Release $($r.version) ($($r.source)), $($r.files) files. Fingerprint: $($r.fingerprint)" -ForegroundColor Cyan
        foreach ($n in $r.notes) { Write-Host "  $n" -ForegroundColor DarkYellow }
        foreach ($p in $r.problems) { Write-Host "  $p" -ForegroundColor Red }
        if ($r.ok) { Write-Host '  VERIFIED: every file matches release.json and nothing was added or removed.' -ForegroundColor Green }
    }
}
if ($MyInvocation.InvocationName -eq '.') { return }   # dot-sourced: just define the functions and $r
$global:BwReleaseCheck = $r
if ($r.noManifest) { exit 2 } elseif ($r.ok) { exit 0 } else { exit 1 }
