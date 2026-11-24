<#
.SYNOPSIS
  Creates release.json from the EXACT distributable bytes (git archive of a commit) before you publish Bulwark.
.DESCRIPTION
  1. Builds the distribution with `git archive` (the same thing GitHub's "Download ZIP" serves for that commit).
  2. Hashes every file in it (CRLF folded to LF) into release.json, marking config/profile.json as editable.
  3. Re-verifies the archive with tools\Test-BulwarkRelease.ps1 so the manifest is proven against the real package.
  Then commit release.json and publish/download THAT commit (release.json itself is not listed in the manifest).
  With -Zip, also writes the final distributable zip (after you have committed release.json) and verifies it.
  Write the printed fingerprint on your printed runbook: at the competition, Test-BulwarkRelease.ps1 and the console header
  must show the same fingerprint.
#>
[CmdletBinding()]
param([string]$Version = (Get-Date -Format 'yyyy.MM.dd-HHmm'), [string]$Commit = 'HEAD', [string]$Zip)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $PSScriptRoot 'Test-BulwarkRelease.ps1') -Quiet -Root $root   # defines Get-BwReleaseHash / Test-BwReleaseFolder

function Expand-BwArchive([string]$Ref) {
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("bulwark-rel-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
    New-Item -ItemType Directory -Path $tmp | Out-Null
    $zip = Join-Path $tmp 'dist.zip'
    & git -C $root archive --format=zip -o $zip $Ref
    if ($LASTEXITCODE) { throw "git archive $Ref failed." }
    $out = Join-Path $tmp 'bulwark'
    Expand-Archive -LiteralPath $zip -DestinationPath $out
    @{ tmp = $tmp; zip = $zip; dir = $out }
}

$dirty = @(& git -C $root status --porcelain | Where-Object { $_ -notmatch ' release\.json$' })
if ($dirty.Count -and $Commit -eq 'HEAD') { Write-Warning "Uncommitted changes are NOT in the release (it is built from $Commit): $(@($dirty | Select-Object -First 5) -join '; ')" }
$sha = (& git -C $root rev-parse $Commit).Trim()

if ($Zip) {
    # Final package: the committed tree must already contain the matching release.json.
    $a = Expand-BwArchive $sha
    $r = Test-BwReleaseFolder $a.dir
    if (!$r.ok) { throw "The archive of $sha does not verify against its release.json: $(@($r.problems | Select-Object -First 5) -join '; '). Run without -Zip, commit release.json, then try again." }
    Copy-Item -LiteralPath $a.zip -Destination $Zip -Force
    Remove-Item -LiteralPath $a.tmp -Recurse -Force
    Write-Host "Wrote $Zip (commit $sha), verified: $($r.files) files, fingerprint $($r.fingerprint)" -ForegroundColor Green
    return
}

$a = Expand-BwArchive $sha
$files = [ordered]@{}
foreach ($f in Get-ChildItem -LiteralPath $a.dir -Recurse -File | Sort-Object FullName) {
    $rel = $f.FullName.Substring($a.dir.Length).TrimStart('\').Replace('\', '/')
    if ($rel -eq 'release.json') { continue }
    $files[$rel] = Get-BwReleaseHash $f.FullName
}
$manifest = [ordered]@{ version = $Version; created = (Get-Date).ToString('o'); source = "git $sha"; editable = @('config/profile.json'); files = $files }
$json = $manifest | ConvertTo-Json -Depth 4
[IO.File]::WriteAllText((Join-Path $a.dir 'release.json'), $json, (New-Object Text.UTF8Encoding($false)))
$check = Test-BwReleaseFolder $a.dir
Remove-Item -LiteralPath $a.tmp -Recurse -Force
if (!$check.ok) { throw "Self-check of the archive failed: $($check.problems -join '; ')" }
$out = Join-Path $root 'release.json'
[IO.File]::WriteAllText($out, $json, (New-Object Text.UTF8Encoding($false)))
Write-Host "release.json written for $($files.Count) files from commit $sha, version $Version (archive re-verified)" -ForegroundColor Green
Write-Host "Fingerprint: $($check.fingerprint)   <- write this on your printed runbook" -ForegroundColor Cyan
Write-Host 'Next: git add release.json; git commit; push. Optionally: .\tools\New-BulwarkRelease.ps1 -Zip bulwark.zip' -ForegroundColor DarkGray
