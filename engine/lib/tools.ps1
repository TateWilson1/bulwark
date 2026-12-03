# Verified third-party tool bootstrap and Bulwark's own integrity checking.

function Get-BwToolManifest {
    $p = Join-Path $script:EngineRoot '..\config\tools.json'
    @(([IO.File]::ReadAllText($p) | ConvertFrom-Json).tools | ForEach-Object { $_ })
}

function Get-BwToolDir([string]$Name) { Get-BwPath "tools\$Name" }

function Get-BwToolStatus {
    @(foreach ($t in Get-BwToolManifest) {
            $dir = Get-BwToolDir $t.name
            $m = Read-BwJson (Join-Path $dir 'bulwark-tool.json')
            $staged = Test-Path (Join-Path $dir "download\$($t.file)")
            # Installed = the marker AND the verified files are actually there (a marker alone proves nothing).
            $filesOk = $false
            if ($m) {
                $out = Join-Path $dir 'files'
                $filesOk = (Test-Path -LiteralPath $out) -and @(Get-ChildItem -LiteralPath $out -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 1).Count -gt 0
                if ($filesOk -and $m.files) { foreach ($p in $m.files.PSObject.Properties) { if (!(Test-Path -LiteralPath (Join-Path $out $p.Name))) { $filesOk = $false; break } } }
            }
            [ordered]@{ name = $t.name; title = $t.title; version = $t.version; license = $t.license; installed = ($filesOk); markerOnly = ([bool]$m -and !$filesOk); sha256 = $m.sha256; verified = $m.verified; time = $m.time; staged = $staged
                optional = [bool]$t.optional; optionalWhy = "$($t.optionalWhy)" }
        })
}

function Test-BwMicrosoftSigned([string]$Dir) {
    $exes = @(Get-ChildItem -LiteralPath $Dir -Recurse -Include *.exe, *.dll, *.sys -File)
    if (!$exes.Count) { return $false }
    foreach ($e in $exes) {
        $s = Get-AuthenticodeSignature -LiteralPath $e.FullName
        if ($s.Status -ne 'Valid' -or "$($s.SignerCertificate.Subject)" -notmatch 'O=Microsoft Corporation') { return $false }
    }
    $true
}

function Install-BwTool([string]$Name) {
    # Download (or use the staged/offline copy), verify, unpack into files.new, and only then swap it in. A failed download,
    # hash mismatch or unpack error leaves the working installation untouched.
    $t = Get-BwToolManifest | Where-Object name -eq $Name
    if (!$t) { throw "Unknown tool $Name." }
    $dir = Get-BwToolDir $Name
    $dl = Join-Path $dir 'download'; New-Item -ItemType Directory -Path $dl -Force | Out-Null
    $file = Join-Path $dl $t.file
    if (!(Test-Path $file)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'
        $part = "$file.part"
        Invoke-BwWithEgressOpen { Invoke-WebRequest -Uri $t.url -OutFile $part -UseBasicParsing -TimeoutSec 120 }
        Move-Item -LiteralPath $part -Destination $file -Force
    }
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    $how = 'sha256'
    $out = Join-Path $dir 'files'
    $new = Join-Path $dir 'files.new'
    if (Test-Path $new) { Remove-Item $new -Recurse -Force }
    New-Item -ItemType Directory -Path $new -Force | Out-Null
    try {
        if ($t.type -eq 'zip') { Expand-Archive -LiteralPath $file -DestinationPath $new -Force } else { Copy-Item -LiteralPath $file -Destination (Join-Path $new $t.file) }
        if ($hash -ne $t.sha256) {
            if ($t.fallback -eq 'authenticode-microsoft' -and (Test-BwMicrosoftSigned $new)) { $how = 'microsoft-signature (sha256 changed: newer upstream release)' }
            else { Remove-Item $file -Force -ErrorAction SilentlyContinue; throw "$Name failed verification: sha256 $hash does not match the pinned $($t.sha256). Not installed; the previous installation (if any) is unchanged." }
        }
        if ($t.exe -and !@(Get-ChildItem -LiteralPath $new -Recurse -File -Filter $t.exe -ErrorAction SilentlyContinue).Count) { throw "$Name package does not contain $($t.exe). Not installed; the previous installation (if any) is unchanged." }
        Get-ChildItem -LiteralPath $new -Recurse -File | Unblock-File
    } catch { Remove-Item $new -Recurse -Force -ErrorAction SilentlyContinue; throw }
    # Hash every executable/script as installed, so the deep scan can refuse to run a binary changed after verification.
    $fileHashes = [ordered]@{}
    foreach ($f in @(Get-ChildItem -LiteralPath $new -Recurse -File -Include *.exe, *.dll, *.ps1, *.psm1, *.psd1)) { $fileHashes[$f.FullName.Substring($new.Length).TrimStart('\')] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash }
    # Swap: old -> files.old, new -> files; on failure put the old copy back.
    $old = Join-Path $dir 'files.old'
    if (Test-Path $old) { Remove-Item $old -Recurse -Force }
    if (Test-Path $out) { Rename-Item -LiteralPath $out -NewName 'files.old' }
    try { Rename-Item -LiteralPath $new -NewName 'files' }
    catch { if (Test-Path $old) { Rename-Item -LiteralPath $old -NewName 'files' }; throw "Could not switch $Name to the new version ($($_.Exception.Message)); the previous version is still installed." }
    $m = [ordered]@{ name = $Name; version = $t.version; sha256 = $hash; verified = $how; time = (Get-Date).ToString('o'); path = $out; files = $fileHashes }
    Write-BwJson $m (Join-Path $dir 'bulwark-tool.json')
    if (Test-Path $old) { Remove-Item $old -Recurse -Force -ErrorAction SilentlyContinue }
    $m
}

function Assert-BwToolIntact([string]$Name) {
    # Called right before a tool runs elevated: every executable/script must still match the hashes taken at install.
    $dir = Get-BwToolDir $Name
    $m = Read-BwJson (Join-Path $dir 'bulwark-tool.json')
    if (!$m) { return 'built in' }
    if (!$m.files) { return 'installed before per-file hashing: reinstall to enable launch-time verification' }
    $out = Join-Path $dir 'files'
    $bad = @(foreach ($p in $m.files.PSObject.Properties) {
            $f = Join-Path $out $p.Name
            if (!(Test-Path -LiteralPath $f)) { "missing $($p.Name)" } elseif ((Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash -ne $p.Value) { "changed $($p.Name)" }
        })
    $added = @(Get-ChildItem -LiteralPath $out -Recurse -File -Include *.exe, *.dll, *.ps1, *.psm1, *.psd1 -ErrorAction SilentlyContinue | Where-Object { !$m.files.PSObject.Properties[$_.FullName.Substring($out.Length).TrimStart('\')] } | ForEach-Object { "added $($_.Name)" })
    if ($bad.Count -or $added.Count) { throw "$Name files changed since they were verified ($((@($bad) + @($added) | Select-Object -First 5) -join ', ')). Reinstall it from the Tools tab before running it." }
    'verified'
}

function Get-BwToolFile([string]$Name, [string]$Leaf) {
    $out = Join-Path (Get-BwToolDir $Name) 'files'
    $f = Get-ChildItem -LiteralPath $out -Recurse -File -Filter $Leaf -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($f) { $f.FullName } else { $null }
}

# ---------------------------------------------------------------- self-integrity

function Get-BwContentHash([string]$Path) {
    # SHA-256 of the file with CRLF line endings folded to LF, so a git checkout (CRLF) and a GitHub zip (LF) of the same
    # release hash the same. Any other byte change still changes the hash.
    $latin1 = [Text.Encoding]::GetEncoding(28591)
    $bytes = $latin1.GetBytes($latin1.GetString([IO.File]::ReadAllBytes($Path)).Replace("`r`n", "`n"))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { -join ($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('X2') }) } finally { $sha.Dispose() }
}

function Protect-BwFolder([string]$Path) {
    # Folders created under C:\ inherit "Authenticated Users: Modify" on contents; any domain user could then edit
    # scripts that an administrator (console) or SYSTEM (Sentinel) runs. Lock to SYSTEM/Administrators, read for Users.
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($p in @(@('S-1-5-18', 'FullControl'), @('S-1-5-32-544', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
        $id = New-Object System.Security.Principal.SecurityIdentifier($p[0])
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, $p[1], 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Get-BwWritableByNonAdmins([string]$Path) {
    $ok = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')
    $bad = @()
    foreach ($a in (Get-Acl -LiteralPath $Path).Access) {
        if ("$($a.AccessControlType)" -ne 'Allow') { continue }
        if ("$($a.FileSystemRights)" -notmatch 'Write|Modify|FullControl|CreateFiles|AppendData') { continue }
        try { $sid = $a.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } catch { $sid = "$($a.IdentityReference)" }
        if ($ok -notcontains $sid -and $sid -notmatch '-512$|-519$') { $bad += "$($a.IdentityReference) has $($a.FileSystemRights)" }
    }
    $bad
}

function Get-BwReleaseFingerprint {
    $p = Join-Path $script:EngineRoot '..\release.json'
    if (Test-Path $p) { (Get-BwContentHash $p).Substring(0, 16) } else { $null }
}

Add-BwCheck @{
    Id = 'BW-INTEGRITY'; Title = 'Bulwark''s own files are untampered and admin-only'; Category = 'Drift & detection'; Severity = 'critical'; Phase = 1
    Scoring = 'none'; Attack = @('T1574', 'T1562.001')
    Description = 'Bulwark runs as Administrator (console) and SYSTEM (Sentinel). If anyone can change or add a script in its folders, that is code execution as SYSTEM, and Red Teams delete or alter blue-team tools. Compares every file with the signed-off release.json and checks that only Administrators/SYSTEM can write. Write the release fingerprint shown in the console header on your printed runbook and compare it at the start.'
    Manual = "Re-download Bulwark from your public repository and compare the fingerprint with the one on paper. To relock a folder: icacls <folder> /inheritance:r /grant:r SYSTEM:(OI)(CI)F Administrators:(OI)(CI)F Users:(OI)(CI)RX"
    FixLabel = 'Lock folder permissions'
    Test = {
        param($Ctx, $Def)
        $root = (Resolve-Path (Join-Path $script:EngineRoot '..')).Path.TrimEnd('\')
        $rel = Read-BwJson (Join-Path $root 'release.json')
        $items = @(); $data = @(); $tamper = $false; $appStale = $false
        if ($rel) {
            # Both directions: every expected file must exist and match, and every present file must be expected.
            $expected = @{}; foreach ($p in $rel.files.PSObject.Properties) { $expected[$p.Name] = $p.Value }
            $editable = @($rel.editable | Where-Object { $_ }); if (!$editable.Count) { $editable = @('config/profile.json') }
            $roots = @($root)
            $app = Join-Path $script:DataRoot 'app'; if ((Test-Path $app) -and $app -ne $root) { $roots += $app }
            foreach ($r in $roots) {
                $isApp = $r -ne $root
                $present = @{}
                foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -File -Force -ErrorAction SilentlyContinue)) {
                    $relPath = $f.FullName.Substring($r.Length).TrimStart('\').Replace('\', '/')
                    if ($relPath -eq 'release.json' -or $relPath -match '^\.git/') { continue }
                    if ($isApp -and $relPath -notmatch '^(engine|config)/') { continue }
                    $present[$relPath] = 1
                    $bad = $null
                    if (!$expected.ContainsKey($relPath)) { $bad = "UNEXPECTED file: $($f.FullName)" }
                    elseif ((Get-BwContentHash $f.FullName) -ne $expected[$relPath]) {
                        if ($editable -contains $relPath) { if (!$isApp) { $items += "EDITED (expected, competition profile): $($f.FullName)" } }
                        else { $bad = "MODIFIED: $($f.FullName)" }
                    }
                    if ($bad) { $items += $bad; if ($isApp) { $appStale = $true } else { $tamper = $true } }
                }
                foreach ($k in $expected.Keys) {
                    if ($isApp -and $k -notmatch '^(engine|config)/') { continue }
                    if (!$present.ContainsKey($k)) { $items += "MISSING: $(Join-Path $r $k)"; if ($isApp) { $appStale = $true } else { $tamper = $true } }
                }
            }
        } else { $items += 'No release.json: integrity cannot be verified (run tools\New-BulwarkRelease.ps1 before publishing).' }
        foreach ($p in @($root, $script:DataRoot)) {
            foreach ($b in @(Get-BwWritableByNonAdmins $p)) { $items += "WRITABLE ${p}: $b"; $data += $p }
        }
        $data = @($data | Select-Object -Unique)
        if ($tamper) { New-BwResult -Status fail -Summary 'Bulwark files were modified, added or deleted since release.' -Items $items -Data $data }
        elseif ($appStale) { New-BwResult -Status fail -Summary 'Sentinel runs an older or altered copy of Bulwark; refresh it from the verified copy.' -Items $items -Data @($data + '__refresh_app__') }
        elseif ($data.Count) { New-BwResult -Status fail -Summary 'Non-administrators can write to Bulwark folders.' -Items $items -Data $data }
        elseif (!$rel) { New-BwResult -Status warn -Summary 'No release manifest to verify against.' -Items $items }
        else { New-BwResult -Status pass -Summary "All $(@($rel.files.PSObject.Properties).Count) files match release $($rel.version) (fingerprint $(Get-BwReleaseFingerprint)); none missing or added; folders are admin-only." -Items $items }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $msg = @()
        foreach ($p in @($Result.data | Where-Object { $_ -ne '__refresh_app__' })) { Protect-BwFolder $p; $msg += "locked $p" }
        if (@($Result.data) -contains '__refresh_app__') { Install-BwSentinel | Out-Null; $msg += 'refreshed Sentinel''s copy from the verified Bulwark folder' }
        @{ undo = @(); message = (($msg -join '; ') + '. Files modified in the main folder must be replaced from a fresh download.') }
    }
}

Add-BwCheck @{
    Id = 'TOOLS-VERIFIED'; Title = 'Third-party tools are present and hash-verified'; Category = 'Drift & detection'; Severity = 'low'; Phase = 2
    Scoring = 'none'; Attack = @('T1195.002')
    Description = 'Sysmon and its configuration are downloaded from the publisher and checked against pinned SHA-256 hashes (tools.json) before Bulwark ever runs them.'
    FixLabel = 'Download and verify tools'
    Test = {
        param($Ctx, $Def)
        $s = @(Get-BwToolStatus)
        # Optional tools (e.g. Snaffler, which Defender blocks) are listed but never required or installed automatically.
        $missing = @($s | Where-Object { !$_.installed -and !$_.optional })
        $items = @($s | ForEach-Object { "$($_.title) $($_.version): $(if ($_.installed) { "verified by $($_.verified) at $($_.time)" } elseif ($_.optional) { "optional, not installed: $($_.optionalWhy)" } elseif ($_.staged) { 'staged, not installed' } else { 'not downloaded' })" })
        if ($missing.Count) { New-BwResult -Status warn -Summary "$($missing.Count) tool(s) not yet downloaded and verified." -Items $items -Data @($missing | ForEach-Object name) }
        else { New-BwResult -Status pass -Summary "$($s.Count) tool(s) verified." -Items $items }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        # Each tool on its own: one failed download or hash mismatch must not stop the others (this runs inside "Lock the doors").
        $done = @(); $failed = @()
        foreach ($n in @($Result.data)) { try { $done += (Install-BwTool $n).name } catch { $failed += "${n}: $($_.Exception.Message)" } }
        if (!$done.Count -and $failed.Count) { throw "No tool could be installed. $($failed -join ' | ')" }
        @{ undo = @(); message = "Verified and installed: $(if ($done.Count) { $done -join ', ' } else { 'none needed' })." + $(if ($failed.Count) { " NOT installed: $($failed -join ' | ')" } else { '' }) }
    }
}
