# Verified third-party tool bootstrap and Bulwark's own integrity checking.

function Get-BwToolManifest {
    $p = Join-Path $script:EngineRoot '..\config\tools.json'
    @(([IO.File]::ReadAllText($p) | ConvertFrom-Json).tools | ForEach-Object { $_ })
}

function Get-BwToolDir([string]$Name) { Get-BwPath "tools\$Name" }

function Get-BwToolStatus {
    @(foreach ($t in Get-BwToolManifest) {
            $m = Read-BwJson (Join-Path (Get-BwToolDir $t.name) 'bulwark-tool.json')
            $staged = Test-Path (Join-Path (Get-BwToolDir $t.name) "download\$($t.file)")
            [ordered]@{ name = $t.name; title = $t.title; version = $t.version; license = $t.license; installed = [bool]$m; sha256 = $m.sha256; verified = $m.verified; time = $m.time; staged = $staged }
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
    $t = Get-BwToolManifest | Where-Object name -eq $Name
    if (!$t) { throw "Unknown tool $Name." }
    $dir = Get-BwToolDir $Name
    $dl = Join-Path $dir 'download'; New-Item -ItemType Directory -Path $dl -Force | Out-Null
    $file = Join-Path $dl $t.file
    if (!(Test-Path $file)) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        $ProgressPreference = 'SilentlyContinue'
        Invoke-BwWithEgressOpen { Invoke-WebRequest -Uri $t.url -OutFile $file -UseBasicParsing -TimeoutSec 120 }
    }
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    $how = 'sha256'
    $out = Join-Path $dir 'files'
    if (Test-Path $out) { Remove-Item $out -Recurse -Force }
    New-Item -ItemType Directory -Path $out -Force | Out-Null
    if ($t.type -eq 'zip') { Expand-Archive -LiteralPath $file -DestinationPath $out -Force } else { Copy-Item -LiteralPath $file -Destination (Join-Path $out $t.file) }
    if ($hash -ne $t.sha256) {
        if ($t.fallback -eq 'authenticode-microsoft' -and (Test-BwMicrosoftSigned $out)) { $how = 'microsoft-signature (sha256 changed: newer upstream release)' }
        else { Remove-Item $out, $file -Recurse -Force -ErrorAction SilentlyContinue; throw "$Name failed verification: sha256 $hash does not match the pinned $($t.sha256). Not installed." }
    }
    Get-ChildItem -LiteralPath $out -Recurse -File | Unblock-File
    # Hash every executable/script as installed, so the deep scan can refuse to run a binary changed after verification.
    $fileHashes = [ordered]@{}
    foreach ($f in @(Get-ChildItem -LiteralPath $out -Recurse -File -Include *.exe, *.dll, *.ps1, *.psm1, *.psd1)) { $fileHashes[$f.FullName.Substring($out.Length).TrimStart('\')] = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash }
    $m = [ordered]@{ name = $Name; version = $t.version; sha256 = $hash; verified = $how; time = (Get-Date).ToString('o'); path = $out; files = $fileHashes }
    Write-BwJson $m (Join-Path $dir 'bulwark-tool.json')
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
        $root = (Resolve-Path (Join-Path $script:EngineRoot '..')).Path
        $rel = Read-BwJson (Join-Path $root 'release.json')
        $items = @(); $data = @(); $tamper = $false; $appStale = $false
        if ($rel) {
            $expected = @{}; foreach ($p in $rel.files.PSObject.Properties) { $expected[$p.Name] = $p.Value }
            $roots = @($root)
            $app = Join-Path $script:DataRoot 'app'; if ((Test-Path $app) -and $app -ne $root) { $roots += $app }
            foreach ($r in $roots) {
                foreach ($f in @(Get-ChildItem -LiteralPath $r -Recurse -File -Include *.ps1, *.psm1, *.psd1, *.json, *.js, *.html, *.css, *.cmd)) {
                    $relPath = $f.FullName.Substring($r.Length).TrimStart('\').Replace('\', '/')
                    if ($relPath -in 'release.json', 'config/profile.json') { continue }
                    if ($r -ne $root -and $relPath -notmatch '^(engine|config)/') { continue }
                    $bad = $null
                    if (!$expected.ContainsKey($relPath)) { if ($relPath -match '\.(ps1|psm1|psd1|cmd|js)$') { $bad = "UNEXPECTED file: $($f.FullName)" } }
                    elseif ((Get-BwContentHash $f.FullName) -ne $expected[$relPath]) { $bad = "MODIFIED: $($f.FullName)" }
                    if ($bad) { $items += $bad; if ($r -eq $root) { $tamper = $true } else { $appStale = $true } }
                }
            }
        } else { $items += 'No release.json: integrity cannot be verified (run tools\New-BulwarkRelease.ps1 before publishing).' }
        foreach ($p in @($root, $script:DataRoot)) {
            foreach ($b in @(Get-BwWritableByNonAdmins $p)) { $items += "WRITABLE ${p}: $b"; $data += $p }
        }
        $data = @($data | Select-Object -Unique)
        if ($tamper) { New-BwResult -Status fail -Summary 'Bulwark files were modified or added since release.' -Items $items -Data $data }
        elseif ($appStale) { New-BwResult -Status fail -Summary 'Sentinel runs an older or altered copy of Bulwark; refresh it from the verified copy.' -Items $items -Data @($data + '__refresh_app__') }
        elseif ($data.Count) { New-BwResult -Status fail -Summary 'Non-administrators can write to Bulwark folders.' -Items $items -Data $data }
        elseif (!$rel) { New-BwResult -Status warn -Summary 'No release manifest to verify against.' -Items $items }
        else { New-BwResult -Status pass -Summary "All $(@($rel.files.PSObject.Properties).Count) files match release $($rel.version) (fingerprint $(Get-BwReleaseFingerprint)); folders are admin-only." }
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
        $missing = @($s | Where-Object { !$_.installed })
        $items = @($s | ForEach-Object { "$($_.title) $($_.version): $(if ($_.installed) { "verified by $($_.verified) at $($_.time)" } elseif ($_.staged) { 'staged, not installed' } else { 'not downloaded' })" })
        if ($missing.Count) { New-BwResult -Status warn -Summary "$($missing.Count) tool(s) not yet downloaded and verified." -Items $items -Data @($missing | ForEach-Object name) }
        else { New-BwResult -Status pass -Summary "$($s.Count) tool(s) verified." -Items $items }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $done = @(foreach ($n in @($Result.data)) { (Install-BwTool $n).name })
        @{ undo = @(); message = "Verified and installed: $($done -join ', ')." }
    }
}
