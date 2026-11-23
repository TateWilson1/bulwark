# Runs Testimo in its own process (it sets global preferences and loads large modules) and writes
# normalised results for Bulwark. Started by Start-BwTestimo; arguments come from a request file.
param([Parameter(Mandatory)][string]$Request)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$dir = Split-Path -Parent $Request
$statusPath = Join-Path $dir 'status.json'
function Set-RunStatus($h) { [IO.File]::WriteAllText($statusPath, ($h | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false))) }
$started = (Get-Date).ToString('o')
$req = [IO.File]::ReadAllText($Request) | ConvertFrom-Json
try {
    Import-Module (Join-Path $PSScriptRoot 'Bulwark.psd1') -Force -DisableNameChecking
    Import-Module Testimo -ErrorAction Stop
    $catalog = @(Get-TestimoSources | ForEach-Object { $_ })
    $pattern = & (Get-Module Bulwark) { $script:TestimoCcdcPattern }
    $keys = switch ($req.mode) {
        'all' { @($catalog | ForEach-Object Source) }
        'custom' { @($req.sources | Where-Object { $_ }) }
        default { @($catalog | Where-Object { $_.Source -match $pattern -or "$($_.Category)" -match '(?i)security' } | ForEach-Object Source) }
    }
    if (!$keys.Count) { throw 'No Testimo sources selected.' }
    Set-RunStatus ([ordered]@{ state = 'running'; pid = $PID; mode = $req.mode; started = $started; sources = $keys.Count })
    $exports = Join-Path (Split-Path -Parent $dir) 'exports'
    New-Item -ItemType Directory -Path $exports -Force | Out-Null
    $report = Join-Path $exports ("testimo-{0}.html" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $params = (Get-Command Invoke-Testimo).Parameters
    $call = @{ Sources = $keys; PassThru = $true; FilePath = $report }
    if ($params.ContainsKey('HideHTML')) { $call.HideHTML = $true }
    if ($params.ContainsKey('SkipRODC')) { $call.SkipRODC = $true }
    if ($params.ContainsKey('AlwaysShowSteps')) { $call.AlwaysShowSteps = $true }
    $raw = @(Invoke-Testimo @call 6>$null 3>$null | ForEach-Object { $_ })
    $global:ErrorActionPreference = 'Continue'
    $nameToKey = @{}; foreach ($c in $catalog) { if ($c.Name) { $nameToKey["$($c.Name)"] = $c.Source } }
    $results = @(foreach ($r in $raw) {
            if (!$r -or !$r.PSObject.Properties['Status']) { continue }
            $r | Add-Member -NotePropertyName SourceKey -NotePropertyValue $nameToKey["$($r.Source)"] -Force
            & (Get-Module Bulwark) { param($x) ConvertFrom-BwTestimoResult $x } $r
        })
    $failed = @($results | Where-Object { $_.status -eq 'fail' }).Count
    $out = [ordered]@{ time = (Get-Date).ToString('o'); mode = $req.mode; sources = $keys; report = $report; results = $results }
    [IO.File]::WriteAllText((Join-Path $dir 'results.json'), ($out | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    Set-RunStatus ([ordered]@{ state = 'done'; mode = $req.mode; started = $started; finished = (Get-Date).ToString('o'); count = $results.Count; failed = $failed; report = $report })
} catch {
    Set-RunStatus ([ordered]@{ state = 'error'; mode = $req.mode; started = $started; finished = (Get-Date).ToString('o'); error = $_.Exception.Message })
}
