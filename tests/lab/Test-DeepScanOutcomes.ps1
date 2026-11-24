<#
  Lab only, runs IN the AD guest (elevated). Drives the real Run-DeepScan.ps1 with stand-in tool binaries to check that every
  adapter outcome is reported truthfully, then measures Defender's MpCmdRun exit codes.
  Uses a separate data folder (C:\ProgramData\BulwarkDeepTest) and removes it at the end.
#>
param([string]$Root = 'C:\Bulwark')
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$out = 'C:\BulwarkSoak\deepscan.log'; New-Item -ItemType Directory C:\BulwarkSoak -Force | Out-Null; Remove-Item $out -ErrorAction SilentlyContinue
function L([string]$s) { Add-Content $out "$((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))Z $s" }
$pass = 0; $fail = 0
function T([string]$Name, [bool]$Ok, [string]$Detail) { if ($Ok) { $script:pass++; L "PASS $Name" } else { $script:fail++; L "FAIL $Name :: $Detail" } }

$env:BULWARK_DATA = 'C:\ProgramData\BulwarkDeepTest'
Remove-Item $env:BULWARK_DATA -Recurse -Force -ErrorAction SilentlyContinue
Import-Module "$Root\engine\Bulwark.psd1" -Force -DisableNameChecking
$m = Get-Module Bulwark

# A stand-in tool: BWFAKE=write0 writes the report named after -o and exits 0, none0 exits 0 with no report, none1 exits 1.
$src = @'
using System; using System.IO;
public static class P { public static int Main(string[] a) {
  string mode = Environment.GetEnvironmentVariable("BWFAKE") ?? "none0";
  string o = null; for (int i = 0; i < a.Length - 1; i++) if (a[i] == "-o") o = a[i + 1].Trim('"');
  if (mode == "write0" && o != null) {
    if (o.EndsWith(".jsonl")) File.WriteAllText(o, "{\"Timestamp\":\"2026-11-24 10:00:00.000 -08:00\",\"RuleTitle\":\"Bulwark test detection\",\"Level\":\"high\",\"Computer\":\"CCDC-AD\",\"Channel\":\"Sec\",\"EventID\":4688,\"RecordID\":1,\"Details\":{\"Cmdline\":\"test\"}}\n");
    else File.WriteAllText(o, "\"Time\",\"Entry Location\",\"Entry\",\"Enabled\",\"Category\",\"Profile\",\"Description\",\"Signer\",\"Company\",\"Image Path\",\"Version\",\"Launch String\"\n");
    return 0; }
  return mode == "none1" ? 1 : 0; } }
'@
$fakeExe = Join-Path $env:TEMP 'bw-fake-tool.exe'
Add-Type -TypeDefinition $src -OutputAssembly $fakeExe -OutputType ConsoleApplication
foreach ($t in @(@('hayabusa', 'hayabusa-4.4.0-win-x64.exe'), @('autoruns', 'autorunsc64.exe'))) {
    $dir = & $m { param($n) Get-BwToolDir $n } $t[0]
    New-Item -ItemType Directory "$dir\files" -Force | Out-Null
    Copy-Item $fakeExe "$dir\files\$($t[1])" -Force
    & $m { param($d, $n, $e) Write-BwJson ([ordered]@{ name = $n; version = 'test'; sha256 = 'test'; verified = 'test stand-in'; time = (Get-Date).ToString('o'); path = "$d\files"; files = @{ $e = (Get-FileHash "$d\files\$e" -Algorithm SHA256).Hash } }) (Join-Path $d 'bulwark-tool.json') } $dir $t[0] $t[1]
}
$deep = & $m { Get-BwDeepDir }
function Run-Tool([string]$Tool, [string]$Mode) {
    $env:BWFAKE = $Mode
    $req = Join-Path $deep 'request.json'
    & $m { param($p, $t) Write-BwJson ([ordered]@{ tools = @($t); requested = (Get-Date).ToString('o') }) $p } $req $Tool
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$Root\engine\Run-DeepScan.ps1" -Request $req | Out-Null
    Get-Content (Join-Path $deep "$Tool.json") -Raw | ConvertFrom-Json
}

$a = Run-Tool 'hayabusa' 'write0'; L "hayabusa write0: status=$($a.status) findings=$(@($a.findings).Count) err=$($a.error)"
T 'hayabusa: completed with a report => findings/clean' ($a.status -in 'findings', 'clean') "$($a.status) $($a.error)"
$b = Run-Tool 'hayabusa' 'none1'; L "hayabusa none1: status=$($b.status) err=$($b.error) lastGood=$($b.lastGood.time)"
T 'hayabusa: non-zero exit and no report => failed, last good result kept with its time' ($b.status -eq 'failed' -and $b.lastGood -and $b.lastGood.time -eq $a.time) "$($b.status) lastGood=$($b.lastGood.time)"
$res = & $m { Get-BwDeepScanResults }
$stale = @($res.findings | Where-Object { $_.stale })
T 'results view shows the last good findings marked stale while the latest attempt failed' (@($a.findings).Count -eq 0 -or $stale.Count -gt 0) "stale=$($stale.Count)"
$c = Run-Tool 'hayabusa' 'none0'; L "hayabusa none0: status=$($c.status) note=$($c.note)"
T 'hayabusa: clean exit and no results file => clean with an explicit zero-detections note (no fake file)' ($c.status -eq 'clean' -and $c.note -match 'zero detections' -and !(Test-Path "$deep\work-hayabusa\hayabusa.jsonl")) "$($c.status) $($c.note)"
$d = Run-Tool 'autoruns' 'none0'; L "autoruns none0: status=$($d.status) err=$($d.error)"
T 'autoruns: exit 0 but no CSV => failed (not "clean")' ($d.status -eq 'failed' -and $d.error -match 'not produced') "$($d.status) $($d.error)"
$e = Run-Tool 'autoruns' 'write0'; L "autoruns write0: status=$($e.status) err=$($e.error)"
T 'autoruns: report with no entries => clean' ($e.status -eq 'clean') "$($e.status) $($e.error)"
$f = Run-Tool 'autoruns' 'none1'; L "autoruns none1: status=$($f.status) err=$($f.error) lastGood=$($f.lastGood.status)"
T 'autoruns: failure after a clean run keeps lastGood=clean' ($f.status -eq 'failed' -and $f.lastGood.status -eq 'clean') "$($f.status) $($f.lastGood.status)"
$st = & $m { Get-BwDeepScanStatus }
$ha = @($st.tools | Where-Object name -eq 'autoruns')[0]
T 'status view separates the latest attempt (failed) from the last successful run' ($ha.status -eq 'failed' -and $ha.lastGood.time) "status=$($ha.status) lastGood=$($ha.lastGood.time)"

# Defender: what MpCmdRun returns for a clean folder, a missing path and a detection (EICAR test file).
$mp = Join-Path $env:ProgramFiles 'Windows Defender\MpCmdRun.exe'
$clean = 'C:\BwDefTest\clean'; $hit = 'C:\BwDefTest\hit'; New-Item -ItemType Directory $clean, $hit -Force | Out-Null; Set-Content "$clean\a.txt" 'hello'
function Scan([string]$p) { $o = & $mp -Scan -ScanType 3 -File $p -DisableRemediation 2>&1 | Out-String; @{ code = $LASTEXITCODE; out = ($o -replace '\s+', ' ').Trim() } }
$r1 = Scan $clean; L "MpCmdRun clean folder: exit $($r1.code) | $($r1.out.Substring(0, [Math]::Min(160, $r1.out.Length)))"
$r2 = Scan 'C:\BwDefTest\does-not-exist'; L "MpCmdRun missing path: exit $($r2.code) | $($r2.out.Substring(0, [Math]::Min(160, $r2.out.Length)))"
# The standard, harmless EICAR antivirus test string, assembled at run time so this script is not itself flagged.
$eicar = [Text.Encoding]::ASCII.GetString([Convert]::FromBase64String('WDVPIVAlQEFQWzRcUFpYNTQoUF4pN0NDKTd9JEVJQ0FSLVNUQU5EQVJELUFOVElWSVJVUy1URVNULUZJTEUhJEgrSCo='))
Set-MpPreference -DisableRealtimeMonitoring $true
try {
    [IO.File]::WriteAllText("$hit\eicar.com", $eicar)
    $r3 = Scan $hit; L "MpCmdRun folder with EICAR (real-time protection paused): exit $($r3.code) | $($r3.out.Substring(0, [Math]::Min(200, $r3.out.Length)))"
} finally {
    Remove-Item "$hit\eicar.com" -Force -ErrorAction SilentlyContinue
    Set-MpPreference -DisableRealtimeMonitoring $false
    L "real-time protection back on: $((Get-MpComputerStatus).RealTimeProtectionEnabled)"
}
$ok = Get-Content "$Root\engine\Run-DeepScan.ps1" -Raw
L "MpCmdRun exit codes: clean=$($r1.code) detection=$($r3.code) failed scan=$($r2.code)"
T 'Defender adapter does not trust the exit code alone (2 = threats OR failure): requires the "Scan finished" line' ($r2.code -eq $r3.code -and $ok -match 'Scan finished' -and $r2.out -notmatch 'Scan finished' -and $r3.out -match 'Scan finished') "missing=$($r2.code) hit=$($r3.code)"
Remove-Item C:\BwDefTest -Recurse -Force -ErrorAction SilentlyContinue

Remove-Module Bulwark; Remove-Item $env:BULWARK_DATA -Recurse -Force -ErrorAction SilentlyContinue; Remove-Item $fakeExe -ErrorAction SilentlyContinue
L "SUMMARY pass=$pass fail=$fail"
