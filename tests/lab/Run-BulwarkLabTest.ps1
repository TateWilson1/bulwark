<#
.SYNOPSIS
  Lab only: tests the fix/codex-review-safety Bulwark build on the running AD VM.
.DESCRIPTION
  1. Takes a VMware snapshot of the AD VM ("pre-bulwark-fix-test-<time>") so everything can be rolled back.
  2. Copies this folder (bulwark\ + Test-BulwarkFixes.ps1) into the guest through VMware Tools.
  3. Runs Test-BulwarkFixes.ps1 in the guest as the lab domain admin (state\secrets\ad-admin.clixml, DPAPI).
  4. Copies results.txt back next to this script.
  Nothing on the host is changed except results.txt. Run from Windows PowerShell or PowerShell 7 (no elevation needed):
      powershell -ExecutionPolicy Bypass -File "$HOME\Documents\CCDC-VMware-Lab\bulwark-test\Run-BulwarkLabTest.ps1"
#>
[CmdletBinding()]
param([string]$Vm = 'ad', [switch]$NoSnapshot)
$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$lab = Split-Path -Parent $here
$vmrun = Join-Path ${env:ProgramFiles(x86)} 'VMware\VMware Workstation\vmrun.exe'
if (!(Test-Path $vmrun)) { $vmrun = Join-Path $env:ProgramFiles 'VMware\VMware Workstation\vmrun.exe' }
$vmx = Join-Path $lab "vms\$Vm\$Vm.vmx"
$running = @(& $vmrun -T ws list)
if (@($running | Where-Object { $_ -ieq $vmx }).Count -eq 0) { throw "The $Vm VM is not running. Start it with .\lab.ps1 start $Vm -Single, then run this again." }
$cred = Import-Clixml (Join-Path $lab "state\secrets\$Vm-admin.clixml")
$auth = @('-T', 'ws', '-gu', $cred.UserName, '-gp', $cred.GetNetworkCredential().Password)

if (!$NoSnapshot) {
    $snap = "pre-bulwark-fix-test-$(Get-Date -Format yyyyMMdd-HHmm)"
    Write-Host "Taking snapshot '$snap' of $Vm (rollback point)..." -ForegroundColor Cyan
    & $vmrun -T ws snapshot $vmx $snap
    if ($LASTEXITCODE) { throw 'Snapshot failed; not running the test.' }
}

$zip = Join-Path $env:TEMP "bulwark-test-$([guid]::NewGuid().ToString('N')).zip"
Remove-Item (Join-Path $here 'results.txt') -ErrorAction SilentlyContinue
try {
    Compress-Archive -Path (Join-Path $here 'bulwark'), (Join-Path $here 'Test-BulwarkFixes.ps1') -DestinationPath $zip
    Write-Host 'Copying the test build into the guest...' -ForegroundColor Cyan
    & $vmrun @auth CopyFileFromHostToGuest $vmx $zip 'C:\Windows\Temp\bulwark-test.zip'
    if ($LASTEXITCODE) { throw 'VMware Tools could not copy the package into the guest.' }
    $cmd = "Remove-Item C:\BulwarkTestSrc -Recurse -Force -ErrorAction SilentlyContinue; Expand-Archive C:\Windows\Temp\bulwark-test.zip C:\BulwarkTestSrc -Force; Remove-Item C:\Windows\Temp\bulwark-test.zip; & C:\BulwarkTestSrc\Test-BulwarkFixes.ps1 *> C:\BulwarkTestSrc\console.txt"
    $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    Write-Host 'Running the tests in the guest (takes a few minutes)...' -ForegroundColor Cyan
    & $vmrun @auth runProgramInGuest $vmx 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -ExecutionPolicy Bypass -EncodedCommand $enc
    if ($LASTEXITCODE) { Write-Warning "The guest run returned $LASTEXITCODE; fetching whatever results exist." }
    foreach ($f in 'results.txt', 'console.txt') {
        & $vmrun @auth CopyFileFromGuestToHost $vmx "C:\BulwarkTestSrc\$f" (Join-Path $here $f)
    }
    if (Test-Path (Join-Path $here 'results.txt')) { Get-Content (Join-Path $here 'results.txt') } else { Write-Warning 'No results.txt came back.' }
} finally { Remove-Item $zip -ErrorAction SilentlyContinue }
