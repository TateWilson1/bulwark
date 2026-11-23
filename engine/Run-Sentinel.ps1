# Entry point for the "Bulwark Sentinel" scheduled task (runs as SYSTEM every minute).
$ErrorActionPreference = 'Continue'
try {
    Import-Module (Join-Path $PSScriptRoot 'Bulwark.psd1') -Force -DisableNameChecking
    Invoke-BwSentinelPass | Out-Null
} catch {
    $log = Join-Path $env:ProgramData 'Bulwark\sentinel-errors.log'
    Add-Content -LiteralPath $log -Value ("{0} {1}" -f (Get-Date -Format o), $_.Exception.Message)
}
