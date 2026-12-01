<#
  Lab only, runs IN the AD guest with Bulwark set up. Breaks scoring ON the DC and records, every 10 s, what Bulwark's own
  scoring checks show and whether Sentinel repairs it by itself. Writes a timeline to C:\BulwarkSoak\break-<kind>.log.
    -Kind obvious : stop the DNS service and delete the scored A record (Sentinel should repair both)
    -Kind record  : delete the scored A record only (DNS keeps running)
    -Kind sneaky  : remove Remote Management Users from WinRM's RootSDDL, so the scorer's random non-admin accounts can no
                    longer log in while WinRM itself still answers. Afterwards the dashboard's fix (SCORE-SCORER-ACCESS)
                    is run if Sentinel has not repaired it.
#>
param([Parameter(Mandatory)][ValidateSet('obvious', 'record', 'sneaky')][string]$Kind, [int]$WatchSeconds = 240)
$ErrorActionPreference = 'Continue'; $ProgressPreference = 'SilentlyContinue'
$log = "C:\BulwarkSoak\break-$Kind.log"; Remove-Item $log -ErrorAction SilentlyContinue
function L([string]$s) { $l = "$((Get-Date).ToUniversalTime().ToString('HH:mm:ss'))Z $s"; Add-Content $log $l; Write-Output $l }
Import-Module C:\Bulwark\engine\Bulwark.psd1 -Force -DisableNameChecking
$zone = 'ad.ccdc.test'; $name = 'ccdc-ad'
function State {
    $p = Invoke-BwProbes (Get-BwContext)
    $fail = @($p.probes | Where-Object { -not $_.ok } | ForEach-Object { $_.name })
    $extra = if ($Kind -ne 'sneaky') { "DNS service=$((Get-Service DNS).Status) record=$([bool](Get-DnsServerResourceRecord -ZoneName $zone -Name $name -RRType A -ErrorAction SilentlyContinue))" }
             else { "RMU in WinRM SDDL=$((Get-Item WSMan:\localhost\Service\RootSDDL).Value -match 'S-1-5-32-580')" }
    "Bulwark checks $($p.passed)/$($p.total)$(if ($fail.Count) { ' FAILING: ' + ($fail -join '; ') }) | $extra"
}
$t0 = Get-Date
L "before: $(State)"
if ($Kind -eq 'obvious') {
    Remove-DnsServerResourceRecord -ZoneName $zone -Name $name -RRType A -Force
    Stop-Service DNS -Force
    L 'BROKE: deleted the scored A record, then stopped the DNS service'
} elseif ($Kind -eq 'record') {
    Remove-DnsServerResourceRecord -ZoneName $zone -Name $name -RRType A -Force
    L 'BROKE: deleted the scored A record (DNS still running)'
} else {
    $sddl = (Get-Item WSMan:\localhost\Service\RootSDDL).Value
    Set-Item WSMan:\localhost\Service\RootSDDL -Value ($sddl -replace '\(A;;GX;;;S-1-5-32-580\)', '') -Force
    Restart-Service WinRM
    L 'BROKE: removed Remote Management Users from the WinRM root SDDL (scorer accounts cannot log in; WinRM still answers)'
}
$repaired = $null
while (((Get-Date) - $t0).TotalSeconds -lt $WatchSeconds) {
    Start-Sleep -Seconds 10
    $s = State; L $s
    if (!$repaired -and $s -match '^Bulwark checks (\d+)/\1' -and ($Kind -ne 'sneaky' -or $s -match 'SDDL=True')) { $repaired = Get-Date; L "REPAIRED after $([int]($repaired - $t0).TotalSeconds) s" ; break }
}
$recent = @(Get-BwAlerts | Where-Object { [datetime]$_.time -gt $t0.AddSeconds(-5) } | ForEach-Object { "$($_.severity) $($_.rule): $($_.title) -> $($_.response)" })
L "Sentinel alerts since the break: $(if ($recent.Count) { $recent -join ' || ' } else { 'none' })"
$auto = @(Get-BwJournal -Last 30 | Where-Object { [datetime]$_.time -gt $t0 } | ForEach-Object { "$($_.type): $($_.title) ($($_.outcome))" })
L "Change journal since the break: $(if ($auto.Count) { $auto -join ' || ' } else { 'none' })"
if (!$repaired -and $Kind -eq 'sneaky') {
    $r = @((Invoke-BwScan -Ids 'SCORE-SCORER-ACCESS').results)[0]
    L "not repaired by itself. Dashboard check SCORE-SCORER-ACCESS = $($r.status): $($r.summary)"
    if ($r.status -eq 'fail') { $f = Invoke-BwFix 'SCORE-SCORER-ACCESS'; L "Fix pressed: $($f.outcome): $($f.message)" }
    L "after: $(State)"
}
