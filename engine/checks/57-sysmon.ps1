# Sysmon: install from the hash-verified tool cache, keep it running with the pinned sysmon-modular config.

function Get-BwSysmonState {
    $svc = Get-Service -Name Sysmon64, Sysmon -ErrorAction SilentlyContinue | Select-Object -First 1
    $drv = Get-Service -Name SysmonDrv -ErrorAction SilentlyContinue
    $hash = "$(Get-BwReg 'HKLM:\SYSTEM\CurrentControlSet\Services\SysmonDrv\Parameters' 'ConfigHash')"
    $cfg = Get-BwToolFile 'sysmon-config' 'sysmonconfig.xml'
    $want = if ($cfg) { (Get-FileHash -LiteralPath $cfg -Algorithm SHA256).Hash } else { $null }
    [ordered]@{ service = $(if ($svc) { $svc.Name }); running = ($svc -and $svc.Status -eq 'Running' -and $drv -and $drv.Status -eq 'Running'); configHash = $hash; wantHash = $want; configOk = ($want -and $hash -match [regex]::Escape($want)) }
}

Add-BwCheck @{
    Id = 'LOG-SYSMON'; Title = 'Sysmon is running with the pinned sysmon-modular config'; Category = 'Logging'; Severity = 'high'; Phase = 2
    Scoring = 'low'; ScoringNote = 'Sysmon adds roughly 20-60 MB of memory use on a quiet DC. It does not block anything; it only records.'
    Attack = @('T1562.006', 'T1003.001', 'T1055', 'T1071')
    Description = 'Sysmon records what Windows logs miss: process hashes and parents, network connections per process, LSASS access, remote threads, named pipes (C2 implants), WMI persistence, registry autoruns and driver loads. Sentinel turns these into alerts. Installed from the hash-verified tool cache (Sysmon from Microsoft, sysmon-modular balanced config, MIT).'
    Manual = "Sysmon64.exe -accepteula -i sysmonconfig.xml    (update config: Sysmon64.exe -c sysmonconfig.xml; remove: Sysmon64.exe -u)`nEvents: Applications and Services Logs > Microsoft > Windows > Sysmon > Operational"
    FixLabel = 'Install / repair Sysmon'
    Test = {
        param($Ctx, $Def)
        $s = Get-BwSysmonState
        $items = @("service: $(if ($s.service) { $s.service } else { 'not installed' }); running: $($s.running)", "config hash: $($s.configHash)", "pinned config: $(if ($s.wantHash) { $s.wantHash } else { 'not downloaded yet' })")
        if (!$s.service) { New-BwResult -Status fail -Summary 'Sysmon is not installed.' -Items $items }
        elseif (!$s.running) { New-BwResult -Status fail -Summary 'Sysmon is installed but not running (possibly stopped by an attacker).' -Items $items }
        elseif ($s.wantHash -and !$s.configOk) { New-BwResult -Status warn -Summary 'Sysmon runs a different configuration than the pinned one.' -Items $items }
        else { New-BwResult -Status pass -Summary 'Sysmon running with the pinned configuration.' -Items $items }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        foreach ($n in 'sysmon', 'sysmon-config') { if (!(Get-BwToolFile $n $(if ($n -eq 'sysmon') { 'Sysmon64.exe' } else { 'sysmonconfig.xml' }))) { Install-BwTool $n | Out-Null } }
        $exe = Get-BwToolFile 'sysmon' 'Sysmon64.exe'; $cfg = Get-BwToolFile 'sysmon-config' 'sysmonconfig.xml'
        $before = Get-BwSysmonState
        # Sysmon writes its banner to stderr; under ErrorActionPreference=Stop PowerShell 5.1 would treat that as a failure.
        $run = {
            param([string[]]$ArgList)
            $out = [IO.Path]::GetTempFileName(); $err = [IO.Path]::GetTempFileName()
            $p = Start-Process -FilePath $exe -ArgumentList $ArgList -Wait -PassThru -NoNewWindow -RedirectStandardOutput $out -RedirectStandardError $err
            $text = (@(Get-Content $out) + @(Get-Content $err) | ForEach-Object { $_ -replace "`0", '' } | Where-Object { $_ -and $_ -notmatch '^(Sysmon v|System Monitor|Copyright|Sysinternals|By Mark)' }) -join ' '
            Remove-Item $out, $err -ErrorAction SilentlyContinue
            if ($p.ExitCode -ne 0) { throw "Sysmon exited with $($p.ExitCode): $text" }
            $text
        }
        if (!$before.service) { $o = & $run @('-accepteula', '-i', "`"$cfg`"") }
        else {
            if (!$before.running) { Start-Service SysmonDrv -ErrorAction SilentlyContinue; Start-Service $before.service }
            $o = & $run @('-c', "`"$cfg`"")
        }
        Start-Sleep -Seconds 3
        $undo = if (!$before.service) { @((Register-BwUndo ([ordered]@{ kind = 'sysmon-installed'; path = $exe }))) } else { @() }
        @{ undo = $undo; message = "Sysmon $(if ($before.service) { 'reconfigured' } else { 'installed' }) with the pinned config. $((@($o) | Select-Object -Last 1))" }
    }
}
