# Egress control and DC port scoping.
# C2 implants and download cradles (PowerShell, rundll32, mshta, certutil...) need outbound connections. The DC never needs these
# programs to reach outside the team network, so block them to every non-internal address. Default outbound stays Allow
# (DNS forwarding, Windows Update and Defender updates keep working).

$script:BwEgressPrograms = @(
    '%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe', '%SystemRoot%\SysWOW64\WindowsPowerShell\v1.0\powershell.exe',
    '%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell_ise.exe', '%ProgramFiles%\PowerShell\7\pwsh.exe',
    '%SystemRoot%\System32\cmd.exe', '%SystemRoot%\SysWOW64\cmd.exe', '%SystemRoot%\System32\rundll32.exe', '%SystemRoot%\SysWOW64\rundll32.exe',
    '%SystemRoot%\System32\regsvr32.exe', '%SystemRoot%\SysWOW64\regsvr32.exe', '%SystemRoot%\System32\mshta.exe', '%SystemRoot%\SysWOW64\mshta.exe',
    '%SystemRoot%\System32\certutil.exe', '%SystemRoot%\System32\bitsadmin.exe', '%SystemRoot%\System32\wscript.exe', '%SystemRoot%\System32\cscript.exe',
    '%SystemRoot%\SysWOW64\wscript.exe', '%SystemRoot%\SysWOW64\cscript.exe', '%SystemRoot%\System32\curl.exe', '%SystemRoot%\System32\msiexec.exe',
    '%SystemRoot%\System32\hh.exe', '%SystemRoot%\System32\ftp.exe', '%SystemRoot%\System32\wbem\WMIC.exe',
    '%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe', '%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe',
    '%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe', '%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\RegAsm.exe',
    '%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\RegSvcs.exe'
)

function Get-BwEgressRuleName([string]$Program) { 'Bulwark-Egress-' + (($Program -replace '^%\w+%\\', '' -replace '[\\ .%]', '_') -replace '_+', '_') }

function Get-BwEgressMissing($Ctx) {
    $want = @($script:BwEgressPrograms | Where-Object { Test-Path ([Environment]::ExpandEnvironmentVariables($_)) })
    $ext = @(Get-BwExternalRanges (Get-BwInternalNets $Ctx))
    $extKey = Get-BwAddrKey $ext
    foreach ($p in $want) {
        $n = Get-BwEgressRuleName $p
        $r = Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue
        if (!$r) { [pscustomobject]@{ program = $p; name = $n; why = 'missing' }; continue }
        if ("$($r.Enabled)" -ne 'True' -or "$($r.Action)" -ne 'Block') { [pscustomobject]@{ program = $p; name = $n; why = 'disabled' }; continue }
        $have = @(($r | Get-NetFirewallAddressFilter).RemoteAddress | ForEach-Object { "$_" })
        if ((Get-BwAddrKey $have) -ne $extKey) { [pscustomobject]@{ program = $p; name = $n; why = 'out of date (internal subnets changed)' } }
    }
}

function Install-BwEgressRules($Ctx, $Missing) {
    $ext = @(Get-BwExternalRanges (Get-BwInternalNets $Ctx))
    foreach ($m in @($Missing)) {
        $existed = [bool](Get-NetFirewallRule -Name $m.name -ErrorAction SilentlyContinue)
        Remove-NetFirewallRule -Name $m.name -ErrorAction SilentlyContinue
        New-NetFirewallRule -Name $m.name -DisplayName "Bulwark egress block: $(Split-Path $m.program -Leaf) to outside the team network" -Direction Outbound -Action Block -Program $m.program -RemoteAddress $ext -Profile Any | Out-Null
        if (!$existed) { (Register-BwUndo ([ordered]@{ kind = 'fwrule-created'; name = $m.name })) }
    }
    Write-BwJson ([ordered]@{ installed = (Get-Date).ToString('o'); nets = @(Get-BwInternalNets $Ctx) }) (Get-BwPath 'egress.json')
}

function Invoke-BwWithEgressOpen([scriptblock]$Script) {
    # Bulwark's own downloads run in powershell.exe: open ONLY the powershell.exe egress block rule(s), only for the duration,
    # and verify they are back on afterwards (also after a failed download).
    $me = [Diagnostics.Process]::GetCurrentProcess().MainModule.FileName
    $rules = @(Get-NetFirewallRule -Name 'Bulwark-Egress-*' -ErrorAction SilentlyContinue | Where-Object { "$($_.Enabled)" -eq 'True' } | Where-Object {
            $prog = "$(($_ | Get-NetFirewallApplicationFilter).Program)"
            [Environment]::ExpandEnvironmentVariables($prog) -ieq $me -or $prog -match '(?i)\\powershell\.exe$'
        })
    try { if ($rules.Count) { $rules | Disable-NetFirewallRule }; & $Script }
    finally {
        if ($rules.Count) {
            for ($i = 0; $i -lt 3; $i++) {
                try { $rules | ForEach-Object { Enable-NetFirewallRule -Name $_.Name } } catch {}
                $off = @($rules | Where-Object { "$((Get-NetFirewallRule -Name $_.Name -ErrorAction SilentlyContinue).Enabled)" -ne 'True' })
                if (!$off.Count) { break }
                Start-Sleep -Seconds 1
            }
            if ($off.Count) { throw "Egress block rule(s) could not be re-enabled after the download: $(@($off | ForEach-Object Name) -join ', '). Re-run the FW-EGRESS-LOLBINS fix." }
        }
    }
}

Add-BwCheck @{
    Id = 'FW-EGRESS-LOLBINS'; Title = 'Script hosts and LOLBins cannot connect out of the team network'; Category = 'Firewall'; Severity = 'high'; Phase = 1
    Scoring = 'low'; ScoringNote = 'Outbound block only for interpreters and LOLBins, and only to addresses outside the internal subnets. Inbound scoring (DNS, WinRM, ICMP) and replies to it are unaffected; dns.exe, Windows Update and Defender are not in the list.'
    Attack = @('T1071', 'T1105', 'T1218')
    Description = 'CCDC red teams run C2 (Mythic, Sliver, Cobalt Strike) and download cradles through powershell, rundll32, mshta, certutil and similar, and those implants call OUT. Default outbound is Allow, so without this nothing stops a beacon. Internal subnets come from profile.json network.internalSubnets, or the subnets the DC is attached to when that is not set. Bulwark''s own tool downloads open the block only while they run.'
    FixLabel = 'Add egress block rules'
    Test = {
        param($Ctx, $Def)
        $bad = @(Get-BwEgressMissing $Ctx)
        $nets = @(Get-BwInternalNets $Ctx)
        if ($bad.Count) { New-BwResult -Status fail -Summary "$($bad.Count) program(s) can still reach outside the team network." -Items (@("Internal subnets: $($nets -join ', ')") + @($bad | ForEach-Object { "$(Split-Path $_.program -Leaf): $($_.why)" })) -Data $bad }
        else { New-BwResult -Status pass -Summary "Script hosts and LOLBins are blocked outside $($nets -join ', ')." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(Install-BwEgressRules $Ctx $Result.data)
        $undo += (Register-BwUndo ([ordered]@{ kind = 'file-created'; path = (Get-BwPath 'egress.json') }))
        @{ undo = $undo; message = "Egress blocked for $(@($Result.data).Count) program(s). Sentinel re-creates these rules if they are deleted or the firewall is reset." }
    }
}

# ---------------------------------------------------------------- scope DC-only ports to the team network

$script:BwScopeGroups = @('Active Directory Domain Services', 'Kerberos Key Distribution Center', 'Netlogon Service', 'DFS Replication', 'DFS Management',
    'File and Printer Sharing', 'Active Directory Web Services', 'DNS Service', 'Remote Desktop', 'Windows Management Instrumentation (WMI)',
    'Remote Service Management', 'Remote Event Log Management', 'Remote Scheduled Tasks Management', 'Remote Volume Management')

function Get-BwScopeCandidates($Ctx) {
    $scoredPorts = @(@($Ctx.Profile.scored | ForEach-Object { $_.ports } | Where-Object { $_ } | ForEach-Object { "$($_.port)" }) + '5986' | Select-Object -Unique)
    $netKey = Get-BwAddrKey (Get-BwInternalNets $Ctx)
    foreach ($r in @(Get-NetFirewallRule -PolicyStore PersistentStore -Direction Inbound -Action Allow -ErrorAction SilentlyContinue | Where-Object { $script:BwScopeGroups -contains $_.DisplayGroup })) {
        $pf = $r | Get-NetFirewallPortFilter
        if ("$($pf.Protocol)" -match '(?i)icmp') { continue }
        if (@($pf.LocalPort | Where-Object { $scoredPorts -contains "$_" }).Count) { continue }
        $ra = @(($r | Get-NetFirewallAddressFilter).RemoteAddress | ForEach-Object { "$_" })
        if ((Get-BwAddrKey $ra) -eq $netKey) { continue }
        [pscustomobject]@{ name = $r.Name; display = $r.DisplayName; group = $r.DisplayGroup; enabled = "$($r.Enabled)"; remote = $ra; ports = "$($pf.Protocol)/$(@($pf.LocalPort) -join ',')" }
    }
}

Add-BwCheck @{
    Id = 'FW-SCOPE-DC-PORTS'; Title = 'Domain-only ports (SMB, RPC, LDAP, Kerberos) accept only the team network'; Category = 'Firewall'; Severity = 'medium'; Phase = 3
    Scoring = 'medium'; ScoringNote = 'Scored ports (DNS 53, WinRM 5985) and ICMP are never scoped: they stay open to any source (packet rules 9 and 12). Every domain member must be inside the internal subnets first, or it loses logon and Group Policy. Check profile.json network.internalSubnets before applying.'
    Attack = @('T1210', 'T1021.002', 'T1003.006')
    Description = 'ZeroLogon, DCSync, psexec-style remote services and pass-the-hash all need SMB/RPC/LDAP on the DC. Red team boxes outside the team network have no business there. This limits the built-in DC role rules to the internal subnets; it is network segmentation, not a scorer-only rule.'
    FixLabel = 'Limit to internal subnets'
    Test = {
        param($Ctx, $Def)
        $c = @(Get-BwScopeCandidates $Ctx)
        $nets = @(Get-BwInternalNets $Ctx)
        if ($c.Count) { New-BwResult -Status warn -Summary "$($c.Count) DC role rule(s) accept any source." -Items (@("Would limit to: $($nets -join ', ')") + @($c | ForEach-Object { "$($_.group): $($_.display) $($_.ports) from $($_.remote -join ',')" })) -Data @($c | ForEach-Object { [ordered]@{ name = $_.name; remote = $_.remote } }) }
        else { New-BwResult -Status pass -Summary "DC role ports accept only $($nets -join ', ')." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $nets = @(Get-BwInternalNets $Ctx)
        $undo = @(foreach ($r in @($Result.data)) { Set-NetFirewallRule -Name $r.name -RemoteAddress $nets; (Register-BwUndo ([ordered]@{ kind = 'fwrule-scope'; name = $r.name; old = @($r.remote) })) })
        @{ undo = $undo; message = "Limited $($undo.Count) rule(s) to $($nets -join ', ')." }
    }
}
