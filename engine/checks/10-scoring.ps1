# Scoring preservation checks. These protect the 40% functional-service score (packet p.14-15, 17, 21).

Add-BwCheck @{
    Id = 'SCORE-DNS-RECORDS'; Title = 'Scored DNS records answer exactly as expected'; Category = 'Scoring'; Severity = 'critical'; Phase = 0
    Scoring = 'none'; Attack = @('T1565.002', 'T1584.002')
    Description = 'The scoring engine performs DNS lookups against the DC. A missing record, a changed address, or an extra A record that the Red Team added (round-robin) costs points every round.'
    Manual = 'Get-DnsServerResourceRecord -ZoneName <zone> -Name <host> -RRType A. Remove rogue records and recreate the expected one. Also check the zone allows only secure dynamic updates (DNS-DYNAMIC-UPDATE).'
    FixLabel = 'Repair records (remove rogue, add expected)'
    Test = {
        param($Ctx, $Def)
        $bad = @(); $data = @()
        foreach ($svc in @($Ctx.Profile.scored)) {
            foreach ($rec in @($svc.records)) {
                if (!$rec -or $rec.type -ne 'A') { continue }
                $zone = (@(Get-DnsServerZone | Where-Object { !$_.IsReverseLookupZone -and ($rec.name -eq $_.ZoneName -or $rec.name.EndsWith('.' + $_.ZoneName)) } | Sort-Object { $_.ZoneName.Length } -Descending)[0]).ZoneName
                if (!$zone) { $bad += "$($rec.name): no authoritative zone on this server"; continue }
                $hostName = if ($rec.name -eq $zone) { '@' } else { $rec.name.Substring(0, $rec.name.Length - $zone.Length - 1) }
                $have = @(Get-DnsServerResourceRecord -ZoneName $zone -Name $hostName -RRType A -ErrorAction SilentlyContinue | ForEach-Object { $_.RecordData.IPv4Address.ToString() })
                $want = @($rec.answer)
                $missing = @($want | Where-Object { $have -notcontains $_ }); $extra = @($have | Where-Object { $want -notcontains $_ })
                if ($missing.Count -or $extra.Count) {
                    $bad += "$($rec.name): have [$($have -join ', ')] want [$($want -join ', ')]"
                    $data += [ordered]@{ zone = $zone; host = $hostName; missing = $missing; extra = $extra }
                }
                foreach ($mode in 'UDP', 'TCP') {
                    try {
                        $q = @{ Name = $rec.name; Type = 'A'; Server = $Ctx.Profile.dc.internalIp; DnsOnly = $true; NoHostsFile = $true; QuickTimeout = $true; ErrorAction = 'Stop' }
                        if ($mode -eq 'TCP') { $q.TcpOnly = $true }
                        $ans = @(Resolve-DnsName @q | Where-Object { $_.Type -eq 'A' } | ForEach-Object IPAddress)
                        if ((@($ans | Sort-Object) -join ',') -ne (@($want | Sort-Object) -join ',')) { $bad += "$($rec.name) over $mode answered [$($ans -join ', ')]" }
                    } catch { $bad += "$($rec.name) over $mode failed: $($_.Exception.Message)" }
                }
            }
        }
        if ($bad.Count) { New-BwResult -Status fail -Summary 'A scored DNS lookup would not return the expected answer.' -Items $bad -Data $data }
        else { New-BwResult -Status pass -Summary 'All scored records resolve exactly as expected over UDP and TCP.' }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($d in @($Result.data)) {
            foreach ($ip in @($d.extra)) {
                Remove-DnsServerResourceRecord -ZoneName $d.zone -Name $d.host -RRType A -RecordData $ip -Force
                $undo += (Register-BwUndo ([ordered]@{ kind = 'dnsrecord-removed'; zone = $d.zone; name = $d.host; data = $ip }))
            }
            foreach ($ip in @($d.missing)) {
                Add-DnsServerResourceRecordA -ZoneName $d.zone -Name $d.host -IPv4Address $ip
                $undo += (Register-BwUndo ([ordered]@{ kind = 'dnsrecord-added'; zone = $d.zone; name = $d.host; data = $ip }))
            }
        }
        Clear-DnsServerCache -Force -ErrorAction SilentlyContinue
        @{ undo = $undo; message = "Removed $(@($undo | Where-Object kind -eq 'dnsrecord-removed').Count) rogue and added $(@($undo | Where-Object kind -eq 'dnsrecord-added').Count) expected record(s)." }
    }
}

Add-BwCheck @{
    Id = 'SCORE-FIREWALL-EXPOSURE'; Title = 'Scored ports are reachable from every source (no knife-edge rules)'; Category = 'Scoring'; Severity = 'critical'; Phase = 0
    Scoring = 'none'; Attack = @('T1562.004')
    Description = 'Packet rule 9 requires public services to stay available from all source IPs; allowing only the scoring engine ("knife-edge") is prohibited and can be penalised. Loopback tests bypass Windows Firewall, so this check evaluates the active firewall policy for each scored port and for ICMP (rule 12).'
    Manual = 'Create inbound allow rules with RemoteAddress Any for each scored port and ICMPv4 echo. Block individual malicious IPs only after confirming they are not the scorer.'
    FixLabel = 'Add allow-from-any rules for scored ports'
    Test = {
        param($Ctx, $Def)
        $fw = Get-BwFirewallModel $Ctx
        $items = @(); $data = @(); $worst = 'pass'
        foreach ($svc in @($Ctx.Profile.scored)) {
            $targets = @(foreach ($p in @($svc.ports)) { if ($p) { @{ proto = $p.protocol; port = [int]$p.port } } })
            if ($svc.icmp) { $targets += @{ icmp = $true } }
            foreach ($t in $targets) {
                $e = if ($t.icmp) { Get-BwExposure $fw -Icmp } else { Get-BwExposure $fw $t.proto $t.port }
                $line = "$($svc.name) $($e.label): $($e.state)" + $(if ($e.state -eq 'open' -and $e.allows.Count) { " via $(@($e.allows)[0])" } else { '' })
                if ($e.state -eq 'restricted') { $line += " (only: $($e.allows -join '; '))"; if ($worst -ne 'fail') { $worst = 'fail' } }
                if ($e.state -eq 'blocked') { $line += $(if ($e.blocks.Count) { " (blocked by: $($e.blocks -join '; '))" } else { ' (no allow rule; default inbound block)' }); $worst = 'fail' }
                $items += $line
                if ($e.state -in 'restricted', 'blocked') { $data += [ordered]@{ service = $svc.name; proto = $t.proto; port = $t.port; icmp = [bool]$t.icmp; blockRules = @($e.blockRules) } }
            }
        }
        if ($worst -eq 'fail') { New-BwResult -Status fail -Summary 'At least one scored port is blocked or restricted to specific sources.' -Items $items -Data $data }
        else { New-BwResult -Status pass -Summary "Every scored port and ICMP echo is allowed from any source on the $($fw.Profile) profile." -Items $items }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($d in @($Result.data)) {
            foreach ($b in @($d.blockRules)) { Disable-NetFirewallRule -Name $b; $undo += (Register-BwUndo ([ordered]@{ kind = 'fwrule-disabled'; name = $b })) }
            if ($d.icmp) {
                $name = 'Bulwark-Scored-ICMPv4-Echo'
                if (!(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
                    New-NetFirewallRule -Name $name -DisplayName 'Bulwark Scored ICMPv4 echo (any source)' -Direction Inbound -Action Allow -Protocol ICMPv4 -IcmpType 8 -Profile Any -RemoteAddress Any | Out-Null
                    $undo += (Register-BwUndo ([ordered]@{ kind = 'fwrule-created'; name = $name }))
                }
            } else {
                $name = "Bulwark-Scored-$($d.proto)-$($d.port)"
                if (!(Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
                    New-NetFirewallRule -Name $name -DisplayName "Bulwark Scored $($d.service) $($d.proto)/$($d.port) (any source)" -Direction Inbound -Action Allow -Protocol $d.proto -LocalPort $d.port -Profile Any -RemoteAddress Any | Out-Null
                    $undo += (Register-BwUndo ([ordered]@{ kind = 'fwrule-created'; name = $name }))
                }
            }
        }
        @{ undo = $undo; message = "Created or re-enabled $($undo.Count) firewall rule change(s) for scored services." }
    }
}

Add-BwCheck @{
    Id = 'SCORE-SERVICES'; Title = 'Scored and core domain services are running and set to start automatically'; Category = 'Scoring'; Severity = 'critical'; Phase = 0
    Scoring = 'none'; Attack = @('T1489')
    Description = 'DNS and WinRM are scored directly; NTDS, Netlogon, KDC and ADWS keep authentication working for every other scored box that depends on AD.'
    FixLabel = 'Set to Automatic and start'
    Test = {
        param($Ctx, $Def)
        $names = @($Ctx.Profile.coreServices) + @($Ctx.Profile.scored | ForEach-Object { $_.services }) | Where-Object { $_ } | Select-Object -Unique
        $bad = @(foreach ($n in $names) {
            $s = Get-CimInstance Win32_Service -Filter "Name='$n'"
            if (!$s) { "$n missing" } elseif ($s.State -ne 'Running' -or $s.StartMode -ne 'Auto') { "$n is $($s.State) / $($s.StartMode)" }
        })
        if ($bad.Count) { New-BwResult -Status fail -Summary 'A required service is stopped or not automatic.' -Items $bad -Data @($bad | ForEach-Object { ($_ -split ' ')[0] }) }
        else { New-BwResult -Status pass -Summary "$(@($names).Count) required services running and automatic." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @(foreach ($n in @($Result.data)) { if (Get-Service $n -ErrorAction SilentlyContinue) { Set-BwServiceState -Name $n -StartType Automatic -Status Running } })
        @{ undo = $undo; message = "Started $($undo.Count) service(s)." }
    }
}

Add-BwCheck @{
    Id = 'SCORE-WINRM'; Title = 'WinRM scoring endpoint works end to end'; Category = 'Scoring'; Severity = 'critical'; Phase = 0
    Scoring = 'none'; Attack = @('T1021.006')
    Description = 'The packet scores "AD-WinRM": the engine authenticates to WinRM and runs a PowerShell command. This verifies the HTTP listener, WS-Management identify, an authenticated PowerShell round trip, and the dedicated scoring endpoint when one is configured. Do NOT disable WinRM to stop lateral movement; restrict who can use it instead.'
    Manual = 'Enable-PSRemoting -Force recreates the listener and default endpoints. Recreate a custom scoring endpoint with the lab script scripts/scoring/Install-AdScoreEndpoint.ps1.'
    FixLabel = 'Re-enable PowerShell remoting'
    Irreversible = $true
    Test = {
        param($Ctx, $Def)
        $p = Invoke-BwProbes $Ctx
        $w = @($p.probes | Where-Object { $_.id -like 'winrm-*' -or $_.id -eq 'svc-WinRM' })
        $listeners = @(Get-ChildItem WSMan:\localhost\Listener -ErrorAction SilentlyContinue | ForEach-Object { ($_.Keys -join ' ') })
        $items = @($w | ForEach-Object { "$(if ($_.ok) { 'OK  ' } else { 'FAIL' }) $($_.name): $($_.detail)" }) + @("Listeners: $($listeners -join '; ')")
        $fail = @($w | Where-Object { -not $_.ok })
        if (!($listeners -match 'Transport=HTTP')) { $fail += 'no HTTP listener' }
        if ($fail.Count) { New-BwResult -Status fail -Summary 'WinRM scoring path is broken.' -Items $items }
        else { New-BwResult -Status pass -Summary 'Listener, identify, authenticated command and scoring endpoint all work.' -Items $items }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        Set-Service WinRM -StartupType Automatic; Start-Service WinRM
        Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
        @{ undo = @(); message = 'WinRM service started and PowerShell remoting re-enabled. Custom endpoints must be recreated manually if missing.' }
    }
}

Add-BwCheck @{
    Id = 'SCORE-ACCOUNTS'; Title = 'Scoring accounts are enabled, unlocked and usable'; Category = 'Scoring'; Severity = 'critical'; Phase = 0
    Scoring = 'none'; Attack = @('T1531', 'T1110.003')
    Description = 'Red Teams disable, lock out or expire the accounts the scorer logs in with. Change their passwords only together with a Quotient PCR submission (CSV username,password) so the scorer learns the new value.'
    Manual = 'Unlock-ADAccount / Enable-ADAccount. After any password change for a scored user, submit username,password on the Quotient PCR tab immediately.'
    FixLabel = 'Enable and unlock'
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $items = @(); $data = @()
        foreach ($a in @($Ctx.Profile.scoringAccounts)) {
            $u = Get-ADUser -Filter "SamAccountName -eq '$a'" -Properties LockedOut, AccountExpirationDate, PasswordExpired, pwdLastSet, memberOf
            if (!$u) { $items += "${a}: not found"; continue }
            $bad = @()
            if (!$u.Enabled) { $bad += 'disabled' }
            if ($u.LockedOut) { $bad += 'locked out' }
            if ($u.pwdLastSet -eq 0) { $bad += 'must change password at next logon' }
            elseif ($u.PasswordExpired) { $bad += 'password expired' }
            if ($u.AccountExpirationDate -and $u.AccountExpirationDate -lt (Get-Date)) { $bad += 'account expired' }
            if ($bad.Count) { $items += "${a}: $($bad -join ', ')"; $data += $u.DistinguishedName }
        }
        if ($items.Count) { New-BwResult -Status fail -Summary 'A scoring account cannot authenticate.' -Items $items -Data $data }
        else { New-BwResult -Status pass -Summary "$(@($Ctx.Profile.scoringAccounts).Count) scoring account(s) usable." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($dn in @($Result.data)) {
            $u = Get-ADUser -Identity $dn -Properties LockedOut, AccountExpirationDate
            if (!$u.Enabled) { Enable-ADAccount -Identity $dn; $undo += (Register-BwUndo ([ordered]@{ kind = 'adenabled'; dn = $dn; old = $false })) }
            if ($u.LockedOut) { Unlock-ADAccount -Identity $dn }
            if ($u.AccountExpirationDate -and $u.AccountExpirationDate -lt (Get-Date)) { Clear-ADAccountExpiration -Identity $dn }
        }
        @{ undo = $undo; message = 'Enabled/unlocked scoring accounts. Expired or must-change passwords need a new password plus a Quotient PCR submission.' }
    }
}
