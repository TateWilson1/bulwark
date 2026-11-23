# Drift and compromise indicators against the most recent saved baseline.

function Add-BwDriftCheck {
    param([string]$Id, [string]$Title, [string]$Severity, [string[]]$Sections, [string[]]$Attack, [string]$Description, [string[]]$Kinds = @('added', 'removed', 'changed'), [string]$FailStatus = 'fail', [scriptblock]$Filter)
    Add-BwCheck @{
        Id = $Id; Title = $Title; Category = 'Drift & detection'; Severity = $Severity; Phase = 4; Scoring = 'none'; Attack = $Attack
        Description = "$Description Compared against the most recent saved baseline; save one right after your first hardening pass."
        Manual = 'Investigate each change: who made it (Security log 4720/4728/4732/4756/4698/7045/5136), from where (4624 source IP), and when. Revert it, then document it in an incident report.'
        Sections = $Sections; Kinds = $Kinds; FailStatus = $FailStatus; Filter = $Filter
        Test = {
            param($Ctx, $Def)
            $b = Get-BwBaselineForCtx $Ctx
            if (!$b) { return New-BwResult -Status skip -Summary 'No baseline saved yet.' }
            $live = Get-BwInventoryCached $Ctx
            $d = Compare-BwInventory $b.inventory $live $Def.Sections
            $items = @()
            foreach ($s in $Def.Sections) {
                foreach ($k in $Def.Kinds) {
                    foreach ($e in @($d[$s].$k)) {
                        $line = if ($k -eq 'changed') { "$s changed: $($e.k): $($e.old) -> $($e.new)" } else { "$s ${k}: $($e.k) $(if ($e.v -and $e.v -ne $e.k) { "($($e.v))" })" }
                        if (!$Def.Filter -or (& $Def.Filter $s $k $e)) { $items += $line }
                    }
                }
            }
            if ($items.Count) { New-BwResult -Status $Def.FailStatus -Summary "$($items.Count) change(s) since baseline '$($b.name)'." -Items $items }
            else { New-BwResult -Status pass -Summary "No changes since baseline '$($b.name)' ($([datetime]::Parse($b.time).ToString('MM-dd HH:mm')))." }
        }
    }
}

Add-BwDriftCheck -Id 'DRIFT-PRIVILEGED' -Title 'No new privileged group memberships since baseline' -Severity critical -Sections 'privileged' -Kinds 'added' -Attack 'T1098' -Description 'A new member of an admin group is the strongest single indicator of domain compromise.'
Add-BwDriftCheck -Id 'DRIFT-USERS' -Title 'No accounts created, deleted or re-flagged since baseline' -Severity high -Sections 'users', 'computers' -Attack 'T1136.002', 'T1098' -Description 'New users, new machine accounts (RBCD/noPac prep) and changed userAccountControl flags.' -Filter { param($s, $k, $e) !($k -eq 'changed' -and ($e.old -replace 'pwdLastSet=\S*', '') -eq ($e.new -replace 'pwdLastSet=\S*', '')) }
Add-BwDriftCheck -Id 'DRIFT-PERSISTENCE' -Title 'No new services, tasks, autoruns or WMI consumers since baseline' -Severity high -Sections 'services', 'tasks', 'autoruns', 'wmi' -Kinds 'added', 'changed' -Attack 'T1543.003', 'T1053.005', 'T1547.001', 'T1546.003' -Description 'New execution points on the DC.' -Filter { param($s, $k, $e) !($s -eq 'tasks' -and $k -eq 'changed' -and ($e.old -replace 'state=\w+;', '') -eq ($e.new -replace 'state=\w+;', '')) }
Add-BwDriftCheck -Id 'DRIFT-GPO' -Title 'No Group Policy objects created or modified since baseline' -Severity medium -Sections 'gpos', 'netlogon' -Attack 'T1484.001' -Description 'GPO edits and new logon scripts push code to every domain machine.' -FailStatus warn
Add-BwDriftCheck -Id 'DRIFT-DNS' -Title 'No DNS records changed since baseline' -Severity medium -Sections 'dns' -Attack 'T1565.002' -Description 'Changed or new records can redirect scored traffic or enable WPAD/relay attacks. Dynamic client registrations also appear here.' -FailStatus warn
Add-BwDriftCheck -Id 'DRIFT-NETWORK' -Title 'No new listening ports, firewall rules or shares since baseline' -Severity high -Sections 'ports', 'firewall', 'shares', 'defender' -Kinds 'added', 'changed' -Attack 'T1562.004', 'T1571', 'T1562.001' -Description 'New allow rules, listeners, shares or Defender exclusions indicate an implant or an attacker opening access.' -Filter { param($s, $k, $e) !($s -eq 'firewall' -and $e.k -like 'Bulwark-*') }
