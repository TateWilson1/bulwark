# Microsoft Defender Attack Surface Reduction rules (built into Server 2022 Defender; no MDE license needed).

$script:AsrRules = [ordered]@{
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2' = @{ name = 'Block credential stealing from LSASS'; mode = 1 }
    'e6db77e5-3df2-4cf1-b95a-636979351e5b' = @{ name = 'Block persistence through WMI event subscription'; mode = 1 }
    '56a863a9-875e-4185-98a7-b882c64b5ce5' = @{ name = 'Block abuse of exploited vulnerable signed drivers'; mode = 1 }
    '33ddedf1-c6e0-47cb-833e-de6133960387' = @{ name = 'Block rebooting machine in Safe Mode'; mode = 1 }
    'd3e037e1-3eb8-44c8-a917-57927947596d' = @{ name = 'Block JavaScript or VBScript from launching downloaded executables'; mode = 1 }
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4' = @{ name = 'Block untrusted and unsigned processes that run from USB'; mode = 1 }
    'd1e49aac-8f56-4280-b9ba-993a6d77406c' = @{ name = 'Process creations from PsExec and WMI commands (audit only: may affect remote admin/scoring)'; mode = 2 }
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc' = @{ name = 'Execution of potentially obfuscated scripts (audit only: needs cloud protection)'; mode = 2 }
}

function Get-BwAsrState {
    $mp = Get-MpPreference
    $ids = @($mp.AttackSurfaceReductionRules_Ids); $acts = @($mp.AttackSurfaceReductionRules_Actions)
    $cur = @{}; for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i]) { $cur[$ids[$i].ToLower()] = [int]$acts[$i] } }
    $cur
}

Add-BwCheck @{
    Id = 'AV-ASR-RULES'; Title = 'Defender attack surface reduction rules protect the DC'; Category = 'Host defense'; Severity = 'high'; Phase = 1
    Scoring = 'low'; ScoringNote = 'Six rules block (LSASS theft, WMI persistence, vulnerable drivers, Safe Mode reboot, script-launched downloads, unsigned USB processes); the PsExec/WMI and obfuscated-script rules only audit so remote administration and scoring keep working. The scoring guard re-tests DNS/WinRM afterwards.'
    Attack = @('T1003.001', 'T1546.003', 'T1068', 'T1562.009')
    Description = 'ASR rules stop common Red Team tradecraft at the Defender level, even when run as administrator: Mimikatz-style LSASS reads, WMI event-subscription persistence, vulnerable-driver kernel exploits, and Safe-Mode reboots used to bypass Defender. Blocks show up as Defender event 1121 and in Sentinel alerts.'
    Manual = "Set-MpPreference -AttackSurfaceReductionRules_Ids <guid> -AttackSurfaceReductionRules_Actions Enabled   (AuditMode for audit)`nGet-MpPreference | Select AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions"
    FixLabel = 'Enable ASR rules'
    Test = {
        param($Ctx, $Def)
        try { $cur = Get-BwAsrState } catch { return New-BwResult -Status error -Summary "Defender unavailable: $($_.Exception.Message)" }
        $bad = @(); $data = @()
        foreach ($id in $script:AsrRules.Keys) {
            $want = $script:AsrRules[$id].mode; $have = $cur[$id]
            $ok = if ($want -eq 1) { $have -eq 1 } else { $have -in 1, 2, 6 }
            if (!$ok) { $bad += "$($script:AsrRules[$id].name): $(if ($null -eq $have) { 'not configured' } else { "mode $have" }) (want $(if ($want -eq 1) { 'Block' } else { 'Audit' }))"; $data += [ordered]@{ id = $id; want = $want; old = $have } }
        }
        if ($bad.Count) { New-BwResult -Status fail -Summary "$($bad.Count) of $($script:AsrRules.Count) ASR rules not in place." -Items $bad -Data $data }
        else { New-BwResult -Status pass -Summary "All $($script:AsrRules.Count) ASR rules configured (6 block, 2 audit)." }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $undo = @()
        foreach ($d in @($Result.data)) {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $d.id -AttackSurfaceReductionRules_Actions $(if ($d.want -eq 1) { 'Enabled' } else { 'AuditMode' })
            $undo += (Register-BwUndo ([ordered]@{ kind = 'asr'; id = $d.id; old = $d.old; name = $script:AsrRules[$d.id].name }))
        }
        @{ undo = $undo; message = "Configured $($undo.Count) ASR rule(s)." }
    }
}
