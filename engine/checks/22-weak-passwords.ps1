# Weak-password check. PASSIVE ONLY: it never makes a logon attempt, so it cannot lock out anyone (including scoring accounts
# nobody recognised, accounts under fine-grained lockout policies, or accounts another party is failing logons against).
# It reports the result of the deep scan's offline password test (DSInternals: hashes read over replication from this DC and
# compared locally), which is the only weak-password test Bulwark performs. Live online guessing was removed.

function Get-BwWeakPwFindings {
    # Accounts the last offline test flagged, with when that test ran. $null when it has never run.
    $r = Read-BwJson (Join-Path (Get-BwPath 'deepscan') 'passwords.json')
    if (!$r) { return $null }
    $weak = @(); $empty = @()
    foreach ($f in @($r.findings)) {
        $names = @("$($f.detail)" -split ',\s*' | Where-Object { $_ })
        if ($f.id -eq 'WeakPassword') { $weak += $names } elseif ($f.id -eq 'EmptyPassword') { $empty += $names }
    }
    [ordered]@{ time = $r.time; status = $r.status; error = $r.error; weak = @($weak | Select-Object -Unique); empty = @($empty | Select-Object -Unique) }
}

Add-BwCheck @{
    Id = 'ID-WEAK-PASSWORDS'; Title = 'No account uses a guessable password'; Category = 'Accounts & Kerberos'; Severity = 'high'; Phase = 1
    Scoring = 'medium'; ScoringNote = 'The fix rotates only accounts the shared account policy allows by default (never scoring, candidate-scorer, service, protected or keep-listed accounts). Any domain account may be on the scorer''s list: submit the CSV on Quotient PCR right away.'
    Attack = @('T1110.003', 'T1078.002')
    Description = 'Red Teams spray Password1!/Welcome1!/Season+Year passwords at every account. Bulwark tests this OFFLINE only: the deep scan''s "Password audit" (DSInternals) compares every account''s hash on this DC with a list of common passwords, without any logon, so nothing can be locked out. This check is passive and reports that result, including when it ran and whether it completed. Bulwark does not store any password or hash.'
    FixLabel = 'Give weak accounts new random passwords'
    Irreversible = $true
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        $w = Get-BwWeakPwFindings
        if (!$w) { return New-BwResult -Status info -Summary 'Not assessed yet: run the deep scan''s Password audit (offline, no logons, no lockout risk).' }
        $when = "Offline password audit of $($w.time)"
        if ($w.status -in 'failed', 'timeout') { return New-BwResult -Status warn -Summary "Coverage INCOMPLETE: the last offline password audit did not finish ($($w.status)). Run it again." -Items @("$when", "$($w.error)") }
        # Accounts whose password changed after the audit are no longer known to be weak.
        $since = try { [datetime]::Parse($w.time) } catch { Get-Date }
        $still = @(foreach ($n in @($w.weak + $w.empty | Select-Object -Unique)) {
                $u = Get-BwUsers $Ctx | Where-Object { $_.SamAccountName -eq $n } | Select-Object -First 1
                if ($u -and $u.Enabled -and (!$u.PasswordLastSet -or $u.PasswordLastSet -lt $since)) { $n }
            })
        $items = @("$when ($($w.status)); every enabled account on this DC was compared offline.")
        if ($w.status -eq 'partial') { $items += "Coverage may be incomplete: $($w.error)" }
        if ($still.Count) { New-BwResult -Status fail -Summary "$($still.Count) account(s) have a guessable password (not changed since the audit)." -Items (@($still | ForEach-Object { "${_}: weak or empty password" }) + $items) -Data $still }
        elseif ($w.status -eq 'partial') { New-BwResult -Status warn -Summary 'No weak passwords found, but the last audit was only partly complete.' -Items $items }
        else { New-BwResult -Status pass -Summary 'No guessable passwords in the last offline audit (or they have been changed since).' -Items $items }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $rot = Invoke-BwPasswordRotation -Users @($Result.data)
        @{ undo = @(); message = "New passwords for $($rot.count) account(s)$(if (@($rot.excluded).Count) { "; kept $(@($rot.excluded).Count) excluded by the account policy (rotate them yourself from the Passwords tab with explicit selection)" }); CSV saved to $($rot.file). Submit it on Quotient > PCR now." }
    }
}
