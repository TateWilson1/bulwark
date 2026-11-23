# Weak-password audit: tries a short list of guessable passwords against each enabled account, the way a Red Team spray would,
# but only where it cannot lock anyone out. Scoring and protected accounts are never tried (a failed try counts toward lockout).

function Get-BwWeakGuesses($Ctx, [string]$User) {
    $y = (Get-Date).Year
    $list = @('Password1!', 'Password123!', 'Welcome1!', 'Changeme1!', 'P@ssw0rd', 'Passw0rd!', "Summer$y!", "Winter$y!", "Spring$y!", "Fall$y!", "Autumn$y!", "Company$y!", 'Qwerty123!', "$User", "$($User)1!", "$($User)123!")
    $list += @($Ctx.Profile.weakPasswordGuesses | Where-Object { $_ })   # e.g. the packet's default password
    @($list | Where-Object { $_ } | Select-Object -Unique)
}

function Find-BwWeakPasswords($Ctx) {
    # Online guessing can lock accounts, so it is careful: each account's RESULTANT lockout policy (fine-grained PSOs included),
    # badPwdCount read from the PDC emulator (where failed logons are forwarded) before EVERY guess, guesses validated against
    # that same PDC, and each guess counted as two failures (Negotiate may try Kerberos and then NTLM). It stops for an account
    # as soon as it gets within three failures of its threshold.
    Add-Type -AssemblyName System.DirectoryServices.AccountManagement
    $pdc = (Get-ADDomain).PDCEmulator
    $domainThreshold = [int](Get-ADDefaultDomainPasswordPolicy -Server $pdc).LockoutThreshold
    $skip = @(@($Ctx.Profile.scoringAccounts) + @($Ctx.ScorerCandidates) + @($Ctx.Profile.protectedAccounts) + 'krbtgt' + $env:USERNAME | Where-Object { $_ } | ForEach-Object { "$_".ToLower() })
    $pc = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Domain', $pdc)
    $found = @(); $skipped = @(); $tested = 0; $limited = 0; $thresholds = @{}
    $start = (Get-Date).ToString('o')
    Write-BwJson ([ordered]@{ start = $start; end = (Get-Date).AddMinutes(10).ToString('o') }) (Get-BwPath 'weakpw-audit.json')
    foreach ($u in @(Get-ADUser -Server $pdc -Filter 'Enabled -eq $true' -Properties badPwdCount, LockedOut)) {
        $n = $u.SamAccountName
        if ($skip -contains $n.ToLower() -or $u.LockedOut) { $skipped += $n; continue }
        $threshold = $domainThreshold
        try { $pso = Get-ADUserResultantPasswordPolicy -Identity $u -Server $pdc -ErrorAction Stop; if ($pso) { $threshold = [int]$pso.LockoutThreshold } } catch {}
        $thresholds["$threshold"] = 1
        $guesses = @(Get-BwWeakGuesses $Ctx $n)
        $tested++
        $tried = 0
        foreach ($g in $guesses) {
            if ($threshold -gt 0) {
                $bad = [int](Get-ADUser -Identity $u -Server $pdc -Properties badPwdCount).badPwdCount
                if ($threshold - $bad - 2 -lt 3) { $limited++; if (!$tried) { $skipped += $n; $tested-- }; break }
            }
            $tried++
            if ($pc.ValidateCredentials($n, $g, [System.DirectoryServices.AccountManagement.ContextOptions]::Negotiate)) { $found += [pscustomobject]@{ user = $n; kind = $(if ($g -ieq $n -or $g -like "$n*") { 'based on the username' } elseif ($g -match '\d{4}!$') { 'season/year' } else { 'common password' }) }; break }
        }
    }
    Write-BwJson ([ordered]@{ start = $start; end = (Get-Date).ToString('o') }) (Get-BwPath 'weakpw-audit.json')
    Add-BwAuditHistory $start (Get-Date).ToString('o')
    [pscustomobject]@{ found = $found; tested = $tested; skipped = $skipped; threshold = (@($thresholds.Keys | Sort-Object { [int]$_ }) -join '/'); limited = $limited; guesses = @(Get-BwWeakGuesses $Ctx 'x').Count }
}

Add-BwCheck @{
    Id = 'ID-WEAK-PASSWORDS'; Title = 'No account uses a guessable password'; Category = 'Accounts & Kerberos'; Severity = 'high'; Phase = 1
    Scoring = 'medium'; ScoringNote = 'Only accounts that are NOT scoring or protected accounts are tested or changed. Changing a password the scorer uses breaks that check until you submit it on Quotient PCR, so submit the CSV right away.'
    Attack = @('T1110.003', 'T1078.002')
    Description = 'The first thing a Red Team does is spray Password1!/Welcome1!/Season+Year passwords at every account. This tries a short list (plus profile.json weakPasswordGuesses, e.g. the packet default) against each enabled account. Because it makes real failed logons, it never runs in a normal scan: run it on its own with Verify (or Invoke-Bulwark.ps1 verify ID-WEAK-PASSWORDS). It uses each account''s own lockout policy, re-reads the failed-logon count from the PDC before every guess, stops well short of lockout, and never tries scoring, candidate-scorer or protected accounts. Bulwark does not see or store any password.'
    FixLabel = 'Give weak accounts new random passwords'
    Irreversible = $true; FixFromLastResult = $true
    Test = {
        param($Ctx, $Def)
        if (!$Ctx.IsDC) { return New-BwResult -Status skip -Summary 'Not a domain controller.' }
        if (@($Ctx.ExplicitIds) -notcontains $Def.Id) {
            $last = Read-BwJson (Get-BwPath 'weakpw-audit.json')
            return New-BwResult -Status info -Summary "Not run in full scans (it makes real failed logons). Run it on its own with Verify.$(if ($last.end) { " Last run $($last.end)." })"
        }
        $r = Find-BwWeakPasswords $Ctx
        $note = "Tested $($r.tested) account(s)$(if ($r.threshold) { " (lockout threshold $($r.threshold): fewer guesses per account)" }); skipped $(@($r.skipped).Count) scoring/protected/locked."
        if (@($r.found).Count) { New-BwResult -Status fail -Summary "$(@($r.found).Count) account(s) have a guessable password." -Items (@($r.found | ForEach-Object { "$($_.user): $($_.kind)" }) + $note) -Data @($r.found | ForEach-Object user) }
        elseif ($r.limited) { New-BwResult -Status warn -Summary "Only partly checked: the lockout threshold ($($r.threshold)) allowed just a few guesses per account for $($r.limited) account(s)." -Items @($note, 'Fix ID-LOCKOUT-WEAPON (threshold 0 or 10+) and scan again to try the full list.') }
        else { New-BwResult -Status pass -Summary "No guessable passwords. $note" }
    }
    Fix = {
        param($Ctx, $Def, $Result)
        $rot = Invoke-BwPasswordRotation -Users @($Result.data) -Length 16
        @{ undo = @(); message = "New passwords for $($rot.count) account(s); CSV saved to $($rot.file). Submit it on Quotient > PCR now (the scorer may use any domain account)." }
    }
}
