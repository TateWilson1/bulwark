# Testimo bridge. Testimo (Evotec, PowerShell Gallery) adds ~90 AD health/hygiene test sources.
# Bulwark runs it in a separate process (it changes global preferences and loads large modules),
# normalises the results, and maps each failure to the Bulwark check that can fix it.

# Source-key patterns that matter in CCDC: security, plus health of what scoring and authentication depend on.
$script:TestimoCcdcPattern = '(?i)(Security|Krbtgt|KRBGT|PreAuth|MachineQuota|PasswordComplexity|OrphanedAdmins|OptionalFeatures|DelegatedObjects|AccountOperators|SchemaAdmins|Administrator|GroupPolicyPermission|GroupPolicyOwners|GroupPolicySysvol|DuplicateSPN|DNSForwarders|DNSResolveInternal|DnsNameServers|Services|ServiceWINRM|WindowsRemoteManagement|Pingable|Ports|RDPSecurity|SMBProtocols|SMBShares|LdapInsecureBindings|LanManagerSettings|NTDSParameters|UNCHardenedPaths|TimeSynchronizationInternal|Diagnostics|WindowsUpdates|NetSessionEnumeration|DomainControllers|FSMORoles|VurnerableSchemaClass|VulnerableSchemaClass)'

# Testimo source-key pattern -> Bulwark checks that verify/fix the same thing.
$script:TestimoCrosswalk = @(
    @{ re = '(?i)krbtgt|KRBGT'; ids = @('ID-KRBTGT-AGE') }
    @{ re = '(?i)PreAuth'; ids = @('ID-ASREP-ROAST') }
    @{ re = '(?i)MachineQuota'; ids = @('ID-MACHINE-QUOTA') }
    @{ re = '(?i)PasswordComplexity'; ids = @('ID-PASSWORD-POLICY') }
    @{ re = '(?i)OptionalFeatures'; ids = @('ID-RECYCLE-BIN') }
    @{ re = '(?i)OrphanedAdmins|AccountOperators|SchemaAdmins'; ids = @('ID-PRIV-GROUPS') }
    @{ re = '(?i)DelegatedObjects|SecurityComputers'; ids = @('ID-UNCONSTRAINED-DELEG', 'ID-RBCD') }
    @{ re = '(?i)SecurityUsers'; ids = @('ID-PASSWD-NOTREQD', 'ID-REVERSIBLE', 'ID-DES-ONLY') }
    @{ re = '(?i)GroupPolicyPermission|GroupPolicyOwners'; ids = @('GPO-EDIT-RIGHTS') }
    @{ re = '(?i)LdapInsecureBindings|NTDSParameters'; ids = @('PROTO-LDAP-SIGNING') }
    @{ re = '(?i)SMBProtocols'; ids = @('PROTO-SMB1', 'PROTO-SMB-SIGNING') }
    @{ re = '(?i)SMBShares'; ids = @('PERSIST-SHARES') }
    @{ re = '(?i)LanManagerSettings'; ids = @('PROTO-NTLM-LEVEL') }
    @{ re = '(?i)RDPSecurity'; ids = @('PROTO-RDP-NLA') }
    @{ re = '(?i)WindowsRemoteManagement|ServiceWINRM'; ids = @('SCORE-WINRM') }
    @{ re = '(?i)^DCServices$|Services'; ids = @('SCORE-SERVICES', 'PROTO-SPOOLER') }
    @{ re = '(?i)Ports|Pingable'; ids = @('SCORE-FIREWALL-EXPOSURE') }
    @{ re = '(?i)DNSResolveInternal|DnsNameServers'; ids = @('SCORE-DNS-RECORDS') }
    @{ re = '(?i)WindowsUpdates|Windows Updates'; ids = @('PATCH-AGE') }
    @{ re = '(?i)Recycle Bin'; ids = @('ID-RECYCLE-BIN') }
    @{ re = '(?i)Spooler'; ids = @('PROTO-SPOOLER') }
    @{ re = '(?i)Password (Length|History)|Minimum Password|Complexity'; ids = @('ID-PASSWORD-POLICY') }
    @{ re = '(?i)Lockout'; ids = @('ID-LOCKOUT-WEAPON') }
    @{ re = '(?i)Machine Quota'; ids = @('ID-MACHINE-QUOTA') }
    @{ re = '(?i)Pre-?Authentication'; ids = @('ID-ASREP-ROAST') }
    @{ re = '(?i)Schema Admins|Account Operators|Orphaned Admin'; ids = @('ID-PRIV-GROUPS') }
    @{ re = '(?i)\bLM Level\b|LmCompatibility'; ids = @('PROTO-NTLM-LEVEL') }
    @{ re = '(?i)UNC Hardening'; ids = @('PROTO-UNC-HARDENING') }
    @{ re = '(?i)LSAProtection|RunAsPPL'; ids = @('PROTO-LSA-PPL') }
    @{ re = '(?i)SMB v1'; ids = @('PROTO-SMB1') }
    @{ re = '(?i)Require Security Signature'; ids = @('PROTO-SMB-SIGNING') }
    @{ re = '(?i)\bNLA\b'; ids = @('PROTO-RDP-NLA') }
    @{ re = '(?i)GPO: (Owner|Permission)'; ids = @('GPO-EDIT-RIGHTS') }
    @{ re = '(?i)Krbtgt|Kerberos Account'; ids = @('ID-KRBTGT-AGE') }
)

function Get-BwTestimoDir { Get-BwPath 'testimo' }

function Get-BwTestimoStatus {
    $mod = @(Get-Module -ListAvailable -Name Testimo | Sort-Object Version -Descending)[0]
    $st = Read-BwJson (Join-Path (Get-BwTestimoDir) 'status.json')
    $state = if ($st) { $st.state } else { 'never-run' }
    if ($st -and $st.state -eq 'running' -and $st.pid -and !(Get-Process -Id $st.pid -ErrorAction SilentlyContinue)) { $state = 'stopped' }
    [ordered]@{
        installed = [bool]$mod; version = $(if ($mod) { "$($mod.Version)" }); path = $(if ($mod) { $mod.ModuleBase })
        state = $state; started = $st.started; finished = $st.finished; mode = $st.mode; count = $st.count; failed = $st.failed; error = $st.error; report = $st.report
        installHint = 'Competition DC (internet): run tools\Install-Testimo.ps1. Lab DC (no internet): run tools\Stage-TestimoForLab.ps1 on the laptop.'
    }
}

function Start-BwTestimo([ValidateSet('ccdc', 'all', 'custom')][string]$Mode = 'ccdc', [string[]]$Sources) {
    $s = Get-BwTestimoStatus
    if (!$s.installed) { throw "Testimo is not installed. $($s.installHint)" }
    if ($s.state -eq 'running') { throw 'A Testimo run is already in progress.' }
    $dir = Get-BwTestimoDir
    $runner = Join-Path $script:EngineRoot 'Run-Testimo.ps1'
    $argsFile = Join-Path $dir 'request.json'
    Write-BwJson ([ordered]@{ mode = $Mode; sources = @($Sources); requested = (Get-Date).ToString('o') }) $argsFile
    $p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', "`"$runner`"", '-Request', "`"$argsFile`"") -WindowStyle Hidden -PassThru
    Write-BwJson ([ordered]@{ state = 'running'; pid = $p.Id; mode = $Mode; started = (Get-Date).ToString('o') }) (Join-Path $dir 'status.json')
    Get-BwTestimoStatus
}

function ConvertFrom-BwTestimoResult($R) {
    $st = if ($R.Status -eq $true) { 'pass' } elseif ($R.Status -eq $false) { 'fail' } else { 'skip' }
    # Data-collection failures (missing helper module, unreachable target) are not findings.
    if ($st -eq 'fail' -and "$($R.Extended)" -match '(?i)Input data not provided|is not recognized as the name of a cmdlet|Failing test\.\s*$') { $st = 'error' }
    $src = "$($R.Source)"
    $links = @()
    foreach ($c in $script:TestimoCrosswalk) { if ("$($R.SourceKey) $src $($R.DisplayName)" -match $c.re) { $links += $c.ids } }
    $imp = "$($R.Importance)"
    $sev = if ($imp -match '(?i)critical|10|9') { 'critical' } elseif ($imp -match '(?i)high|8|7') { 'high' } elseif ($imp -match '(?i)medium|moderate|6|5|4') { 'medium' } else { 'low' }
    [ordered]@{
        status = $st; source = $src; sourceKey = "$($R.SourceKey)"; test = "$($R.DisplayName)"; name = "$($R.Name)"; scope = "$($R.Type)"
        target = $(if ($R.DomainController) { "$($R.DomainController)" } elseif ($R.Domain) { "$($R.Domain)" } else { 'Forest' })
        category = (@($R.Category) -join ', '); assessment = "$($R.Assessment)"; importance = $imp; severity = $sev; action = "$($R.Action)"
        detail = "$($R.Extended)"; bulwark = @($links | Select-Object -Unique)
    }
}

function Get-BwTestimoResults {
    $p = Join-Path (Get-BwTestimoDir) 'results.json'
    $r = Read-BwJson $p
    if (!$r) { return [ordered]@{ status = Get-BwTestimoStatus; results = @() } }
    [ordered]@{ status = Get-BwTestimoStatus; time = $r.time; mode = $r.mode; sources = @($r.sources); results = @($r.results) }
}

Add-BwCheck @{
    Id = 'TESTIMO-AD-HEALTH'; Title = 'Testimo AD health and security tests pass'; Category = 'AD health (Testimo)'; Severity = 'high'; Phase = 2
    Scoring = 'none'; Attack = @('T1078', 'T1484')
    Description = 'Imports the latest Testimo run (Evotec, free on the PowerShell Gallery): forest/domain/DC health and security tests such as replication, FSMO, DNS, SYSVOL, time sync, services, LDAP/SMB/RDP settings and privileged groups. Failures that Bulwark can fix link to the matching Bulwark check. Run Testimo from the Testimo tab; this check does not start it.'
    Manual = "Install: tools\Install-Testimo.ps1 (needs internet; PSGallery). Run from the Testimo tab, or: Invoke-Testimo -Sources <names> -PassThru -HideHTML -FilePath C:\ProgramData\Bulwark\exports\testimo.html`nList sources: Get-TestimoSources | Format-Table Source, Scope, Name"
    Test = {
        param($Ctx, $Def)
        $s = Get-BwTestimoStatus
        if (!$s.installed) { return New-BwResult -Status skip -Summary 'Testimo is not installed (optional).' -Items @($s.installHint) }
        $r = Get-BwTestimoResults
        if (!@($r.results).Count) { return New-BwResult -Status info -Summary "Testimo $($s.version) installed; no run yet. Start one from the Testimo tab." }
        $fails = @($r.results | Where-Object status -eq 'fail')
        $age = [int]((Get-Date) - [datetime]::Parse($r.time)).TotalMinutes
        $items = @($fails | Sort-Object { @{ critical = 0; high = 1; medium = 2; low = 3 }[$_.severity] } | ForEach-Object { "[$($_.severity)] $($_.target): $($_.source) - $($_.test)$(if ($_.detail) { " ($($_.detail))" })$(if (@($_.bulwark).Count) { "  -> fix with $(@($_.bulwark) -join ', ')" })" })
        $hi = @($fails | Where-Object { $_.severity -in 'critical', 'high' })
        $errs = @($r.results | Where-Object status -eq 'error')
        $summary = "$($fails.Count) of $(@($r.results).Count) Testimo test(s) failed in the run $age min ago ($($r.mode))." + $(if ($errs.Count) { " $($errs.Count) could not collect data (see the Testimo tab)." } else { '' })
        if ($hi.Count) { New-BwResult -Status fail -Summary $summary -Items $items } elseif ($fails.Count) { New-BwResult -Status warn -Summary $summary -Items $items }
        elseif ($errs.Count) { New-BwResult -Status warn -Summary "No Testimo failures, but $($errs.Count) of $(@($r.results).Count) test(s) could not collect data ($age min ago): coverage is incomplete." -Items @($errs | Select-Object -First 15 | ForEach-Object { "could not collect: $($_.target): $($_.source) - $($_.test)" }) }
        else { New-BwResult -Status pass -Summary "All $(@($r.results).Count) Testimo tests passed ($age min ago)." }
    }
}
