@{
    RootModule        = 'Bulwark.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '6c1f3f0e-7a51-4d5e-9b2b-3c0d8f7b1a42'
    Author            = 'CCDC Blue Team'
    Description       = 'Bulwark: scoring-aware discovery, hardening, verification, and drift detection for Windows domain controllers.'
    PowerShellVersion = '5.1'
    FunctionsToExport = @('Initialize-BwDataRoot','New-BwDnsBackup','Get-BwDnsBackups','Compare-BwDnsBackup','Restore-BwDnsRecords','Protect-BwFolder','Get-BwReleaseFingerprint','Install-BwTool','Get-BwToolStatus','Get-BwTestimoStatus','Start-BwTestimo','Get-BwTestimoResults','Invoke-BwSentinelPass','Install-BwSentinel','Uninstall-BwSentinel','Get-BwSentinelStatus','Get-BwAlerts','Get-BwGpoAnalysis','Get-BwLiveView','Invoke-BwResponse','Invoke-BwPasswordRotation','Get-BwRotationCandidates','Invoke-BwAction','Set-BwTargetAccepted','Assert-BwTarget','Get-BwRecoveryStatus','Resolve-BwInflight','Invoke-BwEvict','Get-BwEvictPlan','Invoke-BwScan','Invoke-BwFix','Invoke-BwUndo','Invoke-BwProbes','New-BwBaseline','Get-BwDiff','Get-BwCatalog','Get-BwJournal','Get-BwContext','Get-BwInventory','Set-BwSession')
}
