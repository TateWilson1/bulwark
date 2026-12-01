<#
  Lab only, runs IN the AD guest right after reverting to the clean 'CCDC-domain-with-verified-scoring' snapshot. Turns the
  bare domain into a realistic competition start, BEFORE Bulwark is installed:
    - ~100 staff users on the packet's default password
    - the packet's admins (sysadmin, svc-splunk) plus extra Domain Admins a packet typically hands over
    - a service account with an SPN (Kerberoastable, as packets often have)
    - the scorer's random-check accounts (Quotient ad-users.credlist) with the passwords Quotient currently holds, in Remote
      Management Users, and WinRM accepting the scorer's NTLM-over-HTTP check (AllowUnencrypted, RootSDDL GX for RMU), so
      scoring works at the start exactly as it did at the real competition.
  -CredlistCsv: path to a "user,password" file (copied in by the laptop; deleted at the end).
#>
param([Parameter(Mandatory)][string]$CredlistCsv, [string]$DefaultPassword = 'Changeme1!')
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$sec = { param($p) ConvertTo-SecureString $p -AsPlainText -Force }
$dn = (Get-ADDomain).DistinguishedName
$made = 0
function New-LabUser([string]$Sam, [string]$Pw, [string]$Desc = '') {
    if (Get-ADUser -Filter "SamAccountName -eq '$Sam'") { Set-ADAccountPassword $Sam -Reset -NewPassword (& $sec $Pw); Enable-ADAccount $Sam; return }
    $n = ($Sam -split '[._-]' | ForEach-Object { if ($_) { $_.Substring(0, 1).ToUpper() + $_.Substring(1) } }) -join ' '
    New-ADUser -Name $n -SamAccountName $Sam -UserPrincipalName "$Sam@$((Get-ADDomain).DNSRoot)" -DisplayName $n -Description $Desc -AccountPassword (& $sec $Pw) -Enabled $true -PasswordNeverExpires $true
    $script:made++
}

# Staff
if (!(Get-ADOrganizationalUnit -Filter "Name -eq 'Staff'")) { New-ADOrganizationalUnit -Name Staff -Path $dn -ProtectedFromAccidentalDeletion $false }
$first = 'james','mary','robert','patricia','john','jennifer','michael','linda','david','elizabeth','william','barbara','richard','susan','joseph','jessica','thomas','sarah','charles','karen'
$last = 'smith','johnson','williams','brown','jones'
foreach ($f in $first) { foreach ($l in $last) {
    $sam = "$f.$l"
    if (!(Get-ADUser -Filter "SamAccountName -eq '$sam'")) { New-ADUser -Name "$f $l" -SamAccountName $sam -DisplayName "$f $l" -Path "OU=Staff,$dn" -AccountPassword (& $sec $DefaultPassword) -Enabled $true -PasswordNeverExpires $true; $made++ }
} }

# Packet admins and extras
New-LabUser 'sysadmin' $DefaultPassword 'Packet system administrator'
New-LabUser 'svc-splunk' $DefaultPassword 'Splunk forwarder service'
foreach ($a in 'backup.admin', 'it.manager', 'dbadmin', 'web.admin') { New-LabUser $a $DefaultPassword 'IT staff' }
foreach ($a in 'sysadmin', 'svc-splunk', 'backup.admin', 'it.manager', 'dbadmin', 'web.admin') { Add-ADGroupMember 'Domain Admins' -Members $a -ErrorAction SilentlyContinue }
Add-ADGroupMember 'Enterprise Admins' -Members sysadmin -ErrorAction SilentlyContinue
New-LabUser 'svc-sql' $DefaultPassword 'SQL Server service'
Set-ADUser svc-sql -ServicePrincipalNames @{ Add = 'MSSQLSvc/sql01.ad.ccdc.test:1433' } -ErrorAction SilentlyContinue

# The scorer's random-check accounts, with the passwords Quotient holds now
$rows = @(Get-Content $CredlistCsv | Where-Object { $_ -match ',' } | ForEach-Object { $i = $_.IndexOf(','); [pscustomobject]@{ u = $_.Substring(0, $i); p = $_.Substring($i + 1) } })
foreach ($r in $rows) { New-LabUser $r.u $r.p 'Kiosk / helpdesk account'; Add-ADGroupMember 'Remote Management Users' -Members $r.u -ErrorAction SilentlyContinue }
Remove-Item $CredlistCsv -Force

# WinRM as the scorer needs it at the start (Quotient's built-in check: NTLM over HTTP, non-admin accounts)
Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $true
$sddl = (Get-Item WSMan:\localhost\Service\RootSDDL).Value
if ($sddl -notmatch 'S-1-5-32-580') { Set-Item WSMan:\localhost\Service\RootSDDL -Value ($sddl -replace '\)S:', ')(A;;GX;;;S-1-5-32-580)S:') -Force }
Restart-Service WinRM

[ordered]@{ created = $made; users = @(Get-ADUser -Filter *).Count; domainAdmins = @(Get-ADGroupMember 'Domain Admins' | ForEach-Object SamAccountName) -join ', '
    scorerAccounts = @($rows | ForEach-Object u) -join ', '; allowUnencrypted = (Get-Item WSMan:\localhost\Service\AllowUnencrypted).Value; rmuInSddl = ((Get-Item WSMan:\localhost\Service\RootSDDL).Value -match 'S-1-5-32-580') } | Format-List | Out-String
