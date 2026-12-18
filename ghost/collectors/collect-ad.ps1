# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).

# GHOST read-only collector for Active Directory (docs/ghost/AUDIT-CONFIGURATION.md).
# Needs the ActiveDirectory module (RSAT) and a domain account; reads only.
#   powershell -ExecutionPolicy Bypass -File collect-ad.ps1 > ad-export.json
$ErrorActionPreference = 'SilentlyContinue'
Import-Module ActiveDirectory
$dom = Get-ADDomain
$pp = Get-ADDefaultDomainPasswordPolicy
$d = [ordered]@{}
if ($pp) { $d.password_policy = @{ min_length = $pp.MinPasswordLength; lockout_threshold = $pp.LockoutThreshold } }
$k = Get-ADUser krbtgt -Properties PasswordLastSet
if ($k) { $d.krbtgt = @{ password_age_days = [int]((Get-Date) - $k.PasswordLastSet).TotalDays } }
$da = @(Get-ADGroupMember 'Domain Admins' -Recursive | ForEach-Object SamAccountName)
$priv = Get-ADUser -LDAPFilter '(adminCount=1)' -Properties PasswordNeverExpires, ServicePrincipalName, MemberOf
$protected = @(Get-ADGroupMember 'Protected Users' | ForEach-Object SamAccountName)
$inPriv = @(Get-ADGroup -Filter { adminCount -eq 1 } | ForEach-Object DistinguishedName)
$d.privileged = @{
  domain_admins = $da
  password_never_expires = @($priv | Where-Object PasswordNeverExpires | ForEach-Object SamAccountName)
  not_in_protected_users = @($da | Where-Object { $protected -notcontains $_ })
  orphan_admincount = @($priv | Where-Object { -not ($_.MemberOf | Where-Object { $inPriv -contains $_ }) } | ForEach-Object SamAccountName)
}
$d.kerberos = @{
  privileged_with_spn = @($priv | Where-Object ServicePrincipalName | ForEach-Object SamAccountName)
  no_preauth = @(Get-ADUser -Filter { DoesNotRequirePreAuth -eq $true } | ForEach-Object SamAccountName)
  unconstrained_delegation = @(Get-ADComputer -Filter { TrustedForDelegation -eq $true -and PrimaryGroupID -ne 516 } | ForEach-Object Name)
}
$pcs = @(Get-ADComputer -Filter { Enabled -eq $true } -Properties 'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime')
if ($pcs.Count) { $with = @($pcs | Where-Object { $_.'ms-Mcs-AdmPwdExpirationTime' -or $_.'msLAPS-PasswordExpirationTime' }).Count
  $d.laps = @{ coverage_percent = [math]::Round(100 * $with / $pcs.Count, 1) } }
$d.accounts = @{ stale_enabled_count = @(Search-ADAccount -AccountInactive -TimeSpan 90.00:00:00 -UsersOnly | Where-Object Enabled).Count }
$d.domain = @{ functional_level = [int]$dom.DomainMode }
$ldap = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\NTDS\Parameters').LDAPServerIntegrity
$lm = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').LmCompatibilityLevel
$smb = Get-SmbServerConfiguration
$dc = @{}
if ($null -ne $ldap) { $dc.ldap_signing_required = ($ldap -ge 2) }
if ($null -ne $lm) { $dc.lm_compatibility_level = $lm }
if ($smb) { $dc.smb1_enabled = [bool]$smb.EnableSMB1Protocol }
$missing = @(auditpol /get /category:* /r | ConvertFrom-Csv | Where-Object { $_.'Inclusion Setting' -eq 'No Auditing' } | ForEach-Object Subcategory)
$dc.audit_missing_categories = $missing
$d.dc = $dc
[ordered]@{ format = 'ghost.confcollect.v1'; platform = 'ad'; host = $dom.DNSRoot
  collected_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); collector = 'collect-ad.ps1/1'; data = $d } |
  ConvertTo-Json -Depth 6
