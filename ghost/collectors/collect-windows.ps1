# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).

# GHOST read-only collector for a Windows host (docs/ghost/AUDIT-CONFIGURATION.md).
# Reads settings only; changes nothing. Run in an elevated PowerShell:
#   powershell -ExecutionPolicy Bypass -File collect-windows.ps1 > windows-export.json
$ErrorActionPreference = 'SilentlyContinue'
function Reg($path, $name) { (Get-ItemProperty -Path $path -Name $name).$name }
$d = [ordered]@{}
$last = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
if ($last) { $d.updates = @{ days_since_last = [int]((Get-Date) - $last.InstalledOn).TotalDays } }
$fw = Get-NetFirewallProfile
if ($fw) { $d.firewall = @{ disabled_profiles = @($fw | Where-Object { -not $_.Enabled } | ForEach-Object Name) } }
$mp = Get-MpComputerStatus
if ($mp) { $d.defender = @{ realtime = [bool]$mp.RealTimeProtectionEnabled } }
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
if ($bl) { $d.bitlocker = @{ system_drive_protected = ($bl.ProtectionStatus -eq 'On') } }
$smb = Get-SmbServerConfiguration
if ($smb) { $d.smb = @{ smb1_enabled = [bool]$smb.EnableSMB1Protocol; signing_required = [bool]$smb.RequireSecuritySignature } }
$deny = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$nla = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'UserAuthentication'
if ($null -ne $deny) { $d.rdp = @{ enabled = ($deny -eq 0); nla = ($nla -eq 1) } }
$adm = Get-LocalGroupMember -SID 'S-1-5-32-544'
if ($adm) { $d.accounts = @{ local_admins = @($adm | ForEach-Object Name) } }
$d.lsa = @{ run_as_ppl = ((Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL') -ge 1) }
$d.logging = @{ ps_script_block = ((Reg 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging') -eq 1) }
$d.autorun = @{ disabled_all = ((Reg 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'NoDriveTypeAutoRun') -eq 255) }
# Operating system: build and edition, for the end-of-support check.
$os = Get-CimInstance Win32_OperatingSystem
if ($os) { $d.os = @{ build = [int]$os.BuildNumber; edition = [string]$os.Caption; product_type = [int]$os.ProductType
  ubr = (Reg 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' 'UBR') } }
# Installed software (both registry views) and security updates: inventory
# for the authenticated assessment; names and versions only.
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$d.software = @(Get-ItemProperty $keys | Where-Object { $_.DisplayName -and -not $_.SystemComponent } |
  Sort-Object DisplayName -Unique | Select-Object -First 5000 |
  ForEach-Object { @{ name = [string]$_.DisplayName; version = [string]$_.DisplayVersion; publisher = [string]$_.Publisher } })
$d.hotfixes = @(Get-HotFix | ForEach-Object HotFixID | Sort-Object -Unique)
# Stable identity (lab correction C15): the MachineGuid is hashed, never sent as is.
$guid = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Cryptography' -ErrorAction SilentlyContinue).MachineGuid
$mid = ''
if ($guid) { $sha = [Security.Cryptography.SHA256]::Create(); $mid = (-join ($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$guid)) | ForEach-Object { $_.ToString('x2') })).Substring(0, 32) }
$addrs = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | ForEach-Object IPAddress)
[ordered]@{ format = 'ghost.confcollect.v1'; platform = 'windows'; host = $env:COMPUTERNAME
  identity = [ordered]@{ machine_id = $mid; addresses = $addrs }
  collected_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); collector = 'collect-windows.ps1/2'; data = $d } |
  ConvertTo-Json -Depth 6
