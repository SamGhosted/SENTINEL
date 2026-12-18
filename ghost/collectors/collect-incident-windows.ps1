# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).

# GHOST incident evidence collector for Windows (docs/ghost/REPONSE-INCIDENT.md, E16).
#
# READ-ONLY: it reads the state of the machine and writes ONE JSON file; it
# changes nothing, stops nothing, installs nothing and sends nothing over
# the network. Run it in an elevated PowerShell for complete results.
#
#   powershell -ExecutionPolicy Bypass -File collect-incident-windows.ps1 > incident-HOST.json
#
# Then: ghostd blue case evidence -id CASE -as NAME -in incident-HOST.json
$ErrorActionPreference = 'SilentlyContinue'
function Cap($text) { ($text -split "`n" | Select-Object -First 2000) -join "`n" }

$elements = [ordered]@{
  'processus'         = Cap (Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CommandLine, CreationDate | Format-Table -AutoSize -Wrap | Out-String -Width 400)
  'connexions'        = Cap (Get-NetTCPConnection | Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess | Format-Table -AutoSize | Out-String -Width 300)
  'sessions'          = Cap ((quser 2>&1) | Out-String)
  'taches-planifiees' = Cap (Get-ScheduledTask | Where-Object State -ne 'Disabled' | Select-Object TaskPath, TaskName, State, @{n='Action';e={$_.Actions.Execute + ' ' + $_.Actions.Arguments}} | Format-Table -AutoSize -Wrap | Out-String -Width 400)
  'comptes'           = Cap (Get-LocalUser | Select-Object Name, Enabled, LastLogon | Format-Table -AutoSize | Out-String)
  'journaux-24h'      = Cap (Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=(Get-Date).AddHours(-24); Id=4624,4625,4672,4688,4720,4732,1102} -MaxEvents 2000 | Select-Object TimeCreated, Id, Message | Format-Table -Wrap | Out-String -Width 400)
}
[ordered]@{
  format       = 'ghost.incident.evidence.v1'
  host         = $env:COMPUTERNAME
  collected_at = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
  tool         = 'collect-incident-windows.ps1 1.0'
  elements     = $elements
} | ConvertTo-Json -Depth 4 -Compress
