# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).

# GHOST forensic collector for Windows (docs/ghost/INVESTIGATION-NUMERIQUE.md).
#
# READ-ONLY on the evidence: it exports event logs, scheduled tasks,
# services, Prefetch and LNK metadata as JSON lines, and copies the registry
# hives and Amcache from a Volume Shadow Copy it creates and then deletes
# (the only change it makes, recorded in COLLECTION.txt). It installs
# nothing and sends nothing over the network. Run it as administrator, on
# the administrator's explicit decision, then hand the directory to GHOST:
#
#   powershell -ExecutionPolicy Bypass -File collect-forensic-windows.ps1 -Out E:\ws1-forensic
#   ghostd forensics collect -case INC-2026-007 -from E:\ws1-forensic -host ws1 -os windows -admin sam -reason "..."
param([Parameter(Mandatory = $true)][string]$Out, [int]$Days = 30)
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$since = (Get-Date).AddDays(-$Days)

function Export-Events($log, $ids, $file) {
	Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since; Id = $ids } -ErrorAction SilentlyContinue |
		ForEach-Object { [pscustomobject]@{ TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o'); Id = $_.Id; MachineName = $_.MachineName; Message = $_.Message } | ConvertTo-Json -Compress } |
		Set-Content -Encoding UTF8 (Join-Path $Out $file)
}
Export-Events 'Security' @(4720, 4722, 4724, 4728, 4732, 4756, 4624, 4625, 4648, 4698, 4702, 4697, 1102, 4688) 'events-security.jsonl'
Export-Events 'System' @(7045, 104) 'events-system.jsonl'
Export-Events 'Microsoft-Windows-PowerShell/Operational' @(4104) 'events-powershell.jsonl'

Get-ScheduledTask | ForEach-Object {
	[pscustomobject]@{ TaskName = $_.TaskName; TaskPath = $_.TaskPath; Author = $_.Author; Date = $_.Date; Actions = (($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)" }) -join ' ; ') } | ConvertTo-Json -Compress
} | Set-Content -Encoding UTF8 (Join-Path $Out 'tasks.jsonl')
Get-CimInstance Win32_Service | ForEach-Object { [pscustomobject]@{ Name = $_.Name; PathName = $_.PathName; StartMode = $_.StartMode; StartName = $_.StartName } | ConvertTo-Json -Compress } |
	Set-Content -Encoding UTF8 (Join-Path $Out 'services.jsonl')
Get-ChildItem "$env:SystemRoot\Prefetch\*.pf" -ErrorAction SilentlyContinue | ForEach-Object {
	[pscustomobject]@{ Path = $_.FullName; LastWriteTime = $_.LastWriteTimeUtc.ToString('o') } | ConvertTo-Json -Compress
} | Set-Content -Encoding UTF8 (Join-Path $Out 'prefetch.jsonl')
$shell = New-Object -ComObject WScript.Shell
Get-ChildItem 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Recent\*.lnk' -ErrorAction SilentlyContinue | ForEach-Object {
	[pscustomobject]@{ Path = $_.FullName; LastWriteTime = $_.LastWriteTimeUtc.ToString('o'); Target = $shell.CreateShortcut($_.FullName).TargetPath } | ConvertTo-Json -Compress
} | Set-Content -Encoding UTF8 (Join-Path $Out 'lnk.jsonl')
Get-CimInstance Win32_ShadowCopy | ForEach-Object { [pscustomobject]@{ ID = $_.ID; InstallDate = $_.InstallDate; DeviceObject = $_.DeviceObject } | ConvertTo-Json -Compress } |
	Set-Content -Encoding UTF8 (Join-Path $Out 'shadows.jsonl')

# Hives and Amcache from a shadow copy (the live files are locked).
$note = "no shadow copy made"
$r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create -Arguments @{ Volume = "$env:SystemDrive\"; Context = 'ClientAccessible' }
if ($r.ReturnValue -eq 0) {
	$shadow = Get-CimInstance Win32_ShadowCopy | Where-Object { $_.ID -eq $r.ShadowID }
	$dev = $shadow.DeviceObject + '\'
	$tmp = Join-Path $Out 'hives'
	New-Item -ItemType Directory -Force -Path $tmp | Out-Null
	foreach ($p in @('Windows\System32\config\SAM', 'Windows\System32\config\SYSTEM', 'Windows\System32\config\SOFTWARE', 'Windows\AppCompat\Programs\Amcache.hve')) {
		cmd /c copy "$dev$p" "$tmp\" | Out-Null
	}
	Get-ChildItem 'C:\Users' -Directory | ForEach-Object { cmd /c copy "$dev`Users\$($_.Name)\NTUSER.DAT" "$tmp\NTUSER-$($_.Name).DAT" | Out-Null }
	Compress-Archive -Path "$tmp\*" -DestinationPath (Join-Path $Out 'hives.zip') -Force
	Remove-Item -Recurse -Force $tmp
	$shadow | Remove-CimInstance
	$note = "shadow copy $($r.ShadowID) created then deleted to copy the hives"
}
Get-ChildItem $Out -File | Get-FileHash -Algorithm SHA256 | ForEach-Object { "$($_.Hash.ToLower())  $(Split-Path -Leaf $_.Path)" } | Set-Content -Encoding ASCII (Join-Path $Out 'SHA256SUMS')
"collected into $Out on $env:COMPUTERNAME at $((Get-Date).ToUniversalTime().ToString('o')) by $env:USERNAME; $note" | Set-Content -Encoding UTF8 (Join-Path $Out 'COLLECTION.txt')
