// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build windows

package homeagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os/exec"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/SamGhosted/SENTINEL/ghost/internal/home"
)

// stateScript reads the state with Windows' own commands, read only.
const stateScript = `$ErrorActionPreference = 'SilentlyContinue'
$o = @{}
$o.os = (Get-CimInstance Win32_OperatingSystem).Caption
$mp = Get-MpComputerStatus
if ($mp) { $o.antivirus = 'Microsoft Defender'; $o.antivirus_on = [bool]($mp.AntivirusEnabled -and $mp.RealTimeProtectionEnabled); $o.signatures_age_days = [int]$mp.AntivirusSignatureAge }
foreach ($a in Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct) {
  $s = '{0:x6}' -f [int]$a.productState
  if ($a.displayName -notmatch 'Defender' -and $s.Substring(2,2) -in @('10','11')) { $o.antivirus = $a.displayName; $o.antivirus_on = $true; $o.signatures_age_days = 0 }
}
$fw = @(Get-NetFirewallProfile)
if ($fw.Count) { $o.firewall_on = -not ($fw | Where-Object { -not $_.Enabled }) }
$ts = Get-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
if ($ts) { $o.remote_desktop = ($ts.fDenyTSConnections -eq 0) }
$o.failed_logons_24h = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-1)} -MaxEvents 1000).Count
$o.admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.Name })
$o.startup = @(Get-CimInstance Win32_StartupCommand | ForEach-Object { $_.Name } | Select-Object -First 50)
$bl = Get-BitLockerVolume -MountPoint $env:SystemDrive
if ($bl) { $o.disk_encrypted = ([string]$bl.ProtectionStatus -eq 'On') }
$o | ConvertTo-Json -Compress`

// updatesScript counts the pending updates (can take a minute).
const updatesScript = `(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0').Updates.Count`

var fixScripts = map[string]string{
	"antivirus":         `Set-MpPreference -DisableRealtimeMonitoring $false; Start-MpScan -ScanType QuickScan -AsJob | Out-Null`,
	"pare-feu":          `Set-NetFirewallProfile -All -Enabled True`,
	"bureau-a-distance": `Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1`,
}

func powershell(ctx context.Context, script string) ([]byte, error) {
	u := utf16.Encode([]rune(script))
	b := make([]byte, 2*len(u))
	for i, c := range u {
		b[2*i], b[2*i+1] = byte(c), byte(c>>8)
	}
	// #nosec G204 -- fixed scripts of this package
	return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", base64.StdEncoding.EncodeToString(b)).Output()
}

func collectOS(ctx context.Context, p *home.Posture) {
	if out, err := powershell(ctx, stateScript); err == nil {
		var w home.Posture
		if json.Unmarshal(out, &w) == nil {
			w.Host, w.At, w.IPs, w.MACs, w.UpdatesPending = p.Host, p.At, p.IPs, p.MACs, -1
			*p = w
		}
	}
	if out, err := powershell(ctx, updatesScript); err == nil {
		if n, err := strconv.Atoi(strings.TrimSpace(string(out))); err == nil {
			p.UpdatesPending = n
		}
	}
}

func fixOS(ctx context.Context, name string) error {
	_, err := powershell(ctx, fixScripts[name])
	return err
}
