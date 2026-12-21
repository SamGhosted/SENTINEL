# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).

<#
.SYNOPSIS
  Installe GHOST Maison sur un PC Windows 11 (docs/ghost/MAISON.md).

.DESCRIPTION
  GHOST fonctionne sous Linux : ce script le place dans WSL (Ubuntu 24.04)
  en réseau « miroir », pour qu'il voie le réseau de la maison comme le PC.
  1. Vérifie les droits d'administrateur et Windows 11 22H2 ou plus récent.
  2. Installe WSL et Ubuntu 24.04 s'ils manquent (un redémarrage peut être
     demandé : relancer alors le script).
  3. Règle WSL : réseau miroir, systemd, pas d'arrêt quand il est inactif
     (le fichier .wslconfig existant est conservé, seules ces clés changent).
  4. Ouvre aux appareils de la maison seulement le filtre DNS (53) et la
     console (8770), par le pare-feu Hyper-V de WSL.
  5. Lance maison.sh dans Ubuntu : version signée vérifiée, installation.
  6. Démarre GHOST à l'ouverture de session (tâche planifiée « GHOST Maison »).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\installer-maison.ps1
#>
param(
  [string]$Admin = $env:USERNAME,
  [string]$Reseau = ""
)
$ErrorActionPreference = "Stop"
$Distro = "Ubuntu-24.04"
$WslVm = "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}"   # identifiant Hyper-V des machines WSL

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Clic droit sur PowerShell > « Exécuter en tant qu'administrateur », puis relancez."
}
if ([Environment]::OSVersion.Version.Build -lt 22621) {
  throw "Windows 11 22H2 ou plus récent est nécessaire (réseau miroir de WSL). Sur un PC plus ancien, installez GHOST sur un petit PC Linux ou un Raspberry Pi : voir docs/ghost/MAISON.md."
}
$Admin = ($Admin -replace '[^A-Za-z0-9._@-]', '').ToLower()
if (-not $Admin) { $Admin = "admin" }

Write-Host "== 1. WSL et $Distro"
$have = (wsl.exe -l -q 2>$null) -replace "`0", "" | Where-Object { $_.Trim() -eq $Distro }
if (-not $have) {
  wsl.exe --install -d $Distro --no-launch
  if ($LASTEXITCODE -ne 0) { throw "Installation de WSL impossible (code $LASTEXITCODE)." }
  Write-Host "WSL vient d'être installé. Si Windows demande un redémarrage : redémarrez puis relancez ce script."
  wsl.exe -d $Distro -u root -- true 2>$null
  if ($LASTEXITCODE -ne 0) { exit 0 }
}

Write-Host "== 2. Réglages de WSL (réseau miroir)"
$cfg = Join-Path $env:USERPROFILE ".wslconfig"
$lines = @()
if (Test-Path $cfg) { $lines = Get-Content $cfg }
# dnsTunneling=false: WSL's DNS tunnel captures every DNS packet of Ubuntu
# (even to 9.9.9.9) and answered REFUSED on a real install; without it,
# Ubuntu and the GHOST filter talk to DNS servers directly.
$want = @{ "networkingMode" = "mirrored"; "vmIdleTimeout" = "-1"; "dnsTunneling" = "false" }
$out = New-Object System.Collections.Generic.List[string]
$inWsl2 = $false; $seen = @{}
foreach ($l in $lines) {
  if ($l -match '^\s*\[(.+)\]') {
    if ($inWsl2) { foreach ($k in $want.Keys) { if (-not $seen[$k]) { $out.Add("$k=$($want[$k])"); $seen[$k] = $true } } }
    $inWsl2 = ($Matches[1].Trim() -eq "wsl2")
  } elseif ($inWsl2 -and $l -match '^\s*([A-Za-z]+)\s*=' -and $want.ContainsKey($Matches[1])) {
    $k = $Matches[1]; $out.Add("$k=$($want[$k])"); $seen[$k] = $true; continue
  }
  $out.Add($l)
}
if ($inWsl2) { foreach ($k in $want.Keys) { if (-not $seen[$k]) { $out.Add("$k=$($want[$k])") } } }
elseif (-not ($lines -match '^\s*\[wsl2\]')) { $out.Add("[wsl2]"); foreach ($k in $want.Keys) { $out.Add("$k=$($want[$k])") } }
# The browser of this PC reaches the console at the PC's own address.
if (-not ($out -match '^\s*hostAddressLoopback\s*=')) {
  $i = [array]::IndexOf(@($out | ForEach-Object { $_.Trim() }), "[experimental]")
  if ($i -ge 0) { $out.Insert($i + 1, "hostAddressLoopback=true") } else { $out.Add("[experimental]"); $out.Add("hostAddressLoopback=true") }
}
Set-Content -Path $cfg -Value $out -Encoding ascii
wsl.exe -d $Distro -u root -- sh -c "grep -q '^systemd=true' /etc/wsl.conf 2>/dev/null || printf '[boot]\nsystemd=true\n' >> /etc/wsl.conf"
wsl.exe --shutdown
Start-Sleep -Seconds 3

Write-Host "== 3. Pare-feu : DNS et console ouverts aux appareils de la maison"
foreach ($r in @(@("GHOST Maison DNS (UDP)", "UDP", "53"), @("GHOST Maison DNS (TCP)", "TCP", "53"), @("GHOST Maison console", "TCP", "8770"), @("GHOST Maison agents", "TCP", "8771"))) {
  if (-not (Get-NetFirewallHyperVRule -DisplayName $r[0] -ErrorAction SilentlyContinue)) {
    New-NetFirewallHyperVRule -Name ("GHOST-" + [guid]::NewGuid()) -DisplayName $r[0] -Direction Inbound -VMCreatorId $WslVm -Protocol $r[1] -LocalPorts $r[2] -Action Allow | Out-Null
  }
}

Write-Host "== 4. Installation de GHOST dans $Distro"
# WSL's DNS relay (10.255.255.254) sometimes stops answering although
# Windows resolves names. Restart WSL once; if names still fail, give Ubuntu
# fixed resolvers (Quad9) instead of the relay.
$dnsOk = { wsl.exe -d $Distro -u root -- sh -c "getent hosts raw.githubusercontent.com >/dev/null"; $LASTEXITCODE -eq 0 }
if (-not (& $dnsOk)) {
  Write-Host "   DNS d'Ubuntu muet : redémarrage de WSL"
  wsl.exe --shutdown
  Start-Sleep -Seconds 3
  if (-not (& $dnsOk)) {
    Write-Host "   DNS toujours muet : recherche d'un serveur DNS qui répond à Ubuntu"
    # Candidates: the DNS servers Windows itself uses (they work: Windows
    # resolves), then Quad9 and Cloudflare. Each is asked a real question
    # from Ubuntu; only those answering NOERROR with an address are kept.
    $cand = @(Get-DnsClientServerAddress -AddressFamily IPv4 | ForEach-Object { $_.ServerAddresses }) + @("9.9.9.9", "149.112.112.112", "1.1.1.1") |
      Where-Object { $_ -and $_ -notmatch '^(127\.|10\.255\.255\.254$)' } | Select-Object -Unique
    $probe = @'
import socket, struct, sys
q = struct.pack(">HHHHHH", 0x4748, 0x0100, 1, 0, 0, 0) + b"\x03raw\x11githubusercontent\x03com\x00\x00\x01\x00\x01"
ok = []
for srv in sys.argv[1:]:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    try:
        s.sendto(q, (srv, 53)); r = s.recv(1500)
        rc, an = r[3] & 15, struct.unpack(">H", r[6:8])[0]
        print("   ", srv, "répond" if rc == 0 and an else "refuse (code %d)" % rc, file=sys.stderr)
        if rc == 0 and an: ok.append(srv)
    except Exception as e:
        print("   ", srv, "muet", e, file=sys.stderr)
if not ok: sys.exit(1)
with open("/etc/resolv.conf.ghost", "w") as f:
    f.write("".join("nameserver %s\n" % a for a in ok[:3]))
'@
    ($probe -replace "`r", "") | wsl.exe -d $Distro -u root -- python3 - @cand
    $fix = @'
set -e
[ -s /etc/resolv.conf.ghost ]
grep -q '^generateResolvConf' /etc/wsl.conf 2>/dev/null || printf '[network]\ngenerateResolvConf = false\n' >> /etc/wsl.conf
rm -f /etc/systemd/resolved.conf.d/ghost-maison.conf /etc/resolv.conf
mv /etc/resolv.conf.ghost /etc/resolv.conf
cat /etc/resolv.conf
'@
    if ($LASTEXITCODE -eq 0) { ($fix -replace "`r", "") | wsl.exe -d $Distro -u root bash }
    if (-not (& $dnsOk)) { throw "Ubuntu ne résout aucun nom (DNS). Vérifiez la connexion Internet puis relancez ce script." }
  }
}
$opts = "--admin $Admin"
if ($Reseau) { $opts += " --maison-net $Reseau" }
wsl.exe -d $Distro -u root -- bash -c "apt-get update -q && apt-get install -y -q curl ca-certificates iproute2 && curl -fsSL --proto '=https' https://raw.githubusercontent.com/SamGhosted/SENTINEL/main/ghost/deploy/maison.sh -o /root/maison.sh && bash /root/maison.sh $opts"
if ($LASTEXITCODE -ne 0) { throw "L'installation dans $Distro a échoué (voir ci-dessus)." }

Write-Host "== 5. Démarrage à l'ouverture de session"
$act = New-ScheduledTaskAction -Execute "wsl.exe" -Argument "-d $Distro -u root --exec sleep infinity"
$trg = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$set = New-ScheduledTaskSettingsSet -ExecutionTimeLimit ([TimeSpan]::Zero) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "GHOST Maison" -Action $act -Trigger $trg -Settings $set -User $env:USERNAME -Force | Out-Null
Start-ScheduledTask -TaskName "GHOST Maison"

Write-Host ""
Write-Host "GHOST Maison est installé. Ouvrez le lien de premier accès affiché plus haut."
Write-Host "Ensuite, pour protéger tous les appareils : réglez le DNS de la box sur l'adresse de ce PC (docs/ghost/MAISON.md)."
Write-Host "Laissez ce PC allumé : quand il est éteint, la box revient à son DNS de secours si vous en avez indiqué un."
