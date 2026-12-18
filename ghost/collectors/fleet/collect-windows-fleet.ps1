# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).

# GHOST — collecte de parc Windows en lecture seule (docs/ghost/ANALYSE-AUTHENTIFIEE.md).
# Exécute collect-windows.ps1 à distance (WinRM / PowerShell Remoting) sur
# chaque ordinateur de la liste et enregistre un export par machine.
# Le script n'est pas copié sur les machines : il est transmis en mémoire.
#
#   .\collect-windows-fleet.ps1 -Computers (Get-Content postes.txt) -Out .\exports [-Credential (Get-Credential)]
param(
  [Parameter(Mandatory)] [string[]] $Computers,
  [string] $Out = '.\exports',
  [pscredential] $Credential
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Out | Out-Null
$script = [scriptblock]::Create((Get-Content -Raw (Join-Path $PSScriptRoot '..\collect-windows.ps1')))
foreach ($c in $Computers) {
  try {
    $p = @{ ComputerName = $c; ScriptBlock = $script }
    if ($Credential) { $p.Credential = $Credential }
    $json = Invoke-Command @p
    $json | Out-File -Encoding utf8 (Join-Path $Out "windows-$c.json")
    Write-Host "ok      $c"
  } catch {
    Write-Warning "échec   $c : $($_.Exception.Message)"
  }
}
