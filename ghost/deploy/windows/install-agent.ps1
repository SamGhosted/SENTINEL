# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).

<#
.SYNOPSIS
  Installe l'agent GHOST sur un poste ou un serveur Windows (chantier A9).

.DESCRIPTION
  1. Vérifie les droits d'administrateur.
  2. Vérifie la signature Authenticode de ghost-agent.exe (refus si elle
     n'est pas valide, sauf -AutoriserNonSigne, réservé au laboratoire).
  3. Copie ghost-agent.exe dans "C:\Program Files\GHOST".
  4. Enrôle l'agent auprès de la console (jeton à usage unique, empreinte du
     serveur des agents : tous deux affichés par la console,
     Administration > Agents des postes).
  5. Installe et démarre le service "GHOSTAgent" (démarrage automatique,
     compte LocalSystem), puis affiche son état.
  L'état de l'agent est dans C:\ProgramData\GHOST\agent, accessible à SYSTEM
  et aux administrateurs seulement.

.EXAMPLE
  .\install-agent.ps1 -Exe .\ghost-agent.exe -Url https://ghost.labo:8771 -Pin <empreinte> -Jeton <jeton>
#>
param(
  [Parameter(Mandatory = $true)][string]$Exe,
  [Parameter(Mandatory = $true)][string]$Url,
  [Parameter(Mandatory = $true)][string]$Pin,
  [Parameter(Mandatory = $true)][string]$Jeton,
  [switch]$AutoriserNonSigne
)
$ErrorActionPreference = "Stop"

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "Lancer PowerShell en administrateur."
}

$sig = Get-AuthenticodeSignature -FilePath $Exe
if ($sig.Status -ne "Valid") {
  if (-not $AutoriserNonSigne) {
    throw "Signature de $Exe : $($sig.Status). Programme refusé (utiliser -AutoriserNonSigne seulement au laboratoire)."
  }
  Write-Warning "Signature de $Exe : $($sig.Status). Installation de laboratoire, sans signature valide."
} else {
  Write-Host "Signature valide : $($sig.SignerCertificate.Subject)"
}

$dir = Join-Path $env:ProgramFiles "GHOST"
New-Item -ItemType Directory -Force -Path $dir | Out-Null
$dst = Join-Path $dir "ghost-agent.exe"
Copy-Item -Force -Path $Exe -Destination $dst

& $dst enroll -url $Url -pin $Pin -token $Jeton
if ($LASTEXITCODE -ne 0) { throw "Enrôlement refusé (voir le message ci-dessus)." }
& $dst install
if ($LASTEXITCODE -ne 0) { throw "Installation du service refusée." }
& $dst start
if ($LASTEXITCODE -ne 0) { throw "Démarrage du service refusé." }
Start-Sleep -Seconds 5
& $dst status
Write-Host "Journal de l'agent : C:\ProgramData\GHOST\agent\agent.log"
