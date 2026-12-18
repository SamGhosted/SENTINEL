# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).

<#
.SYNOPSIS
  Désinstalle l'agent GHOST (chantier A9). Le service est arrêté et supprimé.
  Avec -SupprimerEtat, l'état de l'agent (registre local signé, file d'envoi,
  certificat) est aussi supprimé : à ne faire qu'après avoir vérifié que
  la file d'envoi est vide (ghost-agent status) et archivé le registre local
  si la politique de conservation l'exige.
#>
param([switch]$SupprimerEtat)
$ErrorActionPreference = "Stop"
$exe = Join-Path $env:ProgramFiles "GHOST\ghost-agent.exe"
& $exe status
& $exe uninstall
if ($SupprimerEtat) {
  Remove-Item -Recurse -Force (Join-Path $env:ProgramData "GHOST\agent")
}
Remove-Item -Force $exe
Write-Host "Agent GHOST désinstallé."
