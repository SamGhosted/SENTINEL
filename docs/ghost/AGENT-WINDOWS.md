# GHOST — agent Windows (chantier A9)

Le serveur GHOST (ghostd, console, collecteur Blue) reste sous Linux. Les postes et serveurs Windows reçoivent l'**agent GHOST** (`ghost-agent.exe`), qui envoie leurs informations à GHOST Blue. C'est le modèle habituel des outils du marché.

**Ce que l'agent n'est pas** : un EDR. Il n'a ni pilote noyau, ni blocage de processus, ni protection contre son arrêt par un administrateur local. Il s'intègre à Microsoft Defender au lieu de le remplacer : il relaie ses détections (évènements 1116 et 1117).

## Ce qu'il fait

| Fonction | Comment |
|---|---|
| Service Windows | `ghost-agent install`, `start`, `stop`, `uninstall`. Service `GHOSTAgent`, démarrage automatique, compte LocalSystem, redémarré après un échec. L'état est dans `C:\ProgramData\GHOST\agent`, accessible à SYSTEM et aux administrateurs seulement. Le journal de l'agent est `agent.log` dans ce même dossier. |
| Enrôlement | jeton à usage unique créé dans la console (Administration › Agents des postes), serveur des agents de la console vérifié par l'empreinte de son certificat, certificat client signé par l'autorité des agents (D68) |
| Journaux d'évènements | lus nativement (API `wevtapi` : EvtSubscribe, EvtNext, EvtRender), sans Winlogbeat ni NXLog. Un signet par canal, enregistré une fois les évènements mis en file : un redémarrage ne perd ni ne répète rien |
| Inventaire | version de Windows, logiciels installés (clés `Uninstall` 32 et 64 bits), correctifs (KB), comptes locaux et administrateurs, état de Defender, du pare-feu (domaine, privé, public) et de BitLocker. Pris au démarrage puis chaque jour, sans PowerShell |
| Analyse et intégrité | comme sous Linux ([AGENT-ANALYSE.md](AGENT-ANALYSE.md)) |
| Envoi | file durable d'A1, connecteur agent de Blue (HTTPS, TLS mutuel, accusé de réception, doublons refusés par identifiant) |
| Santé | battement de cœur chaque minute : version, envoyés, en attente, pertes, état dégradé, CPU et mémoire de l'agent, dernière collecte |

### Évènements lus

| Canal | Évènements | Dans GHOST |
|---|---|---|
| Security | 4624, 4625 (connexions réussies, échouées), 4634 (déconnexion), 4648 (identifiants explicites), 4672 (privilèges spéciaux) | `auth` : `login`, `logout`, `login.explicit-credentials`, `privilege.use` |
| Security | 4720, 4722, 4725 (compte créé, activé, désactivé), 4728, 4732, 4756 (ajout à un groupe), 4740 (verrouillage) | `config` : `account.*`, `group.member.add` ; `auth` : `account.lockout` |
| Security | 4688 (processus, avec la ligne de commande si l'audit est activé), 4698 (tâche planifiée), 4719 (politique d'audit), 1102 (journal effacé) | `process.start`, `scheduled-task.create`, `audit.policy.*`, `audit.log.cleared` |
| System | 7045 (service installé) | `service.install` |
| PowerShell/Operational | 4104 (bloc de script) | `powershell.script-block`. Seuls le début du script et son empreinte partent, jamais le corps, qui peut contenir des secrets |
| Windows Defender/Operational | 1116, 1117 (détection, action) | `malware.detected`, `malware.action` |

**Prérequis côté Windows**, souvent à activer par stratégie de groupe :
- l'audit des ouvertures de session et de la gestion des comptes ;
- l'audit de création de processus, avec « Inclure la ligne de commande » ;
- la journalisation des blocs de script PowerShell.

Sans eux, Windows n'écrit pas ces évènements et l'agent ne peut pas les lire.

## Mise en place côté GHOST

1. **Console** : lancer `ghost-console serve` avec :
   - `-agents-addr 0.0.0.0:8771` (serveur des agents) et, si l'adresse publique diffère, `-agents-url https://ghost.client:8771` ;
   - `-agent-blue-url https://ghost.client:6515/v1/agent/events` (le connecteur agent de Blue) ;
   - `-agent-blue-ca /etc/ghost/blue-ca.crt` (l'autorité de son certificat).

   Au démarrage, la console affiche l'empreinte de son serveur des agents et le chemin de **l'autorité des agents** (`keys/agents-ca.crt`).
2. **ghostd** (environnement, voir `.env.example`) :
   - `GHOST_BLUE_AGENT_SOURCE`, `GHOST_BLUE_AGENT_LISTEN` (par exemple `0.0.0.0:6515`) et `GHOST_BLUE_AGENT_ALLOW` (adresses des postes) ;
   - `GHOST_BLUE_AGENT_TLS_CERT` et `_KEY` : le certificat du connecteur ;
   - `GHOST_BLUE_AGENT_TLS_CLIENT_CA` : `agents-ca.crt` de la console ;
   - `GHOST_BLUE_AGENTS=*`.

   Chaque poste doit être un actif du mandat, déclaré par son nom de machine (en minuscules).
3. **Console**, Administration › Agents des postes : saisir le nom de l'agent. La console affiche, une seule fois, la commande PowerShell à lancer sur le poste.

## Installation sur le poste

```powershell
# en administrateur, ghost-agent.exe copié à côté du script
.\install-agent.ps1 -Exe .\ghost-agent.exe -Url https://ghost.client:8771 -Pin <empreinte> -Jeton <jeton>
```

Le script (`ghost/deploy/windows/install-agent.ps1`) :
1. vérifie la signature Authenticode du programme ;
2. le copie dans `C:\Program Files\GHOST` ;
3. enrôle l'agent ;
4. installe et démarre le service ;
5. affiche son état.

`uninstall-agent.ps1` le retire. L'état est gardé, sauf avec `-SupprimerEtat`.

**Signature du programme et du script** : la signature est faite par le propriétaire, avec un certificat Authenticode qui n'est jamais dans Git, par exemple :

```
signtool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /a ghost-agent.exe
Set-AuthenticodeSignature .\install-agent.ps1 -Certificate (Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert)
```

Un paquet `.msi` (WiX Toolset) n'est pas encore produit : le script en tient lieu.

## Limites

- Pas un EDR (voir plus haut).
- Sans signet, à la première installation, l'agent commence par les **nouveaux** évènements : l'historique du poste n'est pas rejoué.
- L'état de BitLocker est lu dans la sortie de `manage-bde` en anglais ou en français. Dans une autre langue, il vaut « unknown » : il n'est jamais deviné.
- Le certificat d'agent vaut 90 jours. Son renouvellement et la révocation d'un agent seul sont le chantier B6.
- La liste des comptes ne couvre que les comptes **locaux** (pas ceux du domaine).
