# GHOST — feuille de route de fiabilisation et de différenciation

*Établie le 28 novembre 2026, à partir de l'audit externe et du plan directeur du même jour ([audits/2026-11-28-audit-externe.md](audits/2026-11-28-audit-externe.md), [audits/2026-11-28-plan-directeur.md](audits/2026-11-28-plan-directeur.md)) et des essais de laboratoire réels du 28 novembre (Nginx, Keycloak, relais de messagerie, agent Apicu).*

Deux sessions **Claude** travaillent en parallèle, avec les mêmes moyens (Linux dans le cloud, droits réseau, labo réel). Il n'y a pas d'autre IA :
- **Claude-A** : la session qui a écrit cette feuille de route. Elle est **indisponible jusqu'au mercredi 2 décembre, 4 h** (heure de Paris).
- **Claude-B** : la seconde session, qui a fait C2, C3, C9 et la partie 1 de C1. Elle **mène tout le travail jusqu'à mercredi**.

Ce qui demande un poste Windows réel (essai de l'agent Windows A9, lancement de la console sous Windows) est fait par Samuel sur son PC, en suivant la procédure du rapport du chantier.

Le propriétaire (Samuel) arbitre, et seul lui peut agir sur le compte GitHub.

Principe directeur, repris du plan : **la preuve avant la promesse.** Aucune fonction n'est déclarée « faite » sans test automatique et, quand c'est possible, sans essai réel au labo.

---

## 1. Règles communes (à lire avant toute tâche)

Les règles de `CLAUDE.md` et `CONTRIBUTING.md` s'appliquent aux deux IA, en particulier :

**Cryptographie et secrets**
- aucune cryptographie maison : bibliothèque standard Go ou bibliothèques auditées ;
- aucun secret dans Git.

**GHOST**
- tout passe par le point de décision ;
- tout est journalisé avant exécution (fail closed) ;
- pas d'effacement de traces, pas d'extension de périmètre.

**Code et rédaction**
- `internal/model` ne se modifie pas sans nécessité, et toute modification est signalée ;
- code et commentaires en anglais, documentation en français ;
- vocabulaire neutre (`docs/GLOSSAIRE.md`) : « faiblesse », « évaluation de sécurité autorisée », « auditeur ».

**Organisation du travail**

1. **Une branche par chantier**, nommée `claude/<id>-<sujet>` (exemple : `claude/A1-agent-journal`). La session qui a fait le chantier le fusionne sur `main` une fois les vérifications du point 3 passées et l'essai réel fait quand c'est possible. L'autre session relit ensuite ce qui a été fusionné (C5) et corrige si besoin.
2. **Fichiers réservés** : chaque chantier liste les dossiers qu'il possède. Ne pas modifier ceux d'un autre chantier en cours. Si c'est nécessaire, le noter dans le rapport et faire le plus petit changement possible.
3. **Avant chaque poussée :**
   ```sh
   cd ghost && go vet ./... && go test ./...
   ```
   Sous Windows, les tests propres à Linux (isolation, nftables, `/proc`, permissions POSIX) échouent : c'est attendu. Dans ce cas, faire au minimum :
   ```sh
   GOOS=linux GOARCH=amd64 go build ./... && GOOS=linux GOARCH=amd64 go vet ./...
   ```
   Lancer aussi les tests des paquets modifiés, et sous WSL2 Ubuntu si disponible. Les i18n (`TestNoUntranslatedText`) doivent passer : chaque nouveau message de la console est traduit dans `internal/i18n/catalogs/*.json`.
4. **Rapport de chantier** : chaque branche se termine par un fichier `docs/ghost/rapports/<id>.md`. Il dit ce qui est fait, comment c'est testé, ce qui n'a pas pu être testé (et pourquoi), et les limites. Il ne revendique rien qui ne soit pas prouvé.
5. **Commits** : message en anglais, au présent, qui explique le pourquoi.

---

## 2. Étape 0 — à faire par Samuel (bloque la CI)

| # | Tâche | Détail |
|---|---|---|
| S1 | Débloquer GitHub Actions | Les 52 exécutions de `GHOST CI` depuis le 27 novembre échouent en 2 secondes, avant la première étape, et sans journal : GitHub refuse de démarrer les tâches. Le fichier de workflow est correct. Voir la section 7. |
| S2 | Supprimer les branches fusionnées | Les 27 branches distantes sont toutes déjà dans `main`. |
| S3 | Choisir le segment pilote | Proposition : PME européennes de 20 à 250 postes, parc Linux et Windows, Microsoft 365 ou Google Workspace, pas de SOC interne. |
| S4 | Fournir les comptes de test | Une zone Cloudflare de test, un locataire Microsoft 365 / Entra de test, une YubiKey. Sans eux, ces intégrations restent « non testées en réel ». |

---

## 3. Chantiers A : fiabilisation, Windows, données

Ordre conseillé : A1 → A2 → **A9** → A3 → A4, puis A5 à A8 selon l'avancement. A1 et A2 sont les constats P1 de l'audit.

### A1 — Agent : aucune détection sans trace, file d'envoi durable

- **Constat** : `ghost/internal/av/agent.go` ignore les erreurs de `Journal.Append` (lignes 147 et 240) et d'envoi (ligne 244).
- **À faire** :
  - les fonctions `report` et `CheckIntegrity` renvoient une erreur ;
  - une détection est journalisée avant d'être envoyée, et si le journal échoue, rien n'est envoyé et l'erreur est comptée et visible (état « dégradé ») ;
  - une file locale durable sur disque, bornée, avec un identifiant stable par évènement, une reprise après redémarrage, des tentatives avec backoff et gigue, et un accusé de réception du collecteur Blue (déduplication côté serveur par identifiant) ;
  - des compteurs : en attente, envoyés, perdus (avec motif) ;
  - le battement de cœur de l'agent publie ces compteurs.
- **Tests** : disque plein, journal verrouillé ou corrompu, réseau coupé puis rétabli, redémarrage pendant l'envoi, doublons.
- **Fichiers réservés** : `ghost/internal/av/`, `ghost/cmd/ghost-agent/`. Côté collecteur, seulement l'ajout de la déduplication dans `ghost/internal/blue/` (le signaler).
- **Fini quand** : aucun chemin ne perd une détection sans compteur ni journal, et les tests de panne passent.

### A2 — Ordres signés : l'agent vérifie lui-même les approbations

- **Constat** : `ghost/internal/av/signed.go` (`OpenOrder`) compte deux noms d'approbateurs sans vérifier leurs signatures.
- **À faire** :
  - l'ordre embarque les approbations signées (Ed25519, format `ApprovalSigningMessage` déjà utilisé par `ghostd approval sign`) ;
  - chaque approbation porte la clé, le rôle, le mandat, le demandeur, la cible, l'empreinte de la demande, l'action et l'expiration ;
  - l'agent vérifie ces signatures contre une liste de clés d'approbation publiques livrée par configuration signée ;
  - anti-rejeu par nonce et identifiant d'ordre déjà exécuté (persistant).
- **Tests négatifs** : approbateur en double, rôle insuffisant, clé révoquée, approbation expirée, cible ou empreinte modifiée, rejeu, demandeur qui s'approuve lui-même.
- **Fichiers réservés** : `ghost/internal/av/signed.go` et ses tests, `ghost/cmd/ghost-agent/` (`sign-order`).
- **Attention** : ne pas inventer de cryptographie. Réutiliser `crypto/ed25519` et le message d'approbation existant (chercher `ApprovalSigningMessage`).

### A3 — Pilotes de pare-feu par API dans `ghost-enforce`

- **Constat** : le pont `ghost-enforce` ne sait bloquer que sur Cloudflare, Nginx ou un fichier simple (`ghost/internal/enforce/backends.go`).
- **À faire**, un pilote par API officielle, chacun avec sa liste d'adresses dédiée à GHOST (jamais les règles du client) :
  1. **OPNsense** : API REST, alias de type liste d'adresses, puis application de l'alias ;
  2. **pfSense** : API REST du paquet officiel ou alias via l'API disponible, à documenter ;
  3. **Fortigate** : FortiOS REST, groupe d'adresses dédié ;
  4. **MikroTik RouterOS** : REST (v7), `address-list` dédiée.
- **Exigences communes** :
  - TLS vérifié (autorité du client configurable), jeton dans l'environnement, jamais en argument ;
  - idempotence ;
  - **vérification après action** : relire la liste sur l'équipement et confirmer que l'adresse y est, ou n'y est plus ;
  - levée à l'échéance tenue par le pont ;
  - adresses protégées respectées ;
  - états distincts « envoyé », « confirmé », « échoué ».
- **Tests** : serveurs simulés `httptest` reproduisant les réponses documentées de chaque API (succès, 401, 404, liste absente, délai dépassé).
- **Fichiers réservés** : `ghost/internal/enforce/` (nouveaux fichiers `backend_<nom>.go`), `ghost/cmd/ghost-enforce/`, `docs/ghost/BLUE-WAF.md` (section Pilotes).
- **Limite à écrire dans le rapport** : sans équipement réel, chaque pilote est « testé contre un simulateur de l'API documentée ». Claude fera l'essai réel quand c'est possible (OPNsense et MikroTik CHR tournent en VM).
- **nftables** : c'est le chantier C3 de Claude.

### A4 — Santé et fraîcheur par source (« ce que GHOST ne voit pas »)

- **À faire** :
  - pour chaque source Blue et chaque connecteur : dernier évènement reçu, délai de fraîcheur attendu (configurable), retard, débit, erreurs, évènements rejetés ou mis en quarantaine, compteurs persistants (qui survivent au redémarrage) ;
  - une source muette au-delà de son délai lève une alerte « source silencieuse » et n'est jamais affichée comme couverte ;
  - les connecteurs gardent un point de reprise persistant, et reprennent sans doublon après une coupure ou une rotation de fichier ;
  - API exposée à la console : `GET /api/blue/sources/health` (la vue de la console sera faite par Claude, chantier C6).
- **Tests** : coupure de 24 h simulée puis reprise, rotation de journal, doublons, évènement mal formé.
- **Fichiers réservés** : `ghost/internal/blue/connect/`, `ghost/internal/blue/metrics/`, `ghost/internal/blue/monitor/`. Les opérations ctl nouvelles s'ajoutent dans un fichier à part, `ghost/internal/ctl/blue_health.go`.

### A5 — Registre des capacités et documentation à jour

- **À faire** :
  - `docs/ghost/CAPACITES.md` : une ligne par capacité, avec les colonnes état (fait et testé en réel / testé en simulation / partiel / expérimental / absent), composant, commande ou écran, rôle requis, mode réel ou simulé, preuve (test ou rapport), limites ;
  - partir des documents existants et des rapports du 28 novembre ;
  - corriger les documents qui contredisent l'état actuel (par exemple ceux qui disent que l'authentification distante n'existe pas) ;
  - distinguer clairement `ghostd web` (lecture locale) et `ghost-console` (console unifiée).
- **Fichiers réservés** : `docs/ghost/` (sauf les sections citées par les autres chantiers).

### A6 — RGPD : rétention et données personnelles

- **À faire** :
  - durée de conservation configurable par type d'évènement Blue et par type de preuve, avec purge journalisée (le registre d'audit lui-même n'est jamais effacé : on y note la purge) ;
  - masquage des données personnelles (adresses mél, noms, adresses IP de personnes) dans les rapports PDF destinés à la direction, avec option ;
  - `docs/ghost/RGPD.md` : registre des traitements de GHOST, base légale à valider par un juriste, sous-traitance.
- **Fichiers réservés** : `ghost/internal/blue/store/` (rétention), `ghost/internal/report/` et `ghost/internal/pdf/` (masquage).

### A7 — Installation en une commande et démonstration intégrée

- **À faire** :
  - `deploy/install.sh` pour Debian 12 et Ubuntu 24.04 : compte de service, systemd, certificat, initialisation de la console, premier administrateur, pare-feu de l'hôte, sauvegarde quotidienne ;
  - idempotent, avec une option `--dry-run` qui affiche tout sans rien changer ;
  - `ghost-console demo` : un espace de démonstration rempli (inventaire, constats, alertes, réponses simulées) clairement marqué « DÉMONSTRATION » dans l'interface, jamais mélangé aux données réelles.
- **Fichiers réservés** : `ghost/deploy/`, nouveau `ghost/internal/console/demo.go`, `docs/ghost/GUIDE-DEPLOIEMENT.md` (section Installation rapide).

### A8 — Fiche de confiance vérifiable par actif (à commencer après A1 à A4)

- **À faire** :
  - pour un actif, une fiche qui relie ce que GHOST sait déjà : identité et propriétaire, logiciels observés, vulnérabilités, certificats et expiration, exposition, sources qui l'observent et leur fraîcheur (A4), évènements et réponses, SBOM et intégrité quand c'est un composant GHOST ;
  - chaque ligne donne sa source, sa date et sa confiance, et les trous de preuve sont listés ;
  - export JSON signé avec la clé du registre, vérifiable hors ligne avec `ghost-verify`.
- **Fichiers réservés** : nouveau paquet `ghost/internal/trustcard/`, et la commande `ghostd trustcard`. L'écran de la console sera fait par Claude.

### A9 — Agent Windows installable (prioritaire, juste après A1 et A2)

Le serveur GHOST (ghostd, console, collecteur Blue) reste sur Linux. Les postes et serveurs Windows du client reçoivent un **agent** qui envoie leurs informations au serveur. C'est le modèle habituel des outils du marché.

**État au 28 novembre 2026 :**
- `ghost-agent.exe` se compile pour Windows (analyse de fichiers, intégrité, ordres), mais il n'a jamais été essayé sous Windows et ne s'installe pas comme service ;
- les journaux d'évènements Windows n'arrivent que par un outil tiers (Winlogbeat ou NXLog, format lu par `internal/blue/connect/windows.go`) ;
- l'inventaire et l'audit de configuration passent par des scripts PowerShell lancés à la main (`ghost/collectors/collect-windows.ps1`, `collect-windows-fleet.ps1`).

**À faire**, dans l'ordre :
1. **Service Windows** : `ghost-agent install | uninstall | start | stop`, démarrage automatique, compte `LocalSystem` ou compte de service dédié, journal local dans `%ProgramData%\GHOST\agent`, droits de dossier restreints aux administrateurs. Utiliser `golang.org/x/sys/windows/svc` et `golang.org/x/sys/windows/registry` (projet Go officiel ; à ajouter à `vendor/`, avec la licence dans `LICENCES-TIERCES.md`).
2. **Enrôlement** : un jeton à usage unique généré par la console (même principe que l'agent Apicu, action `agent.install`), l'autorité TLS du serveur épinglée, et une commande PowerShell d'installation affichée par la console, à copier.
3. **Journaux d'évènements natifs**, sans outil tiers : connexions (4624, 4625, 4634, 4648, 4672), comptes et groupes (4720, 4722, 4725, 4728, 4732, 4740, 4756), processus (4688, avec la ligne de commande si l'audit est activé), services (7045), tâches planifiées (4698), effacement du journal (1102), PowerShell (4104), Defender (1116, 1117). Lecture par l'API officielle `wevtapi` (EvtSubscribe), avec un point de reprise persistant (signet) et une conversion au format v1 de GHOST. Envoi par la file durable d'A1.
4. **Inventaire** : logiciels installés (clés `Uninstall` 32 et 64 bits), correctifs (KB), version de Windows, comptes locaux et administrateurs, état de Defender, de BitLocker et du pare-feu. Reprendre ce que lit `collect-windows.ps1`, sans PowerShell.
5. **Battement de cœur et santé** : version, dernière collecte, retard de la file, CPU et mémoire de l'agent, erreurs. Ces éléments alimentent A4.
6. **Installateur** : un `.msi` (WiX Toolset) ou, à défaut, un script PowerShell signé. Une note dit comment signer l'exécutable avec un certificat Authenticode : la signature elle-même est faite par Samuel, la clé n'est jamais dans Git.

**Tests :**
- tests unitaires de la conversion des évènements à partir de fichiers d'exemple ;
- **essai réel sur le poste Windows** de Samuel : installation, enrôlement contre le labo, un échec de connexion volontaire (4625) visible côté GHOST, désinstallation propre.

**Fichiers réservés :** `ghost/cmd/ghost-agent/`, nouveau `ghost/internal/av/winevent/` (ou `ghost/internal/agent/windows/`), `ghost/deploy/windows/`, `docs/ghost/AGENT-WINDOWS.md`.

**Limites à écrire dans le rapport :**
- ce n'est pas un EDR : pas de pilote noyau, pas de blocage de processus, pas de protection contre l'arrêt par un administrateur local ;
- l'agent s'intègre avec Defender au lieu de le remplacer.

---

## 4. Chantiers de Claude

**Répartition du 30 novembre 2026 (mise à jour : tout pour Claude-B).**

Claude-A n'est pas disponible avant mercredi. **Claude-B fait donc tous les chantiers, dans cet ordre.** Cette liste complète prolonge et remplace la liste de neuf chantiers donnée dans son prompt :

1. C10 — formulaire Red sans échec après approbation
2. C11 — plages de ports et balayage complet
3. A1 — agent : aucune détection sans journal, file d'envoi durable
4. A2 — l'agent vérifie les signatures des approbateurs
5. C1 partie 2 — parcours Red, Blue et Apicu dans le labo permanent, puis fusion de C1
6. A9 — agent Windows installable (essai réel par Samuel, procédure dans le rapport)
7. A3 — pilotes OPNsense, pfSense, Fortigate, MikroTik
8. A4 — santé et fraîcheur des sources
9. C12 — petits défauts et rapport de labo de Samuel
10. A5 — registre des capacités et documentation à jour
11. A7 — installation en une commande et démonstration
12. A6 — RGPD : rétention et données personnelles
13. C4 — approbation par clé physique : tout préparer (WebAuthn, vérification par ghostd, tests avec un authentificateur virtuel) ; l'essai réel attend la YubiKey de Samuel
14. C6 — écrans de la console (santé des sources, registre, fiche de confiance)
15. A8 — fiche de confiance vérifiable par actif
16. C8 — coût par client
17. C7 — alertes Signal, SMS et appel (préparer ; l'essai réel attend les comptes)

**Claude-A**, à partir de mercredi, ne garde que des tâches courtes :
- **C5** : relire ce que Claude-B a fusionné, relancer les tests, signaler ou corriger les défauts ;
- reprendre le chantier suivant de la liste si Claude-B n'y est pas encore, après l'avoir passé à « en cours ».

**Avant de commencer un chantier**, chaque session passe sa ligne à « en cours » sur `main`, pour qu'aucune autre ne le prenne. Si une session s'arrête, elle reprend au premier chantier « à faire » de la liste.

Nouveaux chantiers, issus des essais de Samuel au labo le 28 novembre :

| # | Chantier | Détail |
|---|---|---|
| C10 | **Formulaire Red de la console : plus d'échec après l'approbation** | (1) la ligne « Étape suivante » d'une carte de demande est en anglais et cite `ghostd approval approve…` : la remplacer par la marche à suivre dans la console, en français (« Un approbateur autre que X approuve dans Évaluer › Approbations, puis Exécuter maintenant ») ; (2) le formulaire laisse envoyer une demande sans les paramètres obligatoires du moteur (`ports` pour un jeton TCP, `paths` pour `active` et `webcheck`), qui échoue après l'approbation (« no port for a tcp or udp token », « active: paths is required ») : la console affiche les paramètres requis par moteur, propose des valeurs par défaut (ports 80,443) et refuse avant l'envoi ; ghostd refuse aussi dès la soumission, pour que la règle ne dépende pas de la console. |
| C11 | **Ports : plages et balayage complet** | accepter les plages (`1-1024`, `1-65535`) dans `ports` (point de décision et moteurs) ; un « balayage complet » qui découpe les ports en lots respectant les limites (512 connexions, débit, durée du jeton) et les enchaîne sous la même autorisation, en L2 ; listes prêtes dans le formulaire (« ports courants », « 1 000 ports », « tous »). |
| C12 | **Petits défauts relevés** | objet des courriels d'alerte sans titre (« [GHOST ÉLEVÉ]  (Labo …) ») dans `internal/blue/notify` ; piège Nginx (`return` court-circuite `deny`) à documenter dans `BLUE-WAF.md` en accord avec A3 ; tout défaut du rapport de labo de Samuel (`docs/ghost/labo/RESULTATS-LABO.md`, branche `labo/resultats-2026-11`) quand il arrive. |

| # | Chantier | Pourquoi Claude |
|---|---|---|
| C1 | **Labo permanent dans la CI** : un job qui démarre un vrai Nginx, Keycloak, relais SMTP avec STARTTLS et des sites cibles, puis rejoue au navigateur les parcours de la console derrière Apicu (Red L2 à L5, Blue alerte → réponse → levée, agent Apicu, connexion par l'annuaire) | demande un Linux avec droits ; quatre bugs du 28 novembre n'étaient visibles que comme ça |
| C2 | **Point de décision : débit obligatoire** — refuser (ou plafonner, avec avertissement journalisé) une demande qui ne déclare pas son débit, au lieu de réserver tout le budget du mandat | touche `internal/policy`, cœur sensible |
| C3 | **Pilote nftables** dans `ghost-enforce` (ensemble nommé dédié, levée à l'échéance, vérification après action), testé en réel | ce conteneur a un vrai nftables |
| C4 | **Approbation en un clic avec une clé d'accès** : une approbation L4 ou L5 signée par une clé WebAuthn ou une YubiKey depuis la console ou un téléphone, à la place de `ghostd approval sign` ; vérifiée par ghostd | cryptographie et point de décision ; à faire avec la YubiKey de Samuel |
| C5 | **Relecture croisée** : chaque session relit ce que l'autre a fusionné (tests, essai réel au labo) et corrige ou signale | garde la cohérence de `main` |
| C6 | **Écrans de la console** pour A4 (santé des sources), A8 (fiche de confiance) et le registre A5 | la console a été refaite par Claude |
| C7 | **Alertes réelles** : Signal, SMS, appel pour le critique, testés en réel quand les comptes existent | dépend des comptes |
| C9 | **Console et ghost-apicu compilables sous Windows** : aujourd'hui, la console et ghost-apicu ne se compilent pas pour Windows, à cause de nftables (propre à Linux). Isoler ce code derrière des balises de compilation, pour qu'on puisse au moins lancer une console de démonstration sur un poste Windows | demande de vérifier que rien ne change sous Linux |
| C8 | **Coût par client** : mesure CPU, mémoire, disque et volume de journaux sur un parc simulé, d'où un tableau « VPS conseillé et coût mensuel » par taille de parc | demande le labo |

---

## 5. Jalons

| Jalon | Contenu | Condition de sortie |
|---|---|---|
| **M0 Fiabilité** | S1, A1, A2, C1, C2, A5 | CI verte sur `main`, agent sans perte silencieuse, ordres vraiment signés, registre des capacités publié |
| **M1 Réponse réelle et Windows** | A9, A3, C3, A4, C6 (santé) | au moins 2 pilotes de pare-feu essayés en réel, sources silencieuses détectées |
| **M2 Utilisable par une PME** | A7, C4, C7, A6 | installation en une commande essayée sur un VPS neuf, approbation au téléphone, RGPD documenté |
| **M3 Différenciation** | A8, C6 (fiche), C8 | fiche de confiance vérifiable hors ligne, tableau des coûts |

Les fonctions déjà faites hors de cette liste (E12, E15 et la feuille de route Red) attendent M1.

---

## 6. Suivi

| Chantier | Responsable | Branche | État | Rapport |
|---|---|---|---|---|
| S1 | Samuel | — | à faire | — |
| A1 | Claude-B | `claude/A1-agent-journal` | à faire | — |
| A2 | Claude-B | `claude/A2-ordres-signes` | à faire | — |
| A9 | Claude-B | `claude/A9-agent-windows` | à faire | — |
| A3 | Claude-B | `claude/A3-pilotes-parefeu` | à faire | — |
| A4 | Claude-B | `claude/A4-sante-sources` | à faire | — |
| A5 | Claude-B | `claude/A5-capacites` | à faire | — |
| A6 | Claude-B | `claude/A6-rgpd` | à faire | — |
| A7 | Claude-B | `claude/A7-installation` | à faire | — |
| A8 | Claude-B | `claude/A8-fiche-confiance` | à faire | — |
| C1 | Claude-B | `claude/C1-labo-ci` | partie 1 à relire | [C1](rapports/C1.md) |
| C2 | Claude-B | `claude/C2-debit` | fusionné | [C2](rapports/C2.md) |
| C3 | Claude-B | `claude/C3-nftables` | fusionné | [C3](rapports/C3.md) |
| C4 | Claude-B | `claude/C4-approbation-cle` | à faire | — |
| C6 | Claude-B | `claude/C6-ecrans` | à faire | — |
| C7 | Claude-B | `claude/C7-alertes` | à faire | — |
| C8 | Claude-B | `claude/C8-cout` | à faire | — |
| C9 | Claude-B | `claude/C9-windows` | fusionné | [C9](rapports/C9.md) |
| C10 | Claude-B | `claude/C10-formulaire-red` | à faire | — |
| C11 | Claude-B | `claude/C11-ports` | à faire | — |
| C12 | Claude-B | `claude/C12-petits-defauts` | à faire | — |
| C5 | Claude-A (mercredi) | — | à faire | — |

Chaque IA met à jour sa ligne (colonne État : à faire / en cours / à relire / fusionné). Claude-B, puis Claude-A à partir de mercredi, tient la version de `main`.

---

## 7. Annexe : débloquer GitHub Actions (S1)

Symptôme : chaque tâche de `GHOST CI` (vet, test, fuzz, govulncheck, staticcheck) se termine en échec en 2 secondes, sans étape ni journal, depuis le 27 novembre. Cela arrive quand GitHub refuse d'attribuer une machine.

1. Ouvrir une exécution en échec (onglet *Actions*, puis « GHOST CI »). En haut de la page, l'encadré *Annotations* donne le motif exact.
2. Causes habituelles, et leur correction :
   - **« The job was not started because recent account payments have failed or your spending limit needs to be increased »** : *Settings* (de ton compte) → *Billing and plans* → régler le moyen de paiement ou relever la limite de dépense des Actions. Un dépôt privé a un quota gratuit de minutes par mois (2 000 avec GitHub Free) ; le fuzzing en 4 parties et `-race` en consomment beaucoup.
   - **Quota de minutes épuisé** : attendre le renouvellement mensuel, passer le dépôt en public (minutes gratuites illimitées, mais le code devient visible), ou relever la limite de dépense.
   - **Actions désactivées ou restreintes** : dépôt → *Settings* → *Actions* → *General* → « Allow all actions and reusable workflows ».
3. Relancer : *Actions* → « GHOST CI » → *Run workflow* sur `main`.

Pour consommer moins de minutes, Claude pourra ensuite réduire le fuzzing aux poussées sur `main` et aux demandes de fusion, et le déplacer en exécution nocturne.
