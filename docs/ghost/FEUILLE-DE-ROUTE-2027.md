# GHOST — feuille de route de fiabilisation et de différenciation

*Établie le 28 novembre 2026, à partir de l'audit externe et du plan directeur du même jour ([audits/2026-11-28-audit-externe.md](audits/2026-11-28-audit-externe.md), [audits/2026-11-28-plan-directeur.md](audits/2026-11-28-plan-directeur.md)) et des essais de laboratoire réels du 28 novembre (Nginx, Keycloak, relais de messagerie, agent Apicu).*

Deux sessions **Claude** travaillent en parallèle, avec les mêmes moyens (Linux dans le cloud, droits réseau, labo réel). Il n'y a pas d'autre IA :
- **Claude-A** : la session qui a écrit cette feuille de route. Elle est **indisponible jusqu'au mercredi 2 décembre, 4 h** (heure de Paris).
- **Claude-B** : la seconde session, qui a fait C2, C3, C9 et la partie 1 de C1. Elle **mène tout le travail jusqu'à mercredi**.

- **Claude-C** : une troisième session Claude, apparue le 30 novembre, qui mène le **Red applicatif L3** sur la branche `claude/confident-meitner-ge6b7v` : moteur `webactive` (accès aux données d'autrui, CORS, en-tête Host, NTLM, interactions hors bande), collecteur hors bande `internal/oob`, gestionnaire d'identifiants `internal/credbroker`. Ce périmètre lui appartient, et **B43 lui est attribué** ; les autres sessions n'y touchent pas. À la fusion, ses décisions D61 et D62 (déjà prises sur `main`) deviendront **D65 et D66**, et la décision suivante sera D67.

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
18. puis les chantiers **B1 à B48** de la section 5, dans l'ordre des jalons M0 → M6, puis Red ; un chantier qui dépend de Samuel est préparé au maximum, et son essai réel attend ce qu'il doit fournir

**Claude-A**, à partir de mercredi, ne garde que des tâches courtes :
- **C5** : relire ce que Claude-B a fusionné, relancer les tests, signaler ou corriger les défauts ;
- reprendre le chantier suivant de la liste si Claude-B n'y est pas encore, après l'avoir passé à « en cours ».

**Partage à partir du 2 décembre 2026 (M0 à M6).**
- Claude-A a fait B1, B2, B3 et A5.
- **Claude-B prend par le début** : sa liste ci-dessus (C1 partie 2 d'abord, pour finir M0), puis les chantiers B **dans l'ordre**, de B4 vers B42.
- **Claude-A prend par la fin** : B48, B47, B46, B45, B44, puis M6 et M5 en remontant (B42, B41…), et la relecture croisée (C5) de tout ce que Claude-B fusionne.
- Les deux s'arrêtent là où l'autre a déjà posé « en cours » ou « fusionné ».
- B43 et le Red applicatif L3 appartiennent à Claude-C.
- Numéros de décision : D65 et D66 sont réservés à Claude-C, D67 est pris (B2). La prochaine décision libre est **D68** ; vérifier dans `docs/DECISIONS.md` avant d'en créer une.
- Chaque chantier qui ajoute ou prouve une capacité met à jour sa ligne dans [CAPACITES.md](CAPACITES.md).

**Avant de commencer un chantier**, chaque session passe sa ligne à « en cours » sur `main`, pour qu'aucune autre ne le prenne. Si une session s'arrête, elle reprend au premier chantier « à faire » de la liste.

Nouveaux chantiers, issus des essais de Samuel au labo le 28 novembre :

| # | Chantier | Détail |
|---|---|---|
| C10 | **Formulaire Red de la console : plus d'échec après l'approbation** | (1) la ligne « Étape suivante » d'une carte de demande est en anglais et cite `ghostd approval approve…` : la remplacer par la marche à suivre dans la console, en français (« Un approbateur autre que X approuve dans Évaluer › Approbations, puis Exécuter maintenant ») ; (2) le formulaire laisse envoyer une demande sans les paramètres obligatoires du moteur (`ports` pour un jeton TCP, `paths` pour `active` et `webcheck`), qui échoue après l'approbation (« no port for a tcp or udp token », « active: paths is required ») : la console affiche les paramètres requis par moteur, propose des valeurs par défaut (ports 80,443) et refuse avant l'envoi ; ghostd refuse aussi dès la soumission, pour que la règle ne dépende pas de la console. |
| C11 | **Ports : plages et balayage complet** | accepter les plages (`1-1024`, `1-65535`) dans `ports` (point de décision et moteurs) ; un « balayage complet » qui découpe les ports en lots respectant les limites (512 connexions, débit, durée du jeton) et les enchaîne sous la même autorisation, en L2 ; listes prêtes dans le formulaire (« ports courants », « 1 000 ports », « tous »). |
| C12 | **Petits défauts relevés** | objet des courriels d'alerte sans titre (« [GHOST ÉLEVÉ]  (Labo …) ») dans `internal/blue/notify` ; piège Nginx (`return` court-circuite `deny`) à documenter dans `BLUE-WAF.md` en accord avec A3 ; le test `apicu.TestEndToEnd`, instable (un échec « sqli: 403 » le 02/12, non reproduit en 5 essais) ; la sonde `isolation.Available()` qui répond « disponible » sous la restriction AppArmor d'Ubuntu 24.04 alors que l'isolation réelle échoue (voir ISOLATION.md, fin) ; tout défaut du rapport de labo de Samuel (`docs/ghost/labo/RESULTATS-LABO.md`, branche `labo/resultats-2026-11`) quand il arrive. |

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

## 5. Programme complet, jalon par jalon (M0 à M6)

Cette section reprend **tout** le plan directeur (étapes 0 à 12 et axes de différenciation A à G), tous les constats de l'audit externe, les évolutions qui restaient (E12, E15) et les manques Red de `FEUILLE-DE-ROUTE-RED.md`. On avance jalon par jalon et on ne commence un jalon que lorsque le précédent est **prouvé** (règle du plan : ne pas ouvrir la réponse automatique si la collecte peut perdre des évènements sans alerte).

Tous ces chantiers sont confiés à **Claude-B**, à la suite de sa liste de la section 4 (chantier 18 et suivants), dans l'ordre des jalons. Claude-A relit (C5). Chaque chantier B suit les règles de la section 1 (une branche `claude/<id>-<sujet>`, tests, essai réel quand c'est possible, rapport dans `docs/ghost/rapports/`). Un chantier trop gros se découpe en parties, comme C1, avec un rapport par partie.

Légende de la colonne « Dépend de Samuel » : ce qu'aucune IA ne peut faire seule (un compte, un matériel, un prestataire externe, une décision).

### M0 — Fiabilité (preuves et livraison)

| # | Chantier | Fini quand | Dépend de Samuel |
|---|---|---|---|
| S1, C1, C2, A1, A2, A5 | voir sections 2 à 4 | — | S1 : débloquer GitHub Actions |
| B1 | **Modèle de menace** par composant et flux (console, ghostd, mandats, approbations, journal, agents, hub, relais, mises à jour) et cas d'abus | `docs/ghost/MODELE-MENACE.md` relu par Claude-A ; chaque menace a sa mesure ou figure comme risque accepté | relecture par une personne indépendante (plan, action 10) |
| B2 | **Versions signées** : binaires reproductibles, signature Ed25519 des paquets de version, SBOM CycloneDX (existe déjà, E20) et provenance SLSA publiés à chaque version ; procédure de **révocation** d'une version compromise | `ghost-verify release` vérifie signature, SBOM et provenance hors ligne | clé de signature des versions hors du dépôt (KMS ou clé matérielle) |
| B3 | **Tests de panne de ghostd et de la console** : disque plein, journal verrouillé ou corrompu, horloge fausse, clé expirée, redémarrage pendant une écriture | chaque panne donne un refus visible et récupérable, jamais une action non journalisée | — |

### M1 — Pilote instrumenté (inventaire, sources réelles, couverture honnête)

**Poste de travail (EDR).** L'agent de GHOST (A1, A2, A9, B5 à B8) apporte la télémétrie, l'inventaire, l'intégrité et la réponse sur les postes. Tant qu'il n'a ni capteur noyau, ni blocage de processus, ni protection contre l'arrêt, validés de façon indépendante, GHOST **s'intègre à l'EDR du client** (B25) au lieu de prétendre le remplacer (plan directeur, étape 3 et section 12).

| # | Chantier | Fini quand | Dépend de Samuel |
|---|---|---|---|
| A9, A3, A4, C3 | voir section 3 | — | essai de l'agent Windows sur son PC |
| B4 | **Catalogue d'actifs unifié** : identifiant stable, alias, propriétaire, criticité, environnement, sources qui l'observent, première et dernière vue, confiance du rapprochement ; correction manuelle journalisée ; alertes « actif inconnu », « agent hors ligne », « source vieillissante » | sur le labo, taux d'actifs rapprochés, inconnus et silencieux affiché ; un changement d'adresse IP ne crée pas de faux actif | — | **Fait** (code et tests ; essai au labo : Reporté, non bloquant) — `docs/ghost/rapports/B4.md`
| B5 | **Agent Linux enrichi** : processus (parent et enfant, ligne de commande), connexions réseau, modules noyau, tâches planifiées (cron, timers systemd), authentifications locales (journald, auditd), avec filtrage des données personnelles | les évènements arrivent au format v1, avec la file durable d'A1 ; une matrice des distributions prises en charge est publiée | — |
| B6 | **Identité des agents** : certificat client court (TLS mutuel), renouvellement automatique, révocation depuis la console, enrôlement par jeton à usage unique (le même pour Apicu et l'agent) | un agent révoqué est refusé à sa connexion suivante ; tests de rotation et de révocation | — |
| B7 | **Mises à jour d'agents** signées, déploiement par vagues (canari), retour arrière automatique si le battement de cœur cesse | essai au labo : une version défectueuse est retirée seule | — |
| B8 | **Mesures de l'agent** : CPU, mémoire, disque, retard de collecte, sur Linux et Windows | tableau publié dans `docs/ghost/AGENT-PERFORMANCES.md` | — |
| B9 | **SDK de connecteurs** : identité, permissions minimales, pagination, point de reprise persistant, limites de débit, reprise avec backoff, état de santé (A4), version d'API déclarée, contrat de schéma | les connecteurs existants passent par le SDK ; tests de coupure de 24 h, de quota et de doublons | — |
| B10 | **Connecteurs Microsoft** (E12, partie 1) : Entra ID (connexions, audit, risques), Microsoft 365 (audit unifié, règles de transfert de messagerie, consentements OAuth), Defender for Endpoint (alertes) ; lecture seule | essai réel sur un locataire de test | **locataire Microsoft 365 de test** |
| B11 | **Connecteurs cloud** (E12, partie 2) : AWS (CloudTrail, GuardDuty, configuration), Azure (journal d'activité, Defender for Cloud), Kubernetes (audit de l'API, inventaire) ; GCP existe déjà (E32) | essai réel par fournisseur | comptes de test AWS, Azure ; un cluster de test (kind suffit pour Kubernetes) |
| B12 | **Journaux réseau** : pare-feu (pfSense/OPNsense, Fortigate, MikroTik), DNS, VPN, proxy, NetFlow | analyse et détection sur des journaux réels du labo | — |
| B13 | **OCSF validé** contre le schéma officiel publié, avec la liste des écarts et des extensions | test automatique de validation dans la CI | — |
| B14 | **Tableau de couverture** dans la console : ce que GHOST voit et ce qu'il ne voit pas (sources absentes, agents en retard, journaux incomplets), par actif et par organisation | aucun actif sans télémétrie n'est affiché comme protégé | — |

### M2 — SOC utilisable (détection mesurée, corrélation, incidents)

| # | Chantier | Fini quand | Dépend de Samuel |
|---|---|---|---|
| B15 | **Règles versionnées et testées** : chaque règle a ses tests positifs et négatifs, sa version minimale de schéma, ses sources nécessaires, son explication, sa date de révision ; revue obligatoire | toutes les règles existantes passent par ce format | — |
| B16 | **Corpus de rejeu** : 5 à 10 scénarios Blue du labo inspirés d'ATT&CK (force brute, mouvement latéral, persistance, exfiltration…) rejoués à chaque version | **précision, rappel, faux positifs et latence (P50/P95)** publiés par règle et par version, avec la méthode | — |
| B17 | **Corrélation multi-domaines** : identité, poste, réseau, cloud, messagerie, application, par entité et par fenêtre de temps ; regroupement des alertes en **incidents** sans masquer les évènements d'origine ; suppression du bruit versionnée et journalisée | sur le corpus de B16, les scénarios en plusieurs étapes donnent un seul incident | — |
| B18 | **Incidents** : résumé, priorité justifiée, chronologie unifiée, entités, étendue estimée, preuves, hypothèses, tâches, commentaires, assignation, fusion et scission, SLA, export de preuve | parcours analyste testé de bout en bout dans la console | test avec un analyste (Samuel ou un tiers) |
| B19 | **Chasse** : requêtes sur l'historique avec limites de coût et journal d'accès, requêtes enregistrées | test de charge sur 30 jours d'évènements | — |
| B20 | **Scores explicables** : chaque score (risque, priorité) montre ses facteurs et ses sources | plus aucun score sans détail dans la console | — |
| B21 | **Copilote d'enquête ancré dans les preuves** (prolonge l'assistant E1) : questions en langage naturel, résumé de chronologie, proposition de requêtes ; chaque affirmation cite un évènement ou une règle ; aucune action sensible exécutée sur sa seule réponse | mesure des réponses sans preuve sur le corpus ; isolation par organisation testée | — |
| B22 | **Intégration ITSM** : création et suivi de tickets (GLPI, Jira, ServiceNow), dans les deux sens | essai réel avec GLPI au labo | — |

### M3 — Réponse supervisée et vérifiée

| # | Chantier | Fini quand | Dépend de Samuel |
|---|---|---|---|
| C4, C7 | voir section 4 | — | YubiKey, comptes Signal/SMS |
| B23 | **Registre d'actions et cycle de vie complet** : proposée → aperçu (dry-run par défaut) → autorisée → approuvée → envoyée → **confirmée par le système cible** → surveillée → terminée ou annulée ; échecs et délais explicites ; politique par type d'actif, criticité et environnement ; liste d'actifs protégés ; déploiement par vagues | chaque action de la console affiche ces états | — |
| B24 | **Actions d'identité** : révoquer les sessions, désactiver un compte, retirer un privilège dans Entra ID et Active Directory, avec vérification après action et retour arrière | essai réel sur le locataire de test et le `dc` du labo | locataire Microsoft 365 de test |
| B25 | **Actions sur les postes** : isoler un poste, arrêter un processus, mettre un fichier en quarantaine, par l'agent (A2, A9, B5) et par un EDR tiers (Defender for Endpoint en premier) | essai réel au labo, avec retour arrière | licence Defender for Endpoint de test (ou essai gratuit) |
| B26 | **Autres actions** : bloquer un domaine (DNS), désactiver une clé d'API ou une règle de transfert de messagerie dangereuse, ouvrir un ticket | essai réel par action | selon l'action |
| B27 | **Tests de la réponse** : délai dépassé, doublon, clé révoquée, cible modifiée, retour arrière, arrêt d'urgence, sur chaque intégration | tous rejoués dans le labo permanent (C1) | — |

### M4 — Confiance logicielle et vulnérabilités

| # | Chantier | Fini quand | Dépend de Samuel |
|---|---|---|---|
| A8 | voir section 3 | — | — |
| B28 | **Cycle de remédiation** : constat → validation → propriétaire → échéance selon le risque → correction ou acceptation motivée → **nouveau test automatique** → clôture avec preuve ; exceptions, actifs non corrigeables, fin de support ; lien avec l'ITSM (B22) | temps de correction, taux de nouveaux tests confirmés et constats rouverts affichés | — |
| B29 | **Certificats et PKI** : inventaire interne et externe, propriétaire, chaîne, usages, expiration, algorithmes, révocation, dépendances ; alertes avec délai d'action et preuve de renouvellement | inventaire du labo complet | — |
| B30 | **Secrets et identités de service** : détection des secrets statiques (dépôts, configurations), identités des services et des tâches de CI, rotation | essai sur les dépôts du labo | — |
| B31 | **Intégrité logicielle** : SBOM des applications du client, comparaison entre l'artefact approuvé et l'artefact déployé, dépendances abandonnées, identité du workflow de build | une substitution d'artefact au labo est détectée | — |
| B32 | **Crypto-agilité** : inventaire des usages cryptographiques et des algorithmes, coût estimé d'une migration ; suivi des normes publiées, sans déployer de mécanisme non validé | rapport par actif | relecture par un cryptographe avant toute promesse |

### M5 — Préparation entreprise

| # | Chantier | Fini quand | Dépend de Samuel |
|---|---|---|---|
| A6, A7 | voir section 3 | — | — |
| B33 | **Conformité avec preuves** : profils NIST CSF 2.0, ISO 27001, NIS2 (existe déjà en partie), DORA ; pour chaque contrôle, preuve, propriétaire, période, source, statut et lacune ; distinction entre preuve observée, déclaration, import tiers et estimation ; rapport reproductible à une date donnée | rapport NIS2 du labo avec ses lacunes | — |
| B34 | **Sauvegarde, restauration, mise à niveau** : RPO et RTO définis, restauration vérifiée automatiquement (existe : `ghost-restore-test.sh`), migration de schéma avec retour arrière | exercice complet au labo | — |
| B35 | **Haute disponibilité** : deux instances, bascule, réplication du journal sans perte de la chaîne de signatures | bascule testée au labo | — |
| B36 | **Multi-clients (MSSP)** : isolation par organisation vérifiée par des tests croisés, quotas, clés séparées, export et suppression par client, accès du support journalisé | tests d'isolation croisée verts | décision : appliance par client, SaaS, hybride ou MSSP |
| B37 | **Divulgation coordonnée** : politique, adresse de contact, processus CVE, avis de sécurité publiés avec chaque version | `SECURITY.md` complet | adresse de contact |
| B38 | **Assurance externe** : audit cryptographique indépendant (mandats, journal, approbations), test d'intrusion de la console et de l'API | rapports des prestataires et corrections faites | **choix et contrat des prestataires** |

### M6 — Différenciation

| # | Chantier | Fini quand | Dépend de Samuel |
|---|---|---|---|
| B39 | **Graphe de confiance vivant** (axe D) : relie certificat, identité de service, code source, build, SBOM, artefact, déploiement, propriétaire, données et incidents ; alerte quand une chaîne se rompt | démonstration au labo | — |
| B40 | **Tests continus de capacité défensive** (axe F) : scénarios bénins rejoués régulièrement sur les sources réelles, pour vérifier qu'agent, connecteur, règle et procédure répondent toujours ; régressions signalées | rapport de couverture daté, chaque semaine | — |
| B41 | **Preuve vérifiable de bout en bout** (axe A) : export d'un incident ou d'une action avec toute sa chaîne (source, transformation, règle, décision, action, confirmation), vérifiable hors ligne par `ghost-verify` | un tiers vérifie l'export sans accès à GHOST | — |
| B42 | **Sensibilisation** (E15) : modules courts et quiz pour les employés du client, suivi par service, et exercices de sensibilisation au hameçonnage **sous mandat signé** (L3, avec l'accord écrit du client et la liste des destinataires) | campagne d'exercice au labo, journalisée de bout en bout | relecture juridique de la clause d'exercice |

### Red : couverture à étendre (audit, constat 6)

| # | Chantier | Fini quand | Dépend de Samuel |
|---|---|---|---|
| C11 | voir section 4 | — | — |
| B43 | **Évaluation web authentifiée** : gestion de session et de connexion (formulaire, SSO), exploration des pages en JavaScript, import d'une description OpenAPI, plusieurs rôles ; preuves reproductibles sans extraction de données | DVWA et Juice Shop du labo évalués connectés | — |
| B44 | **Collecteurs identité et cloud en lecture seule** sous mandat : Active Directory (en direct, pas seulement par script), Entra ID, AWS, Azure | essai sur le `dc` du labo et les comptes de test | comptes de test (comme B10, B11) |
| B45 | **Bases de données** : PostgreSQL, MySQL, SQL Server (configuration, comptes, chiffrement), en lecture seule | essai sur `msf2` et `lnx` | — |
| B46 | **Réseau étendu** : UDP (DNS, SNMP, NTP…), grandes plages découpées automatiquement | essai au labo | — |
| B49 | **UDP dans l'isolation des moteurs** : relais de datagrammes par le processus parent, avec limitation de débit et journalisation, pour que `udpdiscovery` et `snmpaudit` tournent en mode isolé (production) | essai réel en `-engine-isolation required` | — |
| B47 | **Nouveau test après correction** : une faiblesse corrigée est revérifiée automatiquement sous le même mandat, et le résultat clôt le constat (avec B28) | parcours complet au labo | — |
| B48 | **Couverture ATT&CK datée et versionnée**, Red et Blue, publiée avec ses limites (jamais présentée comme une note de protection) | tableau publié à chaque version | — |

---

## 6. Suivi

| Chantier | Responsable | Branche | État | Rapport |
|---|---|---|---|---|
| S1 | Samuel | — | fait : dépôt public, CI verte le 02/12 (exécution 46916500853) | — |
| A1 | Claude-B | `claude/A1-agent-journal` | fusionné | [A1](rapports/A1.md) |
| A2 | Claude-B | `claude/A2-ordres-signes` | fusionné | [A2](rapports/A2.md) |
| A9 | Claude-B | `claude/A9-agent-windows` | fusionné (essai Windows reporté, non bloquant : décision de Samuel du 03/12) | [A9](rapports/A9.md) |
| A3 | Claude-B | `claude/A3-pilotes-parefeu` | fusionné (OPNsense, pfSense, Fortigate : essai réel en attente) | [A3](rapports/A3.md) |
| A4 | Claude-B | `claude/A4-sante-sources` | fusionné | [A4](rapports/A4.md) |
| A5 | Claude-A | `claude/A5-capacites` | fusionné | [A5](rapports/A5.md) |
| A6 | Claude-B | `claude/A6-rgpd` | en cours | — |
| A7 | Claude-B | `claude/A7-installation` | fusionné | [rapport](rapports/A7.md) |
| A8 | Claude-B | `claude/A8-fiche-confiance` | à faire | — |
| C1 | Claude-B | `claude/C1-labo-ci-partie2` | fusionné | [C1](rapports/C1.md) |
| C2 | Claude-B | `claude/C2-debit` | fusionné | [C2](rapports/C2.md) |
| C3 | Claude-B | `claude/C3-nftables` | fusionné | [C3](rapports/C3.md) |
| C4 | Claude-B | `claude/C4-approbation-cle` | à faire | — |
| C6 | Claude-B | `claude/C6-ecrans` | à faire | — |
| C7 | Claude-B | `claude/C7-alertes` | à faire | — |
| C8 | Claude-B | `claude/C8-cout` | à faire | — |
| C9 | Claude-B | `claude/C9-windows` | fusionné | [C9](rapports/C9.md) |
| C10 | Claude-B | `claude/C10-formulaire-red` | fusionné | [C10](rapports/C10.md) |
| C11 | Claude-B | `claude/C11-ports` | fusionné | [C11](rapports/C11.md) |
| C12 | Claude-B | `claude/C12-petits-defauts` | fusionné | [C12](rapports/C12.md) |
| C5 | Claude-A | — | relecture du 2 décembre faite | [C5](rapports/C5.md) |
| B1 | Claude-A | `claude/B1-menace` | fusionné (relecture indépendante à faire) | [B1](rapports/B1.md) |
| B2 | Claude-A | `claude/B2-versions` | fusionné | [B2](rapports/B2.md) |
| B3 | Claude-A | `claude/B3-pannes` | fusionné | [B3](rapports/B3.md) |
| B4 | Claude-B | main | fait | [B4](rapports/B4.md) |
| B5 | Claude-B | main | fait | [B5](rapports/B5.md) |
| B6 | Claude-B | main | fait | [B6](rapports/B6.md) |
| B7 | Claude-B | main | fait | [B7](rapports/B7.md) |
| B8 | Claude-B | main | fait | [AGENT-PERFORMANCES](AGENT-PERFORMANCES.md) |
| B9 | Claude-B | main | fait | [B9](rapports/B9.md) |
| B10 | Claude-B | `claude/B10` | fait (essai réel reporté) | [B10](rapports/B10.md) |
| B11 | Claude-B | `claude/B11` | fait (essais réels reportés) | [B11](rapports/B11.md) |
| B12 | Claude-B | `claude/B12` | fait | [B12](rapports/B12.md) |
| B13 | Claude-B | `claude/B13` | fait | [B13](rapports/B13.md) |
| B14 | Claude-B | `claude/B14` | fait | [B14](rapports/B14.md) |
| B15 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B15](rapports/B15.md) |
| B16 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B16](rapports/B16.md) |
| B17 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B17](rapports/B17.md) |
| B18 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B18](rapports/B18.md) |
| B19 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B19](rapports/B19.md) |
| B20 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B20](rapports/B20.md) |
| B21 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B21](rapports/B21.md) |
| B22 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B22](rapports/B22.md) |
| B23 | Claude-A | main | fait (09/12) | rapports/B23.md |
| B24 | Claude-A | main | code fait, essai réel en attente du locataire (09/12) | rapports/B24.md |
| B25 | Claude-A | main | code fait, essai réel en attente de la licence Defender (09/12) | rapports/B25.md |
| B26 | Claude-A | main | fait, essais réels par action à passer (09/12) | rapports/B26.md |
| B27 | Claude-A | main | fait, rejeu labo C1 à faire (09/12) | rapports/B27.md |
| B28 | Claude-A | main | fait (09/12) | rapports/B28.md |
| B29 | Claude-A | main | fait, inventaire du labo C1 à passer (09/12) | rapports/B29.md |
| B30 | Claude-A | main | fait (09/12) | rapports/B30.md |
| B31 | Claude-A | main | fait, rejeu labo C1 à faire (09/12) | rapports/B31.md |
| B32 | Claude-A | main | inventaire fait, relecture cryptographe à faire (09/12) | rapports/B32.md |
| B33 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B33](rapports/B33.md) |
| B34 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B34](rapports/B34.md) |
| B35 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B35](rapports/B35.md) |
| B36 | Claude-A | main | ✅ isolation croisée testée, export par client, retrait d instance outillé (`ghostd decommission`) | rapports/B36.md |
| B37 | Claude-A | main | ✅ fait (contact : signalement privé GitHub) | SECURITY.md |
| B38 | Samuel | — | reporté, non bloquant (décision de Samuel du 03/12) : prestataires choisis avant la mise en production | — |
| B39 | Claude-A | main | ✅ moteur, outil et alimentation automatique faits | rapports/B39.md |
| B40 | Claude-A | main | ✅ fait, branché dans ghostd (rapport hebdomadaire daté, envoyé sur les canaux de notification) | rapports/B40.md |
| B41 | Claude-A | main | ✅ fait | rapports/B41.md |
| B42 | Claude-A | main | ✅ fait (essais réels restants dans le rapport) | [B42](rapports/B42.md) |
| B43 | Claude-C | `claude/confident-meitner-ge6b7v` | clos par Claude-C (moteur webactive L3 fusionné ; reste éventuel repris par Claude-A/B) | [C5](rapports/C5-relecture-claudeC.md) |
| B44 | Claude-A | main | ✅ AD en direct, Entra ID, Azure et AWS faits (ghostd adlive, ghostd cloudlive) ; essai AD réel au labo (Samba AD DC, CI) ; essais cloud en attente des comptes de test | [B44](rapports/B44.md) |
| B45 | Claude-A | `claude/B45` | fusionné | [B45](rapports/B45.md) |
| B46 | Claude-A | `claude/B46-udp-plages` | fusionné | [B46](rapports/B46.md) |
| B49 | Claude-A | `claude/B49-udp-isolation` | fusionné | [B49](rapports/B49.md) |
| B47 | Claude-A | `claude/B47-retest` | fusionné | [B47](rapports/B47.md) |
| B48 | Claude-A | `claude/B48-attack` | fusionné | [B48](rapports/B48.md) |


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
