# GHOST — to-do de finalisation

> **Document historique.** Il décrit l'état du document de finalisation, antérieur au 28 novembre 2026. L'état actuel, avec ses preuves, est dans [CAPACITES.md](CAPACITES.md) (registre des capacités, mis à jour à chaque chantier).

État vivant de ce qu'il reste pour atteindre l'objectif (voir le cap dans
`FEUILLE-DE-ROUTE-RED.md` : deux équipes autonomes qu'une entreprise utilise
réellement). ✅ fait/fusionné · 🔄 en cours · ⬜ à faire.

## A. Capacité red team (autonomie)
- 🔄 **R5 — Collecte identités/cloud** (normalisation hors ligne faite : `COLLECTE-IDENTITES.md`) : lecture Active Directory / Entra ID /
  rôles cloud (alimente le graphe d'identités) + IAM cloud + conteneurs/k8s.
  Première étape sûre : normaliser un inventaire fourni en `idgraph.Export`
  (lecture seule, testé sur fixtures) ✅, désormais **exposée en ligne de
  commande** (`ghostd idacquire -ad/-cloud/-k8s [-format json|text]`, hors
  ligne, s'enchaîne dans `ghostd idgraph`/`attackpath` ; voir
  `COLLECTE-IDENTITES.md`). Reste : ⬜ collecteurs en direct (réseau +
  identifiants + chemin gardé).
- ⬜ **Moteurs de preuve d'impact « vivants »** (R4/R6 vivant) sous le contrat
  `PREUVE-IMPACT.md`, chacun avec revue dédiée.
- 🔄 **Élargir protocoles/services** au-delà de HTTP/bannières, en lecture
  d'abord. ✅ **SSH** (`internal/engines/sshaudit`, catalogue
  `ssh-crypto-inventory`, `docs/ghost/SSH.md`) : une négociation d'échange de
  clés par port, jamais d'authentification, jamais de chiffrement convenu
  (RFC 4253 §4.2/§7.1 uniquement — échange de version et SSH_MSG_KEXINIT en
  clair) ; constats sur les algorithmes dépréciés offerts par le service
  (protocole SSH-1, pas d'échange de clés moderne, `ssh-dss`, chiffrement CBC/
  RC4/3DES, MAC MD5/SHA-1 nu) ; aucun constat si rien n'est lu (pas de
  supposition). ✅ **LDAP** (`internal/engines/ldapaudit`, catalogue
  `ldap-exposure-inventory`) : une requête RootDSE anonyme et sans identifiants
  par port (RFC 4511/4512), rien d'écrit dans l'annuaire ; constats sur
  l'annuaire lisible par un client anonyme, l'absence d'option StartTLS en clair
  et l'offre de LDAPv2 ; aucun constat si les capacités n'ont pas été lues (pas
  de supposition). Les moteurs d'inventaire partagent un socle commun
  `internal/engines/netinv` (adresses, budget, rythme, fail closed, egress).
  ✅ **SMB** (`internal/engines/smbaudit`, catalogue
  `smb-protocol-inventory`, `docs/ghost/SMB.md`) : la négociation SMB de
  pré-authentification par port, jamais d'authentification ni de session
  (SMB2 NEGOTIATE MS-SMB2 §2.2.3/§2.2.4, et une négociation SMB1 héritée) ;
  constats sur la signature de messages non exigée (relais SMB) et sur SMBv1
  joignable ; dialecte enregistré mais non jugé ; fail-safe par construction
  (un constat n'est émis que depuis une réponse analysée). 
  ✅ **Bases de données** (`dbaudit`, L2) et **SNMP** (`snmpaudit`, L3), repris
  de la branche `ghost/smb-db-snmp` le 22/11/2026
  (`docs/ghost/INVENTAIRE-PROTOCOLES.md`) ; SNMP échoue fermé sous isolation
  `required` (UDP non transmis) ; MongoDB et MSSQL non couverts.
- 🟡 **R7 — Pivot/relais** en réseau segmenté. Conception + contrat de sûreté
  écrits (`docs/ghost/RELAIS-SEGMENT.md`) ; **D56 décidée** (option A, TCP, labo,
  L4). ✅ **Transport relais (option A)** implémenté et testé dans
  `internal/egress/relay.go` (`Session.OpenRelay`/`Relay`, porte partagée avec le
  dial direct, confinement à travers le relais, TCP seul, clé d'hôte vérifiée,
  démontage en fin de session). Reste : ⬜ déclaration du relais au mandat et
  exposition (point de décision / moteur / CLI), sous revue D16 dédiée, avant
  tout usage réel. Options B/C fermées.
- ✅ **R9 — Orchestration autonome** (`internal/autorun`, fusionné) : à partir
  d'un objectif (mandat, cibles, niveau max, déclaration, export d'identités
  optionnel), le lanceur enchaîne les moteurs existants **uniquement par le
  chemin gardé** (il appelle `Plan`, jamais `Execute`), compose les constats et
  produit un rapport. Défense en profondeur (rien au-dessus du niveau de
  l'objectif ni hors technique), **L5 hors de portée (plafond L4)**, cadre §12
  obligatoire dès L3, jamais d'auto-approbation, **fail closed** au premier
  refus (étapes restantes « not_run », rapport marqué PARTIAL), composition
  hors ligne (idgraph/attackpath). **Sous-commande `ghostd autorun` câblée**
  (`cmd/ghostd/autorun.go`, `docs/ghost/AUTORUN.md`) : plan local (moteurs en
  mode `Plan` seul), soumission par le socket client comme `ghostd netmap`/
  `submit` (point de décision, jeton, egress, journal inchangés) ; la commande
  ne détient aucun `Approver` (jamais d'auto-approbation, par construction).
  Reste : ⬜ l'étape « exploitation/élévation » vivante dépend des moteurs de
  preuve d'impact (ci-dessous) — la table `Spec` est le point d'extension ;
  ⬜ bouton équivalent dans la console web (point D).

## B. Mesure
- ✅ **Banc d'épreuve** (`internal/bench`, `cmd/ghost-bench`) : 3 labos à
  solution connue, conformes (vérifié au registre) : *web-basics* **rappel
  11/11, précision 11/11** ; *exposure-mix* (surface web large, plusieurs
  pièges par famille) **12/12, précision 12/12** ; *tls-hygiene* (HTTPS,
  versions TLS anciennes, certificat auto-signé, en-têtes ; inventaire `cbom`)
  **9/9, précision 10/10** (deux constats « version obsolète » pour une
  attente). Reste : ⬜ autres domaines/niveaux (annuaire, cloud, L4/L5).
- ⬜ **R8 — Revue par un pentester humain** externe + labo multi-domaines.

## C. Blue team (usage réel)
- ✅ **Connecteurs réels (D2)** : syslog, journaux Windows/EDR, journaux cloud,
  hors ligne, bornés et robustes aux entrées hostiles (`internal/blue/connect`).
- ✅ **Réglage de la détection** (`internal/blue/detect`) : exclusion propre à
  une règle (`Rule.Except`, `except` / `clear_except` dans `world.json`) ;
  comptes machine et pseudo-comptes système exclus des cinq règles « compte
  d'une personne » (version 2), sans toucher `auth.failures.source` ; tests
  faux positif évité / vraie attaque détectée. Voir `BLUE-DETECTION.md` §4.
  Reste : ⬜ valider sur de vrais journaux d'un client (seuils par taille).

## D. Interface
- ✅ **Console web locale, lecture seule par défaut** (`ghostd web`, loopback
  uniquement, pages intégrées, thème sombre/clair). ✅ **Action d'évaluation
  depuis le web** (`-allow-assess`, `POST /api/assess/run` : confirmation
  explicite par requête — nom d'opérateur + case à cocher, jamais de
  présomption de possession —, une évaluation à la fois, journalisée à part
  sous `DATA/web-assess/` (jamais le registre de `ghostd serve`), défense CSRF
  par `Content-Type` strict faute d'en-têtes CORS ; rien de destructif,
  identique aux moteurs de `ghostd assess` ; off par défaut). Voir
  `ESSAYER-EN-LOCAL.md` §« -allow-assess ». Reste : ⬜ authentification si la
  console est un jour exposée au-delà de la boucle locale ; ⬜ les autres
  actions (soumission manuelle, approbation, arrêt d'urgence) restent
  volontairement hors du web.
- ✅ **Commande unique `ghostd assess`** (`ASSESS.md`) : une seule commande qui
  détecte le réseau, demande une confirmation de possession, assemble le noyau
  en processus (ni `serve` ni mandat manuel), découpe les grandes plages,
  cartographie par le chemin gardé, corrèle les CVE (option `-cve`), écrit un
  rapport et affiche un **résumé en langage simple (français)**. C'est le socle
  « bouton », et le bouton dans la console web (ci-dessus) le réutilise à
  l'identique (`runAssess`, extrait du code de la commande). Reste :
  ⬜ localisation i18n propre (aujourd'hui résumé en français).

## E. Finitions « de bout en bout »
- ✅ `ghostd report` + `ghostd coverage`.
- ✅ **Export de rapport signé** (livrable scellé) : `ghostd report -format
  sealed -key FILE` (`internal/report.Seal`, Ed25519 standard uniquement,
  même infrastructure de clé que le registre d'audit — en général la même
  clé) ; `ghostd report-verify -pub FILE` vérifie contre une clé publique
  obtenue indépendamment (jamais celle que le document scellé revendique
  lui-même) ; octets du rapport encodés en base64 dans l'enveloppe pour que
  rien ne puisse les altérer par un ré-encodage JSON après signature.
  `docs/ghost/RAPPORT-SCELLE.md`. Reste : ⬜ rotation de clé publiée,
  horodatage externe (RFC 3161), ancrage public — seulement si un client en a
  besoin, sans changer le format.
- ✅ Exposer **idgraph** et **attackpath** via `ghostd` (`ghostd idgraph`,
  `ghostd attackpath`, hors ligne, `cmd/ghostd/analysis.go`) — déjà fusionné ;
  rejoints par `ghostd idacquire` (normalisation d'inventaire → export, point A).

## F. Qualité / durcissement avant release
- ✅ **govulncheck en CI** (`.github/workflows/ghost-ci.yml`, job dédié
  `govulncheck`, bloquant ; déjà en place, voir `CI.md`) **+ fuzz étendu** :
  cibles `Fuzz*` ajoutées pour `webcheck` (`Findings`), `attackpath`
  (`Parse`), `catalog` (`Validate`), `report` (`UnmarshalSealed`, le rapport
  signé — point d'entrée sur des octets non fiables par construction) et
  `cvefeed` (`decodeOSV`, `PackagesFromHostaudit` — la source réseau D40).
  La CI les découvre automatiquement (`go test -list '^Fuzz'`), rien à
  changer dans le workflow. Chacune vérifiée par une passe réelle (8 s,
  des centaines de milliers d'exécutions, aucun crash) en plus de la passe
  courte systématique de la CI. ✅ **Toolchain Go monté à `go1.26.11`**
  (`ghost/go.mod`) pour corriger `GO-2026-6859` (net/http) que `govulncheck`
  signalait ; `govulncheck ./...` repasse au vert (« No vulnerabilities
  found »), vet/test/race/staticcheck/gosec inchangés.
- ⬜ **Revue de sécurité globale finale** (skill `security-audit`).
- ✅ **Tous les moteurs exécutables via `ghostd serve`** : le registre du
  processus isolé couvre désormais les 10 moteurs (correctif historique :
  `fingerprint`, `investigate`, `detectcheck`, `remediate` manquaient → netmap
  cassé de bout en bout) ; test de garde hôte/enfant qui s'adapte à chaque
  nouveau moteur (`internal/modules/red/isolated_test.go`).

## F bis. Portabilité des plateformes
- ✅ **GHOST compile et tourne sous Windows** (`ghostd.exe`, `CGO_ENABLED=0`) :
  `host-audit`, `netmap`, `vuln`, `report`, console web, tout le socle. L'épine
  de gouvernance (point de décision, jeton, egress, journal) est identique.
  L'isolation réelle des moteurs (namespaces/seccomp) est **Linux seulement** ;
  sous Windows le moteur s'exécute **en processus**, en mode dégradé explicite
  (`-engine-isolation=degraded`, journalisé `isolation.degraded`) ou refusé en
  `required` (échec fermé). Pour l'isolation complète sur un poste Windows :
  **WSL2**. Reste : ⬜ collecteurs d'audit d'hôte natifs Windows/macOS ;
  ⬜ portage éventuel d'une vraie isolation Windows (job object / conteneur).

## G. Hors code — prérequis bloquants (porteur de projet)
- ⬜ **Audit cryptographique externe** indépendant.
- ⬜ **Clés FIDO2 / HSM** (le logiciel A2 est prêt à les recevoir).
- ⬜ **Validation juridique** du mandat-type, par pays.
- ⬜ **Qualification PASSI (ANSSI)** / exigences **SecNumCloud** pour l'hébergement.

---
Priorité immédiate : B (mesurer), puis A (R5, moteurs vivants) et C (connecteurs
blue) — ce qui rend GHOST réellement utilisable par une entreprise.

## H. Couche « connaissance du terrain »
- ✅ **Audit d'hôte local** (`internal/hostaudit`, `ghostd host-audit`, `AUDIT-HOTE.md`) :
  inventaire en lecture seule (système, interfaces, sockets et propriétaires,
  processus, paquets dpkg/apk/rpm, comptes) + observations de durcissement ;
  autorisation explicite, journalisé avant lecture. Reste : ⬜ collecteurs natifs
  macOS/Windows (aujourd'hui « non disponible »).
- ✅ **Cartographie réseau autonome** (`internal/netmap`, `ghostd netmap`,
  `CARTOGRAPHIE-RESEAU.md`) : plage → reco → identification → carte
  `ghost.netmap.v1` avec type d'équipement probable ; e2e réel.
  ✅ **Affichage de la carte dans la console web** (`ghostd web -netmap MAP.json`,
  route `/api/netmap` en lecture seule, loopback ; la carte est bornée, validée
  comme `ghost.netmap.v1` puis ré-encodée avant d'être servie ; section
  « Network map » affichée seulement si une carte est fournie). Reste : ⬜ UDP ;
  ⬜ découpage de très grandes plages — **bloqué par conception** : le point de
  décision exige que la cible corresponde *exactement* à un actif du mandat
  (`engine.go`, invariant D25) ; un sous-réseau découpé serait refusé « actif
  inconnu », et affaiblir ce contrôle est interdit. Une très grande plage doit
  être déclarée comme plusieurs actifs du mandat (chacun ≤ plafond), chacun
  cartographié ; c'est ce que fait `ghostd assess` avec son mandat en
  processus. ⬜ scénario de banc « réseau » à vérité terrain.
- ✅ **Corrélation CVE hors ligne** (`internal/vuln`, `ghostd vuln`,
  `CORRELATION-CVE.md`).
- ✅ **Mise à jour automatique des vulnérabilités** (`internal/cvefeed`,
  `ghostd cve update`, `MISE-A-JOUR-CVE.md`, décision D40) : composant séparé et
  autorisé au réseau qui récupère **OSV** (api.osv.dev), normalise vers
  `ghost.cvedata.v1`, valide et écrit — **le moteur reste hors ligne**. Piloté
  par paquets explicites ou par un audit d'hôte ; planifiable **deux fois par
  semaine** (minuteur systemd/cron fourni) ; échoue en laissant l'ancien jeu en
  place. Testé en direct (Django 166, Debian openssl 293 entrées).
  ✅ **Dérivation de la release OS exacte depuis l'audit d'hôte**
  (`PackagesFromHostaudit`) : la section `host` du rapport
  (`distribution`=`ID`, `version`=`VERSION_ID`) scope l'écosystème OSV à la
  release — `Debian:12`, `Alpine:v3.19`, `Rocky Linux:9`, `AlmaLinux:9` (table
  du schéma `ossf/osv-schema`) —, uniquement pour le gestionnaire natif de la
  distribution, avec repli fail-closed sur l'écosystème non versionné si la
  version manque/est malformée ou la distribution est inconnue ; Ubuntu n'est
  plus confondu avec Debian (gardé non versionné, suffixe `:LTS` non
  déductible) ; Red Hat reste non versionné (OSV le découpe par CPE). Voir
  `MISE-A-JOUR-CVE.md`. Reste : ⬜ **NVD** en direct (clé d'API = secret).
- ✅ Catalogue : `host-hardening-review` couvert ; entrées `host-inventory`,
  `network-device-mapping`, `cve-correlation`.
