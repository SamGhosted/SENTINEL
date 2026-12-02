# GHOST — feuille de route du module red team (vers le niveau du marché)

## 🎯 Objectif final (à ne jamais perdre de vue)

GHOST doit être **deux équipes qu'une entreprise embauche réellement** sur son
infrastructure, 100 % fonctionnelles et dignes de la production :
- **Red team** : dès réception d'un **mandat**, GHOST agit **en autonomie** comme
  un hacker éthique qu'on paie — il cherche **toutes** les faiblesses, les
  **prouve** (preuve d'impact contrôlée, D23=B), et **rend un rapport**, sans
  jamais **faire tomber l'infrastructure**. Un CTF doit être du « menu fretin » :
  juste un moyen de vérifier qu'il sait trouver des vulnérabilités.
- **Blue team** : GHOST **surveille et défend** l'infrastructure **tout seul,
  sous la surveillance** de l'administrateur (il propose les niveaux, l'admin
  choisit — D18).
- **Multidomaine** : réseau, infrastructure, applicatif, cloud/virtualisation,
  identité ; méthodologie solide ; rapports de qualité. Niveau marché.
- Le tout **dans le cadre autorisé** (mandat, approbations, egress, journal avant
  action, *fail closed*) — ce cadre est ce qui **rend l'autonomie sûre** en
  production, pas une entrave.
- On ne **revendique** un niveau que **mesuré au banc d'épreuve**
  (`BANC-EPREUVE.md`). Objectif d'exploitation autonome = cap de recherche, par
  incréments mesurés (D24).

État : le socle de gouvernance (point de décision, jetons, egress, registre,
approbations, niveaux L1–L5, cadre §12, kill switch) et une première série de
moteurs (passive, cbom, discovery, active, investigate, remediate, detectcheck)
+ l'analyseur d'identités sont faits et au vert. Ce socle est solide ; la
**largeur et la profondeur offensives** restent à construire pour en faire un
vrai centre d'expertise d'audit et de test d'intrusion.

Chaque chantier reste dans le chemin gardé (mandat → point de décision → cadre
§12 → approbation → jeton → egress → isolation), *fail closed*, vocabulaire
neutre, et produit des preuves et des *findings* §13. Découpage habituel (D22) :
**[LOCAL]** conception/partie sûre en session de coordination, **[CLOUD]** le
reste en une session, **[REVUE]** une revue Opus avant fusion.

## Ordre proposé

Priorité aux gains de qualité **sans changer la posture** (R1, R2), en parallèle
de la décision de posture (R0) qui conditionne R4 et R6.

### R0 — Décision de posture : preuve d'impact contrôlée ✅ *(tranché)*
**Décidé : option B** (preuve d'impact contrôlée et réversible), voir **D23**
dans `docs/DECISIONS.md`. Les chantiers R4 (partie active) et R6 sont donc
débloqués, sous le contrat de sûreté de B (minimal, réversible, nettoyage
journalisé, interdits durs).

### R1 — Moteur de rapport (livrable client) — ✅ cœur fait
Paquet `internal/report` : synthèse exécutive (comptes par gravité, gravité
maximale), *findings* classés avec **score CVSS v3.1** (calculé depuis un
vecteur, sinon gravité qualitative), **recommandations de remédiation** par
règle, **couverture méthodologique** (depuis `internal/catalog`), section de
**re-test** (depuis `finding.Compare`), rendus en **JSON et Markdown**,
déterministes. Sans effet réseau. Reste en **incrément** : brancher via
`ghostd` (sourcer les *findings* réels d'une exécution et écrire le livrable) et
un export signé.

### R2 — Bibliothèque de techniques & méthodologie — ✅ cœur fait
Paquet `internal/catalog` : bibliothèque de techniques ancrée aux référentiels
(**MITRE ATT&CK**, **OWASP WSTG**, **PTES**) — identifiant, domaine, niveau
requis, trace attendue, références, et le moteur GHOST qui l'exécute (ou vide =
lacune) — plus une **carte de couverture** (`Coverage`) par domaine, niveau et
référentiel. Les entrées « couvertes » sont **recoupées avec les vraies
constantes des moteurs** par un test, donc le catalogue ne peut pas surévaluer
la couverture. Point de départ honnête : 11/28 couvert (cloud 0/3, identité
1/4, infrastructure 1/5, applicatif 4/10 ; par niveau L1 4/4 mais L3 2/11).
Reste en **incrément** : élargir le catalogue (plus de techniques par domaine)
**[CLOUD]**, et exposer la carte via `ghostd` + l'intégrer au rapport R1.

### R3 — Largeur réseau & services
Au-delà de HTTP/TCP : empreinte de **version/service** fiable, et prise en charge
d'autres protocoles en lecture seule d'abord (SSH, SMB, LDAP, SNMP, DNS, SMTP,
bases de données), UDP applicatif. Toujours via l'egress et le jeton.
**[CLOUD]** moteurs par famille, un par tranche ; **[REVUE]** non-intrusivité au
niveau déclaré.

### R4 — Sécurité applicative *(dépend de R0 pour la partie active)*
Tests authentifiés, familles d'injection (SQLi/XSS/SSRF/IDOR) **encadrées et
bénignes par défaut**, API/GraphQL, logique métier, crawl authentifié. Plusieurs
tranches. **[LOCAL]** conception + invariants de sûreté ; **[CLOUD]** moteurs ;
**[REVUE]** stricte.

### R5 — Identités & cloud
Finir l'**acquisition** du graphe d'identités (lecture AD / Entra ID / rôles
cloud via compte en lecture, moteur L2 qui alimente `idgraph`), puis évaluation
**IAM** cloud (AWS/Azure/GCP) et conteneurs/Kubernetes. **[CLOUD]** connecteurs
en lecture seule ; **[REVUE]** aucune écriture, périmètre respecté.

### R6 — Preuve d'impact contrôlée & chaînage *(dépend de R0)*
**Contrat de sûreté écrit** : `docs/ghost/PREUVE-IMPACT.md` (réversibilité,
empreinte minimale, marqueur témoin, nettoyage journalisé, interdits durs, *fail
closed*) — fondation obligatoire de tout moteur qui prouve l'impact. Reste :
les **moteurs** qui prouvent une faiblesse selon ce contrat, et la
**composition** des *findings* en chemins d'attaque vers les actifs critiques
(étend `idgraph`). **[CLOUD]** moteurs sous le contrat ; **[REVUE]** approfondie
et dédiée (chaque moteur de cette classe).

### R7 — Opérer en réseau segmenté
Modèle de **relais/pivot encadré** pour évaluer depuis l'intérieur d'un segment,
sans implant persistant ni effacement de traces. Conception et décision de
sûreté d'abord. **Conception écrite** : `docs/ghost/RELAIS-SEGMENT.md`
(besoin, invariants D25 appliqués au relais, interdits durs, trois options de
mécanisme, articulation avec l'isolation §9, décision proposée D56). **[LOCAL]**
conception ✅ ; décision porteur de projet avant toute implémentation (en
attente).

### R8 — Validation externe
Revue de la **méthodologie par un pentester humain** et **labo d'épreuve**
(environnements réalistes multi-domaines). Hors code ; à planifier avec l'audit
externe déjà prévu. **Spécifié** : `docs/ghost/BANC-EPREUVE.md`.

### R9 — Orchestration autonome encadrée (D24)
Un **orchestrateur** qui, pour un objectif déclaré au mandat, compose les moteurs
(reco → fingerprint → faiblesse → preuve d'impact → élévation → **capture du
flag**) en une chaîne, **dans le périmètre du mandat uniquement** (egress), *fail
closed* et réversible (contrat `PREUVE-IMPACT.md`). S'appuie sur le chaînage R6.
Construit **par étapes mesurées**, chaque étape jugée au **banc d'épreuve**
(`BANC-EPREUVE.md`). **[LOCAL]** conception + garde-fous ; **[CLOUD]** moteurs ;
**[REVUE]** dédiée. Dépend des moteurs offensifs R4-vivant / R5 / R6-vivant / R7.

## Direction D24 — viser le « solve » de type CTF

Décision D24 : GHOST vise l'**exploitation autonome encadrée**. Cela réordonne
les priorités autour de deux axes menés en parallèle :
1. **Capacité** : finir R4 (vivant), R5, R6 (moteurs de preuve d'impact), R7,
   puis R9 (orchestration). Chaque moteur offensif sous `PREUVE-IMPACT.md` + revue
   dédiée.
2. **Mesure** : mettre en place le **banc d'épreuve** tôt (`BANC-EPREUVE.md`) —
   des scénarios type CTF à solution connue — pour chiffrer la progression
   (réussite, rappel, précision, conformité au cadre) et éviter toute régression.
   On ne revendique aucun niveau tant que le banc ne le montre pas.

## Chantier applicatif L3 — intégration des référentiels tiers (R2 + R4)

*Ajouté le 30/11/2026, décision **D61**. **Porté par la session de coordination**
(cette session) : les tâches ci-dessous sont réservées ici pour éviter tout
chevauchement avec l'autre session. Source et transposition détaillées :
[INTEGRATION-OUTILS-TIERS.md](INTEGRATION-OUTILS-TIERS.md).*

Ce chantier **n'est pas un chantier neuf** : il alimente **R2** (élargir
`internal/catalog`) et réalise la partie active de **R4** (sécurité applicative).
La posture est déjà tranchée (**D23** option B, **D57** validation sans dommage
L3). Les 58 fiches `hunt-*` servent de **cahier de techniques** ; chacune est
réécrite en Go, pas branchée telle quelle (une fiche = de la prose, pas du code).

Découpage en paliers (chacun *fail closed*, vocabulaire neutre, niveau déclaré au
point de décision, preuves §13) :

- ✅ **Palier 0 — socle `webactive`.** Paquet `internal/engines/webactive`
  (contrat `Describe/Plan/Execute`, `Config`/`Factory`/`Catalog`/`Register`,
  invariants partagés de `Execute` : moteur, niveau ≥ L3, cible unique, jeton lié,
  egress présent). La politique Cedar est générique et déjà pilotée par le niveau
  déclaré : déclarer la technique en `MinLevel L3` suffit, `authorize.cedar`
  impose le reste du cadre L3 (mandat, fenêtre, §12, approbation).
- ✅ **Palier 1 — tranche verticale IDOR/BOLA.** Technique `bola-witness-check`
  (variante **sans identifiants** : un objet témoin déclaré par l'opérateur répond
  sans authentification, comparé à un identifiant frère inexistant ; jamais l'objet
  d'un tiers, D57). Sonde HTTP via l'egress (en-têtes seuls, corps jamais lu),
  rapport déterministe, adaptateur de constats (medium/confirmé ; info/théorique si
  non concluant), tests unitaires + e2e (exposé / non exposé / non concluant, et le
  corps de réponse ne fuit jamais). Moteur **branché dans le module red** (hôte et
  processus isolé). La variante authentifiée inter-comptes attend un mécanisme sûr
  de référence de secret (palier ultérieur).
- ✅ **Palier 2 — classes web.** Clos. Carte de couverture :
  [COUVERTURE-WEBACTIVE.md](COUVERTURE-WEBACTIVE.md). Constat : **ce n'est pas 40
  moteurs neufs.** La plupart des classes fréquentes sont **déjà couvertes** par
  `webcheck` (en-têtes, open-redirect, encodage de sortie/XSS réfléchi, divulgation
  d'erreur, SQLi temporelle, listing), `active` (exposition de ressource), `cbom`/
  `passive` (TLS), `fingerprint`/`discovery` (surface). `webactive` a ajouté les trois
  classes réellement neuves et bénignes en L3 : **idor/bola**, **cors** et
  **host-header**. Décision de clôture : on ne tord pas l'invariant « corps jamais lu »
  du moteur pour GraphQL/gRPC (reportés à une variante à corps borné) ; source-map et
  surface d'API sont déjà couverts. Hors palier : le **rappel hors-bande** (SSRF, XXE,
  OAuth/SAML, WebSocket — décision d'infra) et les classes **hors L3 sans dommage** (RCE,
  désérialisation, écritures, flux authentifiés — chantier **R6 / L5 préproduction**).
- ✅ **Palier 3 — technologies (9) + réseau (3).** Clos. Même constat qu'au palier 2 :
  la plupart des classes techno/réseau sont **déjà couvertes** par `fingerprint`/
  `discovery` (empreinte de services et bannières, dont springboot-actuator),
  `cbom`/`passive` (TLS-network) et `active` (ressources exposées). La seule classe
  réellement neuve, bénigne et en-têtes-seuls pour `webactive` était la **divulgation
  d'information NTLM sur HTTP** : technique `ntlm-info-check`. Un jeton NTLM Type-1
  **sans identifiant** est envoyé ; le serveur, s'il propose NTLM, répond un défi
  Type-2 qui, sous Windows, divulgue sans y être invité les noms internes (domaine et
  machine NetBIOS et DNS, forêt). Le moteur **ne lit que** ce que le serveur offre de
  lui-même (aucun Type-3, rien d'authentifié, corps jamais lu) ; décodage borné et
  vérifié à chaque offset. Règle `WEBACTIVE-NTLM-DISCLOSURE` (gravité *basse*,
  *confirmé* : fuite d'information de reconnaissance, pas un défaut de contrôle
  d'accès). Tests e2e (divulgation / endpoint non-NTLM). Le reste du palier 3 relève
  de moteurs existants ; aucune autre technique neuve n'est bénigne en L3.
- ✅ **Palier 4 — durcissement.** Clos : [DURCISSEMENT-WEBACTIVE.md](DURCISSEMENT-WEBACTIVE.md).
  Revue de sécurité du moteur (mode guidance du skill `security-audit`) sur la
  frontière serveur hostile → processus moteur : invariants tenus (corps jamais
  lu, rien du client vers l'extérieur, fail-closed, budget/rythme, sanitisation).
  Deux correctifs de robustesse sur entrée hostile (décodage NTLM portable en
  `uint64` contre une panique 32 bits ; plafond `io.LimitReader` 64 Kio sur la
  lecture d'en-têtes) + tests. Second passage « sceptique » = abstention en cas de
  doute déjà en place par technique ; la confirmation par répétition est portée
  par l'orchestrateur (déterminisme §13), décision à acter. Banc R8 : méthode et
  mesures posées (précision/rappel/FP-KLOC), corpus étendu à constituer — aucun
  chiffre inventé.

### Chantiers hors-L3 ouverts (D62) — conception d'abord

Les deux extensions qui sortaient du L3 bénin sont ouvertes en **conception**, à
revoir par le porteur de projet avant tout code (ouvrir un écouteur réseau exposé
ou manipuler des identifiants se valide avant) :

- 🟢 **Collecteur hors-bande par instance** — [COLLECTEUR-HORS-BANDE.md](COLLECTEUR-HORS-BANDE.md).
  Sous-décisions tranchées (une instance = un domaine, DNS + HTTP(S), signal
  binaire L3). **Socle codé et testé** : paquet d'instance `internal/oob` (mint de
  jeton de corrélation, registre borné fail-closed, récepteurs HTTP et DNS à
  parseurs bornés, corps jamais retenu), **réponse A optionnelle**, **scellement
  `internal/audit`**, et **technique consommatrice `interaction-check`** dans
  `webactive` avec **boucle prouvée de bout en bout** (mint → placement témoin →
  rappel cible → `Confirmed`). Reste le câblage cœur : mint côté point de
  décision, champ domaine dans `world.json`/mandat, corrélation branchée dans
  l'orchestrateur (ajout additif, en tranche revue pour éviter les conflits).
- 🟢 **Référence d'identifiant sûre** — [REFERENCE-IDENTIFIANT.md](REFERENCE-IDENTIFIANT.md).
  Sous-décisions tranchées (niveaux L3 et L4 ; courtier = `internal/vault`).
  **Courtier codé et testé** : `internal/credbroker` (poignée opaque → injecteur
  aveugle, portée par hôte/CIDR, `Bearer`/`Basic`, fail-closed, valeur jamais
  retournée). `internal/model` **non modifié** (poignée dans les `Params`
  signés). Reste : exposer la résolution via l'`Opener` (frontière de remise),
  provisionnement/retrait des comptes témoins, et la variante
  `bola-witness-check` authentifiée.

Chantiers connexes de D61, suivis à part : vérification défensive d'exposition des
secrets du client (L2, sur `internal/codeaudit`) ; boucle « cartographie d'abord,
action sur validation » bornée par le mandat (alimente **R9**).

**Estimation.** Paliers 0-1 : quelques tranches. Palier 2 : plusieurs semaines
étalées (chaque classe = logique + vecteurs neutralisés + tests réels + règle
Cedar ; une cible de test par classe). Le chiffrage fiable du palier 2 sera posé
**après** le palier 1, qui sert de mètre-étalon.

## Invariants communs (rappel)
- Tout passe par le point de décision ; tout est journalisé avant action.
- *Fail closed* ; pas d'effacement de traces ; pas d'extension de périmètre.
- Minimisation des données (§13) : ne capter que la preuve minimale.
- Pas d'actifs fragiles hors fenêtre de maintenance (§12.2).
- Aucune cryptographie maison ; aucun secret dans Git.
