# GHOST – Audit de sécurité du noyau v0

> Statut : **rapport d'audit**, octobre 2026. Branche `ghost/audit-noyau-v0`, base `main` au commit `6b73197`.
> Méthode : skill `security-audit` (`.claude/skills/security-audit`), mode complet, profil `standard`, périmètre `ghost/`.
> Références : [architecture du noyau](ARCHITECTURE.md) (les numéros de section cités ci-dessous sont les siens), [CONTRIBUTING](../../CONTRIBUTING.md).

---

## 1. Synthèse

Chaque composant du noyau (model, audit et ghost-verify, policy, ownership, mandate, approval, egress, orchestrator, app et ghostd) avait déjà fait l'objet d'une revue approfondie isolée. Cet audit cherchait les faiblesses **transversales**, aux interfaces entre composants.

**Résultat : 10 faiblesses confirmées, toutes reproduites par un test puis corrigées.** Neuf viennent de la recherche de faiblesses ; la dixième (AUD-10) et deux défauts résiduels de correctifs ont été relevés par la vérification indépendante (section 3bis).

| Gravité | Nombre | Identifiants |
|---|---|---|
| Critique | 0 | – |
| Élevée | 1 | AUD-01 |
| Moyenne | 4 | AUD-02, AUD-03, AUD-05, AUD-09 |
| Faible | 5 | AUD-04, AUD-06, AUD-07, AUD-08, AUD-10 |

Le point principal : **le coupe-circuit n'était pas cohérent à tous les niveaux**. Le point de décision et l'orchestrateur l'appliquaient, mais le contrôleur de sortie, seule barrière qui ne dépend pas du moteur, ne le voyait pas. Un moteur défaillant ou compromis gardait son accès réseau après l'arrêt demandé par le client (AUD-01). Trois autres constats touchent aussi le coupe-circuit : refus quand le registre est indisponible (AUD-02), levée silencieuse d'une suspension par publication d'un amendement (AUD-09), absence de chemin autorisé et journalisé pour le coupe-circuit global (AUD-08).

Ce qui tient de bout en bout, vérifié par des tests transversaux :

- **cohérence du digest** : la demande soumise par l'orchestrateur, la décision, l'approbation, le jeton et la consommation du jeton par le contrôleur de sortie portent le même digest canonique ; une approbation de A ne libère pas A' (vérifié par test et par fuzzing croisé PDP / service d'approbation) ;
- **journalisation avant exécution** : réception, décision, émission du jeton, début d'exécution, ouverture de session de sortie, chaque connexion, fermeture de session, fin d'exécution, dans cet ordre, sur le registre fichier réel, qui se vérifie ensuite avec `audit.Verify` ;
- **absence de fuite de secret** : aucune clé ni signature de jeton complète dans le registre (seule l'empreinte SHA-256 de la signature du jeton y figure), preuves réduites à leur empreinte, clé de développement hors Git ;
- **cadre autorisé** : aucune API d'effacement du registre, aucun chemin qui élargit le périmètre (un actif hors mandat reste un candidat).

**Outils, tous verts à la fin** : `go vet`, `go test -race ./...` (12 paquets, dont le nouveau `internal/crosscheck`), `staticcheck` (aucun signalement), `gosec` (0 problème, 41 fichiers), `govulncheck` (aucun défaut connu atteignable dans la base Go), fuzzing de 18 cibles (dont 2 nouvelles) pendant 15 s chacune, sans échec.

**Recommandation** : le noyau est **prêt comme base v0**, aux conditions de la section 6 (câblage réel des composants, vérificateur de signatures d'approbation, isolation réseau des moteurs) avant tout niveau au-delà de L2 sur des systèmes réels.

---

## 2. Méthode et périmètre

- **Périmètre** : tout `ghost/` : `internal/model`, `internal/audit` et `cmd/ghost-verify`, `internal/policy` (point de décision Cedar), `internal/ownership`, `internal/mandate`, `internal/approval` (approbation et coupe-circuit), `internal/egress`, `internal/orchestrator`, `internal/app` et `cmd/ghostd`.
- **Axes transversaux** : cohérence du digest de bout en bout (orchestrateur → point de décision → approbation → jeton → contrôleur de sortie), cohérence du coupe-circuit à tous les niveaux, journalisation complète avant exécution, absence de fuite de secret, fail closed partout, respect du cadre autorisé.
- **Phases** : (1) reconnaissance des composants et des frontières de confiance ; (2) recherche de faiblesses par unité de couverture (10 unités, voir l'annexe) ; (3) validation de chaque candidat par un test de reproduction contre les vrais composants ; (4) sortie structurée (`findings.json`, registre de couverture), validée par les deux validateurs du skill ; (5) vérification indépendante des constats et des correctifs par un agent neuf, en lecture seule ; (6) ce rapport.
- **Écart à la méthode, assumé** : la recherche de faiblesses a été menée par la session principale et non par des agents isolés. L'indépendance porte sur la phase 5. Le skill décrit un audit qui ne modifie pas le code ; ici la mission demandait aussi les corrections, faites dans le périmètre du noyau.
- **Exécution** : tout est local. Les seules connexions sortantes des tests visent `192.0.2.0/24` (TEST-NET-1, RFC 5737, où rien ne répond) ou la boucle locale ; aucun système tiers n'est touché.
- **Tests de reproduction** : `ghost/internal/crosscheck/` câble le registre fichier réel, le point de décision Cedar, le service d'approbation, l'orchestrateur et le contrôleur de sortie, comme un déploiement le ferait. Chaque test `AUD-xx` y échouait avant la correction et passe après.

---

## 3. Faiblesses trouvées et corrigées

### AUD-01 – Élevée – Le coupe-circuit n'atteignait pas le contrôleur de sortie

- **Constat** : les coupe-circuits (organisation, mandat via `Suspended`, instance) sont écrits par le service d'approbation dans les magasins que lisent le point de décision et l'orchestrateur. Le contrôleur de sortie ne connaissait que ses drapeaux en mémoire (`Halt`, `RevokeMandate`), qu'aucun composant n'appelait. L'orchestrateur annule bien le contexte du moteur, puis l'abandonne s'il ne rend pas la main ; mais un moteur qui ignore l'annulation continuait à se connecter à ses cibles, jusqu'à l'expiration du jeton (15 min au plus). Un jeton encore valide pouvait même ouvrir une nouvelle session après l'arrêt. La suspension déclenchée par la perte d'une preuve de propriété (§3.2) avait le même angle mort.
- **Conséquence** : la barrière indépendante du moteur (§2, §4.3) ne respectait pas le coupe-circuit, ni le critère « arrêt en moins d'une seconde » (§18), précisément dans le cas défavorable qu'elle doit couvrir (moteur compromis, §10).
- **Reproduction** : `TestKillSwitchReachesEgress` (organisation et mandat : connexion autorisée 1,2 s après l'arrêt), `TestKillSwitchBlocksNewEgressSession`.
- **Correction** : `egress.Config` reçoit les magasins `KillSwitch` et `Mandates` (obligatoires) ; le contrôleur applique les mêmes conditions que le point de décision (coupe-circuit global et d'organisation, mandat suspendu ou hors fenêtre, magasin illisible = refus) à l'ouverture, à chaque connexion et, pour les sessions ouvertes, par une surveillance périodique (`Poll`, 250 ms par défaut, 500 ms au plus) qui coupe les connexions. `Halt` et `RevokeMandate` restent disponibles pour une action locale immédiate.

### AUD-02 – Moyenne – Coupe-circuit refusé quand le registre est indisponible

- **Constat** : `approval.Service.engage` journalisait puis appliquait ; si l'écriture au registre échouait, le coupe-circuit n'était pas engagé. Le point de décision refuse alors les nouvelles demandes, mais les exécutions déjà lancées gardent leur moteur et leurs connexions ouvertes : le client ne pouvait plus les arrêter.
- **Reproduction** : `TestKillSwitchEngagesWithLedgerDown`.
- **Correction** : le coupe-circuit est toujours journalisé d'abord quand c'est possible ; si le registre refuse, il est appliqué quand même et `ErrKillNotJournaled` est renvoyé pour que l'absence d'entrée soit traitée. C'est la règle que le contrôleur de sortie appliquait déjà (couper d'abord, journaliser ensuite) : le coupe-circuit ne fait qu'arrêter des actions et il est prioritaire sur tout (§7). Le test `TestJournaledBeforeEffect` du service est mis à jour en conséquence ; les autres opérations (approbation, refus, révocation) restent sans effet si le registre est indisponible.

### AUD-03 – Moyenne – Le digest d'une demande pouvait faire planter le processus

- **Constat** : `model.ActionRequest.Digest` panique quand `CreatedAt` sort des années 0 à 9999 (`encoding/json` refuse de telles dates). L'orchestrateur l'appelle en premier sur toute demande, et le point de décision comme le service d'approbation l'appellent sur des entrées fournies par l'appelant. Un plan de moteur ou un client de l'API pouvait donc arrêter le processus, avec les entrées de fin de toutes les exécutions en cours.
- **Reproduction** : `TestUnencodableRequestDoesNotPanic` (orchestrateur, point de décision, service d'approbation).
- **Correction** : ajout de `model.ActionRequest.CheckedDigest() ([32]byte, error)` ; `Digest` est inchangé. Chaque composant qui reçoit une demande l'appelle d'abord : l'orchestrateur refuse et journalise (`request.stopped`), le point de décision refuse (`request_invalid`, digest nul), le service d'approbation renvoie `ErrInvalidRequest`.

### AUD-04 – Faible – Refus de sortie non journalisés pour une destination malformée

- **Constat** : `Session.refuse` plaçait tels quels dans l'événement l'adresse et le type de réseau fournis par le moteur. Un octet UTF-8 invalide ou une adresse de plus d'1 Mio faisait refuser l'enregistrement par le registre : la tentative refusée n'était plus que comptée (`refusals_dropped`).
- **Reproduction** : `TestEgressRefusalAlwaysJournaled` (1 refus journalisé sur 4).
- **Correction** : `clean()` borne (256 octets) et rend valides en UTF-8 les chaînes fournies par le moteur avant journalisation. La tentative restait refusée dans tous les cas.

### AUD-05 – Moyenne – La sortie survivait à la fin de l'exécution

- **Constat** : l'orchestrateur journalisait la fin de l'exécution (`execution.finish`, `failed`, `interrupted` ou `abandoned`), mais rien ne fermait le côté sortie : une session ouverte par le moteur restait utilisable, et le jeton pouvait encore en ouvrir une, jusqu'à son expiration. Le registre montrait alors la fin d'une action qui produisait encore du trafic.
- **Reproduction** : `TestEgressEndsWithExecution`.
- **Correction** : `egress.Controller.Retire(digest, until)` ferme les sessions d'une exécution et refuse son jeton jusqu'à l'expiration ; l'orchestrateur l'appelle (champ `Config.Egress`) dès le retour du moteur, **avant** de journaliser la fin, et de nouveau (sans effet) en sortie de `Submit` pour couvrir toutes les issues.

### AUD-06 – Faible – Révocation possible après le début de l'action

- **Constat** : le service d'approbation refuse une révocation une fois l'action commencée (§7), mais rien n'alimentait `ExecutionState` : une révocation après `execution.start` était acceptée et journalisée, ce qui donnait une trace contradictoire.
- **Reproduction** : `TestNoRevocationAfterStart`.
- **Correction** : l'orchestrateur enregistre le début (champ `Config.Started`, interface `StartRecorder`) **avant de demander le jeton** : le point de décision recompte alors les approbations à l'émission, et aucune révocation ne peut plus s'intercaler entre ce dernier comptage et l'exécution. Un échec de cet enregistrement arrête la demande. Si la demande ne s'exécute finalement pas, ses approbateurs peuvent toujours la refuser (`Refuse`). `approval.MemStore` implémente `RecordStart`.

### AUD-07 – Faible – Le point de décision n'exigeait pas le plan de retour arrière L5

- **Constat** : le plan de retour arrière est un prérequis de L5 (§4.1). Seul le service d'approbation le vérifiait ; le point de décision autorisait une demande L5 sans `rollback_plan` dès que des approbations liées à son digest étaient présentes dans le magasin.
- **Reproduction** : `TestL5NeedsRollbackPlanAtDecisionPoint`.
- **Correction** : fait Cedar `rollbackPlanSet` et règle `l5_rollback_missing` ; la constante `policy.ParamRollbackPlan` est partagée avec le service d'approbation. La version de politique change en conséquence.

### AUD-08 – Faible – Pas de chemin autorisé pour le coupe-circuit global

- **Constat** : le point de décision, l'orchestrateur (et désormais le contrôleur de sortie) respectent la clé `policy.GlobalKillSwitch`, mais aucune fonction ne l'engageait avec contrôle d'autorité et journalisation : seule une écriture directe dans le magasin le permettait.
- **Correction** : `approval.Service.EngageInstance`, portée `ScopeInstance` décidée par `KillAuthority`, journalisée comme les autres. Test : `TestInstanceKillSwitch`.

### AUD-09 – Moyenne – La publication d'un amendement levait la suspension

- **Constat** : `Suspended` est volontairement hors de la forme signée du mandat. `mandate.Registry.Publish` enregistrait la nouvelle version telle quelle : une version suivante signée avec `Suspended` à faux (préparée et signée avant l'arrêt, ou construite sans `Amend`) remettait en vigueur un mandat arrêté.
- **Reproduction** : `TestPublishNeverLiftsSuspension` (`internal/mandate`).
- **Correction** : `Publish` conserve la suspension de la dernière version. Lever une suspension reste une décision humaine distincte.

### AUD-10 – Faible – Refus de l'orchestrateur non journalisés pour des identifiants malformés

- **Constat** (relevé par le vérificateur indépendant) : l'orchestrateur plaçait tels quels dans ses événements l'identifiant de la demande, celui du mandat, le moteur et la technique. Avec de l'UTF-8 invalide ou un champ trop long, le registre refusait `request.received` puis toutes les entrées suivantes : la demande était bien arrêtée, mais sans trace. Même défaut qu'AUD-04, côté orchestrateur.
- **Reproduction** : `TestMalformedRequestFieldsJournaled` (échoue avec l'ancienne fonction de journalisation).
- **Correction** : l'orchestrateur borne et rend valides les champs de la demande qu'il journalise ; le digest de la demande l'identifie exactement.

---

## 3bis. Vérification indépendante (phase 5)

Un agent neuf, en lecture seule, a revérifié chaque constat contre le code de `main` et chaque correctif. Résultat : **les 9 constats initiaux sont confirmés**, gravités inchangées, `go test -race` vert, pas d'inversion d'ordre de verrous ni de fuite de goroutine dans le contrôleur de sortie, pas de course entre `Retire` et `Open`. Il a relevé :

| Point | Traitement |
|---|---|
| R1 : une révocation pouvait encore s'intercaler entre l'émission du jeton et l'enregistrement du début | **corrigé** : début enregistré avant l'émission (AUD-06) ; test `TestStartRecordedBeforeIssuance` |
| R2 : `Retire` s'exécutait après la journalisation de la fin | **corrigé** : appel explicite avant (AUD-05) ; tests `TestRetiredBeforeEndJournaled` et ordre du registre dans `TestLifecycleJournalAndDigest` |
| R3 : crochets `Egress` et `Started` facultatifs ; `ScopeInstance` passé aux `KillAuthority` existants | limite connue n° 1 et n° 13 |
| R4 : course possible entre `Publish` et une suspension concurrente avec un futur magasin persistant | limite connue n° 14 |
| Champs bruts dans `request.received` | **AUD-10**, corrigé |

---

## 4. Changements d'interface

`internal/model` n'est modifié que **par ajout** : nouvelle méthode `ActionRequest.CheckedDigest`. Aucun type ni champ existant ne change.

| Paquet | Changement | Effet pour les appelants |
|---|---|---|
| `model` | ajout de `ActionRequest.CheckedDigest` | aucun |
| `egress` | `Config.KillSwitch` et `Config.Mandates` **obligatoires**, `Config.Poll`, `DefaultPoll`, `MaxPoll`, `Controller.Retire` | **rupture** : `egress.New` refuse une configuration sans les deux magasins |
| `orchestrator` | `Config.Egress` (`EgressRetirer`) et `Config.Started` (`StartRecorder`), facultatifs ; `execution.start` porte `request_digest` ; identifiants journalisés assainis ; fermeture de la sortie avant l'entrée de fin | aucun pour l'existant ; à câbler en production |
| `policy` | constante `ParamRollbackPlan`, règle Cedar `l5_rollback_missing`, nouvelle version de politique | une demande L5 sans plan de retour arrière est refusée |
| `approval` | `EngageInstance`, `ScopeInstance`, `ErrKillNotJournaled`, `MemStore.RecordStart` ; `ParamRollback` vaut `policy.ParamRollbackPlan` | un `KillAuthority` doit traiter `ScopeInstance` ; un coupe-circuit peut renvoyer `ErrKillNotJournaled` alors qu'il est engagé |
| `mandate` | `Registry.Publish` conserve `Suspended` | aucun |

---

## 5. Limites de conception connues (non corrigées)

Ces points ne sont pas des défauts du code audité mais des hypothèses ou des étapes prévues ; ils conditionnent l'usage réel.

1. **Composants non câblés en production** : `internal/app` et `ghostd` n'assemblent que le point de décision et le registre. L'orchestrateur, le service d'approbation et le contrôleur de sortie existent comme bibliothèques ; `internal/crosscheck` montre le câblage attendu. Les crochets `Egress` et `Started` de l'orchestrateur sont facultatifs : un câblage qui les oublie perd AUD-05 et AUD-06.
2. **Signatures fortes des approbations** : aucun vérificateur FIDO2 n'existe encore (`AcceptUnsigned` en développement), et le point de décision compte les approbations du magasin sans revérifier leur signature. Le magasin d'approbations est donc de confiance.
3. **Mandats** : le point de décision fait confiance au `MandateStore` et ne revérifie pas les signatures du mandat ; c'est `mandate.Registry.Publish` qui valide. Le lien entre le registre de versions et le magasin lu par le point de décision reste à construire.
4. **Isolation des moteurs** : le contrôleur de sortie n'est une barrière que si les moteurs n'ont aucun autre accès réseau (conteneur sans réseau, nftables, §16). Les moteurs actuels sont des greffons en processus ; un moteur en processus peut tout faire.
5. **État en mémoire, une instance** : les approbations et l'émission de jetons sont désormais persistantes (`PERSISTANCE.md`) ; restent en mémoire : jetons consommés de l'orchestrateur et du contrôleur de sortie, exécutions retirées. Un redémarrage du contrôleur refuse les jetons antérieurs ; deux contrôleurs ne partagent pas cet état.
6. **Délai du coupe-circuit en sortie** : période de surveillance (≤ 500 ms) plus le temps de lecture des magasins ; avec des magasins distants, mesurer ce délai contre l'exigence d'une seconde.
7. **Réservation de débit** : la part de débit réservée par un jeton reste prise jusqu'à son expiration, même après la fin de l'exécution (disponibilité, pas sécurité).
8. **Preuves de propriété** : les invalidations et suspensions du planificateur ne vont au registre que par le rappel facultatif `Report`, et après l'effet (effet restrictif).
9. **Forme canonique à l'API** : `Params` nul ou vide, et un `CreatedAt` dans un autre fuseau, donnent des digests différents. C'est sans danger (une approbation ne correspond plus, donc refus), mais une future API devra fixer une forme canonique.
10. **Prérequis non modélisés** : la base légale documentée de L4 (§4.1) n'existe pas encore dans le modèle.
11. **Détails d'infrastructure dans le registre** : le texte des erreurs de magasin est journalisé (`error`) dans un registre lisible par le client ; un futur pilote de base de données ne doit pas y faire figurer d'identifiants de connexion.
12. **Révocation et état d'exécution** : si `ExecutionState` est illisible, la révocation est refusée (approbation maintenue) ; à revoir avec le magasin persistant.
13. **Portée `ScopeInstance`** : c'est une nouvelle valeur passée à `KillAuthority`. Une implémentation qui ignorerait la portée et répondrait oui permettrait à un responsable d'une organisation d'arrêter toutes les autres (effet d'arrêt seulement). Toute implémentation doit traiter explicitement les trois portées.
14. **Atomicité `Publish` / suspension** : avec un futur magasin persistant, la suspension d'un mandat doit passer par l'ajout d'une version ou par le même verrou que `Publish`, sinon la séquence « lire la dernière version puis ajouter » de `Publish` peut perdre une suspension concurrente. Aucun suspenseur de production n'existe encore.

---

## 6. Recommandations avant une éventuelle ouverture

Conditions pour utiliser le noyau au-delà de la démonstration :

1. **Câbler** dans `internal/app` l'orchestrateur, le service d'approbation et le contrôleur de sortie sur les mêmes magasins, avec `Egress` et `Started` renseignés (reprendre `internal/crosscheck`), et rendre ces deux crochets obligatoires une fois le câblage fait ; écrire le `KillAuthority` de production avec les trois portées.
2. **Vérificateur de signatures d'approbation** (FIDO2/passkey) avant tout L4/L5, et vérification par le point de décision, ou magasin d'approbations signé.
3. **Isolation réseau réelle des moteurs** (§16 : conteneurs sans réseau, règles générées depuis le jeton) avant tout L2 sur des systèmes réels : sans elle, AUD-01 et AUD-05 ne protègent que contre un moteur qui passe volontairement par le contrôleur.
4. **Relier le registre des mandats** au magasin lu par le point de décision, avec revérification des signatures.
5. **Mesurer le délai du coupe-circuit** de bout en bout avec les magasins persistants.
6. **Journaliser les événements du planificateur de preuves** de propriété dans le registre, de façon obligatoire.
7. **Évaluation de sécurité autorisée de GHOST lui-même** (§10) sur le binaire assemblé, une fois ce câblage fait, et nouvelle passe de cet audit sur l'assemblage.
8. **Intégration continue** : `go vet`, `go test -race`, `staticcheck`, `gosec`, `govulncheck` et un fuzzing court à chaque modification du noyau.

---

## Annexe A – Couverture

Dix unités (surface × frontière × sous-système × classe), toutes traitées dans cette passe ; aucune passe antérieure n'existait.

| Unité | Résultat |
|---|---|
| Contrôleur de sortie × coupe-circuit et fin d'exécution | AUD-01, AUD-04, AUD-05 |
| Service d'approbation × coupe-circuit, révocation | AUD-02, AUD-06, AUD-08 |
| Digest de la demande × tous les composants | AUD-03, AUD-10 |
| Point de décision × prérequis de niveau | AUD-07 |
| Registre des mandats × suspension | AUD-09 |
| Registre d'audit et ghost-verify × chaîne, signatures | rien de nouveau |
| Clé de développement × secrets | rien de nouveau |
| Jeton d'exécution × liaison et vérification | rien de nouveau |
| Approbation × liaison au digest | rien de nouveau (test transversal ajouté) |
| Preuves de propriété × suspension des mandats | rien de nouveau ; limite 8 |

Les sorties structurées de la méthode (`findings.json`, `coverage-ledger.json`, `run-metadata.json`, toutes deux validées par les validateurs du skill) et la sortie des tests de reproduction avant correction (`repro-before-fix.txt` ; la dernière section correspond à AUD-10) sont dans [`audit-noyau-v0/`](audit-noyau-v0/).

Une passe ne suffit jamais à épuiser une cible : les limites ci-dessus et le câblage à venir justifient une nouvelle passe.

## Annexe B – Outils

| Outil | Résultat final |
|---|---|
| `go vet ./...` | aucun signalement |
| `go test -race ./...` | 12 paquets, tous verts |
| `staticcheck ./...` | aucun signalement |
| `gosec ./...` | 0 problème (41 fichiers, 14 `#nosec` justifiés, déjà présents) |
| `govulncheck ./...` | aucun défaut connu atteignable (base Go) |
| Fuzzing (15 s par cible, sur le code final) | 18 cibles, aucun échec (`audit-noyau-v0/fuzz-final.txt`). Une première passe, lancée pendant que les sources étaient encore modifiées, avait signalé un échec de `FuzzRequestDigestAgreement` sans entrée fautive enregistrée ; il ne s'est pas reproduit en 20 s puis 60 s, ni dans la passe finale ; nouvelles : `FuzzRequestDigestAgreement` (accord PDP / approbation sur le digest), `FuzzClean` (assainissement de la sortie) |

## Annexe C – Suite : assemblage de production (`ghost/integration-ghostd`)

Conditions de sortie de la section 6 levées par l'assemblage de `internal/app` et `cmd/ghostd` :

| Condition | État |
|---|---|
| 1. Câblage sur les mêmes magasins, `Egress` et `Started` obligatoires, `KillAuthority` à trois portées | **levée** : `app.New` construit tous les composants sur le même `MandateBook`, le même magasin d'approbations (approbations, coupe-circuits, état d'exécution) et le même registre ; `orchestrator.Config.RequireGuards` fait échouer `New` sans les deux crochets ; `killAuthority` traite organisation, mandat et instance (les autres portées sont refusées) |
| 4. Registre des mandats relié au magasin lu par le point de décision | **levée** : `MandateBook` est à la fois le registre signé (écriture) et le `MandateStore` lu par le point de décision, l'orchestrateur, le contrôleur de sortie et le service d'approbation ; la suspension y est tenue sous le même verrou que `Publish` (limite 14) |

Restent ouvertes : conditions 2 (vérificateur de signatures d'approbation), 3 (isolation réseau des moteurs), 5 à 8 de la section 6. Les tests de bout en bout sont dans `internal/app/integration_test.go`.

### C.1 – Revue Opus de l'assemblage (règle D16)

Recherche de faiblesses aux interfaces de l'assemblage. Chaque faiblesse est reproduite par un test de `internal/app/assembly_review_test.go`, qui échouait avant la correction.

| Id | Gravité | Constat | Correction |
|---|---|---|---|
| ASM-01 | Moyenne | `MandateBook.Publish` gardait le verrou du registre pendant la consultation de l'annuaire des clés de signataires. Un annuaire lent ou bloqué retardait tous les lecteurs (point de décision, orchestrateur, surveillance du contrôleur de sortie) et le coupe-circuit lui-même (`killAuthority` liste le registre, la portée mandat le lit) : coupe-circuit d'organisation bloqué plus d'une seconde (`TestSlowKeyDirectoryDoesNotDelayKillSwitch`). | Les clés sont lues **hors du verrou** (instantané), le verrou ne couvre plus que du travail en mémoire. |
| ASM-02 | Moyenne | Les signatures d'un mandat n'étaient vérifiées qu'à la publication : la révocation ultérieure de la clé du signataire laissait le mandat en vigueur, y compris pour une exécution en cours et sa sortie (`TestRevokedSignatoryKeyStopsMandate`). | Chaque lecture du `MandateBook` revérifie les signatures contre l'annuaire actuel, avec un délai borné (200 ms) ; signature invalide, clé révoquée ou annuaire muet = refus (`mandate.ErrNoValidSignature` ou erreur de délai). Le point de décision, l'orchestrateur, le contrôleur de sortie et le service d'approbation en bénéficient tous (limite 3 levée pour l'assemblage). |
| ASM-03 | Moyenne | Sans `Verifier`, l'assemblage prenait `approval.AcceptUnsigned` à tous les niveaux : des approbations L4 et L5 non signées étaient acceptées, alors que §7 exige une signature forte (`TestUnsignedApprovalsStopAtL3`). | Vérificateur de développement `unsignedUpToL3` : non signé accepté jusqu'à L3, refus pour L4 et L5 tant qu'aucun vérificateur FIDO2 n'existe (fail closed). |
| ASM-04 | Faible | `App.Stores` (un `policy.MemStore`) possède son propre coupe-circuit (`SetKillSwitch`), que l'assemblage ne lisait pas : un coupe-circuit posé là était ignoré sans erreur, seconde vérité divergente qui laissait passer (`TestStoresKillSwitchIsHonoured`). | `anyKillSwitch` : le point de décision, l'orchestrateur, le contrôleur de sortie et le service d'approbation lisent les deux magasins ; engagé si l'un l'est, erreur = refus. L'engagement journalisé reste celui du service d'approbation. |

Vérifié sans constat : magasins réellement partagés (un seul `MandateBook`, un seul `approval.MemStore` pour approbations, coupe-circuits et état d'exécution, un seul registre) ; `RequireGuards` rend `Egress` et `Started` obligatoires ; coupe-circuit des trois portées effectif de bout en bout sur un moteur qui ignore l'annulation ; ordre de journalisation avant exécution ; aucune clé ni secret suivi par Git (`.gitignore` couvre `*.key`, `*.pem`, `.ghost-dev/`).

Outils : `go vet`, `go test -race ./...` (12 paquets), `staticcheck`, `gosec`, `govulncheck` : verts. Fuzzing, 18 cibles × 10 s : vertes ; `FuzzApproveIdentity` (paquet non modifié) a signalé une fois un échec sans entrée fautive enregistrée, non reproduit sur 5 passes ultérieures (115 s au total), même symptôme que celui décrit à l'annexe B.

Limites restantes :

- condition 2 (vérificateur FIDO2) et condition 3 (isolation réseau des moteurs, qui restent des greffons en processus) : ouvertes ;
- le point de décision compte les approbations du magasin sans revérifier leur signature : le magasin d'approbations reste de confiance ;
- pendant une panne de l'annuaire des clés, les mandats sont refusés partout (donc arrêtés) et le coupe-circuit de **mandat** ne peut pas être engagé ; celui de l'organisation et celui de l'instance restent disponibles ;
- un annuaire qui ignore le délai laisse une goroutine en attente par lecture ; un annuaire distant doit respecter son contexte ;
- `App.Mandates.Suspend` et `App.Stores.SetKillSwitch` agissent sans journalisation (effet restrictif seulement) ; le seul chemin journalisé est le service d'approbation ;
- `Publish` reçoit l'heure de l'appelant pour le contrôle d'expiration (sans effet sur la sécurité : le point de décision contrôle la fenêtre à chaque décision).
