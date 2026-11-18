# GHOST — Blue Team : essais, scénarios et mesures

*Rapport de novembre 2026, §10, et décision [D53](../DECISIONS.md). Ce document rassemble ce qui se vérifie et comment.*

## 1. Niveaux d'essai

| Niveau | Où | Ce qui est vérifié |
|---|---|---|
| unitaire et propriétés | chaque paquet de `ghost/internal/…` (`go test ./...`) | règles, bornes, refus, formats |
| fuzzing | `Fuzz*` (connecteurs, NetFlow, entrepôt, dossiers, renseignement, KEV/EPSS…) | aucune entrée ne fait planter ; toute sortie reste valide ou refusée |
| concurrence | `go test -race ./...` | absence de course de données |
| bout en bout de l'instance | `internal/ctl`, `cmd/ghostd` | le chemin réel : interface de contrôle, point de décision, registre |
| scénarios du rapport | `internal/ctl/scenarios_test.go` | les 12 scénarios du §10.1 (section 2) |
| banc d'épreuve red | `internal/bench` ([BANC-EPREUVE.md](BANC-EPREUVE.md)) | moteurs d'évaluation sur cibles de laboratoire |
| exercices purple | `ghostd blue exercise` ([BLUE-AMELIORATION.md](BLUE-AMELIORATION.md) §2) | techniques émulées détectées, manquées ou non couvertes |
| vulnérabilités | `govulncheck ./...` | dépendances et bibliothèque standard |

Commande de référence avant toute fusion :

```sh
cd ghost && gofmt -l . && go vet ./... && go test ./... && go test -race ./... && govulncheck ./...
```

## 2. Scénarios de validation minimaux (§10.1)

| N° | Scénario | Test | Ce qui est prouvé |
|---|---|---|---|
| 1 | compte de test, activité inhabituelle | `TestScenario01UnusualAccountActivity` | alerte « réussite après échecs », dossier d'investigation (contexte, entités), chronologie |
| 2 | ajout inattendu à un groupe privilégié | `TestScenario02PrivilegedGroupChange` | alerte T1098, qualification par l'assistant (faits, hypothèses, décisions humaines), analyse journalisée |
| 3 | chiffrement simulé en laboratoire | `TestScenario03SimulatedEncryption` | règle `file.mass-change.host` (T1486, critique) ; isolement planifié et soumis, **en attente des approbations** (rien appliqué sans elles) ; preuves figées sous empreinte |
| 4 | capteur de test arrêté | `TestScenario04StoppedSensor` | alerte `ghost.source.silent`, journalisée |
| 5 | panne du registre | `TestScenario05LedgerFailure` (+ `approval`, `respond`) | arrêt inscrit au journal local d'urgence, rapproché au démarrage, maintenu après redémarrage, reprise refusée avant rapprochement |
| 6 | perte réseau temporaire | `TestScenario06ResendWithoutDangerousDuplicates` | renvoi de la file de l'agent : les évènements déjà reçus sont refusés comme doublons |
| 7 | action hors périmètre | `TestScenario07OutOfScopeRefused` | réponse visant un actif hors mandat refusée par le point de décision ; évènement sur un hôte hors périmètre refusé, refus journalisé |
| 8 | mandat expiré | `TestScenario08ExpiredMandate` | lots refusés après la fin du mandat |
| 9 | altération d'une preuve | `TestScenario09AlteredEvidence` | la vérification du dossier signale la pièce modifiée |
| 10 | renseignement obsolète | `TestScenario10ObsoleteIntelligence` (+ `vulnprio`) | âge du catalogue affiché, confiance abaissée |
| 11 | données contradictoires pour l'assistant | `TestScenario11ContradictoryDataForTheAssistant` (+ `analyst`) | contradictions et texte de type consigne restitués, confiance non haute |
| 12 | restauration d'une sauvegarde de test | `TestScenario12BackupRestore` | copie du répertoire de données d'une instance arrêtée ; l'instance restaurée démarre (registre, entrepôt et journal d'urgence revérifiés), l'historique est là, le registre se vérifie |

Lancer seulement les scénarios : `go test ./internal/ctl -run Scenario -v`.

## 3. Mesures

| Mesure | Où elle est calculée | État |
|---|---|---|
| MTTD, MTTA, MTTC, MTTR | rapport périodique (`ghostd blue report`, [BLUE-AMELIORATION.md](BLUE-AMELIORATION.md) §4) : médiane, 95e centile, maximum | calculées |
| couverture | couverture ATT&CK des règles ; taux de détection des exercices | calculée |
| faux positifs | précision par règle à partir des verdicts | calculée |
| perte d'évènements | compteurs `dropped_full`, `rate_limited`, `refused_sender`, saturation de la détection | comptée, pas encore rapportée en taux |
| couverture des capteurs | sources silencieuses (alerte et tableau de bord) | signalée |
| réussite des réponses | statuts des réponses (`executed`, `failed`, `denied`…) | comptée |

Les cibles du rapport (par exemple un MTTD sous 30 s au 95e centile pour les évènements critiques) sont des **objectifs à valider** par des essais de charge sur un environnement de référence. Ces essais ne sont pas faits ici : il n'y a ni environnement de référence ni profil de charge validé.

## 4. Ce qui n'est pas testé ici

- Les agents de poste (Fluent Bit, OpenTelemetry Collector) et leur file disque.
- Les API réelles d'application des réponses chez un client : l'exécuteur simulé et un faux serveur HTTPS les remplacent.
- Les approbations fortes L4/L5 (clé matérielle FIDO2, D19).
- Les essais de charge, de longue durée et de panne matérielle réelle.
- La validation des sorties OCSF contre les fichiers de schéma officiels.
