# Magasins persistants (approbations, émission de jetons)

Condition de l'audit du noyau v0 (`AUDIT-NOYAU-V0.md`, limite n° 5) : l'état des approbations et de l'émission de jetons survit à un redémarrage.

## Ce qui est persistant

| Donnée | Fichier (sous `<data>/state/`) | Implémentation |
|---|---|---|
| approbations, révocations, refus, coupe-circuit d'organisation, démarrages d'exécution | `approvals.jsonl` | `approval.FileStore` |
| émission de jetons : réservation de débit, anti-rejeu par empreinte de demande | `issuance.jsonl` | `policy.FileIssuanceStore` |
| mandats, coupe-circuit | inchangés (`ctl` : `mandates/`, `kill.jsonl`) | `ctl` |

Les implémentations en mémoire (`MemStore`) restent pour les tests. `app.Config.StateDir` choisit la version persistante ; le démon (`ctl.NewServer`) la renseigne. Le mode démo de `ghostd` reste en mémoire : il rejoue les mêmes demandes à chaque exécution.

## Format

Journal append-only (`internal/persist`) : une ligne JSON par entrée `{n, p, d, h}` (numéro, empreinte précédente, données, empreinte), chaînage SHA-256 de la bibliothèque standard, amorcé par le nom du magasin. Les données sont enregistrées et hachées sous leur forme canonique (compacte), celle-là même qui est relue. Chaque ajout est écrit en une fois puis `fsync` avant de répondre ; l'état en mémoire n'est modifié qu'après. Un échec d'écriture ou de `fsync` rend le journal inutilisable pour la suite du processus et le fichier est ramené à sa dernière entrée confirmée : une entrée annoncée comme non enregistrée ne réapparaît pas au redémarrage. Dossier 0700, fichier 0600, lien symbolique et fichier modifiable par d'autres refusés, un seul processus écrivain (verrou `flock`).

## Re-vérification au chargement

Chaque ligne est relue : syntaxe stricte, numéro, chaînage, empreinte. Puis chaque enregistrement est **rejoué par les mêmes règles** que lors de son acceptation, à l'instant enregistré (doublon, refus, révocation, anti-rejeu, budget de débit). Tout écart arrête le démarrage (fail closed), sans reprise silencieuse. Les expirations sont des instants absolus (heure murale UTC, sans lecture monotone, en mémoire comme sur disque, pour que la vérification en service et le rejeu comparent les mêmes instants) : une approbation ou une réservation expirée n'est pas ressuscitée ; l'empreinte d'une demande déjà servie reste refusée après expiration. Une révocation postérieure au démarrage de l'exécution est refusée par le magasin lui-même (atomiquement avec l'enregistrement du démarrage) et, au rejeu, arrête le démarrage. Les réservations expirées sont retirées de la mémoire au moment de chaque réservation acceptée, aux mêmes instants lors du rejeu.

## Limites

- La suppression des dernières lignes d'un journal n'est pas détectée par le chaînage seul (un ancrage externe de l'empreinte de tête serait nécessaire). Une dernière ligne tronquée l'est (démarrage refusé, à réparer par l'opérateur).
- Les empreintes d'émission sont conservées indéfiniment : le fichier croît ; pas de compactage.
- Intégrité contre l'accident et l'édition manuelle, pas contre quelqu'un qui peut réécrire tout le fichier.
- Un coupe-circuit dont l'écriture échoue reste actif dans le processus mais n'est pas garanti après redémarrage (l'erreur le signale ; `kill.jsonl` de `ctl` le conserve en parallèle).
- Un seul processus par répertoire de données.
- Le démarrage d'exécution et le coupe-circuit sont horodatés par l'horloge système, non par l'horloge injectée (information seulement, sans effet sur les règles).
- Le rejeu applique les règles du magasin (doublon, refus, révocation, anti-rejeu, budget), pas celles du service d'approbation (signature, rôle de l'approbateur) : le magasin reste de confiance (`AUDIT-NOYAU-V0.md`, limite n° 2).

## Revue Opus (D16) : faiblesses corrigées

| Réf. | Gravité | Faiblesse | Correction |
|---|---|---|---|
| PERS-R1 | moyenne | `Append` hachait les données telles que reçues, mais `encoding/json` les réécrit (compactage, échappement HTML) en les insérant dans la ligne : un contenu JSON non canonique (espaces, `<`, `&`) donnait un journal refusé au démarrage suivant (déni de service du démon). Les magasins actuels n'envoient que du JSON canonique, d'où l'absence d'effet visible. | Forme canonique calculée avant le hachage, auto-vérification de la ligne avant écriture. |
| PERS-R2 | moyenne | Après une écriture réussie mais un `fsync` en échec, l'appelant apprenait « non enregistré » alors que la ligne pouvait atteindre le disque : après redémarrage, l'approbation ou la réservation réapparaissait (état divergent). | Le fichier est ramené à la dernière entrée confirmée, puis le journal reste inutilisable ; si la troncature échoue aussi, l'erreur le dit. |
| PERS-R5 | moyenne | La révocation après le démarrage de l'exécution n'était refusée que par le service, qui ne partage pas son verrou avec l'enregistrement du démarrage (orchestrateur) : une révocation concurrente pouvait passer ; le rejeu acceptait aussi un journal « démarrage puis révocation ». | Refus `ErrStarted` dans `MemStore` et `FileStore`, sous leur verrou ; le rejeu le refuse donc aussi. |
| PERS-R7 | faible | Vérification en service sur des instants porteurs d'une lecture monotone, rejeu sur l'heure murale : après un saut d'horloge, un enregistrement accepté pouvait être refusé au démarrage suivant. | Instants ramenés en UTC (sans lecture monotone) avant la vérification. |
| PERS-R6 | faible | Les réservations expirées restaient en mémoire : la vérification du budget parcourait tout l'historique. | Élagage déterministe à chaque réservation acceptée. |
| PERS-R4 | faible | Contrôle des droits sur le chemin (`Lstat`) puis ouverture : fenêtre entre les deux. | Contrôle refait sur le descripteur ouvert ; un fichier qui grandit pendant la lecture est refusé. |

Couverture ajoutée : répertoire modifiable par d'autres, lignes vides, journal vide, journal d'un autre magasin pour chacun des deux magasins, démon (`ctl`) qui enregistre bien démarrage et émission dans `state/` en 0700/0600 et refuse de démarrer sur un journal modifié (PERS-R3, PERS-R8).

Tests : `internal/persist/review_test.go`, `internal/approval/filestore_review_test.go`, `internal/policy/filestore_review_test.go`, `internal/ctl/persist_review_test.go` ; fuzzing : `FuzzOpen`, `FuzzAppend` (`internal/persist`), `FuzzFileStoreReplay` (`internal/approval`), `FuzzIssuanceReplay` (`internal/policy`).
