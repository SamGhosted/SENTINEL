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

Journal append-only (`internal/persist`) : une ligne JSON par entrée `{n, p, d, h}` (numéro, empreinte précédente, données, empreinte), chaînage SHA-256 de la bibliothèque standard, amorcé par le nom du magasin. Chaque ajout est écrit en une fois puis `fsync` avant de répondre ; l'état en mémoire n'est modifié qu'après. Dossier 0700, fichier 0600, lien symbolique et fichier modifiable par d'autres refusés, un seul processus écrivain (verrou `flock`).

## Re-vérification au chargement

Chaque ligne est relue : syntaxe stricte, numéro, chaînage, empreinte. Puis chaque enregistrement est **rejoué par les mêmes règles** que lors de son acceptation, à l'instant enregistré (doublon, refus, révocation, anti-rejeu, budget de débit). Tout écart arrête le démarrage (fail closed), sans reprise silencieuse. Les expirations sont des instants absolus : une approbation ou une réservation expirée n'est pas ressuscitée ; l'empreinte d'une demande déjà servie reste refusée après expiration.

## Limites

- La suppression des dernières lignes d'un journal n'est pas détectée par le chaînage seul (un ancrage externe de l'empreinte de tête serait nécessaire). Une dernière ligne tronquée l'est (démarrage refusé, à réparer par l'opérateur).
- Les empreintes d'émission sont conservées indéfiniment : le fichier croît ; pas de compactage.
- Intégrité contre l'accident et l'édition manuelle, pas contre quelqu'un qui peut réécrire tout le fichier.
- Un coupe-circuit dont l'écriture échoue reste actif dans le processus mais n'est pas garanti après redémarrage (l'erreur le signale ; `kill.jsonl` de `ctl` le conserve en parallèle).
- Un seul processus par répertoire de données.
