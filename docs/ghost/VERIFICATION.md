# Vérifier un registre d'audit GHOST (`ghost-verify`)

Outil de vérification autonome prévu par l'[architecture §6.3](ARCHITECTURE.md#63-visibilité-client). Il ne fait confiance qu'aux clés publiques que vous lui donnez : ni à GHOST, ni au contenu du répertoire exporté.

## Installation

```sh
cd ghost && go build -o ghost-verify ./cmd/ghost-verify
```

## Ce dont vous avez besoin

- **La ou les clés publiques** de signature (fichier PEM, une ou plusieurs clés en cas de rotation), obtenues par un canal indépendant de l'export.
- **L'export du registre** : le répertoire contenant les `segment-*.jsonl` et `checkpoints.jsonl`.
- **Vos ancrages** : les checkpoints que GHOST vous a transmis au fil de l'eau et que vous avez conservés vous-même, un objet JSON par ligne. Sans eux, un historique tronqué en même temps que ses checkpoints est indétectable.

## Utilisation

| Commande | Effet |
|---|---|
| `ghost-verify -key pub.pem -anchor ancres.jsonl REGISTRE` | Vérifie tout le registre et sa conformité à vos ancrages. |
| `ghost-verify -key pub.pem -anchor ancres.jsonl -dump -mandate M-42 REGISTRE` | Vérifie, puis écrit les entrées du mandat M-42 (JSON Lines) sur la sortie standard. |
| `ghost-verify -key pub.pem -prove 1234 REGISTRE > preuve.json` | Vérifie, puis produit la preuve d'inclusion de l'entrée 1234. |
| `ghost-verify -key pub.pem -proof preuve.json` | Vérifie une preuve d'inclusion seule, sans le registre, et affiche l'événement prouvé. |

Avec `-dump` et `-prove`, le verdict et les avertissements vont sur la sortie d'erreur. Rien n'est écrit sur la sortie standard si le registre n'est pas entièrement valide.

## Codes de sortie

| Code | Sens |
|---|---|
| 0 | Valide. Lire tout de même les avertissements. |
| 1 | **Invalide** : falsification, mauvaise clé, ancrage absent du registre, preuve malformée. |
| 2 | Usage incorrect ou erreur d'entrée-sortie : rien n'a pu être conclu. |

## Ce que « valide » garantit et ne garantit pas

- Garanti : aucune entrée couverte par un checkpoint signé n'a été modifiée, supprimée, insérée ou réordonnée. Chacun de vos ancrages figure tel quel dans le registre.
- Non garanti : les entrées postérieures au dernier checkpoint (signalées par un avertissement) ne sont couvertes par aucune signature. Leur suppression n'est détectable qu'au checkpoint suivant, une fois ancré.
- Un registre vide est « valide » : seul un ancrage permet de savoir qu'il ne devrait pas l'être.

## Parcours de bout en bout en développement (`ghostd`)

`go run ./cmd/ghostd` assemble le point de décision (`policy.Engine`) sur le `FileLedger` réel, soumet cinq demandes de démonstration (2 autorisées, 3 refusées), signe un point de contrôle final puis vérifie le registre.

- Répertoire de données : `-data` ou `$GHOST_DATA_DIR` (défaut `.ghost-dev/`, ignoré par Git).
- Clé de signature de développement (Ed25519, logicielle, en attendant SoftHSM, cf. D11) : `-key` ou `$GHOST_SIGNING_KEY_FILE` (un **chemin**, jamais la clé elle-même), défaut `.ghost-dev/dev-signing.key`, créée au premier lancement en mode 0600. `-ephemeral-key` : clé en mémoire, rien d'écrit (un registre déjà signé par une autre clé est alors refusé).
- Contrôles sur la clé, tous bloquants :
  - fichier ordinaire, lisible par son seul propriétaire (0600), dans un répertoire non modifiable par d'autres ;
  - dans un dépôt Git, le chemin doit être exclu par `.gitignore` (sous `.ghost-dev/`, ou extension `.key` / `.pem`) ; sinon refus, à la création comme au chargement (D12) ;
  - une valeur qui ressemble à une clé (bloc PEM, corps base64) donnée comme chemin est refusée sans être recopiée dans le message d'erreur ; l'ancienne variable `GHOST_SIGNING_KEY` est refusée pour la même raison.
- Clé publique exportée dans `DATA/ledger-pub.pem`, écrite seulement après que le registre a accepté la clé : un lancement avec une mauvaise clé n'efface pas la clé qui vérifie l'historique. En réel, la clé publique se transmet au client par un canal indépendant.
- `-anchors FICHIER` ajoute le point de contrôle final à un fichier d'ancrages (format de `ghost-verify -anchor`), à conserver hors de GHOST.
- Vérification indépendante : `ghost-verify -key DATA/ledger-pub.pem -anchor FICHIER DATA/ledger`.
- Les magasins (mandats, actifs) sont ceux, en mémoire, de la démonstration ; ils ne remplacent pas la persistance prévue.
