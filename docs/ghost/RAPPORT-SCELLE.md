# Rapport signé (livrable scellé)

Objet : un rapport GHOST (`ghostd report`) qu'on peut faire voyager hors de
l'instance qui l'a produit — l'envoyer par e-mail, l'archiver, le remettre au
client — tout en permettant à quiconque de vérifier **cryptographiquement**
qu'il n'a pas été modifié et qu'il vient bien de cette instance. Aucune
cryptographie maison : uniquement `crypto/ed25519` et `crypto/sha256` de la
bibliothèque standard Go, et la même infrastructure de clé que le registre
d'audit (`internal/audit`) — en général **la même clé** que celle qui signe
déjà le registre de l'instance (`ghostd serve -key`, `ghostd assess`).

## Produire un rapport scellé

```sh
ghostd report -in findings.json -format sealed -key DATA/dev-signing.key -out rapport.scelle.json
```

- `-key FILE` est obligatoire pour `-format sealed`. En général, c'est **la
  clé déjà utilisée par l'instance** (`DATA/dev-signing.key` par défaut pour
  `serve`/`assess`) : le rapport scellé est alors rattaché au même ancrage de
  confiance que le registre, vérifiable avec la même clé publique
  (`DATA/ledger-pub.pem`).
- Si la clé n'existe pas encore, elle est créée (mêmes vérifications que
  partout ailleurs dans GHOST : fichier sous `.ghost-dev/` ou en `.key`/`.pem`,
  jamais suivi par Git, permissions 0600). La commande écrit alors en plus
  **la clé publique** à côté (`FILE.pub.pem`, non secrète, lisible) : c'est ce
  fichier qu'on distribue pour permettre la vérification.
- Le document produit (`ghost.report.sealed.v1`) contient le rapport exact
  (en base64, pour qu'aucun ré-encodage JSON ne puisse jamais en changer les
  octets après signature), l'horodatage de signature, l'identifiant de clé et
  la signature. Les trois sont liés ensemble dans la signature : changer l'un
  des trois invalide tout le document.

## Vérifier un rapport scellé

```sh
ghostd report-verify -in rapport.scelle.json -pub DATA/ledger-pub.pem -format markdown -out rapport.md
```

- `-pub FILE` est **obligatoire** et n'est **jamais** déduit du document
  lui-même : un rapport scellé peut prétendre n'importe quelle clé, la
  confiance ne vient que d'une clé publique obtenue **par un autre moyen**
  (le `ledger-pub.pem` de l'instance, remis en main propre ou publié à part).
  C'est exactement le modèle de confiance de `ghostd verify` pour le registre.
- En cas de succès : le rapport vérifié est écrit (Markdown ou JSON), et un
  message confirme la clé et la date de signature. En cas d'échec (signature
  invalide, document modifié, mauvaise clé) : rien n'est écrit, code de sortie
  non nul.

## Ce que ça garantit, et ce que ça ne garantit pas

- **Garanti** : le rapport reçu est, au bit près, celui que l'instance a
  signé à l'horodatage indiqué, avec la clé indiquée — ni modifié depuis, ni
  attribué à une autre instance.
- **Pas garanti** : que la clé elle-même est de confiance (c'est à
  l'opérateur de vérifier sa provenance, comme pour toute clé publique — hors
  de GHOST), ni que le contenu du rapport est exact (GHOST rapporte ce qu'il a
  observé sous mandat ; voir les limites déjà portées par le rapport
  lui-même, `Report.Limits`).

## Hors de portée pour l'instant

Rotation de clé publiée (plusieurs clés publiques valides dans le temps, déjà
supportée en lecture par `audit.ParsePublicKeysPEM` — un fichier PEM peut
contenir plusieurs clés), horodatage externe (RFC 3161) ou ancrage dans un
registre public : à ajouter si un client en a besoin, sans toucher au format
`ghost.report.sealed.v1` lui-même (compatible en ajout de champs).
