# Versions signées de GHOST

Audit du 22 novembre 2026. Chaque version publiée est **signée** et accompagnée de sa **nomenclature logicielle** (SBOM). Un client vérifie l'une et l'autre avant d'installer.

## Ce que contient une version (`ghost-vX.Y.Z`)

| Fichier | Rôle |
|---|---|
| `ghostd-…-linux-amd64`, `-arm64` ; `ghost-verify-…` ; `ghost-enforce-…` | binaires statiques (`CGO_ENABLED=0`, `-trimpath`) |
| `ghost-….cdx.json` | SBOM CycloneDX 1.6 des modules Go (`cyclonedx-gomod`, version épinglée) |
| `ghost-provenance.json` | **provenance** de la construction (format in-toto, prédicat SLSA v1) : pour chaque fichier, son empreinte, le commit source, le flux de construction, la version de Go et les options de compilation |
| `SHA256SUMS` | empreintes de tous les fichiers, provenance comprise |
| `SHA256SUMS.sig` | signature Ed25519 de `SHA256SUMS`, avec une séparation de domaine propre aux versions |

Le flux `.github/workflows/ghost-release.yml` se déclenche sur une étiquette `ghost-v*`. Il :
1. relance les vérifications (`go mod verify`, `vet`, `test`) ;
2. construit les binaires ;
3. **vérifie la reproductibilité** : il reconstruit chaque binaire depuis une copie propre du même commit, avec un cache vide, et exige des fichiers identiques au bit près ; il refuse aussi un arbre de travail modifié ;
4. produit la SBOM, puis la **provenance** (`ghostd release provenance`) ;
5. signe la liste des empreintes, qui couvre la provenance, puis **vérifie sa propre signature** avec la clé publique du dépôt ;
6. publie.

**Sans les secrets de signature, le flux échoue : aucune version non signée n'est publiée.**

## Vérifier avant d'installer

```sh
ghostd release verify -sums SHA256SUMS -trust release-trust.json
```

La commande vérifie, dans l'ordre :
1. que la clé de signature est **de confiance** (`ghost/deploy/release-trust.json`, jamais une clé fournie par la version elle-même) et **non révoquée** ;
2. la signature de la liste des empreintes ;
3. l'empreinte de chaque fichier ;
4. que ni la version ni aucun de ses fichiers n'est **révoqué** ;
5. que la **provenance** est présente et décrit exactement les fichiers publiés, avec le commit source.

Une seule différence fait échouer la vérification, avec le motif (`TestReleaseSignVerify`, `TestReleaseRevocation`, `TestReleaseProvenance`). En cas de succès, elle affiche : `release verified: signature by …, N file(s) intact, built from commit …, not revoked`.

## Mettre à jour depuis la console

**Administration › Mise à jour de GHOST** (administrateur) :

1. « Rechercher une nouvelle version » interroge la liste des versions publiées (`ghost-vX.Y.Z`, hors brouillons et préversions) et indique si elle est signée et si le paquet du serveur est publié.
2. « Installer la version X.Y.Z » enregistre une demande (journalisée) dans `/var/lib/ghost-console/INSTANCE/mise-a-jour/demande.json`. La console ne télécharge ni n'installe rien elle-même.
3. Le service `ghost-mise-a-jour@INSTANCE` (root, déclenché par `ghost-mise-a-jour@INSTANCE.path`) :
   - refuse une version qui n'est pas plus récente que celle installée ;
   - télécharge `SHA256SUMS`, sa signature, la provenance et le `.deb` de l'architecture ;
   - les vérifie avec le `ghostd` et les clés de confiance **déjà installés** (`/opt/ghost/deploy/release-trust.json`), jamais avec ce qui vient d'être téléchargé : signature, révocation, empreintes, provenance. Au moindre doute, rien n'est installé ;
   - installe le paquet, puis relance `install.sh` avec les réglages de la dernière installation (`/etc/ghost/INSTANCE/install.args`, sans secret). L'installeur vérifie l'empreinte de l'instance avant de remplacer quoi que ce soit.
4. L'état (« en cours », « réussi », « échec » et la raison) s'affiche dans la console ; le détail est dans `journalctl -u ghost-mise-a-jour@INSTANCE`. La console redémarre pendant l'installation : se reconnecter.

Conditions : GHOST installé depuis le paquet (`/opt/ghost/VERSION`), accès à `github.com` depuis le serveur, et une version publiée signée par une clé listée dans `release-trust.json` (tant qu'aucune clé n'y figure, toute installation est refusée).

## Révoquer une version ou une clé compromise

Le fichier de confiance porte aussi ce qui est révoqué. Il est distribué **avec GHOST, jamais avec une version** : une version ne peut ni désigner sa propre clé, ni lever sa propre révocation.

```json
{
  "keys": [{"key_id": "release-2026", "public_key": "…"}],
  "revoked": {
    "keys": ["release-2025"],
    "releases": [{"sums_sha256": "<sha256 de SHA256SUMS>", "version": "v0.1.0", "reason": "machine de construction compromise, installer v0.1.1"}],
    "files": [{"sha256": "<sha256 du binaire>", "name": "ghostd-v0.1.0-linux-amd64", "reason": "régression du point de décision"}]
  }
}
```

Chaque révocation de version ou de fichier exige un **motif**, affiché à l'opérateur qui tente l'installation. Procédure :
1. publier une version corrigée (nouvelle clé si la clé est en cause : `ghostd intel keygen` hors ligne, puis secret GitHub) ;
2. ajouter la révocation dans `ghost/deploy/release-trust.json`, la commiter, et la diffuser aux clients avec la version corrigée ;
3. prévenir les clients, en indiquant la version à installer (`SECURITY.md`).

Une clé révoquée n'est plus de confiance, même si elle figure encore dans `keys`.

## À faire par le propriétaire du dépôt (une fois)

1. Sur une machine hors ligne : `ghostd intel keygen -out release.key -pub release-trust.json -key-id release-2026`.
2. Mettre le contenu de `release.key` dans le secret GitHub `GHOST_RELEASE_KEY` et `release-2026` dans `GHOST_RELEASE_KEY_ID`. Sauvegarder la clé hors ligne.
3. Remplacer `ghost/deploy/release-trust.json` par le fichier produit (clé **publique**), le commiter.
4. Rétablir la CI GitHub (facturation), puis publier : `git tag ghost-v0.1.0 && git push origin ghost-v0.1.0`.

## Limites

- Le flux n'a pas été exécuté sur GitHub : la CI du dépôt est bloquée et la session ne peut pas pousser d'étiquette. Toutes ses étapes ont été rejouées localement le 2 décembre 2026 (construction, reproductibilité de 6 binaires, provenance, signature, vérification, révocation) ; la SBOM réelle n'a pas été produite localement (outil installé par le flux).
- La reproductibilité est vérifiée **sur une même machine**, depuis deux copies propres et deux caches. Entre deux machines différentes, elle dépend de la même version de Go (épinglée par `ghost-setup-go`) ; ce n'est pas encore vérifié par une seconde machine indépendante.
- La provenance est de **niveau SLSA 1** : elle décrit ce que la construction déclare, signée avec la version. Elle ne prouve pas que la machine de construction était honnête (niveaux 2 et 3 : provenance signée par le service de construction lui-même, par exemple les attestations GitHub).
- La clé de signature des versions est un secret GitHub. Une clé matérielle ou un KMS est à prévoir (dépend du propriétaire).
- Pas de mise à jour automatique : la mise à niveau suit `DEPLOIEMENT.md` §10, après `release verify`.
