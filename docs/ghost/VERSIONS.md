# Versions signées de GHOST

Audit du 22 novembre 2026. Chaque version publiée est **signée** et accompagnée de sa **nomenclature logicielle** (SBOM). Un client vérifie l'une et l'autre avant d'installer.

## Ce que contient une version (`ghost-vX.Y.Z`)

| Fichier | Rôle |
|---|---|
| `ghostd-…-linux-amd64`, `-arm64` ; `ghost-verify-…` ; `ghost-enforce-…` | binaires statiques (`CGO_ENABLED=0`, `-trimpath`) |
| `ghost-….cdx.json` | SBOM CycloneDX 1.6 des modules Go (`cyclonedx-gomod`, version épinglée) |
| `SHA256SUMS` | empreintes de tous les fichiers |
| `SHA256SUMS.sig` | signature Ed25519 de `SHA256SUMS`, avec une séparation de domaine propre aux versions |

Le flux `.github/workflows/ghost-release.yml` se déclenche sur une étiquette `ghost-v*`. Il :
1. relance les vérifications (`go mod verify`, `vet`, `test`) ;
2. construit les binaires et la SBOM ;
3. signe, puis **vérifie sa propre signature** avec la clé publique du dépôt ;
4. publie.

**Sans les secrets de signature, le flux échoue : aucune version non signée n'est publiée.**

## Vérifier avant d'installer

```sh
ghostd release verify -sums SHA256SUMS -trust release-trust.json
```

La commande vérifie d'abord la signature avec une clé **de confiance** (`ghost/deploy/release-trust.json`, jamais une clé fournie par la version elle-même), puis l'empreinte de chaque fichier. Une seule différence fait échouer la vérification (`TestReleaseSignVerify`).

## À faire par le propriétaire du dépôt (une fois)

1. Sur une machine hors ligne : `ghostd intel keygen -out release.key -pub release-trust.json -key-id release-2026`.
2. Mettre le contenu de `release.key` dans le secret GitHub `GHOST_RELEASE_KEY` et `release-2026` dans `GHOST_RELEASE_KEY_ID`. Sauvegarder la clé hors ligne.
3. Remplacer `ghost/deploy/release-trust.json` par le fichier produit (clé **publique**), le commiter.
4. Rétablir la CI GitHub (facturation), puis publier : `git tag ghost-v0.1.0 && git push origin ghost-v0.1.0`.

## Limites

- Le flux n'a pas été exécuté : la CI du dépôt est bloquée et la session ne peut pas pousser d'étiquette. La signature, la vérification et la SBOM ont été exécutées localement.
- La construction n'est pas encore vérifiée comme reproductible au bit près entre deux machines.
- Pas de mise à jour automatique : la mise à niveau suit `DEPLOIEMENT.md` §10, après `release verify`.
