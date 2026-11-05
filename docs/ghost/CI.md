# Intégration continue de GHOST

Workflow GitHub Actions : [`.github/workflows/ghost-ci.yml`](../../.github/workflows/ghost-ci.yml).

## Quand il se déclenche

- à chaque **push** (toutes branches) et chaque **pull request** qui touche `ghost/` ou les fichiers de la CI elle-même ;
- à la main (onglet *Actions* → *GHOST CI* → *Run workflow*), avec une durée de fuzzing par cible au choix (par défaut 20 s).

Une exécution remplacée par un push plus récent sur la même branche est annulée, sauf sur `main` où chaque commit est vérifié. Une exécution annulée n'a pas de synthèse `GHOST CI ok` : elle ne prouve rien, c'est l'exécution qui la remplace qui compte.

## Ce qui est vérifié

Tous les contrôles sont **bloquants** : un seul échec fait échouer l'exécution.

| Job | Contrôles |
|---|---|
| `vet, build, test -race` | version de Go = toolchain de `go.mod`, `go mod verify`, `go mod tidy -diff`, `gofmt`, `go vet ./...`, `go build ./...`, `go test -race -count=1 ./...` |
| `staticcheck, gosec` | `staticcheck ./...`, `gosec ./...` |
| `govulncheck` | `govulncheck ./...` (base de faiblesses connues de Go, consultée en ligne) |
| `fuzz (shard N/4)` | passe courte (20 s par cible) sur **toutes** les cibles `Fuzz*` du module, réparties en 4 tranches parallèles |
| `GHOST CI ok` | synthèse : réussit seulement si tous les jobs précédents ont réussi |

**À exiger dans la protection de branche de `main`** : le contrôle `GHOST CI ok` (un seul nom à suivre, même si des jobs sont ajoutés).

## Versions épinglées

- **Go** : la version de la directive `toolchain` de `ghost/go.mod` (aujourd'hui `go1.26.11`, montée depuis `go1.26.10` pour corriger la faiblesse standard-library `GO-2026-6859` que `govulncheck` signalait). La CI échoue si une autre version est utilisée, et `GOTOOLCHAIN=local` interdit tout téléchargement implicite d'un autre toolchain. Pour changer de version de Go, modifier `go.mod` : la CI suit.
- **Outils** : `staticcheck` v0.8.2, `gosec` v2.30.0, `govulncheck` v1.9.0 (variables en tête du workflow). On les met à jour volontairement, pour qu'un résultat ne change pas « tout seul » d'un jour à l'autre.
- **Actions GitHub** : épinglées par empreinte de commit (`actions/checkout` v7.0.1, `actions/setup-go` v7.0.0, `actions/upload-artifact` v7.0.2), et non par étiquette modifiable. Le jeton de la CI est en **lecture seule** et n'est pas conservé dans le dépôt cloné.

## Fuzzing

Le script [`.github/scripts/ghost-fuzz.sh`](../../.github/scripts/ghost-fuzz.sh) découvre les cibles avec `go test -list '^Fuzz'` : une nouvelle fonction `Fuzz*` est prise en compte sans toucher à la CI. Les cibles sont triées puis distribuées à tour de rôle entre les 4 tranches.

Règle en cas d'échec d'une cible :

- elle a **écrit une entrée fautive** dans `testdata/fuzz/<Cible>/` : c'est une faiblesse reproductible → échec immédiat, sans nouvelle tentative ;
- elle a échoué **sans entrée fautive** (processus de fuzzing bloqué ou arrêté, problème intermittent connu du moteur de fuzzing de Go sous charge) : **une seule** nouvelle tentative, signalée par un avertissement ; si elle échoue encore → échec.

En cas d'échec, ou si une relance a été nécessaire, les entrées fautives et les journaux sont joints à l'exécution (artefact `fuzz-failures-shard-N`, conservé 14 jours) ; l'annotation d'avertissement ou d'erreur reprend aussi les lignes clés du message. Une relance réussie reste visible : si elle revient souvent sur la même cible, elle mérite une investigation. Pour rejouer en local : copier le fichier dans `ghost/<paquet>/testdata/fuzz/<Cible>/` puis `go test -run '<Cible>' ./<paquet>`. Si la faiblesse est corrigée, garder l'entrée dans le dépôt comme cas de non-régression.

## Reproduire la CI en local

Depuis `ghost/` :

```sh
go mod verify && go mod tidy -diff && test -z "$(gofmt -l .)"
go vet ./... && go build ./... && go test -race -count=1 ./...
go install honnef.co/go/tools/cmd/staticcheck@v0.8.2 && staticcheck ./...
go install github.com/securego/gosec/v2/cmd/gosec@v2.30.0 && gosec -quiet ./...
go install golang.org/x/vuln/cmd/govulncheck@v1.9.0 && govulncheck ./...
../.github/scripts/ghost-fuzz.sh list               # liste des cibles
../.github/scripts/ghost-fuzz.sh run 0 1 20s        # toutes les cibles, 20 s chacune
```

## Points d'attention

- **govulncheck peut faire échouer `main` sans changement de code**, quand une faiblesse est publiée pour Go ou une dépendance. C'est voulu : la correction est en général une montée de version (toolchain dans `go.mod`, ou dépendance).
- **Coût** : le dépôt est privé, les minutes Actions sont décomptées. Une exécution complète consomme environ 25 à 35 minutes-runner (dont ~15 pour le fuzzing). Une branche avec une pull request ouverte déclenche deux exécutions par push (`push` et `pull_request`). Si le budget devient serré : limiter `push` à `main`, ou réduire la durée de fuzzing.
- La passe de fuzzing de la CI est **courte** : elle attrape les régressions grossières, pas les cas rares. Une passe longue (plusieurs minutes par cible) reste à lancer à la main avant une revue.
