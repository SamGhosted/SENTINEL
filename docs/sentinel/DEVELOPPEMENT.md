# SENTINEL – mode d'emploi développeur

> Référence : [Architecture](ARCHITECTURE.md). Décisions : [journal](../DECISIONS.md) (D26 et suivantes pour le code SENTINEL).

## 1. Organisation du dépôt

Le code SENTINEL vit dans `sentinel/`, à côté de `ghost/` qui est un système séparé (aucune dépendance entre les deux).

| Chemin | Rôle |
|---|---|
| `sentinel/Cargo.toml` | workspace Rust (cœur partagé, futur UniFFI) |
| `sentinel/crates/sentinel-crypto` | enveloppes fines autour de bibliothèques auditées (AWS-LC, hpke-rs/libcrux) : signatures, KEM hybride X-Wing, AEAD, identité |
| `sentinel/crates/sentinel-store` | base locale SQLCipher, coffre de clés (`KeyVault`) |
| `sentinel/crates/sentinel-alert` | alertes signées : racine → émetteurs → CAP, vérification locale, révocation |
| `sentinel/crates/sentinel-msg` | messagerie E2E : Olm + établissement PQ, accusés signés, QR, groupes MLS |
| `sentinel/crates/sentinel-mesh` | logique maillée sans E/S (interface `Transport`) |
| `sentinel/crates/sentinel-sim` | simulateur du maillé |
| `sentinel/crates/sentinel-pack` | paquets pays signés |
| `sentinel/crates/sentinel-core` | façade : mineurs, liaisons entre briques |
| `sentinel/crates/sentinel-modules` | PREPARE, ACADEMY/FITNESS, AI niveau 1, EYE, COMMUNITY, MAP |
| `sentinel/crates/sentinel-ffi` | surface UniFFI pour Kotlin et Swift |
| `sentinel/crates/sentinel-tools` | `sentinel-keytool` : cérémonie de développement jetable, vérifications hors ligne |
| `sentinel/pwa` | application web progressive (mode urgence, accessibilité) |
| `sentinel/mobile/android` | application Android (Kotlin, Compose) : module `:core` testé sur la JVM, module `:app` (voir [MOBILE.md](MOBILE.md)) |
| `sentinel/backend` | services Go + PostgreSQL |

## 2. Vérifications avant fusion

Rust (depuis `sentinel/`) :

```bash
cargo fmt --all --check
```

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

```bash
cargo test --workspace
```

```bash
cargo audit
```

Go (depuis `sentinel/backend/`) :

```bash
go vet ./... && go test ./... && go test -race ./...
```

```bash
govulncheck ./...
```

Interopérabilité Go ↔ Rust (clés jetables générées dans `.sentinel-dev/`) :

```bash
sentinel/scripts/interop.sh
```

Couche Kotlin des applications mobiles (sans SDK Android) :

```bash
cd sentinel/mobile/android && gradle :core:test
```

Les tests qui ont besoin de PostgreSQL ne s'exécutent que si `SENTINEL_TEST_DATABASE_URL` est défini (sinon ils sont ignorés, et la logique est couverte par un stockage en mémoire). La CI GitHub (`.github/workflows/sentinel-ci.yml`) fournit une base PostgreSQL jetable.

## 3. Briques

Voir le tableau tenu à jour dans [`docs/ROADMAP.md`](../ROADMAP.md#avancement-du-code-sentinel).

## 4. Règles rappelées

- Aucune primitive cryptographique écrite à la main : toute opération passe par `sentinel-crypto`, qui n'appelle que des bibliothèques auditées.
- Aucune clé dans le dépôt : les clés de test sont générées à l'exécution.
- La logique (crypto, acheminement, alertes, paquets) ne dépend jamais d'un transport radio concret : elle passe par l'interface `Transport`, que le simulateur remplace.
