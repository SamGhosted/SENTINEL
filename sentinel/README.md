# SENTINEL – code

Code de SENTINEL, séparé de GHOST (`ghost/`). Architecture : [`docs/sentinel/ARCHITECTURE.md`](../docs/sentinel/ARCHITECTURE.md). Mode d'emploi développeur : [`docs/sentinel/DEVELOPPEMENT.md`](../docs/sentinel/DEVELOPPEMENT.md).

| Dossier | Contenu |
|---|---|
| `Cargo.toml`, `crates/` | workspace Rust : cœur partagé (crypto, stockage, alertes, messagerie, maillé, paquets, modules) et simulateur |
| `backend/` | services Go (`github.com/SamGhosted/SENTINEL/sentinel/backend`) |
