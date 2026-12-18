# SENTINEL – notes pour les sessions de développement

Résilience numérique pour particuliers et familles (SENTINEL) + centre de cybersécurité professionnel autorisé (GHOST, indépendant). Phase : début du développement.

À lire selon la tâche, pas tout :
- décisions et questions ouvertes : `docs/DECISIONS.md`
- GHOST : `docs/ghost/ARCHITECTURE.md` (les numéros de section sont cités dans le code)
- SENTINEL : `docs/sentinel/ARCHITECTURE.md`
- règles non négociables : `CONTRIBUTING.md`

Règles à ne jamais enfreindre :
- aucune cryptographie maison : bibliothèque standard Go (`crypto/ed25519`, `crypto/sha256`…) ou bibliothèques auditées ;
- aucun secret dans Git ;
- chaque nouveau fichier source commence par l'en-tête de droit d'auteur (voir `LICENSE` et `CONTRIBUTING.md`) ;
- GHOST : tout passe par le point de décision, tout est journalisé avant exécution (fail closed), pas d'effacement de traces, pas d'extension de périmètre.

GHOST (`ghost/`, module Go `github.com/SamGhosted/SENTINEL/ghost`) :
- `internal/model` : types partagés. Ne pas modifier sans nécessité ; si besoin, le signaler dans la PR.
- `internal/audit` : registre d'audit infalsifiable.
- `internal/isolation` : exécution des moteurs dans un processus enfant sans réseau (voir `docs/ghost/ISOLATION.md` §9) ; le programme qui assemble GHOST appelle `isolation.MaybeRunChild` en premier et se construit avec `CGO_ENABLED=0`.
- `internal/policy` : point de décision (Cedar via `github.com/cedar-policy/cedar-go`).
- Vérifier avant de pousser : `cd ghost && go vet ./... && go test ./...`

Revue de sécurité : skill `security-audit` (Cloudflare, MIT) dans `.claude/skills/security-audit`, en mode « guidance » pour les revues de branche.

Style : code et commentaires en anglais, documentation en français. Une branche par chantier.

Vocabulaire : GHOST est un outil d'audit de sécurité qui n'agit que dans un cadre autorisé. Le décrire en langage neutre, sans jargon « offensif » (voir la table « Vocabulaire de rédaction » dans `docs/GLOSSAIRE.md`) : par exemple « auditeur » plutôt que « hacker », « évaluation de sécurité autorisée » plutôt que « pentest », « faiblesse » plutôt que « faille », « recherche de faiblesses » plutôt que « revue adverse ». Même sens, termes neutres.
