# Labo permanent (chantier C1)

Le labo rejoue automatiquement, contre de **vrais systèmes**, des parcours que les essais manuels du 28 novembre 2026 avaient vérifiés. Quatre défauts n'avaient été visibles que de cette façon. Il tourne sur un poste Linux avec Docker, et dans GitHub Actions (`.github/workflows/ghost-labo.yml`) chaque nuit, à la demande, et à chaque poussée sur `main` qui touche `ghost/`.

```
ghost/labo/ci/run.sh                 # démarre le labo, joue tous les scénarios, l'arrête
LABO_KEEP=1 ghost/labo/ci/run.sh     # le laisse en marche pour enquêter
```

Prérequis : Docker avec `docker compose`, Go (version de `ghost/go.mod`), Node, Playwright et Chromium, `openssl`, `curl`, `python3`.

## Ce qui tourne

| Composant | Comment |
|---|---|
| Keycloak 26.0.7 | conteneur (image Docker Hub `keycloak/keycloak`), HTTPS avec l'autorité du labo, royaume `labo` importé : groupes `ghost-analysts` et `ghost-admins`, utilisateurs `analyste`, `intrus` (sans groupe) et `chef` (administrateur sans clé physique), client `ghost-console` avec PKCE |
| Relais de messagerie | conteneur `axllent/mailpit` v1.21, **STARTTLS exigé**, certificat de l'autorité du labo |
| Site cible | conteneur `nginx:1.27-alpine`, qui lit la liste de refus écrite par `ghost-enforce` |
| GHOST | `ghost-console` (avec Apicu devant, par défaut), `ghost-enforce` et l'outil de contrôle du canal mél, **compilés depuis l'arbre en cours** et lancés en natif |

Tous les secrets sont **générés à chaque exécution** dans le dossier de travail (`LABO_WORK`) et détruits avec lui :
- l'autorité de certification et les certificats (2 jours) ;
- le secret du client OIDC ;
- les mots de passe ;
- le jeton du pont.

Aucun n'est dans Git.

## Scénarios (tranche 1)

| Contrôle | Ce qui est vérifié |
|---|---|
| `enforce.before`, `enforce.block`, `enforce.others`, `enforce.release` | un ordre de blocage envoyé à `ghost-enforce` (TLS, jeton) fait refuser l'adresse par Nginx (403) ; les autres adresses restent servies ; la levée la rétablit (200) |
| `enforce.token` | un mauvais jeton est refusé (401) |
| `smtp.starttls` | une alerte part par le canal mél de Blue, tel que ghostd l'utilise, et arrive au relais par STARTTLS |
| `smtp.untrusted-refused` | sans l'autorité du labo, le certificat du relais est refusé : rien n'est envoyé |
| `apicu.front` | une tentative d'injection SQL sur la console est refusée par Apicu (403) |
| `sso.analyst` | au navigateur, à travers Apicu, l'analyste se connecte par Keycloak et obtient le rôle `analyste` |
| `sso.no-group-refused` | un utilisateur sans groupe GHOST est refusé, avec le message en français |
| `sso.admin-without-key-refused` | un administrateur sans clé physique est refusé, avec le message en français |

Les résultats sont écrits dans `results/checks.jsonl`, une ligne par contrôle, et conservés comme artefact du job pendant 14 jours. Le script se termine en échec dès qu'un contrôle échoue.

## Tranche 2 (à faire)

- Parcours **Red L2 à L5** au navigateur : mandat signé et publié dans ghostd, campagne, demandes, approbations signées, moteurs réels contre des sites cibles du labo.
- Parcours **Blue** de bout en bout : alerte, réponse proposée, deux approbations, blocage par `ghost-enforce` (Nginx, puis nftables, C3), levée.
- **Agent Apicu** installé depuis la console devant un site du labo.

Ces parcours demandent un ghostd configuré (`world.json`, mandat, clés d'approbation) dans le labo. Les essais du 28 novembre les ont validés à la main.
