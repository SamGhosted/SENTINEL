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
| `smtp.subject` | l'objet du courriel dit ce qui s'est passé (ici le titre) : jamais vide (C12) |
| `smtp.untrusted-refused` | sans l'autorité du labo, le certificat du relais est refusé : rien n'est envoyé |
| `apicu.front` | une tentative d'injection SQL sur la console est refusée par Apicu (403) |
| `sso.analyst` | au navigateur, à travers Apicu, l'analyste se connecte par Keycloak et obtient le rôle `analyste` |
| `sso.no-group-refused` | un utilisateur sans groupe GHOST est refusé, avec le message en français |
| `sso.admin-without-key-refused` | un administrateur sans clé physique est refusé, avec le message en français |

Les résultats sont écrits dans `results/checks.jsonl`, une ligne par contrôle, et conservés comme artefact du job pendant 14 jours. Le script se termine en échec dès qu'un contrôle échoue.

## Partie 2 : parcours Red, Blue et Apicu (`red-blue.sh`, `scenarios/redblue.cjs`)

`run.sh` enchaîne ensuite sur un **vrai ghostd** :
- mandat L5 signé et publié, couvrant le Nginx du labo (déclaré « préproduction ») et la machine du pont ;
- clés d'approbation Ed25519 de `bob` (prestataire) et `carol` (client), générées avec `openssl` à chaque exécution ;
- module Blue avec l'exécuteur `api` vers un **vrai `ghost-enforce`** devant ce Nginx ;
- console avec comptes locaux (mot de passe et TOTP), reliée à ghostd et à son concentrateur Apicu.

Chaque étape est jouée **au navigateur**, avec le compte de la personne qui la fait. Les approbations L4 et L5 sont signées hors ligne par `ghostd approval sign`, avec la demande téléchargée depuis la console, comme le ferait un approbateur sur son poste.

| Contrôles | Ce qui est vérifié |
|---|---|
| `red.L2.discovery` | une découverte L2 s'exécute et trouve le service du site |
| `red.L3.*` | demande `active` en attente, approuvée par `bob`, exécutée par `ana` (« Exécuter maintenant ») |
| `red.L4.*` | demande `investigate` en attente, approuvée et **signée** par `bob` puis `carol`, exécutée |
| `red.L5.*` | demande en préproduction avec plan de retour arrière, deux approbations signées, exécutée |
| `red.L5.remediate.*` | modification réversible (`remediate`) demandée depuis la console : ghostd rédige le plan de retour arrière à partir des champs structurés (C12), deux approbations signées, exécutée (le Nginx du labo refuse le `DELETE` : rien n'est modifié) |
| `blue.alert`, `blue.proposed` | 25 échecs de connexion d'une même adresse lèvent l'alerte `auth.failures.source`, et le playbook propose un blocage |
| `blue.submitted` … `blue.applied` | soumission, deux approbations signées, application |
| `blue.blocked`, `blue.others-served` | Nginx refuse l'adresse (403) et sert les autres |
| `blue.release-*`, `blue.lifted` | la levée (une réponse L5 à part entière) est approuvée, appliquée, et l'adresse est de nouveau servie |
| `apicu.*` | agent créé dans la console (jeton affiché une fois), installé devant le Nginx, politique signée et publiée, site servi, injection SQL refusée (403), évènement reçu par la console |
| `redblue.ledger` | le registre de ghostd se vérifie après tous ces parcours |

## Banc de pannes (B3)

`run.sh` lance enfin le banc de pannes de [PANNES.md](PANNES.md) (`ghost/labo/pannes/run.sh`) sur les programmes de l'exécution : disque plein, arrêt brutal, registre altéré, mandat échu, journal de la console impossible à écrire. Chaque ligne du banc devient un contrôle `pannes`. Le banc monte un tmpfs et rend des fichiers immuables : il faut être root, ou disposer de `sudo` sans mot de passe (c'est le cas des machines de GitHub Actions). Sinon, le contrôle `pannes.root` échoue : le banc n'est jamais sauté en silence.

## Mise au point

`LABO_STANDALONE=1 ghost/labo/ci/red-blue.sh` joue la partie 2 seule (seul le Nginx est démarré). Le dossier de travail doit avoir un chemin court : la socket de ghostd ne peut pas dépasser 108 caractères.

## Active Directory en direct (B44)

Le job `ad` du workflow `GHOST labo` monte un vrai contrôleur de domaine (Samba AD DC, domaine jetable `LABO.LOCAL`, LDAPS avec une autorité du labo). Le scénario se déroule ainsi :

1. Il crée des utilisateurs, un groupe imbriqué dans « Domain Admins », un poste, et un compte de service sans pré-authentification Kerberos.
2. Il range un compte en lecture seule dans le coffre de GHOST, avec une portée limitée à 127.0.0.1.
3. `ghostd adlive` lit le domaine. Le scénario vérifie le résultat :
   - l'inventaire `ad.v1` est complet ;
   - le compte sans pré-authentification est marqué comme point d'entrée ;
   - l'appartenance imbriquée est retrouvée ;
   - le contrôleur de domaine est marqué comme critique.
4. Une lecture vers un contrôleur hors de la portée de l'identifiant doit être refusée.

En local : `sudo ghost/labo/ci/ad/run.sh ./ghostd /tmp/ad`. Les paquets `samba`, `samba-ad-dc`, `samba-ad-provision`, `samba-dsdb-modules` et `ldb-tools` sont nécessaires.
