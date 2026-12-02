# GHOST et SENTINEL : prêts pour des tests ? (23 novembre 2026)

> **Document historique.** Il décrit l'état du 23 novembre 2026. L'état actuel, avec ses preuves, est dans [CAPACITES.md](ghost/CAPACITES.md) (registre des capacités, mis à jour à chaque chantier).

Vérification faite en lançant réellement les composants dans l'environnement de développement (pas seulement les tests unitaires). Branche : `claude/preparation-tests-deploiement` (partie de `claude/sweet-dijkstra-cv3pau`).

## Verdict

| Composant | Prêt pour des tests ? | Pour qui |
|---|---|---|
| GHOST, ligne de commande et démon | **oui** | testeurs internes, opérateurs formés |
| GHOST, console web | **oui pour l'équipe, non pour les clients** | opérateurs, via un tunnel SSH |
| GHOST, nouveaux outils (audit, rapports, NIS2, PME) | **oui** | testeurs internes, premiers clients accompagnés |
| SENTINEL, serveur + application web (PWA) | **oui, après les deux corrections ci-dessous** | testeurs volontaires |
| EYE, vue simple | **oui, après correction** | testeurs volontaires |
| EYE, vue 3D avancée | non vérifié (non construite ici) | — |
| SENTINEL, applications Android et iOS | **non** : jamais construites ni installées sur un téléphone | — |

## Corrections faites pendant la vérification

1. **EYE n'affichait jamais rien en conditions réelles.** La page demandait un rayon de 2 500 km, le serveur refusait au-delà de 500 km : la vue indiquait alors « serveur injoignable ». Corrigé (`MaxRadiusKm = 3000`) et protégé par un test qui lit la page elle-même (`TestPWARadiusWithinServerBound`). Les tests existants simulaient le serveur et ne pouvaient pas le voir.
2. **L'application web n'était servie nulle part en production.** La configuration Nginx envoyait tout au serveur Go, qui ne sert que l'API. Corrigé : `/v1/` vers l'API, le reste vers les fichiers de la PWA, avec une politique de sécurité du contenu stricte (aucune erreur constatée dans le navigateur).
3. Ajout de `sentinel/scripts/dev-serve.mjs` : lance la PWA en local avec la même politique de sécurité que la production.

## Ce qui a été vérifié

- GHOST : `ghostd selfcheck`, `ghostd serve`, `ghostd web` (console affichée), chaîne complète configuration → constats → rapport de cabinet scellé et vérifié.
- SENTINEL : serveur lancé, sources EYE réelles actives (USGS 37 événements, GDACS 36), page d'accueil et EYE affichées en français, séisme réel visible sur le globe.
- Suites de tests : GHOST (`go vet`, `go test`) vert ; serveur SENTINEL vert ; PWA 3/3 ; cœur Rust 177 réussis, 0 échec.

## Ce qui reste avant d'ouvrir les tests

### GHOST
1. **Console web** : en anglais, technique (JSON brut affiché), en lecture seule, accessible seulement sur la machine (127.0.0.1) et **sans comptes ni mots de passe**. Pour des testeurs internes : y accéder par tunnel SSH. Pour des clients : il faut la console multi-utilisateurs (comptes, rôles, double authentification, TLS) et une présentation en français, en langage clair (reste de la fiche AUD-08).
2. **Identités** : sans `local_users` dans `world.json`, les identités sont déclarées et non vérifiées, et les niveaux L4 et L5 sont refusés. Configurer les comptes système avant tout test réel.
3. **Conteneur Docker** : le `Dockerfile` n'a pas pu être construit ici (pas de démon Docker). À construire et essayer une fois.
4. **Machine de test** : un serveur Linux dédié, la clé de signature sauvegardée hors de la machine, l'unité systemd `ghost@.service` (vérifiée), et `ghostd selfcheck` vert avant chaque démarrage.

### SENTINEL et EYE
5. **Base de données** : sans `SENTINEL_DATABASE_URL`, le serveur garde tout en mémoire et perd les comptes à chaque redémarrage. Fournir PostgreSQL pour les tests.
6. **Alertes officielles** : sans certificat d'émetteur (cérémonie de clés) ni flux CAP configurés, aucune alerte officielle n'est diffusée ; l'application web affiche d'ailleurs qu'elle ne peut pas vérifier les signatures. Pour les tests : utiliser des alertes d'essai clairement marquées.
7. **Hébergement** : nom de domaine, certificat (Let's Encrypt), Nginx avec la configuration corrigée, PWA copiée dans `/srv/sentinel/pwa`.
8. **Applications mobiles** : construire Android (SDK Android) et iOS (Mac avec Xcode), puis les essais terrain du maillage. Tant que ce n'est pas fait, les tests publics portent sur l'application web.
9. **Détail d'affichage** : juste après le démarrage du serveur, les sources EYE apparaissent « en erreur » jusqu'au premier chargement (quelques secondes). À remplacer par « en cours de chargement ».

## Démarrage local pour un testeur

```
# GHOST
cd ghost && CGO_ENABLED=0 go build -o bin/ghostd ./cmd/ghostd
mkdir -m 700 /tmp/g && cp deploy/world.example.json /tmp/g/world.json && chmod 600 /tmp/g/world.json
bin/ghostd selfcheck -data /tmp/g && bin/ghostd serve -data /tmp/g &
bin/ghostd web -data /tmp/g          # http://127.0.0.1:8765

# SENTINEL et EYE
cd sentinel/backend && go build -o /tmp/sentinel-server ./cmd/sentinel-server
SENTINEL_ADDR=127.0.0.1:8080 /tmp/sentinel-server &
node sentinel/scripts/dev-serve.mjs   # http://127.0.0.1:8081
```
