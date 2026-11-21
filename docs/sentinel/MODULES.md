# SENTINEL – Logique des modules

> Code : `sentinel/crates/sentinel-modules`. Architecture : §7. Décision : D36. Interfaces : voir la PWA (`sentinel/pwa`, D37) ; interfaces natives à venir (P2).

| Module | Ce que fait le code | Garde-fous |
|---|---|---|
| **PREPARE** | plan familial en CRDT **Automerge** : points de rendez-vous, contacts, kit, notes ; chaque membre modifie hors connexion, les copies fusionnent automatiquement, dans n'importe quel ordre ; **rappels hors connexion** calculés sur le téléphone à partir du plan seul (point de rendez-vous ou contact manquant, élément du kit à préparer ou à renouveler selon sa date de vérification et sa période, plan à revoir tous les 180 jours, exercice familial tous les 365 jours) : des codes que l'interface traduit, aucun contenu de sécurité inventé ; **scénarios de la famille** par situation (liste fermée : inondation, séisme, feu de forêt, tempête, canicule, coupure de courant, coupure d'eau, évacuation, mise à l'abri, accident industriel) : point de rendez-vous, contact à appeler en premier, « qui fait quoi » ; ce sont les choix de la famille, la consigne officielle vient du paquet pays validé ; si un autre membre retire le point ou le contact nommé, un rappel le signale | identifiants aléatoires par entrée (pas de collision), champs bornés, plan ≤ 4 Mio ; synchronisation **scellée** par la clé familiale (ChaCha20-Poly1305) : le serveur ne lit pas le plan, une copie modifiée est refusée |
| **ACADEMY / FITNESS** | métadonnées de contenu : responsable, date de validation, date de révision ; progression locale fusionnable ; **parcours à niveaux** fournis par le paquet pays (`LearningPath`) : niveaux débloqués l'un après l'autre, prochain contenu à ouvrir, **rappel de remise à niveau** après la période fixée par le responsable du contenu (par exemple les premiers secours) ; un parcours ne fait qu'ordonner des contenus existants, il n'ajoute aucune consigne | un contenu non validé n'est jamais présenté comme référence ; un contenu **médical** sans validation médicale enregistrée est marqué « non validé médicalement » ; révision dépassée signalée ; un niveau dont une étape est inconnue, non validée ou médicale sans validation médicale est « en attente » et **jamais affiché comme acquis** ; parcours mal formé (étape répétée, niveau vide, plus de 10 niveaux ou de 30 étapes par niveau, champ inconnu) non affiché |
| **AI niveau 1** | recherche locale (BM25, insensible aux accents) dans les documents du paquet pays ; réponse = **extraits cités** (document, section, responsable, date) | aucune génération de texte ; contenus médicaux non validés exclus ; **urgence vitale détectée → numéros d'urgence en premier** ; pas de réponse plutôt qu'une réponse inventée ; rappel « pas un avis médical, consignes officielles prioritaires » |
| **AI niveau 2** (`ai2`, facultatif) | petit modèle génératif **sur l'appareil**, branché par la couche native (`NativeGenerator` : llama.cpp, Android AICore, Apple Foundation Models…), qui résume en citant les extraits du niveau 1 | **urgence vitale → aucune génération**, numéros d'urgence en premier ; génération seulement s'il existe des extraits validés, et le prompt ne contient qu'eux ; sortie refusée si elle ne cite pas ses sources `[n]` (chaque phrase), cite une source inexistante, ajoute un lien, un nom de domaine ou un chiffre (numéro, dose) absent des extraits, ou un chiffre écrit avec des caractères non latins (pleine chasse, arabe-indiens, ½…) ; les chiffres écrits en toutes lettres ne sont pas détectés (interdits par le prompt, extraits toujours affichés) → retour aux extraits du niveau 1 ; les extraits exacts restent **toujours** affichés ; modèle téléchargé seulement sur un appareil capable (mémoire, cœurs, stockage), en Wi-Fi et en charge, et vérifié par SHA-256 contre le paquet pays signé |
| **EYE (vue simple)** | événements autour d'un point, triés par nature (officiel, modélisé, non vérifié), **indice de confiance** et **fraîcheur** | liste fermée de types d'événements : impossible de représenter une personne, une caméra privée ou une trace individuelle ; événements « du futur » écartés ; un signalement non vérifié, même corroboré, reste sous un signalement officiel |
| **COMMUNITY (maillé)** | signalements locaux signés par leur auteur, catégories fermées ; **anti-inondation** dans le maillé (`Feed`) : rejeu refusé, 5 signalements par heure et par auteur, 40 par heure et par zone d'environ 1 km (un appel à l'aide passe toujours), 2 000 gardés au plus ; le relais dans le maillé suit les règles de la classe COMMUNITY (budget par auteur, jamais en mode éco, voir [MAILLE.md](MAILLE.md)) ; regroupement par zone et catégorie avec le nombre d'**auteurs distincts** (corroboration, jamais vérification) ; limite : des clés pseudonymes se créent librement, le budget par zone borne ce que de faux auteurs peuvent faire | **toujours « non vérifié »** dans le maillé ; position arrondie (~100 m) ; texte ≤ 280 ; durée de vie 48 h ; statut « modéré » seulement avec une décision signée par la clé de modération du service (en ligne) |
| **MAP** | validation de l'en-tête **PMTiles v3** d'une carte du paquet (sections dans le fichier, zooms, limites) ; style **MapLibre** hors ligne avec couches SENTINEL (abris, santé, eau, zones touchées) et variante **contraste élevé** pour le mode urgence ; **points de secours les plus proches** hors ligne (distance à vol d'oiseau et cap, jamais présentée comme un itinéraire), en écartant les points situés dans une zone touchée et en plaçant après les autres ceux dont le trajet direct la traverse ; **âge des données** (récentes, vieillissantes, anciennes) ; **zones peu documentées** (cases sans aucun point) montrées comme telles plutôt que « rien ici » ; mises à jour **différentielles** déjà assurées par les paquets pays (seuls les morceaux changés sont téléchargés, `sentinel-pack`) ; affichage dans les apps par **MapLibre Native** (D55), avec un style dont toutes les sources sont des fichiers locaux ; sans polices dans le paquet, pas d'étiquettes plutôt qu'un téléchargement | refus d'un fichier dont les sections débordent ou dont les valeurs sont incohérentes |

## Agrégateur EYE côté serveur

`sentinel/backend/internal/eye` (route `GET /v1/eye?lat=&lon=&radius_km=`, rayon ≤ 500 km, coordonnées de la requête non conservées) :

| Source | Clé | Nature |
|---|---|---|
| USGS (séismes, flux GeoJSON public) | aucune | officielle |
| NASA FIRMS (foyers de chaleur satellite) | `NASA_FIRMS_MAP_KEY` (gratuite, jamais dans Git ; sans clé la source est désactivée et signalée) | estimation |
| Simulation | aucune | estimation ou non vérifié, texte préfixé `[SIMULATION]`, **jamais officielle** |

Les rapports d'un même type à moins de 5 km et 2 h sont regroupés ; chaque source indépendante compte comme une corroboration, sans jamais transformer un signalement non vérifié en information officielle. Liste fermée de types (un type « personne » est refusé, côté Go comme côté Rust). Les erreurs de source ne contiennent jamais l'URL (qui peut porter une clé). Activation : `SENTINEL_EYE_SOURCES=usgs,firms,simulated`. Le test sur le flux USGS réel est optionnel (`SENTINEL_EYE_LIVE=1`) ; il a été passé le 15 novembre (49 événements, tous valides).

## Vue avancée d'EYE (globe)
Page `sentinel/pwa/eye.html` : un globe en projection orthographique dessiné en Canvas 2D, sans bibliothèque tierce. La politique de sécurité du contenu (CSP) reste limitée au site lui-même, et la page fonctionne hors connexion une fois chargée.

- **Fond de carte :** Natural Earth 1:110m, du domaine public (`data/land-110m.json`, 65 Ko, extrait de `world-atlas` 2.0.2).
- **Navigation :** rotation au glisser et aux flèches du clavier, boutons de rotation et de zoom, « Me localiser » (la position reste dans la page).
- **Accessibilité :** une liste textuelle reprend tous les événements visibles ; arabe de droite à gauche.

**Modes.** Le serveur les annonce via `GET /v1/eye/config`, selon `SENTINEL_EYE_ADVANCED` :
- `simulated` (par défaut) : données de démonstration générées localement, sans clé, signalées « DONNÉES SIMULÉES » ;
- `live` : événements publics agrégés (`GET /v1/eye`), annoncé seulement si l'agrégateur tourne ;
- `off` : vue désactivée.

**Événements, jamais des personnes.** La page refiltre toute donnée reçue selon la liste fermée des types. Une couche « personne », « caméra » ou « véhicule » injectée par une source est écartée (testé).

**Confiance et fraîcheur.** Elles sont rendues par l'opacité et le contour du point, et écrites en clair dans la liste. Les formules sont identiques sur le téléphone (Rust, référence), le serveur (Go, qui ajoute `confidence` et `freshness` à `/v1/eye`) et la page web. Des vecteurs partagés (`sentinel/testdata/eye-vectors.json`) vérifient cette concordance dans les trois langages.

**Tests :**
- `node --test sentinel/pwa/tests/eye-core.test.mjs` (formules, filtre, projection, simulation) ;
- `node sentinel/pwa/tests/eye.mjs` (navigateur, 320 px : modes simulé, direct et désactivé ; injection de personnes refusée ; clavier ; cibles de 44 px minimum ; pas de défilement horizontal ; RTL).

**Vue avancée 3D (fork de gods-eye-view).** Elle est disponible pour les appareils capables et connectés : série de correctifs sur le projet amont épinglé, couches de suivi refusées par défaut, routes serveur de suivi bloquées, couche « SENTINEL events » simulée sans clé. Détails : [Intégration gods-eye-view](../eye/GODS-EYE-VIEW.md#4-organisation-du-fork-fait-15-novembre-2026-d52) (D52). Le globe de la PWA reste la vue de référence : il marche sans clé, hors connexion et sur le téléphone.

## Hors code

Rédaction et validation des contenus ACADEMY/FITNESS, **validation médicale** des contenus de premiers secours (D13), modération humaine de COMMUNITY.
