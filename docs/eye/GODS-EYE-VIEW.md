# Intégration de gods-eye-view dans SENTINEL EYE

> Décision : [D7](../DECISIONS.md#d7--gods-eye-view--couche-avancée-optionnelle-deye)
> Projet source : <https://github.com/bilawalsidhu/gods-eye-view>

## 1. Le projet source

Globe 3D dans le navigateur qui combine des flux de données publics sur un globe photoréaliste : avions, navires, satellites, séismes, incendies, météo, trafic, transports, radio, caméras publiques. Il inclut un contrôle vocal, des « vues capteur » (vision nocturne, thermique…), des liens partageables et un serveur MCP qui permet à un assistant IA de piloter le globe.

| Élément | Valeur |
|---|---|
| Licence | **MIT** : réutilisation, modification et intégration autorisées, en conservant la mention de licence |
| Données | chaque source a ses propres conditions (fichier `DATA_SOURCES.md` du projet) |
| Stack | JavaScript, CesiumJS, Vite ; Node.js 24 ou 26 ; Docker possible |
| Sources sans clé | Esri, USGS, CelesTrak, adsb.lol, NOAA, ECMWF, OSRM… |
| Sources avec clé gratuite | Cesium ion, AISStream, NASA FIRMS, TomTom, Mapillary, OpenSky |
| Sources payantes à l'usage | OpenAI (voix), Google Maps (3D directe, recherche de lieux) |
| Limites annoncées par l'auteur | données possiblement retardées, incomplètes ou fausses ; déconseillé pour la navigation, la réponse d'urgence ou les décisions médicales |

## 2. Pourquoi une couche optionnelle

SENTINEL exige légèreté et fonctionnement hors connexion. gods-eye-view est lourd (moteur 3D, tuiles photoréalistes), gourmand en batterie et en processeur graphique, et dépend d'Internet et de clés API. Il ne peut donc pas être la carte de base.

| | Carte de base (MAP / EYE simple) | Vue avancée EYE (gods-eye-view) |
|---|---|---|
| Public | tout le monde | analystes, coordinateurs de crise, opérateurs, appareils capables |
| Technologie | MapLibre + PMTiles | fork de gods-eye-view |
| Hors connexion | oui | non |
| Appareils anciens | oui | non |
| Indispensable | oui | jamais |

## 3. Modifications prévues

### 3.1 Respect de la limite d'EYE

Le cahier des charges (§4.2) est explicite : *EYE surveille des événements, pas des individus. Aucune intrusion dans des systèmes privés, aucun accès clandestin à des caméras, aucune surveillance secrète de personnes.*

| Couche ou fonction | Traitement prévu |
|---|---|
| Séismes, incendies, météo, satellites | conservées |
| Trafic routier agrégé, transports | conservées (données agrégées, pas d'individus) |
| Navires et avions civils | à évaluer : utiles pour une crise (évacuation, ravitaillement), mais limitées à une vue agrégée par zone, sans suivi individuel persistant |
| Vols militaires | retirées |
| Caméras (CCTV) | retirées, sauf caméras officielles publiées par une autorité dans un but d'information (par exemple, caméras de crue) |
| Suivi « cliquer pour pister » avec traînée | retiré pour tout objet lié à une personne |
| Vues capteur (vision nocturne, thermique) | retirées : inutiles pour la mission de SENTINEL |

### 3.2 Fiabilité

- Chaque donnée affichée porte une **source**, un **indice de confiance** et une **date de fraîcheur** (CdC §4.2).
- Distinction visuelle entre donnée officielle, donnée modélisée ou estimée, et signalement non vérifié.
- Rappel permanent que les consignes officielles priment.

### 3.3 Intégration avec SENTINEL

- Ajout des couches propres à SENTINEL : alertes officielles signées, abris, établissements de santé, zones affectées.
- Pilotage par SENTINEL AI via le serveur MCP existant.
- Les clés API restent dans un fichier `.env` local ou dans le gestionnaire de secrets du serveur, jamais dans le dépôt (D12).

### 3.4 Conformité

- Conserver la mention de licence MIT et les notices de tiers (`THIRD_PARTY_NOTICES.md`).
- Vérifier pour chaque source conservée que ses conditions autorisent l'usage prévu par SENTINEL, y compris dans les offres payantes.
- Ne pas réutiliser les visuels promotionnels du projet source, qui ne sont pas couverts par la licence.

## 4. Organisation du fork (fait, 15 novembre 2026, D52)

- **Série de correctifs** dans `sentinel/eye-advanced/` : le projet amont (166 Mo, 3 600 fichiers) n'est pas copié dans le dépôt.
  - `UPSTREAM` épingle le commit `e4708a8` (licence MIT, conservée dans l'arbre de travail).
  - `overlay/` contient les fichiers propres à SENTINEL.
  - `patches/` contient 5 correctifs courts sur des fichiers amont.
  - `scripts/fork.sh` clone le commit épinglé dans `work/` (ignoré par Git), superpose, applique les correctifs, puis installe, teste et construit.

```bash
sentinel/eye-advanced/scripts/fork.sh build
```

```bash
node sentinel/eye-advanced/tests/browser.mjs
```

- **Ce que fait le fork :**

| Mesure | Où | Testé par |
|---|---|---|
| Liste blanche des couches, **refus par défaut** (y compris des couches que l'amont ajoutera) : seuls séismes, feux actifs, périmètres de feux, imagerie Sentinel-2 (GhostMaps, 10 m), météo, vent, cyclones et qualité de l'air restent utilisables. Les couches refusées (vols, vols militaires, navires AIS, ADS-B, caméras CCTV, lecteurs de plaques, Street Level, radio, transports en temps réel, sites militaires, actualités…) ne peuvent plus être activées, ne récupèrent rien et n'apparaissent plus dans le panneau | `overlay/src/sentinel/policy.js`, correctif 0001 | `policy.test.mjs`, suite amont, test navigateur |
| Routes serveur de suivi refusées (403) avant tout fournisseur : `/api/cctv`, `/api/flights`, `/api/military`, `/api/vessels`, `/api/adsbdb`, `/api/local-receivers`, `/api/mapillary`, `/api/radio`, `/api/tomtom`, `/api/regional-brief` | `overlay/server/sentinel/guard.js`, correctif 0002 | `guard.test.mjs`, test navigateur sur le vrai serveur |
| Couche **SENTINEL events** : événements de `/v1/eye` (mode `live`) ou **simulés sans clé** (par défaut), refiltrés et notés par le même `eye-core.js` que la PWA (copié au moment du fork). Couleur selon l'origine, opacité selon la confiance, fraîcheur et source dans la description | `overlay/src/sentinel/events*.js` | `events.test.mjs` (personnes et caméras injectées écartées), test navigateur (16 événements simulés chargés) |
| Points d'entrée de suivi masqués : panneaux CCTV, Street Level, Contexte, Radio ; choix « Live contacts » et « Space missions » au premier lancement | `overlay/src/sentinel/sentinel.css`, correctif 0004 | test navigateur |
| Identité : titre « SENTINEL EYE », logo SENTINEL, bandeau « TOP SECRET // NOFORN » remplacé par « données publiques, événements, jamais des personnes » ; catalogues de traduction régénérés par l'outil amont | correctif 0005 | suite amont (catalogues i18n) |
| Attentes de 4 tests amont adaptées à la politique (une couche de plus, garde serveur en tête, « flights » masqué et séismes visibles) | correctif 0003 | suite amont : 13 019 tests réussis, 0 échec |

- **Configuration** : `VITE_SENTINEL_API_URL` (adresse du serveur SENTINEL ; vide = mode simulé). **Aucune clé n'est nécessaire.** Les clés facultatives de l'amont (Cesium ion, Google, NASA FIRMS…) restent dans `.env`, jamais dans Git. Les clés des sources refusées sont inutiles.
- **Limites** :
  - **sans aucune clé, la vue fonctionne** (vérifié le 22 novembre 2026, audit AUD-07). Le fond par défaut est l'imagerie satellite **Esri World Imagery**, avec le relief **Re:Earth / Mapterhorn** (CC BY 4.0) et OpenStreetMap en secours. Seule la couche « photoréaliste » (tuiles 3D Google) demande une clé Google ou Cesium ion. Le test navigateur vérifie désormais qu'aucune requête ne part vers Cesium ion et que l'imagerie sans clé est chargée ;
  - l'invitation « POWER UP · N KEYS WAITING » n'existe qu'avec le serveur de développement ; l'amont la retire d'une version de production ;
  - l'habillage hérité de l'amont garde des références d'allure militaire (« KH11 », « NIIRS », « MGRS », « AIS ») qui ne conviennent pas à SENTINEL : à remplacer par un correctif d'interface (non fait) ;
  - l'app n'a été vérifiée qu'en navigateur sans écran, pas sur un appareil réel ;
  - l'assistant vocal amont (OpenAI, Gemini) reste présent mais ne peut piloter que les couches autorisées.
