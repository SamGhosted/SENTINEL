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

## 4. Organisation du fork

- Fork dans un dossier `eye/` du dépôt SENTINEL, ou dans un dépôt dédié lié, à décider au démarrage du chantier (phase 5).
- Les modifications génériques utiles à tous (corrections, performance) peuvent être proposées au projet d'origine.
