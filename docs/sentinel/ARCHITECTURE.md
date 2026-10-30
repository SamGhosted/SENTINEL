# SENTINEL – Architecture

> Statut : **brouillon v0.1** – octobre 2026
> Référence : *SENTINEL – Cahier des charges version 2*.
> GHOST a son propre document : [`docs/ghost/ARCHITECTURE.md`](../ghost/ARCHITECTURE.md). Les deux systèmes sont séparés et ne communiquent que par API (CdC §5.1).

Ce document couvre l'architecture d'ensemble de SENTINEL, avec un accent sur trois sujets dont dépend la promesse centrale du projet :

1. la **sécurité des messages** (confidentialité, intégrité, authenticité) ;
2. le **réseau maillé** (communiquer sans opérateur) ;
3. les **alertes signées** (aucune fausse alerte, même hors connexion).

---

## 1. Principes qui contraignent l'architecture

| Principe (CdC §1.2) | Conséquence technique |
|---|---|
| Autonomie maximale | les fonctions essentielles tournent sur le téléphone, sans serveur |
| Hors connexion structurant | données locales d'abord, synchronisation opportuniste |
| Légèreté | cœur natif compact, pas de moteur 3D ni de gros modèle IA par défaut |
| Fiabilité, zéro fausse alerte | toute alerte officielle est signée et vérifiée localement |
| Confidentialité | chiffrement de bout en bout, métadonnées minimisées |
| Portée mondiale | socle commun + paquets pays signés |
| Protocoles reconnus et audités (§4.9) | **aucune cryptographie inventée** : uniquement des primitives et protocoles standardisés, via des bibliothèques auditées |

---

## 2. Vue d'ensemble

```
┌─────────────────────────── Téléphone ────────────────────────────┐
│                                                                  │
│  Interfaces des modules (ALERT, MAP, PREPARE, ACADEMY, FITNESS,  │
│  COMMUNICATE, AI, COMMUNITY, EYE)  ─ UI native légère            │
│                                │                                 │
│  ┌─────────────────── Cœur SENTINEL (partagé) ────────────────┐  │
│  │ Identité & clés │ Messagerie E2E │ Vérif. alertes          │  │
│  │ Stockage chiffré │ Paquets pays │ Synchro │ Index IA local │  │
│  └───────────────────────┬────────────────────────────────────┘  │
│                          │                                       │
│  ┌──────────── Transports ┴───────────────────────────────────┐  │
│  │ Internet │ Bluetooth LE │ Wi-Fi Direct / Aware │ LoRa (opt.)│  │
│  └────────────────────────────────────────────────────────────┘  │
└──────────────────────────────────────────────────────────────────┘
            │ (quand une connexion existe)
            ▼
┌──────────────────────── Services SENTINEL ───────────────────────┐
│ Comptes │ Ingestion alertes (CAP) & signature │ Contenus/ACADEMY │
│ Fabrique de paquets pays │ Relais Internet de messages (chiffrés)│
│ Synchronisation │ IA connectée │ Modération COMMUNITY │ EYE        │
└──────────────────────────────────────────────────────────────────┘
            │ API publique uniquement
            ▼
         GHOST (infrastructure séparée)
```

Le **cœur SENTINEL** est une bibliothèque unique, partagée par Android, iOS et ordinateur. Toute la cryptographie, le protocole maillé et le stockage y vivent, une seule fois. Les interfaces restent fines.

Les serveurs ne sont **jamais indispensables** aux fonctions essentielles : ils accélèrent (relais Internet, synchronisation, mises à jour), mais tout ce qui est vital fonctionne sans eux.

---

## 3. Sécurité des messages

### 3.1 Garanties visées

| Garantie | Signification pour l'utilisateur | Mécanisme |
|---|---|---|
| Confidentialité | seul le destinataire peut lire | chiffrement de bout en bout |
| Intégrité | un message modifié, même d'un caractère, est rejeté | chiffrement authentifié (AEAD) |
| Authenticité | on sait qui a écrit | clés d'identité vérifiées, signatures |
| Anti-rejeu | un ancien message ne peut pas être renvoyé pour tromper | identifiants uniques, compteurs |
| Confidentialité persistante | une clé volée aujourd'hui ne révèle pas les messages passés | renouvellement continu des clés |
| Sécurité post-compromission | après un piratage, la sécurité se rétablit | renouvellement continu des clés |
| Résistance post-quantique | protection contre les futurs ordinateurs quantiques | échange de clés hybride classique + ML-KEM |

Limites documentées (CdC §4.9) : un téléphone compromis ou déverrouillé expose ses messages ; un destinataire peut divulguer ce qu'il reçoit ; certaines métadonnées restent observables (§4.5).

### 3.2 Briques retenues

Aucune primitive n'est écrite à la main.

| Usage | Choix | Statut |
|---|---|---|
| Échange de clés | X25519 + **ML-KEM-768** (hybride) | standards IETF / NIST FIPS 203 |
| Signatures | Ed25519 (+ ML-DSA pour les clés racines à longue durée de vie) | standards IETF / NIST FIPS 204 |
| Chiffrement authentifié | ChaCha20-Poly1305 (ou AES-256-GCM si accélération matérielle) | standard IETF |
| Conversations à deux | double ratchet avec établissement hybride post-quantique (modèle PQXDH de Signal) | protocole publié et analysé |
| Groupes (familles, cercles) | **MLS** (RFC 9420) | standard IETF |
| Stockage local | base chiffrée, clé protégée par le coffre matériel du téléphone (Android Keystore, Secure Enclave) | |

### 3.3 Identité et vérification des clés

- Chaque utilisateur possède une **clé d'identité** générée sur son téléphone. Elle ne le quitte jamais en clair.
- Le compte serveur est optionnel. L'identité dans le réseau maillé, c'est la clé, pas un numéro de téléphone.
- **Vérification en personne** : deux personnes scannent mutuellement un QR code. Cela échange les clés d'identité et un premier lot de clés de session, ce qui permet ensuite de s'écrire **sans aucun serveur**.
- **Numéro de sécurité** affiché pour chaque contact, comparable à voix haute. Un changement de clé d'un contact est signalé clairement.
- Plusieurs appareils par personne : chaque appareil a sa clé, liée à l'identité par une signature.

### 3.4 Groupes hors connexion

MLS suppose normalement un serveur qui ordonne les changements de membres. En mode maillé, deux changements simultanés peuvent entrer en conflit. Règle retenue :

- l'envoi de messages dans un groupe fonctionne partout ;
- les **ajouts et retraits de membres** sont réservés au créateur du groupe (ou à un administrateur désigné), ce qui évite les conflits ;
- si deux changements se croisent malgré tout, le groupe garde l'état le plus récent signé par l'administrateur et resynchronise les autres.

C'est un point à valider par le prototype (§10).

---

## 4. Réseau maillé

### 4.1 Principe

Chaque téléphone SENTINEL peut **stocker, porter et transmettre** des messages chiffrés pour les autres (« stocker puis transmettre »). Un message progresse d'appareil en appareil, même si la chaîne n'est pas continue au même moment : un téléphone qui se déplace transporte les messages.

Les relais transportent des **colis scellés** : ils ne peuvent ni les lire, ni les modifier, ni en fabriquer de faux (§3).

### 4.2 Transports

| Transport | Portée typique | Android | iOS | Remarque |
|---|---|---|---|---|
| Bluetooth LE | 10–50 m | oui | oui, **limité en arrière-plan** | seul lien commun Android ↔ iPhone |
| Wi-Fi Direct / Wi-Fi Aware | 50–100 m | oui | non | débit élevé entre Android |
| Multipeer Connectivity | 50–100 m | non | oui | entre appareils Apple uniquement |
| LoRa (boîtier optionnel) | 1–10 km | via Bluetooth | via Bluetooth | réglementation radio par pays (§6.3) |
| Internet | illimitée | oui | oui | relais serveur, messages toujours chiffrés |

**Risque principal du projet** : iOS restreint fortement le Bluetooth quand l'application n'est pas au premier plan. Un iPhone relaiera beaucoup moins qu'un Android. Les attentes doivent être honnêtes, et le prototype (§10) doit mesurer ce qui est réellement atteignable avant de construire le reste.

### 4.3 Acheminement

- Chaque message a un identifiant unique, une **durée de vie** et un **nombre maximal de sauts**. Passé l'un ou l'autre, il est détruit.
- Diffusion contrôlée : un appareil ne transmet un message qu'aux voisins qui ne l'ont pas déjà, et un nombre limité de copies circule (de type *spray and wait*), pour économiser batterie et bande passante.
- **Priorités** : alertes officielles signées > SOS > messages familiaux > autres messages > contenus (paquets).
- L'adresse du destinataire est un **identifiant pseudonyme qui change régulièrement**, connu de lui seul et de ses contacts. Les relais ne savent ni qui écrit, ni à qui.
- Les identifiants Bluetooth diffusés par le téléphone changent régulièrement, pour empêcher de suivre une personne à la trace.

### 4.4 Statuts honnêtes (CdC §4.8 C)

| Statut | Condition |
|---|---|
| En attente | aucun relais disponible |
| En cours | transmis à au moins un relais |
| Reçu par un relais | un relais a confirmé la réception |
| **Livré** | **accusé de réception chiffré et signé par le destinataire** reçu en retour |
| Échec | durée de vie expirée sans livraison |

« Livré » n'est jamais affiché sans cet accusé signé.

### 4.5 Métadonnées

Ce qu'un relais peut observer : qu'un appareil SENTINEL est à portée, la taille et l'heure des messages qu'il relaie. Ce qu'il ne voit pas : le contenu, l'expéditeur, le destinataire réel. Pour limiter les déductions par la taille, les messages sont **complétés à des tailles fixes**.

### 4.6 Anti-abus

- Limite de débit par clé d'expéditeur et par voisin.
- File de relais bornée en taille, avec éviction des messages les moins prioritaires et les plus anciens.
- Un appareil qui inonde le réseau est mis en quarantaine localement par ses voisins.
- Les alertes ne peuvent pas être forgées (§5) : un abus de ce type est impossible, pas seulement limité.

### 4.7 Batterie

- **Mode relais réglable** : actif, économe, désactivé.
- Coupure automatique du relais sous un seuil de batterie (par défaut 20 %), sauf pour les alertes et SOS.
- Balayage Bluetooth par intervalles plutôt qu'en continu.

---

## 5. Alertes signées

### 5.1 Le problème

Sans serveur, rien n'empêche techniquement quelqu'un d'injecter un message qui ressemble à une alerte. En mode maillé, il se propagerait de téléphone en téléphone. C'est l'inverse de l'objectif « zéro fausse alerte ».

### 5.2 Chaîne de confiance

```
Clé racine SENTINEL (hors ligne, coffre matériel, cérémonie de génération)
   │ signe
   ▼
Clés émettrices, par pays et par source, à durée de vie courte
(publiées dans les paquets pays)
   │ signent
   ▼
Alertes (format Common Alerting Protocol)
```

- La **clé racine** est générée lors d'une cérémonie documentée, conservée hors ligne dans un coffre matériel, et ne sert qu'à signer les clés émettrices. Elle est signée à la fois en Ed25519 et en ML-DSA (longue durée de vie, donc préparée au post-quantique).
- Chaque **clé émettrice** est limitée à un pays, une zone et un type de source. Une clé française ne peut pas signer une alerte valide pour le Japon.
- Les alertes des flux officiels (CAP) sont ingérées par les services SENTINEL, vérifiées, puis signées par la clé émettrice correspondante. La référence à la source d'origine est conservée. Si l'autorité signe elle-même ses alertes, sa signature est conservée et vérifiée aussi.

### 5.3 Affichage sur le téléphone

| Ce que l'app vérifie | Affichage |
|---|---|
| signature valide, clé émettrice valide pour cette zone, non expirée, non révoquée | **Alerte officielle** |
| signée par un utilisateur identifié | **Signalement communautaire non vérifié** |
| signature absente ou invalide | rejetée, jamais affichée, jamais relayée |

La vérification est **entièrement locale** : elle marche hors connexion.

### 5.4 Révocation

Une liste de révocation signée circule dans les paquets pays **et** dans le réseau maillé, avec la priorité des alertes. Les clés émettrices ont une durée de vie courte (par défaut 90 jours), ce qui limite l'impact d'une clé compromise même si la révocation tarde.

### 5.5 Relation avec les canaux officiels

SENTINEL **complète** les systèmes nationaux diffusés directement sur les téléphones (FR-Alert, EU-Alert, WEA…), il ne les remplace pas. Il apporte ce qu'ils ne donnent pas : la conduite à tenir, la carte, la préparation, et la propagation hors réseau.

À réception d'une alerte officielle de gravité élevée pour la zone de l'utilisateur, l'application propose de passer en **mode urgence** (CdC §9).

---

## 6. Paquets pays

### 6.1 Contenu

Numéros d'urgence, autorités, sources d'alertes et leurs clés émettrices, recommandations, réglementation, langues, cartes de la région, contenus ACADEMY localisés, base documentaire de l'IA.

### 6.2 Distribution

- Chaque paquet a un **manifeste signé** (version, empreinte de chaque fichier).
- Mises à jour **par différences** : seuls les morceaux modifiés sont téléchargés.
- **Partage de pair à pair** : un voisin peut transmettre un paquet à jour par Wi-Fi Direct ou Bluetooth. Comme le manifeste est signé, n'importe quel téléphone peut servir de source sans risque de falsification.
- Refus de tout retour à une version antérieure.
- La date de dernière mise à jour est toujours affichée (CdC §7).

### 6.3 Réglementation radio

Le paquet pays décrit les bandes et limites d'émission autorisées pour le LoRa (par exemple, en Europe, la bande 868 MHz et un temps d'émission limité à 1 %). L'application configure le boîtier en conséquence et refuse les réglages illégaux pour le pays.

---

## 7. Modules sur le téléphone

### 7.1 MAP

- Cartes vectorielles hors ligne : **MapLibre** + fichiers **PMTiles** (une région entière dans un seul fichier, intégré aux paquets).
- Couches : abris, établissements de santé, secours, points d'eau, zones affectées. Données issues d'OpenStreetMap et des sources officielles du pays.
- Itinéraires hors ligne simples, avec rappel que les consignes officielles priment.

### 7.2 EYE

- Sur le téléphone : vue simple des événements en cours dans la zone, avec **indice de confiance et date de fraîcheur** pour chaque donnée.
- **Vue avancée** optionnelle, sur navigateur et appareils capables : intégration d'un fork de *gods-eye-view* (globe 3D, licence MIT). Modifications prévues :
  - retrait ou désactivation des couches qui permettent de suivre des personnes ou d'accéder à des caméras privées (CdC §4.2 : EYE surveille des événements, jamais des personnes) ;
  - ajout des indices de confiance et de fraîcheur ;
  - respect des conditions d'utilisation de chaque source de données ;
  - pilotage possible par SENTINEL AI via son serveur MCP.
- La vue avancée dépend d'Internet et de clés d'API : elle n'est jamais nécessaire aux fonctions essentielles.

### 7.3 AI

Deux niveaux, pour respecter la légèreté :

1. **Pour tous** : recherche locale dans la base documentaire préchargée. Les réponses citent leurs sources. Très léger, et ne peut pas inventer de protocole médical.
2. **Optionnel** : petit modèle génératif embarqué, téléchargé uniquement sur les appareils capables (taille de l'ordre du gigaoctet), toujours ancré dans la base documentaire.

Dans les deux cas : distinction faits / hypothèses, limites affichées, redirection prioritaire vers les secours en cas d'urgence vitale (CdC §4.10).

### 7.4 PREPARE

- Plan familial partagé entre les membres d'une famille, modifiable hors connexion par chacun.
- Fusion automatique des modifications à la reconnexion grâce à des structures de données conçues pour ça (CRDT), sans conflit à résoudre à la main.
- Données synchronisées chiffrées de bout en bout entre membres : le serveur ne lit pas le plan.

### 7.5 ACADEMY, FITNESS

- Contenus téléchargés par paquets, consultables hors ligne.
- Chaque contenu porte un responsable, une date de validation et une date de révision (CdC §4.5).
- Progression stockée localement et synchronisée.

### 7.6 COMMUNITY

- Nécessite une connexion (modération humaine et automatique côté serveur).
- En mode maillé, seuls les signalements locaux circulent, toujours marqués « non vérifié ».

### 7.7 Accessibilité

- Mode urgence : gros boutons, fort contraste, fonctions vitales seulement.
- Lecture audio des contenus essentiels par synthèse vocale hors ligne.
- Objectif WCAG 2.2 AA, langues de droite à gauche prises en charge.

---

## 8. Mineurs

- Comptes mineurs rattachés à un compte parent.
- En mode maillé, un compte mineur n'échange des messages **qu'avec son groupe familial**, dont les clés ont été établies par les parents (vérification en personne). Sans serveur pour vérifier les âges, c'est la seule façon de garantir « pas de messagerie privée entre adultes et mineurs » (CdC §2.1).
- Espaces jeunesse de COMMUNITY uniquement en ligne, avec modération renforcée.

---

## 9. Services côté serveur

| Service | Rôle | Données sensibles |
|---|---|---|
| Comptes | authentification, liens parent/enfant, appareils | minimales |
| Ingestion des alertes | lecture des flux CAP, vérification, signature | aucune donnée utilisateur |
| Fabrique de paquets | construction et signature des paquets pays | aucune |
| Relais de messages | dépôt et retrait de messages chiffrés | contenu illisible, métadonnées minimisées, purge rapide |
| Synchronisation | sauvegarde chiffrée de bout en bout | illisible pour le serveur |
| Contenus | ACADEMY, FITNESS, base documentaire | publiques |
| IA connectée | réponses enrichies quand une connexion existe | questions non conservées par défaut |
| COMMUNITY | publications, modération | publiques ou de groupe |
| EYE | agrégation des sources d'événements | aucune donnée de personnes |

Les clés de signature (racine et émettrices) sont isolées dans un environnement dédié, séparé du reste de l'infrastructure.

---

## 10. Prototype de faisabilité du réseau maillé

Le CdC place le réseau maillé en phase 4. Comme c'est le cœur de l'autonomie et le plus gros risque technique, un **prototype est avancé aux phases 1–2**.

Objectifs mesurés sur de vrais téléphones :

- portée réelle d'un saut (Bluetooth, Wi-Fi Direct) en intérieur, en extérieur, en ville ;
- comportement en arrière-plan sur iOS et sur plusieurs marques Android (certaines coupent les applications en arrière-plan de façon agressive) ;
- taux de livraison et délai sur une chaîne de 5 à 10 téléphones ;
- consommation de batterie sur une journée en mode relais ;
- échanges Android ↔ iPhone ;
- comportement des groupes MLS quand des changements de membres se croisent (§3.4).

Avant de développer notre propre protocole, évaluer les projets open source existants : **Briar**, **Meshtastic** (déjà basé sur LoRa), **Reticulum**. Les failles de chiffrement trouvées dans le maillage de Bridgefy sont un retour d'expérience utile.

Les résultats décident de l'ambition affichée aux utilisateurs.

### 10.1 Simulateur logiciel

Les téléphones ne s'émulent pas de façon réaliste pour le maillé, et le développement se fait sans Mac ([D10](../DECISIONS.md#d10--simulateur-logiciel-du-réseau-maillé)). Le cœur Rust sépare donc la logique (chiffrement, acheminement, alertes, paquets) du transport radio, derrière une interface commune. Un **simulateur** branche un transport virtuel à la place de la radio et fait tourner des centaines de téléphones virtuels :

- portée, perte de paquets, déplacements, appareils qui s'éteignent ;
- attaquants : fausses alertes, messages modifiés, inondation, rejeu ;
- mesures : taux de livraison, délai, nombre de copies en circulation, résistance aux attaques.

Le simulateur valide l'essentiel du système sans matériel. Les mesures radio (portée réelle, arrière-plan, batterie) se font ensuite sur de vrais téléphones.

---

## 11. Modèle de menace

| Menace | Contre-mesure |
|---|---|
| Relais qui lit ou modifie un message | chiffrement de bout en bout authentifié (§3) |
| Usurpation d'un contact | vérification des clés en personne, alerte au changement de clé |
| Fausse alerte injectée dans le réseau | alertes signées, vérification locale (§5) |
| Clé émettrice volée | portée limitée par pays/zone, durée de vie courte, révocation |
| Clé racine volée | hors ligne, coffre matériel, utilisation rare et cérémoniale |
| Suivi d'une personne par ses émissions Bluetooth | identifiants qui changent régulièrement |
| Analyse du trafic (qui parle à qui) | identifiants pseudonymes, tailles fixes, pas d'expéditeur visible |
| Inondation du réseau | limites de débit, files bornées, quarantaine locale |
| Paquet pays falsifié | manifeste signé, anti-retour arrière |
| Téléphone volé | stockage chiffré, clé dans le coffre matériel, effacement à distance si connecté |
| Serveur SENTINEL compromis | il ne détient ni contenus lisibles ni clés privées des utilisateurs ; les clés de signature sont isolées |

---

## 12. Choix techniques proposés (à valider)

| Sujet | Proposition | Raison |
|---|---|---|
| Cœur partagé | **Rust**, exposé à Kotlin et Swift (UniFFI) | une seule implémentation de la crypto et du protocole, sûreté mémoire, binaire compact |
| Interfaces mobiles | **natives** : Kotlin/Jetpack Compose (Android), SwiftUI (iOS) | le Bluetooth en arrière-plan, la batterie et les fonctions système exigent l'accès natif le plus fin |
| Alternative interfaces | Flutter au-dessus du cœur Rust | une seule base d'interface, au prix d'un contrôle système moins direct |
| Ordinateur / web | application web progressive pour les fonctions hors maillé | aucun installateur, légère |
| MLS | OpenMLS (Rust) | implémentation open source de la RFC 9420 |
| Primitives crypto | bibliothèques auditées (par exemple aws-lc-rs, libsodium) | pas d'implémentation maison |
| Stockage local | SQLite chiffré | léger, fiable, éprouvé sur mobile |
| Synchronisation des plans | CRDT (par exemple Automerge) | fusion hors connexion sans conflit |
| Cartes | MapLibre + PMTiles | vectoriel, hors ligne, léger |
| Backend | **Go** + PostgreSQL + stockage objet pour les paquets | cohérent avec GHOST, simple à exploiter |

---

## 13. Feuille de route ajustée

| Phase (CdC §15) | Ajustement |
|---|---|
| 1 – Cadrage | + **prototype de faisabilité du maillé** (§10) + cérémonie de génération de la clé racine |
| 2 – MVP SENTINEL | + alertes signées dès le départ, cœur Rust avec stockage chiffré et paquets pays signés |
| 3 – Pilote terrain | + mesures réelles de livraison en mode dégradé |
| 4 – Communication | messagerie E2E complète, groupes MLS, **audit cryptographique externe** avant ouverture au public, option LoRa |
| 5 – Intelligence | EYE avancé avec le fork de gods-eye-view, IA locale en deux niveaux |
| 6 à 8 | inchangées (GHOST et mondialisation) |

---

## 14. Critères d'acceptation

- Un message modifié en transit est rejeté par le destinataire.
- Un relais ne peut pas déchiffrer un message qu'il transporte.
- Une alerte non signée, mal signée, expirée ou signée par une clé d'une autre zone n'est jamais affichée comme officielle, ni relayée.
- La vérification d'une alerte fonctionne en mode avion.
- « Livré » n'apparaît qu'après réception de l'accusé signé du destinataire.
- Deux personnes qui se sont vérifiées par QR code peuvent s'écrire sans aucun serveur.
- Un compte mineur ne peut pas recevoir de message d'une clé hors de son groupe familial.
- Un paquet pays reçu d'un voisin et altéré est refusé.
- Le relais se coupe sous le seuil de batterie configuré, sauf pour les alertes et SOS.
- L'application démarre et reste fluide sur un appareil ancien de référence (à définir).

---

## 15. Décisions ouvertes

1. Interfaces natives ou Flutter au-dessus du cœur Rust ?
2. Appareils de référence « anciens et modestes » pour les tests de légèreté (modèles et versions de système).
3. Pays pilote.
4. Organisation de la cérémonie de clé racine (qui détient quoi, combien de personnes nécessaires pour l'utiliser).
5. Choix du cabinet d'audit cryptographique et calendrier de l'audit.
6. Adoption d'un protocole maillé existant (Briar, Meshtastic, Reticulum) ou développement propre, selon les résultats du prototype.
