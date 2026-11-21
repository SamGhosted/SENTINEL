# Feuille de route

Base : feuille de route du cahier des charges (§15), ajustée par les [décisions](DECISIONS.md) du 30 octobre 2026.

## Phases

| Phase | Contenu | Objectif | Ajustements |
|---|---|---|---|
| **1 – Cadrage** | vision, MVP, budget, indicateurs, étude juridique multi-pays | projet pilotable | + architecture (fait), + **prototype du réseau maillé** et simulateur (D8, D10), + cérémonie de clé racine en coffre logiciel (D11) |
| **2 – MVP SENTINEL** | comptes, ACADEMY, plan familial, hors ligne, alertes | premiers utilisateurs | + alertes signées dès le départ (D6), cœur Rust avec stockage chiffré et paquets pays signés |
| **3 – Pilote terrain** | tests réels, exercices, communication dégradée | preuve d'usage | + mesures réelles de livraison en mode dégradé |
| **4 – Communication** | réseau maillé renforcé, chiffrement audité, option LoRa | autonomie | messagerie E2E complète, groupes MLS, **audit cryptographique externe** avant ouverture au public |
| **5 – Intelligence** | EYE agrégateur, IA connectée puis locale | valeur ajoutée | + vue avancée EYE avec le fork de gods-eye-view (D7), IA en deux niveaux |
| **6 – GHOST initial** | Discovery, Mapping, Vulnerability, conformité | revenus pro | + qualité des résultats, inventaire crypto et post-quantique (D4). Le **noyau GHOST v0** démarre dès la phase 1, en parallèle (D14) |
| **7 – GHOST avancé** | pentest encadré, SOC, forensics, remédiation | montée en gamme | + conduite des tests actifs avant L3, vérification de la détection, graphe des identités (D4) |
| **8 – Mondialisation** | paquets pays, langues, audits, passage à l'échelle | déploiement mondial | inchangée |

## Premiers chantiers

Démarrage en attente du feu vert du porteur de projet (D14) :

1. **Cœur Rust SENTINEL** : identité et clés, messages chiffrés et authentifiés, alertes signées, acheminement maillé, stockage chiffré, tests automatisés.
2. **Simulateur du réseau maillé** : centaines de téléphones virtuels, portée, déplacements, pannes, attaquants (fausses alertes, inondation). Mesures : taux de livraison, délai, résistance aux attaques.
3. **Noyau GHOST v0** (Go) : mandats, preuves de propriété, point de décision (Cedar), registre d'audit chaîné et signé, outil de vérification client, coupe-circuit.

## Estimations

Ordres de grandeur en temps calendaire, avec un développement assisté par IA et plusieurs chantiers en parallèle. Le code n'est pas le facteur limitant : ce sont les tests sur matériel réel, les audits, la validation des contenus, le juridique et les tests terrain.

| Étape | Durée estimée | Facteur limitant |
|---|---|---|
| Prototype et simulateur du maillé | 4–8 semaines | tests sur vrais téléphones pour la couche radio |
| MVP SENTINEL | 3–5 mois | rédaction et validation des contenus |
| Noyau GHOST v0 | 1–2 mois, en parallèle | conception, tests |
| Pilote terrain | 2–3 mois | testeurs, mesures réelles |
| Messagerie E2E complète + maillé + audit | 4–6 mois | audit externe (4–8 semaines) et corrections |
| GHOST initial | 2–3 mois | lab de test, modèle de mandat validé |
| GHOST avancé | 4–6 mois | tests en conditions réelles, qualification |

**Total** : environ 5–7 mois pour un MVP SENTINEL crédible avec le noyau GHOST, 18–24 mois pour l'ensemble du cahier des charges.

## Repoussé volontairement à la fin

Voir [Besoins externes](BESOINS-EXTERNES.md) : hébergement, comptes Apple et Google Play, cartes LoRa, coffre matériel, audit cryptographique, validation médicale, juridique, tests terrain.

## Avancement du code SENTINEL

Tenu à jour à chaque chantier fusionné (voir [Développement](sentinel/DEVELOPPEMENT.md)).

| Chantier | Branche | État |
|---|---|---|
| 1. Structure du dépôt (workspace Rust + module Go + CI) | `sentinel/structure` | fait |
| 2. Identité et clés (Ed25519, ML-DSA-65, X-Wing hybride), stockage SQLCipher + coffre | `sentinel/identity-store` | fait (coffres matériels : couche native, hors de portée) |
| 3. Alertes signées (chaîne racine → émetteurs → CAP, révocation, registre local, critères §14) | `sentinel/signed-alerts` | fait (cérémonie de clé racine : hors de portée) |
| 4. Messagerie E2E (Olm + établissement PQ, accusés signés, QR, numéros de sécurité, changement de clé, groupes MLS admin) | `sentinel/messaging` | fait (persistance complète, groupes MLS compris : voir `sentinel/mls-persistence` ; audit externe : hors de portée) |
| 5. Réseau maillé, logique (store-carry-forward, spray-and-wait, priorités, anti-abus, pseudonymes, batterie) | `sentinel/mesh` | fait (radios réelles : hors de portée) |
| 6. Simulateur du maillé (centaines de nœuds, mobilité, pannes, acteurs non autorisés, mesures) + évaluation Briar/Meshtastic/Reticulum | `sentinel/simulator` | fait (mesures radio réelles : hors de portée) |
| 7. Paquets pays (manifeste signé, différences, pair à pair vérifié, anti-retour, date, règles LoRa) | `sentinel/country-packs` | fait (valeurs réglementaires : validation juridique hors de portée) |
| 8. Comptes mineurs (liste familiale signée par les parents, appliquée dans les deux sens) + façade `sentinel-core` | `sentinel/minors` | fait (validation juridique : hors de portée) |
| 9. Backend Go + PostgreSQL (ingestion CAP + signataire isolé, fabrique de paquets, relais aveugle, comptes, synchronisation E2E) + outil `sentinel-keytool` + test d'interopérabilité Go↔Rust | `sentinel/backend` | fait (déploiement, coffre matériel : hors de portée) |
| 10a. Logique des modules (PREPARE CRDT, ACADEMY/FITNESS, AI niveau 1, EYE simple, COMMUNITY, MAP/PMTiles) | `sentinel/modules` | fait (vue avancée EYE : voir `sentinel/eye-globe` et `sentinel/eye-advanced-fork` ; contenus et validation médicale : hors de portée) |
| 10b. PWA : mode urgence, accessibilité (test WCAG 2.2 automatisé), RTL, hors connexion, alertes en refus par défaut | `sentinel/pwa` | fait (audit d'accessibilité humain : hors de portée) |
| Initiative : durcissement (voisins bornés, cache de certificats, limitation de débit serveur) + synthèse de revue de sécurité | `sentinel/hardening` | fait |
| Initiative : surface UniFFI (Kotlin/Swift) du cœur | `sentinel/ffi` | fait (compilation Android/iOS : avec les interfaces natives) |
| Initiative : persistance de l'état de la messagerie dans la base chiffrée | `sentinel/msg-persistence` | fait (groupes MLS : stockage en mémoire) |
| Correctif : listes de révocation relayées dans le maillé avec la priorité des alertes (§5.4) | `sentinel/mesh-revocations` | fait |
| Initiative : test de bout en bout (QR → message → maillé → relais → accusé signé) + tableau des critères §14 | `sentinel/e2e-acceptance` | fait |
| Reste : manifestes de paquets dans la base chiffrée, dédoublonnage des SOS | `sentinel/residual-fixes` | fait |
| Reste : échange chiffré des clés de boîte aux lettres (étiquettes secrètes dès la première réponse) | `sentinel/mailbox-keys` | fait |
| Reste : preuve de possession pour retirer du relais Internet (serveur Go + client Rust + interopérabilité) | `sentinel/relay-claims` | fait |
| Reste : persistance des groupes MLS dans la base chiffrée | `sentinel/mls-persistence` | fait |
| Reste : agrégateur EYE côté serveur (USGS sans clé, NASA FIRMS avec clé optionnelle, mode simulé) | `sentinel/eye-aggregator` | fait (globe : voir `sentinel/eye-globe`) |
| Reste : plusieurs appareils par personne ; correctif de fusion du plan familial (genèse déterministe) | `sentinel/multi-device` | fait (synchronisation et rattrapage de l'historique : voir `sentinel/own-device-sync` et `sentinel/history-catch-up`) |
| Reste : jobs CI Android/iOS (non bloquants, à valider au premier passage) ; interface `AuthorityVerifier` (XML-DSig) | `sentinel/mobile-ci-authority` | fait (vérificateur XML-DSig : voir `sentinel/authority-xmldsig`) |
| Reste : copie des messages envoyés vers ses propres appareils | `sentinel/own-device-sync` | fait (rattrapage : voir `sentinel/history-catch-up`) |
| 11a. Application Android native (Kotlin/Compose) au-dessus du cœur : façade `SentinelDevice` + coffre Keystore, alertes, mode urgence, carte hors ligne, messagerie, plan, aide, maillé BLE ; tests JVM bloquants | `sentinel/android-app` | fait (APK construit, lint et tests d'interface : voir `sentinel/mobile-builds`, `sentinel/android-ui-tests` ; tests sur téléphones, Google Play : hors de portée) |
| 11b. Ossature iOS (SwiftUI) : paquet `SentinelKit` + tests XCTest, app SwiftUI (alertes, mode urgence, carte, messages, plan, aide), coffre Secure Enclave, radio CoreBluetooth, XCFramework, job CI macOS | `sentinel/ios-app` | fait pour `SentinelKit` (compilé et testé sous Linux, job bloquant `ios-core`) ; app SwiftUI écrite (compilation : job macOS à valider, aucun Mac dans la session ; build signé, App Store : hors de portée) |
| Vérificateur XML-DSig des flux des autorités (goxmldsig isolé, certificats épinglés par flux, SHA-2, une seule référence, document vérifié seul ingéré) | `sentinel/authority-xmldsig` | fait (audit externe de la bibliothèque : hors de portée) |
| Historique des conversations dans la base chiffrée + rattrapage d'un appareil ajouté (contacts puis historique, chiffrés, seulement entre ses appareils) ; exposé aux apps | `sentinel/history-catch-up` | fait |
| PQXDH : aucune bibliothèque auditée et compatible ; composition Olm + HPKE X-Wing isolée (`pq_init`, interface remplaçable), liée au destinataire, tests de propriétés (clé de base jamais en clair, pas de rétrogradation, pas d'usurpation) | `sentinel/pq-init-hardening` | fait (vraie PQXDH : bloquée par l'absence de bibliothèque auditée sous licence compatible, D48) |
| EYE vue globe (orthographique hors ligne, Natural Earth, modes `off`/`simulated`/`live`, liste fermée des types, confiance et fraîcheur identiques Rust/Go/JS) | `sentinel/eye-globe` | fait (fork gods-eye-view : voir `sentinel/eye-advanced-fork`) |
| AI niveau 2 : modèle génératif embarqué facultatif (interface native), téléchargement réservé aux appareils capables, vérifié contre le paquet signé ; réponses ancrées et citées, contrôlées, urgence vitale jamais générée ; exposé aux apps | `sentinel/ai-level2` | fait (choix et évaluation du modèle, validation médicale : hors de portée) |
| Durcissement et couverture : mutations aléatoires de toutes les entrées hostiles à travers l'interface des applications, outil `sentinel-bench` (critère n°10, budget 100 ms), tableau des critères §14 et revue de sécurité mis à jour | `sentinel/hardening-coverage` | fait (mesure sur l'appareil de référence : hors de portée) |
| `govulncheck` (11 vulnérabilités de la bibliothèque standard atteintes) : passage à Go 1.26.11 et mise à jour des dépendances ; test du flux USGS réel passé | `sentinel/go-vuln-fixes` | fait |
| Construction réelle de l'APK (SDK 36, NDK r28c, lint ; correctif d'un plantage sur Android 8 ; état du maillé et mode relais dans l'app) ; `SentinelKit` compilé et testé sous Linux (Swift 6.4.2) ; scan QR par caméra sur iOS ; jobs CI `android` et `ios-core` bloquants | `sentinel/mobile-builds` | fait (lancement sur téléphone ou émulateur : hors de portée ; app SwiftUI : job macOS à valider) |
| Fork de gods-eye-view (série de correctifs sur commit épinglé) : couches de suivi refusées par défaut, routes serveur de suivi bloquées, points d'entrée masqués, couche SENTINEL events (simulée sans clé), identité SENTINEL ; 13 019 tests amont + tests SENTINEL + test navigateur ; job CI | `sentinel/eye-advanced-fork` | fait (fond photoréaliste : jeton Cesium ion à fournir) |
| Tests d'interface Android sur la JVM (Robolectric) : vrais écrans Compose au-dessus du vrai cœur ; alertes en tête de l'écran ; cibles tactiles de 48 dp minimum | `sentinel/android-ui-tests` | fait (test sur téléphone réel : hors de portée) |
| Mise à jour de l'outillage Android : AGP 9.5.1, Gradle 9.9.1, SDK 37, AndroidX et Robolectric à jour | `sentinel/androidx-update` | fait |
| Durcissement : tables de liens Bluetooth bornées (6 voisins) ; contrôle du résumé AI niveau 2 étendu aux noms de domaine et aux chiffres non latins | `sentinel/robustness-hardening` | fait |
| Équité du réassemblage des trames Bluetooth (8 trames partielles au plus par voisin) | `sentinel/mesh-fairness` | fait |
| Rapport de novembre 2026, §7 (D53) : MAP (points de secours hors ligne en évitant les zones touchées, âge des données, zones peu documentées) ; PREPARE (rappels hors connexion : kit à renouveler, plan à revoir, exercice familial) ; COMMUNITY (anti-inondation dans le maillé, corroboration par auteurs distincts) ; objets FFI `CommunityFeed`, `community_report` et rappels du plan | `sentinel/modules-report-nov` | fait (itinéraires routiers hors ligne : données de routage absentes des paquets ; interfaces mobiles des rappels et de COMMUNITY à brancher) |
| COMMUNITY dans le réseau maillé (classe 5 : diffusée, jamais vitale, signature de l'auteur vérifiée, budget par auteur) ; écrans Android : rappels du plan et signalements de proximité ; liaison iOS dans `SentinelKit` ; tests Robolectric, Kotlin, Swift | `sentinel/community-mesh-ui` | fait (localisation GPS : signalement situé près d'un point de rendez-vous ; écrans SwiftUI : sur Mac) |
| Position approximative facultative, gardée sur le téléphone (Android `ACCESS_COARSE_LOCATION` sans services Google ; iOS précision réduite) : filtrage des alertes par zone enfin alimenté, signalement « près de ma position » ; écrans SwiftUI des rappels et des signalements | `sentinel/approx-position` | fait (écrans SwiftUI et suivi de position iOS : écrits, à compiler sur un Mac ; essai sur téléphone réel hors de portée) |
| ACADEMY / FITNESS : parcours à niveaux (déblocage dans l'ordre, prochain contenu, remise à niveau selon la période du responsable) ; un niveau contenant un contenu non validé n'est jamais affiché comme acquis | `sentinel/academy-paths` | fait (affichés dans l’onglet Aide depuis `sentinel/pack-delivery`) |
| PREPARE : scénarios de la famille par situation (10 situations, dont coupures de courant et d'eau) : point de rendez-vous, contact, « qui fait quoi », fusionnés hors connexion ; rappel si un élément nommé est retiré ; écran Android (test Robolectric), liaison et écran iOS | `sentinel/prepare-scenarios` | fait (écran SwiftUI : à compiler sur un Mac) |
| Plan familial modifiable depuis les écrans : point de rendez-vous enregistré sur place (position approximative), contacts d'urgence du plan, contact à appeler dans un scénario (Android : test Robolectric ; iOS : test de liaison, écran à compiler sur un Mac) | `sentinel/plan-editing` | fait |
| Paquets pays dans les apps (D54) : téléchargement direct (HTTPS, rien d'identifiant) et partage hors ligne en un fichier `.spkb` ; vérification par le cœur quelle que soit la source ; assistant, numéros d'urgence, certificats d'émetteurs et parcours alimentés par le paquet ; Android (tests Kotlin et Robolectric), iOS (tests de liaison, écran à compiler sur un Mac) | `sentinel/pack-delivery` | fait (adresse du serveur à fixer à la construction ; essai sur téléphones réels hors de portée) |
| Contenus du paquet en usage : liste de révocation des émetteurs d'alertes appliquée ; lecture d'un contenu de parcours avec sa source et « J'ai terminé » (progression dans la base chiffrée) ; contenu non validé jamais ouvert ; APK reconstruit avec le NDK r28c (débogage et release) | `sentinel/pack-contents-use` | fait (écran SwiftUI : à compiler sur un Mac) |
| Carte hors ligne MapLibre (D55) : fond PMTiles du paquet, calques du paquet (abris, santé, eau), points de rendez-vous et position ; contraste élevé ; style 100 % local construit par le cœur ; Android 13.7.1, iOS 6.31.0 | `sentinel/maplibre-offline` | fait (rendu à essayer sur téléphone ; écran iOS : à compiler sur un Mac ; vraies cartes PMTiles à produire pour les paquets) |

## Avancement GHOST — rapport de novembre 2026 (D53)

Audit : [AUDIT-2026-11.md](AUDIT-2026-11.md). Une ligne par chantier, mise à jour à chaque fusion.

| Tâche | Branche | Statut |
|---|---|---|
| T0 — Intégration des branches `ghost/*` en attente (Go 1.26.11, SMB, LDAP, CVE par version d'OS, `idacquire`, carte réseau web) ; `gofmt` ; README à jour ; audit | `ghost/integrate-pending` | fait |
| T2/T5 — Alerte de perte de visibilité (`ghost.source.silent`, délai par source) ; délais MTTD, MTTA, MTTC, MTTR (médiane, 95e centile) dans le rapport périodique | `ghost/visibility-timings` | fait |
| T3 — Journal local d'urgence (§5.2) : arrêts inscrits quand le registre est indisponible, chaînés et signés, rapprochés au démarrage et chaque minute ; arrêt des réponses conservé après redémarrage ; reprise après rapprochement seulement ; journal altéré = démarrage refusé | `ghost/emergency-journal` | fait |
| T4 — Priorisation des vulnérabilités : CISA KEV et EPSS importés hors ligne, états « pertinente » et « exploitée ailleurs » distincts, priorités P1–P4 selon exposition et criticité, fraîcheur des sources et confiance abaissée si elles sont anciennes (`ghostd vuln -format priorities`) | `ghost/vuln-priorities` | fait |
| T6 — Capteurs authentifiés : syslog sur TLS mutuel (RFC 5425), certificat client par capteur, identité déclarée, attribut `sensor` sur chaque évènement ; agents existants (Fluent Bit, OpenTelemetry Collector) pour la file disque | `ghost/sensor-mtls` | fait |
| T7/T8 — Criticité des hôtes dans les réponses (critique : jamais automatique ; fragile : aucune réponse sur l'hôte) ; correspondance B0–B4 ↔ L1–L5 ; exporteur OCSF 1.3 sans perte silencieuse (`blue query -format ocsf`) | `ghost/ocsf-criticality` | fait |
| T9 — Assistant d'analyse (`ghostd blue analyze`) : faits, hypothèses avec confiance, inconnues, contradictions, recommandations par GHOST RESPONSE seulement ; journaux traités comme données non fiables (consignes signalées, sans effet) ; moteur déterministe, interface pour un modèle local ancré dans les faits | `ghost/analysis-assistant` | fait |
| T10 — Les 12 scénarios de validation du §10.1 en tests nommés (`go test ./internal/ctl -run Scenario`) ; règle de détection du chiffrement massif (`file.mass-change.host`, T1486) ; documents du §11 : index Blue Team (B0–B4 ↔ L1–L5), modèle de menace, mode de fonctionnement de l'IA, essais et mesures, exploitation et reprise | `ghost/scenarios-docs` | fait |
| Quarantaine consultable des enregistrements refusés (§4.2) : extrait échappé pour les refus de forme, empreinte seulement hors périmètre, rien pour les déluges et les rejeux ; lecture cloisonnée par client et journalisée (`ghostd blue quarantine`) | `ghost/ingest-quarantine` | fait |
| Supervision Prometheus : `ghostd blue metrics` (santé, compteurs par source et par raison, file des alertes) au format texte, écrit d'un coup pour le collecteur `textfile` ; aucun port d'écoute ajouté | `ghost/prometheus-metrics` | fait (branchement à une supervision réelle : à l'installation) |
| Import de règles Sigma (`ghostd blue sigma`, hors ligne) : traduction exacte ou refus motivé, jamais d'approximation ; sources GHOST et journal de sécurité Windows ; exclusions `and not` ; test à données aléatoires | `ghost/sigma-import` | fait (sous-ensemble : la plupart des règles publiques demandent des champs que GHOST ne porte pas encore) |

