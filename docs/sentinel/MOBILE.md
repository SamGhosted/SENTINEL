# SENTINEL – Applications mobiles natives

> Code : `sentinel/mobile/android` (Kotlin, Jetpack Compose) et `sentinel/mobile/ios` (SwiftUI). Cœur : `sentinel/crates/sentinel-ffi` (UniFFI). Décisions : D39, D45.

## Principe

Les applications sont de **fines couches natives** au-dessus du cœur Rust. Tout ce qui touche à la sécurité s'exécute dans le cœur :

- vérification **locale** des alertes (hors connexion) ;
- chiffrement de bout en bout et accusés signés ;
- SOS signés ;
- stockage chiffré.

Le code natif s'occupe de l'écran, de la radio (Bluetooth LE) et du coffre matériel, et ne manipule que des octets opaques.

## Android

| Module | Contenu | Vérification |
|---|---|---|
| `:core` (Kotlin/JVM) | liaisons UniFFI générées à la compilation (jamais commitées) ; `AlertFeed` (refus par défaut, exercices toujours étiquetés, alertes expirées retirées) ; `MeshController` (pilote du nœud maillé : trames → radio, alertes → vérificateur, SOS → contrôle de signature et dédoublonnage, messages → déchiffrement et accusé renvoyé par le maillé) ; `Conversations` ; `UrgencyMode` ; `FrameChunker` (découpage des trames à la taille BLE) | `gradle :core:test` : tests JUnit sur la JVM contre le vrai cœur, avec des clés de test générées à l'exécution par `sentinel-keytool dev-ceremony` / `dev-alert` |
| `:app` (Compose) | écrans Alertes, Carte hors ligne, Messages (QR, numéro de sécurité, statuts), Plan familial, Aide (AI niveau 1) ; **mode urgence** (noir/jaune, gros boutons, appel 112, SOS, consigne de l'alerte, point de rendez-vous) ; `KeystoreVault` (Android Keystore AES-256-GCM, StrongBox si disponible) ; `BleRadio` (GATT serveur + client, aucun nom annoncé) ; `MeshService` (service au premier plan, minuterie, batterie) | job CI `android` (non bloquant jusqu'au premier passage) ; sans SDK : `tools/typecheck` |

### Lancer

```bash
cd sentinel/mobile/android && gradle :core:test
```

Avec le SDK et le NDK Android :

```bash
cd sentinel && cargo ndk -t arm64-v8a -t armeabi-v7a -t x86_64 -o mobile/android/app/src/main/jniLibs build -p sentinel-ffi --release
```

```bash
cd sentinel/mobile/android && gradle :app:assembleDebug
```

**Vérifié le 15 novembre 2026** avec le vrai SDK et le NDK r28c :
- le cœur est compilé en croisé pour arm64-v8a, armeabi-v7a et x86_64 ;
- l'APK de débogage se construit (`:app:assembleDebug`) ;
- le lint Android (`:app:lintDebug`) passe sans erreur.

Le lint a révélé un plantage certain sur Android 8 : la classe `StrongBoxUnavailableException`, absente avant l'API 28, était nommée dans le code. Il est corrigé. Ont aussi été ajoutés :
- l'état du maillé (téléphones à portée) et le choix du mode relais (actif, économie, coupé) ;
- la liste des SOS reçus sur la carte, les notes du plan familial et l'icône de l'app.

**Outillage à jour.** Le projet est passé à AGP 9.5.1 (qui compile Kotlin lui-même), à Gradle 9.9.1, au SDK 37 (`compileSdk` et `targetSdk`) et aux dernières bibliothèques AndroidX (Compose BOM 2026.09.00, activity 1.13, lifecycle 2.11, core 1.19), avec Robolectric 4.18. Kotlin reste en 2.3.21. `minSdk` reste 26, pour les vieux appareils. Le lint ne signale plus que la disponibilité de Kotlin 2.4.

Le job CI `android` est désormais **bloquant**. L'app n'a pas été lancée sur un téléphone ni dans un émulateur : pas de KVM dans la session.

**Tests d'interface sur la JVM** (Robolectric, `app/src/test`). Les vrais écrans Compose tournent au-dessus du vrai cœur Rust compilé pour l'hôte, avec des clés de test générées à l'exécution. Ils vérifient :
- le stockage verrouillé est annoncé clairement ;
- sans clé racine, rien n'est officiel ;
- l'étiquette « OFFICIELLE » ou « EXERCICE » vient du verdict du cœur, et une copie altérée n'est pas affichée ;
- le mode urgence est proposé, puis ne montre que les actions vitales et envoie un SOS signé ;
- le mode relais se règle ;
- **toute cible tactile mesure au moins 48 dp**, dans chaque onglet.

```bash
cd sentinel/mobile/android && gradle :app:testDebugUnitTest
```

Ces tests ont révélé un défaut d'ergonomie, corrigé : sur un petit écran, l'état du maillé repoussait l'alerte officielle hors de la vue. L'écran Alertes est désormais une seule liste, alerte et proposition du mode urgence en tête. Sur un réseau limité, `-Probolectric.dependency.dir=<dossier>` permet de fournir l'image Android de Robolectric déjà téléchargée.

Sans SDK (contrôle de typage seulement) :

```bash
cd sentinel/mobile/android/tools/typecheck && gradle compileKotlin
```

### Garanties couvertes par des tests (JVM)

- **Alertes.** Une alerte officielle est affichée ; un exercice est toujours étiqueté comme tel. Ne sont **jamais** affichées ni relayées : une alerte modifiée, une alerte d'une racine inconnue, du contenu quelconque, une alerte expirée.
- **Mode urgence.** Il n'est proposé que si l'alerte couvre la position de l'utilisateur (Paris oui, Marseille non pour une alerte sur Paris).
- **Messages.** Un message traverse le maillé en mémoire. « Livré » n'apparaît qu'au retour de l'accusé signé.
- **SOS.** Le SOS est reçu une seule fois.
- **Redémarrage.** L'état survit au redémarrage, et la base ne s'ouvre pas avec un autre coffre.
- **Découpage BLE.** Chaque taille de trame maillée (512 à 32 768 octets) se reconstitue, dans n'importe quel ordre des morceaux. Les morceaux d'un autre lien, périmés ou incohérents sont ignorés.

### Clés racines

`app/src/main/assets/roots.txt` contient les **clés publiques** racines. Il est vide tant que la cérémonie de clé racine n'a pas eu lieu (hors de portée), et l'application l'indique : aucune alerte ne peut alors être affichée comme officielle.

### Ce qui reste hors de portée

Les comportements réels de la radio ne peuvent être mesurés que sur de vrais téléphones :

- portée ;
- arrière-plan ;
- consommation ;
- fragmentation selon les puces Bluetooth.

Restent aussi hors de portée :

- la publication sur Google Play ;
- la fluidité sur l'appareil ancien de référence (critère §14 n° 10, question ouverte 2).

`minSdk` est fixé à 26 (Android 8.0) pour viser ces appareils.

## iOS (ossature SwiftUI)

| Élément | Contenu |
|---|---|
| `Package.swift` | paquet `SentinelKit` : XCFramework du cœur Rust (`build/`, jamais commité), liaisons Swift générées (`Generated/`, jamais commitées), logique de l'app |
| `Sources/SentinelKit` | même logique que le module Android `:core` : `AlertFeed` (refus par défaut, zone de l'utilisateur), `MeshController`, `Conversations`, `UrgencyMode`, `FrameChunker`/`Reassembler`, `SentinelApp` |
| `Tests/SentinelKitTests` | mêmes garanties que les tests JVM, avec `swift test` sur macOS, clés de test générées à l'exécution (`scripts/test-fixtures.sh`) |
| `App/` | application SwiftUI : onglets Alertes, Carte, Messages (QR, numéro de sécurité, statuts), Plan familial, Aide ; **mode urgence** plein écran (noir/jaune, appel 112, SOS, consigne, point de rendez-vous) ; `KeychainVault` (clé P-256 de la **Secure Enclave**, ECIES standard d'Apple ; trousseau « cet appareil uniquement » sur simulateur) ; `BLERadio` (CoreBluetooth, aucun nom annoncé) ; base exclue des sauvegardes |
| `project.yml` | description XcodeGen du projet Xcode (le `.xcodeproj` est généré) |

### Construire (sur un Mac)

```bash
sentinel/mobile/ios/scripts/build-xcframework.sh
```

```bash
cd sentinel/mobile/ios && SENTINEL_FIXTURES="$(scripts/test-fixtures.sh)" swift test
```

```bash
cd sentinel/mobile/ios && xcodegen generate && open SENTINEL.xcodeproj
```

### État

- **Vérifié sous Linux** (Swift 6.4.2, 15 novembre) : `SentinelKit` et les liaisons générées compilent, et les 10 tests XCTest passent contre le vrai cœur Rust (`scripts/build-linux.sh`, puis `swift test`). Combine, absent de Linux, est remplacé par de petits substituts (`Compat.swift`) ; sur Apple, c'est Combine qui sert. Job CI bloquant `ios-core`.
- **Commande Linux :**

```bash
cd sentinel/mobile/ios && L="$(scripts/build-linux.sh | tail -1)" && SENTINEL_FIXTURES="$(scripts/test-fixtures.sh)" LD_LIBRARY_PATH="$L" swift test -Xlinker -L"$L"
```

- **App SwiftUI** (`App/`) : SwiftUI, CoreBluetooth, AVFoundation et la Secure Enclave n'existent que sur Apple. Ici, seule l'analyse syntaxique a été faite ; la compilation se fait dans le job CI `ios` (macOS), non bloquant jusqu'à son premier passage.
- **Scan du QR par la caméra :** ajouté (`QRScannerView`, AVFoundation). La saisie collée reste possible sans caméra.
- **Hors de portée :** le build final signé, l'App Store et les tests sur iPhone.

## Rappels du plan et signalements COMMUNITY (novembre 2026)

- **Plan familial** : une carte « À faire » en tête de l'onglet liste les rappels calculés sur le téléphone, hors connexion :
  - point de rendez-vous ou contact manquant ;
  - élément du kit à préparer ou à renouveler ;
  - plan à relire ;
  - exercice familial à faire.

  Les boutons « Plan relu » et « Exercice fait » les effacent. Un élément du kit prêt peut être marqué « À renouveler tous les 6 mois ».
- **Points de rendez-vous et contacts du plan** (onglet Plan) : un point s'enregistre **sur place**, à la position approximative du téléphone (ni coordonnées à saisir, ni carte en ligne) ; sans position connue, le bouton est désactivé et l'écran explique pourquoi. Les contacts d'urgence du plan (nom, téléphone) s'ajoutent et se retirent au même endroit. Auparavant, aucun écran ne permettait de répondre aux rappels « Ajoutez un point de rendez-vous » et « Ajoutez un contact d'urgence ».
- **Scénarios de la famille** (onglet Plan) : pour une situation (inondation, coupure de courant, évacuation…), la famille choisit un point de rendez-vous, un contact à appeler et écrit « qui fait quoi ». Les choix se fusionnent hors connexion entre les téléphones. Si un autre membre retire le point nommé, la carte « À faire » le signale. La consigne officielle reste celle du paquet pays : le scénario ne la remplace pas. Sur Android, la situation et le point se choisissent par appuis successifs (grandes cibles, pas de liste déroulante) ; sur iOS, par sélecteurs.
- **Carte** : la section « Signalements de proximité » montre les signalements reçus, regroupés par zone et par catégorie. Chacun est toujours marqué « Non vérifié », avec le nombre de personnes distinctes. Un formulaire permet d'en envoyer un : catégorie, texte de 280 caractères au plus, et lieu.
- **Position approximative** : elle est facultative.
  - Android : `ACCESS_COARSE_LOCATION`, fournisseur réseau ou passif, sans les services Google, au plus une mise à jour toutes les 10 min ou tous les 500 m.
  - iOS : précision réduite, autorisation « pendant l'utilisation ».
  - Elle **ne quitte jamais le téléphone** : le seul code réseau de l'application télécharge les paquets pays et n'envoie que le code du pays choisi, jamais la position (D54) ; un signalement n'emporte qu'une position arrondie (~100 m), seulement quand l'utilisateur l'envoie.
  - Elle sert au **filtrage des alertes par zone**. Sans elle, aucune alerte n'est masquée par zone, ce qui était le cas jusqu'ici faute de position.
  - Elle sert aussi à situer un signalement (« ma position (environ) »). Sinon, le signalement est situé près d'un point de rendez-vous du plan ; s'il n'y a ni l'un ni l'autre, l'application le dit.
  - Refuser l'autorisation ne change rien d'autre.
  - La clé d'auteur des signalements est pseudonyme et change à chaque démarrage.
- **Couche logique** : la même liaison existe sur iOS dans `SentinelKit` (`MeshController.reportCommunity`, `communityReports`). Les écrans SwiftUI (`App/Screens.swift` : rappels, signalements, carte défilante ; `App/PositionWatcher.swift`) sont écrits sur le modèle des écrans existants, mais **ne sont pas compilés ici** : SwiftUI demande un Mac. La couche logique, elle, est testée sous Linux.
- **Défaut corrigé** : sur un petit écran (320 × 470), le dessin de la carte prenait toute la hauteur, et la liste en dessous (SOS reçus, signalements) avait une hauteur nulle. L'onglet Carte est maintenant une seule liste défilante, le dessin en tête.
- **Tests** : `ScreensTest` (Robolectric) vérifie les rappels affichés puis effacés, et un signalement envoyé puis montré « non vérifié ». `MeshTest` et `SentinelKitTests` vérifient le passage par le maillé entre deux téléphones simulés.

## Paquets pays dans les apps (novembre 2026, D54)

- **Onglet Aide, section « Paquet pays »** :
  - l'état du paquet : pays, version, date de mise à jour ;
  - **Télécharger**, depuis le serveur SENTINEL ;
  - **Ouvrir un fichier reçu**, avec le sélecteur de fichiers du système ;
  - **Partager le paquet**, avec la feuille de partage du système (Android : `FileProvider` limité au dossier de partage ; iOS : `ShareLink`).

  Chaque résultat est annoncé en clair : installé, déjà à jour, serveur injoignable, ou refusé sans rien installer.
- **Réseau** :
  - Android : permission `INTERNET`, avec une configuration de sécurité réseau qui n'autorise que HTTPS et les autorités de certification du système. Le code réseau tient dans `HttpsTransport` (`core/Packs.kt`) : agent utilisateur fixe, pas de cache, aucune redirection suivie, taille bornée.
  - iOS : session éphémère, sans cookie ni cache.
- **Adresse du serveur** : fixée à la construction de l'app.
  - Android : `-Psentinel.packServer=https://…`. La construction échoue si l'adresse n'est pas en HTTPS.
  - iOS : clé `SENTINEL_PACK_SERVER` de `Info.plist`.

  Si l'adresse est vide, l'écran l'indique et seul le partage par fichier fonctionne. Aucune adresse n'est fixée dans le dépôt.
- **Effets d'un paquet installé** :
  - les certificats des émetteurs d'alertes passent au vérificateur ;
  - l'assistant cite les documents du paquet et donne ses numéros d'urgence (sans paquet : seulement le 112) ;
  - la **liste de révocation** des émetteurs d'alertes portée par `core.json` est appliquée ; le cœur vérifie la signature de la racine et ignore une liste plus ancienne que celle déjà appliquée ;
  - les parcours s'affichent avec leurs niveaux. **Ouvrir** montre le prochain contenu, avec sa source et sa date de validation ; **J'ai terminé** enregistre la progression dans la base chiffrée, et le parcours passe à l'étape suivante. Le cœur refuse d'ouvrir un contenu non validé, ou médical sans validation médicale.
- **Tests** :
  - `PacksTest` (Kotlin) et `PacksTests` (Swift) : téléchargement depuis un faux serveur ; un morceau corrompu n'installe rien ; uniquement les deux routes des paquets sont appelées ; même version refusée ; pays inconnu ; fichier partagé installé sur un second appareil ; fichier altéré refusé ; HTTP refusé.
  - `ScreensTest` : un fichier reçu alimente l'onglet Aide (état, citation d'un document du paquet, parcours).
  - L'écran SwiftUI n'est pas compilé ici (il faut un Mac).
- **APK vérifié le 20 novembre 2026** : NDK r28c installé, cœur recompilé pour les trois architectures (`arm64-v8a`, `armeabi-v7a`, `x86_64`) et symboles des paquets présents. L'APK de débogage et l'APK release minifié par R8 se construisent avec ces bibliothèques ; la permission `INTERNET` figure bien dans le manifeste fusionné. L'app n'a pas été lancée sur un téléphone ni sur un émulateur.

## Carte hors ligne (MapLibre, D55)

- **Onglet Carte** : quand un paquet installé contient une carte, l'onglet affiche la carte vectorielle MapLibre. Au-dessus du fond de carte apparaissent :
  - les calques du paquet (abris, santé, eau) ;
  - les points de rendez-vous de la famille ;
  - la position approximative, si elle est connue.

  Un bouton passe en **contraste élevé** (noir et jaune, traits épais). La caméra reste dans l'emprise et la plage de zoom de la carte. La mention « © les contributeurs d'OpenStreetMap » est affichée.
- **Hors ligne de bout en bout** : le style vient du cœur (`PackStore.mapStyle`), et toutes ses sources sont des fichiers du paquet installé. Un test vérifie que le style ne contient aucune adresse `http://` ou `https://`.
- **Permissions** : MapLibre ajoute `ACCESS_NETWORK_STATE`, que son récepteur de connectivité lit ; elle est gardée et ne donne accès à aucune donnée. Il ajoute aussi `ACCESS_WIFI_STATE`, qu'aucune de ses classes n'utilise (vérifié dans la version 13.7.1) ; elle est retirée du manifeste final.
- **Taille** : l'APK release passe d'environ 38 Mo à 75 Mo, car la bibliothèque native de MapLibre (10 à 14 Mo) est ajoutée pour chacune des trois architectures. Publier un fichier par architecture (« App Bundle ») ramène le téléchargement à une seule.
- **Sans carte** dans le paquet, l'onglet garde le dessin simple. C'est aussi le cas dans les tests d'écran sur la JVM (Robolectric), où la bibliothèque native de rendu n'existe pas.
- **Tests** :
  - Rust : style local, carte à en-tête invalide refusée, calques du paquet et de l'app, pas d'étiquettes sans polices ;
  - Kotlin : `PacksTest.offlineMapStyleIsLocalWithMeetingPointsAndLabels` ;
  - Swift : `PacksTests.testOfflineMapStyleIsLocalWithMeetingPoints`.

  Le rendu lui-même, la vue MapLibre sur un écran, n'a été essayé ni sur téléphone ni sur émulateur. L'écran iOS, lui, demande un Mac.

## Second transport radio et nouveaux écrans (22 novembre 2026)

### Deux transports à la fois

Le réseau maillé ne dépend plus du seul Bluetooth. Un **combinateur** (`MultiRadio`, Kotlin dans `:core`, Swift dans `SentinelKit`) présente plusieurs transports au nœud maillé comme une seule radio :
- il note sur quel transport chaque voisin est apparu et lui renvoie ses trames par ce transport ;
- une collision d'identifiants aléatoires entre deux transports est résolue par un alias ;
- le même téléphone vu des deux côtés compte pour deux voisins, et le cœur écarte les colis en double.

| Plateforme | Transports | Permissions |
|---|---|---|
| Android | Bluetooth LE (`BleRadio`) + **Wi-Fi Aware** (`WifiAwareRadio`), sans point d'accès ni Internet | Wi-Fi Aware seulement à partir d'**Android 13**, avec `NEARBY_WIFI_DEVICES` « neverForLocation » ; avant Android 13, Wi-Fi Aware exigerait la localisation précise, que SENTINEL ne demande pas : ces téléphones restent en Bluetooth seul |
| iOS | CoreBluetooth (`BLERadio`) + **Multipeer Connectivity** (`MultipeerRadio`), Wi-Fi pair à pair et Bluetooth | `NSLocalNetworkUsageDescription`, `NSBonjourServices` (`_sentinel-mesh`) |

Les deux nouveaux transports ne transportent que les trames opaques du cœur (déjà chiffrées ou signées). Aucun nom d'appareil n'est publié : le nom Multipeer est aléatoire à chaque session, et Wi-Fi Aware ne publie aucune information de service. Sous Android, les trames passent par des messages de découverte (255 octets, découpés par `FrameChunker`), sans chemin de données IP : c'est lent mais suffisant pour les trames de taille fixe.

**Vérifié** : `gradle :core:test` a été exécuté dans l'environnement de l'audit (21 tests réussis, dont `MultiRadioTest`, contre le vrai cœur Rust) ; `MultiRadioTests` (Swift) est écrit pour le job `ios-core`. **Non vérifié** : `WifiAwareRadio` et `MultipeerRadio` n'ont tourné sur aucun téléphone. La portée, le débit et la consommation sont à mesurer (D10).

### Plus : Aide, Apprendre, Profil et réglages

Le cinquième onglet devient **Plus**, ce qui garde cinq grandes cibles en bas de l'écran :
- **Aide** : paquet pays et assistant, comme avant.
- **Apprendre** : parcours ACADEMY (formations) et FITNESS (exercices) des paquets installés. Pour chacun, le niveau atteint, une barre de progression, les niveaux et la prochaine étape **validée** à ouvrir. Une étape non validée est signalée et n'est pas proposée.
- **Profil et réglages** :
  - empreinte du téléphone, groupée par quatre pour être lue à voix haute ;
  - carte de contact en code QR ;
  - mode de relais, avec l'explication exacte des trois modes ;
  - paquets installés et version du cœur ;
  - rappel de confidentialité.

Android : le projet `tools/typecheck` ne signale aucune erreur nouvelle (ses 50 erreurs préexistantes viennent de stubs périmés sur `main`). Un test Robolectric du menu est ajouté, mais il n'a pas pu tourner ici faute de SDK Android. iOS : à compiler sur un Mac.

### Assistant de niveau 2 : un vrai modèle sur le téléphone (22 novembre 2026)

Jusqu'ici, l'interface `NativeGenerator` n'avait que des faux dans les tests. Elle a désormais deux mises en œuvre réelles. Les règles de sûreté restent toutes dans le cœur (`sentinel_modules::ai2`) :
- aucune génération en cas d'urgence vitale ;
- une question n'est envoyée au modèle qu'accompagnée des seuls passages validés ;
- les citations sont vérifiées ;
- toute réponse qui introduit un numéro, un lien ou un chiffre absent des sources est écartée, et l'utilisateur voit alors les extraits exacts.

| | Android | iOS |
|---|---|---|
| Moteur | **MediaPipe LLM Inference** (`com.google.mediapipe:tasks-genai:0.10.35`), `MediaPipeGenerator` | **Apple Foundation Models** (iOS 26, Apple Intelligence), `SystemModelGenerator` |
| Modèle | fichier proposé par le **paquet pays signé** (`ai/model.json` : nom, format, taille, mémoire minimale, SHA-256, licence) | celui du système : rien à télécharger |
| Téléchargement | `ModelManager` (`:core`) : seulement si le cœur l'autorise (`ai_model_decision` : mémoire, stockage, Wi-Fi, en charge, batterie ≥ 50 %), par adresse de contenu `GET /v1/models/{sha256}` du serveur SENTINEL (HTTPS, reprise), puis **vérifié** (`verify_model_file`) ; un fichier qui ne correspond pas est supprimé | — |
| Réglage | Profil → « Assistant sur le téléphone » : état, télécharger, supprimer | automatique si le modèle système est disponible, sinon niveau 1 |

**Vérifié** :
- `cargo test -p sentinel-ffi` : le descripteur de modèle est lu depuis le paquet signé ;
- `go test` du backend : la route des modèles, avec reprise par plage et refus des chemins ;
- `gradle :core:test` exécuté ici : `ModelManagerTest`, avec téléchargement, vérification, fichier altéré supprimé et décision du cœur ;
- les signatures de l'API MediaPipe ont été lues dans l'AAR publiée avec `javap`, et le projet `tools/typecheck` ne signale aucune erreur nouvelle.

**Non vérifié** : aucune génération réelle n'a tourné (ni téléphone Android, ni iPhone sous iOS 26). Le choix du modèle (par exemple un modèle de 1 Md de paramètres quantifié en int4), sa licence et sa qualité en français restent à décider et à mesurer. Le serveur doit placer le fichier sous `SENTINEL_MODELS_DIR/<sha256>`.
