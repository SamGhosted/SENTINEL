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
