# SENTINEL – Interface du cœur pour Kotlin et Swift (UniFFI)

> Code : `sentinel/crates/sentinel-ffi`. Architecture : §12 (« cœur Rust exposé à Kotlin et Swift via UniFFI »). Décision : D39.

## Surface exposée

Volontairement petite : des octets en entrée, des verdicts en sortie.

| Élément | Rôle |
|---|---|
| `AlertVerifier` | vérification **locale** des alertes (racines embarquées, certificats du paquet pays, listes de révocation) ; renvoie `official`, `exercise` ou `rejected` avec la raison et les champs à afficher |
| `MeshNode` | le nœud maillé : la couche radio native (Bluetooth LE, Wi-Fi Direct, Multipeer, LoRa) signale voisin apparu/disparu, trame reçue, minuterie, batterie, mode relais ; elle exécute les actions renvoyées (`Send`, `Deliver`, `RelayAcked`, `Expired`, `Quarantined`). Les alertes y sont validées par le même `AlertVerifier` (refus par défaut) |
| `verify_pack_manifest` | vérification d'un manifeste de paquet pays signé |
| `SentinelDevice` | l'installation : base SQLCipher dont la clé est enveloppée par le coffre natif (`NativeVault`, interface implémentée en Kotlin/Swift), identité, contacts (QR, changement de clé, vérification), messages vers tous les appareils d'une personne (étiquette de destination fournie), réception (texte, accusé, appareil ajouté…), statuts, SOS signés et dédoublonnés, plan familial ; chaque changement est persisté avant de rendre la main |
| `PlanHandle` | plan familial PREPARE (CRDT), scellé avec la clé familiale pour la synchronisation |
| `Assistant` | AI niveau 1 : recherche locale citant ses sources, numéros d'urgence en premier |
| `AlertVerifier.verify_for` | comme `verify`, et indique si la zone de l'alerte couvre la position ou les codes administratifs de l'utilisateur (`concerns_user`) |
| `safety_number` | numéro de sécurité de deux empreintes |
| `is_vital_emergency` | détection d'urgence vitale (AI niveau 1) |

## Générer les liaisons

```bash
cd sentinel && cargo build -p sentinel-ffi
```

```bash
cargo run -p sentinel-ffi --bin uniffi-bindgen -- generate --library target/debug/libsentinel_ffi.so --language kotlin --out-dir out/kotlin
```

```bash
cargo run -p sentinel-ffi --bin uniffi-bindgen -- generate --library target/debug/libsentinel_ffi.so --language swift --out-dir out/swift
```

La génération Kotlin et Swift a été vérifiée dans la session. La compilation croisée est décrite dans la CI (`.github/workflows/sentinel-ci.yml`, jobs `android` avec `cargo-ndk` et `ios` sur machine macOS) ; ces jobs sont **non bloquants tant qu'ils n'ont pas réussi une première fois** (ni le NDK ni un Mac n'étaient accessibles depuis la session).

## Utilisation par les applications

Voir [MOBILE.md](MOBILE.md). `MeshNode.originate` renvoie l'identifiant du paquet maillé pour relier les actions `RelayAcked` / `Expired` au message correspondant.
