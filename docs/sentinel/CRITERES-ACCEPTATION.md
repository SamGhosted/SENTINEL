# SENTINEL – Critères d'acceptation (§14) et tests automatisés

> Chaque critère de l'architecture (§14) et le test qui le vérifie. Lancer : `cd sentinel && cargo test --workspace` (et `go test ./...` dans `sentinel/backend`).

| Critère §14 | Test(s) | État |
|---|---|---|
| Un message modifié en transit est rejeté par le destinataire | `sentinel-msg/tests/messaging.rs::modified_in_transit_is_rejected` ; `sentinel-crypto` (`aead::any_bit_flip_is_rejected`, `kem::relay_without_key_cannot_open_and_tamper_is_rejected`) ; simulateur : `tampered_accepted = 0` (`sentinel-sim/tests/scenarios.rs`) | automatisé |
| Un relais ne peut pas déchiffrer un message qu'il transporte | `messaging.rs::relay_cannot_read_and_sender_is_hidden` ; `sentinel-core/tests/e2e.rs` (le relais transporte sans pouvoir lire) | automatisé |
| Une alerte non signée, mal signée, expirée ou signée par une clé d'une autre zone n'est jamais affichée comme officielle, ni relayée | `sentinel-alert/tests/acceptance.rs` (`unsigned_alert_rejected`, `badly_signed_alert_rejected`, `expired_alert_rejected`, `key_from_other_country_cannot_sign`, `out_of_zone_alert_rejected`, `any_modification_in_transit_is_rejected`…) ; `sentinel-mesh/tests/mesh.rs::signed_alert_floods_and_forged_alert_is_never_relayed` ; simulateur : `forged_alerts_accepted = 0` | automatisé |
| La vérification d'une alerte fonctionne en mode avion | `acceptance.rs::verification_works_offline_with_pack_certificates` (aucune dépendance réseau dans `sentinel-alert` : la vérification n'utilise que des données locales) | automatisé |
| « Livré » n'apparaît qu'après réception de l'accusé signé du destinataire | `messaging.rs::qr_verified_pair_chats_without_server_and_gets_delivered`, `forged_or_misrouted_receipts_never_deliver` ; `receipts.rs` (accusé signé par un tiers refusé) ; `e2e.rs` (accusé revenu par le maillé) ; persistance : `state_survives_an_app_restart` | automatisé |
| Deux personnes vérifiées par QR code peuvent s'écrire sans aucun serveur | `messaging.rs::qr_verified_pair_chats_without_server_and_gets_delivered`, `both_write_first_simultaneously` ; `e2e.rs` (à travers un relais maillé) | automatisé |
| Un compte mineur ne peut pas recevoir de message d'une clé hors de son groupe familial | `sentinel-core/tests/minors.rs::minor_only_exchanges_with_family` et suivants | automatisé |
| Un paquet pays reçu d'un voisin et altéré est refusé | `sentinel-pack/tests/packs.rs::peer_to_peer_sharing_and_altered_chunk_refused`, `altered_or_misissued_manifests_refused` ; interopérabilité Go → Rust : `sentinel/scripts/interop.sh` | automatisé |
| Le relais se coupe sous le seuil de batterie configuré, sauf pour les alertes et SOS | `mesh.rs::relay_stops_below_battery_threshold_except_alerts_and_sos` | automatisé (logique) ; consommation réelle : sur téléphones |
| L'application démarre et reste fluide sur un appareil ancien de référence | — | **hors de portée** : nécessite les interfaces natives et l'appareil de référence (question ouverte 2) |
