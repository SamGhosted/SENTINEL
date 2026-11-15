# SENTINEL – Messagerie chiffrée de bout en bout

> Code : `sentinel/crates/sentinel-msg`. Architecture : §3, §4.4. Décisions : D29, D30.

## 1. Briques

| Besoin | Mécanisme | Bibliothèque |
|---|---|---|
| Conversations à deux | double ratchet Olm (X25519 3DH + ratchet), format v1 | `vodozemac` (audité par Least Authority) |
| Établissement post-quantique | tout message d'établissement de session voyage dans une enveloppe HPKE X-Wing (X25519 + ML-KEM-768) adressée à la clé d'identité du destinataire | `hpke-rs` / `libcrux` (via `sentinel-crypto`) |
| Groupes (familles, cercles) | MLS (RFC 9420), suite `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` (hybride post-quantique) | `openmls` + `openmls_rust_crypto` |
| Accusés de réception | signature Ed25519 du destinataire sur l'identifiant du message | AWS-LC |
| Numéros de sécurité | 60 chiffres dérivés des empreintes d'identité (SHA-256) | AWS-LC |

### Note pour l'audit externe (D13)

Il n'existe pas de bibliothèque auditée de PQXDH publiée en Rust (libsignal n'est pas publiée et est sous AGPL). On **compose** donc deux protocoles de bibliothèques, sans les modifier : le message d'établissement Olm (qui contient la clé éphémère de base de l'expéditeur) ne circule **que** dans une enveloppe HPKE X-Wing. Sans cette clé de base, le secret racine Olm ne peut pas être recalculé à partir du trafic enregistré, même par quelqu'un capable plus tard de casser X25519, tant que ML-KEM-768 tient : c'est la garantie visée par PQXDH (« enregistrer maintenant, déchiffrer plus tard »). Cette composition vit **uniquement** dans `pq_init.rs`, derrière l'interface `InitialEnvelope` (implémentation actuelle : `HpkeXWing`). Une bibliothèque PQXDH auditée, ou un ratchet post-quantique, pourra la remplacer sans toucher au reste de la messagerie. **Elle doit être examinée par l'audit cryptographique externe.**

| Propriété | État | Test |
|---|---|---|
| Le message d'établissement (clé de base Olm) ne circule jamais en clair, même avant la première réponse | garanti | `tests/pq_init.rs::prekey_messages_only_travel_inside_the_pq_envelope` |
| Un message d'établissement glissé dans une trame « normale » est refusé | garanti | idem |
| L'enveloppe est liée à son destinataire (clé X-Wing **et** empreinte dans les données associées) ; toute altération est détectée | garanti | `pq_init::tests::bound_to_recipient_and_tamper_evident`, `envelope_is_bound_to_its_recipient` |
| L'expéditeur annoncé dans l'enveloppe est authentifié par Olm : quelqu'un qui connaît les QR publics ne peut pas se faire passer pour un contact vérifié | garanti (vodozemac refuse une clé d'identité différente) | `a_third_party_cannot_impersonate_a_verified_contact` |
| Confidentialité persistante post-quantique (clés post-quantiques à usage unique, comme dans PQXDH) | **non** : la clé X-Wing du destinataire est de long terme ; sa compromission future, ajoutée à un ordinateur quantique, exposerait les sessions enregistrées | limite documentée (D48) |
| Ratchet post-quantique après l'établissement | **non** : le ratchet Olm est classique (X25519) ; son secret racine reste protégé par l'enveloppe | limite documentée (D48) |

## 2. Vérification en personne par QR code

- Chaque téléphone affiche une **carte de contact** signée par son identité : identité publique (Ed25519 + X-Wing), clé d'identité Olm, 4 clés à usage unique et une clé de secours. Environ 1,5 Ko, en mode binaire du QR code.
- Les deux personnes scannent la carte de l'autre : elles peuvent ensuite s'écrire **sans aucun serveur** (testé : le seul « réseau » des tests est un tampon d'octets).
- Une carte modifiée est refusée (signature).
- **Numéro de sécurité** identique sur les deux téléphones, comparable à voix haute.
- **Changement de clé** d'un contact : signalé (`KeyChanged`), l'envoi est bloqué tant que la personne ne l'a pas accepté, et le contact redevient « non vérifié ».

## 3. Statuts honnêtes

`En attente` → `En cours` (remis à un transport) → `Reçu par un relais` → **`Livré`** seulement à réception d'un **accusé signé par le destinataire** pour cet identifiant précis → sinon `Échec` à l'expiration (7 jours). Un accusé de relais ne produit jamais « Livré » ; un accusé signé par quelqu'un d'autre ou pour un autre message est refusé.

## 4. Format sur le fil

```
"SMG1" | 0x01 | HPKE-XWing(destinataire, info "sentinel/v1/msg-init", aad "SMG1/init" || empreinte du destinataire ; empreinte expéditeur || message Olm d'établissement)
"SMG1" | 0x02 | message Olm normal
```

L'expéditeur n'apparaît jamais en clair. Le remplissage à tailles fixes est fait par la couche maillée. Rejeu : refusé (clés de message à usage unique d'Olm + mémoire des identifiants reçus).

## 5. Groupes MLS

- Créateur = **administrateur** (feuille 0). Lui seul ajoute et retire des membres (P6) ; un « commit » d'un autre membre est refusé par tous et jamais fusionné.
- Chaque clé de signature MLS est **liée à l'identité** SENTINEL par une signature ; l'administrateur vérifie cette liaison contre l'identité vérifiée en personne avant d'ajouter quelqu'un.
- Un invité refuse une invitation dont l'administrateur n'est pas celui attendu.
- Un membre retiré ne lit plus les messages suivants.
- Messages remplis à des multiples de 256 octets.

## 6. Tests

`tests/messaging.rs` et tests unitaires : échange par QR puis conversation sans serveur et « Livré » sur accusé signé ; envoi simultané des deux côtés ; relais incapable de lire (aucun octet en clair, identité de l'expéditeur invisible) ; modification en transit rejetée ; rejeu refusé ; accusés forgés refusés ; changement de clé bloquant ; numéros de sécurité identiques ; expéditeur inconnu ou hors liste autorisée refusé ; carte altérée refusée ; groupe familial complet (ajout, message, commit illégitime refusé, retrait).

## 7. Persistance

L'état complet du messager (compte et sessions Olm, contacts dont les cartes sont revérifiées au chargement, messages en attente d'accusé, mémoire anti-rejeu, restrictions « mineur ») s'exporte scellé (ChaCha20-Poly1305, lié à l'identité) et se range dans la base SQLCipher (`sentinel-core::persist`). Testé : après redémarrage des deux applications, un accusé en attente produit encore « Livré », le rejeu reste refusé et les sessions continuent.

Groupes MLS : l'état complet de l'appareil (clé de signature, paquets de clés, secrets d'époque et arbre de chaque groupe) s'exporte scellé et lié à l'identité, puis se recharge (`GroupMember::import_state`, `FamilyGroup::load`, `persist::save_groups` / `load_groups`). Testé : après redémarrage, l'administrateur reste administrateur et les messages circulent.

## 8. Plusieurs appareils par personne

- Chaque appareil a ses propres clés. L'appareil principal (l'identité de la personne) **certifie** la clé d'un appareil supplémentaire et l'**annonce** à ses contacts dans le canal chiffré ; chaque contact vérifie le certificat avec la clé d'identité qu'il a vérifiée en personne, puis range l'appareil sous la même personne (même niveau de vérification).
- Un appareil supplémentaire se lie à son propriétaire **en personne** (QR) ; seul ce propriétaire peut lui transmettre sa liste de contacts.
- Envoi : `send_text_to_person` chiffre une copie par appareil (même identifiant) ; « Livré » dès l'accusé signé de **n'importe quel** appareil de la personne. À la réception, l'expéditeur affiché est la personne.
- Refus : un appareil déjà rattaché à quelqu'un ne peut pas être revendiqué par un autre contact ; un appareil ne peut pas annoncer d'appareil ; au **changement de clé** d'une personne, ses appareils certifiés par l'ancienne clé sont retirés. La restriction « mineur » s'applique aux appareils de la personne autorisée.
- Testé dans `tests/multidevice.rs`, persistance comprise.

- **Synchronisation entre ses propres appareils** : chaque appareil reçoit déjà sa copie des messages entrants ; pour les messages **envoyés**, une copie chiffrée part vers ses autres appareils (`add_own_device` sur l'appareil principal, `link_to_owner` sur l'appareil secondaire, tous deux en personne). Une copie n'est acceptée que du propriétaire ou d'un de ses appareils enregistrés ; rejeu refusé.

- **Historique et rattrapage** (D47). L'historique des conversations est conservé dans la base chiffrée (`sentinel-core::history`). Il est dédoublonné et borné à 10 000 messages, les plus anciens étant retirés par lots. Il alimente l'affichage et survit aux redémarrages.
  - Quand l'appareil principal ajoute un de ses appareils (en personne), `catch_up` lui envoie la liste de contacts puis l'historique.
  - L'historique part chiffré de bout en bout, découpé en messages qui tiennent chacun dans la taille maximale (échappement JSON compris).
  - Un message d'historique n'est accepté **que** du propriétaire ou d'un appareil enregistré : un contact ordinaire qui en forge un est refusé.
  - Testé côté Rust : `multidevice.rs::new_device_catches_up_on_history_only_from_its_owner`, `messenger::tests::history_from_a_plain_contact_is_refused`, `sentinel-core::history`, `sentinel-ffi::device`.
  - Testé côté Kotlin à travers le maillé : `MeshTest.newDeviceCatchesUpThroughTheMesh`.

## 9. Reste à faire

- Rien côté code pour les appareils multiples. Le comportement réel sur téléphones reste à valider (hors de portée).
