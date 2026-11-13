# SENTINEL – Identité, clés et stockage chiffré

> Code : `sentinel/crates/sentinel-crypto`, `sentinel/crates/sentinel-store`. Architecture : §3.2, §3.3, §11. Décision : [D27](../DECISIONS.md).

## 1. Bibliothèques utilisées (aucune primitive écrite à la main)

| Besoin | Algorithme | Bibliothèque |
|---|---|---|
| Signature des identités, accusés, alertes | Ed25519 (RFC 8032) | AWS-LC via `aws-lc-rs` |
| Signature de la clé racine (longue durée) | Ed25519 **et** ML-DSA-65 (FIPS 204) | AWS-LC via `aws-lc-rs` |
| Échange de clés hybride post-quantique | X-Wing = X25519 + ML-KEM-768 (draft IETF), dans HPKE (RFC 9180) | `hpke-rs` sur `libcrux` (vérifié formellement) |
| Chiffrement authentifié | ChaCha20-Poly1305 (RFC 8439) | AWS-LC |
| Empreintes, dérivation de clés | SHA-256, HKDF-SHA-256 | AWS-LC |
| Base locale chiffrée | SQLCipher (AES-256 + HMAC par page) | `rusqlite` + SQLCipher embarqué |

`sentinel-crypto` ne fait que donner une forme sûre à ces briques : algorithmes figés, **étiquette de domaine obligatoire** pour chaque signature et chaque chiffrement (une signature d'alerte ne peut pas être réutilisée comme accusé de réception), clés typées, effacement mémoire des secrets, tailles fixes.

## 2. Identité

- Une identité = une clé de signature Ed25519 + une clé de réception hybride X-Wing, générées sur le téléphone.
- La partie publique est un **paquet auto-signé** de taille fixe (1 313 octets) : un intermédiaire qui remplacerait la clé de réception est détecté au décodage.
- **Empreinte** : SHA-256 des deux clés publiques ; sert aux numéros de sécurité et aux QR codes.
- **Plusieurs appareils** : l'identité signe un certificat pour chaque clé d'appareil.
- La signature hybride (Ed25519 + ML-DSA-65) n'est valide que si **les deux** signatures le sont : elle reste sûre tant qu'un des deux algorithmes tient. Elle est réservée à la clé racine des alertes et des paquets.

## 3. Stockage chiffré et coffre

- La base SQLCipher est ouverte avec une clé aléatoire de 256 bits, générée au premier lancement.
- Cette clé n'est écrite sur le disque qu'**enveloppée** par un coffre (`KeyVault`) : Android Keystore ou Secure Enclave sur téléphone (à brancher dans la couche native), `SoftwareVault` en développement et en test (D11).
- Un fichier de base volé sans le coffre ne révèle rien ; un mauvais coffre est refusé (« verrouillé »).
- Si le fichier de clé disparaît, la base n'est **jamais** écrasée silencieusement.
- Un compteur monotone (`bump_monotonic`) sert à l'anti-retour arrière (paquets pays) et à l'anti-rejeu.
- Bornes : espace de noms ≤ 64 octets, clé ≤ 512 octets, valeur ≤ 16 Mio.

## 4. Tests (extraits)

- vecteurs de référence RFC 8032 (Ed25519), RFC 5869 (HKDF), FIPS 180 (SHA-256) ;
- toute modification d'un bit d'un message chiffré est rejetée ;
- un relais sans la clé ne peut pas ouvrir une enveloppe hybride ;
- le fichier de base sur disque ne contient pas le texte en clair ;
- un coffre différent ne peut pas ouvrir la base.

## 5. Ce qui reste hors code

- Implémentations `KeyVault` Android Keystore / Secure Enclave (couche native, nécessite des appareils réels).
- Audit cryptographique externe (D13) avant ouverture au public.
