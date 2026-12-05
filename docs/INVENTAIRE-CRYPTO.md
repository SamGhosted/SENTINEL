# Inventaire cryptographique du dépôt

Date : 2026-12-05. Méthode : recherche des imports `crypto/*`, `golang.org/x/crypto/*` et des dépendances Rust, puis lecture des appels (dossiers `vendor/` et tests exclus).

Contexte : annonce non vérifiée d'une rupture de RSA. Colonne « Quantique » : exposition à l'algorithme de Shor (calculateur quantique).

## 1. RSA : où il apparaît

Aucune clé RSA n'est **générée** par le code de production. RSA n'intervient qu'en **vérification de clés d'autres parties** :

| Endroit | Rôle | Effet si RSA tombe |
|---|---|---|
| `sentinel/backend/internal/authority/xmldsig.go` | Vérifie la signature XML-DSig des alertes officielles (CAP), certificats épinglés par flux ; RSA ou ECDSA selon l'autorité | Des alertes « officielles » falsifiables. Le drapeau reste informatif (les téléphones ne font confiance qu'à la chaîne SENTINEL), mais c'est l'impact le plus direct. |
| `ghost/internal/sso/oidc.go:60` | Jetons OIDC acceptés en RS256, PS256, ES256, EdDSA | Connexion à la console falsifiable si le fournisseur d'identité signe en RSA. Retirer RS256/PS256 dès que le fournisseur le permet. |
| `github.com/crewjam/saml` (dépendance) | SSO SAML, signatures généralement RSA | Même risque que OIDC. |
| Clients TLS vers des tiers (ACME, SaaS dans `ghost-apicu`, webhooks `blue/notify`, `ownership/wellknown.go`, hyperviseurs, AD) | Racines et certificats publics souvent RSA | Usurpation de serveur possible. Atténué là où l'autorité est épinglée (`RootCAs`). |
| SSH (`collect/ssh.go`, `egress/relay.go`, `forensics/collect.go`, `confaudit/sshsource.go`) | Clé d'hôte distante épinglée (`FixedHostKey`) ou TOFU (`collect/knownhosts.go`) ; son type dépend du serveur | Usurpation d'hôte si sa clé est RSA. |
| `ghost/internal/engines/cbom`, `trust/inventory.go`, `passive/analyse.go` | **Observent** les certificats des systèmes audités | Aucun impact : ce sont les outils qui détecteront le problème chez les clients. |

## 2. Signatures et intégrité internes

| Primitive | Bibliothèque | Usage | Quantique |
|---|---|---|---|
| Ed25519 | `crypto/ed25519` | Registre d'audit (`audit/signer.go`), jetons du point de décision (`policy/token.go`), approbations, mandats, attestations de propriété, mises à jour (`updater`), paquets de renseignement, scellés de rapports, ordres AV, `selfguard`, `apicu` ; SENTINEL : `backend/internal/signer`, `wire` | Exposée |
| ECDSA P-256 / P-384 | `crypto/ecdsa` | PKI interne (`trust/pki.go` : AC P-384, feuilles P-256), AC des agents (`console/agents.go`), certificats mTLS (`ghost-agent/enroll.go`, `ghost-console`) | Exposée |
| SHA-256 | `crypto/sha256`, `aws-lc-rs` | Empreintes, chaînage du registre, HMAC, HKDF | Sûre (Grover : marge suffisante) |
| HMAC-SHA-256 | `crypto/hmac` | Webhooks (`remediation/tickets.go`, `blue/notify/channels.go`) | Sûre |

## 3. Chiffrement et mots de passe

| Primitive | Usage | Quantique |
|---|---|---|
| AES-256-GCM | `vault/vault.go`, `forensics/custody.go`, `mockaudit/evidence.go` | Sûre |
| Argon2id (t=3, 64 Mio) | Dérivation de clé du coffre (D69) ; PBKDF2-SHA-256 600 000 en lecture seule pour migrer l'ancien format | Sûre |
| bcrypt (coût 12) + TOTP | Comptes de la console (`console/auth.go`) | Sûre |
| SQLCipher | Base locale SENTINEL (`sentinel-store`), clés enveloppées en ChaCha20-Poly1305 (`vault.rs`) | Sûre |
| ChaCha20-Poly1305, HKDF-SHA-256 | `sentinel-crypto` via `aws-lc-rs` | Sûre |

## 4. Échanges de clés

| Mécanisme | Où | Quantique |
|---|---|---|
| X-Wing (X25519 + ML-KEM-768) dans HPKE | `sentinel-crypto/src/kem.rs` (`hpke-rs` + `libcrux`) | Hybride : résiste |
| MLS `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519` | Groupes SENTINEL (`sentinel-msg/src/group.rs`) | Confidentialité hybride ; **signatures Ed25519 exposées** |
| Double ratchet `vodozemac` (Curve25519) | Conversations à deux (`pairwise.rs`), établissement hybride PQ selon la description de la crate | Ratchet classique exposé ; établissement hybride |
| TLS serveur GHOST (`apicu/l3_tls.go`) | Préférence X25519MLKEM768, puis X25519, P-256 ; TLS ≥ 1.2 | Hybride si le client le propose |
| Autres TLS (Go ≥ 1.24) | X25519MLKEM768 proposé par défaut | Hybride si le serveur le propose |

## 5. Algorithmes faibles présents volontairement

MD5, SHA-1, RC4, DES, TLS 1.0 et `InsecureSkipVerify` n'apparaissent que dans :
- les **moteurs d'audit** qui doivent voir les vieux protocoles pour les signaler (`cbom`, `trust/inventory.go`, `fingerprint`, `discovery`, `passive`, `webcheck`…), chacun avec une justification `#nosec` ;
- les **règles d'analyse de code** (`codeaudit`) et leur corpus de test ;
- SNMPv3 (`collect/snmp.go`) : SHA-1 accepté si l'équipement audité ne propose rien d'autre ;
- `ghost-agent/enroll.go` : `InsecureSkipVerify` remplacé par un épinglage dans `VerifyConnection` ;
- le banc d'essai (`bench/tlshygiene.go`).

Aucun n'est utilisé pour protéger des données de GHOST ou de SENTINEL.

## 6. Constats

1. **Commentaire incohérent** dans `sentinel-msg/src/group.rs` : l'en-tête annonce `MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519`, alors que la constante utilisée est `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`. À corriger (commentaire ou choix de suite, à trancher dans `docs/DECISIONS.md`).
2. **Rupture de RSA classique** : actions à faire seulement si l'annonce est confirmée.
   - Retirer RS256 et PS256 de l'OIDC.
   - Exiger des certificats ECDSA ou Ed25519 pour les flux CAP.
   - Refuser les clés d'hôte SSH `ssh-rsa`.
   - Épingler les autorités des SaaS.
3. **Rupture quantique** : tout ce qui est en Ed25519 ou ECDSA est également exposé, c'est-à-dire tout le socle d'authenticité.
   - Prévoir des signatures hybrides Ed25519 + ML-DSA, d'abord pour le registre d'audit, les mises à jour et les paquets de pays, qui ont une longue durée de vie.
   - Prévoir aussi la PKI interne.
   - Une **cryptographie interchangeable** (agilité) suppose un identifiant d'algorithme dans chaque format signé : à vérifier format par format.
