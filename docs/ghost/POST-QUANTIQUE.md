# GHOST et l'ère quantique : feuille de route

Statut : proposition (P9 dans `docs/DECISIONS.md`), accord de principe du propriétaire le 2026-12-05.
Objectif : GHOST doit avoir **un coup d'avance**. Il doit traiter dès aujourd'hui les problèmes que posera l'arrivée des calculateurs quantiques, à la fois pour sa propre sécurité et pour celle des organisations qu'il évalue.

## 1. Pourquoi maintenant

- **« Récolter maintenant, déchiffrer plus tard »** : un trafic chiffré enregistré aujourd'hui pourra être déchiffré quand un calculateur quantique suffisant existera. Les données à longue durée de vie (santé, juridique, secrets industriels, preuves d'audit) sont déjà exposées.
- **Inégalité de Mosca** : si *durée de confidentialité + durée de migration > délai avant le calculateur quantique*, il est déjà trop tard. Une migration cryptographique prend des années dans une organisation.
- **Échéances publiques** : l'ANSSI, le NIST (retrait de RSA et ECC prévu vers 2030-2035) et la CNSA 2.0 imposent l'hybride ou le post-quantique sur cette période.
- **Bibliothèque standard de Go (1.27, version du dépôt)** : elle fournit déjà ML-KEM (FIPS 203), ML-DSA (FIPS 204), HPKE post-quantique, TLS hybride (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) et les certificats X.509 ML-DSA. `x/crypto/ssh` fournit `mlkem768x25519-sha256`. On peut donc avancer **sans cryptographie maison ni nouvelle dépendance**.

## 2. Axe A : GHOST bien protégé

| # | Chantier | Contenu | État |
|---|---|---|---|
| A1 | Signature hybride | `internal/pqsig` : Ed25519 + ML-DSA-65, valide seulement si les deux composantes sont valides, avec séparation de domaine | **fait** |
| A2 | Agilité cryptographique | Chaque format signé porte `alg` et `key_id` ; vérification centralisée avec une liste d'algorithmes autorisés et une liste d'algorithmes retirés ; rotation des clés | **fait en partie** (10/12) : vérification centralisée `pqsig.VerifyAny` dans tous les formats signés (l'algorithme est choisi d'après la clé, avec un contexte par format) ; les clés hybrides sont acceptées partout ; liste d'algorithmes retirés **faite** (`pqsig.Retirement` : Ed25519 seul refusé à partir du 1er janvier 2031 ; les journaux restent vérifiables à la date de chaque enregistrement) |
| A3 | Registre d'audit | Points de contrôle signés en hybride (preuve à longue durée de vie : priorité 1) ; les anciens points restent vérifiables | **fait** (10/12) : clé hybride dérivée de la clé de l'instance par HKDF, clé publique hybride ajoutée à `ledger-pub.pem`, retour au classique refusé à l'écriture comme à la vérification |
| A4 | Mises à jour, paquets de renseignement, scellés de rapport | Passage à l'hybride | scellés de rapport et paquets de renseignement **faits** (10/12, `SignHybrid`) ; bases de mise à jour signées en hybride côté éditeur (`ghost-updater seal`) ; versions (`ghostd release sign`) et paquets signés en hybride par défaut, `-classical` pour les installations pas encore migrées ; `ghostd pqkey` donne la clé publique à faire confiance |
| A5 | Jetons du point de décision, approbations, mandats | Passage à l'hybride (durée de vie courte : en dernier) | jetons d'exécution **signés en hybride** (10/12) ; approbations et mandats acceptent les clés hybrides ; approbations humaines signées en hybride (`ghostd approval sign`, clé dérivée de la clé du signataire) ; journal d'urgence signé en hybride, sans retour arrière |
| A6 | PKI interne | AC racine ML-DSA-87 (ou double chaîne ECDSA + ML-DSA, selon la compatibilité des clients) ; feuilles mTLS des agents | **fait pour les agents** (10/12) : nouvelle autorité des agents en ML-DSA-87, clés d'agent ML-DSA-65 ; une autorité ECDSA existante reste valable jusqu'à son renouvellement ; certificat de la console à faire (dépend des navigateurs) |
| A7 | TLS de GHOST | Échange de clés hybride **imposé** entre composants GHOST (pas de repli classique) ; préféré sinon | **fait** (10/12) : `internal/pqtls` ; liaisons agents et capteurs en TLS 1.3 hybride seul (X25519MLKEM768, SecP384r1MLKEM1024, SecP256r1MLKEM768) ; connexions vers les systèmes des clients avec l'hybride en premier |
| A8 | SSH de GHOST | `mlkem768x25519-sha256` en tête de liste ; refus de `ssh-rsa` | **fait** (10/12) : `mlkem768x25519-sha256` en tête pour toutes les connexions SSH de GHOST |
| A9 | Données au repos | AES-256-GCM et Argon2id, déjà résistants (Grover) ; vérifier qu'aucune clé n'est transportée en RSA ou ECDH seul | à vérifier |
| A10 | HSM | Exiger le support de ML-DSA des HSM retenus (D11) | à intégrer à l'appel d'offres |

## 3. Axe B : GHOST protège mieux (le coup d'avance pour les clients)

GHOST dispose déjà d'une base : moteur `cbom` (inventaire cryptographique au format CycloneDX), test X25519MLKEM768 dans `trust/inventory.go`, détection de `mlkem` dans `sshaudit`.

| # | Capacité | Ce que GHOST apporte |
|---|---|---|
| B1 | Score de préparation quantique (**fait** 10/12, `internal/quantum`, `ghostd quantum`) | Une note par actif et par organisation : échange de clés hybride ou non, type de signature des certificats, durée de validité, SSH, VPN |
| B2 | Exposition « récolter maintenant » (**fait** 10/12) | Croiser la sensibilité et la durée de vie des données (inventaire, classification) avec les flux encore classiques ; c'est ce risque qu'il faut traiter en premier |
| B3 | Calcul de Mosca par actif (**fait** 10/12 : année limite de début de migration selon trois horizons, 2030, 2033, 2035) | Durée de confidentialité déclarée + délai de migration estimé, comparés à des scénarios d'arrivée du quantique ; l'urgence est datée |
| B4 | Couverture élargie | IKEv2 et IPsec (RFC 9370), OpenVPN et WireGuard, SSH, S/MIME, signature de code, jetons JWT et SAML, DNSSEC, HSM et cartes — **fait** : `ghostd quantum -usages` (IKEv2 avec RFC 9370, WireGuard avec clé partagée, OpenVPN, JWT, SAML, S/MIME, signature de code, DNSSEC) ; HSM, cartes et QKD restent à faire |
| B5 | Analyse de code (`codeaudit`) | Règles « non agile » : algorithmes codés en dur, RSA et ECDH sans hybride, tailles de clé figées ; correction proposée — **fait** : règles `GO-PQ-NOT-AGILE`, `GO-PQ-TLS-GROUPS` et `PQ-NOT-AGILE` (Python, JS, PHP, Java, C#) |
| B6 | Plan de migration | Ordre recommandé, dépendances, fournisseurs à relancer, conforme aux guides ANSSI et NIST — **fait** : `ghostd quantum -plan` (trois vagues, étapes dans l'ordre des dépendances, fournisseurs à relancer) |
| B7 | Suivi dans le temps (**fait** 10/12 : régressions entre deux évaluations, alerte Blue `crypto.pq-regression`) | Tendance de la préparation (module `trends`), alertes lors d'un retour à un algorithme classique |
| B8 | Veille | Paquet de renseignement signé (lui-même en hybride) : nouvelles normes, algorithmes dépréciés, avancées cryptanalytiques ; la liste des algorithmes retirés se met à jour sans nouvelle version — **fait** : champ `retired_algorithms` du paquet de veille signé ; une date ne peut qu'avancer, et seul Ed25519 peut être retiré par un paquet |
| B9 | Banc d'essai | Scénarios de laboratoire hybride, classique et mixte pour vérifier que les détections sont justes — **fait** : banc des profils classique, mixte et hybride seul (`internal/quantum/bench_test.go`) ; essai au labo : Reporté, non bloquant |

## 4. « Quantique » au sens strict

- **Distribution quantique de clés (QKD)** : elle demande du matériel et des liaisons dédiés (fibre, satellite), et l'ANSSI la juge aujourd'hui complémentaire, pas suffisante seule. GHOST ne la met pas en œuvre ; il peut en **auditer** la configuration si un client en possède (B4, plus tard).
- **Générateur quantique d'aléa (QRNG)** : optionnel, comme source d'entropie **mélangée** à `crypto/rand`, jamais seule. À envisager pour les cérémonies de clés.
- La protection face au quantique repose donc sur le **post-quantique** (logiciel normalisé) et sur l'**agilité**.

## 5. Ordre proposé

1. A2 + A3 : agilité et registre d'audit hybride.
2. B1 + B2 : score de préparation et exposition « récolter maintenant », à partir de `cbom` et `trust`.
3. A6 + A7 + A8 : PKI et transports.
4. B3 à B9, A4, A5.

## Certificat de la console

La console garde un certificat ECDSA : les navigateurs n'acceptent pas encore les certificats ML-DSA. L'échange de clés de la console est déjà hybride (X25519MLKEM768), ce qui protège contre la collecte aujourd'hui pour un déchiffrement plus tard. Le certificat passera en ML-DSA quand les navigateurs le prendront en charge. L'autorité des agents, elle, est déjà en ML-DSA-87 : elle ne dépend d'aucun navigateur.

## Signataires internes (12/12)

Mandats (`ghostd` et console : une nouvelle clé de signataire est enregistrée en hybride ; une clé déjà enregistrée en Ed25519 continue de signer en classique jusqu'à sa rotation), scellés de rapport du cabinet et manifeste de la console : **signés en hybride**. Ordres, listes d'approbateurs et paquets de l'antivirus, politiques Apicu et attestations de propriété : fonctions hybrides disponibles (`SignOrderHybrid`, `SignApproversHybrid`, `SignPackHybrid`, `SignPolicyHybrid`, `SignAttestationHybrid`) et vérifiées ; leurs outils de signature passeront en hybride à la rotation des clés de chaque client.

Reste : HSM et cartes à puce, et la QKD (audit seulement), qui demandent du matériel ; certificat de la console en ML-DSA quand les navigateurs l'accepteront.
