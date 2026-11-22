# SENTINEL – Services côté serveur (backend)

> Code : `sentinel/backend` (module Go `github.com/SamGhosted/SENTINEL/sentinel/backend`). Architecture : §9. Décision : D35. **Code seulement : aucun déploiement** (D9).

## 1. Principe

Les serveurs **accélèrent** mais ne sont **jamais indispensables** : les téléphones vérifient tout localement (alertes, paquets) et les messages restent chiffrés de bout en bout. Le serveur n'est pas une source de confiance.

## 2. Composants

| Paquet | Rôle |
|---|---|
| `internal/wire` | conventions d'octets communes avec le cœur Rust : signature Ed25519 à étiquette de domaine, empreintes SHA-256 préfixées |
| `internal/authority` | vérification XML-DSig des flux CAP (goxmldsig isolé ; certificats épinglés par flux, SHA-2 seulement, une signature enveloppée couvrant tout le document) |
| `internal/alert` | lecture CAP 1.2 (XML strict, DTD et entités refusées, taille bornée), conversion au format SENTINEL, **contrôle de juridiction avant signature**, enveloppe `SAL1` identique au Rust |
| `internal/signer` | **isolation des clés** : processus séparé (`sentinel-signer`) joignable seulement par socket Unix, qui ne sait faire qu'une chose — signer une alerte — et **revérifie** format, pays, catégorie, zone et validité avant de signer ; limite de débit ; fichier de clé exigé en mode 0600 ; interface prête pour un coffre PKCS#11 (D11) |
| `internal/ingest` | lecture des flux CAP officiels configurés, conversion, signature, stockage idempotent |
| `internal/packs` | fabrique de paquets pays : manifeste (empreintes par fichier et par morceau de 64 Kio), signature `SPK1`, publication monotone |
| `internal/store` | stockage : implémentation en mémoire et **PostgreSQL**, mêmes tests de contrat |
| `internal/api` | HTTP : relais, alertes, paquets, morceaux, comptes, synchronisation |

Exécutables : `sentinel-server`, `sentinel-signer`, `sentinel-pack` (fabrique), `sentinel-sign-cap` (développement et interopérabilité).

## 3. API

| Route | Usage | Authentification |
|---|---|---|
| `PUT /v1/relay/{étiquette}` | déposer une trame maillée scellée (tailles 512/2 048/8 192/32 768, en-tête `SMB1`) | aucune (contenu illisible) |
| `POST /v1/relay/{étiquette}/claim` | **réserver** l'étiquette avec une clé propre à cette étiquette, dérivée d'un secret que seul le destinataire possède (premier arrivé ; 48 h, renouvelable) | preuve de possession de la clé |
| `POST /v1/relay/{étiquette}/take` | retirer (et supprimer) jusqu'à 64 trames | requête signée par la clé de réservation (horodatage ± 5 min, nonce) ; étiquette non réservée = refus |
| `GET /v1/alerts/{PAYS}` | enveloppes d'alertes actives (vérifiées ensuite par le téléphone) | aucune |
| `GET /v1/packs/{PAYS}`, `GET /v1/chunks/{empreinte}` | manifeste signé, morceaux | aucune |
| `POST /v1/accounts` | créer un compte : clé publique + **preuve de possession** ; compte mineur seulement avec l'**approbation signée** d'un compte adulte | signature |
| `PUT/GET /v1/sync/{nom}` | sauvegarde chiffrée de bout en bout, opaque, avec contrôle de version (conflit si version périmée) | requête signée (horodatage ± 5 min, nonce anti-rejeu, empreinte du corps) |

Pas de mot de passe : un compte est une clé Ed25519.

## 4. Minimisation des données

- Relais : seulement l'étiquette pseudonyme, la trame scellée et une expiration **arrondie à l'heure** ; purge automatique ; dédoublonnage ; quota par étiquette ; durée ≤ 7 jours.
- Comptes : clé publique, type, parent éventuel, **jour** de création.
- Aucune adresse IP enregistrée (pas de journal d'accès) ; aucun contenu lisible ; aucun graphe de contacts.

## 5. Vérifications

```bash
cd sentinel/backend && go vet ./... && go test ./... && go test -race ./...
```

Tests de contrat PostgreSQL : définir `SENTINEL_TEST_DATABASE_URL` (base jetable ; la CI en fournit une). `govulncheck` tourne en CI (l'hôte `vuln.go.dev` n'était pas joignable depuis l'environnement de développement de la session autonome).

**Interopérabilité Go ↔ Rust** : `sentinel/scripts/interop.sh` génère des clés jetables (`.sentinel-dev/`, ignoré par Git), signe une alerte CAP et un paquet avec le backend Go, puis les fait vérifier par le cœur Rust (`sentinel-keytool`) ; une alerte altérée doit être rejetée.

## 6. Limites de débit et proxy de bordure

Le serveur ne garde aucune adresse de client (§4). Ses limites sont donc :

- **globales** par famille de routes (`Register`, `Relay`, `Sync`) : elles protègent la capacité du serveur ;
- **par compte** sur les routes authentifiées (`/v1/sync`, 5 requêtes par seconde, rafale de 10, défaut `Limits.PerAccount`) : un compte qui inonde le serveur est freiné sans priver les autres (audit AUD-09, test `TestPerAccountRateLimit`). La clé est l'identifiant de compte, jamais une adresse ; la mémoire est bornée (100 000 comptes actifs, les seaux inactifs depuis une minute sont libérés d'abord).

La limitation **par adresse** (création de comptes, relais) revient au proxy de bordure. Une configuration Nginx est fournie : `sentinel/deploy/nginx-sentinel.conf` (TLS, journaux d'accès désactivés, aucune adresse transmise au serveur, budgets par adresse en mémoire seulement). **Ne pas exposer `sentinel-server` directement sur Internet** : sans ce proxy, un seul client peut épuiser le budget global de création de comptes.

## 7. Limites connues

- La signature XML (XML-DSig) des autorités est vérifiée par `internal/authority` (D46) pour les flux dont le certificat est épinglé (`SENTINEL_CAP_AUTHORITY_CERTS`). Seul le document **vérifié** est ingéré, et `authority_signature_verified` passe alors à `true`. Sans certificat épinglé, le drapeau reste à `false`. Les téléphones ne s'appuient jamais sur ce drapeau : ils vérifient la chaîne SENTINEL.
- Le backend ne vérifie pas la signature ML-DSA de la racine sur les certificats (pas de ML-DSA auditée dans la bibliothèque standard Go) : ce sont les téléphones qui vérifient la chaîne complète.
- Pas de déploiement, pas de coffre matériel (fin de projet, D9, D11).
