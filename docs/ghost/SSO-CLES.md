# GHOST — connexion par l'annuaire et clés physiques (évolution E18)

**État : en partie fait, en partie BLOQUÉ.** E18 exige des bibliothèques **auditées intégrées dans `vendor`** pour OpenID Connect, SAML 2.0 et WebAuthn, et **jamais une implémentation maison**. Aucune n'est dans `vendor/` aujourd'hui. Leur ajout est une décision de chaîne d'approvisionnement : il a été refusé dans cette session sans l'accord du propriétaire, et la règle « pas de cryptographie maison » interdit d'écrire ces protocoles soi-même. Rien n'a donc été contourné.

## 1. Ce qui est fait

- **Correspondance groupes de l'annuaire → rôles GHOST** (`ghost/internal/sso`) :
  - une liste vérifiée (groupe → `lecteur`, `analyste` ou `admin`, 200 au plus, sans doublon) ;
  - le rôle le plus élevé l'emporte ;
  - **sans groupe reconnu, aucun accès** : un compte de l'annuaire n'est pas, de lui-même, un compte GHOST.
- **Administrateur = facteur fort obligatoire** : `Authorize` refuse le rôle `admin` si le fournisseur n'atteste pas une authentification résistante à l'hameçonnage (clé physique ou clé d'accès WebAuthn, attribut `amr` en OIDC ou contexte d'authentification en SAML).
- **Contrat `Provider`** : `Begin` (redirection vers l'annuaire) et `Finish` (vérification de la signature, de l'émetteur, de l'audience, de l'expiration et du nonce). L'implémentation par la bibliothèque auditée s'y branchera.
- **Compte de secours local** :
  - `ghost-console break-glass -name secours` marque un compte local, avec son mot de passe et son TOTP, comme compte de secours pour le cas où l'annuaire est indisponible ;
  - le marquage est journalisé (`account.breakglass`) ;
  - **chaque connexion** avec ce compte est journalisée à part (`console.login.breakglass`) et **signalée immédiatement** sur les canaux E9 (gravité élevée).

## 2. Ce qui est bloqué, et ce qu'il faut pour le débloquer

| Besoin | Bibliothèque proposée | Licence |
|---|---|---|
| OpenID Connect (Entra ID, Google, Keycloak) | `github.com/coreos/go-oidc/v3`, avec `github.com/go-jose/go-jose/v4` et `golang.org/x/oauth2` | Apache-2.0, Apache-2.0, BSD-3 |
| SAML 2.0 | `github.com/crewjam/saml`, avec `github.com/beevik/etree` et `github.com/russellhaering/goxmldsig` | BSD-2, BSD-2, Apache-2.0 |
| WebAuthn et clés d'accès | `github.com/go-webauthn/webauthn`, avec ses dépendances (`fxamacker/cbor`, `golang-jwt/jwt/v5`, `google/go-tpm`…) | BSD-3, MIT, MIT, Apache-2.0 |

Toutes sont compatibles avec un code fermé. La proposition **P8** de `docs/DECISIONS.md` demande l'accord du propriétaire pour les intégrer. Une fois l'accord donné :
- `go get` des versions retenues, puis `go mod vendor` ;
- mise à jour de `LICENCES-TIERCES.md` ;
- implémentation de `Provider` par go-oidc et crewjam/saml ;
- enregistrement et vérification WebAuthn dans la console, en plus du TOTP ou à sa place, **obligatoire pour les administrateurs** ;
- tests contre un Keycloak de laboratoire et un authentificateur WebAuthn virtuel.

## 3. Vérifications

Tests :
- correspondance des groupes : rôle le plus élevé, groupe inconnu sans accès, administrateur refusé sans facteur fort, listes invalides refusées ;
- connexion avec le compte de secours : journalisée à part et signalée ;
- compte inconnu refusé au marquage.

**Non fait** : OIDC, SAML et WebAuthn eux-mêmes (voir §2). Le critère de fin d'E18 (« connexion par OpenID Connect avec un Keycloak de laboratoire, et connexion par clé physique WebAuthn ») n'est donc **pas atteint**.
