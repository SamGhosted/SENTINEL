# GHOST — connexion par l'annuaire et clés physiques (évolution E18)

**État : fait et testé hors ligne.** Les protocoles viennent de bibliothèques auditées intégrées dans `vendor` (décision P8, accord du propriétaire du 2026-11-28), jamais d'une implémentation maison :

| Besoin | Bibliothèque | Licence |
|---|---|---|
| OpenID Connect (Entra ID, Google, Keycloak) | `github.com/coreos/go-oidc/v3`, avec `go-jose/go-jose/v4` et `golang.org/x/oauth2` | Apache-2.0, Apache-2.0, BSD-3 |
| SAML 2.0 (ADFS, Entra ID, Keycloak) | `github.com/crewjam/saml`, avec `beevik/etree` et `russellhaering/goxmldsig` | BSD-2, BSD-2, Apache-2.0 |
| Clés physiques et clés d'accès (WebAuthn, FIDO2) | `github.com/go-webauthn/webauthn`, avec `fxamacker/cbor`, `golang-jwt/jwt/v5`, `google/go-tpm`… | BSD-3, MIT, MIT, Apache-2.0 |

La liste complète des dépendances et de leurs licences est dans `LICENCES-TIERCES.md`.

## 1. Connexion par l'annuaire

- **OpenID Connect** (`internal/sso/oidc.go`) :
  - flux par code avec **PKCE S256**, `state` et `nonce` ;
  - jeton d'identité vérifié par go-oidc : signature avec les clés publiées par le fournisseur, émetteur, audience, expiration ;
  - nonce comparé (un jeton rejoué est refusé).
- **SAML 2.0** (`internal/sso/saml.go`) :
  - demande initiée par GHOST (HTTP-Redirect), réponse en HTTP-POST vérifiée par crewjam/saml : signature, audience, destinataire, validité ;
  - la réponse doit répondre à **cette** demande : pas d'assertion non sollicitée, pas de rejeu ;
  - les métadonnées de GHOST sont servies sous `/api/sso/saml/metadata`.
- **Rôle donné par les groupes** de l'annuaire (`-sso-map`, liste `{group, role}`). Le rôle le plus élevé l'emporte, et **sans groupe reconnu, aucun accès**.
- **Administrateur = facteur résistant à l'hameçonnage attesté par le fournisseur** :
  - en OIDC, `amr` contient `hwk`, `swk` ou `fido`, ou `acr` fait partie des valeurs déclarées ;
  - en SAML, le contexte d'authentification est déclaré fort (X509, `multipleauthn`, ou une classe FIDO2 configurée).
- Chaque connexion, refus ou échec est journalisé avant l'ouverture de la session (`login.sso`, `login.sso.refused`, `login.sso.failed`). Le cookie de déroulement est à usage unique, valable 10 minutes et limité à `/api/sso/`.

```
ghost-console serve … -public-url https://ghost.labo:8770 -sso-map groupes.json \
  -oidc-issuer https://keycloak.labo/realms/labo -oidc-client ghost-console -oidc-secret-file /etc/ghost/oidc.secret
# ou : -saml-idp-metadata idp.xml -saml-key sp.key -saml-cert sp.crt
```

Le secret client vient du coffre, dans un fichier hors de Git.

## 2. Clés physiques et clés d'accès (WebAuthn)

- **Enregistrement** par l'utilisateur connecté : `POST /api/keys/register/begin`, puis `/finish`. Il est journalisé (`key.register`), et une clé déjà enregistrée est exclue.
- **Connexion** : quand un compte a une clé, le mot de passe et le TOTP ne suffisent plus. La console répond `{"next": "key"}` et la clé doit signer le défi (`/api/login/key/begin`, puis `/finish`). La vérification couvre :
  - l'origine, ce qui fait échouer un site d'hameçonnage ;
  - la signature ;
  - le compteur : une clé copiée est refusée et journalisée (`login.key.clone-warning`).

  Il y a un seul essai par étape.
- **`-require-admin-key`** : un administrateur sans clé est refusé. Seul le **compte de secours** passe, et il est journalisé et signalé. Il faut enregistrer les clés des administrateurs avant d'activer l'option.
- Une configuration des clés invalide refuse les connexions qui en auraient besoin, au lieu de les laisser passer (fail closed).

```
ghost-console serve … -webauthn-rpid ghost.labo -webauthn-origins https://ghost.labo:8770 -require-admin-key
```

## 3. Compte de secours local

`ghost-console break-glass -name secours` marque un compte local, avec son mot de passe et son TOTP, comme compte de secours pour le cas où l'annuaire est indisponible. Chaque connexion avec ce compte est journalisée à part (`console.login.breakglass`) et **signalée immédiatement** sur les canaux E9.

## 4. Vérifications

| Test | Ce qu'il vérifie |
|---|---|
| `TestOIDCLogin` | Fournisseur OIDC de laboratoire qui signe ses jetons avec go-jose : connexion avec rôle et facteur fort ; administrateur sans clé refusé ; nonce rejoué, mauvais état et signature forgée refusés ; émetteur en HTTP refusé |
| `TestSAMLLogin` | Échange réel avec le fournisseur d'identité de crewjam/saml : assertion signée avec groupes et contexte d'authentification acceptée ; réponse à une autre demande et réponse altérée refusées |
| `TestPhysicalKeyLogin` | Authentificateur WebAuthn virtuel (ES256) : enregistrement, puis connexion en deux étapes ; assertion rejouée, clé inconnue, origine d'un autre site et administrateur sans clé (si exigée) refusés |
| `TestDirectoryLogin` | Parcours de la console : session ouverte pour un analyste ; administrateur sans facteur fort, groupe inconnu, état forgé et cookie réutilisé refusés |

## 5. Essai avec un vrai Keycloak (labo du 28 novembre 2026)

Keycloak 26.0.7, domaine `labo`, client `ghost-console` (flux par code, PKCE S256), groupes transmis dans le jeton (`groups`), console GHOST derrière Apicu :

| Compte | Résultat |
|---|---|
| alice, groupe `ghost-analystes` | connexion par la page Keycloak, retour dans la console, rôle « analyste » |
| dave, aucun groupe GHOST | refusé, message en français sur la page de connexion |
| carl, groupe `ghost-admins`, sans clé physique | refusé : un administrateur doit utiliser une clé |

Deux défauts trouvés et corrigés pendant l'essai :
- la protection devant la console bloquait le retour de l'annuaire quand celui-ci est désigné par une adresse IP (paramètre `iss` de la RFC 9207, lu comme une attaque) ;
- un refus affichait un message technique brut, en anglais, sans retour possible : la personne revient maintenant sur la page de connexion avec le motif en français (le détail reste au journal).

Reste à faire avec du vrai matériel : la connexion avec une vraie clé physique (YubiKey, clé d'accès d'un téléphone) dans un navigateur, et un essai avec Entra ID et en SAML.
