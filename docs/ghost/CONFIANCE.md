# Confiance numérique : certificats, signatures, horodatage

Branche : `claude/ghost-confiance`. Outil : `ghost-trust` ; vue **Confiance numérique** de la console.

## Pourquoi maintenant

- **Durée de vie des certificats** (vote du CA/Browser Forum) : 200 jours depuis mars 2026, 100 jours en 2027, **47 jours en 2029**. Le renouvellement manuel devient impossible.
- **eIDAS 2** : la valeur juridique des signatures et des horodatages devient un sujet courant.
- **Post-quantique** : premiers standards du NIST (2024 : ML-KEM, ML-DSA, SLH-DSA) ; l'ANSSI recommande une migration hybride.

## 1. Cycle de vie des certificats

- `ghost-trust scan -endpoints a.fr:443,b.fr:8443` (ou console → Confiance → Analyser) : émetteur, noms, échéance, clé, signature, version TLS, chaîne, nom couvert.
- Alertes : expiré, moins de 7 jours, **moins d'un tiers de la durée de vie** (le moment où ACME renouvelle : au-delà, le renouvellement automatique a échoué), durée supérieure à ce qu'acceptent les navigateurs, chaîne invalide, nom non couvert, auto-signé, clé faible, signature SHA-1, TLS < 1.2.
- **Renouvellement automatique (ACME) dans l'agent Apicu** : section `acme` de `agent.json` ; l'agent obtient et renouvelle seul le certificat des sites qu'il protège, 16 jours avant l'échéance (adapté aux certificats de 47 jours). Il ne peut demander un certificat que pour les noms listés. Bibliothèque : `golang.org/x/crypto/acme/autocert`.
  ```json
  "listen_https": ":443", "listen_http": ":80",
  "acme": {"hosts": ["boutique.fr", "www.boutique.fr"], "email": "it@boutique.fr", "cache_dir": "/var/lib/ghost-apicu/acme"}
  ```
- Les problèmes deviennent des constats communs (rapport, conformité, EBIOS), chacun relié au certificat dans l'inventaire enregistré.

## 2. Transparence des certificats

`ghost-trust ct -domain boutique.fr -issuers "Let's Encrypt,Sectigo" -state ct-boutique.json` (ou console). Interroge les journaux publics (crt.sh) et signale : certificat émis par une **autorité non prévue** (élevé), certificat générique non prévu (moyen), **nouveau certificat** depuis la dernière surveillance. Une panne du service est une erreur, jamais « aucun certificat ».

*Non essayé contre crt.sh depuis l'environnement de développement (injoignable) ; testé contre un service simulé.*

## 3. Horodatage qualifié des preuves (RFC 3161)

- `ghost-trust stamp -in rapport.html -tsa URL` puis `ghost-trust verify -in rapport.html -tsr rapport.html.tsr`.
- Console lancée avec `-tsa URL` : **chaque rapport scellé est aussi horodaté** ; l'interface affiche l'autorité et l'heure.
- Seule l'empreinte SHA-256 du document part chez l'autorité, jamais le document.
- Vérification : signature CMS **du signataire réel** et sa chaîne (usage « horodatage »), à l'heure de l'horodatage, et empreinte. Un jeton qui associerait le vrai certificat de l'autorité à une signature faite par une autre clé est refusé (test dédié, jeton forgé au niveau CMS).
- **Essai réel** : horodatage par l'autorité publique de DigiCert, vérifié contre les racines du système ; jeton refusé après modification du fichier.
- Pour une **valeur juridique eIDAS**, utiliser l'URL d'un prestataire d'horodatage **qualifié** (liste de confiance européenne) ; GHOST ne délivre pas lui-même d'horodatage qualifié.

## 4. Préparation post-quantique

L'inventaire teste chaque point d'accès avec une poignée de main TLS qui ne propose **que** l'échange hybride X25519MLKEM768 : réussite = prêt. La console affiche la part des points d'accès prêts.

**Défaut trouvé et corrigé** par cet inventaire : la configuration TLS de GHOST (console, hub, Apicu) excluait l'échange hybride. Elle le propose désormais en premier : GHOST et tous les sites protégés par Apicu sont prêts.

Limite : seul l'échange de clés est testé ; les certificats post-quantiques (ML-DSA) ne sont pas encore déployés par les autorités publiques.

## 5. Autorité de certification interne

```
ghost-trust ca init  -dir <espace>/ca -org "Exemple SARL" -domains exemple.local -ranges 10.66.0.0/24
ghost-trust ca issue -dir <espace>/ca -names web.exemple.local,10.66.0.20 -out web          # serveur, 30 jours
ghost-trust ca issue -dir <espace>/ca -names admin.exemple.local -client -days 7 -out admin  # client (mTLS, couche 8 d'Apicu)
ghost-trust ca revoke -dir <espace>/ca -serial <hex>      # liste de révocation re-signée
ghost-trust ca ssh -dir <espace>/ca -pub id_ecdsa.pub -principals alice -hours 8 -out id_ecdsa-cert.pub
```

- **Contraintes de noms** dans le certificat racine : l'autorité ne peut émettre que pour ses domaines et plages, **même si sa clé fuit**.
- Certificats courts : 30 jours par défaut, 90 au plus ; SSH utilisateur 24 h au plus.
- Clé racine ECDSA P-384, fichier en 0600 (refusée si lisible par d'autres) ; à placer à terme dans un HSM ou un TPM.
- Certificats SSH : les serveurs font confiance une seule fois à l'autorité (`TrustedUserCAKeys`, `@cert-authority`) au lieu de copier chaque clé.
- La console fait confiance à cette autorité pour l'inventaire des points d'accès internes et affiche les certificats émis.

Recommandation : faire émettre le certificat de la console par l'autorité interne (`-cert` / `-key`) au lieu du certificat auto-signé du premier démarrage.

## Bibliothèques

Aucune cryptographie maison : bibliothèque standard Go (TLS, X.509, ECDSA, révocation), `golang.org/x/crypto` (acme, ssh), `digitorus/timestamp` (BSD-2) et `digitorus/pkcs7` (MIT) pour les formats RFC 3161 et CMS.

**Montée de version de Go** : `digitorus/pkcs7` corrige des failles de son analyseur BER (justement celui qui lit les réponses des autorités) dans des versions qui exigent Go 1.27. GHOST passe donc de Go 1.26.11 à **Go 1.27.4** (`go.mod`, image Docker ; la CI lit la version dans `go.mod`). Les 78 paquets passent leurs tests avec Go 1.27.4.
