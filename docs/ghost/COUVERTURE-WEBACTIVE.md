# Couverture applicative — classes web face aux moteurs GHOST

*Palier 2 du « Chantier applicatif L3 » ([FEUILLE-DE-ROUTE-RED.md](FEUILLE-DE-ROUTE-RED.md),
décision D61). Établi le 30/11/2026.*

Ce document confronte les ~40 classes web des fiches `hunt-*` (dépôt MIT
elementalsouls/Claude-BugHunter) à ce que GHOST **fait déjà**. Conclusion
directrice : **le palier 2 n'est pas « 40 moteurs neufs ».** Une grande part est
déjà couverte par `webcheck`, `active`, `cbom`, `fingerprint`, `passive`,
`discovery` et les moteurs de protocole. Le reste se partage en trois : une poignée
de classes réellement intégrables en confirmation bénigne L3 (dont deux déjà faites),
des classes qui exigent une **infrastructure hors-bande** (serveur témoin), et des
classes qui **sortent du degré L3 sans dommage de D57** (elles demandent une écriture,
des identifiants, ou un vecteur non bénin) et ne sont atteignables qu'au degré L5 en
préproduction, non en L3.

Statuts : ✅ couvert · 🟢 ajouté par `webactive` · 🟡 intégrable en L3 bénin (à faire) ·
🔵 besoin d'infra hors-bande (décision) · 🟥 hors degré L3 sans dommage (L5 préprod, D57).

## A. Déjà couvert par un moteur existant

| Classe `hunt-*` | Moteur | Règle / technique |
|---|---|---|
| clickjacking, en-têtes manquants (HSTS, CSP, X-Content-Type…) | `webcheck` | `WEBCHECK-MISSING-HEADER` |
| open-redirect | `webcheck` | `WEBCHECK-OPEN-REDIRECT` (paramètre pointé vers un domaine témoin) |
| xss / html-injection (réfléchi) | `webcheck` | `WEBCHECK-OUTPUT-ENCODING` (témoin inerte renvoyé brut) |
| divulgation d'erreur (stack trace, préfixes SGBD) | `webcheck` | `WEBCHECK-ERROR-DISCLOSURE` |
| sqli | `webcheck` | `WEBCHECK-SQL-INJECTION` (preuve temporelle bornée, sans extraction) |
| listing de répertoire / source-leak partiel | `webcheck`, `active` | `WEBCHECK-DIR-LISTING`, `ACTIVE-EXPOSED-RESOURCE` |
| exposition de ressource/chemin privé (fichiers de sauvegarde, .git, admin) | `active` | `exposed-resource-check` |
| tls-network (HSTS, suites faibles, certificat) | `cbom`, `passive` | inventaire crypto + analyse hors ligne |
| subdomain (prise de contrôle, énumération) | `discovery` + OSINT | découverte non intrusive |
| inventaire de services / bannières (springboot actuator, ntlm-info au niveau service) | `fingerprint`, `discovery` | empreinte lecture seule |

## B. Ajouté par `webactive` (ce chantier)

| Classe | Technique | Statut |
|---|---|---|
| idor / bola (accès direct non authentifié à un objet) | `bola-witness-check` | 🟢 fait (palier 1) |
| cors mal configuré (origine arbitraire renvoyée) | `cors-witness-check` | 🟢 fait (palier 2) |
| host-header (réflexion dans une redirection, empoisonnement de réinitialisation) | `host-header-check` | 🟢 fait (palier 2) |
| ntlm-info (divulgation de noms internes dans le défi NTLM Type-2 sur HTTP) | `ntlm-info-check` | 🟢 fait (palier 3) |
| ssrf aveugle / interaction hors-bande (témoin placé dans un paramètre déclaré) | `interaction-check` + collecteur `internal/oob` | 🟢 fait (D62, confirmation hors-bande) |

## C. Intégrables en confirmation bénigne L3 — décision prise (palier 2 clos)

Décision (porteur de projet délégué, 2026-12-02) : **ne pas tordre l'invariant de sûreté
« corps jamais lu » du moteur `webactive`** pour cocher ces classes, et ne pas dupliquer un
moteur existant. Le palier 2 est donc clos avec les trois techniques livrées (B). Routage des
classes restantes :

| Classe | Décision |
|---|---|
| source-map (.js.map) | **Couvert** par `active` (`exposed-resource-check`) : un chemin déclaré qui répond 2xx. Pas de technique nouvelle. |
| shadow-api / spa-api (surface non documentée) | **Couvert** par `fingerprint`/`discovery`. Pas de technique nouvelle. |
| graphql (introspection ouverte) | **Reporté.** L'introspection exige un corps POST et la lecture du corps de réponse, contraires à l'invariant « en-têtes seuls, corps jamais lu » de `webactive`. Appartient à une future variante à **corps borné** (sur le modèle de `webcheck`), pas au moteur en-têtes-seuls. |
| grpc (réflexion de service) | **Reporté.** Travail protocole gRPC distinct ; hors du moteur HTTP en-têtes-seuls. |

## D. Besoin d'infrastructure hors-bande — décision requise

Ces classes se prouvent proprement par un **rappel hors-bande** vers un serveur témoin
que l'instance contrôle (le serveur enregistre la requête que la cible lui a envoyée).
Sans ce composant, pas de preuve bénigne fiable. Décision à prendre : **GHOST se dote-t-il
d'un collecteur hors-bande par instance** (dans le périmètre, journalisé) ?

ssrf (aveugle), xxe (hors-bande), oauth/saml (redirection vers témoin), websocket (CSWSH
via origine témoin — partiellement proche du CORS). 🔵

## E. Hors degré L3 sans dommage (D57) — L5 préproduction seulement

Ces classes exigent une **écriture**, des **identifiants**, un **changement d'état** ou un
**vecteur non bénin** (exécution, désérialisation, charge d'injection active). Par D57 elles
ne sont pas permises en L3 ; elles ne sont atteignables qu'au **degré L5 sur un actif
préproduction** (double approbation, objet témoin, nettoyage journalisé), et plusieurs
restent **interdites à tout niveau** (RCE réutilisable, déni de service). Elles relèvent de
R6 (preuve d'impact contrôlée) et de son contrat `PREUVE-IMPACT.md`, pas du moteur L3.

rce, deserialization, ssti, file-upload (écrit), api-misconfig/mass-assignment (écrit),
race-condition (écrit), http-smuggling (désynchronisation risquée), cache-poison, nosqli
(charge active), lfi/rfi (lecture de fichier réel — sauf variante témoin), jwt-crypto
(forge de jeton), mfa-bypass / forgot-password / ato / session / brute-force (flux
authentifiés + identifiants), business-logic (spécifique), captcha-bypass,
deserialization-spécifiques (laravel, aspnet viewstate, nodejs proto-pollution → RCE),
k8s/cicd (hors applicatif web). 🟥

## F. Ce que ça donne pour le palier 2

1. **Couverture réelle** : A (déjà fait) + B (ajouté) couvrent déjà les classes web les plus
   fréquentes en bug bounty. La carte de couverture R2 (`internal/catalog`) doit refléter
   cela plutôt que des cases vides.
2. **Reste franchement intégrable en L3** : les classes de C encore ouvertes (introspection
   GraphQL/gRPC, surface d'API, source-map). host-header est désormais fait (B). Chacune
   une revue de sûreté ; la plupart portent une petite réserve (corps de requête pour
   GraphQL, protocole pour gRPC, recoupement avec `fingerprint` pour la surface d'API).
3. **Deux décisions porteur de projet** avant d'aller plus loin :
   - **D (hors-bande)** : doter GHOST d'un collecteur hors-bande par instance ? Débloque
     ssrf, xxe, oauth/saml, websocket.
   - **variante IDOR authentifiée** et toutes les classes de E : elles supposent un
     **mécanisme sûr d'injection d'identifiants** (le jeton, §8) et relèvent de R6/L5, pas
     du moteur L3. À traiter dans R6, sous `PREUVE-IMPACT.md`.

Autrement dit, « finir le palier 2 » ne veut pas dire écrire 40 moteurs : cela veut dire
**acter la couverture existante, ajouter les ~5 classes L3 restantes, et porter le reste
vers R6 (L5 préprod) ou vers une décision d'infra hors-bande.** Prétendre livrer les 40 en
L3 bénin serait faux : la posture L3 sans dommage de D57 ne le permet pas.
