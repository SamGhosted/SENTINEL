# GHOST Apicu — pare-feu et WAF à 8 couches

Branche : `claude/ghost-apicu`. Composant interne de GHOST (non vendu séparément), piloté par le SaaS GHOST comme le reste.

## Principe : 8 couches empilées, chacune une technique différente

Chaque requête traverse **les 8 couches dans l'ordre** ; contourner l'une ne contourne pas les autres. Le pare-feu (couches 1 et 7 côté noyau) et le WAF (couches 2 à 8 côté HTTP) forment un seul produit, une seule politique, un seul journal.

| # | Couche | Ce qu'elle arrête |
|---|---|---|
| 1 | **Réseau** | plages interdites, adresses de la veille GHOST, débit par adresse, adresses bannies par les autres couches ; côté noyau : ports fermés par défaut, administration réservée à des plages (nftables) |
| 2 | **Protocole** | méthodes non prévues, noms d'hôte inconnus, en-têtes et URI démesurés, octets de contrôle, **contrebande de requêtes** (Content-Length / Transfer-Encoding) |
| 3 | **Chiffrement** | HTTP en clair, TLS < 1.2, **décalage entre le nom TLS et l'hôte** (domain fronting) ; TLS 1.2+ à confidentialité persistante, bibliothèque standard |
| 4 | **WAF** | OWASP Core Rule Set 4 sur le moteur Coraza : injections SQL, XSS, inclusion de fichiers, injection de commandes, Log4Shell, scanners… ; **patchs virtuels** envoyés par GHOST |
| 5 | **API** | modèle positif : routes, méthodes et types de contenu déclarés, taille et profondeur JSON, débit par route |
| 6 | **Robots et abus** | **pièges** (`/.env`, `/.git/config`…), outils de scan, **bourrage d'identifiants** compté par compte sur toutes les adresses, recherche de chemins en force |
| 7 | **Sorties** | **fuites dans les réponses** : numéro de carte complet (Luhn + préfixes d'émetteurs), clé privée, clé d'accès cloud, message d'erreur interne, liste de répertoire ; côté noyau : sorties du serveur limitées à une liste (un serveur compromis ne peut pas « appeler chez lui ») |
| 8 | **Identité** | **zéro confiance** : les chemins sensibles (`/admin`…) exigent un jeton signé Ed25519, de courte durée (≤ 12 h), émis après authentification multifacteur, pour ce site et ces chemins ; ou un certificat client |

## Ce qui est innovant

1. **Capteurs et escalade entre couches** : ce que voit une couche haute (un piège, un outil de scan) n'est jamais perdu quand une couche basse bloque d'abord ; une adresse bloquée à répétition, par n'importe quelles couches, est bannie au niveau réseau. Découvert par l'essai de bout en bout : sans cela, le WAF bloquait `/.env` avant que la couche 6 puisse bannir le visiteur.
2. **Patchs virtuels issus de l'audit** : une faiblesse trouvée par la Red Team ou la veille devient une règle WAF signée, appliquée en quelques secondes en attendant la correction. Les patchs sont **cantonnés à leur plage d'identifiants** (9 000 000–9 099 999) et ne peuvent ni remplacer ni désactiver une règle CRS.
3. **Pare-feu à confirmation** : une nouvelle règle noyau est **annulée automatiquement** si l'agent ne joint plus le SaaS dans les 2 minutes ; une politique erronée ne peut jamais couper durablement un serveur.
4. **Mode apprentissage par couche** : chaque couche peut d'abord *observer* (ce qu'elle aurait bloqué est remonté) avant de bloquer ; on active le blocage couche par couche, sans casser le site.
5. **Fuites sortantes** : la plupart des WAF regardent les entrées ; Apicu inspecte aussi les réponses.

## Sécurité de conception

- **Fermé en cas de panne** : une couche qui échoue (erreur, panique) bloque, sauf réglage contraire explicite.
- **Politique signée** (Ed25519, bibliothèque standard), vérifiée par l'agent ; **rejeu refusé** (numéro de version strictement croissant) ; une politique qui ne se compile pas est refusée en bloc et la précédente reste en vigueur ; le cache local est revérifié au redémarrage.
- **Protégé dès la première seconde** : sans politique reçue, une politique par défaut protectrice s'applique (toutes couches, WAF niveau 1, pièges, fuites).
- **Rien n'est appris à l'attaquant** : la page de refus ne donne qu'une référence ; la couche et la règle sont dans le journal.
- **Serveur durci** : délais contre les connexions lentes, en-têtes bornés, corps lu une seule fois et borné, adresse réelle du client prise seulement derrière des relais déclarés, en-tête d'identité jamais accepté de l'extérieur, version du serveur masquée.
- **Le hub refuse de publier** une politique que les agents refuseraient, ou qui verrouillerait tout le monde dehors (chemins protégés sans émetteur de jetons).
- Agents connus du SaaS par l'empreinte SHA-256 de leur jeton seulement, comparée en temps constant.

## Mesures

- Essai de bout en bout réel (site, hub SaaS en HTTPS, agent) : page normale 200 ; injection SQL et XSS 403 ; patch virtuel 403 ; `/admin` sans jeton 401, avec jeton signé autorisé ; contrebande de requêtes 403 ; événements reçus par le SaaS.
- Aucun faux positif sur un corpus de requêtes ordinaires (accents, apostrophes, téléphone, mots de passe à symboles).
- **0,1 ms par requête légitime** à travers les 8 couches (≈ 9 600 requêtes/s par cœur).
- Règles noyau appliquées et relues sur un vrai noyau Linux (test `GHOST_NFT_LIVE=1`).

## Code tiers intégré

Comme demandé, rien n'est téléchargé ni installé à côté : le code source des bibliothèques est **intégré au dépôt** (`ghost/vendor/`, construit avec `go build` sans réseau) et les règles CRS sont embarquées dans le binaire. Seules des licences compatibles avec un code fermé sont retenues (Apache-2.0, MIT, BSD), mentions conservées : voir `LICENCES-TIERCES.md`. **Exclus pour cause de licence GPL** : Suricata, l'outil `nft` ; leurs fonctions sont couvertes par la couche 2 et par la bibliothèque nftables (Apache-2.0) qui parle directement au noyau.

## Déploiement

```
# SaaS (une fois)
ghost-apicu-hub keygen -out /etc/ghost/apicu-policy.key
ghost-apicu-hub agent-add -dir /var/lib/ghost/apicu -id boutique-1     # jeton affiché une fois
ghost-apicu-hub sign -dir /var/lib/ghost/apicu -key /etc/ghost/apicu-policy.key -in boutique-1.json
ghost-apicu-hub serve -dir /var/lib/ghost/apicu -addr :8443 -cert … -tls-key …
# accès à /admin pour une personne authentifiée (MFA faite par le SaaS)
ghost-apicu-hub token -key … -sub alice -host boutique.fr -paths /admin -ttl 8h -mfa-done

# Chez le client
ghost-apicu -config /etc/ghost-apicu/agent.json
```

## Limites et suite

- La remontée des événements Apicu dans la Blue Team (`ghostd blue`) et dans la console reste à câbler : les événements sont aujourd'hui des lignes JSON dans `events/<agent>.jsonl` du hub.
- L'authentification multifacteur des utilisateurs est supposée faite par le SaaS (portail à construire) ; `token -mfa-done` en tient lieu.
- Le hub sert un fichier de politique par agent ; la console du SaaS pour les rédiger reste à faire.
- HTTP/3 (QUIC) n'est pas servi ; WebSocket passe par le proxy sans inspection du flux après l'ouverture.
- Le pare-feu noyau suppose Linux et la capacité `CAP_NET_ADMIN` ; sans elle, l'agent laisse le noyau intact et le signale.
- Paranoïa CRS 1 par défaut : à monter site par site après une période d'apprentissage.
