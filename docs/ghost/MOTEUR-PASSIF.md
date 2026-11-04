# GHOST – Moteur L1 « passif »

Premier moteur d'analyse passive (ARCHITECTURE §4.1, §8). Code : `ghost/internal/engines/passive`.

## Ce qu'il fait

Il analyse des **données publiques déjà collectées** sur un actif déclaré, transmises dans les paramètres de la demande :

| Technique | Entrée | Exemples de constats |
|---|---|---|
| `dns-records` | enregistrements DNS au format zone (`nom [TTL] [CLASSE] TYPE valeur`, sortie de `dig` comprise) | SPF permissif (`+all` ou `all`), neutre ou multiple, DMARC absent, multiple, invalide ou en simple surveillance, CAA absent, serveur de noms unique |
| `http-headers` | en-têtes d'**une** réponse publique | HSTS absent ou court, CSP qui autorise des scripts en ligne sans nonce ni empreinte ou `eval`, version du serveur divulguée, cookies sans `Secure`/`HttpOnly` |
| `certificate` | certificat public au format PEM (par exemple issu d'un journal de transparence) ; une entrée qui contient aussi une clé privée est refusée | expiré ou proche de l'expiration, nom non couvert, signature ou clé faible, durée excessive, auto-signé |

## Ce qu'il ne fait pas

- **Aucune connexion** : le moteur ne reçoit pas le contrôleur de sortie et n'importe aucun paquet réseau. Collecter les données auprès de la cible serait un moteur L2, avec son propre jeton et sa session de sortie.
- **Rien au-dessus de L1** : `Execute` refuse tout autre niveau, même si le point de décision l'avait laissé passer.
- **Rien hors mandat** : la cible (`subject`) doit être l'unique cible de la demande ; le point de décision refuse tout actif hors périmètre.

## Chemin autorisé

`Plan` → demande L1 → orchestrateur → point de décision (journal) → jeton → `execution.start` → `Execute` → `execution.finish`. Le moteur déclare ses techniques au catalogue (`passive.Register`) ; la politique vérifie le niveau, elle ne lui fait pas confiance.

## Résultats (§13)

Rapport JSON canonique : preuve (extrait de l'entrée), niveau de confiance (*confirmée*, *probable*, *théorique*), empreinte SHA-256 de l'entrée, date de référence = celle de la demande. Même demande, mêmes octets. Le registre ne reçoit que l'empreinte du rapport et un résumé chiffré, jamais le contenu. Les valeurs de cookies et les en-têtes d'identification (`Cookie`, `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token`, `X-CSRF-Token`, `X-XSRF-Token`, `X-Amz-Security-Token`) sont écartés, et **aucun message d'erreur ne cite l'entrée** (seulement un numéro de ligne), car l'orchestrateur journalise l'erreur.

Niveaux de confiance : *confirmée* signifie « visible directement dans les données fournies » ; une absence est *probable* ; elle n'est que *théorique* si l'instantané DNS ne contient aucun enregistrement du nom analysé.

Date de référence : elle doit se situer au plus 24 h avant l'émission du jeton (et au plus 5 min après). Une demande antidatée, qui ferait paraître valide un certificat expiré, est refusée. Le jeton doit porter l'empreinte exacte de la demande, pas seulement son identifiant.

## Limites

- Les données fournies ne sont pas authentifiées (leur source est seulement étiquetée) ; l'absence d'un enregistrement dans un instantané n'est donc que « probable ».
- Noms relatifs et `@` d'un fichier de zone non développés : ces lignes sont comptées comme « autres noms ».
- Lignes d'en-tête repliées (*obs-fold*) refusées plutôt qu'interprétées.
- Le point de décision émet pour ce moteur un jeton réseau (tcp/443 vers les adresses résolues) dont il n'a pas l'usage : le moteur n'a pas accès au contrôleur de sortie, mais un jeton L1 « sans trafic » serait plus juste (évolution de `policy`, hors périmètre de ce moteur).
- Le moteur n'est pas encore branché dans `ghostd` (seulement dans les tests).

## Revue Opus (D16)

Revue de la branche `ghost/engine-l1-passive` (commit 1a86f48). Tests de reproduction : `internal/engines/passive/review_test.go` et, de bout en bout, `e2e_test.go` (`TestFailedAnalysisDoesNotJournalInput`, `TestBackdatedRequestFailsClosed`). Chaque test échouait avant correction.

| Réf. | Gravité | Faiblesse | Correction |
|---|---|---|---|
| PAS-01 | Élevée | Les messages d'erreur citaient la ligne illisible ; l'orchestrateur journalise l'erreur (`execution.failed`). Une ligne repliée ou sans `:` portant un jeton `Authorization` ou une valeur de cookie atteignait le **registre**. | Erreurs avec numéro de ligne seulement ; lignes repliées refusées explicitement. |
| PAS-02 | Moyenne | `Set-Cookie` sans `=` : toute la valeur était recopiée dans la preuve comme « nom ». | Lecture RFC 6265 §5.2 : sans `=`, nom vide, valeur jamais recopiée. |
| PAS-03 | Moyenne | `all` sans qualificatif (équivaut à `+all`) signalé comme simple « pas de `all` » (faible) ; `v=spf10` pris pour du SPF. | Analyse terme à terme, qualificatifs insensibles à la casse. |
| PAS-04 | Moyenne | Format zone usuel `nom TTL IN TYPE` lu comme type « 300 » : enregistrements ignorés, absences DMARC/CAA annoncées à tort. | TTL et classe reconnus (RFC 1035 §5.1). |
| PAS-05 | Moyenne | Date de référence fixée par l'appelant, non bornée : une demande antidatée masquait un certificat expiré. | Bornée par l'émission du jeton (−24 h, +5 min). |
| PAS-06 | Faible | Attributs de cookie cherchés par sous-chaîne `"; secure"` : `Path=/;Secure` signalé à tort, `SecureX` accepté. | Attributs lus un par un. |
| PAS-07 | Faible | CSP : mots-clés sensibles à la casse ; `'unsafe-inline'` signalé même avec nonce/empreinte (ignoré par les navigateurs) ou dans `style-src`. | Seule la directive qui gouverne les scripts est évaluée. |
| PAS-08 | Faible | Absences « probables » tirées d'un instantané qui ne contient aucun enregistrement du nom. | Ramenées à « théoriques ». |
| PAS-09 | Faible | Plusieurs DMARC : le premier était appliqué (aucun ne s'applique, RFC 7489) ; `p=` absent ou invalide ignoré. | `DNS-DMARC-MULTIPLE`, `DNS-DMARC-INVALID`. MX nul (RFC 7505) reconnu. |
| PAS-10 | Faible | Sujet `*.example.org` ou `ex!ample.org` accepté. | Jeu de caractères d'un nom d'hôte uniquement. |
| PAS-11 | Faible | Jeton vérifié par identifiant de demande seulement. | Empreinte de la demande comparée aussi. |
| PAS-12 | Info | Troncature au milieu d'un caractère UTF-8. | Coupe sur une frontière de caractère. |
| PAS-13 | Faible | Plusieurs réponses (chaîne de redirections) fusionnées en un seul verdict. | Refusé : une réponse à la fois. |
| PAS-14 | Faible | Clé privée collée avec le certificat traitée sans remarque. | Entrée refusée. |

Ajouts : liste des en-têtes d'identification écartés élargie ; observation `records_subject` ; cibles de fuzzing `FuzzExecute` (absence de panique, reproductibilité, JSON valide) et `FuzzNoCredentialLeak` (aucune valeur d'identification dans le rapport ni dans l'erreur), avec leur corpus de régression.

Outils : `go vet`, `go test -race ./...`, `staticcheck`, `gosec`, `govulncheck`, fuzzing (≈ 1 min 30 à 2 min par cible) : tout vert.
