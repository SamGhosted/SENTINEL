# Moteur d'inventaire cryptographique (CBOM)

Mise en œuvre de `ARCHITECTURE.md` §15.1. Code : `ghost/internal/engines/cbom`.

## Ce que le moteur recense

Sur les actifs autorisés par le mandat :

- configurations TLS : versions acceptées (TLS 1.0 à 1.3), suites de chiffrement acceptées par version, groupe d'échange de clés négocié, prise en charge de l'échange hybride post-quantique `X25519MLKEM768` ;
- certificats de la chaîne présentée : sujet, émetteur, dates de validité et jours restants, algorithme et taille de clé (RSA, ECDSA et courbe, Ed25519), algorithme de signature, empreinte SHA-256, confiance vis-à-vis des racines fournies, concordance avec le nom ;
- faiblesses de configuration : protocole obsolète, suites faibles ou sans confidentialité persistante, clé trop petite, hachage de signature cassé, certificat expiré ou proche de l'expiration, chaîne non fiable, nom discordant.

## Deux techniques, deux niveaux

| Technique | Niveau | Ce qu'elle fait |
|---|---|---|
| `certificate-analysis` | L1 | Analyse une chaîne de certificats déjà publique ou déjà détenue (`certificate_pem`). Aucune connexion. |
| `tls-inventory` | L2 | Poignées de main TLS vers un service du client. Aucune donnée applicative n'est envoyée. |

Le moteur implémente `orchestrator.Engine` (§8) et passe par le chemin habituel : orchestrateur → point de décision → jeton → contrôleur de sortie. Il ne se connecte qu'aux adresses **du jeton** (résolues par le point de décision) et aux ports du jeton, par la session de sortie ouverte avec ce jeton ; il ne résout aucun nom et n'ouvre aucun socket lui-même (un test vérifie l'absence d'appel réseau direct dans les sources). Une plage d'adresses dans un jeton n'est pas parcourue. Le débit suit le jeton (10 connexions/s par défaut, `rate_rps`).

Une requête = une cible. Refus, jeton expiré ou devenu invalide, coupe-circuit ou refus du contrôleur de sortie, y compris en cours de poignée de main, arrêtent l'exécution (échec fermé) : ils ne sont jamais rapportés comme « service injoignable ». Le moteur vérifie que le jeton est celui de **cette** demande (identifiant et empreinte) : une demande modifiée après la décision ne s'exécute pas.

Le nom présenté (SNI) est toujours la cible elle-même. Le paramètre `sni` n'est accepté que s'il répète la cible : présenter un autre nom à une adresse autorisée ferait recenser un service (hôte virtuel, éventuellement d'une autre organisation) que le point de décision n'a pas évalué (§4.4). Pour recenser un nom, il faut en faire la cible.

Chaque exécution a un budget de connexions (200 par défaut). Un point d'accès dont le pire cas ne tient plus dans le budget n'est pas commencé : il figure avec `not_inventoried`, et les limites du rapport le signalent ; ce qui a déjà été observé est conservé.

## Données reçues : bornes

Le service distant n'est pas fiable. Au plus 8 certificats d'une chaîne sont décrits (une note le signale au-delà), 100 noms DNS par certificat (`dns_names_total` donne le total), sujets, émetteurs et noms bornés à 1 024 octets et rendus valides en UTF-8. Un algorithme non reconnu est noté `unknown` : aucune affirmation n'est faite à son sujet (ni « classique » ni « post-quantique »).

Le PEM fourni en L1 (`certificate_pem`) ne doit contenir que des blocs `CERTIFICATE` sans en-tête, séparés par des blancs. Tout autre contenu (texte avant, entre ou après les blocs, bloc endommagé que le décodeur sauterait, en-tête, mention `PRIVATE KEY`) fait refuser l'ensemble, sans que le message d'erreur ne reprenne le contenu. Une chaîne publiée ne s'analyse que pour une seule cible.

## Format de sortie

`Result.Evidence` est un document JSON `ghost.cbom-report/v1` :

- `cbom` : inventaire au format **CycloneDX 1.6** (sous-ensemble CBOM) : composants `cryptographic-asset` de type `algorithm`, `certificate` et `protocol`, avec leurs dépendances. Les propriétés propres à GHOST sont préfixées `ghost:`. Le numéro de série est un UUID dérivé de tout le contenu (bits de version et de variante conformes au schéma) ;
- `endpoints` : les observations brutes (preuve reproductible, §13) ;
- `findings` : les faiblesses, triées par gravité, chacune avec sa preuve ;
- `migration_plan` : le plan de migration (ci-dessous) ;
- `limits` : ce qui n'a pas été examiné.

Le rapport est reproductible : listes triées, numéro de série dérivé du contenu, seule horloge lue = l'horloge injectée. Il ne contient que des éléments publics ; le registre n'en reçoit que le résumé (comptes) et l'empreinte SHA-256.

## Plan de migration post-quantique

Cible : ML-KEM (FIPS 203) pour l'établissement de clés, ML-DSA (FIPS 204) et SLH-DSA (FIPS 205) pour les signatures ; calendrier de référence NIST IR 8547.

Priorisation selon la durée de vie des données protégées (inégalité de Mosca) : si `durée de vie + durée de migration` à partir de l'année courante dépasse l'horizon (2035 par défaut), les sessions enregistrées aujourd'hui pourraient être lues plus tard.

| Priorité | Contenu |
|---|---|
| P1 | établissement de clés des services dont les données restent sensibles au-delà de l'horizon |
| P2 | établissement de clés des autres services ; certificats d'autorité ; certificats dont la validité dépasse l'horizon moins la durée de migration |
| P3 | certificats finaux de courte durée (renouvellement automatisé) |
| P4 | certificats dont l'algorithme n'est pas reconnu : à identifier manuellement |

L'horizon (2035) est un repère de planification tiré de NIST IR 8547, pas une prédiction de la date d'apparition d'un ordinateur quantique capable de casser RSA ou les courbes elliptiques. Les valeurs par défaut de durée de vie et de migration sont rappelées dans la justification (`why`) de l'élément qu'elles déterminent.

Paramètres de requête : `data_lifetime_years` (défaut 10, signalé comme hypothèse dans `basis`), `migration_years` (défaut 3). Les valeurs par défaut sont écrites dans le rapport, jamais implicites.

## Limites

- Seul ce qu'un client TLS de la bibliothèque standard Go peut proposer est sondé (pas de SSL 2/3, pas de suites d'export ou anonymes, pas d'ordre de préférence du serveur).
- Instantané : un répartiteur de charge peut diriger vers des serveurs configurés différemment.
- L'établissement de clés n'est évalué qu'en L2.
- Pas d'inventaire du code, des bibliothèques ou des fichiers de configuration (deuxième volet du §15.1, hors de ce chantier).
- Les ports sondés sont ceux du jeton (443 par défaut ; `ports` pour les autres).
- Le moteur n'est pas encore enregistré dans l'assemblage de production (`ghostd`) : il s'utilise via `cbom.Factory` et `cbom.Register`.
- La confiance est évaluée par rapport aux racines configurées ; sans racines explicites, celles du système, ce qui peut varier d'une machine à l'autre.

## Revue Opus (D16), novembre 2026

Recherche de faiblesses sur le commit `c930704`. Chaque faiblesse est reproduite par un test de `review_test.go` (échec vérifié sur `c930704`), puis corrigée.

| # | Gravité | Faiblesse | Correction |
|---|---|---|---|
| CBOM-R1 | élevée | Le PEM acceptait du texte avant ou entre les blocs, des en-têtes et des blocs endommagés (une clé privée abîmée était sautée sans erreur puis transportée dans la demande et la preuve) ; un PEM indenté perdait silencieusement le certificat final ; le message d'erreur reprenait le type de bloc fourni | analyse stricte, refus de toute mention `PRIVATE KEY`, messages sans contenu |
| CBOM-R2 | moyenne | Un jeton devenu invalide, ou une fin de session pendant une poignée de main, était noté « service injoignable » au lieu d'arrêter l'exécution | tous les refus du contrôleur de sortie sont fatals, à la connexion comme pendant la poignée de main |
| CBOM-R3 | moyenne | Le jeton n'était lié qu'à l'identifiant de la demande, pas à son empreinte | vérification de l'empreinte |
| CBOM-R4 | moyenne | `sni` libre : recensement d'un hôte virtuel non évalué par le point de décision | `sni` limité à la cible |
| CBOM-R5 | faible | Une chaîne publiée attribuée à plusieurs cibles ; `certificate_pem` vide basculait en L2 | une seule cible, PEM vide refusé |
| CBOM-R6 | faible | Chaîne, noms et sujets reçus d'un serveur non bornés | bornes (§ « Données reçues ») |
| CBOM-R7 | faible | Budget de connexions épuisé : toute l'exécution échouait et les observations étaient perdues | points d'accès non commencés signalés, le reste conservé |
| CBOM-R8 | faible | Numéro de série CycloneDX non conforme au schéma et identique pour deux inventaires différents | UUID dérivé de tout le contenu, bits de version et de variante |
| CBOM-R9 | faible | Plan : algorithme inconnu compté comme « classique », hypothèses par défaut absentes de la justification, affirmation sur la date d'un ordinateur quantique | `unknown` sans affirmation (P4), hypothèses rappelées, formulation corrigée |

Ajouts : tests de serveurs hostiles (octets aléatoires, silence, chaîne de 31 certificats et 3 000 noms) sur un transport en mémoire, deux cibles de fuzzing (`FuzzParseChainPEM`, `FuzzCertificateDER`). Outils : `go vet`, `go test -race`, `staticcheck`, `gosec` (aucun signalement, deux exceptions G402 justifiées), `govulncheck`, tous verts.
