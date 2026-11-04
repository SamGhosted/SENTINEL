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

Une requête = une cible. Refus, jeton expiré, coupe-circuit ou refus du contrôleur de sortie arrêtent l'exécution (échec fermé).

## Format de sortie

`Result.Evidence` est un document JSON `ghost.cbom-report/v1` :

- `cbom` : inventaire au format **CycloneDX 1.6** (sous-ensemble CBOM) : composants `cryptographic-asset` de type `algorithm`, `certificate` et `protocol`, avec leurs dépendances. Les propriétés propres à GHOST sont préfixées `ghost:` ;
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

Paramètres de requête : `data_lifetime_years` (défaut 10, signalé comme hypothèse dans `basis`), `migration_years` (défaut 3). Les valeurs par défaut sont écrites dans le rapport, jamais implicites.

## Limites

- Seul ce qu'un client TLS de la bibliothèque standard Go peut proposer est sondé (pas de SSL 2/3, pas de suites d'export ou anonymes, pas d'ordre de préférence du serveur).
- Instantané : un répartiteur de charge peut diriger vers des serveurs configurés différemment.
- L'établissement de clés n'est évalué qu'en L2.
- Pas d'inventaire du code, des bibliothèques ou des fichiers de configuration (deuxième volet du §15.1, hors de ce chantier).
- Les ports sondés sont ceux du jeton (443 par défaut ; `ports` pour les autres).
