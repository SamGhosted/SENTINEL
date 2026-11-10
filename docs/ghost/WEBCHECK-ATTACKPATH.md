# GHOST — contrôle d'exposition web (`webcheck`) et composition de chemins (`attackpath`)

Deux composants défensifs, en lecture seule, soumis au contrat de sûreté de
`PREUVE-IMPACT.md` (empreinte minimale, minimisation des données §13, échec
fermé). Vocabulaire neutre (voir `docs/GLOSSAIRE.md`).

## `webcheck` (L3, `ghost/internal/engines/webcheck`)

Technique `web-exposure-check`, niveau minimal L3, non sûre pour les actifs
fragiles. Elle passe par le chemin gardé complet (mandat, point de décision,
cadre de campagne, approbation, jeton, egress, isolation). Pour chaque entrée
**déclarée par l'opérateur**, une seule requête GET idempotente ; seuls des
signaux sont conservés (booléens, étiquettes fixes, code de statut), jamais le
corps. Au plus 64 Kio de corps sont examinés, sans être stockés.

| Paramètre | Contrôle | Règle (gravité) |
|---|---|---|
| `paths` | en-têtes de durcissement absents d'une réponse 2xx (HSTS seulement en https, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy) | `WEBCHECK-MISSING-HEADER` (faible) |
| `paths` | page d'index de répertoire | `WEBCHECK-DIR-LISTING` (moyenne) |
| `redirect_params` (`/chemin:param`) | redirection ouverte : le paramètre pointe vers un domaine témoin non résolvable (`.invalid`) ; un 3xx `Location` vers ce domaine est signalé, la redirection n'est **pas** suivie | `WEBCHECK-OPEN-REDIRECT` (moyenne) |
| `reflect_params` | encodage de sortie : valeur témoin inerte (lettres, chiffres, un guillemet, aucune balise) renvoyée non encodée dans une réponse HTML | `WEBCHECK-OUTPUT-ENCODING` (haute) |
| `error_params` | divulgation d'erreur : une valeur malformée bénigne (`%ZZ`) ; signatures d'erreur verbeuse (étiquettes fixes) | `WEBCHECK-ERROR-DISCLOSURE` (moyenne) |

Confiance « confirmée » : le défaut est démontré par la réponse elle-même.
Toute valeur issue de la cible passe par `oneLine()`. Un plafond de 25
contrôles par requête et un budget de connexions bornent l'exécution ; le
cadencement suit le jeton ; un échec d'egress arrête tout sans preuve partielle.
Preuve : `ghost.webcheck.v1`, déterministe.

## `attackpath` (hors ligne, `ghost/internal/attackpath`)

Analyse sans réseau, calquée sur `idgraph`. Entrée `ghost.attackpath.input.v1`
(champs inconnus refusés, plafonds) : un `finding.Set`, un `idgraph.Export` et
des **liaisons** `hôte → identité` déclarées par le client (seul lien entre les
deux sources). Pour chaque hôte exposé (finding non informatif, hors résultats
`idgraph`) et lié à une identité, chaque actif critique atteignable en au plus
12 étapes donne un **scénario** : hypothèse de chemin, ordonnée par un score de
tri (gravité et confiance de l'exposition, brièveté du chemin ; ce n'est pas une
probabilité). Au plus 200 liaisons, 500 scénarios.

Sortie `ghost.attackpath.v1` (JSON déterministe) et un finding par scénario :
règle `ATTACKPATH-SCENARIO`, gravité haute, confiance **probable**, titre qui
dit explicitement que c'est une hypothèse non démontrée.
