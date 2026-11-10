# Collecte des identités (R5) — normalisation hors ligne

Première étape **sûre** du chantier R5. Paquet `internal/idacquire`.

## Ce que c'est — et ce que ce n'est pas

Un **normalisateur hors ligne, en lecture seule** : il lit un inventaire
d'identités que le client a déjà exporté (annuaire, rôles cloud, comptes de
service) et le transforme en `idgraph.Export`, prêt pour `idgraph.Analyze`
(voir `PALIER-B5.md`, §15.3).

Il **n'ouvre aucune connexion réseau**, ne détient **aucun identifiant**, ne
**interroge** ni annuaire ni locataire cloud, ne **teste** aucun secret, ne
demande aucun ticket et n'effectue aucune action sur le système du client. Il
n'analyse que des octets fournis. La collecte en direct (compte en lecture
fourni par le client) reste une étape distincte : elle implémentera l'interface
`Source` et passera par le chemin gardé (point de décision, journal avant
exécution, *fail closed*) comme tout moteur.

## Formats d'entrée (JSON borné, champs inconnus refusés)

| Format | Contenu | Relations produites |
|---|---|---|
| `ghost.idacquire.ad.v1` | utilisateurs, groupes, actifs, appartenances, relations de contrôle déclarées | `member_of`, et le droit déclaré (`can_reset_password`, `owns`…) |
| `ghost.idacquire.cloud.v1` | principaux (user/group/service), rôles, actifs, appartenances, assignations, droits des rôles, rôles assumables | `member_of`, `has_role`, `controls` (ou le type déclaré), `can_assume` |
| `ghost.idacquire.k8s.v1` | comptes de service (`namespace/name`), rôles, actifs, liaisons, droits des rôles | `has_role`, `controls` |

Exemples : `ghost/internal/idacquire/testdata/`.

## Identifiants internes

Préfixes d'`idgraph` : `u:` (utilisateurs et identités de service), `g:`
(groupes), `r:` (rôles), `a:` (actifs). L'identifiant externe est passé en
minuscules : deux graphies du même identifiant entrent en collision et sont
**refusées**, jamais fusionnées en silence.

## Garanties (fail closed)

- Refus : doublon d'identifiant (y compris entre deux sources dans `Combine`),
  relation vers un nœud inconnu, relation entre nœuds incompatibles (ex. un
  actif qui « appartient » à un utilisateur, un membre d'un non-groupe), relation
  d'un nœud vers lui-même, type de relation invalide, caractère non imprimable,
  valeur trop longue, données après le document, entrée ou inventaire hors bornes
  (16 Mo ; 50 000 entités ; 200 000 relations ; plafonds d'`idgraph` ensuite).
- Sortie **triée** et dédoublonnée (relations identiques) : même inventaire →
  mêmes octets, quel que soit l'ordre des sources.
- Tout résultat est revalidé par `idgraph.ParseExport` avant d'être rendu.

## Limites connues

- Les relations ne traversent pas les sources : une identité synchronisée entre
  l'annuaire et le cloud apparaît deux fois, sous deux identifiants disjoints
  (le rapprochement est un choix à faire explicitement, pas une supposition).
- Les droits sont ceux que l'inventaire **déclare** ; rien n'est déduit ni
  vérifié sur le système réel.
