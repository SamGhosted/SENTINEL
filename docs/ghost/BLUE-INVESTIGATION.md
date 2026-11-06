# GHOST — module blue : investigation, tableau de bord, articulation avec red (palier C4)

*Quatrième palier du module blue ([D18](../DECISIONS.md#d18--ghost-inclura-un-volet-défense-continue-blue-team-qui-remplace-un-centre-de-sécurité)). Il donne à l'opérateur de quoi **comprendre** une alerte et **suivre** l'ensemble, et relie les deux modules ([D21](../DECISIONS.md#d21--red-team-et-blue-team-sont-deux-modules-distincts-souscrits-séparément)). Ce palier ne modifie rien : il lit ce que les autres tiennent.*

Code : `ghost/internal/blue/investigate` (dossier, tableau de bord, registre des évaluations), `ghost/internal/ctl/blue_investigate.go` (opérations), `ghost/cmd/ghostd/blue.go` (commandes).

## 1. Le module blue en un coup d'œil

| Palier | Rôle | Document |
|---|---|---|
| C1 | collecte et corrélation des évènements, liées au mandat et au périmètre | [BLUE-SOCLE.md](BLUE-SOCLE.md) |
| C2 | détection en temps réel, alertes journalisées | [BLUE-DETECTION.md](BLUE-DETECTION.md) |
| C3 | réponses défensives par le modèle d'autorisation, arrêt d'urgence | [BLUE-REPONSE.md](BLUE-REPONSE.md) |
| C4 | investigation, tableau de bord, articulation avec red | ce document |

## 2. Investigation d'une alerte

`ghostd blue investigate -alert ID -as ANALYSTE` ouvre le **dossier** d'une alerte :

- **preuves** : les évènements qui ont déclenché la règle, s'ils sont encore dans la fenêtre de corrélation ; ceux déjà sortis sont comptés (`missing_evidence`) ;
- **évènements liés** : les autres évènements récents qui partagent une entité (machine, compte, adresse) avec les preuves, de la même organisation, au plus 200 (les plus récents) ;
- **entités** : pour chacune, le nombre d'évènements récents et d'alertes la concernant (les comptes sont rapprochés sans tenir compte de la casse, comme en détection) ;
- **réponses** planifiées pour cette alerte et leur statut (C3) ;
- **évaluations autorisées** de GHOST en cours autour de l'alerte (§4).

**Traçabilité** : ouvrir un dossier montre des données du client. La consultation est **journalisée avant** que quoi que ce soit ne soit montré (`blue.investigation.opened`, avec qui, quelle alerte, quelle règle) ; si le registre refuse, rien n'est montré. L'identité est obligatoire.

## 3. Tableau de bord

`ghostd blue dashboard [-window 60] [-json]` donne la vue d'ensemble sur une période (1 min à 24 h) :

- **par organisation** :
  - nombre d'alertes et répartition par gravité ;
  - règles et entités les plus fréquentes (10 au plus) ;
  - réponses par statut ;
  - alertes survenues pendant une évaluation autorisée de GHOST ;
- **sources** : acceptés, refusés, âge du dernier lot ; une source **silencieuse** depuis plus de 15 min est signalée (relais en panne, ou système surveillé dont un acteur non autorisé aurait coupé les journaux) ;
- **pression** : alertes en attente du registre, perdues, états évincés, alertes de saturation ; entités et références du corrélateur ;
- **arrêt d'urgence** des réponses, s'il est engagé (en tête).

Le rendu texte remplace tout caractère de contrôle ou de mise en forme bidirectionnelle : rien de ce qu'envoie une source ne peut piloter le terminal de l'opérateur (fuzzing dédié).

## 4. Articulation avec le module red

**Socle commun.** Les deux modules partagent les fondations de l'instance, sans copie :

- une seule identité d'instance, une seule clé de registre, un seul registre d'audit ;
- un seul registre des mandats, un seul point de décision, un seul service d'approbation, les mêmes coupe-circuits ;
- le même contrôle d'accès par module.

Une réponse défensive (C3) est une demande comme une autre : elle passe par le même point de décision que les évaluations.

**Déconfliction** (§12.1). Quand le module red exécute une évaluation autorisée, elle est enregistrée côté blue (demande, organisation, mandat, moteur, technique, cibles autorisées, début et fin). Une alerte de la même organisation survenue pendant cette évaluation (à 5 min près, les journaux arrivant avec retard) est **annotée** dans son dossier ; elle indique aussi si les preuves touchent l'une des cibles de l'évaluation : nom de machine, adresse (machine, source ou destination) ou plage, comparés sous la forme normalisée du point de décision. Le tableau de bord compte ces alertes.

- L'alerte n'est **jamais masquée ni rétrogradée** : l'annotation dit seulement à l'opérateur qu'une évaluation autorisée de GHOST tournait. Ce peut être elle, ou un acteur non autorisé qui en profite.
- Seules les exécutions des moteurs du module red sont enregistrées ; les réponses du module blue n'en sont pas.
- Une exécution autorisée qui échoue ou est interrompue est enregistrée aussi (`completed: false`) : elle a pu envoyer une partie de son trafic.

## 5. Opérations

| Opération | Commande | Effet |
|---|---|---|
| `blue.investigate` | `ghostd blue investigate -alert ID -as NOM` | dossier d'une alerte (journalisé avant) |
| `blue.dashboard` | `ghostd blue dashboard [-window MIN] [-json]` | vue d'ensemble |

Les deux sont refusées et journalisées si le module blue n'est pas activé.

## 6. Limites et suite

- Depuis D6, un dossier d'investigation garde durablement alertes, notes, pièces figées et leur chaîne de conservation : voir [BLUE-DOSSIERS.md](BLUE-DOSSIERS.md).

- Les preuves et évènements liés ne sont disponibles que **dans la fenêtre de corrélation** (15 min par défaut) : au-delà, seules les entrées du registre (comptes, empreintes) restent. Un magasin de preuves chiffré (§6.1 de l'architecture) permettrait une investigation plus longue.
- Le registre des évaluations est en mémoire (1 000 dernières) : un redémarrage le vide (le registre d'audit garde chaque exécution).
- Pas d'interface graphique : le tableau de bord est en texte ou en JSON (prêt pour un futur affichage).
- Pas encore de lien vers les **constats** du module red (§13) pour l'actif concerné, ni de score de risque par entité.

## 7. Tests

- `internal/blue/investigate` :
  - dossier complet (preuves trouvées et manquantes, évènements liés de la même organisation seulement, entités avec comptes insensibles à la casse, évaluation annotée avec correspondance de cible, évaluations anciennes et d'une autre organisation exclues) ;
  - alerte de saturation ; évènements liés bornés ; réponses ;
  - tableau de bord (fenêtre, gravités, classements, alertes pendant une évaluation, arrêt d'urgence, rendu texte nettoyé, période vide) ;
  - santé des sources (active, jamais vue, devenue silencieuse) ; bornes du registre des évaluations.
- Fuzzing : `FuzzDashboardText`.
- `internal/blue/monitor` : `Correlator.Find` (ajout : recherche par numéro, organisation et fenêtre respectées).
- `internal/ctl/blue_investigate_test.go` : une **vraie** évaluation red (L1) puis des alertes blue sur la même machine ; dossier avec preuves et annotation ; consultation anonyme refusée et non journalisée ; consultation journalisée ; tableau de bord ; contrôles ; module désactivé ; seules les exécutions red sont des évaluations.
- `cmd/ghostd` : `blue investigate` et `blue dashboard` de bout en bout.
