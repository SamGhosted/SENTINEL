# GHOST — module blue : entrepôt d'évènements durable (palier D1)

*Premier sous-chantier du palier D (« niveau marché »). Jusqu'ici, les évènements acceptés ne vivaient qu'en mémoire, dans la fenêtre de corrélation : un redémarrage effaçait l'historique. L'entrepôt garde **chaque évènement accepté sur disque**, pour l'investigation, la chasse aux menaces (D4) et la reprise après redémarrage.*

Code : `ghost/internal/blue/store` (entrepôt), `ghost/internal/persist/batch.go` (ajouts au journal durable), `ghost/internal/blue/monitor/collector.go` (branchement), `ghost/internal/ctl/blue_store.go` (configuration, requêtes), `ghost/cmd/ghostd/blue.go` (`ghostd blue query`).

## 1. Place dans la chaîne

```
lot reçu ─▶ collecteur ─▶ registre « blue.ingest » ─▶ ENTREPÔT (écriture durable) ─▶ corrélateur, détection, réponse
                                                         │ échec
                                                         ▼
                                     registre « blue.ingest.unstored » ; lot NON traité ; la source peut le renvoyer
```

- Un lot accepté est d'abord journalisé (compteurs et empreinte), puis **écrit sur disque** (une seule écriture, une seule synchronisation, tout ou rien), et seulement ensuite vu par la corrélation et la détection.
- Si l'écriture échoue :
  - le lot n'est **pas traité** et l'échec est journalisé (`blue.ingest.unstored`) ;
  - l'état du collecteur est inchangé (budget, doublons, numérotation) : le même lot, renvoyé, est accepté normalement ;
  - un entrepôt dont une écriture a échoué refuse toute écriture ultérieure (échec fermé), jusqu'au redémarrage qui le revérifie.
- **Redémarrage** :
  - la numérotation des évènements reprend après le dernier stocké ;
  - le corrélateur est **réchauffé** avec les évènements de sa fenêtre (200 000 au plus). La détection ne l'est pas : rejouer les règles relèverait des alertes déjà levées.

## 2. Organisation sur disque et intégrité

- `DATA/blue-events/` (mode 0700) contient des **segments** `seg-<premier numéro>.jsonl`. Chaque segment est un journal chaîné : chaque ligne porte l'empreinte SHA-256 de la précédente, et la chaîne est liée au nom du fichier.
- Le dernier segment est **actif**. Il est **scellé** quand il atteint sa taille (50 000 évènements par défaut) ou sa durée (1 h de réception par défaut). Le scellement :
  1. inscrit au **registre d'audit** l'empreinte de tête du segment, son nombre d'évènements, sa plage de numéros, ses organisations et sa période de réception (`blue.store.sealed`) : tout le manifeste, pour une comparaison indépendante ;
  2. puis écrit un petit **manifeste** à côté du segment (plage, nombre, heures de réception, organisations, empreinte de tête, taille).
  
  Si le registre refuse, rien n'est scellé et l'écriture du lot est refusée (échec fermé).
- **Vérifications** :
  - à l'ouverture : manifestes cohérents, taille de chaque segment scellé égale à celle du scellement, continuité des numéros entre segments, segment actif revérifié en entier ;
  - à **chaque lecture** d'un segment scellé (requête, réchauffement) : chaîne recalculée, nombre et empreinte de tête comparés au manifeste, et le manifeste lui-même comparé au contenu (organisations, période, numéros). Le manifeste décide quels segments une requête lit et quand un segment expire : un manifeste modifié ne doit pas masquer des évènements en silence (revue D16 passe 2). Il est lu strictement (champ inconnu refusé).
  
  Toute anomalie est une erreur, jamais ignorée en silence.
- La chaîne seule détecte une modification, un réordonnancement ou une suppression au milieu d'un segment. La **suppression des dernières lignes** d'un segment scellé, qu'elle ne voit pas, est révélée par l'empreinte de tête ancrée au registre (test dédié).
- **Reprise après arrêt brutal** :
  - un segment resté sans manifeste alors qu'un segment plus récent existe est revérifié puis scellé à l'ouverture ;
  - un manifeste orphelin (expiration interrompue après la suppression des données, déjà journalisée) est retiré.

## 3. Rétention

Les évènements sont des données du client : ils ne sont gardés que le temps choisi par l'administrateur, et dans un budget disque.

- **Âge** : un segment scellé dont le plus récent évènement dépasse la durée de conservation (30 jours par défaut, jusqu'à 10 ans) est supprimé.
- **Taille** : au-delà du budget (10 Gio par défaut), les segments scellés les plus anciens sont supprimés.
- **Toute suppression est d'abord journalisée** (`blue.store.expired`, avec l'empreinte de tête et la raison : `age` ou `size`). Si le registre refuse, **rien n'est supprimé** et l'erreur est visible dans l'état.
- Le segment actif n'est jamais supprimé. Le registre d'audit, lui, n'est jamais purgé (§6.4) : il garde la trace de ce qui a existé et de son expiration.
- La rétention s'applique à chaque scellement, et aussi **sans nouvel évènement** : une maintenance périodique (toutes les 5 minutes pendant `serve`) scelle le segment actif dont la durée est écoulée puis applique la rétention. Sans elle, une source devenue muette aurait gardé ses évènements au-delà de la durée choisie (revue D16 passe 2). Un échec (registre indisponible) ne supprime rien et figure dans l'état (`expire_error`).

## 4. Requêtes historiques

`ghostd blue query -org ORG -as NOM [-from T] [-to T] [-host H] [-user U] [-src IP|CIDR] [-dst IP|CIDR] [-kind K,…] [-action A,…] [-outcome O,…] [-limit N] [-newest]`

- **Toujours une seule organisation** : une requête ne mélange jamais deux clients.
- Critères :
  - période sur l'heure de **réception** ;
  - machine (identifiant normalisé), compte (sans tenir compte de la casse), adresses ou plages ;
  - types, actions, issues, source.
- **Bornée** : 1 000 résultats par défaut et 10 000 au plus (`truncated` si davantage correspondent). Au plus 2 millions d'évènements examinés (`incomplete` au-delà). Seuls les segments dont la période et les organisations peuvent correspondre sont lus. L'empilement est en plus borné en mémoire (256 Mio pour tous les champs ensemble ; `overflow` au-delà), les valeurs venant d'évènements non fiables.
- Depuis D4, une requête peut aussi porter sur le port de destination, le processus et des attributs, et l'entrepôt sait **empiler** un champ (compter ses valeurs sur toute une période, les plus rares d'abord) : c'est la base de la chasse aux menaces ([BLUE-CHASSE.md](BLUE-CHASSE.md)).
- **Journalisée avant de répondre** (`blue.query` : qui, organisation, période, nombre d'évènements) : si le registre refuse, rien n'est montré. L'identité est obligatoire.
- La réponse indique la date du plus ancien évènement encore disponible (au-delà, il a expiré).

## 5. Configuration (`world.json`)

L'entrepôt est **actif par défaut** dès que le module blue l'est.

```json
"blue": {
  "sources": [ ... ],
  "store": {"retention_days": 90, "max_gigabytes": 50, "segment_events": 50000, "segment_minutes": 60}
}
```

- `"store": {"disabled": true}` le désactive : les évènements restent en mémoire seulement, et le démarrage l'indique par un avertissement.
- Les valeurs hors bornes, vérifiées avant toute conversion, ou les champs inconnus arrêtent le démarrage.
- `ghostd blue status` montre l'état de l'entrepôt : segments, évènements, taille, plus ancien et plus récent, dernier numéro, segments expirés, dernière erreur d'expiration.

Aucune intégration externe ni aucun secret : rien à ajouter à `.env`.

## 6. Ajouts au journal durable (`internal/persist`, par ajout seulement)

- `Journal.AppendBatch` : plusieurs entrées en une écriture et une synchronisation, tout ou rien (en cas d'échec, le fichier est ramené à la dernière entrée acquittée et le journal refuse toute écriture ultérieure, comme `Append`).
- `Journal.Head` et `Journal.Size` : nombre d'entrées, empreinte de tête, taille vérifiée.
- `ReadVerified` : relit et revérifie un journal sans l'ouvrir en écriture (segments scellés).

## 7. Limites et suite

- Le registre d'audit est l'ancre indépendante (scellements, expirations) ; GHOST ne le relit pas à l'ouverture de l'entrepôt. La suppression simultanée d'un segment scellé **et** de son manifeste, ou la modification cohérente d'un manifeste pour un segment jamais lu, se constate en comparant avec le registre (`ghostd verify` et les entrées `blue.store.sealed`), pas automatiquement.

- Chaque requête relit et revérifie les segments concernés : sûr, mais coûteux sur de longues périodes. Un index par entité et un cache de segments vérifiés sont des pistes d'optimisation, à mesurer avant.
- Les alertes, réponses et évaluations restent en mémoire (leurs étapes sont au registre) ; leur persistance viendra avec D6 (gestion de cas) et D8.
- Pas de réplication : la haute disponibilité est l'objet de D8.
- Chiffrement au repos des segments : à traiter avec le coffre de clés (HSM, D11) ; aujourd'hui, protection par les droits du répertoire (0700, fichiers 0600).

## 8. Tests

- `internal/persist` : écriture d'un lot puis relecture ; tout ou rien (entrée invalide, disque en échec, journal empoisonné) ; relecture vérifiée et refus d'une altération ou d'une autre étiquette.
- `internal/blue/store` :
  - écriture, scellement par taille et par durée, aller-retour exact des évènements, contenu du scellement journalisé, reprise avec numérotation et lecture des évènements récents ;
  - contrôle de la numérotation, scellement non journalisé qui refuse l'écriture puis réussit ;
  - requêtes : une quinzaine de filtres, cloisonnement par organisation, plus récents d'abord, limite et troncature, requêtes invalides ; segments impossibles non lus ;
  - **intégrité** : segment scellé altéré, segment scellé tronqué (détecté par la requête et à l'ouverture), segment manquant au milieu, segment non scellé rescellé à l'ouverture ;
  - **rétention** : par âge (journalisée, fichiers supprimés, réouverture), registre en panne sans suppression, par taille, segment actif jamais supprimé ;
  - entrepôt cassé, configuration refusée (dont un répertoire ouvert en écriture à tous), écritures et requêtes concurrentes.
- Fuzzing : `FuzzDecodeRecord`, `FuzzOpenSegment`.
- `internal/blue/monitor` : écriture après journalisation et avant les puits, reprise de la numérotation, lot non stocké non traité puis réaccepté.
- `internal/ctl/blue_store_test.go` : redémarrage (numérotation, corrélateur réchauffé et journalisé, requête journalisée, cloisonnement, identité exigée) ; entrepôt désactivé ; configuration refusée ; entrepôt altéré refusé au démarrage.
- `cmd/ghostd` : `blue query` de bout en bout.
