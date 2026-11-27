# GHOST — surveillance de la surface exposée sur Internet (évolution E13)

*Ce qu'une organisation expose sur Internet est la première chose qu'un acteur non autorisé examine. E13 surveille cette surface en continu, **uniquement pour les domaines et les adresses dont le client a prouvé la possession**.*

Code :
- `ghost/internal/surface` : sous-domaines, ports exposés, domaines ressemblants, adresses divulguées ;
- `ghost/internal/console/surface.go` : tâche de fond, dépôt d'une carte, vue ;
- `ghost/internal/ctl/assets_owned.go` : opération `assets.owned` de ghostd.

**À signaler** : `internal/policy` reçoit un **ajout** en lecture seule, `MemStore.Assets()`, qui sert à lister les actifs. Rien n'y est modifié.

## 1. Périmètre : la preuve de possession

La console demande à ghostd la liste des actifs dont la **preuve de possession est valide maintenant** (`assets.owned` : DNS TXT, fichier `.well-known` ou attestation signée, comme pour toute action sous mandat).
- Seuls ces domaines et ces plages d'adresses publiques sont surveillés.
- Un nom trouvé hors du domaine prouvé est ignoré, comme une adresse hors des plages prouvées ou une adresse privée.
- Sans ghostd relié (`-ghostd-sock`), rien n'est surveillé, et la raison est dite.

## 2. Ce qui est surveillé

| Quoi | Source | Alerte |
|---|---|---|
| **Sous-domaines** | journaux de transparence des certificats (`internal/trust`, crt.sh par défaut), puis résolution DNS du nom | « nouveau nom publié : vpn.acme.example, résout vers … » (moyenne) |
| **Services exposés** | les cartes des évaluations **sous mandat** (`ghostd assess`, niveau L2), déposées dans la console (`POST /api/upload?kind=netmap`), comparées d'une évaluation à l'autre | « un nouveau port est apparu sur votre adresse publique 203.0.113.7 : 3389 (rdp) » (élevée). Un port disparu n'est signalé qu'après une évaluation **complète** : une évaluation partielle ne prouve rien |
| **Domaines ressemblants** | variantes de `domaincheck` (fautes de frappe, homographes, autres extensions) résolues à chaque tour | « le domaine ressemblant acrne.example est désormais actif » (élevée) |
| **Identifiants divulgués** | API **Have I Been Pwned** (recherche par domaine, réservée aux domaines vérifiés chez HIBP ; clé fournie par l'administrateur, `GHOST_SURFACE_HIBP_KEY`) | « l'adresse a***@acme.example figure dans la fuite publique « Canva » (fuite du 2019-05-24) » (élevée), avec la recommandation : **changer le mot de passe, activer la double authentification** |

- **Aucun mot de passe** n'est jamais téléchargé ni gardé : seulement le fait qu'une adresse figure dans une fuite, le nom de la fuite et sa date.
- L'adresse est **masquée** dans le registre (qui ne s'efface pas) et dans les messages qui partent. Elle reste lisible dans la vue de la console.
- **Premier tour** : GHOST apprend ce qui existe sans alerter. Ensuite, seul ce qui est **nouveau** déclenche une alerte.
- **Alertes** : chacune est journalisée (`console.surface.*`), puis envoyée sur les canaux E9 (`GHOST_BLUE_NOTIFY_*`).
- **Rythme** : toutes les 6 heures, et à chaque dépôt d'une carte.
- **Vue** : `GET /api/surface` donne les sous-domaines, les ports par adresse, les domaines ressemblants actifs et le nombre de comptes divulgués.
- **Bornes** : 20 000 sous-domaines, 50 000 entrées de fuites, 200 variantes par domaine.

## 3. Pourquoi les ports viennent des évaluations sous mandat

GHOST ne lance pas d'examen de ports en dehors du cadre : le service exposé est connu par les évaluations `ghostd assess`, qui passent par le point de décision, le mandat et le registre. La découverte continue d'E3 (`assess -period`, branche `claude/ghost-e2-e3-inventaire`) les produit régulièrement. E13 les compare.

## 4. Vérifications

Tests :
- premier tour sans alerte ;
- nouveau sous-domaine (avec sa résolution) ;
- noms hors du domaine prouvé ignorés ;
- domaine ressemblant devenu actif ;
- nouvelle fuite (adresse du domaine seulement), reprise après redémarrage ;
- port nouveau, port disparu seulement après une évaluation complète, adresses non prouvées ou privées ignorées ;
- API HIBP imitée : dates, clé refusée sans la recopier ;
- console : rien sans ghostd, dépôt d'une carte, alerte envoyée et journalisée, vue, adresse masquée ;
- `assets.owned`.

**Non vérifié** (pas de réseau ici) : les appels réels à crt.sh, au DNS et à HIBP. Le critère de fin d'E13 (« un nouveau sous-domaine de test, publié dans les journaux de transparence, déclenche une alerte ») est couvert par les tests avec une source imitée.
