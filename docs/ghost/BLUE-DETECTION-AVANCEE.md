# GHOST — module blue : détection intelligente (palier D3)

*Troisième sous-chantier du palier D. Les règles de C2 (correspondance, seuil, valeurs distinctes, séquence) restent la base. D3 leur ajoute trois choses, sans les remplacer :*

- *une **cartographie MITRE ATT&CK** de chaque règle et une mesure de couverture ;*
- *une détection **comportementale et par anomalie**, qui apprend chaque entité avant d'alerter ;*
- *l'intégration de **listes d'indicateurs** de renseignement sur les menaces.*

Code :
- `ghost/internal/blue/detect` : `attack.go`, nouveaux types dans `rule.go` et `engine.go` ;
- `ghost/internal/blue/intel` : lecture des listes ;
- `ghost/internal/blue/store` : `Scan`, lecture en flux de l'historique ;
- `ghost/internal/ctl/blue_intel.go` : chargement, rechargement, couverture, réchauffement ;
- `ghost/cmd/ghostd/blue.go` : commandes `blue coverage` et `blue intel reload`.

## 1. MITRE ATT&CK

- Chaque règle peut nommer jusqu'à 8 techniques ATT&CK (`"attack": ["T1110", "T1110.003"]`). Le format est vérifié (`T1234` ou `T1234.001`).
- Toutes les règles intégrées sont cartographiées.
- Une alerte porte les techniques de sa règle. Elles figurent aussi au registre (`attack`).
- GHOST embarque la partie du catalogue ATT&CK Enterprise utile à ses règles et à ses connecteurs : identifiant, nom, tactiques ; une sous-technique hérite des tactiques de sa technique parente.
- Une règle de l'administrateur peut nommer une technique hors de ce catalogue. La couverture la signale alors « hors catalogue » plutôt que de deviner ses tactiques.

`ghostd blue coverage [-json]` donne la couverture des règles en service :
- pour chacune des 14 tactiques, les techniques couvertes et le nombre de règles ;
- pour chaque technique, les règles qui la couvrent ;
- les règles sans technique.

Le nombre de techniques couvertes est journalisé au démarrage (`attack_techniques`). Cette mesure est le point de départ de la mesure de couverture du §15.2 (D7).

| Règle intégrée | Techniques |
|---|---|
| `auth.failures.source` | T1110, T1110.001 |
| `auth.failures.account` | T1110.001 |
| `auth.many-accounts.source` | T1110.003, T1110.004 |
| `auth.success-after-failures` | T1110, T1078 |
| `network.many-ports.source` | T1046 |
| `audit.trail-cleared` | T1070.001, T1562.002, T1562.008 |
| `account.privileged-group-add` | T1098 |
| `auth.new-source.account` | T1078 |
| `auth.new-host.account` | T1021, T1078 |
| `auth.failures-spike.host` | T1110 |

## 2. Détection comportementale et par anomalie

Deux nouveaux types de règles, déclaratifs comme les autres (mêmes filtres, mêmes exemptions, même suppression par entité, même journalisation avant émission).

### `new_value` : « jamais vu pour cette entité »

Une règle `new_value` alerte quand une entité (`group_by`) présente une valeur (`distinct`) qu'elle n'a pas présentée pendant la **mémoire** (`window_seconds`, de 1 h à 90 jours). Par exemple, un compte qui s'authentifie depuis une adresse jamais vue pour lui.

- **Apprentissage** : l'entité doit avoir été observée depuis au moins `learn_seconds` (au plus la mémoire) avant de pouvoir alerter. Un compte nouveau n'alerte donc pas pendant sa période d'apprentissage, quelles que soient ses adresses.
- Une valeur signalée devient connue : elle n'alerte qu'une fois. Une valeur non revue pendant toute la mémoire est oubliée.
- Mémoire bornée à 1 024 valeurs par entité. Au-delà, les valeurs expirées partent d'abord, puis les moins récemment vues.
- Règles intégrées, de gravité faible (signaux à recouper plutôt que preuves) :
  - `auth.new-source.account` : authentification réussie d'un compte depuis une adresse nouvelle pour lui ;
  - `auth.new-host.account` : authentification réussie d'un compte sur un hôte qu'il n'utilisait pas.

  Pour ces deux règles : apprentissage de 7 jours, mémoire de 30 jours.

### `spike` : « pic par rapport à la ligne de base »

Une règle `spike` compte les évènements de chaque entité par **tranches** de `window_seconds` (1 min à 24 h). Elle tient une ligne de base glissante de ces comptes : moyenne et variance à pondération exponentielle, la dernière tranche pesant 10 %, soit environ les 20 dernières tranches.

Elle alerte quand **trois conditions** sont réunies :
1. au moins `learn_seconds` d'historique (au moins deux tranches) ;
2. au moins `threshold` évènements dans la tranche en cours ;
3. un dépassement de la moyenne de plus de `sigma` écarts-types (1 à 20). L'écart-type compté vaut au moins 1 : une ligne de base parfaitement plate ne fait pas de chaque évènement supplémentaire une anomalie.

Autres comportements :
- Les tranches vides comptent dans la ligne de base. Après un très long silence (plus de 10 000 tranches), la ligne de base retombe à zéro : seul le seuil décide.
- Une alerte au plus par tranche et par entité (suppression par défaut = une tranche).
- Règle intégrée : `auth.failures-spike.host`. Elle signale une poussée d'échecs d'authentification sur un hôte : tranches de 10 min, 24 h d'apprentissage, seuil de 30, sigma de 4. Elle complète les règles à seuil fixe : elle voit une tentative répartie sur de nombreuses adresses et de nombreux comptes, que les règles par adresse ou par compte peuvent manquer.

### Après un redémarrage

Les lignes de base sont en mémoire. Au démarrage, GHOST les **réapprend depuis l'entrepôt** (D1) : il relit l'historique de leur horizon (la plus longue mémoire ou durée d'apprentissage, 30 jours avec le catalogue intégré). Cet historique alimente **uniquement** les règles comportementales, sans rien lever ; les autres règles ne sont pas rejouées, car elles relèveraient des alertes déjà levées.

Le nombre d'évènements relus est journalisé (`detect_learned_events`). La relecture est bornée à 5 millions d'évènements : au-delà, un avertissement le signale. Sans entrepôt, l'apprentissage repart de zéro.

### Ne pas se laisser contourner

- Les durées suivent l'horloge de GHOST (heure de réception), comme en C2 : un enregistrement antidaté ne fausse ni l'apprentissage ni les tranches.
- Une entité dont la ligne de base est encore utile (dans sa mémoire ou son apprentissage) et qui doit être évincée, faute de place, déclenche l'alerte de saturation du moteur. Un acteur non autorisé ne peut pas faire oublier en silence ce que GHOST a appris.
- L'apprentissage ne fait jamais alerter, et les exemptions de l'administrateur s'appliquent comme pour toute règle. Pendant la relecture de l'historique, une ligne de base perdue faute de place est **comptée** (`evicted`) sans lever l'alerte de saturation : sinon chaque redémarrage relèverait une alerte sur des évènements passés (revue D16 passe 2).

## 3. Renseignement sur les menaces : listes d'indicateurs

L'administrateur déclare ses listes dans `world.json` :

```json
"blue": {
  "detection": {
    "intel": [
      {"id": "abuse-ips", "path": "intel/abuse-ips.txt", "format": "lines", "severity": "high", "attack": ["T1071"]},
      {"id": "cert-feed", "path": "/srv/intel/cert.json", "format": "stix", "severity": "medium"}
    ]
  }
}
```

- Chaque liste donne une règle `intel.<id>`, de type `indicator`. Elle compare à la liste les **adresses source et destination**, le **domaine** (attribut `domain`) et l'**empreinte SHA-256** d'un fichier (attribut `sha256`) de chaque évènement. L'alerte porte sur l'hôte surveillé concerné et indique le champ trouvé (`matched`), jamais la valeur.
- Un chemin relatif part du répertoire des données. Comme les fichiers d'état, une liste modifiable par un autre utilisateur, ou un lien symbolique, est **refusée** : une liste altérée pourrait aveugler la détection ou noyer les analystes.
- Formats :
  - `lines` : un indicateur par ligne. Le type est reconnu : adresse, plage, domaine (un `*.` en tête est accepté) ou SHA-256. Les commentaires commencent par `#`, et tout ce qui suit la première virgule, espace ou point-virgule est ignoré, ce qui permet de lire des exports CSV.
  - `stix` : paquet STIX 2.1. Seuls les indicateurs dont le motif compare `ipv4-addr:value`, `ipv6-addr:value`, `domain-name:value` ou `file:hashes.'SHA-256'`, éventuellement reliés par `OR`, sont lus. Tout autre motif (`AND`, autres opérateurs ou objets) est compté comme **non pris en charge**, jamais interprété approximativement. Les indicateurs révoqués ou échus (`valid_until`) sont écartés.
- Correspondance :
  - exacte pour les adresses et les empreintes ;
  - par inclusion pour les plages ;
  - pour les domaines, sur le domaine et ses sous-domaines (`bad.example` couvre `a.bad.example`).
- **Entrées non fiables, bornées** :
  - 64 Mio et 1 million d'indicateurs par liste, 64 listes, lignes de 4 Kio ;
  - une entrée illisible est comptée, pas fatale ;
  - une plage plus large que /8 (IPv4) ou /32 (IPv6) est refusée : elle désignerait une grande partie du réseau, par erreur ou pour submerger les analystes ;
  - un nom tout numérique (`192.0.2.300`) n'est pas un domaine.
- **Chargement journalisé avant usage** (`blue.intel.loaded`) : liste, empreinte SHA-256 du fichier, nombres d'indicateurs, d'entrées illisibles, non prises en charge et échues. Une liste illisible au démarrage **refuse le démarrage**. Une liste sans aucun indicateur utilisable déclenche un avertissement.
- **Rechargement** après mise à jour des fichiers : `ghostd blue intel reload -as ADMIN`.
  - Réservé à un administrateur d'instance ; journalisé avec son nom avant que les nouvelles listes servent.
  - Tout ou rien : si une liste échoue, toutes les listes en service restent, et l'échec est journalisé (`blue.intel.failed`).
- L'état des listes figure dans `ghostd blue status` (section `intel`).
- Le connecteur d'agents de poste (D2) lit désormais `domain` et `sha256` dans son format neutre. Les autres sources peuvent les fournir en attributs.

Le téléchargement automatique de flux (TAXII, MISP) n'est pas intégré. Une tâche planifiée qui écrit le fichier puis appelle `blue intel reload` suffit, et garde le jeton du flux hors de GHOST.

## 4. Faux positifs

- Règles comportementales de gravité faible par défaut, apprentissage obligatoire, une alerte par valeur nouvelle, une alerte par tranche, seuil absolu en plus de l'écart statistique.
- Réglage par l'administrateur, dans les bornes (`tune`) : `threshold`, `window_seconds`, `cooldown_seconds`, `severity`, et désormais `learn_seconds` et `sigma`.
- Exemptions (`allow`) et désactivation (`disable`) comme pour toute règle. Les tests vérifient l'absence d'alerte sur une activité ordinaire.

## Import de règles Sigma

`ghostd blue sigma -in REGLE.json` traduit une règle Sigma en règle GHOST de type `match`, **hors ligne**, sans rien charger : le résultat s'affiche, à relire puis à ajouter à `blue.detection.rules` dans `world.json`. Les règles Sigma sont en YAML et GHOST n'embarque pas d'analyseur YAML (aucune dépendance de plus) : on convertit d'abord le fichier, par exemple avec `yq -o=json regle.yml > regle.json`.

**Traduction exacte ou refus.** Une règle n'est jamais élargie ni restreinte en silence : si une seule construction ne s'exprime pas avec le même sens dans un filtre GHOST, toute la règle est refusée, avec la raison.

| Accepté | Traduction |
|---|---|
| source `product: ghost` | champs GHOST : `kind`, `action`, `outcome`, `user`, `attrs.<clé>` |
| source `product: windows`, `service: security` ou `system` | champ `channel` imposé ; `EventID` → `attrs.event_id`, plus le type et les actions que le connecteur Windows donne à cet évènement ; `Channel`, `ServiceName`, `TargetGroupName` → attributs ; `TargetUserName` → compte, seulement pour les évènements 4624, 4625 et 4720 (ailleurs, le connecteur y met un autre nom) |
| valeur seule ou liste (« ou ») | comparaison exacte, sans tenir compte de la casse (comme Sigma) |
| `TargetUserName\|endswith` ou `user\|endswith` | suffixe de compte |
| condition `a`, `a and b…`, `a and b and not c` | filtre, et exclusion (`except`) pour la partie `not` |
| `level`, étiquettes `attack.tNNNN` | gravité, techniques ATT&CK |
| identifiant UUID | identifiant de la règle : `sigma.<uuid>` |

Refusé : les modificateurs `contains`, `startswith`, `re`, `base64`… ; les jokers `*` et `?` ; `or`, `1 of`, `all of`, les parenthèses ; les listes de sélections et les mots-clés (qui valent « ou ») ; `timeframe` et les agrégations ; un champ que les évènements GHOST ne portent pas (`CommandLine`, `Image`…) ; un identifiant d'évènement Windows que le connecteur ne décode pas ; les règles `deprecated` et `unsupported`.

C'est volontairement étroit : la plupart des règles publiques utilisent `contains` ou des champs de ligne de commande, que les évènements GHOST ne portent pas aujourd'hui. Les élargir demanderait d'abord d'enrichir le format d'évènement, pas d'approximer la règle. Tests : traduction et comportement sur des évènements (`TestSigmaTranslatesExactly`), quatorze refus nommés, et `FuzzFromSigma` (toute règle produite est acceptée par la validation de GHOST).

## 5. Format des règles de l'administrateur

En plus des champs de C2 :

| Champ | Types | Sens |
|---|---|---|
| `attack` | tous | techniques ATT&CK (8 au plus) |
| `learn_seconds` | `new_value`, `spike` | historique requis avant d'alerter |
| `sigma` | `spike` | écarts-types de dépassement (1 à 20) |
| `list`, `lookup` | `indicator` | liste d'indicateurs et champs comparés (`src_ip`, `dst_ip`, `domain`, `sha256`…) |

Le préfixe `intel.` est réservé aux règles générées par les listes. Toute la configuration entre dans l'empreinte du jeu de règles, journalisée au démarrage.

## 6. Tests

- `detect` :
  - apprentissage puis alerte, oubli après la mémoire, compte nouveau en apprentissage ;
  - restauration par `Learn` identique à l'observation en direct, sans aucune alerte pendant l'apprentissage ;
  - mémoire bornée ;
  - pic : avant l'apprentissage, sous le seuil, au-dessus, une alerte par tranche, long silence ;
  - indicateurs : champ trouvé, valeur absente du registre, exemption ;
  - validation de chaque type et de chaque réglage ;
  - couverture ATT&CK (catalogue, sous-techniques, techniques hors catalogue, règles non cartographiées) ;
  - mutations : chaque garde (apprentissage, seuil, écart, oubli, apprentissage silencieux) est couverte par un test qui échoue sans elle.
- `intel` :
  - format `lines` : types, doublons, plages trop larges, domaines invalides, lignes trop longues ;
  - format `stix` : motifs pris en charge ou non, `OR`, révocation, échéance, paquets malformés ;
  - bornes de taille et de nombre ; empreinte du fichier entier ;
  - fuzzing `FuzzParse`.
- `ctl` :
  - listes journalisées au démarrage, alerte, rechargement par un administrateur seulement, rechargement refusé (fichier modifiable par d'autres) qui garde les listes en service ;
  - démarrage refusé sans la liste ;
  - couverture ;
  - lignes de base restaurées après redémarrage (le test échoue si la relecture est retirée).
