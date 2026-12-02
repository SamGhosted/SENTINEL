# GHOST – piloter `ghostd` en local

`ghostd` assemble le noyau de GHOST (point de décision, service d'approbation, orchestrateur, contrôleur de sortie, registre d'audit) avec les moteurs **passif** (L1), **cbom** (L1/L2) et **discovery** (L2, découverte non intrusive), puis laisse un opérateur le piloter depuis la ligne de commande, sur sa machine. Code : `ghost/cmd/ghostd` (commandes) et `ghost/internal/ctl` (serveur, protocole, état).

Rien ici n'ajoute de pouvoir : toute demande passe par le chemin autorisé (ARCHITECTURE §5) : orchestrateur → point de décision → journal → jeton → contrôleur de sortie → moteur. Un refus, une panne du registre ou une erreur arrête la demande (échec fermé).

## Principe

- `ghostd serve` est un processus qui garde le noyau en mémoire et le registre ouvert. Il écoute sur un **socket Unix** (`DATA/ghostd.sock`, mode 0600, accessible à son propriétaire seul).
- Les autres sous-commandes sont des clients de ce socket : une opération, une réponse JSON sur la sortie standard.
- `DATA` vaut `$GHOST_DATA_DIR` ou `.ghost-dev` (ignoré par Git). On y trouve : le registre (`ledger/`), la clé publique de vérification (`ledger-pub.pem`), la clé de signature du registre (`dev-signing.key`, hors dépôt), les clés des signataires de développement (`signers/`, leurs clés publiques dans `signers.json`), les mandats publiés (`mandates/`), les coupe-circuits engagés (`kill.jsonl`) et le fichier de description des actifs (`world.json`).

## 1. Décrire les actifs : `DATA/world.json`

Les données de décision autres que les mandats sont déclarées dans un fichier lu au démarrage (stockage en mémoire du noyau v0). Sans ce fichier, aucun actif n'est dans le périmètre et toute demande est refusée.

```json
{
  "assets": [
    {"id": "a-dom", "org": "acme", "kind": "domain",   "identifier": "app.acme.example"},
    {"id": "a-net", "org": "acme", "kind": "ip_range", "identifier": "198.51.100.0/24"}
  ],
  "proofs":    [{"asset": "a-dom"}, {"asset": "a-net"}],
  "operators": [{"mandate": "m-1", "subject": "alice"}],
  "approvers": [
    {"mandate": "m-1", "subject": "bob",   "role": "provider"},
    {"mandate": "m-1", "subject": "carol", "role": "client"}
  ],
  "notifications": [{"mandate": "m-1", "campaign": "c-1", "techniques": ["dns-records"],
                     "not_before": "2026-11-06T08:00:00Z", "not_after": "2026-11-06T18:00:00Z"}],
  "presence": [],
  "resolve": {"app.acme.example": ["198.51.100.7"]},
  "instance_admins": [],
  "proof_ttl_hours": 24,
  "approval_l3_minutes": 1440,
  "approval_l4_minutes": 1440,
  "approval_l5_minutes": 240
}
```

- `proofs` : **déclaration de développement**. La preuve de propriété est considérée vérifiée au démarrage et expire après `proof_ttl_hours`. Le module `ownership`, qui produit de vraies preuves, n'est pas encore branché ici.
- `notifications` : déclare que le SOC (ou, avec `"kind": "client_officer"`, un responsable client) a été prévenu d'une campagne L3 (§12.1). Une demande nomme sa campagne dans `params.campaign`. La notification porte le **cadre annoncé** : `techniques` et dates (`not_before`, `not_after`, RFC 3339). Une demande L3 est refusée si sa technique n'a pas été annoncée ou si elle tombe hors des dates, et le jeton d'exécution ne dépasse jamais la fin de la période annoncée. Une notification sans cadre (simple drapeau, ancien format) est acceptée au chargement mais n'ouvre plus aucun L3 (échec fermé).
- `presence` : déclare qu'un responsable d'un système fragile était présent côté client pour une fenêtre de maintenance du mandat (`mandate`, `window`, `responsible`, `from`, `until`), condition pour lever le plafond L1 d'un actif fragile (§12.2).
- `resolve` : adresses fixes (hors DNS), utile hors ligne. Sans entrée, le nom est résolu par le DNS du système ; une plage ou un nom non résolu est refusé.
- `instance_admins` : seuls ces sujets peuvent engager le coupe-circuit d'instance. Vide par défaut : personne ne le peut.
- **Durées d'expiration (D17)** : l'administrateur de l'instance règle ici la validité des approbations (`approval_l3_minutes`, `approval_l4_minutes`, `approval_l5_minutes`) et la durée d'une preuve de propriété (`proof_ttl_hours`). Il peut **raccourcir, jamais allonger** : plafonds non dépassables de 1440 min (24 h) pour L3 et L4, 240 min (4 h) pour L5, 720 h pour la preuve. Une valeur absente ou à 0 donne la valeur par défaut : les plafonds pour les approbations, 24 h pour la preuve (comportement inchangé). Une valeur négative ou au-delà du plafond **arrête le démarrage** (aucune correction silencieuse). Le même réglage s'applique au point de décision (âge maximal d'une approbation) et au service d'approbation (durée de vie d'une approbation donnée) ; une approbation plus vieille que la durée configurée est refusée. Pour la preuve de propriété, le point de décision applique lui-même la durée : une preuve plus vieille que `proof_ttl_hours` (ou que 720 h sans réglage) n'est plus retenue, quelle que soit l'échéance qu'elle porte, et une preuve datée dans le futur est ignorée. Un changement demande un redémarrage et n'affecte pas les approbations déjà perdues au redémarrage (elles sont de toute façon à redonner).
- **Modules (D21)** : `modules` liste les modules activés par l'administrateur : `"red"` (évaluation : moteurs `passive`, `cbom`, `discovery`) et `"blue"` (défense continue, D18). Champ absent = `red` seul (comportement inchangé) ; liste vide = socle seul ; nom inconnu ou répété = arrêt du démarrage. Le socle (identité, clés, registre, mandats, point de décision, approbation, coupe-circuit, contrôleur de sortie) est toujours actif. Si `red` n'est pas activé, aucun moteur n'existe (`ghostd engines` renvoie une liste vide) et toute demande ou approbation visant un moteur red est refusée et journalisée (`module.refused`). `blue` fournit le socle de surveillance (palier C1, voir [BLUE-SOCLE.md](BLUE-SOCLE.md) et la section 9) : il ne possède aucun moteur d'évaluation ; s'il n'est pas activé, ses opérations (`blue.ingest`, `blue.status`) sont refusées et journalisées (`module.refused`). Un module activé mais sans implémentation serait signalé « non disponible » et refusé de la même façon. `ghostd modules` affiche l'état de chaque module. `"modules": null` vaut champ absent (`red` seul). Une demande dont le moteur n'appartient à aucun module est elle aussi refusée et journalisée (`module.refused`, « engine not attributed to any module ») avant le point de décision ; au démarrage, tout moteur chargé doit appartenir à un module activé et disponible, sinon le démarrage s'arrête. Le refus d'une opération d'approbation est journalisé au nom de l'approbateur qui l'a demandée. Si le refus ne peut pas être journalisé, la demande reste refusée et l'erreur l'indique. Les adaptateurs de constats (§13) appartiennent au module, comme les moteurs : `internal/ctl` n'importe aucun moteur. Code : `internal/modules` (contrat), `internal/modules/red`, `internal/modules/blue` (socle de surveillance, `internal/blue/monitor`).
- Les champs inconnus sont refusés, et tout le fichier est vérifié au démarrage : type d'actif connu (`domain`, `website`, `host`, `ip_range` en notation CIDR, `cloud_account`, `repository`), identifiants et organisations bien formés, adresses de `resolve` qui sont de vraies adresses IP, sujets valides (ASCII imprimable, sans espace), `proof_ttl_hours` entre 1 et 720, durées d'approbation dans leurs plafonds. Une erreur arrête le démarrage.
- Les fichiers d'état (`world.json`, `signers.json`, `kill.jsonl`, `mandates/`) et le répertoire de données doivent être **privés** : un lien symbolique ou un fichier modifiable par un autre utilisateur local est refusé (`chmod go-w`). Ces fichiers décident du périmètre, des signataires et des arrêts.

## 2. Lancer

```sh
cd ghost && go build -o ghostd ./cmd/ghostd && go build -o ghost-verify ./cmd/ghost-verify
./ghostd serve -anchors ancres.jsonl
```

- La clé de signature du registre est créée à la première exécution (`DATA/dev-signing.key`, mode 0600). `-key FICHIER` ou `$GHOST_SIGNING_KEY_FILE` désignent un autre **chemin** de fichier (jamais la clé elle-même) ; un chemin que Git pourrait suivre est refusé.
- À l'arrêt (Ctrl-C), un dernier point de contrôle signé est écrit ; avec `-anchors`, il est ajouté au fichier d'ancrage, que l'on garde **hors** de GHOST.
- Un avertissement rappelle que les approbations ne sont pas authentifiées fortement (voir Limites).

Les commandes suivantes se lancent dans un autre terminal, avec les mêmes `-data` / `-sock` si vous les avez changés.

## 3. Publier un mandat

Un mandat est un JSON dont les champs portent les noms du modèle (`ID`, `OrgID`, `AssetIDs`, `MaxLevel` de 1 à 5, `NotBefore`, `NotAfter` en RFC 3339, `Version`, `Rules`).

```json
{"ID": "m-1", "OrgID": "acme", "AssetIDs": ["a-dom", "a-net"], "MaxLevel": 3, "Version": 1,
 "NotBefore": "2026-11-04T00:00:00Z", "NotAfter": "2026-11-06T00:00:00Z",
 "Rules": {"MaxRequestsPerSecond": 10, "SOCContact": "soc@acme.invalid"}}
```

```sh
# Signature de développement : crée la clé du signataire sous DATA/signers/ (hors dépôt)
# et enregistre sa clé publique. En production, le client signe avec une clé que GHOST ne détient pas.
./ghostd mandate sign -in m.json -signer officer -key-id k1 -out m.signed.json
./ghostd mandate publish -in m.signed.json -as officer
./ghostd mandate list
```

Le serveur vérifie la signature, la fenêtre de validité et l'ordre des versions (un mandat modifié après signature est refusé). La tentative et son résultat sont journalisés. Chaque version est **d'abord enregistrée** dans `DATA/mandates/` (un nouveau fichier, jamais un fichier existant remplacé), puis seulement mise en vigueur ; une version refusée est retirée. Une version en vigueur est donc toujours une version qui sera rechargée.

Au redémarrage, toutes les versions sont rechargées dans l'ordre et leurs signatures revérifiées :

- un fichier illisible ou dont le nom ne correspond pas à son contenu **arrête le démarrage** (une version perdue rendrait une version plus ancienne) ;
- l'expiration n'empêche pas le rechargement : un mandat expiré reste la dernière version, simplement inactive (chaque composant vérifie la fenêtre) ;
- si une version ne se recharge plus (clé révoquée, signature invalide, version manquante), le mandat est **suspendu** à la dernière version rechargée (`mandate.restore_incomplete` dans le registre) : jamais une version plus ancienne, éventuellement plus large, ne reprend la place d'une plus récente.

## 4. Moteurs et techniques

```sh
./ghostd engines
./ghostd modules
```

| Moteur | Technique | Niveau | Entrée (`params`) |
|---|---|---|---|
| `passive` | `dns-records`, `http-headers`, `certificate` | L1 | `subject` + `records` / `headers` / `certificate_pem` (données publiques déjà collectées, aucune connexion) |
| `cbom` | `certificate-analysis` | L1 | `certificate_pem` (une seule cible) |
| `cbom` | `tls-inventory` | L2 | aucune entrée : handshakes TLS vers la cible, par le contrôleur de sortie |
| `discovery` | `surface-discovery` | L2 | `ports`, `tls_ports`, `rate_rps` : cartographie non intrusive (voir `DECOUVERTE.md`) |

Voir [MOTEUR-PASSIF.md](MOTEUR-PASSIF.md) et [CBOM.md](CBOM.md). Le point de décision vérifie lui-même le niveau minimal de chaque technique ; il ne fait pas confiance au moteur.

## 5. Soumettre une demande

```json
{
  "mandate": "m-1", "engine": "passive", "technique": "dns-records",
  "targets": ["app.acme.example"], "level": "L1",
  "justification": "revue périodique",
  "params": {
    "subject": "app.acme.example", "rate_rps": "2",
    "records": "app.acme.example. 300 IN TXT \"v=spf1 +all\"\n"
  }
}
```

```sh
./ghostd submit -in demande.json -as alice     # ou -in - pour l'entrée standard
```

- `-as` est le demandeur ; il doit être un opérateur du mandat (`world.json`).
- `level` : `"L1"`…`"L5"` ou `1`…`5`. `id` et `created_at` sont remplis si absents.
- `params.rate_rps` : cadence demandée. Chaque jeton **réserve** une part du budget du mandat (`MaxRequestsPerSecond`). La réservation est **rendue dès la fin de l'exécution** (`token.released`, D62), une fois la sortie réseau du jeton fermée ; sinon, à son expiration (moteur abandonné, demande non exécutée). Sans valeur déclarée, le jeton est plafonné à 1 par seconde (D60).
- `params.ports` : ports, séparés par des virgules, et **plages** (`22,80,8000-8100`, `1-65535`, D62).
- Un champ inconnu est refusé.
- **Paramètres obligatoires (D61)** : une demande à laquelle manque un paramètre dont le moteur a besoin (`paths` pour `active`, `techniques` pour `detectcheck`…) est refusée **à la soumission**, avant toute décision ni approbation (`orchestrator: invalid request parameters: …`, journalisé `request.stopped`). De même, une technique sans port par défaut exige `ports` : sans eux, le point de décision refuse (`ports_missing`). `ghostd engines` liste, pour chaque technique, ses paramètres (obligatoires ou non, avec un exemple) et ses ports par défaut.

La réponse JSON contient :

| Champ | Sens |
|---|---|
| `status` | `executed`, `denied` ou `awaiting_approval` |
| `request` | la demande normalisée (avec `id` et `created_at`) : c'est elle, **inchangée**, qu'on réutilise pour approuver et resoumettre |
| `decision` | `outcome` (`allow`, `deny`, `needs_approval`), `reasons`, `policy_version`, `request_digest` |
| `approval` | si une approbation est requise : risque, impact, approbations exigées et obtenues, prochaine étape |
| `result` | si exécutée : `summary`, `evidence` (le rapport du moteur) et `evidence_sha256`. Seule cette empreinte atteint le registre, jamais le contenu |

Codes de sortie : `0` exécutée, `10` refusée, `11` en attente d'approbation, `1` erreur (y compris un moteur qui échoue : la décision est alors affichée avec l'erreur), `2` usage.


### Balayage complet par lots (L2, D62)

Une seule exécution est limitée à 512 connexions (adresses × ports) et doit tenir dans la durée de son jeton. Pour couvrir beaucoup de ports (jusqu'à `1-65535`), `red.sweep.start` découpe la liste en lots :
- chaque lot fait au plus 512 connexions et tient dans 60 % de la durée du jeton au débit déclaré ;
- **chaque lot est une demande L2 ordinaire**, qui passe par le point de décision, reçoit un jeton et est journalisée avant exécution ;
- les lots s'enchaînent sous la même déclaration (mandat, cibles, technique, débit), avec `sweep` et `sweep_batch` dans leurs paramètres ;
- le balayage est journalisé au départ (`sweep.start`, sinon rien ne part) et à la fin (`sweep.end`) ;
- il s'arrête au **premier lot** refusé, en échec ou interrompu (arrêt d'urgence compris). `red.sweep.stop` l'arrête en interrompant le lot en cours ;
- réservé à L2 : dès L3, chaque demande est approuvée avec ses ports exacts.

Dans la console : Évaluer › Campagnes, niveau L2, listes de ports prêtes (« Ports courants », « 1 000 ports », « Tous »), bouton « Balayage complet par lots » ; l'avancement s'affiche dans « Balayages complets ».

## 6. Chemin d'approbation (L3 et au-delà)

Une demande qui exige des approbations répond `awaiting_approval`. Les approbations sont liées à l'empreinte exacte de la demande : on réutilise donc la réponse de `submit` telle quelle (les commandes acceptent la réponse complète ou la seule clé `request`).

```sh
./ghostd submit -in demande-l3.json -as alice > reponse.json   # exit 11
./ghostd approval present -in reponse.json                     # ce que voit l'approbateur
./ghostd approval approve -in reponse.json -as bob             # le demandeur ne peut pas approuver sa propre demande
./ghostd approval status  -in reponse.json
./ghostd approval refuse  -in reponse.json -as bob -reason "hors fenêtre"
./ghostd approval revoke  -in reponse.json -as bob             # tant que l'action n'a pas commencé
./ghostd submit -in reponse.json                               # une fois les approbations réunies
```

Un L3 exige en outre qu'une notification de campagne soit déclarée (`notifications`) et que l'adresse résolue de la cible soit dans une plage IP prouvée du mandat. L4 et L5 sont refusés tant qu'aucun vérificateur de signature forte n'existe.

## 7. Coupe-circuit

```sh
./ghostd kill -scope mandate      -id m-1  -as carol    # signataire côté client du mandat
./ghostd kill -scope organisation -id acme -as carol    # signataire client d'un mandat de l'organisation
./ghostd kill -scope instance              -as root     # seulement les « instance_admins »
```

Le serveur vérifie le droit d'engager (client = rôle `client` dans `approvers`), journalise, puis applique. Une demande de coupe-circuit n'attend jamais une autre opération (pas même une vérification en attente derrière un moteur en cours).

L'arrêt est inscrit dans `DATA/kill.jsonl` et **rétabli au redémarrage** (`killswitch.restored` dans le registre). Les arrêts rétablis sont ceux de `kill.jsonl` **et** toutes les entrées `killswitch.engaged` du registre vérifié : supprimer ou tronquer `kill.jsonl` (ou un arrêt brutal entre l'entrée du registre et l'écriture du fichier) ne lève rien ; l'arrêt manquant est rétabli, signalé et réécrit dans le fichier. Une ligne illisible de `kill.jsonl` arrête le démarrage. Un mandat arrêté qui n'a pas pu être rechargé reste arrêté : sa republication est refusée, comme celle de tout mandat arrêté.

Aucune commande ne lève un coupe-circuit : c'est une décision humaine distincte, qui n'existe pas encore en v0 (voir Limites).

### Registre indisponible : journal local d'urgence

Un arrêt ne fait que refuser : il s'applique donc **même quand le registre ne peut pas l'inscrire** (disque plein ou défaillant). C'est le cas du coupe-circuit et de l'arrêt d'urgence des réponses (`ghostd blue halt`). Dans ce cas, l'arrêt est inscrit dans le **journal local d'urgence** (`DATA/emergency/emergency.jsonl`, ou un autre répertoire, de préférence sur un autre disque) :
- chaque ligne est chaînée à la précédente (SHA-256) et **signée** avec la clé de l'instance (Ed25519, bibliothèque standard Go) ;
- on n'y écrit **que des arrêts**, jamais rien qui autorise une action ;
- toutes les minutes, et au démarrage, `ghostd` **rapproche** le journal du registre : chaque enregistrement y est recopié (`emergency.reconciled`, avec le type, l'heure et l'empreinte d'origine), puis un repère local est ajouté ; rien n'est effacé ;
- un arrêt des réponses qui n'était que dans le journal d'urgence **reste en vigueur après un redémarrage** ;
- la **reprise des réponses** (`blue resume`) est refusée tant qu'un enregistrement du journal d'urgence n'est pas dans le registre : on ne réactive les automatismes qu'après contrôle d'intégrité et rapprochement ;
- un journal d'urgence **altéré** (chaîne ou signature fausse) **refuse le démarrage**. Le fichier est laissé en place : on le met de côté pour l'investigation, puis on redémarre ; les arrêts qu'il contenait sont alors à rétablir à la main.

Limites :
- comme pour le registre entre deux points de contrôle, la suppression des **dernières** lignes du journal d'urgence n'est pas détectable localement ; les copies déjà rapprochées dans le registre font foi ;
- le rapprochement se fait au moins une fois : après un arrêt brutal entre l'entrée du registre et le repère local, un enregistrement peut être recopié deux fois, avec la même empreinte, ce qui identifie le doublon ;
- le journal est vérifié avec la clé actuelle de l'instance : après un changement de clé, il faut le rapprocher avant.

## 8. Lire et vérifier le registre

```sh
./ghostd verify                      # point de contrôle puis vérification (serveur lancé ou non)
./ghostd checkpoint -anchors ancres.jsonl
# Vérification indépendante, avec les ancrages conservés hors de GHOST :
./ghost-verify -key .ghost-dev/ledger-pub.pem -anchor ancres.jsonl .ghost-dev/ledger
# Lecture du registre (JSON Lines), éventuellement d'un seul mandat :
./ghost-verify -key .ghost-dev/ledger-pub.pem -anchor ancres.jsonl -dump -mandate m-1 .ghost-dev/ledger
```

`ghostd verify` répond `valid`, le nombre d'entrées et de points de contrôle, et la commande `ghost-verify` équivalente. Voir [VERIFICATION.md](VERIFICATION.md). Événements à repérer : `mandate.publish_attempt` / `mandate.published`, `request.received`, `decision`, `request.denied`, `request.awaiting_approval`, `approval.granted`, `execution.start` / `execution.finish` / `execution.failed`, `killswitch.engaged`.

## 9. Module blue : surveillance (C1)

Activer `"blue"` dans `modules` et déclarer les sources dans une section `blue` de `world.json` :

```json
"modules": ["red", "blue"],
"blue": {
  "sources": [{"id": "fw-1", "org": "acme", "mandate": "m-1", "rate_per_second": 200, "burst": 2000}],
  "correlation_window_minutes": 15,
  "max_event_age_minutes": 1440
}
```

- Chaque source est rattachée à **une** organisation et **un** mandat. Un lot n'est traité que si ce mandat est publié, de cette organisation, dans sa fenêtre, non suspendu, et si aucun coupe-circuit (organisation ou instance) n'est engagé ; sinon il est refusé en bloc et journalisé (`blue.ingest.refused`).
- Section vérifiée au démarrage (identifiants, doublons, plafonds : 100 000 évènements/s, fenêtre ≤ 1 440 min, âge ≤ 10 080 min). Présente alors que `blue` n'est pas activé : ignorée, avec un avertissement.
- Le démarrage de la surveillance est journalisé (`blue.monitor.started`) ; s'il ne peut pas l'être, `ghostd` ne démarre pas.

```sh
./ghostd blue ingest -source fw-1 -in evenements.jsonl -as relais-1   # une ligne JSON par évènement
./ghostd blue status
```

Détection (C2) : une sous-section `"detection"` désactive, ajuste ou complète les règles et déclare les entités exemptées (voir [BLUE-DETECTION.md](BLUE-DETECTION.md) §3). `./ghostd blue alerts [-min GRAVITÉ] [-limit N]` liste les alertes récentes ; `blue ingest` renvoie aussi les alertes levées par chaque lot.

Réponse (C3) : une sous-section `"response"` choisit, règle par règle, les réponses que GHOST prépare (`propose`) ou soumet lui-même (`auto`), toujours par le point de décision (niveau L5, approbations) ; voir [BLUE-REPONSE.md](BLUE-REPONSE.md). Commandes : `blue responses`, `blue respond -id ID -as NOM`, `blue halt -as NOM` (arrêt d'urgence immédiat), `blue resume -as ADMIN`.

Investigation et vue d'ensemble (C4) : `blue investigate -alert ID -as NOM` (dossier d'une alerte, consultation journalisée avant) et `blue dashboard [-window MIN] [-json]` ; voir [BLUE-INVESTIGATION.md](BLUE-INVESTIGATION.md).

Entrepôt d'évènements (D1) : actif par défaut sous `DATA/blue-events/` (sous-section `"store"` : rétention, budget disque, ou `"disabled": true`) ; `blue query -org ORG -as NOM [...]` interroge l'historique (requête journalisée) ; voir [BLUE-ENTREPOT.md](BLUE-ENTREPOT.md).

Exploitation (D8) : notifications des alertes journalisées (webhook signé, messagerie, astreinte, courriel STARTTLS ; routes dans `blue.notify`, secrets dans l'environnement ; files bornées, nouvelles tentatives, pertes comptées), rattachement des analystes à leurs organisations (`blue.analysts`, refus journalisés), `blue health` pour un superviseur (actif/passif) ; voir [BLUE-EXPLOITATION.md](BLUE-EXPLOITATION.md).

Surveillance du réseau (E4) : flux NetFlow v9, IPFIX et sFlow en plus de NetFlow v5, avec octets et paquets ; règles de balayage interne, nouvelle machine, nouveau service, nouveau port sortant, volume inhabituel vers Internet (lignes de base par créneau horaire) et connexion à une heure inhabituelle (`blue.detection.timezone`) ; séries temporelles par adresse (`ghostd blue series`, journalisées et cloisonnées) ; voir [BLUE-SURVEILLANCE.md](BLUE-SURVEILLANCE.md).

Amélioration continue (D7) : verdicts d'analystes et propositions de réglage (`blue feedback`, `blue tuning`), vérification de la détection par exercices (§15.2, `blue exercise`), scénarios de non-régression rejoués à chaque démarrage (`blue scenario`, `blue regress`), rapport périodique lu dans le registre avec correspondance ISO 27001 / NIS 2 (`blue report`) ; voir [BLUE-AMELIORATION.md](BLUE-AMELIORATION.md).

Dossiers d'investigation (D6) : dossiers par organisation, pièces figées sous empreinte SHA-256 avec chaîne de conservation journalisée, chronologie, export vérifiable hors ligne (`blue case open|list|show|link|note|status|collect|verify|timeline|export|verify-bundle`) ; voir [BLUE-DOSSIERS.md](BLUE-DOSSIERS.md).

Réponse avancée (D5) : playbooks enchaînés (`after`, `min_severity`), exécuteur réel `api` (API d'application du client, à travers le contrôleur de sortie, jetons dans l'environnement), levée avant terme `blue release -id ID -as NOM` (L5), réponses en vigueur montrées par `blue halt` et `blue status` ; voir [BLUE-REPONSE-AVANCEE.md](BLUE-REPONSE-AVANCEE.md).

Chasse aux menaces (D4) : hypothèses enregistrées dans un livre chaîné et versionné, exécutées sur l'historique avec empilement des valeurs rares (`blue hunt templates|save|list|run|retire`), enregistrement et exécution journalisés avant effet ; voir [BLUE-CHASSE.md](BLUE-CHASSE.md).

Détection intelligente (D3) : cartographie MITRE ATT&CK (`blue coverage`), règles comportementales qui apprennent chaque entité (réapprises depuis l'entrepôt au redémarrage), listes d'indicateurs déclarées sous `detection.intel` et rechargées par `blue intel reload -as ADMIN` ; voir [BLUE-DETECTION-AVANCEE.md](BLUE-DETECTION-AVANCEE.md).

Connecteurs de sources (D2) : syslog (UDP/TCP), NetFlow v5, fichiers suivis (Windows, CloudTrail, Zeek, agents de poste…), API d'agent de poste, et un **mode simulé**, configurés par variables d'environnement (`.env.example`) et démarrés avec `serve` ; démarrage et arrêt journalisés, état dans `blue status` ; voir [BLUE-CONNECTEURS.md](BLUE-CONNECTEURS.md).

`blue ingest` envoie le fichier par lots bornés (1 000 évènements, 1 Mio) ; une ligne qui n'est pas du JSON est tout de même envoyée, pour être refusée et comptée côté serveur ; une ligne de plus de 256 Kio arrête l'envoi (les lots précédents restent traités). Le format des évènements, les contrôles et les limites sont décrits dans [BLUE-SOCLE.md](BLUE-SOCLE.md).

## Secrets

Aucun secret n'est affiché ni journalisé : seuls des **chemins** de clés apparaissent. Les clés (registre, signataires de développement) sont des fichiers 0600 sous `.ghost-dev/`, refusés s'ils pouvaient être suivis par Git. Le registre ne reçoit que des empreintes des résultats, jamais leur contenu ni les entrées analysées.

## Limites (v0)

- **Identité déclarée, non authentifiée** : `-as` est pris tel quel (seule sa forme est vérifiée : ASCII imprimable, sans espace, 256 caractères au plus). Le socket (mode 0600) est la seule barrière : **qui peut utiliser le socket peut agir sous n'importe quel nom** (opérateur, approbateur, signataire client, administrateur d'instance). En pratique, le propriétaire du compte peut donc à lui seul demander, approuver une demande L2/L3 sous deux noms, ou engager un coupe-circuit. La séparation des rôles (§7) n'est réelle qu'avec une authentification des personnes (FIDO2 / passkey), qui reste à construire ; d'ici là **L4 et L5 sont refusés** (aucune approbation ne peut être recueillie sans vérificateur de signature forte), et le serveur le rappelle au démarrage. N'utilisez pas `ghostd` hors d'un poste de développement mono-utilisateur.
- **Mémoire** : actifs, preuves, opérateurs, approbateurs et approbations vivent en mémoire. Un redémarrage relit `world.json` et les mandats, rétablit les coupe-circuits, mais **oublie les approbations** (il faut les redonner : échec fermé).
- **Preuves de propriété déclarées** dans `world.json` (développement), pas encore produites par le module `ownership`.
- **Un seul processus** : le registre est verrouillé ; le serveur est l'unique écrivain. Hors ligne, seuls `mandate sign`, `verify` et `demo` fonctionnent.
- Les versions antérieures d'un mandat sont conservées sur disque, mais seule la dernière est interrogeable avec `mandate list`.
- Un coupe-circuit ne peut pas être levé en v0 : modifier `kill.jsonl` ne suffit plus (le registre le rétablit). Repartir d'un état sans arrêt exige un nouveau répertoire de données (nouveau registre). Une levée tracée, décidée par des personnes authentifiées, reste à construire.
- Un mandat suspendu au redémarrage (version non rechargée) le reste pour toute la durée du processus ; publier une version suivante exige d'abord que la version manquante puisse être rechargée.
- `ghostd demo` (ou `ghostd` sans sous-commande) garde l'ancien comportement : cinq demandes de démonstration, puis vérification.

## Revue Opus (D16) : faiblesses corrigées

| Réf. | Gravité | Faiblesse | Correction |
|---|---|---|---|
| CTL-R1 | élevée | Une version récente qui ne se rechargeait plus (expirée, fichier abîmé) était ignorée : la version précédente, plus large, revenait en vigueur après un redémarrage (extension de périmètre). | Expiration non bloquante au rechargement ; fichier illisible = démarrage refusé ; sinon suspension à la dernière version rechargée. |
| CTL-R2 | élevée | L'arrêt d'un mandat non rechargé était abandonné ; republier le mandat le remettait en service. | L'arrêt est conservé ; la republication d'un mandat arrêté est refusée. |
| CTL-R3 | élevée | Seul `kill.jsonl` portait les arrêts : le supprimer ou le tronquer (ou un arrêt brutal) levait les coupe-circuits en silence. | Union avec les entrées `killswitch.engaged` du registre vérifié, réécriture du fichier. |
| CTL-R4 | moyenne | Un coupe-circuit pouvait attendre derrière une vérification, elle-même en attente d'un moteur en cours. | Le coupe-circuit ne prend plus le verrou des opérations. |
| CTL-R5 | moyenne | Un mandat était mis en vigueur avant d'être enregistré : en cas d'échec d'écriture, la nouvelle version (plus étroite) disparaissait au redémarrage. | Enregistrement exclusif d'abord, mise en vigueur ensuite, retrait si refus. |
| CTL-R6 | moyenne | Fichiers d'état lus quels que soient leurs droits (un autre utilisateur local pouvait élargir le périmètre). | Liens symboliques et fichiers ou répertoire modifiables par d'autres refusés. |
| CTL-R7 | faible | `world.json` partiellement vérifié (type d'actif, plage, adresses fixes, sujets, durée de preuve débordante). | Vérification complète au démarrage. |
| CTL-R8 | faible | L'identité déclarée était journalisée telle quelle (caractères de contrôle, longueur). | Forme vérifiée et normalisée pour toutes les opérations. |
| CTL-R9 | faible | `"params": {}` et l'absence de `params` donnaient deux empreintes : une approbation donnée sur le fichier d'origine ne valait pas pour la demande renvoyée par `submit`. | Paramètres vides normalisés. |
| CTL-R10 | faible | Une demande sans `level` atteignait le noyau au niveau 0. | Refusée par le serveur. |

Tests : `ghost/internal/ctl/review_test.go` ; fuzzing : `FuzzWorld`, `FuzzDecodeMandate`, `FuzzRequestEcho`, `FuzzKillFile` (`internal/ctl`), `FuzzRequestFile` (`cmd/ghostd`).
