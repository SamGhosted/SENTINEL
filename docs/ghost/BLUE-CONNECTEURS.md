# GHOST — module blue : connecteurs de sources (palier D2)

*Deuxième sous-chantier du palier D. Jusqu'ici, les évènements n'entraient que par `ghostd blue ingest`, déjà au format v1 de GHOST. Les connecteurs reçoivent les journaux **dans leur format d'origine** (syslog, journaux Windows, CloudTrail, Zeek, NetFlow, agents de poste), les convertissent au format v1 et les remettent au collecteur, par le même chemin que `blue ingest` : mandat, organisation, débit, registre, entrepôt, corrélation, détection.*

Code : `ghost/internal/blue/connect` (formats, transports, configuration, mode simulé), `ghost/internal/ctl/blue_connect.go` (démarrage, boucle d'alimentation, état). Modèle de configuration : `.env.example` à la racine du dépôt.

## 1. Place dans la chaîne

```
émetteur ─▶ transport (UDP/TCP, fichier, API, simulé) ─▶ adaptateur (format d'origine → v1)
        ─▶ file bornée ─▶ lot (≤ 1 000 évènements, ≤ 1 Mio) ─▶ collecteur de la source déclarée ─▶ suite inchangée
```

- Un connecteur alimente **une source déclarée** dans `world.json` (`blue.sources`) : le mandat, l'organisation et le débit de cette source s'appliquent tels quels. Un connecteur vers une source non déclarée **refuse le démarrage** ; une source ne peut être alimentée que par **un seul** connecteur.
- L'adaptateur ne décide rien : il traduit. Ce qui devient une alerte reste décidé par les règles de détection (C2). La détection propre d'un agent de poste est conservée en attributs (`edr_detection`, `edr_severity`).
- L'adaptateur **n'est pas un filtre de confiance** : sa sortie repasse par le décodage strict du collecteur (bornes, champs, adresses, horodatage, actif du mandat). Un enregistrement que l'adaptateur ne sait pas lire est tout de même transmis, sous forme de texte JSON, pour être **refusé et compté** côté collecteur (`malformed`) au lieu de disparaître.
- Chaque lot est journalisé avec l'acteur `connector:<source>`.

## 2. Connecteurs disponibles

| Connecteur | Transport | Variables (voir `.env.example`) |
|---|---|---|
| Syslog | écoute UDP ou TCP (RFC 6587 : comptage d'octets ou une ligne par message) | `GHOST_BLUE_SYSLOG_SOURCE`, `_LISTEN`, `_PROTOCOL`, `_ALLOW` |
| Flux NetFlow v5, v9 et IPFIX (v9 et IPFIX depuis E4) | écoute UDP | `GHOST_BLUE_NETFLOW_SOURCE`, `_LISTEN`, `_ALLOW`, `_HOST` |
| Flux sFlow v5 (E4) | écoute UDP | `GHOST_BLUE_SFLOW_SOURCE`, `_LISTEN`, `_ALLOW`, `_HOST` |
| Fichiers | suivi d'un fichier écrit par un transitaire (rotation et troncature gérées) | `GHOST_BLUE_FILES` |
| Agent de poste (EDR) | interrogation d'une API HTTPS avec jeton | `GHOST_BLUE_EDR_SOURCE`, `_URL`, `_TOKEN`, `_POLL_SECONDS` |
| **Mode simulé** | générateur déterministe, sans infrastructure | `GHOST_BLUE_SIMULATE` |

Formats lisibles dans un fichier : `syslog`, `windows` (Winlogbeat ou NXLog, JSON), `cloudtrail`, `cloudaudit`, `zeek` (conn.log JSON ; `host=` obligatoire : l'identifiant du capteur), `edr` (format neutre, §4), `v1` (déjà converti). Le mode simulé produit `syslog`, `windows`, `cloudtrail`, `zeek` ou `edr`.

Exemple (fichier `.env`, jamais versionné) :

```sh
GHOST_BLUE_SYSLOG_SOURCE=fw-1
GHOST_BLUE_SYSLOG_LISTEN=0.0.0.0:5514
GHOST_BLUE_SYSLOG_ALLOW=192.0.2.10,198.51.100.0/24
GHOST_BLUE_FILES=source=dc-1,format=windows,path=/var/log/winlogbeat/dc-1.ndjson;source=aws-1,format=cloudtrail,path=/var/log/ct/acme.jsonl
GHOST_BLUE_SIMULATE=source=demo-1,format=syslog,host=app.acme.example
```

Journaux cloud : CloudTrail (AWS) est lu nativement. Azure et GCP passent par un transitaire qui convertit au format neutre `cloudaudit` (JSON : `tenant`, `actor`, `action`, `resource`, `result`, et en option `time`, `src_ip`, `service`, `id`, `message`) ; `tenant` joue le rôle d'hôte et doit être un actif du mandat. Les adaptateurs dédiés restent une piste ouverte (§7). Les évènements Windows portent le canal (`channel`) en attribut.

## 3. Correspondances retenues

Seuls les évènements utiles aux règles existantes reçoivent une action précise ; les autres sont gardés sous une action générique (`syslog.message`, `windows.event`, `cloud.api.call`) pour l'investigation et la chasse.

| Origine | Évènement | Type / action v1 |
|---|---|---|
| syslog `sshd` | `Failed password`, `Invalid user` | `auth` / `login`, échec |
| syslog `sshd` | `Accepted …` | `auth` / `login`, succès |
| syslog `sudo` | commande, échec d'authentification | `auth` / `privilege.use` |
| Windows | 4624 / 4625 | `auth` / `login`, succès / échec |
| Windows | 4720 | `config` / `account.create` |
| Windows | 4728, 4732, 4756 | `config` / `group.member.add` (groupe en attribut) |
| Windows | 1102 | `config` / `audit.log.cleared` |
| Windows | 4719 | `config` / `audit.policy.changed` (`audit.policy.disabled` si un audit est retiré) |
| Windows | 4688 / 7045 | `process` / `process.start` ; `system` / `service.install` |
| CloudTrail | `ConsoleLogin` | `auth` / `login` |
| CloudTrail | `StopLogging` / `DeleteTrail` | `config` / `audit.policy.disabled` / `audit.log.cleared` |
| CloudTrail | `CreateUser`, `AddUserToGroup` | `config` / `account.create`, `group.member.add` |
| CloudTrail | `Attach*Policy` `AdministratorAccess` | `config` / `group.member.add` (groupe `administrators`) |
| Zeek, NetFlow v5 | connexion | `network` / `conn.open` (succès ou échec selon l'état) |

L'hôte d'un enregistrement CloudTrail est l'identifiant du compte (`recipientAccountId`) : il doit être déclaré comme actif du mandat pour être accepté.

## 4. Format neutre des agents de poste (`edr`)

Chaque agent du marché a son propre format ; plutôt qu'un adaptateur par éditeur, GHOST lit un format neutre, vers lequel la plupart des agents savent exporter par une simple correspondance de champs :

```json
{"id": "8c1f…", "timestamp": "2026-11-04T12:00:00Z", "hostname": "pc-12.acme.example",
 "category": "process", "action": "process.start", "outcome": "success",
 "user": "alice", "process": "C:\\Windows\\System32\\cmd.exe",
 "src_ip": "", "dst_ip": "", "dst_port": 0,
 "detection": "Suspicious shell", "severity": "high", "file": "", "sha256": "", "domain": "", "message": ""}
```

- `sha256` (empreinte du fichier) et `domain` (domaine résolu ou contacté) deviennent des attributs comparés aux listes d'indicateurs (D3) ; une valeur mal formée est écartée.
- Obligatoires : `hostname`, `action`. `category` parmi `process`, `file`, `network`, `auth`/`authentication`, `config`/`registry`, `system` (sinon `other`). `outcome` : `success`, `failure`, sinon `unknown`.
- L'API interrogée répond à `GET URL?cursor=C` par `{"events": [...], "cursor": "..."}` (10 000 évènements et 8 Mio au plus par réponse). Le curseur avance à chaque page ; les évènements d'une page au-delà d'un lot sont gardés pour le lot suivant (aucune perte).

## 5. Sécurité

- **Aucun secret dans Git.** Toute la configuration vient de l'environnement (`.env`, ignoré par Git, ou l'environnement du service). `.env.example` ne contient que des noms de variables. Le jeton de l'API n'apparaît **jamais** dans un message d'erreur, le registre, l'état (`blue status`) ni la description d'un connecteur ; l'URL y est montrée sans sa partie requête.
- **Échec fermé au démarrage.** Une variable mal formée, une source non déclarée, un format inconnu, un port déjà pris : `ghostd` refuse de démarrer, plutôt que de tourner en croyant surveiller une source qu'il ne reçoit pas. Avec le module blue désactivé, les connecteurs sont ignorés avec un avertissement.
- **Syslog sur TLS mutuel** (`GHOST_BLUE_SYSLOG_PROTOCOL=tls`, RFC 5425) : voir [BLUE-CAPTEURS.md](BLUE-CAPTEURS.md). C'est le mode recommandé dès qu'un agent de poste est utilisé : chaque capteur est authentifié par son certificat, le flux est chiffré, et chaque évènement porte l'identité du capteur.
- **Émetteurs autorisés obligatoires** pour les écoutes : liste d'adresses ou de préfixes. Tout autre émetteur est refusé et compté (`refused_sender`). Un émetteur UDP pouvant être usurpé, la liste se combine avec le cloisonnement réseau ; TCP est préférable quand l'équipement le permet.
- **Entrées hostiles, bornées partout** : enregistrement de 64 Kio au plus (au-delà : compté `too_long`, puis tronqué, ou remplacé par un repère que le collecteur refuse), 64 connexions TCP simultanées, inactivité TCP de 5 min, cadre RFC 6587 invalide = connexion fermée, lots de 1 000 évènements et 1 Mio, file d'attente de 10 000 enregistrements **et 32 Mio**. D'un enregistrement illisible, seuls les 256 premiers octets sont transmis (le collecteur le refuse et n'en garde rien) : un émetteur hostile — l'adresse d'un émetteur UDP peut être usurpée — ne peut pas remplir la mémoire. Une file pleine **perd et compte** (`dropped_full`) : un afflux ne bloque jamais la réception ni le reste de l'instance, et la perte est visible.
- Aucune interprétation : pas d'expression évaluée, pas de commande, pas de chemin construit à partir d'un enregistrement. Les champs repris sont bornés (256 octets, 2 048 pour le message) ; un champ contenant des caractères de contrôle ou d'inversion du sens d'écriture est écarté ; le texte libre reste une valeur, jamais une clé.
- API : `https` obligatoire (`http` seulement vers une adresse de bouclage), pas d'identifiants dans l'URL, aucune redirection suivie, délai de 30 s par requête, réponse bornée. Une API indisponible n'arrête pas le connecteur : l'échec est compté (`poll_errors`) et l'interrogation reprend après l'intervalle.
- Fichiers : seuls des fichiers ordinaires sont lus (pas de lien symbolique ni de périphérique) ; le chemin est choisi par l'administrateur, jamais par une entrée.
- Fuzzing : `FuzzAdapters` (tous les formats) et `FuzzNetFlow5` vérifient qu'aucune entrée ne fait planter un adaptateur et que toute sortie passe le décodage strict du collecteur ou y est refusée.

## 6. Fonctionnement dans `ghostd`

- Les connecteurs démarrent avec le serveur (`ghostd serve`) ; chaque démarrage est journalisé (`blue.connector.started` : source, type, format) **avant** que le connecteur ne transmette quoi que ce soit. Si ce journal échoue, le serveur s'arrête.
- Chaque lot prend le **même verrou partagé** qu'une opération de la socket : une vérification du registre (verrou exclusif) ne voit jamais un lot à moitié journalisé.
- Lot refusé parce que le mandat est inactif, la surveillance arrêtée (coupe-circuit) ou le lot trop gros : le refus est journalisé par le collecteur, le lot est abandonné, et le connecteur **attend 1 s** avant le lot suivant (un émetteur ne peut pas remplir le registre de refus ; les enregistrements arrivés entre-temps attendent dans la file bornée).
- Échec du registre ou de l'entrepôt, erreur de la source : le connecteur s'arrête, l'arrêt et sa raison sont journalisés (`blue.connector.stopped`) et visibles dans `ghostd blue status` (section `connectors` : état, raison de l'arrêt, compteurs).
- Arrêt du serveur : les connecteurs s'arrêtent, chaque arrêt est journalisé, puis les écoutes et fichiers sont fermés.
- **Reprise d'un fichier** : après chaque lot traité (accepté, ou refusé et journalisé), la position de lecture est enregistrée dans `DATA/blue-connectors/<source>.json` (0600), avec l'empreinte SHA-256 du début du fichier (1 Kio au plus). Au redémarrage, la lecture reprend à cette position **si c'est toujours le même fichier** (empreinte identique, taille suffisante) ; sinon (fichier remplacé, tronqué) elle repart du début. Un lot en échec (registre, entrepôt) n'avance pas la position : il est relu. Une position illisible fait relire le fichier depuis le début, avec un avertissement : en cas de doute, GHOST préfère un doublon à une perte. La position de reprise figure dans le journal de démarrage (`saved_offset`).

- **Rotation pendant le fonctionnement** (A4) : quand le chemin désigne un nouveau fichier (renommage par `logrotate`, remplacement), le connecteur **lit d'abord l'ancien fichier jusqu'au bout** (il est encore ouvert), y compris sa dernière ligne sans fin de ligne, puis ouvre le nouveau : les lignes écrites juste avant la rotation ne sont ni perdues ni lues deux fois. Une **troncature sur place** (`copytruncate`) reste la seule perte possible : les lignes écrites entre la dernière lecture et la troncature disparaissent avant qu'aucun lecteur ne puisse les lire ; préférer la rotation par renommage (`create`).

## 6 bis. Santé et fraîcheur des sources (A4)

« Ce que GHOST ne voit pas » : pour chaque source déclarée, `ghostd blue sources` (opération `blue.sources.health`, relayée par la console en `GET /api/blue/sources/health`, rôle lecteur, filtrée par organisation comme `blue status`) donne :

| Champ | Sens |
|---|---|
| `status` | `ok` (a livré dans la moitié de son délai), `late` (au-delà de la moitié), `silent` (au-delà du délai : alerte `ghost.source.silent`), `never` (rien reçu depuis sa déclaration) |
| `covered` | vrai seulement pour `ok` et `late` **et** un connecteur en marche s'il y en a un ; une source `silent` ou `never` n'est **jamais** affichée comme couverte |
| `last_event`, `lag_seconds` | dernier lot reçu, retard depuis |
| `expected_seconds` | délai de fraîcheur attendu : `silence_minutes` de la source, sinon celui de la section `blue`, sinon 15 min |
| `rate_per_minute` | débit des évènements acceptés sur les 15 dernières minutes |
| `received`, `accepted`, `rejected`, `batches_refused` | compteurs cumulés depuis `since`, par raison de refus (doublon, mal formé, hors périmètre…) |
| `quarantined` | enregistrements mis de côté pour revue |
| `connector`, `connector_running`, `connector_stopped`, `connector_errors` | type du connecteur, état, raison d'arrêt, erreurs (émetteurs refusés, enregistrements trop longs, illisibles ou perdus faute de place, erreurs d'interrogation ou d'enregistrement de position) |

`blind` compte les sources non couvertes ; elles sont listées en premier.

**Compteurs persistants** : les totaux et le dernier évènement de chaque source sont enregistrés chaque minute et à l'arrêt dans `DATA/blue-health.json` (0600, écriture atomique). Au démarrage, ils servent de base : un redémarrage ne remet pas l'historique à zéro, et **le silence d'une source est compté depuis son dernier évènement d'avant le redémarrage**, pas depuis le redémarrage (sinon un redémarrage masquerait une source muette pendant tout un délai). Un fichier illisible est mis de côté (`blue-health.json.damaged-<date>`) et l'historique repart de zéro, avec la surveillance intacte.

## 7. Limites et pistes

- Adaptateurs dédiés Azure (journal d'activité, Entra ID) et GCP (Cloud Audit Logs) ; syslog sur TLS. (NetFlow v9, IPFIX et sFlow : faits en E4, voir [BLUE-SURVEILLANCE.md](BLUE-SURVEILLANCE.md).)
- Un fichier remplacé (rotation) pendant que l'instance était arrêtée : la fin de l'ancien fichier, non lue, n'est pas récupérée (suivre aussi le fichier tourné est une piste).
- Les écoutes (syslog, NetFlow) ne reçoivent rien pendant un arrêt : c'est à l'émetteur ou à un transitaire de mettre en attente.
- Un connecteur arrêté (erreur) ne redémarre qu'avec le serveur.
- Les compteurs propres aux connecteurs (`connector_errors`) sont en mémoire (remis à zéro au redémarrage) ; les compteurs par source (A4) et les lots, eux, sont conservés.
- Les compteurs de santé sont enregistrés chaque minute : un arrêt brutal (coupure électrique) perd au plus la dernière minute de comptage (les lots, eux, restent au registre).
- Troncature sur place (`copytruncate`) : voir § 6.

## Connecteurs par API et journaux réseau (B10 à B12)

Variable `GHOST_BLUE_APIS` (voir `.env.example`). Chaque connecteur s'appuie sur le SDK (B9) : point de reprise, quotas, reprise après panne, état de santé visible dans la console.

| Ressource | Source | Droits en lecture seule à accorder |
|---|---|---|
| `entra-signins` | Entra ID, connexions | AuditLog.Read.All, Directory.Read.All |
| `entra-audit` | Entra ID, audit de l'annuaire | AuditLog.Read.All |
| `entra-risk` | Entra ID, détections de risque | IdentityRiskEvent.Read.All |
| `m365-consents` | consentements OAuth | Directory.Read.All |
| `defender-alerts` | Defender, alertes | SecurityAlert.Read.All |
| `azure-activity` | Azure, journal d'activité | rôle Lecteur sur l'abonnement |
| `azure-defender` | Defender for Cloud | rôle Lecteur de sécurité |
| `k8s-pods`, `k8s-nodes` | inventaire Kubernetes | rôle `view` (list pods, nodes) |

Les règles de boîte aux lettres qui transfèrent le courrier sont lues par `ForwardingRules` (transfert externe signalé).

Formats de fichiers ajoutés : `k8saudit`, `guardduty`, `awsconfig` (B11) ; `filterlog`, `fortigate`, `mikrotik`, `dns`, `openvpn`, `squid` (B12). NetFlow v5 et sFlow ont déjà leur écouteur.

AWS : CloudTrail, GuardDuty et AWS Config sont lus depuis l'export EventBridge ou S3 qu'écrit un relais. GHOST ne signe pas lui-même les appels à l'API AWS, pour ne pas réimplémenter la signature SigV4.
