# GHOST — module blue : socle de surveillance (palier C1)

*Premier palier du module blue (défense continue, [D18](../DECISIONS.md#d18--ghost-inclura-un-volet-défense-continue-blue-team-qui-remplace-un-centre-de-sécurité)). Il pose la collecte et la corrélation des évènements de sécurité. Il ne détecte rien encore (C2) et ne modifie **aucun** système surveillé (la réponse arrive en C3).*

Code : `ghost/internal/blue/monitor` (collecte, corrélation), `ghost/internal/modules/blue` (module), `ghost/internal/ctl/blue.go` (pilotage), `ghost/cmd/ghostd/blue.go` (commande `ghostd blue`). Mise en service : [GHOSTD.md §9](GHOSTD.md#9-module-blue--surveillance-c1).

## 1. Vue d'ensemble

```
source (relais, agent, simulation)
   │  lots d'enregistrements bruts (non fiables)
   ▼
collecteur ── refus du lot ? (source inconnue, lot trop grand, mandat inactif, coupe-circuit)
   │             └─▶ journalisé « blue.ingest.refused », rien n'est traité
   │  par enregistrement : budget de débit → décodage strict → rattachement au périmètre → doublon ?
   ▼
registre d'audit : « blue.ingest » (compteurs + empreinte du lot, jamais le contenu)
   │  échec d'écriture → rien n'est traité, état inchangé (fail closed)
   ▼
puits, dans l'ordre : corrélateur, détection (C2, voir BLUE-DETECTION.md), puis réponse (C3) à venir
```

Le module blue s'active indépendamment du module red ([D21](../DECISIONS.md#d21--red-team-et-blue-team-sont-deux-modules-distincts-souscrits-séparément)), derrière le contrôle d'accès par module déjà en place : s'il n'est pas activé dans `world.json`, toute opération blue est refusée et journalisée (`module.refused`). Il partage le socle de l'instance : registre des mandats, actifs déclarés, coupe-circuits, registre d'audit, horloge.

## 2. Format d'évènement GHOST (version 1)

Un enregistrement est **un objet JSON**. Les adaptateurs vers d'autres formats (syslog, journaux cloud, agents) convertiront vers ce format, plus tard, derrière l'interface `Source`.

| Champ | Obligatoire | Règle |
|---|---|---|
| `time` | oui | RFC 3339 ; au plus 24 h dans le passé (réglable, ≤ 7 j) et 5 min dans le futur |
| `kind` | oui | `auth`, `process`, `network`, `file`, `config`, `system`, `other` |
| `action` | oui | `[a-z0-9][a-z0-9._-]{0,63}`, par exemple `login`, `conn.open` |
| `host` | oui | machine surveillée : nom (forme normalisée du point de décision) ou adresse IP ; pas de plage |
| `outcome` | non | `success`, `failure`, `unknown` (défaut) |
| `id` | non | identifiant propre à la source (1 à 128 caractères ASCII imprimables) ; sert au dédoublonnage |
| `user`, `process` | non | ≤ 256 octets, sans caractère de contrôle ni de mise en forme bidirectionnelle |
| `src_ip`, `dst_ip` | non | adresse IP sans zone ; une adresse IPv4 transposée en IPv6 est ramenée en IPv4 |
| `src_port`, `dst_port` | non | entier de 1 à 65535 |
| `message` | non | texte libre : caractères dangereux remplacés par `�`, coupé à 2 048 octets (signalé) |
| `attrs` | non | au plus 32 paires ; clés `[a-z0-9][a-z0-9._-]{0,63}`, valeurs comme `user` |

## 3. Les données collectées sont traitées comme hostiles

Un système surveillé peut être aux mains d'un acteur non autorisé, qui contrôle alors ses journaux. Le collecteur applique donc :

- **taille bornée** : 16 Kio par enregistrement (réglable, ≤ 256 Kio), 1 000 enregistrements par lot ;
- **décodage strict** : UTF-8 valide vérifié avant décodage (le décodeur JSON remplacerait silencieusement les octets invalides), **clés exactes** du format seulement (le décodeur JSON confond `host`, `HOST` ou `ho\u017ft` : toute autre graphie est refusée), **clés répétées refusées** (deux lecteurs ne doivent jamais voir deux évènements différents), types exacts ; avec plusieurs anomalies dans `attrs`, la raison retenue ne dépend pas de l'ordre de lecture ;
- **refus en bloc de l'enregistrement** à la première anomalie : pas de réparation, pas d'évènement partiel. Seul le texte libre est nettoyé plutôt que refusé ;
- **caractères dangereux** : contrôles C0/C1, DEL et caractères de mise en forme bidirectionnelle refusés dans les champs, neutralisés dans le message (pas d'injection dans un terminal ou un tableau de bord, pas de texte trompeur à l'affichage) ;
- **raisons de refus fixes** (`malformed`, `duplicate_key`, `bad_host`, `out_of_scope`…) : ce qui est compté et journalisé ne contient jamais de donnée issue de l'enregistrement.

## 4. Rattachement au mandat et au périmètre

Chaque source est déclarée par l'administrateur pour **une organisation et un mandat**. À chaque lot :

1. le mandat doit être publié (signature vérifiée), appartenir à l'organisation de la source, avoir un niveau valide, être dans sa fenêtre et non suspendu ;
2. ni le coupe-circuit de l'organisation, ni celui de l'instance ne doivent être engagés ;
3. une erreur de lecture de ces données refuse le lot (fail closed).

Puis, pour chaque évènement, la machine (`host`) doit être un **actif du mandat** : même identifiant normalisé, ou adresse comprise dans une plage déclarée. Comme au point de décision, rien n'est élargi : un sous-domaine d'un actif n'est **pas** dans le périmètre, et une exclusion du mandat l'emporte sur tout. Les exclusions suivent **exactement** les règles du point de décision (`policy.Covers`) : une exclusion couvre le même identifiant, les adresses d'une plage, les sous-domaines d'un nom, et l'actif dont elle porte l'identifiant ; une exclusion illisible rend le mandat inutilisable (lot refusé), car une exclusion mal lue remettrait une machine exclue dans le périmètre. Les évènements hors périmètre sont refusés et comptés (`out_of_scope`, `excluded`) : la surveillance ne sert jamais à étendre le périmètre, et les données sans rapport avec le mandat ne sont pas conservées (minimisation).

## 5. Journalisation avant traitement

- Un lot accepté produit **une** entrée `blue.ingest` : source, organisation, nombre reçu, accepté, refusé par raison, numéros du premier et du dernier évènement, empreinte SHA-256 du lot (enregistrements préfixés par leur longueur). Le **contenu** des évènements n'y figure jamais (§6.1 de l'architecture) ; l'empreinte permet de relier le registre à ce que la source a envoyé.
- Un lot refusé produit `blue.ingest.refused` avec la raison fixe ; un identifiant de source mal formé est remplacé par `(invalid)`.
- L'entrée est écrite **avant** que le moindre évènement n'atteigne un puits. Si l'écriture échoue, rien n'est traité et l'état du collecteur (budget, mémoire des doublons, numérotation, compteurs) n'est **pas** modifié : le même lot peut être renvoyé sans perte.
- Le démarrage de la surveillance est journalisé (`blue.monitor.started`, sources et fenêtre) ; sans registre, `ghostd` ne démarre pas.

## 6. Débit et doublons

- **Budget par source** (seau à jetons sur l'horloge de GHOST) : 200 enregistrements/s et rafale de 2 000 par défaut, réglables jusqu'à 100 000/s. Le budget s'applique **avant** le décodage : un déluge d'enregistrements invalides ne coûte presque rien à refuser. Les enregistrements au-delà sont refusés (`rate_limited`) et comptés.
- **Doublons** : un enregistrement portant un `id` déjà vu récemment pour la même source est refusé (`duplicate`) ; la mémoire est bornée (65 536 identifiants par source, les plus anciens oubliés). Un enregistrement **sans** `id` n'est jamais dédoublonné : deux échecs de connexion identiques à la même seconde sont deux évènements.

### Quarantaine des enregistrements refusés

Pour qu'un opérateur comprenne pourquoi une source est refusée et corrige sa configuration, le collecteur garde les derniers refus de chaque source (`ghostd blue quarantine -source ID -as QUI`, opération `blue.quarantine`) :

| Raison du refus | Ce qui est gardé |
|---|---|
| forme (`malformed`, `bad_time`, `bad_host`…) | heure, raison, empreinte SHA-256, taille et un **extrait échappé** de 256 octets au plus (caractères de contrôle, bidirectionnels et octets invalides neutralisés : l'extrait s'affiche tel quel sans risque) |
| hors périmètre (`out_of_scope`, `excluded`) | heure, raison, empreinte et taille **seulement** : le contenu ne relève pas du mandat et n'est jamais conservé |
| débit (`rate_limited`) et doublon (`duplicate`) | rien : un déluge ou un rejeu n'apporte rien et ne doit rien coûter |

Garde-fous :
- **mémoire seulement**, 64 refus par source par défaut (jusqu'à 1 024, `QuarantineSize`), les plus anciens sortent en premier ;
- mise à jour **après** la journalisation du lot, comme les compteurs ;
- lecture réservée à qui peut lire l'organisation de la source (multi-clients), **journalisée avant** l'affichage (`blue.quarantine.read`) ; une source inconnue et une source d'un autre client reçoivent la même réponse ;
- le registre d'audit ne reçoit toujours que des raisons fixes et des nombres, jamais d'extrait.

## 7. Corrélation

- Chaque évènement est indexé par entité : machine, utilisateur, adresse source, adresse destination. Les entités sont **cloisonnées par organisation**.
- Les fenêtres utilisent l'heure de **réception** (horloge de GHOST), pas l'heure annoncée par la source : un enregistrement antidaté ne peut pas sortir d'une fenêtre. L'heure annoncée reste disponible pour l'investigation.
- Fenêtre de 15 min par défaut (réglable de 1 s à 24 h). Requêtes : évènements récents d'une entité, comptage filtré (base des règles de C2), évènements liés à un évènement donné (base de l'investigation en C4).
- **Mémoire bornée** : évènements expirés retirés au fil de l'eau, 1 024 évènements par entité, 100 000 entités, 500 000 références en tout, et **256 Mio** de mémoire estimée (réglable jusqu'à 8 Gio ; un évènement pouvant peser jusqu'à la taille d'un enregistrement, le seul nombre de références ne bornait pas la mémoire). Les évènements rendus par le corrélateur sont des copies, attributs compris. Au-delà, les entités expirées partent d'abord, puis les moins récemment actives. Les pertes de données encore utiles sont **comptées** (`dropped_events`, `evicted_entities`) et visibles dans `ghostd blue status` : une saturation volontaire, pour faire oublier une entité, se voit.

## 8. Interfaces (intégrations futures)

| Interface | Rôle | Aujourd'hui |
|---|---|---|
| `Source` | fournit des lots d'enregistrements bruts | `SliceSource` (simulation) ; opération `blue.ingest` (relais qui pousse par la socket locale) |
| `Sink` | reçoit les évènements acceptés, dans l'ordre | `Correlator`, moteur de détection ([BLUE-DETECTION.md](BLUE-DETECTION.md)) ; réponse (C3) à venir |
| `Clock` | horloge injectée | horloge système ; horloge simulée dans les tests |
| `MandateReader`, `AssetReader`, `KillSwitch` | données d'autorisation | registre des mandats, actifs, coupe-circuits de l'instance |
| `JournalFunc` | écriture au registre d'audit | registre de l'instance |

### Export OCSF

*Ajout de novembre 2026 (§4.2 du rapport, D53).* Le format v1 reste le format interne. Pour un SIEM ou un lac de données, `ghostd blue query … -format ocsf` convertit les évènements vers l'**Open Cybersecurity Schema Framework**, au rythme d'un enregistrement JSON par ligne. Le paquet utilisé est `internal/blue/ocsf`.

| GHOST v1 | OCSF |
|---|---|
| `auth` / `login`, `logout` | Authentication (3002) |
| `auth` / `privilege.use` | Authorize Session (3003) |
| `config` / `account.*`, `policy.attach` | Account Change (3001) |
| `config` / `group.member.*` | Group Management (3006) |
| `process` / `process.*` | Process Activity (1007) |
| `network` / `conn.*`, `flow` | Network Activity (4001) |
| `file` / `file.*` | File System Activity (1001) |
| autre | Base Event (0) |

Correspondance des champs :
- heure annoncée → `time` ;
- heure de réception → `metadata.logged_time` ;
- source → `metadata.log_name` ;
- organisation → `metadata.tenant_uid` ;
- empreinte de l'enregistrement → `metadata.uid` ;
- hôte → `device.hostname` ;
- compte et processus → `actor` ;
- adresses → `src_endpoint` et `dst_endpoint`.

**Aucune perte silencieuse.** Les champs sans attribut OCSF vont dans l'objet `unmapped` : le mandat, l'actif, l'identifiant d'origine et les attributs (dont `sensor`). Chaque approximation est listée sur la sortie d'erreur, avec son nombre d'occurrences : une action sans activité OCSF (`activity_id` 99), ou un type sans classe (Base Event).

Les noms suivent OCSF 1.3. La sortie **n'a pas été validée contre les fichiers de schéma officiels** dans cet environnement hors connexion : faites-le avant de s'y fier en production.

## 9. Choix à valider, limites et suite

- **Coupe-circuit et surveillance** : un coupe-circuit engagé (organisation ou instance), ou un mandat suspendu, **arrête aussi la surveillance** (les lots sont refusés et journalisés). C'est le choix le plus prudent : GHOST ne traite plus aucune donnée du client quand celui-ci dit stop. Mais pendant un incident, cela rendrait le centre de sécurité aveugle. À trancher avec la question D20 lors de C3 (par exemple : coupe-circuit qui arrête les **actions** mais laisse la surveillance passive).
- **Identité du relais** : `blue.ingest` exige une identité (`-as`), mais comme pour toutes les opérations de `ghostd`, elle est **déclarée, non authentifiée** (la socket en mode 0600 est la seule barrière). L'authentification des relais (mTLS, jeton par source) viendra avec les intégrations réelles.
- **Débit d'écriture** : une entrée de registre (avec synchronisation disque) par lot ; les lots sont traités l'un après l'autre. Suffisant pour le laboratoire ; à mesurer avant un usage à fort volume.
- **Persistance** : depuis le palier D1, chaque évènement accepté est gardé dans l'entrepôt durable et le corrélateur est réchauffé au redémarrage ([BLUE-ENTREPOT.md](BLUE-ENTREPOT.md)). Le dédoublonnage par identifiant de source repart, lui, de zéro.
- **Sources réelles** : depuis le palier D2, des connecteurs reçoivent les journaux dans leur format d'origine (syslog, Windows, CloudTrail, Zeek, NetFlow, agents de poste) et les remettent au collecteur par le même chemin que `blue ingest` ; un mode simulé permet d'essayer sans infrastructure ([BLUE-CONNECTEURS.md](BLUE-CONNECTEURS.md)).
- **Utilisateurs** comparés tels quels (sensibles à la casse) ; une normalisation par type de système viendra avec les adaptateurs.
- **Aucune collecte réelle** (syslog, journaux cloud, agents) : seulement l'interface, la simulation et l'envoi par `ghostd blue ingest`.
- **Suite** : C2 (règles de détection et alertes sur le flux, en tant que puits), C3 (réponses, toutes par le modèle d'autorisation), C4 (investigation, tableau de bord).

## 10. Tests

- `internal/blue/monitor` : décodage (enregistrement valide complet ; une quarantaine d'enregistrements hostiles, un par raison de refus ; bornes de temps ; nettoyage et coupure du message) ; collecteur (périmètre exact, exclusions, autre organisation ; journalisation **avant** distribution ; aucun contenu au registre ; échec du registre sans modification d'état ; chaque refus de lot, dont les deux coupe-circuits et les pannes de données ; débit ; doublons ; numérotation ; source simulée) ; corrélateur (fenêtre sur l'heure de réception, comptage, cloisonnement, évènements liés, toutes les bornes mémoire et leurs compteurs).
- Revue (D16) : clés en casse différente ou repliées (`HOST`, `Attrs`, `ho\u017ft`) refusées ; raison de refus stable dans `attrs` ; exclusions identiques au point de décision (domaine parent, plage, identifiant d'actif, exclusion illisible) ; budget mémoire en octets du corrélateur ; arrêt de la surveillance par le coupe-circuit d'un mandat.
- Fuzzing : `FuzzDecode` (tout enregistrement est refusé avec une raison connue ou produit un évènement dans toutes ses bornes, de façon déterministe), `FuzzIngest` (jamais d'évènement hors périmètre ni distribué avant journalisation, chaque enregistrement est compté), `FuzzCorrelator` (bornes et cohérence de la mémoire).
- `internal/ctl` : démarrage journalisé, ingestion et état, identité exigée, module désactivé (refus journalisé, section ignorée avec avertissement), coupe-circuit, mandat absent, requête stricte, validation et application de la section `blue` de `world.json`.
- `cmd/ghostd` : envoi d'un fichier JSON Lines de 1 503 lignes en deux lots, de bout en bout, avec lignes vide, hors périmètre et non JSON.
