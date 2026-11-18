# GHOST — conception & contrat de sûreté « relais en réseau segmenté » (R7)

État : **D56 décidée** (option A, TCP, labo, L4 — `docs/DECISIONS.md`).
Première tranche en cours d'implémentation **par étapes mesurées** :

- ✅ **Transport relais (option A)** : `internal/egress/relay.go` (`Session.OpenRelay`,
  type `Relay`), avec tests de bout en bout (`relay_test.go`) — confinement
  d'egress à travers le relais, TCP seul, vérification de clé d'hôte, démontage
  en fin de session. La porte d'autorisation est **partagée** avec le dial
  direct (`Session.gate`), donc un relais ne peut atteindre ni dépasser ce qu'un
  dial direct pourrait.
- ⬜ **Câblage** : déclaration du relais au mandat (actif + compte en lecture +
  clé d'hôte), exposition par le point de décision / un moteur / la CLI, sous
  **revue D16 dédiée**, avant tout usage réel.

Ce document reste la référence de conception et de sûreté. Vocabulaire neutre
(`docs/GLOSSAIRE.md`).

## 1. Le besoin

Un réseau réel est **segmenté** : depuis le point de départ de l'audit, certains
actifs du périmètre ne sont pas joignables directement, mais le seraient depuis
un autre actif du périmètre (un poste, un serveur de rebond). Évaluer la
résistance d'un tel réseau suppose parfois de **mesurer depuis l'intérieur d'un
segment** : confirmer ce qui est réellement atteignable, et donc ce que la
segmentation laisse (ou non) passer. C'est la capacité que D25 range parmi ce
que le cadre admin débloque (« mouvement latéral, pivot/relais (R7) »), **bornée
par les trois invariants non négociables**.

R7 ne consiste **pas** à « prendre pied » n'importe où : le point d'appui
(**relais**) est lui-même un actif du périmètre, fourni ou désigné par le client
au mandat. R7 décrit comment faire transiter une évaluation **par** cet actif,
sans jamais sortir du cadre.

## 2. Vocabulaire

- **Relais** : actif du périmètre (possédé/contrôlé par le client, preuve de
  possession au mandat) par lequel GHOST fait transiter des connexions pour
  atteindre d'autres actifs **eux aussi du périmètre**, non joignables
  directement depuis le point de départ.
- **Segment accessible** : l'ensemble des cibles du jeton joignables depuis le
  relais. Il ne **élargit** jamais le périmètre : il ne fait que changer le
  point d'observation à l'intérieur du périmètre déjà autorisé.
- **Mécanisme de relais** : le moyen technique du transit (voir §6, trois
  options). Quelle qu'en soit la forme, il est **éphémère** et **réversible**.

## 3. Où ça s'insère — chemin gardé, sans exception

Mandat → point de décision → cadre de campagne §12 (et fenêtre de maintenance
pour un actif fragile, §12.2) → approbation humaine → jeton → **egress** →
isolation. Tout est journalisé **avant** l'action, y compris l'établissement et
le retrait du relais.

Deux exigences propres à R7 s'ajoutent au chemin commun :

- **Le relais est déclaré au mandat**, avec sa preuve de possession, comme tout
  autre actif. Un relais non déclaré est refusé (*fail closed*).
- **L'egress reste confiné aux cibles du jeton, y compris à travers le relais**
  (D25). Le point de décision doit connaître le relais et les cibles joignables
  par lui ; une connexion relayée vers une adresse hors jeton est refusée au
  même titre qu'une connexion directe. Le pivot **ne crée pas** une voie qui
  échapperait au contrôle d'egress : il la fait passer par lui.

Niveau proposé : **L4 au minimum** (évaluation intrusive depuis l'intérieur),
**L5** si le mécanisme de relais écrit quoi que ce soit sur l'actif relais (voir
§6). Approbation humaine requise ; pour un test à l'aveugle, responsable client
informé (§12.1).

## 4. Les trois invariants (D25) appliqués au relais

1. **Périmètre.** Le relais **et** chaque cible atteinte par lui sont des actifs
   possédés/contrôlés par le client, déclarés au mandat. Aucune autorisation ne
   permet d'atteindre un tiers « en rebond » par le relais. Le mouvement latéral
   reste **intra-périmètre** : il explore ce que le client possède, jamais au
   travers vers ce qu'il ne possède pas.
2. **Pas de dégât irréversible — en particulier pas de persistance.** Le
   mécanisme de relais est **éphémère** : établi → utilisé → **retiré** →
   **retrait vérifié**, le tout journalisé. Aucun implant, compte, service,
   tâche planifiée, règle ou binaire ne survit à la mission sur l'actif relais.
   GHOST démontre « j'aurais pu rebondir par cet actif » ; il ne **laisse** rien
   derrière. Au moindre doute sur la capacité à retirer proprement le mécanisme :
   refus (*fail closed*), pas de relais partiel.
3. **Traçabilité intouchable.** Rien n'est effacé ni altéré — ni les traces de
   GHOST, ni la télémétrie/forensique du client sur le relais. L'établissement,
   l'usage et le retrait du relais sont consignés **avant** exécution.

## 5. Interdits durs (jamais, quel que soit le mandat ou l'approbation)

- **Persistance** sur le relais : aucun implant, compte, service, tâche ou accès
  laissé en place ; pas de mécanisme « qui redémarre tout seul ».
- **Effacement ou altération de traces** sur le relais (journaux, historique,
  télémétrie), ni des siennes.
- **Sortie de périmètre** par le relais : atteindre, scanner ou toucher un actif
  hors jeton, un tiers, Internet.
- **Dégât irréversible** : destruction, déni de service, dégradation du relais ou
  d'un service qu'il porte.
- **Exfiltration de données réelles** à travers le relais.
- **Contournement** du point de décision, de l'egress ou de l'isolation : le
  transit passe par eux, il ne les court-circuite pas.

## 6. Mécanisme de relais — trois options à arbitrer

Le cœur de la décision de sûreté. Les trois respectent les invariants ; ils
diffèrent par l'empreinte sur l'actif relais et par l'effort d'implémentation.

- **Option A — rebond par compte en lecture fourni par le client.** Le client
  fournit, au mandat, un accès (p. ex. SSH en lecture, compte de service borné)
  sur l'actif relais. GHOST s'en sert pour ouvrir, **depuis** le relais, des
  connexions vers les cibles joignables. Empreinte : **nulle en écriture**
  (aucun dépôt), niveau **L4**. Le plus sûr ; dépend de ce que le client peut
  fournir. *Recommandée comme première tranche.*
- **Option B — relais éphémère lancé par le client.** Le client lance lui-même,
  sur l'actif relais et pour la fenêtre de la mission, un petit relais fourni par
  GHOST (transfert de connexions, pas d'exécution de commandes), qu'il **arrête**
  à la fin. L'établissement n'est pas fait par GHOST ⇒ pas de dépôt furtif ;
  l'arrêt est à la main du client, le retrait est donc vérifiable. Niveau **L4/L5**.
- **Option C — relais posé puis retiré par GHOST.** GHOST établit le transit
  (p. ex. redirection de ports) **et** le retire, sous contrat de réversibilité
  strict (empreinte minimale, retrait vérifié, *fail closed* si le retrait n'est
  pas garanti). C'est la forme la plus proche d'un attaquant ; c'est aussi celle
  qui frôle le plus l'interdit de persistance. À n'ouvrir qu'après A/B éprouvées,
  sous revue dédiée renforcée, niveau **L5**.

Dans les trois cas : le transit ne porte **que** des connexions vers les cibles
du jeton ; chaque connexion relayée est soumise au contrôle d'egress ; aucune
exécution de commande arbitraire sur le relais n'est un objectif de R7 (R7 fait
transiter, il n'« opère » pas le relais).

## 7. Articulation avec l'isolation (§9) — point technique ouvert

Les moteurs s'exécutent dans un **processus enfant sans réseau** ; le parent leur
remet des **sockets déjà ouvertes** (handoff TCP, `ISOLATION.md` §9). Un relais
introduit une voie réseau : il faut que les connexions **relayées** soient, elles
aussi, établies par le parent **via le contrôle d'egress**, puis remises à
l'enfant comme des sockets — jamais en donnant à l'enfant un accès réseau brut ni
une capacité d'ouvrir des connexions de lui-même. Conséquence de conception : le
relais est un **service du parent** (il connaît le jeton et l'egress), pas une
liberté rendue à l'enfant. Ceci rejoint la limite déjà notée pour les moteurs à
datagrammes (UDP) sous isolation `required` : le handoff ne remet aujourd'hui que
du TCP. **À trancher** : étendre le handoff (relais mesuré au protocole
d'isolation) ou restreindre R7, dans un premier temps, au transit TCP.

## 8. Décision demandée au porteur de projet (proposition D56)

À inscrire dans `docs/DECISIONS.md` après arbitrage :

> **D56 — R7 : modèle de relais en réseau segmenté.** R7 est autorisé **dans les
> bornes de D25** (les trois invariants priment sur toute autorisation). Le
> relais est un actif du périmètre, déclaré au mandat avec preuve de possession.
> Première tranche limitée à l'**option A** (rebond par compte en lecture fourni
> par le client), transit **TCP**, niveau **L4**, sous le chemin gardé complet et
> une **revue D16 dédiée**. Options B puis C ouvertes ensuite, sous revue
> renforcée, l'option C en **L5**. Aucune exécution de commande arbitraire sur le
> relais n'est un objectif de R7. Le mécanisme est éphémère, son retrait est
> vérifié et journalisé ; *fail closed* si le retrait n'est pas garanti.

Points précis à valider :
1. Option(s) autorisée(s) pour la première tranche (proposé : **A seule**).
2. Transit **TCP uniquement** d'abord, ou financer tout de suite l'extension du
   handoff d'isolation aux datagrammes (§7) ?
3. Restreindre R7 au **laboratoire / banc d'épreuve** jusqu'à la revue externe
   R8, ou l'ouvrir au terrain client dès l'option A ?
4. Niveau et exigence d'approbation (proposé : **L4**, approbation humaine ;
   **L5** si écriture sur le relais).

## 9. Revue et tests

Le transport (`internal/egress/relay.go`) passe une **revue Opus dédiée (D16)**
et porte déjà des tests de bout en bout (`internal/egress/relay_test.go`) qui
démontrent : le **confinement d'egress à travers le relais** (une cible hors
jeton est refusée, relayée comme directe) ; le **transit TCP seul** (UDP refusé) ;
la **vérification de la clé d'hôte** (clé inattendue refusée) ; et le **démontage
en fin de session** (le transport SSH est fermé, plus aucun dial). Le câblage
au mandat et à la CLI (à venir) passera la même revue et devra démontrer en plus
le refus *fail closed* quand le relais n'est pas déclaré au mandat. Pas de fusion
sans ces preuves vertes.
