# GHOST — module blue : détection et alertes (palier C2)

*Deuxième palier du module blue ([D18](../DECISIONS.md#d18--ghost-inclura-un-volet-défense-continue-blue-team-qui-remplace-un-centre-de-sécurité)). Il s'appuie sur le socle de surveillance ([BLUE-SOCLE.md](BLUE-SOCLE.md)) : les évènements acceptés sont évalués en temps réel par des règles déclaratives, qui lèvent des alertes. La détection ne modifie **aucun** système surveillé : la réponse arrive en C3.*

Code : `ghost/internal/blue/detect` (règles, moteur, alertes), `ghost/internal/modules/blue` (chaîne collecte → corrélation → détection), `ghost/internal/ctl/blue.go` (opérations). Mise en service : [GHOSTD.md §9](GHOSTD.md#9-module-blue--surveillance-c1).

## 1. Chaîne de traitement

```
lot reçu ─▶ collecteur ─▶ registre « blue.ingest » ─▶ corrélateur ─▶ moteur de détection
                                                                        │ alertes en attente
                                                                        ▼
                                              registre « blue.alert » ─▶ émetteurs (magasin d'alertes, …)
```

- Le moteur est un **puits** du collecteur : il reçoit chaque évènement accepté, dans l'ordre, après la journalisation de son lot.
- Une alerte est **journalisée avant d'être émise**. Si le registre est indisponible, l'alerte reste **en attente** (ni perdue, ni montrée sans trace) et elle est retentée au lot suivant ou à la prochaine consultation des alertes. La réponse de `blue.ingest` l'indique (`pending_alerts`, erreur explicite).
- L'entrée `blue.alert` contient l'identifiant, la règle et sa version, la gravité, l'organisation, la **nature** de l'entité et l'**empreinte** de sa valeur, le nombre d'évènements et les numéros du premier et du dernier. Jamais la valeur de l'entité ni le contenu des évènements (§6.1 de l'architecture).
- Au démarrage, `blue.monitor.started` enregistre le nombre de règles et l'**empreinte de l'ensemble de règles** en vigueur : tout changement de configuration est traçable.

## 2. Règles

Une règle est une **donnée**, pas du code : rien de ce qu'envoie une source ne peut ajouter ni modifier une règle.

| Type | Lève une alerte quand… |
|---|---|
| `match` | un évènement passe le filtre |
| `threshold` | `threshold` évènements passent le filtre pour une même entité dans la fenêtre |
| `distinct` | `threshold` valeurs distinctes d'un champ (`distinct`) sont vues pour une même entité dans la fenêtre |
| `sequence` | un évènement passant `then` suit au moins `threshold` évènements passant le filtre, pour une même entité, dans la fenêtre |

- **Filtre** : types d'évènement, actions, issues, attributs (valeurs comparées sans tenir compte de la casse). Chaque critère renseigné doit être vérifié ; au sein d'un critère, une valeur suffit. Un filtre doit au moins préciser des types ou des actions.
- **Entité** (`group_by`) : machine, utilisateur, adresse source ou destination. Champs comptables en valeurs distinctes : ceux-ci, plus port de destination, processus et action.
- **Bornes** : seuil de 1 à 10 000 (2 au minimum pour `distinct`), fenêtre de 1 s à 24 h, délai de suppression ≤ 24 h, 32 valeurs par critère, titre ≤ 160 octets sans caractère de contrôle ni de mise en forme bidirectionnelle. Le préfixe `ghost.` est réservé.

### Catalogue intégré (version 1)

| Règle | Type | Entité | Déclenchement par défaut | Gravité |
|---|---|---|---|---|
| `auth.failures.source` | seuil | adresse source | 20 échecs d'authentification en 5 min | moyenne |
| `auth.failures.account` | seuil | utilisateur | 10 échecs en 5 min | moyenne |
| `auth.many-accounts.source` | distinct | adresse source | échecs sur 8 comptes différents en 10 min | haute |
| `auth.success-after-failures` | séquence | utilisateur | une réussite après au moins 5 échecs en 10 min | haute |
| `network.many-ports.source` | distinct | adresse source | connexions vers 25 ports différents en 1 min | moyenne |
| `audit.trail-cleared` | évènement | machine | journal d'audit effacé ou audit désactivé (`audit.log.cleared`, `audit.policy.disabled`) | haute |
| `account.privileged-group-add` | évènement | machine | ajout à un groupe privilégié (`administrators`, `domain admins`, `wheel`, `sudo`…) | moyenne |

Toute modification de la logique ou des valeurs par défaut d'une règle intégrée doit **augmenter sa version** : chaque alerte enregistre la version de la règle qui l'a levée.

## 3. Choix de l'administrateur (`world.json`)

```json
"blue": {
  "sources": [ ... ],
  "detection": {
    "disable": ["account.privileged-group-add"],
    "tune": [{"rule": "auth.failures.source", "threshold": 50, "window_seconds": 600, "severity": "high"}],
    "allow": [{"rule": "network.many-ports.source", "org": "acme", "value": "192.0.2.0/28"}],
    "rules": [{"id": "acme.vpn-logins", "version": 1, "title": "Nombreuses connexions VPN pour un compte",
               "severity": "low", "type": "threshold", "filter": {"kinds": ["auth"], "actions": ["vpn.login"]},
               "group_by": "user", "threshold": 30, "window_seconds": 3600}]
  }
}
```

- `disable` : règles désactivées ; `tune` : seuil, fenêtre, délai de suppression ou gravité d'une règle, toujours dans les bornes ; `allow` : entités exemptées d'une règle (`"*"` : de toutes), par organisation, sous forme de nom, d'utilisateur, d'adresse ou de plage ; `rules` : règles propres, dans la même forme que les règles intégrées.
- Tout est vérifié au démarrage : règle inconnue, doublon, valeur hors bornes, champ inconnu → `ghostd` ne démarre pas. Les durées en secondes sont bornées avant conversion : un nombre démesuré est refusé, il ne peut pas « boucler » vers une valeur d'apparence valide.

## 4. Maîtriser les faux positifs

- **Seuils** qui demandent plusieurs évènements dans une fenêtre courte ; une faute de frappe isolée ne déclenche rien.
- **Suppression** : une seule alerte par règle et par entité pendant le délai de suppression (par défaut la fenêtre de la règle, ou 10 min pour une règle `match`) ; les alertes ainsi évitées sont comptées (`suppressed`).
- **Liste d'autorisation** déclarée par l'administrateur (par exemple : l'outil d'inventaire du client lui-même) ; les évènements exemptés sont comptés (`allowed`).
- **Exclusion propre à une règle** (`except`) : une règle peut écarter un *genre* d'évènements légitimes (là où la liste d'autorisation écarte une *entité*). Un évènement exclu ne compte pas, ne ferme pas une séquence et n'apprend rien à une référence comportementale ; il est compté (`excluded`). Le filtre accepte aussi `users` (nom exact, toute casse) et `user_suffixes` (fin du nom).
- **Comptes qui ne sont pas des personnes** (règles intégrées en version 2 : `auth.failures.account`, `auth.many-accounts.source`, `auth.success-after-failures`, `auth.new-source.account`, `auth.new-host.account`) : les comptes machine (nom finissant par `$`) et les pseudo-comptes système (`ANONYMOUS LOGON`, `SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`) s'authentifient en permanence, depuis et vers de nombreux hôtes ; un mot de passe machine périmé échoue en boucle. C'est la première source de fausses alertes de ces règles sur un domaine, et ces comptes ne se devinent pas comme le mot de passe d'une personne.
  - **Ce qui n'est pas affaibli** : `auth.failures.source` n'a pas d'exclusion, donc vingt échecs d'une même adresse sont signalés quels que soient les noms essayés (on ne peut pas se cacher derrière un nom en `$`) ; un compte de personne dont le nom *contient* un `$` mais ne finit pas par `$` reste couvert ; `audit.trail-cleared` et `account.privileged-group-add` ne sont pas touchées.
  - **Limite assumée** : la compromission d'un compte machine (rare) n'est plus vue par les règles « compte » ; elle l'est par les règles sur l'adresse, l'hôte et les journaux d'audit.
  - **Revenir en arrière** : `{"rule": "auth.failures.account", "clear_except": true}` dans `tune` rétablit la règle non affinée.
- **Exempter un compte d'automatisation** par `tune.except` : par exemple les ajouts aux groupes à privilèges faits par le compte de provisionnement, sans taire les autres.
  `{"rule": "account.privileged-group-add", "except": {"kinds": ["config"], "attrs": {"by": ["svc-provisioning"]}}}`
- **Test sur trafic légitime** : une journée d'activité ordinaire simulée (connexions, quelques erreurs de saisie, trafic réseau habituel, changements de groupes non privilégiés) ne lève aucune alerte.

## 5. Ne pas se laisser contourner

- **Horloge de GHOST** : les fenêtres utilisent l'heure de réception, pas l'heure annoncée. Des évènements reçus en rafale mais annonçant des heures espacées restent dans la même fenêtre (test dédié). Si l'horloge de l'instance recule (réglage de l'heure), le moteur garde sa dernière heure : aucun évènement ne sort d'une fenêtre pour cette raison.
- **Agrégation par organisation** : une règle compte les évènements de toutes les sources d'une organisation. Répartir l'activité sur plusieurs sources ne divise pas le compte. Deux organisations ne sont jamais mélangées.
- **Casse des utilisateurs** : `Admin`, `ADMIN` et `admin` sont un seul compte. Faire varier la casse ne divise pas un compte, et ne fait pas croire à plusieurs comptes.
- **Adresses** : forme canonique (une adresse IPv4 transposée en IPv6 est ramenée en IPv4 dès la collecte).
- **Saturation visible** : l'état est borné (50 000 entités par règle, 10 000 alertes en attente). Si un état encore **actif** doit être évincé, ou si une alerte ne peut pas être mise en attente, le moteur lève sa propre alerte `ghost.detect.saturation` (gravité haute, au plus une par 10 min) au lieu de devenir aveugle en silence. Les pertes sont comptées (`evicted`, `dropped`).
- **Preuves bornées** : une alerte cite au plus 64 numéros d'évènements (les premiers et le dernier).
- **Perte de visibilité** : une source déclarée qui ne livre plus rien lève l'alerte `ghost.source.silent` (gravité haute, entité `source:<identifiant>`). Le délai par défaut est de 15 min ; il se règle pour toute l'instance (`blue.silence_minutes`) et pour chaque source (`sources[].silence_minutes`, de 1 min à 7 jours) : un pare-feu est bavard, un système de sauvegarde l'est peu. Une source qui n'a jamais rien livré depuis le démarrage est aussi signalée. Le contrôle tourne chaque minute dans `ghostd`. L'alerte est levée **une fois par silence** ; un nouveau lot réarme la source. Comme toute alerte, elle est journalisée avant d'être montrée, et attend si le registre est indisponible. Un silence peut venir d'un relais en panne, d'un capteur arrêté ou d'un système surveillé dont les journaux ont été coupés : GHOST ne devine pas la cause, il dit qu'il ne voit plus.

## 6. Format d'une alerte

| Champ | Contenu |
|---|---|
| `id` | identifiant déterministe (même flux → mêmes identifiants) |
| `rule`, `rule_version`, `title`, `severity` | la règle, sa version, son titre fixe, la gravité (`info` à `critical`) |
| `org`, `mandate` | organisation, mandat de la source de l'évènement déclencheur |
| `entity` | `{org, kind, value}` : l'entité concernée (valeur validée à la collecte) |
| `count` | nombre d'évènements (ou de valeurs distinctes) ayant déclenché la règle |
| `evidence` | numéros des évènements, pour l'investigation (`Correlator`, C4) |
| `first_seen`, `last_seen` | heures de réception du premier et du dernier |

Au registre, l'alerte garde aussi `last_seen` (heure de réception de l'évènement qui a complété la règle) : le rapport en tire le délai de détection.

## 7. Commandes

```sh
./ghostd blue ingest -source fw-1 -in evenements.jsonl -as relais-1   # renvoie aussi les alertes levées
./ghostd blue alerts -min high -limit 20                             # alertes récentes, de la plus récente à la plus ancienne
./ghostd blue status                                                 # compteurs, dont ceux de chaque règle
```

`blue.alerts` livre d'abord les alertes encore en attente du registre ; si elles ne peuvent pas l'être, la réponse le dit.

## 8. Limites et suite

Depuis le palier D3, les règles sont cartographiées sur MITRE ATT&CK et complétées par des règles comportementales (`new_value`, `spike`) et des listes d'indicateurs : voir [BLUE-DETECTION-AVANCEE.md](BLUE-DETECTION-AVANCEE.md).

- Les alertes sont gardées en mémoire (1 000 dernières) ; elles ne survivent pas à un redémarrage, mais chacune a son entrée au registre. L'état des règles (comptes en cours) repart aussi de zéro.
- Seul émetteur aujourd'hui : le magasin d'alertes interne. L'interface `Emitter` accueillera ensuite les canaux du centre de sécurité (messagerie, outil de tickets, astreinte) ; une erreur d'émission est comptée (`emit_failures`), sans nouvelle tentative pour l'instant.
- Pas de corrélation entre règles (une alerte qui en déclenche une autre), ni de score de risque par entité : à étudier en C4.
- **Suite** : les **réponses** branchées sur les alertes journalisées, chacune par le modèle d'autorisation, sont décrites dans [BLUE-REPONSE.md](BLUE-REPONSE.md) (C3).

## 9. Tests

- `internal/blue/detect` :
  - chaque type de règle, au seuil et juste en dessous ;
  - suppression puis nouvelle alerte après le délai ;
  - valeurs distinctes, séquence (cas positif, sous le seuil, échecs expirés) ;
  - heure annoncée sans effet, agrégation entre sources, cloisonnement des organisations, casse des utilisateurs ;
  - liste d'autorisation (plage, `*`, autre organisation) ;
  - journalisation avant émission, alertes en attente si le registre échoue, échec d'émission compté ;
  - saturation (alertes en attente pleines, éviction d'un état actif, éviction sans perte d'un état expiré) ;
  - preuves bornées, identifiants déterministes, journée de trafic légitime sans alerte, règle propre ;
  - une quarantaine de configurations refusées ;
  - réglage (`tuning_test.go`) : comptes machine et pseudo-comptes sans alerte (échecs, succès après échecs, nouvelle adresse, nouvel hôte), mêmes motifs sur un compte de personne toujours détectés, aucune cachette derrière un nom exclu, `clear_except`, `tune.except`, exclusion d'une règle propre, empreinte de l'ensemble de règles sensible à l'exclusion, exclusions invalides refusées.
- Essais de mutation : supprimer la suppression, ou utiliser l'heure annoncée au lieu de l'heure de réception, fait échouer les tests.
- Fuzzing : `FuzzSettings` (toute configuration acceptée produit un moteur valide), `FuzzEngine` (bornes respectées, uniquement des règles connues, preuves ordonnées, jamais d'émission sans journalisation).
- `internal/modules/blue` : ordre du registre (lot puis alerte), alertes en attente puis livrées, `Run`.
- `internal/ctl` : détection de bout en bout (seuil, alerte journalisée sans valeur d'entité, consultation, filtre de gravité, statut), réglages appliqués, configurations refusées, contrôles de `blue.alerts` et module désactivé.
- `cmd/ghostd` : 1 500 échecs envoyés par la CLI → une alerte, visible par `ghostd blue alerts`.
