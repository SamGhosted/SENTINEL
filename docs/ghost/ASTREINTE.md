# GHOST — alertes vers l'extérieur et astreinte (évolution E9)

*Une alerte sérieuse doit joindre une personne, à toute heure, et ne pas rester sans réponse. E9 complète les notifications du palier D8 ([BLUE-EXPLOITATION.md](BLUE-EXPLOITATION.md) §1) par les plages horaires, l'astreinte avec accusé de réception et escalade, le lien vers la console et les rappels d'échéances NIS2.*

Code :
- `ghost/internal/blue/notify` : `windows.go` (plages horaires), `oncall.go` (astreinte et escalade), le lien vers la console ;
- `ghost/internal/blue/nis2/reminders.go` : les rappels ;
- `ghost/internal/ctl/blue_oncall.go` : opérations `blue.oncall`, `blue.ack`, `blue.oncall.set` ;
- `ghost/internal/console` : `oncall.go` (relais vers ghostd) et `nis2remind.go` ;
- `ghostd blue ack`, `ghostd blue oncall`.

## 1. Ce qui existait (D8) et ce qu'E9 ajoute

| Besoin d'E9 | État |
|---|---|
| E-mail (TLS), SMS (Twilio ou passerelle déclarée), Teams, Slack, Telegram, webhook signé HMAC-SHA256, PagerDuty | **existant** (D8 et suites) |
| Envoi par gravité, par client, par type d'alerte | **existant** (routes : `min_severity`, `orgs`, `rules`) |
| Regroupement anti-avalanche | **existant** (`quiet_minutes` : un message par règle et par client dans la fenêtre, les autres comptés dans le suivant) |
| Chaque envoi journalisé | **existant** (`blue.notify.delivered`, `blue.notify.failed`) |
| Envoi **par plage horaire** | **E9** : `windows` dans une route |
| **Accusé de réception** et **escalade** | **E9** : astreinte |
| **Planning d'astreinte** configurable dans la console | **E9** : `world.json` `blue.oncall`, remplaçable depuis la console |
| **Lien vers la console** dans chaque message | **E9** : `GHOST_BLUE_NOTIFY_CONSOLE_URL` |
| **Rappels des échéances NIS2** (24 h, 72 h, un mois) | **E9** : console |
| Notification push vers l'application mobile | **reste à faire** : l'application n'existe pas encore |
| Identifiants SMTP dans le coffre | **en attente** : le coffre est sur la branche E2/E3, pas encore fusionnée. D'ici là, ils restent dans l'environnement du service (jamais dans Git) |

## 2. Plages horaires

```json
"notify": {"timezone": "Europe/Paris", "routes": [
  {"channel": "chat", "min_severity": "medium",
   "windows": [{"days": ["mon","tue","wed","thu","fri"], "start": "08:00", "end": "19:00"}]},
  {"channel": "oncall", "min_severity": "high",
   "windows": [{"days": ["mon","tue","wed","thu","fri"], "start": "19:00", "end": "08:00"},
               {"days": ["sat","sun"], "start": "00:00", "end": "23:59"}]}
]}
```

- Une route avec des plages n'envoie **que dans l'une d'elles**. Sans plage, elle envoie toujours.
- Une plage dont la fin précède le début passe minuit et appartient au jour où elle commence.
- Le fuseau horaire est `blue.notify.timezone` (nom IANA, vérifié ; UTC par défaut).

## 3. Astreinte, accusé de réception, escalade

```json
"oncall": {
  "timezone": "Europe/Paris",
  "people": [
    {"id": "ana", "name": "Ana", "email": "ana@client.example"},
    {"id": "bob", "name": "Bob", "phone": "+33612345678"}
  ],
  "shifts": [{"days": ["sat","sun"], "start": "00:00", "end": "23:59", "chain": ["bob", "ana"]}],
  "default": ["ana", "bob"],
  "ack_minutes": 15,
  "min_severity": "high"
}
```

- Une alerte au moins de la gravité `min_severity` (élevée par défaut) **prévient la première personne** de la chaîne en vigueur : celle de la première plage qui correspond, sinon `default`.
- La personne est prévenue par e-mail et par SMS, **à elle seule** : le message lui est adressé, pas à la liste du canal.
- Le message dit comment prendre l'alerte en charge : `ghostd blue ack -alert ID -as ana`, ou depuis la console (`POST /api/oncall/ack`).
- **Sans accusé de réception** dans le délai `ack_minutes`, la personne suivante est prévenue, et ainsi de suite. Quand toute la chaîne est passée sans réponse, c'est journalisé (`blue.oncall.exhausted`).
- Seule une **personne de la chaîne** de l'alerte peut en accuser réception. Une autre identité est refusée.
- **Tout est journalisé** : chaque appel (`blue.oncall.paged` : alerte, personne, étape, résultat), chaque accusé de réception (`blue.oncall.ack`, journalisé avant), chaque changement de planning (`blue.oncall.set`).
- Les adresses et numéros sont des données personnelles : ils ne figurent dans aucun journal et ne sont montrés qu'aux administrateurs de l'instance.
- Les appels en cours sont gardés sur disque (`blue-oncall.json`) : un redémarrage ne perd pas une escalade.
- Au démarrage, chaque personne doit être joignable par un canal configuré (relais e-mail ou SMS) ; sinon, le démarrage est refusé. En mode simulé (`GHOST_BLUE_NOTIFY_SIMULATE=1`), les appels sont enregistrés sans rien envoyer.

**Planning depuis la console** :
- `GET /api/oncall` : qui est d'astreinte maintenant, le planning, les alertes en cours. Les coordonnées ne sont visibles que des administrateurs.
- `POST /api/oncall` (administrateurs) : remplace le planning. ghostd vérifie de nouveau que l'identité est administrateur de l'instance, journalise le changement et le garde (`blue-oncall-rota.json`, prioritaire sur `world.json`).
- Ligne de commande : `ghostd blue oncall -as root-admin -set planning.json`.

## 4. Lien vers la console

Avec `GHOST_BLUE_NOTIFY_CONSOLE_URL=https://console.client.example`, chaque message (e-mail, messagerie, SMS, webhook) porte un lien vers l'alerte dans la console. Le message reste un **résumé** sans donnée sensible : le détail se consulte dans la console, après connexion.

## 5. Rappels des échéances NIS2

La console lit son registre NIS2 et, pour chaque déclaration due qui n'est ni envoyée ni écartée :
- elle envoie un rappel **6 heures** puis **1 heure** avant l'échéance (alerte précoce à 24 h, notification à 72 h, rapport final à un mois, notification RGPD à 72 h) ;
- elle envoie un rappel **critique** une fois l'échéance passée.

Chaque rappel est journalisé dans le registre de la console (`nis2.reminder`), puis envoyé aux canaux de l'environnement. Il ne part qu'une fois par étape. Si aucun canal n'a pu le recevoir, il est retenté à la minute suivante.

## 6. Vérifications

Tests :
- plages horaires (y compris le passage de minuit) ;
- route limitée aux jours ouvrés ;
- lien vers la console, adresse `http` refusée ;
- escalade : première personne, rien avant le délai, la suivante après, accusé de réception refusé hors de la chaîne puis accepté, fin de chaîne journalisée, reprise après redémarrage, plage du week-end ;
- planning invalide refusé (personne inconnue, sans coordonnée, numéro, injection d'en-tête, délai, fuseau) ;
- personnes injoignables refusées, mode simulé ;
- `ctl` de bout en bout : alerte réelle, appel, accusé de réception, changement de planning réservé aux administrateurs, reprise ;
- rappels NIS2 (étapes, une seule fois, échéance passée, déclaration envoyée) ;
- relais de la console.

**Non vérifié** : l'envoi réel par un relais SMTP ou une passerelle SMS (pas de réseau ici). Le critère de fin d'E9 (« une alerte de gravité élevée arrive par e-mail et par webhook, puis passe à la personne suivante si personne n'en accuse réception ») est couvert par les tests avec canaux simulés.
