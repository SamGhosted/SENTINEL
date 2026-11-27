# GHOST — équipe d'experts et vue multi-clients (évolution E17)

*Un prestataire de sécurité suit plusieurs clients avec une équipe d'analystes. Il faut voir tous les clients d'un coup d'œil, se répartir les alertes, tenir les délais promis, facturer le temps passé, et laisser chaque client décider qui accède à ses données. E17 le fait sans jamais mélanger les clients.*

Code :
- `ghost/internal/blue/queue` : file d'alertes, temps passé, engagements de service ;
- `ghost/internal/ctl/blue_queue.go` : opérations de la file et accès d'experts limités dans le temps ;
- `ghost/internal/msp` et `ghostd msp` : vue prestataire.

## 1. Séparation stricte des clients

Chaque client a **sa propre instance** (`ghost@client`, [DEPLOIEMENT.md](DEPLOIEMENT.md)), avec son espace de travail, ses clés et son registre. La **vue prestataire** ne réunit rien :
- elle interroge chaque instance séparément, avec l'identité de l'expert ;
- elle n'affiche que ce que chaque instance lui laisse lire ;
- elle ne garde rien.

Un client qui n'a rien accordé à l'expert apparaît « refusé », sans aucune donnée, et ce refus est journalisé chez lui (`blue.access.refused`).

```sh
ghostd msp -clients clients.json -as expert-1
# clients.json : [{"name": "Acme", "socket": "/run/ghost/acme/ghost.sock"}, …]
```

Pour chaque client, la vue donne :
- l'état de santé de l'instance ;
- les alertes par gravité ;
- les alertes non prises en charge, celles **en retard** sur l'engagement, celles prises en retard ;
- les alertes non qualifiées.

Les clients qui demandent de l'attention apparaissent en premier.

## 2. File d'alertes des analystes

| Commande | Effet |
|---|---|
| `ghostd blue queue -as NOM` | les alertes lisibles : non qualifiées d'abord, puis les plus graves, avec qui les a prises, l'échéance de prise en charge et son état (`waiting`, `met`, `late`, `breached`) |
| `ghostd blue claim -alert ID -as NOM [-reassign]` | prise en charge (reprendre l'alerte d'un autre demande `-reassign`) |
| `ghostd blue feedback …` (D7) | **qualification** vrai ou faux positif, ou activité légitime, avec commentaire. Les faux positifs alimentent l'**ajustement des règles** (`blue tuning`) |
| `ghostd blue escalate -alert ID -note "…" -as NOM` | **escalade au client** : le message part sur tous ses canaux de notification (E9), avec la note de l'analyste |
| `ghostd blue time -alert ID -minutes 30 -note "…" -as NOM` | temps passé |
| `ghostd blue queue-report -as ADMIN` | temps passé et engagements tenus, par client et par expert, sur le mois (facturation, revues de service) |

**Engagements de service** (délai de prise en charge par gravité) : critique 15 minutes, élevée 1 heure, moyenne 4 heures, faible 24 heures. Chaque prise en charge, escalade et saisie de temps est journalisée.

## 3. Accès d'un expert limité dans le temps

Le **client** (un administrateur de son instance) accorde l'accès :

```sh
ghostd blue grant -as admin-client -subject expert-1 -orgs acme -days 7 -reason "renfort pendant l'incident"
ghostd blue grants -as admin-client
ghostd blue revoke -as admin-client -id G-…
```

- Chaque accès a une **fin** (90 jours au plus), une **raison**, et il est **journalisé** à l'octroi comme à la révocation.
- Pendant sa validité, il ajoute les organisations accordées à ce que l'expert peut lire : requêtes, dossiers, file, rapports. À expiration ou à la révocation, tout est de nouveau refusé.
- **Rôles** : l'expert lit et agit comme un analyste, dans les seules organisations qui lui sont attribuées. L'octroi, la révocation et le rapport de facturation sont réservés aux administrateurs de l'instance du client.
- **Double authentification** : elle est imposée par la console (TOTP) à toute personne qui s'y connecte, et l'identité de session est celle que la console transmet à ghostd. En ligne de commande, l'identité n'est authentifiée que si la socket lie les comptes système (`local_users`, [GHOSTD.md](GHOSTD.md)). Un accès d'expert doit donc passer par la console. **Limite** : ghostd ne vérifie pas lui-même le second facteur.

## 4. Vérifications

Tests :
- file : prise en charge unique, reprise, temps, escalade ;
- états de l'engagement (respecté, en retard, pris en retard, en attente), tri, rapport, reprise, registre indisponible ;
- `ctl` de bout en bout :
  - expert refusé sans accès, octroi réservé au client, durée bornée ;
  - prise en charge, temps, escalade notifiée, file, rapport ;
  - expiration puis révocation qui coupent l'accès ;
  - tout journalisé ;
- vue prestataire : client sans accès sans aucune donnée, tri, liste des clients validée.

**Non vérifié** : la vue prestataire contre plusieurs instances réelles en parallèle (testée avec des instances imitées) ; l'écran correspondant dans la console. Le critère de fin d'E17 (« deux clients de test restent strictement séparés, et un expert ne voit que le client qui lui est attribué ») est couvert par les tests.
