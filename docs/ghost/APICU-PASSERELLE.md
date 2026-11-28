# Apicu pour tout le réseau : mode passerelle (E6)

## Passerelle entre zones

Un agent Apicu placé sur la machine qui relie deux zones (par exemple les postes et les serveurs) filtre le **transit** entre elles. Il utilise la chaîne *forward* de nftables, dans sa propre table `ghost_apicu_gw`, écrite par netlink avec la bibliothèque intégrée : aucun programme `nft` externe n'est nécessaire.

- **Le plan fait partie de la politique signée.** La console le publie et l'agent vérifie la signature. Un plan invalide fait refuser toute la politique, et l'agent garde la précédente.
- **Retour arrière automatique.** Le plan est appliqué à l'essai et retiré au bout de 2 minutes si l'agent ne joint plus la console. Il suit le même mécanisme que le pare-feu d'hôte (`ApplyWithRollback`).
- **GHOST n'est jamais coupé.** Les adresses de GHOST (instance, collecteurs) sont obligatoires dans le plan et acceptées dans les deux sens, avant toute autre règle, même sous une règle « tout refuser ».
- Les connexions établies passent. Tout autre transit entre zones est refusé (politique de la chaîne).

Le plan se publie depuis la console : `POST /api/apicu/gateway`, réservé à l'administrateur, journalisé avant publication. `POST /api/apicu/gateway/preview` le vérifie et l'explique sans le publier.

## Filtres de protocoles

| Protocole | Mesure |
|---|---|
| SSH | liste des sources autorisées (`ssh_allow`) et nombre de nouvelles connexions par minute (`ssh_per_minute`) |
| RDP | direct depuis les postes : refusé ; autorisé seulement depuis la zone d'administration, où se trouve la passerelle RDP avec double authentification |
| DNS | relais DNS de la passerelle (`dns_listen`, `dns_upstream`) : domaines malveillants refusés (liste `dns_blocklist`, mise à jour hors bande) ; **tunnels DNS** détectés et refusés (étiquette trop longue, nom aléatoire, trop de noms distincts sous un même domaine en 10 minutes) ; chaque refus devient un événement Apicu |
| SMTP | envoi réservé aux serveurs de messagerie déclarés |
| Bases de données | non joignables depuis les postes, seulement depuis les serveurs d'application |

`apicu.StandardRules` propose ces règles pour deux zones, avec une zone d'administration facultative. Chacune cite ce sur quoi elle repose (recommandation de cloisonnement de l'ANSSI).

## Réputation

Les adresses et réseaux de mauvaise réputation (listes publiques téléchargées hors bande, par exemple au format DROP) sont rangés dans un ensemble nftables par intervalles, en IPv4 et en IPv6. Ils sont refusés en source comme en destination.

## Apprentissage du trafic normal

`POST /api/apicu/gateway/learn` prend les flux observés : ceux d'E4, ou le journal des connexions de la passerelle. Il propose une règle par couple de zones, protocole et port vus au moins N fois, en indiquant combien de flux, de combien de machines, et sur quelle période. Les flux déjà autorisés ne sont pas proposés. **Rien d'appris n'est appliqué** sans la validation de l'administrateur, qui publie ensuite le plan.

## Explication de chaque règle

Chaque règle porte :
- son **fondement** : norme, comportement appris, décision de l'administrateur, ou renseignement sur la menace ;
- une **explication en français**.

Une règle sans explication est refusée. `Gateway.Render()` décrit tout le plan en clair, tel que la console l'affiche.

## Configuration de l'agent (`agent.json`)

```json
{ "gateway": true, "dns_listen": "10.66.1.1:53", "dns_upstream": "9.9.9.9:53", "dns_blocklist": "/var/lib/ghost-apicu/domaines.txt" }
```

L'agent a besoin de `CAP_NET_ADMIN` sur la passerelle, et le transfert IP doit être activé par le système.

## Tests et critère de fin

- `TestGatewayBlocksWithoutCuttingGHOST` évalue les règles générées sur des paquets du labo :
  - un poste qui joint la base de données (5432) est bloqué ;
  - le web passe ;
  - le RDP direct est bloqué ;
  - GHOST passe sur tous les ports, dans les deux sens, même sous une règle « tout refuser » ;
  - une source de mauvaise réputation est bloquée.
- `TestGatewayLive` applique réellement la table dans un espace réseau jetable (`GHOST_NFT_NETNS=1 unshare -n …`) : le noyau l'accepte, avec le crochet *forward*, la politique de refus, l'ensemble de réputation et les règles.
- `TestDNSFilter` couvre la liste de blocage, les trois signes de tunnel et le relais (REFUSED ou réponse transmise).

## Ce qui reste

- Le critère sur le labo réel, avec deux zones et une machine passerelle : il faut le labo.
- Le **modèle positif des requêtes de bases de données** n'est pas fait. Il demanderait un relais protocolaire par moteur (PostgreSQL, MySQL) ; les bases sont pour l'instant protégées par le cloisonnement.
- Le RDP avec double authentification repose sur la passerelle RDP de la zone d'administration. Apicu impose de passer par elle, mais ne la remplace pas.
- La page web de la console : `internal/console/web` est en cours ailleurs. L'API est prête.
