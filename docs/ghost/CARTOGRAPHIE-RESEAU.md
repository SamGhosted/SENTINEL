# Cartographie réseau autonome (`ghostd netmap`)

Couche « connaissance du terrain » : sous un mandat qui déclare une **plage
réseau**, GHOST balaie la plage, identifie chaque équipement qui répond et
produit une **carte** déterministe (`ghost.netmap.v1`). Un seul objectif suffit :
la plage. Code : `ghost/internal/netmap`.

## Utilisation

```sh
ghostd netmap -range 192.0.2.0/24 -mandate M1 -as alice [-ports 22,80,443] [-rate 10] \
              [-format text|json|findings] [-out FICHIER]
```

La plage doit être **exactement** un actif du mandat (le point de décision
rapproche les cibles des actifs enregistrés : une sous-plage est refusée).
La commande dialogue avec `ghostd serve` : elle ne touche jamais le réseau
elle-même.

## Enchaînement (autonome, dans le périmètre)

1. **Reconnaissance** : une requête `discovery` (L2) sur la plage, sur une liste
   bornée de ports usuels (26 par défaut, 32 au plus), à un rythme calme
   (10/s par défaut, 20 au plus).
2. **Identification** : pour chaque équipement ayant un port ouvert, une requête
   `fingerprint` (L2) limitée à **cet hôte** (paramètre `hosts`, qui doit rester
   dans les adresses du jeton) et aux **seuls ports trouvés ouverts** : bannière,
   une requête HEAD, ou poignée de main TLS (version, sujet/émetteur du
   certificat).
3. **Fusion** : carte triée, horloge injectée (mêmes réseau et horloge → mêmes
   octets pour la partie équipements).

Chaque requête passe par le **chemin gardé** (décision, jeton d'exécution,
egress, journal avant exécution). Aucune requête intrusive au-delà de ce que
`discovery` et `fingerprint` font déjà : pas d'identifiants, pas de charge utile.

## Contenu de la carte

Pour chaque équipement : adresse, état, services (port, service, confiance,
**base** : bannière / HEAD / TLS / convention de port, version, bannière
bornée et nettoyée, infos TLS), **type probable**, base du raisonnement, indices
d'OS. Plus des relations observables (`shares-certificate`, `same-banner`,
`same-software`) et la liste des empreintes des preuves sources.

### Types d'équipement (inférence, jamais « confirmé »)

`web-server`, `mail-server`, `file-transfer-server`, `database-server`,
`printer`, `network-equipment`, `windows-host`, `remote-access-host`,
`general-server`, `unknown`. Le type vient de ports, de noms de services, de
bannières (en-tête `Server`…) et du sujet des certificats ; la confiance est au
mieux `probable` (score ≥ 3), sinon `theoretical`. Un SSH seul reste une simple
hypothèse (`general-server`, théorique).

## Constats (§13)

| Règle | Gravité | Sens |
|---|---|---|
| `NETMAP-DEVICE` | info | un équipement répond (le type probable est dans le titre) |
| `NETMAP-EXPOSED-SERVICE` | low / medium | service d'ordinaire non destiné au réseau : telnet, FTP, SMB, RDP, VNC, bases de données… |

`-format findings` produit un jeu de constats utilisable par `ghostd report`.

## Bornes et fail closed

- plage : 256 adresses par défaut, 1024 au plus ; ports : 32 au plus ; débit : 20/s ;
- jetons courts (5 min par défaut) : une plage × ports qui ne tient pas dans le
  jeton est **refusée avant toute connexion** par le moteur ; réduire la plage ou
  les ports (le budget de connexions du moteur `discovery` est de 512 par défaut) ;
- le premier refus, résultat incomplet ou erreur arrête tout : **aucune carte
  partielle** ;
- jamais d'extension de périmètre : les noms et adresses vus dans une bannière ou
  un certificat ne sont jamais suivis ; une preuve qui mentionne un hôte hors de
  la plage sourcée est ignorée ;
- tout ce qui vient du réseau est borné et nettoyé une seconde fois à la fusion.

## Limites

Seuls les équipements qui répondent sur les ports listés sont cartographiés (un
silence n'est pas une absence) ; pas d'UDP ; pas d'hôtes virtuels ; le type est
une inférence ; une bannière est ce que le service prétend être.

## Extension du moteur `fingerprint`

Le paramètre optionnel `hosts` (liste d'adresses incluses dans le jeton) a été
ajouté : toute adresse hors du jeton refuse la requête. Il fait partie de
l'empreinte de la requête qu'un approbateur voit.

## Vérification

Test de bout en bout réel (`internal/netmap/e2e_test.go`) : assemblage de
production, moteurs réels, écouteurs sur 192.0.2.3 (adresse à lier à `lo`),
registre vérifié ; refus d'une plage hors mandat sans carte.
