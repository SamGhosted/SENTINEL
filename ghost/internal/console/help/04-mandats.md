# Mandats, niveaux et approbations

## Les niveaux d'intervention

| Niveau | Ce qui est fait | Ce qu'il faut |
|---|---|---|
| L1 | observation passive, inventaire | réseaux déclarés comme vous appartenant |
| L2 | découverte active (ports, services, versions) | réseaux confirmés dans l'Assistant |
| L3 | contrôles actifs des faiblesses (contrôles web) | un **mandat signé** (niveau 3 ou plus) et des approbations |
| L4 | investigation approfondie | approbations **signées par la clé personnelle** de chaque approbateur |
| L5 | correction approuvée (changement réversible) | idem L4, sur une machine de **préproduction** seulement, avec un plan de retour arrière |

## Le mandat

Le mandat dit **qui** peut évaluer **quoi**, **jusqu'à quand**, et qui approuve. Il se déclare **sur le serveur**, jamais depuis la console : si la console pouvait élargir un périmètre, une session volée suffirait à diriger GHOST vers n'importe quelle cible.

### Le plus simple : un formulaire, rempli une seule fois par le client

Un **seul mandat** couvre les niveaux 3, 4 et 5 : le client choisit le niveau maximum.

1. **Évaluer › Mandats › Télécharger le formulaire de mandat** (ou, sur le serveur : `ghost-perimetre --modele > mandat.txt`).
2. Envoyez-le au client. Il remplit une fois :
   - le nom du mandat, son organisation, le **niveau maximum** (3, 4 ou 5), la durée ;
   - les machines autorisées et, pour le niveau 5, celles de **préproduction** (sans données réelles, seules à pouvoir recevoir une correction) ;
   - qui lance, qui approuve côté auditeur, qui approuve côté client (obligatoire dès le niveau 4) ;
   - pour les niveaux 4 et 5, la **clé publique** de chaque approbateur (une ligne `cle:` par personne) ;
   - son nom, sa fonction, la date et « oui » à l'autorisation écrite.
3. Il vous le renvoie. Sur le serveur GHOST :

```
sudo ghost-perimetre --depuis mandat-rempli.txt
```

Le script affiche le formulaire, demande une confirmation, vérifie tout (champs, niveaux, clés, autorisation), signe, redémarre le démon et publie. Le formulaire du client est gardé à côté du mandat (`/var/lib/ghost/main/perimetre/NOM.formulaire.txt`). La console ne reprend jamais le formulaire : un périmètre ne s'élargit pas depuis une session web.

Même avec un mandat de niveau 5, **chaque action** de niveau 4 ou 5 doit encore être approuvée au moment voulu par un approbateur de l'auditeur et un du client, chacun avec sa clé personnelle. Le mandat autorise ; il ne lance rien.

### Sans formulaire, en répondant aux questions

```
sudo ghost-perimetre
```

Le script demande : nom du mandat, organisation, machines, qui lance, qui approuve, contact, puis le niveau maximum (3, 4 ou 5) ; pour le niveau 4 ou 5, les approbateurs du client ; pour le niveau 5, les machines de préproduction. Créez d'abord les comptes des approbateurs dans Administration › Utilisateurs.

Tout peut être passé en options :

```
sudo ghost-perimetre --mandate m-labo --org labo --targets 10.66.0.30,10.66.0.40 --operators sam --providers sam --clients ana --soc soc@labo.local --days 30 --niveau 5 --preprod 10.66.0.40 --yes
```

### Remplacer un mandat arrêté

Un mandat arrêté par l'arrêt d'urgence **reste arrêté pour de bon** : il ne peut être ni levé ni republié. On le remplace par un nouveau mandat au même périmètre :

```
sudo ghost-perimetre --remplacer m-labo
```

Le nouveau mandat s'appelle `m-labo-2` (puis `m-labo-3`…), reprend les mêmes machines et utilisateurs, et ne demande qu'une confirmation. L'ancien reste dans le registre avec son arrêt.

### Prolonger ou modifier

Relancez `sudo ghost-perimetre` avec le même nom de mandat et les nouvelles valeurs (machines, durée…). Une nouvelle version signée remplace l'ancienne ; les deux restent au registre.

## Le déroulé d'un contrôle de niveau 3

Dans **Accueil › Assistant**, ou **Évaluer › Campagnes** et **Approbations** :

1. **Préparer** : mandat, machine, ports. Rien n'est lancé.
2. **Voir les demandes en attente** : ce qui sera fait exactement, avec la fiche de risque.
3. **Approuver** : chaque approbateur se connecte avec **son propre compte**. Nul ne peut approuver sa propre demande.
4. **Lancer** les contrôles approuvés : les constats arrivent dans **Résultats › Constats**.

Une approbation se **révoque** tant que l'action n'a pas commencé.

## L'enchaînement automatique (autorun)

L'autorun enchaîne découverte, identification, contrôles actifs, contrôles web, puis investigation, **en s'arrêtant à chaque étape qui demande une approbation** et au premier refus (« HALTED (fail closed) »). Le message d'arrêt dit l'étape et la raison.
