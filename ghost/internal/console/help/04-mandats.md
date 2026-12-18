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

### Le plus simple : tout depuis la console

Un **seul mandat** couvre les niveaux 3, 4 et 5 : le client choisit le niveau maximum. Tout se fait dans **Évaluer › Mandats**, sauf une étape unique à l'installation.

**Une seule fois : la clé de l'administrateur.**

1. Évaluer › Mandats : téléchargez **ghost-cle** pour votre système (Windows, macOS, Linux).
2. Sur **votre poste** (pas sur le serveur) :

```
ghost-cle creer -nom sam
```

Il écrit `sam_sam-k1.cle` (votre clé privée : gardez-la pour vous) et affiche une ligne `cle: sam sam-k1 …`.

3. Sur le serveur GHOST, une seule fois :

```
sudo ghost-perimetre --cle-admin "cle: sam sam-k1 …"
```

C'est la seule étape hors de la console, et c'est voulu : cette clé garantit les formulaires chargés depuis la console, donc une session web volée ne doit jamais pouvoir l'enregistrer.

**Pour chaque mandat :**

1. **Télécharger le formulaire de mandat** et l'envoyer au client. Il remplit une fois :
   - nom du mandat, organisation, **niveau maximum** (3, 4 ou 5), durée ;
   - machines autorisées et, pour le niveau 5, celles de **préproduction** (sans données réelles, seules à pouvoir recevoir une correction) ;
   - qui lance, qui approuve côté auditeur, qui approuve côté client (obligatoire dès le niveau 4) ;
   - pour les niveaux 4 et 5, la ligne `cle:` de chaque approbateur (chacun la crée avec `ghost-cle creer -nom SON_NOM`) ;
   - son nom, sa fonction, la date et « oui » à l'autorisation écrite.
2. Vous signez le formulaire reçu, sur votre poste :

```
ghost-cle signer-formulaire -cle sam_sam-k1.cle -formulaire mandat.txt
```

3. **Charger un formulaire signé** : déposez `mandat-signe.txt`. Le serveur vérifie la signature, déclare le périmètre, signe et publie le mandat (environ une minute). Le tableau **Formulaires chargés** montre « appliqué » ou « refusé » avec la raison.

Un formulaire modifié après signature, ou signé par quelqu'un qui n'est pas administrateur de l'instance, est refusé sans rien changer.

### Approuver une action de niveau 4 ou 5

Dans **Évaluer › Approbations**, téléchargez la demande, puis sur votre poste :

```
ghost-cle approuver -cle ana_ana-k1.cle -demande DEMANDE.json
```

Collez la signature affichée dans la console. Votre clé privée ne quitte jamais votre poste.

### Sur le serveur, avec le formulaire

```
sudo ghost-perimetre --depuis mandat-rempli.txt
```

Même vérification du formulaire, sans signature exigée (vous êtes sur le serveur).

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

## Évaluer un site web en ligne (Internet)

Un site public ne passe pas par un mandat : GHOST demande une **preuve que le site est à vous**, ou que son propriétaire vous autorise. Pour le site d'un client, c'est le client qui publie la preuve ; gardez aussi son autorisation écrite. Sans preuve valide, GHOST refuse.

Dans **Évaluer › Mandats › Site web en ligne** (ou **Accueil › Assistant**) :

1. **Site en ligne : ouvrir l'évaluation** : saisissez le domaine (ex. `boutique.exemple.fr`, sans `https://`) et cochez la confirmation. GHOST affiche un jeton. Relancer cette action réaffiche le même jeton.
2. Publiez le jeton, **au choix** :
   - chez l'hébergeur ou le registraire, un enregistrement DNS `TXT` nommé `_ghost-verification.boutique.exemple.fr` ;
   - ou un fichier `https://boutique.exemple.fr/.well-known/ghost-verification` contenant la ligne affichée.
3. **Site en ligne : vérifier la preuve** (le DNS peut prendre jusqu'à une heure). La preuve a une date d'expiration : revérifiez-la quand elle est dépassée.
4. **Site en ligne : évaluer** : services exposés (ports 80 et 443), versions, certificat et faiblesses connues, en lecture seule (niveau 2). Les constats arrivent dans **Résultats** ; le rapport complet est dans la **Sortie** de l'exécution.

Le serveur GHOST doit pouvoir joindre Internet (DNS et HTTPS) pour les étapes 3 et 4.

## Autres analyses depuis la console

Dans **Accueil › Assistant** :

- **Lire l'annuaire Active Directory** : lecture seule en LDAPS avec un compte de lecture confié au coffre ; comptes à privilèges et chemins qui y mènent.
- **Lire les identités du cloud** : Entra ou Azure (jeton de lecture confié au coffre), ou AWS (chargez la sortie de `aws iam get-account-authorization-details`).
- **Lire une description d'API** : OpenAPI ou Postman ; routes sans authentification déclarée, identifiants d'objet à revoir.
- **Analyser la configuration d'un équipement** : MikroTik, pfSense, Cisco IOS, FortiGate, nginx, PostgreSQL, à partir du fichier exporté ; constats dans **Résultats › Conformité**.
- **Revoir un schéma d'architecture** : export draw.io non compressé ; réseau à plat, flux non justifiés, administration exposée, points uniques de défaillance.

## Ce qui reste volontairement au terminal

Ces opérations demandent les droits du serveur ou une clé que la console ne doit jamais détenir. Une session web volée ne peut donc pas les faire :

- déclarer la clé d'un administrateur (`ghost-perimetre --cle-admin`, une seule fois) ;
- installer, mettre à jour, démanteler ou répliquer GHOST (`install.sh`, `ghostd upgrade`, `decommission`, `ha`) ;
- signer une version, une base de menaces ou une clé post-quantique (`ghostd release`, `intel`, `pqkey`, `agent-release`) ;
- la criminalistique sous scellés (`ghostd forensics`) et la supervision de plusieurs clients par un prestataire (`ghostd msp`).

## Lire les résultats sans se tromper

- **Couverture du parc** (Résultats › Parc) : *découvert* veut dire vu sur le réseau seulement ; *inventorié* veut dire configuration et paquets relevés avec un accès du coffre ; *évalué* veut dire paquets comparés aux CVE. Une machine non évaluée n'a pas « zéro vulnérabilité » : elle n'a pas été vérifiée.
- **Constats** : un même constat observé plusieurs fois n'apparaît qu'une fois, avec le nombre d'observations, les dates de première et dernière observation, les sources et les preuves (déplier la ligne).
- **Services** : la colonne « Vu le » du détail d'une machine distingue un service revu au dernier relevé d'une observation plus ancienne.
- **Alertes** : si des agents Apicu manquent ou sont hors ligne, les compteurs sont marqués « incomplet ». Zéro ne veut dire « aucun événement » que lorsque la collecte est opérationnelle.
- **Score** : « non calculé » signifie qu'aucune donnée mesurée ne permet de le calculer ; ce n'est pas une note de 0.
- **Assistant** : chaque étape indique « à jour », « jamais exécuté », « en échec » ou « périmé », calculé à partir des données réelles (base KEV installée et récente, relevé de paquets évalué…).
