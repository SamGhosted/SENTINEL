# Mandats, niveaux et approbations

## Les niveaux d'intervention

| Niveau | Ce qui est fait | Ce qu'il faut |
|---|---|---|
| L1 | observation passive, inventaire | réseaux déclarés comme vous appartenant |
| L2 | découverte active (ports, services, versions) | réseaux confirmés dans l'Assistant |
| L3 | contrôles actifs des faiblesses (contrôles web) | un **mandat signé** et des approbations |
| L4 | investigation approfondie | approbations **signées par la clé personnelle** de chaque approbateur |
| L5 | correction approuvée (changement, blocage) | idem L4, plus une validation client |

## Le mandat

Le mandat dit **qui** peut évaluer **quoi**, **jusqu'à quand**, et qui approuve. Il se déclare **sur le serveur**, jamais depuis la console : si la console pouvait élargir un périmètre, une session volée suffirait à diriger GHOST vers n'importe quelle cible.

### Créer un mandat

Sur le serveur GHOST :

```
sudo ghost-perimetre
```

Le script demande : le nom du mandat (ex. `m-labo`), l'organisation, les machines autorisées, les utilisateurs qui lancent les contrôles, ceux qui approuvent (côté auditeur, côté client), le contact prévenu, la durée. Il signe, redémarre le démon et publie le mandat. Créez d'abord les comptes des approbateurs dans Administration › Utilisateurs.

Tout peut être passé en options :

```
sudo ghost-perimetre --mandate m-labo --org labo --targets 10.66.0.30,10.66.0.40 --operators sam --providers sam --clients ana --soc soc@labo.local --days 30 --yes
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
