# Arrêt d'urgence

L'arrêt d'urgence coupe immédiatement les évaluations. Il passe avant tout, même si le journal est indisponible, et il survit à un redémarrage.

## Engager un arrêt

Bouton rouge en haut de la console (ou Ctrl+K › « Arrêt d'urgence des évaluations »). Choisissez la portée :

| Portée | Qui peut l'engager | Comment on reprend |
|---|---|---|
| Un mandat | un signataire client du mandat | **remplacer** le mandat (il ne se lève pas) |
| Une organisation | un signataire client d'un mandat de l'organisation | **levée** par un administrateur d'instance |
| Toute l'instance | un administrateur d'instance | **levée** par un administrateur d'instance |

En ligne de commande, sur le serveur :

```
sudo -u ghost ghostd kill -data /var/lib/ghost/main -scope organisation -id ORGANISATION -as VOTRE_NOM
```

## Savoir ce qui est arrêté

```
sudo cat /var/lib/ghost/main/kill.jsonl
```

Chaque ligne est un arrêt (`"scope"`, `"id"`) ou une levée (`"lifted":true`), dans l'ordre. Le dernier état de chaque portée est celui en vigueur.

Le message « kill switch engaged for the organisation or the whole instance » dans une action signifie qu'un arrêt est en vigueur.

## Lever un arrêt (organisation ou instance)

Réservé à un **administrateur d'instance** (ligne `instance_admins` de `world.json`, l'administrateur donné à l'installation). Réglez d'abord la cause de l'arrêt.

- Console : Ctrl+K › « Lever l'arrêt d'urgence ».
- Serveur :

```
sudo -u ghost ghostd kill -data /var/lib/ghost/main -scope organisation -id ORGANISATION -as VOTRE_NOM -lift
sudo -u ghost ghostd kill -data /var/lib/ghost/main -scope instance -as VOTRE_NOM -lift
```

La levée est inscrite au registre **avant** de prendre effet ; si elle ne peut pas l'être, l'arrêt reste en vigueur. Rien n'est effacé : l'arrêt et sa levée restent au registre.

## Reprendre après l'arrêt d'un mandat

```
sudo ghost-perimetre --remplacer NOM-DU-MANDAT
```

Puis relancez les actions sur le nouveau mandat (`NOM-DU-MANDAT-2`).
