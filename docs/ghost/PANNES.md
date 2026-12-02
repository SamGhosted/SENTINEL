# GHOST face aux pannes : le banc d'essai

Chantier B3 de la [feuille de route](FEUILLE-DE-ROUTE-2027.md). Le banc `ghost/labo/pannes/run.sh` fait tourner les **vrais programmes** (ghostd, ghost-console, ghost-verify) et provoque de **vraies pannes**. Pour chacune, il vérifie la règle de GHOST : **aucune action sans trace, un refus visible, puis un retour à l'état sain** une fois la cause retirée.

```sh
sudo GHOSTD=/usr/local/bin/ghostd GHOST_CONSOLE=/usr/local/bin/ghost-console \
     GHOST_VERIFY=/usr/local/bin/ghost-verify TARGET=<une IP de cette machine> \
     bash ghost/labo/pannes/run.sh
```

Il faut être root (disques de test tmpfs et ext4 sur image, `chattr`), sur une machine de test. `TARGET` est une adresse locale autre que 127.0.0.1, car le contrôleur de sortie refuse la boucle locale. Une écoute y compte chaque connexion : c'est la preuve qu'une exécution a eu lieu, ou non. Le banc crée son propre petit monde (une cible, deux mandats signés) et nettoie tout à la fin.

## Ce que le banc prouve (essai du 2 décembre 2026 : 16 sur 16)

| Panne | Ce qui se passe | Retour à l'état sain |
|---|---|---|
| **P1 disque plein** sous ghostd | la demande d'évaluation est refusée ; **aucune connexion** n'atteint la cible | dès que la place est libérée, la demande suivante s'exécute ; registre intègre |
| **P2 arrêt brutal** (`kill -9`) pendant une rafale de 15 demandes | — | ghostd redémarre, le registre est intègre (119 entrées vérifiées), la demande suivante s'exécute |
| **P3 registre altéré** (une entrée modifiée à la main) | `ghost-verify` désigne l'entrée ; **ghostd refuse de démarrer** sur ce registre | avec le segment restauré, tout repart |
| **P4 mandat arrivé à échéance** | la demande est refusée, aucune connexion | — |
| **P5a disque plein** sous la console | une connexion n'est ouverte **qu'avec sa trace écrite** (une entrée courte peut encore tenir dans le dernier bloc réservé au fichier) | — |
| **P5b journal impossible à écrire** (fichiers rendus immuables pendant que la console tourne) | connexion **refusée** : 503 « journal indisponible : connexion refusée », aucune session | après réparation, le refus est **maintenu** : le journal s'est désactivé après une écriture dont l'état sur disque n'est pas sûr. Au **redémarrage**, il est revérifié en entier et la connexion réussit |

## Deux comportements à connaître en exploitation

- **Après une erreur d'écriture grave, le journal se désactive** jusqu'au redémarrage du programme. Continuer pourrait produire un journal troué ; le redémarrage relit et revérifie toute la chaîne avant de rouvrir. Un disque plein « simple », où rien n'a été écrit, se rattrape sans redémarrage (P1). Conduite à tenir : réparer la cause (place, droits, disque), puis `systemctl restart ghostd-labo ghost-console`, puis `ghostd selfcheck`.
- **Arrêter la console** : `systemctl stop` ou `SIGTERM`. Lancée en arrière-plan depuis un script non interactif, elle hérite d'un SIGINT ignoré (règle de bash, respectée par Go) : `kill -INT` ne l'arrête alors pas.

## Ce que le banc ne couvre pas encore

- **Horloge fausse** : `ghostd selfcheck` refuse une année aberrante (test unitaire `selfcheck_test.go`). Le conteneur d'essai ne permet pas de décaler l'horloge réelle ; un décalage de quelques minutes n'est pas testé de bout en bout.
- **Clé expirée** autre que l'échéance d'un mandat (P4) : les jetons d'exécution et les approbations ont leurs propres tests unitaires (expiration, rejeu).
- **Coupure réseau entre machines** : couverte côté agent par A1 (file d'envoi durable).
- Le banc n'est pas encore dans le labo permanent de la CI (C1) : il demande les droits root, que le runner GitHub accorde ; il y sera ajouté avec C1.
