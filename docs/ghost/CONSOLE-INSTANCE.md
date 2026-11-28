# Sécurité de GHOST lui-même : console d'instance (E7)

## Console interne d'administration de l'instance

C'est une console séparée de la console principale, servie par `ghost-console serve -instance-addr 127.0.0.1:8771`. Elle a :
- **son port**, en HTTPS, avec le même certificat ;
- **ses comptes**, au rôle « administrateur d'instance ». Ils sont rangés à part (`instance/users.json`) et se créent avec `ghost-console instance-user-add -name ops`. Un administrateur de la console principale ne peut pas s'y connecter, et un compte d'instance n'a aucun droit dans la console principale ;
- **une double authentification obligatoire** : mot de passe et code TOTP, avec verrouillage après des échecs ;
- **une liste d'adresses autorisées** (`-instance-allow`, par défaut la machine elle-même). Toute autre adresse est refusée, journalisée et lève une alerte.

Elle montre, actualisés toutes les trois secondes :
- les **connexions en cours** aux deux consoles, et les **tentatives de connexion** (réussies ou refusées, avec l'adresse) ;
- les **sessions** et les **comptes** ;
- l'**intégrité des programmes** : empreintes comparées au manifeste signé de la version (`-manifest`, `-manifest-key`) ;
- la **vérification continue des registres d'audit** : celui de la console, et celui de `ghostd` avec `-ghostd-ledger` et `-ghostd-key`. La chaîne et les signatures sont revérifiées toutes les 5 minutes, ou à la demande ;
- les **ressources** : mémoire, tâches, fichiers ouverts, disque de l'espace de travail ;
- les **alertes** de GHOST sur lui-même et les **requêtes bloquées par Apicu**, par couche.

Chaque connexion et chaque action y est journalisée avant d'avoir lieu (`instance.login`, `instance.check`, `instance.refused`).

## Manifeste signé de la version

```
ghost-console manifest -sign-key release.key -version 1.4.0 -out manifest.json /usr/local/bin/ghostd /usr/local/bin/ghost-console
```

Le manifeste liste chaque programme avec son empreinte SHA-256 et sa taille, signés en Ed25519 (bibliothèque standard). La clé de signature de version reste hors de la machine et hors de Git. Un programme modifié ou remplacé est signalé dans la console d'instance et par `ghostd selfcheck -manifest … -manifest-key …`. Cet empreintage complète celui d'E20, développé sur une autre branche.

## Apicu devant la console, par défaut

`ghost-console serve` place maintenant Apicu devant la console :
- les huit couches, avec la politique de protection intégrée (CRS au niveau 1, limites de débit, bannissement après escalade, prévention des fuites dans les réponses) ;
- la console écoute sur un port privé de la boucle locale, et n'accepte que les requêtes portant le jeton aléatoire que la façade Apicu ajoute à chaque démarrage. Un compte local qui joindrait ce port directement ne contourne donc pas Apicu et ne choisit pas l'adresse journalisée (point trouvé par la revue de sécurité de la branche) ;
- le dépôt de relevés (`/api/upload`) contient du texte de configuration que le CRS prend pour des attaques. Son corps n'est donc pas inspecté par le WAF, ce qui est une exclusion documentée ; il reste protégé par la session, le jeton CSRF et le rôle analyste, et toutes les autres couches s'appliquent.

`-apicu=false` sert la console directement, sans Apicu.

## Surveillance de GHOST par lui-même

Alertes levées, journalisées (`console.self.alert`) et affichées :
- au moins 5 échecs de connexion depuis une même adresse en 10 minutes ;
- la connexion d'un compte depuis une adresse jamais vue pour lui ;
- une connexion hors des heures habituelles (`-work-hours 8-19`, jours ouvrés) ;
- un accès refusé à la console d'instance ;
- un programme différent du manifeste ;
- un registre qui ne se vérifie plus.

## `ghostd selfcheck`

Aux contrôles existants (répertoire de données, isolation, clé, `world.json`, horloge) s'ajoutent :
- `-unit FICHIER` : durcissement de l'unité systemd (`ProtectSystem=strict`, `PrivateTmp`, `UMask=0077`… et jamais `root`) ;
- `-cert FICHIER` : certificat de la console, bloquant s'il est expiré, signalé à moins de 30 jours ;
- `-manifest` et `-manifest-key` : les programmes installés comparés au manifeste. Bloquant si l'un d'eux diffère.

## Revue de sécurité

La branche a été revue avec le skill `security-audit` en mode « guidance ». Les frontières examinées sont :
- l'accès à la console d'instance : liste d'adresses, rôle, TOTP, CSRF, cookie séparé ;
- la confiance dans `X-Forwarded-For`, accordée seulement depuis la boucle locale ET avec le jeton de la façade ;
- l'exclusion du WAF ;
- le manifeste signé.

Un constat a été trouvé puis corrigé (jeton de façade, test `TestFrontToken`). L'analyse complète de tout le code de GHOST, en mode « audit complet », reste à faire dans une session dédiée : elle demande un bac à sable d'exécution et un budget à part.

## Ce qui reste

- Le critère « la console interne montre en temps réel les connexions à GHOST » est vérifié en test (`TestInstanceConsole`) et en local. Il reste à le vérifier sur le labo.
- Les canaux de notification (E9, branche séparée) recevront les alertes une fois fusionnés.
