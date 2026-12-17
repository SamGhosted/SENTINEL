# GHOST : guide de prise en main

*17 décembre 2026. Ce guide s'adresse à une personne qui découvre GHOST, sans connaissances en ligne de commande. Il suit l'ordre réel d'une première utilisation. Pour le détail technique, voir [GUIDE-DEPLOIEMENT.md](GUIDE-DEPLOIEMENT.md).*

## 1. Ce qu'il faut

- Une machine dédiée sous **Ubuntu 24.04 ou plus récent**, ou **Debian 12 ou plus récent**.
- Cette machine doit être branchée sur le réseau à évaluer. Si elle a deux cartes réseau, l'une peut servir à l'administration et l'autre être sur le réseau évalué.
- Un téléphone avec une application de double authentification : Aegis, FreeOTP, Google Authenticator…

## 2. Installer (la seule étape dans un terminal)

Avec le paquet d'une version publiée :

```
sudo apt install ./ghost_X.Y.Z_amd64.deb
sudo /opt/ghost/deploy/install.sh --binaries /opt/ghost/bin --admin VOTRE_NOM --org "VOTRE ORGANISATION" --console-addr 0.0.0.0:8770 --allow 192.168.1.0/24
```

`--allow` donne le réseau d'où les administrateurs ouvriront la console.

À la fin, l'installeur affiche **une seule fois** :
- le mot de passe ;
- le lien de double authentification. Ajoutez-le tout de suite dans l'application du téléphone (« saisie manuelle » avec la clé affichée, ou le lien).

Relancer la même commande plus tard met GHOST à jour sans rien perdre.

## 3. Se connecter

1. Ouvrez `https://ADRESSE-DE-LA-MACHINE:8770` dans un navigateur.
2. Le navigateur prévient que le certificat est inconnu. C'est normal tant que l'autorité de l'instance n'est pas importée. Pour supprimer cet avertissement, importez le fichier `/etc/ghost/INSTANCE/tls/ca.crt` dans le navigateur, comme autorité de confiance.
3. Saisissez le nom, le mot de passe et le code à 6 chiffres du téléphone.

## 4. Premier lancement : Accueil › Assistant

L'Assistant montre les étapes dans l'ordre ; chaque bouton explique ce qu'il fait. Tout ce qui y est fait est **journalisé avant d'être exécuté**.

| Étape | Bouton | Ce que vous saisissez | Où voir le résultat |
|---|---|---|---|
| 1 | Réseaux autorisés | les réseaux qui vous appartiennent (ex. `10.66.0.0/24`) et la case de confirmation | l'étape passe au vert |
| 2 | Évaluer le réseau | un réseau autorisé (ou une seule adresse), les ports `infra`, `web` ou une liste (`22,80,8080`), la case de confirmation | **Résultats › Parc**, **Constats**, **Surface exposée** |
| 3 | Interroger OSV pour des paquets | des paquets, ex. `Debian:openssl` (nécessite Internet) | les CVE servent aux évaluations suivantes |
| 4 | Confier un accès en lecture (coffre) | un compte **en lecture seule** sur vos machines (SSH ou WinRM), sa clé ou son mot de passe, les réseaux où il sert | **Lister les accès du coffre** (les secrets ne sont jamais réaffichés) |
| 5 | Relever les machines | rien | **Résultats › Parc** et **Vulnérabilités** : logiciels installés et faiblesses connues |
| 6 | Créer l'autorité interne, puis Émettre le certificat | votre organisation, vos domaines et réseaux internes | le certificat de la console et des agents |
| 7 | Créer et installer un agent Apicu | nom de l'agent, service à protéger | la console affiche la commande à exécuter **une fois** sur le serveur protégé |

Le suivi de chaque bouton se trouve en bas de l'Assistant, dans **Exécutions récentes** :
- **fait** : réussi ;
- **erreur** : cliquer sur **Sortie** pour lire la raison.

Le rapport PDF se produit dans **Conformité › Rapports**.

## 5. Ce que la console refuse volontairement, et pourquoi

| Bouton | Message | Raison |
|---|---|---|
| Mettre à jour les bases | « aucun éditeur de bases signées n'est configuré » | les bases ne sont installées que si elles sont signées par un éditeur de confiance ; il n'est pas encore en place. « Interroger OSV » fournit les CVE en attendant |
| Écouter le réseau local (passif) | « la console n'a pas le droit de capture réseau » | la console est exposée au réseau : elle ne détient pas ce droit. « Évaluer le réseau » trouve les mêmes machines |
| Évaluer le réseau, sur un réseau non confirmé | « confirmer d'abord les réseaux » | GHOST n'évalue que ce que vous avez déclaré vous appartenir |

## 6. Tests actifs (niveau 3 et plus) : ce qui se fait hors de la console

Les contrôles actifs (applications web, API, preuve d'impact) demandent un **périmètre** (`world.json`) et un **mandat signé**. Ces deux pièces sont préparées **sur le serveur**, pas dans la console, et c'est voulu : si la console pouvait élargir le périmètre, quiconque volerait une session pourrait diriger GHOST vers n'importe quelle cible. Une fois ces pièces en place, tout le reste se fait dans la console : **Évaluer › Mandats**, **Campagnes**, **Approbations**, arrêt d'urgence.

La marche à suivre est dans [GUIDE-DEPLOIEMENT.md](GUIDE-DEPLOIEMENT.md) §3 et §4.

## 7. Laboratoire de test conseillé

Les cibles volontairement vulnérables restent **sur un réseau isolé** (VMnet dédié ou host-only, jamais en mode pont) :

| Cible | Ce qu'elle permet de vérifier |
|---|---|
| Metasploitable 2 | découverte réseau, services anciens, CVE |
| DVWA, OWASP Juice Shop, VAmPI (Docker) | applications web et API |
| Metasploitable 3 Windows | collecte WinRM, agent Windows |
| GOAD | Active Directory |

## 8. Vérifier que tout fonctionne : l'audit utilisateur automatique

Chaque modification de GHOST est vérifiée par un **audit utilisateur** automatique (GitHub, workflow « GHOST audit utilisateur ») :
1. une vraie installation sur Ubuntu 24.04, avec les restrictions par défaut ;
2. une connexion à la console comme une personne (mot de passe et code TOTP) ;
3. chaque bouton de l'Assistant, sur des applications de test (Juice Shop, DVWA) et un compte SSH en lecture seule.

Le résultat liste chaque bouton : **OK**, **FAIL** (avec le message de la console), ou **WAIT** (le bouton attend une décision et le dit clairement).

Pour le relancer à la main : sur GitHub, ouvrez l'onglet **Actions**, choisissez **GHOST audit utilisateur**, puis **Run workflow**.

## 9. En cas de problème

| Ce que vous voyez | Ce qu'il faut faire |
|---|---|
| L'installeur dit « too old » | passer à Ubuntu 24.04 ou plus récent, Debian 12 ou plus récent |
| La console ne s'ouvre pas | vérifier que votre PC est dans un réseau donné à `--allow` ; relancer l'installeur avec le bon réseau |
| Avertissement de certificat | importer `ca.crt` (§3). Après un changement d'adresse de la machine, relancer l'installeur : le certificat est réémis |
| « Évaluer le réseau » trouve 0 machine | la machine GHOST doit avoir une adresse dans le réseau évalué (`ip -4 addr`) |
| Une Exécution en **erreur** | lire **Sortie** ; si le message n'est pas clair, c'est un défaut de GHOST : le signaler avec la sortie |
| Mot de passe ou code TOTP perdu | un autre administrateur recrée l'accès ; sinon, la procédure de secours est décrite dans [GUIDE-DEPLOIEMENT.md](GUIDE-DEPLOIEMENT.md) |
