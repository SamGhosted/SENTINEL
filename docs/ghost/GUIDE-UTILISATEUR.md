# GHOST : guide de prise en main

*18 décembre 2026. Ce guide s'adresse à une personne qui découvre GHOST, sans connaissances en ligne de commande. Il suit l'ordre réel d'une première utilisation. Pour le détail technique, voir [GUIDE-DEPLOIEMENT.md](GUIDE-DEPLOIEMENT.md).*

> **Pour la maison** (particuliers, familles) : l'installation est plus simple, en une commande ou un script Windows. Voir [MAISON.md](MAISON.md) ou, dans la console, Aide › Mode Maison.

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

`--allow` donne les réseaux qui peuvent joindre la console : celui des administrateurs, **et celui des machines où vous installerez un agent Apicu** (ex. `--allow 192.168.1.0/24,10.66.0.0/24`).

À la fin, l'installeur affiche un **lien de premier accès** (une seule utilisation, valable 72 heures). Ensuite, tout se fait dans le navigateur :

1. ouvrez le lien (après avoir fait reconnaître l'autorité de la console, §3) ;
2. choisissez votre mot de passe (12 caractères au moins) ;
3. scannez le **QR code** affiché avec Google Authenticator, Microsoft Authenticator, Aegis ou FreeOTP ;
4. saisissez le code à 6 chiffres de l'application : le compte est activé, vous vous connectez.

Lien perdu ou expiré : l'installeur affiche aussi la commande qui en donne un nouveau (`ghost-console invite`).

Relancer la même commande plus tard met GHOST à jour sans rien perdre.

## 3. Faire reconnaître la console par les navigateurs (équipe informatique)

La console a son propre certificat, signé par l'autorité de l'instance. Les navigateurs doivent reconnaître cette autorité **avant** la première connexion : n'habituez pas les utilisateurs à « accepter le risque » d'un avertissement de certificat, car c'est exactement le réflexe qu'exploite une fausse page de connexion.

**a. Récupérer l'autorité et son empreinte** (sur le serveur GHOST) :

```
sudo cat /etc/ghost/INSTANCE/tls/ca.crt > ghost-ca.crt
openssl x509 -in ghost-ca.crt -noout -subject -fingerprint -sha256
```

Notez l'empreinte : elle sert au contrôle (c).

**b. La distribuer, par l'équipe informatique**, comme autorité de confiance, aux seuls postes des personnes qui utilisent la console :

| Parc | Méthode administrée |
|---|---|
| Windows dans un domaine | stratégie de groupe : *Configuration ordinateur › Stratégies › Paramètres Windows › Paramètres de sécurité › Stratégies de clé publique › Autorités de certification racines de confiance* → importer `ghost-ca.crt` |
| Windows et macOS gérés par Intune ou un autre MDM | profil « certificat approuvé » (racine) contenant `ghost-ca.crt` |
| macOS sans MDM | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ghost-ca.crt` |
| Linux (Debian, Ubuntu) | copier dans `/usr/local/share/ca-certificates/ghost-ca.crt` puis `sudo update-ca-certificates` |
| Firefox (tous systèmes) | stratégie d'entreprise `Certificates › Install` (`policies.json`), ou `security.enterprise_roots.enabled = true` pour reprendre le magasin du système |

L'autorité est **limitée par construction** aux domaines et réseaux déclarés (contrainte de noms) : elle ne peut pas servir à se faire passer pour un autre site.

**c. Contrôler la configuration**, depuis un poste équipé, sans contourner la vérification :

```
curl -sS -o /dev/null -w "%{http_code}\n" https://ADRESSE-DE-LA-MACHINE:8770/
```

Le résultat attendu est `200`. Une erreur de certificat signifie que le poste ne reconnaît pas encore l'autorité. Dans le navigateur, le cadenas doit s'afficher sans avertissement ; le détail du certificat doit montrer l'autorité de l'instance, avec l'empreinte notée en (a).

Si un utilisateur voit un avertissement de certificat, il **ne se connecte pas** et prévient l'équipe informatique.

**d. Se connecter.** Ouvrez `https://ADRESSE-DE-LA-MACHINE:8770`, puis saisissez le nom, le mot de passe et le code à 6 chiffres du téléphone.

## 4. Premier lancement : Accueil › Assistant

L'Assistant montre les étapes dans l'ordre ; chaque bouton explique ce qu'il fait. Tout ce qui y est fait est **journalisé avant d'être exécuté**.

| Étape | Bouton | Ce que vous saisissez | Où voir le résultat |
|---|---|---|---|
| 1 | Réseaux autorisés | les réseaux qui vous appartiennent (ex. `10.66.0.0/24`) et la case de confirmation | l'étape passe au vert |
| 2 | Évaluer le réseau | un réseau autorisé (ou une seule adresse), les ports `infra`, `web` ou une liste (`22,80,8080`), la case de confirmation | **Résultats › Parc**, **Constats**, **Surface exposée** |
| 3 | Interroger OSV pour des paquets | des paquets, ex. `Debian:openssh,Debian:apache2` (nécessite Internet) | relancez « Évaluer le réseau » : les versions trouvées sont comparées aux CVE |
| 4 | Confier un accès en lecture (coffre) | un compte **en lecture seule** sur vos machines (SSH ou WinRM), sa clé ou son mot de passe, le réseau où il sert (ex. `10.66.0.40/32`) | **Lister les accès du coffre** (les secrets ne sont jamais réaffichés) |
| 5 | Relever les machines | rien | la sortie dit, machine par machine, « relevé réussi » ou la raison de l'échec ; puis **Résultats › Parc** et **Vulnérabilités** |
| 6 | Télécharger la base d'une distribution | le nom donné par le relevé, ex. `Ubuntu:24.04:LTS` (nécessite Internet) | les machines déjà relevées sont réévaluées : **Vulnérabilités** se remplit |
| 7 | Créer l'autorité interne, puis Émettre le certificat | votre organisation, vos domaines et réseaux internes | le certificat de la console et des agents |
| 8 | Créer et installer un agent Apicu | nom de l'agent, service à protéger (ex. `http://127.0.0.1:8080`), adresse de la console (ex. `https://10.66.0.10:8770`) | bouton **Copier la commande**, à exécuter **sur la machine protégée** ; l'agent apparaît ensuite dans **Surveiller › Supervision** |

Les **utilisateurs** se gèrent dans **Administration › Utilisateurs** : création (un **lien de premier accès** à envoyer à la personne, qui choisit son mot de passe et scanne son QR code elle-même), réinitialisation d'un accès perdu, désactivation.

Le **code source** d'une application s'analyse dans **Résultats › Code source** : déposez une archive `.zip` ou `.tar.gz`. Le code est lu, jamais exécuté.

Le suivi de chaque bouton se trouve en bas de l'Assistant, dans **Exécutions récentes** :
- **fait** : réussi ;
- **erreur** : cliquer sur **Sortie** pour lire la raison.

Le rapport PDF se produit dans **Conformité › Rapports**.

## 5. Ce que la console refuse volontairement, et pourquoi

| Bouton | Message | Raison |
|---|---|---|
| Mettre à jour les bases | une base en « échec » dans Administration › Bases | sans éditeur signé, GHOST télécharge depuis les sources officielles (cisa.gov, EPSS, OSV) : le serveur doit joindre ces sites en HTTPS. L'ancienne version reste en service ; le détail de l'erreur est dans la colonne « Détail » |
| Écouter le réseau local (passif) | « la console n'a pas le droit de capture réseau » | la console est exposée au réseau : elle ne détient pas ce droit. « Évaluer le réseau » trouve les mêmes machines |
| Évaluer le réseau, sur un réseau non confirmé | « confirmer d'abord les réseaux » | GHOST n'évalue que ce que vous avez déclaré vous appartenir |

## 6. Contrôles web (niveau 3)

Les contrôles du contenu des sites (en-têtes de sécurité, fichiers exposés comme `/.git/config` ou `/.env`, pages d'administration) demandent un **périmètre** et un **mandat signé**. Le périmètre se déclare **sur le serveur**, pas dans la console, et c'est voulu : si la console pouvait l'élargir, quiconque volerait une session pourrait diriger GHOST vers n'importe quelle cible.

**Une seule commande, sur le serveur GHOST :**

```
sudo ghost-perimetre
```

Elle pose les questions une par une : nom du mandat (ex. `m-labo`), organisation, machines autorisées (ex. `10.66.0.30,10.66.0.40`), utilisateurs qui lancent les contrôles, utilisateurs qui approuvent. Elle déclare le périmètre, signe et publie le mandat, puis redémarre GHOST. Créez d'abord les utilisateurs approbateurs dans la console (§4).

**Plus simple encore : un formulaire rempli une seule fois par le client.** Un seul mandat couvre les niveaux 3, 4 et 5. Téléchargez le formulaire dans **Évaluer › Mandats** (ou `ghost-perimetre --modele > mandat.txt`), faites-le remplir et autoriser par le client, puis sur le serveur :

```
sudo ghost-perimetre --depuis mandat-rempli.txt
```

Vous pouvez aussi tout faire depuis la console (**Évaluer › Mandats › Charger un formulaire signé**) : l'administrateur signe le formulaire sur son poste avec **ghost-cle**, après avoir fait enregistrer sa clé une seule fois sur le serveur (`sudo ghost-perimetre --cle-admin`). Les approbateurs créent leur clé personnelle et signent les approbations de niveau 4 et 5 avec ce même outil. Le détail est dans l'Aide de la console, thème « Mandats, niveaux et approbations ».

**Ensuite, tout se fait dans la console (Accueil › Assistant) :**

1. **Préparer les contrôles web (niveau 3)** : mandat, machine, ports web (ex. `3000,8080`). Rien n'est lancé.
2. **Voir les demandes en attente** : ce qui sera fait exactement.
3. **Approuver les demandes en attente** : chaque approbateur se connecte avec **son propre compte**.
4. **Lancer les contrôles approuvés** : les constats arrivent dans **Résultats › Constats**.

L'arrêt d'urgence (bouton rouge en haut) coupe tout à tout moment.

**Niveaux 4 et 5.** Le mandat peut les autoriser (niveau maximum 4 ou 5 dans le formulaire). Chaque action reste soumise à des approbations **signées par la clé personnelle de chaque approbateur**, qu'aucun logiciel ne détient à sa place (pas même la console) ; le niveau 5 n'est permis que sur les machines de préproduction déclarées.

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
| Avertissement de certificat | ne pas se connecter ; l'équipe informatique distribue l'autorité et refait le contrôle (§3). Après un changement d'adresse de la machine, relancer l'installeur : le certificat est réémis |
| « Évaluer le réseau » trouve 0 machine | la machine GHOST doit avoir une adresse dans le réseau évalué (`ip -4 addr`) |
| Une Exécution en **erreur** | lire **Sortie** ; si le message n'est pas clair, c'est un défaut de GHOST : le signaler avec la sortie |
| Déconnecté après un redémarrage de la machine | normal : les sessions sont gardées en mémoire et ne survivent pas au redémarrage ; se reconnecter (mot de passe + code TOTP) |
| « Trop de requêtes » ou console bloquée | une session valide lève le blocage ; sinon attendre 15 min ou `sudo systemctl restart ghost-console@main`. Les refus sont visibles avec `journalctl -u ghost-console@main` |
| Passer à une nouvelle version de GHOST | **Administration › Mise à jour de GHOST** : « Rechercher une nouvelle version », puis « Installer ». Seule une version signée est installée ; données et réglages conservés ([VERSIONS.md](VERSIONS.md)) |
| Mot de passe ou code TOTP perdu | un autre administrateur : **Administration › Utilisateurs › Réinitialiser** ; sinon, la procédure de secours est décrite dans [GUIDE-DEPLOIEMENT.md](GUIDE-DEPLOIEMENT.md) |
| « Relever les machines » : « aucune machine à relever » | la machine doit d'abord apparaître dans **Parc** (« Évaluer le réseau »), et le réseau de l'accès du coffre doit la contenir |
| « Relever les machines » : « serveur SSH trop ancien » | la machine ne propose que des algorithmes abandonnés (ex. Metasploitable 2) : GHOST refuse de s'y connecter, volontairement |
| Agent Apicu : « GHOST injoignable depuis cette machine » | relancer l'installeur avec le réseau de la machine protégée dans `--allow` |
| Surveiller : « module not enabled » | relancer l'installeur (mise à jour) : le module de défense est activé |
