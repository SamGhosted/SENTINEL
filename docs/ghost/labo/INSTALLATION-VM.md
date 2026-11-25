# Installation de GHOST sur une VM du laboratoire : journal pas à pas

Ce guide décrit les étapes réellement suivies le 24 novembre 2026 pour installer GHOST sur la VM `ghost` du laboratoire. Les contournements encore nécessaires sont signalés ; les problèmes rencontrés sont suivis dans [CORRECTIONS-A-FAIRE.md](CORRECTIONS-A-FAIRE.md).

**Machine** : VMware Workstation, Ubuntu 20.04.4 LTS, 2 processeurs, 3,8 Go de mémoire, 98 Go de disque, adresse `192.168.48.129` (interface `ens33`), compte `ubuntu`.

Ubuntu 20.04 ne reçoit plus de mises à jour standard depuis avril 2025. Elle suffit pour le laboratoire, mais une installation réelle doit utiliser Ubuntu 24.04.

## Étape 1 : préparer le système et installer Go

```bash
ip -4 addr                                    # noter l'adresse de la VM
lsb_release -d; nproc; free -h; df -h /
sudo apt update && sudo apt install -y git curl ca-certificates openssh-server
cd /tmp && curl -fLO https://go.dev/dl/go1.27.4.linux-amd64.tar.gz
sha256sum go1.27.4.linux-amd64.tar.gz
# attendu (publié sur go.dev) : 7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf go1.27.4.linux-amd64.tar.gz
echo 'export PATH=$PATH:/usr/local/go/bin' >> ~/.profile && . ~/.profile
go version                                    # go version go1.27.4 linux/amd64
```

Si l'empreinte ne correspond pas exactement, **ne pas installer** l'archive.

## Étape 2 : récupérer le code et construire GHOST

Si le dépôt n'est pas encore sur la machine :

```bash
cd ~ && git clone https://github.com/SamGhosted/SENTINEL.git
```

S'il y est déjà mais n'est pas à jour, on ne le clone pas une seconde fois :

```bash
cd ~/SENTINEL && git status --short   # doit être vide, sinon sauvegarder les modifications d'abord
git fetch origin claude/ghost-confiance
git checkout -B claude/ghost-confiance FETCH_HEAD
git log --oneline -1                  # 1760240 lors de l'essai
```

Si GitHub demande des identifiants, il faut saisir le nom d'utilisateur, puis un jeton d'accès à la place du mot de passe. Ce jeton se tape uniquement dans la VM et ne se communique jamais.

Construction et installation :

```bash
sudo env PATH="$PATH" sh scripts/install-ghost-labo.sh
ls /usr/local/bin/ghost*
```

Le script construit 13 programmes, sans téléchargement puisque le code tiers est intégré : ghostd, ghost-verify, ghost-console, ghost-apicu, ghost-apicu-hub, ghost-pkgvuln, ghost-toolimport, ghost-pme, ghost-nis2, ghost-roe, ghost-gouvernance, ghost-enforce et ghost-trust.

Il prépare aussi les dossiers `/var/lib/ghost`, `/var/lib/ghost/console`, `/var/lib/ghost/pkgdb` et `/usr/local/share/ghost/collectors`.

**Contournement C1** (avant les corrections) : le script créait `/var/lib/ghost` avec le propriétaire `root`. Depuis les corrections, il crée le compte `ghost` et lui donne le dossier ; voir « Mise à jour après les corrections ».

```bash
sudo chown -R ubuntu:ubuntu /var/lib/ghost
ghostd selfcheck -data /var/lib/ghost
```

Résultat attendu : `ok` pour le dossier de données, l'isolation des moteurs, `world.json` et l'horloge. L'avertissement « signing key absent » est normal, car la clé est créée au premier démarrage et sera à sauvegarder à part.

## Étape 3 : certificat de la console (autorité interne)

Le certificat automatique de la console ne couvre pas l'adresse IP de la VM (voir C3). On crée donc une autorité interne, limitée par contrainte de noms au domaine `ghost.labo` et au réseau du laboratoire, puis un certificat pour la console.

```bash
ghost-trust ca init  -dir /var/lib/ghost/ca -org "Labo GHOST" -domains ghost.labo -ranges 192.168.48.0/24
ghost-trust ca issue -dir /var/lib/ghost/ca -names ghost.labo,192.168.48.129 -days 90 -out /var/lib/ghost/console-tls
```

`/var/lib/ghost/ca/ca.key` est secrète : elle ne quitte pas la VM et doit être sauvegardée hors ligne.

Sur le PC Windows, il faut d'abord récupérer `ca.crt`, par exemple avec `scp ubuntu@192.168.48.129:/var/lib/ghost/ca/ca.crt .`. Ensuite, un double-clic sur le fichier, puis « Installer le certificat » dans « Autorités de certification racines de confiance ». En raison des contraintes de noms, cette autorité ne peut rien certifier en dehors du laboratoire.

## Étape 4 : compte administrateur et double authentification

```bash
ghost-console init -workspace /var/lib/ghost/console -org "Labo GHOST" -admin <nom>
```

La commande affiche **une seule fois** le mot de passe et un lien `otpauth://totp/GHOST:<nom>?…&secret=XXXX…`. Le mot de passe se range dans un gestionnaire de mots de passe.

**Contournement C2** : un QR code affiché dans le terminal (`qrencode -t ansiutf8`) n'a pu être lu par aucune application. La méthode qui a fonctionné est la saisie manuelle :

- dans Google Authenticator : **+**, puis **Saisir une clé de configuration** ;
- dans Microsoft Authenticator : **+**, puis **Autre compte**, puis **Entrer le code manuellement** ;
- nom du compte `GHOST <nom>` ;
- clé : la valeur qui suit `secret=` (jusqu'au prochain `&`) ;
- type : **Basée sur l'heure**.

Une autre possibilité est d'écrire le QR code dans un fichier image : `qrencode -s 8 -o ~/ghost-totp.png '<lien entre apostrophes>'`. Il faut supprimer l'image après l'avoir scannée.

L'heure du téléphone (en mode automatique) et celle de la VM (`timedatectl` doit afficher `System clock synchronized: yes`) doivent être justes, sinon les codes sont refusés.

## Étape 5 : démarrer GHOST et la console

Terminal n°1, à laisser ouvert :

```bash
ghostd serve -data /var/lib/ghost
```

Terminal n°2, à laisser ouvert :

```bash
ghost-console serve -workspace /var/lib/ghost/console -org "Labo GHOST" \
  -addr 192.168.48.129:8770 -agents-addr 192.168.48.129:8771 \
  -cert /var/lib/ghost/console-tls.crt -key /var/lib/ghost/console-tls.key \
  -ghostd-sock /var/lib/ghost/ghostd.sock
```

Depuis le PC, ouvrir `https://192.168.48.129:8770`, puis se connecter avec le nom, le mot de passe et le code à 6 chiffres. **Résultat le 24/11/2026 : accès à la console réussi.**

Le démarrage automatique au lancement de la VM (unités systemd) fait partie de la correction C1.

## Étape 6 : base de vulnérabilités et premier audit de la VM `ghost`

```bash
ghost-pkgvuln update -ecosystem "Ubuntu:20.04:LTS" -out /var/lib/ghost/console/pkgdb
sudo sh /usr/local/share/ghost/collectors/collect-linux.sh > ~/ghost-vm.json
```

Le relevé s'importe ensuite dans la console : vue **Audit**, puis « Relevé d'un collecteur ». La base d'Ubuntu 20.04 compte 679 024 avis sur 2 426 paquets. Résultat obtenu : configuration à 72/100 et 10 constats, 1 455 paquets analysés.

Ce premier essai a fait apparaître le défaut C4 (console vide inutilisable), corrigé en avance car il bloquait la suite, ainsi que les défauts C5 à C7.

## Étape 7 : réseau isolé du laboratoire

1. Dans VMware, ouvrir **Virtual Network Editor**, puis créer **VMnet2** en mode host-only, sous-réseau `10.66.0.0/24`, sans DHCP, avec l'adaptateur hôte connecté.
2. Ajouter une **deuxième** carte réseau à la VM `ghost`, sur VMnet2, et garder la première en NAT. **Attention :** si la deuxième carte n'existe pas encore, la configuration ci-dessous s'applique à la carte principale et coupe la VM du réseau NAT.
3. Dans la VM `ghost` (le nom de carte est donné par `ip -br link`, ici `ens37`) :

```bash
sudo tee /etc/netplan/60-labo.yaml >/dev/null <<'EOF2'
network:
  version: 2
  ethernets:
    ens37:
      addresses: [10.66.0.10/24]
EOF2
sudo chmod 600 /etc/netplan/60-labo.yaml && sudo netplan apply
```

## Étape 8 : Metasploitable 2 (`msf2`, 10.66.0.30)

1. Ouvrir `Metasploitable.vmx` dans VMware et choisir la carte réseau **VMnet2 avant le premier démarrage**. Les identifiants sont `msfadmin` / `msfadmin`, et le clavier est en QWERTY.
2. Adresse temporaire, saisie dans la fenêtre VMware : `sudo ifconfig eth0 10.66.0.30 netmask 255.255.255.0 up`.
3. Connexion SSH depuis `ghost`. Le SSH d'Ubuntu 20.04 ne connaît pas l'option `PubkeyAcceptedAlgorithms`, il ne faut donc pas l'ajouter :
   `ssh -o HostKeyAlgorithms=+ssh-rsa -o KexAlgorithms=+diffie-hellman-group1-sha1 msfadmin@10.66.0.30`.
4. Rendre l'adresse permanente dans `/etc/network/interfaces`, puis prendre un instantané « propre ».

Évaluation réseau, avec un dossier de données séparé en mode `700` pour ne pas entrer en conflit avec `ghostd serve` :

```bash
install -d -m 700 /var/lib/ghost/assess
ghostd assess -i-own-this-network -operator "Samuel" -range 10.66.0.30/32 -data /var/lib/ghost/assess \
  -ports 21,22,23,25,53,80,111,139,445,512,513,514,1099,1524,2049,2121,3306,3632,5432,5900,6000,6667,8009,8180 \
  -format markdown -out ~/r2-msf2.md
```

Résultats : 9 constats avec les ports par défaut, 13 avec la liste ci-dessus. De nombreux services ne sont pas signalés (C10 à C14), et aucune base CVE n'est disponible pour les services réseau (C8, C9).

## Étape 9 : `lnx`, serveur Linux mal configuré (10.66.0.40)

VM Ubuntu 20.04 avec bureau, renommée `lnx` (`sudo hostnamectl set-hostname lnx`, voir C15). Les faiblesses ont été placées tant que la VM avait Internet ; on n'applique pas les mises à jour. Les commandes figurent dans les échanges du laboratoire et dans [LABO-TESTS.md](LABO-TESTS.md) §2. Pour Telnet, `inetutils-telnetd` ne suffit pas : il faut aussi `sudo update-inetd --enable telnet` et redémarrer `openbsd-inetd`, sinon rien n'écoute sur le port 23.

Collecte depuis `ghost` :

```bash
scp /usr/local/share/ghost/collectors/collect-linux.sh roott@10.66.0.40:
ssh roott@10.66.0.40 'sudo -S sh collect-linux.sh > lnx.json'
scp roott@10.66.0.40:lnx.json ~/lnx.json
```

### Résultats (25/11/2026)

| Mesure | Résultat |
|---|---|
| Faiblesses placées et trouvées | **14 sur 14**, aucun faux positif |
| Faiblesses réelles trouvées en plus | 4 : algorithmes SSH faibles, `MaxAuthTries`, `/tmp` sans `noexec`, journaux non centralisés |
| Score avant correction | 16/100 (18 constats) |
| Après une première correction | 54/100 (10 constats) |
| Après une correction complète | **77/100** (8 constats) |

**Cas d'école relevé par GHOST.** `sudo userdel toor` échoue sur un compte d'UID 0 (« currently used by process 1 »), et l'échec est passé inaperçu. GHOST a continué à signaler le compte administrateur caché. Le compte a été supprimé en retirant sa ligne de `/etc/passwd` et de `/etc/shadow`. De même, retirer `PermitRootLogin yes` ramène la valeur par défaut d'Ubuntu, `prohibit-password` : il faut écrire `PermitRootLogin no`.

Restent volontairement en place : les mises à jour en attente (la VM n'a pas d'accès Internet), l'absence d'`auditd` et l'expiration des mots de passe.

## Étape 10 : `web`, Nginx avec Juice Shop et DVWA (10.66.0.20)

VM Ubuntu, nommée `web` (`hostnamectl`). À installer tant que la VM a Internet : `docker.io nginx openssl curl openssh-server` (l'oubli d'`openssh-server` a obligé à transférer les fichiers par HTTP). Juice Shop (`127.0.0.1:3000`) et DVWA (`127.0.0.1:8081`) tournent en conteneurs. Nginx les publie avec les faiblesses prévues : HTTP sans redirection, TLS 1.0 et 1.1, certificat auto-signé de 10 jours, aucun en-tête de sécurité, `server_tokens on`, `/.git/` et `/admin/` accessibles. Pour accepter TLS 1.0 avec l'OpenSSL récent, il faut `ssl_ciphers "DEFAULT:@SECLEVEL=0"`.

### Évaluation (Red)

| Faiblesse placée | `ghost-trust scan` | `ghostd assess` |
|---|---|---|
| Certificat auto-signé, chaîne non reconnue | trouvé | — |
| Expiration dans 9 jours | **non** (C18) | trouvé |
| TLS 1.0 accepté (confirmé avec `openssl s_client -tls1`) | **non** (C17) | **non** |
| HTTP en clair (80, 8080), versions annoncées | — | trouvé |
| En-têtes absents, `/.git/`, `/admin/` | — | **non** : moteur `webcheck` hors de portée de `assess` (C19) |

`ghostd assess` a d'abord refusé deux fois de démarrer à cause de la sonde d'isolation, puis il est passé sans rien changer (C16).

### Défense (Blue) : Apicu devant Juice Shop

Préparation de la VM `ghost` :

- une autorité interne couvrant les deux réseaux (`ghost-trust ca init -dir /var/lib/ghost/ca-labo … -ranges 192.168.48.0/24,10.66.0.0/24`) ;
- un certificat de console pour `ghost.labo,192.168.48.129,10.66.0.10` ;
- la console relancée avec `-agents-addr 10.66.0.10:8771`.

L'agent `web-lab2` est créé dans la console. Sur `web` : `ghost-apicu` avec `agent.json`, `upstream http://127.0.0.1:80`, `listen_http 0.0.0.0:8000`. Le jeton doit être enregistré sans aucun caractère invisible :

```bash
sudo sh -c 'umask 077; tr -d "\r\n\t " > /etc/ghost-apicu/agent.token'
```

Pièges rencontrés (C20, C21) :

- agent déclaré en HTTPS mais servi en HTTP, d'où des 426 pour tout le monde ; on passe la couche 3 en APPRENDRE ;
- le piège `/.git/config` et un outil d'analyse connu (`sqlmap`) **bannissent** la source pendant une heure, ce qui masque la suite d'un test. On les place donc en dernier et on redémarre l'agent entre deux essais ;
- `curl` simplifie `/../` : il faut `--path-as-is` pour tester la remontée de répertoire.

Résultats (25/11/2026), en accès direct puis à travers Apicu :

| Requête | Direct | Apicu |
|---|---|---|
| visite normale | 200 | **200** |
| injection SQL (`' OR 1=1--`) | 500 (site vulnérable) | **403** (WAF) |
| XSS (`<script>`) | 200 | **403** (WAF) |
| injection de commande (`;cat /etc/passwd`) | 200 | **403** (WAF) |
| remontée de répertoire (3 variantes, `--path-as-is`) | 400 / 400 / 200 | **403 / 403 / 403** |
| piège `/.git/config` | 200 | **403**, puis source bannie |
| outil d'analyse `sqlmap` | 200 | **403**, puis source bannie |

Aucun faux positif sur la visite normale. Chaque blocage apparaît dans la vue SOC avec sa couche et sa règle.

## Mise à jour après les corrections du 25/11/2026

Les corrections C1 à C24 changent la façon dont GHOST tourne. Il fonctionne désormais sous un **compte système `ghost`**, sous forme de **services systemd** : plus de `chown`, plus de terminaux à laisser ouverts. La procédure ci-dessous s'applique à la VM `ghost` déjà installée.

```bash
# 1. Arrêter les programmes lancés à la main (console, ghostd)
pkill -INT ghost-console; pkill -INT -f "ghostd serve"; sleep 3; pgrep -a ghost

# 2. Récupérer la branche corrigée et réinstaller
cd ~/SENTINEL && git fetch origin claude/sweet-dijkstra-cv3pau
git checkout -B claude/sweet-dijkstra-cv3pau FETCH_HEAD && git log --oneline -1
sudo env PATH="$PATH" sh scripts/install-ghost-labo.sh
#    → crée le compte « ghost », lui rend /var/lib/ghost, démarre ghostd-labo,
#      lance selfcheck, et redémarre la console si elle est déjà initialisée

#    world.json n'est jamais écrasé par le script : remplacer l'ancien (sans preuves ni campagne, C22)
sudo install -m 600 -o ghost -g ghost docs/ghost/labo/world.labo.json /var/lib/ghost/world.json
sudo systemctl restart ghostd-labo

# 3. Régler la console (adresses, certificat de l'autorité du laboratoire)
sudo nano /etc/ghost/console.env
#    GHOST_ORG=Labo GHOST
#    GHOST_CONSOLE_ADDR=192.168.48.129:8770
#    GHOST_AGENTS_ADDR=10.66.0.10:8771
#    GHOST_CONSOLE_CERT=/var/lib/ghost/console-tls.crt
#    GHOST_CONSOLE_KEY=/var/lib/ghost/console-tls.key
sudo systemctl restart ghost-console
systemctl status ghostd-labo ghost-console --no-pager
journalctl -u ghost-console -n 20 --no-pager      # journal de la console

# 4. Bases de vulnérabilités, avec désormais KEV et EPSS (VM ghost avec Internet)
sudo -u ghost ghost-pkgvuln update -ecosystem "Ubuntu:20.04:LTS" -out /var/lib/ghost/console/pkgdb
```

Comme `/var/lib/ghost` appartient maintenant au compte `ghost`, les commandes qui y écrivent se lancent avec `sudo -u ghost`. Par exemple, `sudo -u ghost ghost-console user-add …` ou `sudo -u ghost ghostd … -data /var/lib/ghost`.

**Collecteurs.** Ils ont été mis à jour (identité de la machine, C15) : il faut recopier `/usr/local/share/ghost/collectors/collect-linux.sh` sur `lnx` avant de relancer une collecte.

**Agent Apicu sur `web`.** Il faut lui recopier le nouveau `ghost-apicu` (même méthode qu'à l'étape 10). Les bannissements se lèvent désormais depuis la console : vue Apicu, « Adresses bannies », puis « Lever le bannissement ».

## Contrôles web sous mandat (niveau 3)

`ghostd assess` s'arrête au niveau 2 : découverte, services, versions. Les contrôles du contenu web (en-têtes de sécurité, fichiers exposés comme `/.git/config`, pages d'administration) relèvent du niveau 3. Ils demandent un **mandat signé**, une **campagne annoncée** et **deux approbations** (prestataire et client). `world.labo.json` déclare déjà tout cela pour le laboratoire (mandat `m-labo`, campagne `c-labo`, approbateurs `testeur@labo.local` et `client@labo.local`).

```bash
D=/var/lib/ghost
# 1. Le mandat (une fois) : périmètre et dates, signé puis publié
NB=$(date -u +%Y-%m-%dT%H:%M:%SZ); NA=$(date -u -d '+30 days' +%Y-%m-%dT%H:%M:%SZ)
cat > /tmp/m-labo.json <<EOF2
{"ID": "m-labo", "OrgID": "labo", "AssetIDs": ["lab-web"], "MaxLevel": 3, "Version": 1,
 "NotBefore": "$NB", "NotAfter": "$NA",
 "Rules": {"MaxRequestsPerSecond": 50, "SOCContact": "soc@labo.local"}}
EOF2
sudo -u ghost ghostd mandate sign -data $D -in /tmp/m-labo.json -signer officer -key-id k1 -out /tmp/m-labo.signed.json
sudo systemctl restart ghostd-labo          # le serveur lit la clé du signataire au démarrage
sudo -u ghost ghostd mandate publish -data $D -in /tmp/m-labo.signed.json -as officer

# 2. Préparer : les demandes de niveau 3 sont enregistrées, rien n'est exécuté
ARGS="-data $D -mandate m-labo -as sam@labo.local -targets 10.66.0.20 -max-level L3 -campaign c-labo \
  -campaign-techniques exposed-resource-check,web-exposure-check -ports 80 -scheme http -rate 4 -run-id web1 \
  -active-paths /.git/config,/admin/,/.env -web-paths /,/admin/"
sudo -u ghost ghostd autorun $ARGS -prepare

# 3. Approuver : chaque approbateur, pour chaque fichier affiché
for f in /var/lib/ghost/autorun-attente-*.json; do
  sudo -u ghost ghostd approval present -data $D -in "$f"                  # ce qui sera fait
  sudo -u ghost ghostd approval approve -data $D -in "$f" -as testeur@labo.local
  sudo -u ghost ghostd approval approve -data $D -in "$f" -as client@labo.local
done

# 4. Exécuter, avec les demandes approuvées
sudo -u ghost ghostd autorun $ARGS -resume "$(ls /var/lib/ghost/autorun-attente-*.json | paste -sd,)" -out /tmp/r-web.md
```

Essai de vérification (25/11/2026, sur un site de test) : la découverte, l'identification, la confirmation des chemins exposés et la conformité web ont toutes été exécutées. Le rapport compte 12 constats : `/.git/config` et `/admin/` accessibles, puis les en-têtes X-Content-Type-Options, Content-Security-Policy, X-Frame-Options et Referrer-Policy absents sur chaque page.

Un essai qui échoue garde une part du débit du mandat jusqu'à l'expiration de son jeton (C23). D'où la cadence modeste (`-rate 4`) et un budget de mandat de 50.

## Contre-tests après corrections (25/11/2026)

VM `ghost` mise à jour (branche `claude/sweet-dijkstra-cv3pau`), GHOST en services systemd sous le compte `ghost`.

| Correction | Vérification | Résultat |
|---|---|---|
| C1 | installation : compte `ghost`, services `ghostd-labo` et `ghost-console`, `selfcheck` | confirmée |
| C6 | `ghost-pkgvuln update` télécharge KEV et EPSS ; vue Vulnérabilités | confirmée (96 vulnérabilités exploitées repérées, contre 0 avant) |
| C5 | tri en trois groupes | fonctionne ; volume « en attente » encore élevé sur Ubuntu 20.04 (C28) |
| C7, C12 | constats en français, valeur relevée, risque et correction au clic | confirmées |
| C10, C11, C13, C14, C30 | `assess` sur `msf2`, 57 ports par défaut | confirmées : 35 constats contre 13 (port 1524 ouvert sans authentification, vsftpd 2.3.4 piégé, distccd, Java RMI, AJP, rsh, rlogin, rexec, NFS, X11, VNC, bases de données, OpenSSH et Apache hors support) |
| C15 | deux machines du même nom, identité et adresse | confirmée (`ghost` et `lnx` distinctes) |
| C17 | `ghost-trust scan` sur `web` | confirmée : TLS 1.0 et 1.1 et suite faible signalés |
| C19, C22, C24 | contrôles web sous mandat : `-prepare`, approbation, `-resume` | confirmées : `/.git/config`, `/admin/` et en-têtes absents trouvés ; faux positif sur `/.env` (C35) |
| C21 | bannissement puis levée depuis la console | confirmée : 403, puis levée signée (`policy 3: 1 ban(s) lifted`), puis 200 sans redémarrer l'agent |
| C31 | `assess` sur `web` | `web` trouvé après correction ; cause de l'essai à 0 appareil non élucidée |

Nouveaux points relevés pendant ces contre-tests : C25 à C35 (voir CORRECTIONS-A-FAIRE.md). Ont été corrigés aussitôt C25, C26, C27, C30 et C31. Restent à faire C28, C29, C32, C33, C34 et C35.

Pièges rencontrés :

- la première collecte sur `lnx` avec `sudo -S` a échoué sans message, et l'ancien relevé a été réimporté ; utiliser `ssh -t … 'sudo sh collect-linux.sh > lnx.json'` ;
- au niveau L3, une seule approbation (prestataire) suffit ; celle du client n'est exigée qu'à partir de L4.

## Suite

Les étapes suivantes (base de vulnérabilités, premier audit, machines vulnérables) sont ajoutées à ce journal au fur et à mesure, en suivant [LABO-TESTS.md](LABO-TESTS.md) §3 et suivants.
