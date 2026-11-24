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

**Contournement C1** : le script crée `/var/lib/ghost` avec le propriétaire `root`, qu'il faut remplacer par le compte qui lance GHOST.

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

## Suite

Les étapes suivantes (base de vulnérabilités, premier audit, machines vulnérables) sont ajoutées à ce journal au fur et à mesure, en suivant [LABO-TESTS.md](LABO-TESTS.md) §3 et suivants.
