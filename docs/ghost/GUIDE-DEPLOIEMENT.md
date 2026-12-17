# Déployer GHOST complet : guide pas à pas et liste de contrôle

*28 novembre 2026. Ce guide assemble toutes les pièces : démon `ghostd`, console, agents Apicu, collecte, découverte continue, mise à jour des bases, intégrité et sauvegardes. Pour l'installation de base d'une VM (système, Go, construction), suivre d'abord [labo/INSTALLATION-VM.md](labo/INSTALLATION-VM.md) ; pour le détail de `ghostd`, [DEPLOIEMENT.md](DEPLOIEMENT.md).*

Ce qui a été vérifié de bout en bout avant d'écrire ce guide (vrai `ghostd`, vraie console, navigateur) : publication d'un mandat signé, évaluation L1 exécutée, demande L3 en attente puis approuvée par un autre approbateur et relancée par son demandeur, demande L4 bloquée faute d'approbations signées, auto-approbation impossible, arrêt d'urgence refusé à l'opérateur et engagé par la signataire cliente, mandat arrêté devenu inutilisable, journal de la console et registre de `ghostd` intègres, vues de surveillance chargées. Ce qui **n'a pas** pu être vérifié ici (pas de réseau ni de matériel) est listé au §9.

## Installation rapide (Debian 12 ou plus récent, Ubuntu 24.04 ou plus récent)

*5 décembre 2026, chantier A7.* Une commande installe une instance complète sur une machine dédiée ; le reste de ce guide explique ce qu'elle fait et comment aller plus loin (collecte, agents, bases).

```bash
git clone https://github.com/SamGhosted/SENTINEL && cd SENTINEL
# Voir d'abord tout ce qui serait fait, sans rien changer :
ghost/deploy/install.sh --dry-run --admin sam --org "Client"
# Installer (Go 1.27 est nécessaire pour construire ; sinon --binaries DOSSIER) :
sudo ghost/deploy/install.sh --admin sam --org "Client" --console-addr 0.0.0.0:8770 --allow 192.168.10.0/24
```

Ce que fait le script, chaque étape seulement si nécessaire :

| Étape | Résultat |
|---|---|
| 1. Système | Debian 12 ou plus récent, Ubuntu 24.04 ou plus récent, vérifié ; `systemctl`, `nft`, `openssl` présents |
| 2. Programmes | `ghostd`, `ghost-console`, `ghost-verify` construits depuis le dépôt (`CGO_ENABLED=0`, code tiers intégré : rien n'est téléchargé) ou copiés de `--binaries` ; `ghost-backup.sh` dans `/usr/local/lib/ghost` |
| 3. Comptes | `ghost` (ghostd) et `ghost-console` (la console, membre du groupe `ghost` pour joindre le socket) |
| 4. Portée | `/var/lib/ghost/INSTANCE/world.json` **seulement s'il n'existe pas** : premier administrateur, module `red`, `local_users` (le compte `ghost` agit comme cet administrateur), `socket_group_id`, `console_delegates` (la console n'agit que pour cet administrateur) |
| 5. Certificat | une autorité propre à l'instance (`/etc/ghost/INSTANCE/tls/ca.crt`, à importer dans les navigateurs des administrateurs) signe le certificat de la console (397 jours, renouvelé quand il lui reste moins de 30 jours) ; ou `--cert`/`--key` |
| 6. Console | `ghost-console init` une seule fois : le mot de passe et le lien TOTP du premier administrateur sont affichés **une fois**, à la fin |
| 7. Pare-feu | une table nftables à part, `inet ghost_INSTANCE`, qui ne restreint **que** le port de la console aux réseaux de `--allow` (par défaut la machine elle-même) ; rien d'autre de l'hôte n'est touché, SSH compris |
| 8. Services | `ghost@`, `ghost-console@`, `ghost-firewall@`, sauvegarde quotidienne vérifiée `ghost-backup@.timer` (02 h 47, archives gardées 30 jours dans `/var/backups/ghost/INSTANCE`) |
| 9. Empreinte | `ghostd integrity record` sur ghostd, `world.json`, les autres programmes, les unités et les réglages écrits ; `selfcheck` la vérifie à chaque démarrage |

**Relancer le script** met à jour sans rien perdre : données, comptes, `world.json` et certificat sont conservés, et seuls les services dont quelque chose a changé sont redémarrés. Avant de toucher quoi que ce soit, il vérifie l'empreinte enregistrée à l'installation précédente : si un fichier a changé hors du script, **il s'arrête sans rien modifier** et affiche le fichier en cause. Si le changement vient de vous (vous avez modifié `world.json`, par exemple), relancez avec `--record-current` : les changements sont affichés, acceptés et enregistrés.

À faire ensuite, à la main :
- renseigner `AGE_RECIPIENT` dans `/etc/ghost/backup.env` : sans lui, les archives ne sont **pas chiffrées** (le script de sauvegarde le signale à chaque fois) ;
- déclarer les actifs, les preuves et les autres personnes dans `world.json` (§3), puis relancer avec `--record-current` ;
- chaque nouvel utilisateur de la console qui doit agir sur `ghostd` est ajouté à `console_delegates` (§3) ;
- plusieurs instances sur la même machine : `--instance NOM` et un `--console-addr` différent pour chacune.

Options : `--instance`, `--console-addr`, `--allow`, `--cert`/`--key`, `--binaries`, `--modules`, `--prefix`, `--record-current`, `--dry-run` (`install.sh --help`). Essai réel : `ghost/labo/installation-systemd.sh` (conteneurs systemd Debian 12 et Ubuntu 24.04, 13 contrôles chacun).

### Démonstration intégrée

```bash
ghost-console demo -workspace /tmp/ghost-demo -addr 127.0.0.1:8790
```

Crée un espace **à part**, rempli de données fictives (4 machines au relevé de configuration, inventaire, constats, 5 alertes de détection, réponses simulées dont une en attente d'approbation, santé des sources), puis sert la console. Le compte `demo` et son code TOTP sont affichés à la création. Garanties :
- un bandeau « DÉMONSTRATION — données fictives » est affiché sur chaque écran, dès la page de connexion ;
- l'espace n'est créé que dans un répertoire vide ou nouveau, marqué `DEMONSTRATION.json` avant toute écriture ; `demo` refuse un espace qui contient des données, et les autres commandes (`init`, `serve`, `user-add`…) refusent un espace de démonstration ;
- la console n'y joint jamais `ghostd` (même si un socket est donné), n'envoie aucune notification, et refuse toute modification (import, action, réponse, arrêt d'urgence) avec le message « Démonstration : aucune action n'est exécutée » ;
- les adresses fictives sont celles réservées à la documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) : aucune ne peut être confondue avec un vrai réseau.

Pour repartir de zéro, supprimer le répertoire de démonstration.

## 1. Les pièces et qui les fait tourner

| Pièce | Programme | Rôle | Compte |
|---|---|---|---|
| Démon | `ghostd serve` | point de décision, moteurs isolés, registre signé, défense (Blue) | `ghost` |
| Console | `ghost-console serve` | interface web (MFA), relais vers `ghostd`, hub des agents | `ghost` en laboratoire ; `ghost-console` en production (voir l'encadré) |
| Agents | `ghost-apicu` | pare-feu et WAF à 8 couches devant chaque site | sur chaque serveur protégé |
| Collecte | `ghostd collect` | relevés en lecture seule par SSH, avec le coffre | `ghost` (seul à connaître la phrase du coffre) |
| Découverte | `ghostd assess -period` | cartographie des réseaux confirmés, en continu | `ghost` |
| Bases | `ghost-updater run` | seul composant qui télécharge (D40), bases signées | `ghost` |

> **Laboratoire ou production ?** Sans `local_users` dans `world.json`, le socket de `ghostd` n'est ouvert qu'à son propriétaire : la console doit alors tourner sous le même compte `ghost` (c'est le cas des fichiers `deploy/labo/*.service`). En production, avec plusieurs personnes, faire tourner la console sous son propre compte `ghost-console`, membre du groupe du socket (`socket_group_id`), et la déclarer dans `console_delegates` (§3).

## 2. Préparer le système

```bash
sudo useradd --system --home /var/lib/ghost --shell /usr/sbin/nologin ghost
sudo useradd --system --home /var/lib/ghost/console --shell /usr/sbin/nologin ghost-console
sudo install -d -o ghost -g ghost -m 0700 /var/lib/ghost
sudo install -d -o ghost-console -g ghost-console -m 0700 /var/lib/ghost/console
sudo install -d -m 0755 /etc/ghost
sudo install -m 0755 bin/ghostd bin/ghost-console bin/ghost-updater bin/ghost-verify /usr/local/bin/
sudo ghostd selfcheck -data /var/lib/ghost      # doit passer avant tout démarrage
```

## 3. Déclarer la portée : `/var/lib/ghost/world.json`

Partir de `ghost/deploy/world.example.json`. Obligatoire :

- `assets` et `proofs` : chaque actif du client et sa preuve de propriété. Marquer `"preproduction": true` les seuls actifs où L5 sera permis (D57).
- `operators` (qui peut demander) et `approvers` (rôle `provider` ou `client`) par mandat.
- `notifications` : la **campagne annoncée** au SOC du client, avec techniques et dates. Sans elle, aucun L3 ne démarre ; dans la console, la renseigner dans le champ « Campagne annoncée ».
- `instance_admins` : qui peut arrêter **toute** l'instance. L'arrêt d'un **mandat** est réservé au signataire client de ce mandat.
- `approval_keys` : les clés publiques Ed25519 des approbateurs. **Sans elles, L4 et L5 restent bloqués**. Dans la console, une approbation L4/L5 exige de toute façon une signature faite hors ligne.

**Plusieurs personnes ? Lier les identités aux comptes Linux et déclarer la console :**

```json
"local_users":   [{"uid": 1001, "subject": "alice"}],
"socket_group_id": 1500,
"console_delegates": [{"uid": 1003, "subjects": ["sam", "bob", "carol"]}]
```

`console_delegates` donne l'UID du compte `ghost-console` et la liste exacte des personnes que la console peut représenter (celles qu'elle authentifie par mot de passe et TOTP). Toute autre identité est refusée ; la console ne peut pas emprunter un utilisateur local. **Les noms des comptes de la console doivent être exactement ceux de `world.json`.** Sans `local_users`, les identités sont seulement déclarées : à réserver à un laboratoire mono-opérateur.

## 4. Démarrer `ghostd` et publier le mandat

```bash
sudo systemctl enable --now ghost@acme          # deploy/ghost@.service (selfcheck avant démarrage)
# Le client signe son mandat (hors de la console) :
ghostd mandate sign -in mandat.json -signer <signataire> -key-id <clé> -out mandat.signed.json
```

Le mandat signé se publie ensuite **depuis la console** (Évaluer › Mandats, administrateur) ou par `ghostd mandate publish`.

## 5. Démarrer la console

```bash
sudo -u ghost-console ghost-console init -workspace /var/lib/ghost/console -org "Client" -admin sam -qr /tmp/sam.png
sudo -u ghost-console ghost-console user-add -workspace /var/lib/ghost/console -org "Client" -name bob -role analyste
sudo cp ghost/deploy/labo/console.env.example /etc/ghost/console.env   # adresses, certificat, horaires
sudo systemctl enable --now ghost-console                              # deploy/labo/ghost-console.service
```

Le service relie la console à `ghostd` (`-ghostd-sock`). Sans ce lien, les espaces Évaluer et une partie de Surveiller restent vides (la console le dit). Chaque utilisateur : enrôler son code TOTP, puis supprimer le QR.

## 6. Remplir le parc automatiquement

1. **Confirmer les réseaux** : Accueil › Assistant › « Réseaux autorisés » (administrateur). Cette confirmation est l'autorisation, journalisée, de la découverte.
2. **Découverte continue** vers l'inventaire **de la console** :
   ```bash
   ghostd assess -i-own-this-network -operator sam -data /var/lib/ghost \
     -inventory /var/lib/ghost/console/inventory/inventory.json -period 30m
   ```
3. **Identifiants de collecte** dans le coffre (la phrase et le secret viennent de l'environnement, jamais de la ligne de commande) :
   ```bash
   export GHOST_VAULT_PASSPHRASE=…  GHOST_VAULT_SECRET=…
   ghostd vault add -id srv-ssh -kind ssh -user ghost-ro -key-file /etc/ghost/collect.key -scope 10.0.0.0/24
   ```
4. **Collecte** en service, vers le même inventaire :
   ```bash
   ghostd collect -data /var/lib/ghost -inventory /var/lib/ghost/console/inventory/inventory.json -period 1h
   ```
   Premier contact SSH : l'empreinte de chaque serveur est enregistrée (confiance au premier usage) ; un changement ultérieur est refusé.

## 7. Bases de vulnérabilités et intégrité

```bash
sudo systemctl enable --now ghost-updater      # deploy/ghost-updater.service, -trust /etc/ghost/updater-trust.json
sudo -u ghost ghostd integrity record -data /var/lib/ghost -note "installation"
```

`ghost-updater` exige le fichier de confiance des clés qui signent les bases. Les bases et leur fraîcheur apparaissent dans Administration › Bases. L'empreinte d'intégrité est revérifiée par `selfcheck` à chaque démarrage : un binaire ou un `world.json` modifié bloque le démarrage.

## 8. Sauvegardes

```bash
AGE_RECIPIENT=age1… ghost/deploy/ghost-backup.sh acme /srv/backups       # sauvegarde vérifiée et chiffrée
AGE_IDENTITY=/root/backup.agekey ghost/deploy/ghost-restore-test.sh /srv/backups/<archive>.tar.gz.age
```

Programmer la sauvegarde chaque jour et le test de restauration chaque semaine : une sauvegarde jamais restaurée n'est pas une sauvegarde.

## 9. Liste de contrôle avant le premier client

**Installation**
- [ ] `ghostd selfcheck` passe ; empreinte d'intégrité enregistrée.
- [ ] `world.json` : actifs, preuves, préproduction, opérateurs, approbateurs, campagne annoncée, `instance_admins`, `approval_keys`.
- [ ] Plusieurs personnes : `local_users`, `socket_group_id`, `console_delegates` ; noms des comptes console = sujets de `world.json`.
- [ ] Mandat signé par le client et publié ; il apparaît « actif ».
- [ ] Console en HTTPS avec un vrai certificat ; chaque compte a son TOTP ; un compte de secours (`ghost-console break-glass`).
- [ ] Réseaux confirmés ; découverte, collecte et `ghost-updater` en service ; le Parc se remplit.
- [ ] Sauvegarde chiffrée planifiée ; test de restauration réussi.
- [ ] Canaux d'alerte (E9) et chaîne d'astreinte réglés ; une alerte d'essai reçue.

**À vérifier dans le labo (impossible ici, faute de réseau ou de matériel)**
- [ ] Collecte SSH réelle sur un serveur ; SNMP, WinRM et API d'hyperviseur.
- [ ] Téléchargement réel des bases par `ghost-updater`.
- [ ] Outils de sauvegarde réels (Proxmox Backup, Veeam…) lus par la vue Sauvegardes.
- [ ] Mode `console_delegates` avec de vrais comptes Linux séparés (testé en logique, pas sur un socket partagé).
- [ ] Moteurs L3 réels (par exemple `webcheck`) sur un actif de préproduction, avec approbations signées.
- [ ] Agent Apicu devant un vrai site.

**Hors code (D58)**
- [ ] Clés de signature des versions créées et gardées hors ligne.
- [ ] Revue juridique de la clause de validation active (D57) dans la convention d'audit.
- [ ] Audit externe du code et test d'intrusion de GHOST lui-même.

## 10. Limites connues

- La découverte, la collecte et la console écrivent le même inventaire ; les écritures sont atomiques, mais deux écritures simultanées peuvent faire perdre la plus ancienne mise à jour (elle revient au cycle suivant).
- E12 (Microsoft 365, AWS, Azure, Kubernetes) et E15 (sensibilisation) ne sont pas réalisés ; E18 (connexion par l'annuaire) est partiel.
