# GHOST — déploiement en instance dédiée et exploitation (palier B6)

Ce document décrit comment mettre une instance GHOST en service pour un client,
comment l'exploiter sûrement, et pourquoi chaque client a sa propre instance
(décision produit D3). Il complète `docs/ghost/GHOSTD.md` (les commandes du
démon) et `docs/ghost/ISOLATION.md` (l'isolation réseau des moteurs). Règles non
négociables rappelées : aucun secret dans Git, tout passe par le point de
décision, tout est journalisé avant exécution (*fail closed*).

## 1. Une instance par client

Une instance GHOST est un démon `ghostd` et un **répertoire de données** qui
lui est propre. Deux clients n'ont jamais la même instance : chaque instance a
ses clés, son registre d'audit, son coupe-circuit et sa configuration, dans un
répertoire de données distinct, et rien n'est partagé entre elles. L'isolation
entre clients est donc une isolation d'instances (processus + répertoire +
clés séparés), pas une séparation logique à l'intérieur d'un processus partagé :
une faiblesse de configuration sur une instance ne peut pas exposer les données
d'un autre client, et le coupe-circuit d'un client n'arrête que son instance.

Souscription (D21) : le champ `modules` de `world.json` décide si l'instance
sert le module *red* (évaluation autorisée), le module *blue* (défense continue)
ou les deux. Par défaut, *red* seul.

## 2. Construire les binaires

```
cd ghost
make build        # produit bin/ghostd et bin/ghost-verify
make check        # go vet + go test ./... (à lancer avant toute mise à jour)
```

La construction impose `CGO_ENABLED=0` : l'isolation des moteurs ré-exécute le
binaire `ghostd` lui-même comme processus enfant (voir `ISOLATION.md`), et un
binaire Go statique rend cette ré-exécution portable et sans chargeur dynamique
dans la racine réduite de l'enfant. Construire « à la main » avec
`CGO_ENABLED=0 go build ./cmd/ghostd` donne le même binaire.

`make install PREFIX=/usr/local` installe les deux binaires. Il ne fixe pas les
capacités dont l'isolation a besoin (voir §8).

## 3. Disposition du répertoire de données

Le répertoire de données (option `-data`, par défaut `.ghost-dev`, ou
`$GHOST_DATA_DIR`) contient, pour une instance :

| Fichier | Rôle | Sensibilité |
|---|---|---|
| `world.json` | portée, opérateurs, approbateurs, notifications, modules, durées | non secret, décide la portée |
| `signers.json` | clés publiques autorisées à signer les mandats | public, intègre-sensible |
| `dev-signing.key` | clé de signature du registre (créée au 1er lancement, mode 0600) | **SECRET** |
| `ledger/` | le registre d'audit infalsifiable (chaîne de hachage) | intègre-sensible |
| `ledger-pub.pem` | clé publique de vérification du registre | public |
| `kill.jsonl` | les arrêts (coupe-circuit) posés | intègre-sensible |
| `emergency/emergency.jsonl` | journal local d'urgence : les arrêts que le registre n'a pas pu inscrire, chaînés et signés, rapprochés ensuite (voir [GHOSTD.md](GHOSTD.md) §7) | intègre-sensible ; à placer de préférence sur un autre disque que `ledger/` |
| `ghostd.sock` | socket de contrôle local (0600) | local |

Le répertoire de données d'une instance réelle vit **hors du dépôt Git**. GHOST
refuse de démarrer sur un fichier d'état (world.json, signers.json, kill.jsonl)
qui est un lien symbolique ou qui est inscriptible par le groupe ou les autres
utilisateurs : `chmod go-w` sur le répertoire et ses fichiers d'état. Mettez le
répertoire en `0700`, appartenant au compte de service.

## 4. Configurer la portée : `world.json`

`world.json` déclare ce que l'instance a le droit de faire. Un exemple complet
et valide est fourni dans `ghost/deploy/world.example.json` ; adaptez-le. Les
champs principaux :

- `assets` + `proofs` : les actifs du client et la preuve de propriété de
  chacun (`dns_txt`, `well_known_file` ou `signed_attestation`). Un actif
  `fragile` reste à L1 sauf fenêtre de maintenance (§12.2).
- `operators` et `approvers` (rôle `provider` ou `client`) par mandat. L4 exige
  deux approbateurs distincts ; L5 deux dont un `client`.
- `notifications` : le cadre de campagne annoncé au centre de sécurité du client
  avant tout L3 (§12.1) — techniques et fenêtre de dates. Sans ce cadre, aucun
  L3 ne démarre.
- `instance_admins` : qui peut poser l'arrêt à l'échelle de l'instance (§7).
- `modules` (D21) et les durées (`proof_ttl_hours`, `approval_l*_minutes`,
  plafonnées par la politique, D17).

Sans `world.json`, l'instance démarre mais **aucun actif n'est en portée : toute
requête est refusée** (*fail closed*).

Les **mandats** eux-mêmes sont des documents signés, publiés séparément
(`ghostd mandate sign` puis `ghostd mandate publish`), pas stockés dans
`world.json` ; celui-ci ne fait que les référencer par identifiant. Un mandat
altéré après signature est refusé à la publication.

## 5. Clés et secrets

- La **clé de signature du registre** est lue depuis `-key` (ou
  `$GHOST_SIGNING_KEY_FILE`, un chemin, **jamais la clé elle-même** ;
  `GHOST_SIGNING_KEY` est refusé). Créée au premier lancement en `0600`. Un
  chemin que Git pourrait suivre est refusé. Pour un test jetable, le mode démo
  (`ghostd demo -ephemeral-key`) garde la clé en mémoire ; `serve` attend une clé
  sur disque.
- Les **clés d'approbation** (A2, préparation FIDO2) vérifient les signatures
  d'approbation L4/L5 : une approbation L4/L5 non signée est refusée.
- Les **ancres** (`-anchors FICHIER`, §6.2) : le dernier point de contrôle signé
  est ajouté à un fichier gardé **hors de GHOST**, qui permet à `ghost-verify`
  de détecter une troncature du registre. Sauvegardez ce fichier ailleurs que
  sur l'instance.
- Sauvegardez la clé de signature et les ancres hors ligne. Une clé poussée par
  erreur dans Git est compromise : régénérez-la.

### Identités authentifiées par le système (plusieurs opérateurs)

Sans configuration, l'identité donnée par `-as` est **déclarée** : quiconque peut utiliser le socket (son propriétaire) peut agir comme n'importe quel opérateur, approbateur ou administrateur. Pour une équipe, liez chaque identité GHOST à un **compte Linux** :

```json
"local_users": [
  {"uid": 1001, "subject": "alice"},
  {"uid": 1002, "subject": "bob"}
],
"socket_group_id": 1500
```

- Le démon lit l'UID de l'appelant **dans le noyau** (`SO_PEERCRED`), jamais dans la requête ; un `-as` différent du compte de l'appelant est refusé ; un compte non déclaré est refusé.
- Le socket passe en `0660`, groupe `socket_group_id` (les opérateurs en sont membres). Son répertoire doit être traversable par ce groupe et **non inscriptible** par lui (sinon le démon refuse de démarrer).
- Linux seulement. Repris de la branche `codex/red-team-center` lors du nettoyage du 22 novembre 2026 ; testé sous un compte non-root (`TestServerAuthenticatesLocalUsersOnSharedSocket`).
- Ce mécanisme authentifie les comptes **locaux** de la machine. L'accès à distance passe par la console `ghost-console` (comptes, TOTP, clés physiques, annuaire, HTTPS) : voir [CONSOLE.md](CONSOLE.md) et [SSO-CLES.md](SSO-CLES.md). Elle agit auprès de ghostd par `console_delegates`.

### Approbations signées (L4 et L5)

Sans clé déclarée, les approbations ne sont pas fortement authentifiées et **L4 et L5 sont refusés**. Pour les ouvrir, chaque approbateur garde sa clé privée Ed25519 et l'instance enregistre sa clé publique :

```json
"approval_keys": [
  {"subject": "bob", "key_id": "bob-2026", "public_key": "BASE64_ED25519_PUBLIC_KEY"}
]
```

```sh
# l'approbateur signe localement la demande exactement telle que renvoyée par submit
ghostd approval approve -in demande.json -as bob -key-id bob-2026 -signing-key ~/.ghost/bob.key
# ou signe ailleurs (machine hors ligne) et ne transmet que la signature
ghostd approval approve -in demande.json -as bob -key-id bob-2026 -signature BASE64
```

La signature porte sur `approval.ApprovalSigningMessage` (approbateur, identifiant de clé, empreinte de la demande) : elle ne vaut que pour cette demande. Une approbation sans signature, ou signée avec la clé d'un autre approbateur, est refusée (`TestSignedApprovalsUnlockL4`). Repris de la branche `codex/red-team-center` lors du nettoyage du 22 novembre 2026.

## 6. Lancer l'instance

```
ghostd serve -data /var/lib/ghost/acme -anchors /var/lib/ghost/acme-anchors.jsonl
```

- `-engine-isolation required` est la valeur par défaut et la seule pour la
  production : `ghostd` **refuse de lancer un moteur qui ne peut pas être isolé**
  du réseau. `degraded` (repli sans isolation réseau, journalisé comme tel) et
  `off` ne servent qu'au développement et aux tests.
- Les autres commandes (`ghostd mandate|engines|modules|submit|approval|kill|
  checkpoint|verify|findings|blue`) parlent au démon par le socket ; voir
  `GHOSTD.md`.

## 7. Coupe-circuit

L'arrêt (`ghostd kill`) a trois portées : une organisation, un mandat, ou toute
l'instance. L'arrêt à l'échelle de l'instance n'est réservé qu'aux
`instance_admins` de `world.json`. Un arrêt est journalisé et consigné dans
`kill.jsonl` ; il fait échouer fermé toute exécution en cours (le contrôleur
d'egress coupe le trafic, §4.3). Il n'y a pas d'effacement de traces.

**Délai du coupe-circuit (mesuré, A3).** Une session déjà ouverte relit les
coupe-circuits à chaque période d'interrogation (250 ms par défaut, 500 ms au
plus) : un arrêt posé dans l'état (ce que fait `ghostd kill`) prend donc effet
sur une session en cours **en au plus une période**, soit de l'ordre de 250 ms.
Un arrêt déclenché par l'API interne du contrôleur (révocation d'un mandat,
arrêt global) coupe les sessions concernées de façon **synchrone** (quelques
dizaines de microsecondes). Ces deux délais sont mesurés et bornés par des tests
(`internal/egress/kill_latency_test.go`). C'est distinct de la fenêtre de ≤ 15 min
acceptée en cas de panne du registre (D20), qui concerne la journalisation, pas
la coupure du trafic.

## 8. Isolation et droits système

L'isolation des moteurs (A1) place chaque exécution dans un processus enfant
sans réseau propre (espace de noms réseau + PID, racine réduite, capacités
nulles, filtre seccomp ; voir `ISOLATION.md`). Créer ces espaces de noms demande
des droits au démon. Sur Linux avec systemd, accordez précisément ces capacités
et rien de plus ; exemple de gabarit (à adapter, **ce n'est pas un fichier prêt
à l'emploi**) :

```ini
[Service]
User=ghost
ExecStart=/usr/local/bin/ghostd serve -data /var/lib/ghost/acme -anchors /var/lib/ghost/acme-anchors.jsonl
AmbientCapabilities=CAP_SYS_ADMIN CAP_NET_ADMIN CAP_SYS_CHROOT
NoNewPrivileges=no
StateDirectory=ghost/acme
StateDirectoryMode=0700
ProtectSystem=strict
ProtectHome=yes
Restart=on-failure
```

Note : l'isolation a besoin de créer des espaces de noms et un `chroot`, ce qui
est en tension avec un durcissement systemd trop strict (`NoNewPrivileges=yes`,
confinement des capacités). Validez sur la cible que `-engine-isolation=required`
démarre réellement ; s'il refuse, c'est le signe qu'il manque un droit — ne
basculez pas en `degraded` pour contourner. En conteneur, les mêmes droits
(namespaces, chroot) sont nécessaires : un conteneur non privilégié par défaut ne
les a pas.

## 9. Vérifier le registre indépendamment

`ghost-verify` relit le registre sans faire confiance au démon :

```
ghost-verify -key /var/lib/ghost/acme/ledger-pub.pem \
  -anchor /var/lib/ghost/acme-anchors.jsonl /var/lib/ghost/acme/ledger
```

Il vérifie la chaîne de hachage, les points de contrôle et les signatures, et,
avec `-anchor`, qu'aucune fin de registre n'a été tronquée. À faire
périodiquement et après tout incident.

## 10. Sauvegarde, restauration, mise à niveau

- **Sauvegarde** : le répertoire de données entier (en priorité `ledger/`,
  `world.json`, `signers.json`) et, séparément, la clé de signature et les
  ancres. Le registre est en ajout seul : sauvegardez-le régulièrement.
- **Restauration** : restaurez le répertoire, puis vérifiez avec `ghost-verify`
  avant de reprendre le service.
- **Mise à niveau** : `make check` sur la nouvelle version, arrêtez proprement le
  démon (il pose un dernier point de contrôle et ferme le registre), remplacez le
  binaire, redémarrez. Le registre continue sans rupture de chaîne.

## 11. Liste de contrôle de durcissement

Avant d'ouvrir une instance à un client :

- [ ] répertoire de données hors Git, `0700`, propriété du compte de service ;
      `world.json`/`signers.json`/`kill.jsonl` non inscriptibles par d'autres.
- [ ] clé de signature en `0600`, hors Git, sauvegardée hors ligne ; ancres
      sauvegardées sur un autre support.
- [ ] `world.json` présent et validé ; portée minimale ; `instance_admins`
      nominatifs ; modules limités à la souscription (D21) ; durées conformes
      (D17).
- [ ] chaque actif a une preuve de propriété fraîche ; actifs fragiles marqués.
- [ ] `-engine-isolation=required` démarre réellement sur la cible (jamais
      `degraded`/`off` en production).
- [ ] un mandat signé est publié ; les approbateurs L4/L5 ont des clés
      d'approbation ; l'annonce de campagne (§12.1) est en place avant tout L3.
- [ ] `ghost-verify` passe sur le registre, ancres comprises ; vérification
      périodique planifiée.
- [ ] procédure de coupe-circuit connue de l'équipe ; contact du centre de
      sécurité du client renseigné dans le mandat.
- [ ] `ghostd selfcheck` passe sans échec (§12).

## 12. Paquets d'installation (audit AUD-13)

Fichiers fournis dans `ghost/deploy/` :

| Fichier | Rôle |
|---|---|
| `ghost@.service` | unité systemd **une instance par client** (`ghost@acme`) : compte `ghost`, répertoires créés par systemd en `0700`, secrets dans `/etc/ghost/<client>.env` (`0600`), exactement les trois capacités de l'isolation, durcissement compatible avec elle, `ghostd selfcheck` avant le démarrage |
| `Dockerfile`, `docker-entrypoint.sh` | image conteneur (Debian minimale) ; même vérification avant le démarrage ; les droits nécessaires et leur raison sont écrits en tête du fichier |
| `ghost-backup.sh` | sauvegarde **vérifiée** : point de contrôle, archive, `ghost-verify` sur le registre **contenu dans l'archive**, chiffrement `age` si `AGE_RECIPIENT` est défini |
| `world.example.json` | exemple de portée |

### Installation sur un serveur Linux (Debian, Ubuntu)

```sh
cd ghost && make build
sudo make install                                     # /usr/local/bin/ghostd, ghost-verify
sudo useradd --system --home /var/lib/ghost --shell /usr/sbin/nologin ghost
sudo install -d -m 0700 -o ghost -g ghost /etc/ghost
sudo install -m 0600 -o ghost -g ghost ../.env.example /etc/ghost/acme.env   # puis le remplir
sudo install -m 0644 deploy/ghost@.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ghost@acme
sudo -u ghost ghostd selfcheck -data /var/lib/ghost/acme
```

Déposer ensuite `world.json` dans `/var/lib/ghost/acme/` (§4) et redémarrer.

### `ghostd selfcheck`

Lecture seule ; aucun fichier créé ni modifié. Code de sortie 1 = ne pas démarrer.

| Vérification | Échec bloquant |
|---|---|
| répertoire de données : existe, inscriptible, `0700` | oui |
| isolation des moteurs réellement disponible (Linux) | oui (avertissement hors Linux) |
| clé de signature : jamais lisible par d'autres (`0600`) ; absente = créée au premier démarrage | oui si lisible |
| `world.json` : absent = avertissement (tout sera refusé) ; illisible = bloquant | oui si invalide |
| horloge système plausible | oui |

### Limites

- L'image conteneur **n'a pas été construite** dans l'environnement de l'audit (pas de démon Docker) : construire et lancer `selfcheck` sur la cible avant tout usage. L'unité systemd a été vérifiée avec `systemd-analyze verify`.
- Pas encore de versions signées ni de SBOM publiés par la CI, ni de mise à jour automatique : la mise à niveau suit §10.
- Pas de licence ni de gestion multi-clients dans une même instance : une instance par client (§1).
