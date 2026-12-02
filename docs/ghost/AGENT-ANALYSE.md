# Agent GHOST : fonction de type antivirus (E8)

`ghost-agent` (Linux et Windows, palier 3) analyse les fichiers de la machine, surveille les dossiers sensibles, contrôle l'intégrité des fichiers importants et envoie ses alertes au SOC (Blue Team).

## Moteur de signatures

- **Règles YARA.** Aucune bibliothèque YARA sous licence compatible avec un code fermé n'est intégrée. GHOST lit donc lui-même, en Go pur, le sous-ensemble courant du langage :
  - chaînes texte (`nocase`, `wide`, `ascii`, `fullword`) ;
  - chaînes hexadécimales (jokers `??` et demi-octets, sauts `[n-m]`, alternatives `( a | b )`) ;
  - expressions régulières (`/…/i`) ;
  - conditions avec `and`, `or`, `not`, comparaisons, `any`, `all` ou `N of them` (ou d'un ensemble `($a*, $b)`), `$a at N`, `$a in (N..M)`, `#a`, `filesize`, `uint8/16/32` et leurs formes `be`.

  Les modules (`import "pe"`…) sont refusés : une règle qui ne peut pas être comprise en entier n'est jamais appliquée à moitié. L'interpréteur est testé par recherche aléatoire (fuzzing).
- **Empreintes** SHA-256 de fichiers malveillants connus, tirées de sources publiques dont la licence le permet (par exemple les exports CC0 de MalwareBazaar). La source est citée dans le paquet.
- **Règle intégrée** : le fichier de test EICAR, inoffensif, qui sert à vérifier que l'analyse fonctionne.

## Mises à jour signées

`ghost-agent sign-pack -key … -version N -rules regles.yar -hashes empreintes.txt -out paquet.json` produit côté console un paquet signé en Ed25519. L'agent l'installe avec `ghost-agent pack -in paquet.json`, en appliquant les mêmes règles que les paquets de veille :
- signature vérifiée avec les clés de confiance (`trusted_keys`) ;
- version strictement croissante (aucun rejeu) ;
- règles compilées avant installation ;
- installation journalisée.

## Analyse

- **À la demande** : `ghost-agent scan CHEMIN…`. Le code de retour vaut 3 en cas de détection.
- **Planifiée** : analyse complète des `scan_roots` toutes les `scan_every_hours` heures.
- **Dossiers surveillés** (`watch`, par défaut `/tmp`, `/var/tmp`, `/dev/shm`, ou les dossiers publics et temporaires sous Windows) : tout fichier nouveau ou modifié est analysé dans les 30 secondes.

Les liens ne sont pas suivis, `/proc`, `/sys`, `/dev` et `/run` sont exclus, et la taille des fichiers est bornée (64 Mio). Le service tourne à basse priorité (CPU 40 %, entrées-sorties au repos).

## Intégrité des fichiers

`ghost-agent baseline` enregistre l'empreinte, la taille et les droits des fichiers sous `fim`, par défaut :
- `/etc/passwd`, `shadow`, `sudoers`, `crontab` et `cron.d` ;
- les unités systemd ;
- `/root/.ssh` ;
- sous Windows, le fichier `hosts` et les tâches planifiées.

Toutes les 5 minutes, chaque ajout, modification, suppression ou changement de droits est signalé.

## Acheminement : rien sans trace, rien perdu sans compteur (A1)

Chaque détection et chaque changement d'intégrité suit le même chemin, dans cet ordre :

1. **Registre local signé d'abord.** L'évènement y reçoit un identifiant stable (`event_id`, par exemple `ga-3f…`). Si le registre refuse (disque plein, fichier verrouillé ou endommagé) :
   - rien n'est envoyé ;
   - l'évènement est compté perdu (`journal_failed`) ;
   - l'agent passe en **état dégradé**, ce qui se voit dans son journal, `ghost-agent status` et son battement de cœur ;
   - le fichier d'un dossier surveillé est réexaminé au passage suivant.
2. **File d'envoi durable** (`STATE/outbox/outbox.jsonl`) :
   - chaque ajout est écrit et synchronisé sur disque avant d'être tenu pour fait ;
   - la file est bornée (`queue_max`, 10 000 évènements, et `queue_max_mib`, 32 Mio). Au-delà, l'évènement est refusé et compté (`queue_full`) ; une écriture impossible est comptée aussi (`queue_write`) ;
   - un fragment laissé par une écriture interrompue est retiré avant l'écriture suivante ;
   - une file illisible au démarrage est mise de côté (`outbox.jsonl.damaged-…`, conservée pour examen) et comptée (`queue_damaged`) : l'agent continue avec une file vide.
3. **Envoi**, de préférence au **connecteur agent** de GHOST Blue :
   - HTTPS en TLS mutuel : l'agent présente son certificat client, et l'autorité qui a émis le certificat de GHOST est épinglée ;
   - GHOST répond seulement une fois le lot traité par le collecteur. Alors seulement l'évènement quitte la file ;
   - sans réponse (réseau coupé, GHOST arrêté, mandat inactif), il reste en file. Les tentatives sont espacées exponentiellement, de 1 s à 5 min, avec une part aléatoire ;
   - après un redémarrage de l'agent, la file reprend où elle en était.
4. **Pas de doublon côté GHOST** : un évènement renvoyé, par exemple après une réponse perdue, porte le même identifiant. Le collecteur le refuse comme doublon (`duplicate`), journalisé.

L'ancienne sortie **syslog** reste possible (`syslog_addr`). Elle n'a pas d'accusé de réception : un évènement est tenu pour remis dès que les octets sont écrits. Elle porte aussi l'identifiant (`id=`), donc un renvoi n'est pas compté deux fois.

**Compteurs et santé.**
- `ghost-agent status` affiche, sans rien modifier même pendant que l'agent tourne :
  - les évènements en attente et le plus ancien d'entre eux ;
  - les évènements envoyés ;
  - les pertes par motif ;
  - l'état dégradé et la dernière erreur.
- Les compteurs survivent aux redémarrages.
- Chaque minute, un **battement de cœur** (`agent.heartbeat`) publie ces compteurs, la version et l'heure de la dernière collecte.
- L'état dégradé se lève de lui-même dès que les évènements sont de nouveau journalisés et mis en file ; les pertes restent comptées.

**Côté GHOST** (`.env.example`) :
- `GHOST_BLUE_AGENT_SOURCE`, `_LISTEN`, `_ALLOW` ;
- `GHOST_BLUE_AGENT_TLS_CERT`, `_TLS_KEY`, `_TLS_CLIENT_CA` (autorité des agents) ;
- `GHOST_BLUE_AGENTS` : identités déclarées (premier nom DNS, sinon nom commun du certificat).

Un agent non déclaré est refusé. Chaque évènement est rattaché à l'agent qui l'a livré (attribut `sensor`).

## Alertes et réponse

- Les détections et les changements d'intégrité partent vers le **connecteur agent** de Blue, ou vers son entrée syslog (RFC 5424, application `ghost-av`). Voir la section précédente. Blue les lit comme des événements de fichier et lève l'alerte :
  - `agent.malware.detected` : sévérité élevée, ATT&CK T1204.002 et T1105 ;
  - `agent.fim.changed` : sévérité moyenne, T1565.001 et T1543.

  Chacune est expliquée en français dans le SOC, avec la réponse proposée.
- **Mise en quarantaine** : elle se fait uniquement sur un **ordre** que l'agent vérifie **lui-même** (A2) :
  - l'ordre est signé par la console. Il porte un identifiant, un nonce, l'agent, l'action, le fichier et son empreinte, l'alerte, le mandat, le demandeur et une échéance ;
  - il embarque les **approbations signées** de chaque approbateur, avec sa propre clé Ed25519 et le message d'approbation de GHOST (`ApprovalSigningMessage`). Chaque approbation couvre tout le contenu de l'ordre, plus le rôle de l'approbateur et l'échéance de l'approbation ;
  - l'agent vérifie chaque signature contre la **liste signée des clés d'approbation**, installée par `ghost-agent approvers` et signée par la clé de la console. La version de cette liste ne fait que croître : une ancienne liste, qui ramènerait une clé révoquée, est refusée ;
  - sont refusés : clé inconnue ou révoquée, nom ou rôle qui ne correspond pas à la clé, approbateur en double, demandeur qui s'approuve lui-même, approbation expirée, ordre modifié après approbation, nombre insuffisant d'approbateurs (`min_approvals`, au moins 2, dont `min_client` du client) ;
  - un ordre exécuté est **retenu sur disque** (identifiant et nonce) : il ne s'exécute jamais deux fois, même après un redémarrage ;
  - chaque refus est journalisé (`av.order.refused`). Une exécution est d'abord retenue, puis journalisée : si le registre refuse, l'ordre est consommé sans être exécuté.

  Circuit : `order-draft` (console), `approve` (chaque approbateur, sur son poste, avec sa clé), `sign-order` (console), puis dépôt dans `orders_dir` ou `ghost-agent order`. L'agent vérifie ensuite que le fichier a toujours l'empreinte de l'alerte, l'inscrit à son **registre local signé**, puis le déplace, rendu inerte, dans sa quarantaine.
- La quarantaine est **réversible** : un ordre `restore`, signé et approuvé de la même façon, remet le fichier à sa place, vérifié par son empreinte, sans jamais écraser un fichier existant.
- **Isolement réseau** de la machine : il passe par la réponse Blue existante `host-isolate` (connecteurs EDR, approbation, levée).

## Configuration (`/etc/ghost-agent/agent.json`)

```json
{ "id": "lnx", "trusted_keys": "/etc/ghost-agent/console.pub.pem",
  "blue_url": "https://192.168.48.129:6515/v1/agent/events",
  "blue_ca": "/etc/ghost-agent/ghost-ca.crt",
  "agent_cert": "/etc/ghost-agent/agent.crt", "agent_key": "/etc/ghost-agent/agent.key",
  "watch": ["/tmp", "/var/tmp", "/dev/shm", "/home"], "scan_every_hours": 24 }
```

La liste des approbateurs (`ghost-agent sign-approvers` côté console, puis `ghost-agent approvers` sur l'agent) a cette forme avant signature. Sans elle, tout ordre est refusé.

```json
{ "min_approvals": 2, "min_client": 1,
  "keys": [ {"key_id": "chef-2026", "public_key": "BASE64_ED25519", "subject": "chef", "role": "provider"},
            {"key_id": "rssi-2026", "public_key": "BASE64_ED25519", "subject": "rssi", "role": "client", "revoked": false} ] }
```

Sans `blue_url`, l'agent utilise `syslog_network` et `syslog_addr` (sans accusé de réception). La clé `agent_key` n'est lisible que par l'agent.

## Tests et critère de fin

- `TestEICARAndYARAOnAgent` :
  - un fichier EICAR et une règle YARA de test (distribuée par un paquet signé) sont détectés par l'agent dans un dossier surveillé, et l'alerte part vers Blue au bon format ;
  - un fichier inchangé n'est pas signalé deux fois ;
  - un paquet rejoué, plus ancien ou signé par une autre clé est refusé.
- `TestOrdersQuarantineAndRestore` couvre les refus d'ordre :
  - un seul approbateur, ou le demandeur compté comme approbateur ;
  - un journal indisponible ;
  - un fichier modifié depuis l'alerte ;
  - un ordre destiné à un autre agent.

  Il vérifie aussi la quarantaine puis la restauration à l'identique.
- `TestSyslogGhostAgent` (Blue) : l'alerte de l'agent devient un événement de fichier.
- Essai local : `ghost-agent scan` sur un fichier EICAR donne deux détections (règle et empreinte) et le code de retour 3.

## Ce qui reste

- Le critère sur la vraie machine `lnx` du labo (déposer EICAR et la règle de test, voir l'alerte dans le SOC) : il faut le labo.
- La surveillance par notifications du noyau (inotify) : faute de bibliothèque vendorisée, les dossiers sont relus toutes les 30 secondes.
- L'acheminement automatique des ordres de la console vers l'agent : pour l'instant, ils sont déposés dans `orders_dir`.
- Les modules YARA (`pe`, `elf`, `math`) ne sont pas pris en charge.
