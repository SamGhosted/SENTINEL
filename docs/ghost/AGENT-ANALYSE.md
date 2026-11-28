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

## Alertes et réponse

- Les détections et les changements d'intégrité partent vers l'**entrée syslog de Blue** (RFC 5424, application `ghost-av`, TCP avec comptage d'octets). Blue les lit comme des événements de fichier et lève l'alerte :
  - `agent.malware.detected` : sévérité élevée, ATT&CK T1204.002 et T1105 ;
  - `agent.fim.changed` : sévérité moyenne, T1565.001 et T1543.

  Chacune est expliquée en français dans le SOC, avec la réponse proposée.
- **Mise en quarantaine** : elle se fait uniquement sur un **ordre signé** par la console après l'approbation Blue. L'ordre est :
  - approuvé par deux personnes distinctes du demandeur ;
  - lié à l'agent et à l'empreinte du fichier relevée par l'alerte ;
  - valable 24 h.

  L'agent le vérifie, l'inscrit à son **registre local signé** avant d'agir, puis déplace le fichier, rendu inerte, dans sa quarantaine. Un fichier qui a changé depuis l'alerte n'est pas touché.
- La quarantaine est **réversible** : un ordre `restore`, signé et approuvé de la même façon, remet le fichier à sa place, vérifié par son empreinte, sans jamais écraser un fichier existant.
- **Isolement réseau** de la machine : il passe par la réponse Blue existante `host-isolate` (connecteurs EDR, approbation, levée).

## Configuration (`/etc/ghost-agent/agent.json`)

```json
{ "id": "lnx", "trusted_keys": "/etc/ghost-agent/console.pub.pem",
  "syslog_network": "tcp", "syslog_addr": "192.168.48.129:6514",
  "watch": ["/tmp", "/var/tmp", "/dev/shm", "/home"], "scan_every_hours": 24 }
```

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
