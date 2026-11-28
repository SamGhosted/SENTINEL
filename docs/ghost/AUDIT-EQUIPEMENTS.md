# Audit de configuration des équipements (E23)

GHOST étend l'audit de configuration (`confaudit`, voir `AUDIT-CONFIGURATION.md`) aux équipements réseau, de sécurité et applicatifs. La configuration est **lue, jamais modifiée**.

## Plateformes et contrôles

| Plateforme | Identifiant | Contrôles | Références |
|---|---|---|---|
| MikroTik RouterOS | `mikrotik` | 20 | CIS MikroTik, documentation MikroTik |
| pfSense | `pfsense` | 16 | documentation Netgate, ANSSI équipements réseau |
| Cisco IOS / IOS-XE | `cisco-ios` | 17 | CIS Cisco IOS, ANSSI |
| Fortinet FortiGate | `fortigate` | 9 | CIS FortiGate, ANSSI |
| Nginx | `nginx` | 9 | CIS NGINX, ANSSI TLS (RFC 8996) |
| PostgreSQL (`postgresql.conf` + `pg_hba.conf`) | `postgresql` | 9 | CIS PostgreSQL |

Chaque contrôle cite sa référence, son risque et une correction précise (la commande ou le menu à utiliser). La liste complète s'obtient avec `ghostd confaudit -list -platform mikrotik`.

Thèmes couverts : services d'administration en clair (Telnet, FTP, HTTP), administration exposée sur Internet, règles « tout vers tout », comptes par défaut, stockage faible des mots de passe, communautés SNMP par défaut, UPnP, résolveur DNS ouvert, journalisation centrale, horloge (NTP), versions TLS et algorithmes de chiffrement faibles, en-têtes HTTP, connexions sans mot de passe (`trust`) ou depuis toute adresse.

Un contrôle dont la configuration n'a pas été fournie est « non évalué », jamais « conforme ». Dans les valeurs relevées, les mots de passe, secrets et empreintes sont masqués (`***`).

## Hors ligne : import d'une sauvegarde

```
ghostd confimport -platform pfsense -host fw1 -in config.xml -out fw1.json
ghostd confimport -platform postgresql -host db1 -in postgresql.conf,pg_hba.conf -out db1.json
ghostd confaudit -in fw1.json,db1.json                    # rapport en français
ghostd confaudit -in fw1.json -format findings -out f.json   # constats pour le rapport et le cabinet
```

Fichiers attendus : MikroTik `/export` (fichier `.rsc`), pfSense `config.xml`, Cisco `show running-config`, FortiGate `show` (ou sauvegarde `.conf`), `nginx -T`.

## Collecte en ligne (SSH)

`confaudit.SSHSource` lit la configuration par SSH avec un compte en lecture seule. Ses identifiants viennent du coffre (E2).
- La commande est **fixée par GHOST** pour chaque plateforme (`/export`, `cat /conf/config.xml`, `show running-config`, `show`, `nginx -T`). L'appelant ne peut pas la choisir.
- La clé d'hôte est épinglée : une clé inconnue fait refuser la connexion.
- La connexion passe par le dialer de GHOST (contrôle du périmètre par `egress`).
- La lecture est bornée (8 Mio) et limitée dans le temps.

L'appelant est l'étape de collecte d'une évaluation autorisée : point de décision franchi et collecte journalisée avant l'appel. PostgreSQL n'est lu que par import de fichiers.

## Tests

`internal/confaudit/testdata/devices` contient, pour chaque plateforme, une configuration volontairement faible et une configuration durcie.
- La configuration faible échoue aux contrôles attendus.
- La configuration durcie les passe tous (note de 100).
- Un serveur SSH en mémoire vérifie la commande fixe et le refus d'une clé d'hôte inconnue.
- Une recherche aléatoire (fuzzing) passe sur tous les contrôles.

## Ce qui reste (laboratoire)

- Audit d'un MikroTik CHR ou d'un pfSense de laboratoire par SSH : le code est prêt, il reste à le brancher sur une évaluation avec mandat et à le tester sur le labo (sans accès réseau ici).
- Plateformes prévues mais pas encore couvertes :
  - Juniper, NX-OS, Aruba, Ubiquiti, OPNsense, Palo Alto (API), Stormshield ;
  - Proxmox, ESXi, vCenter, Hyper-V ;
  - Apache, IIS, MySQL, MariaDB, SQL Server, Asterisk.
- Les « règles jamais utilisées » demandent les compteurs de règles, absents d'une sauvegarde de configuration.
