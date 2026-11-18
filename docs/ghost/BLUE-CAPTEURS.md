# GHOST — module blue : capteurs authentifiés (syslog sur TLS mutuel)

*Ajout de novembre 2026 (§4.1 du rapport, décision [D53](../DECISIONS.md)). Complète [BLUE-CONNECTEURS.md](BLUE-CONNECTEURS.md).*

## 1. Choix : des agents existants, pas d'agent GHOST

GHOST n'installe pas d'agent sur les postes. Les postes et serveurs utilisent un agent de collecte maintenu par ailleurs :
- **Fluent Bit** ;
- ou **OpenTelemetry Collector**.

Ces agents savent déjà lire les journaux Windows et Linux, garder les évènements sur disque pendant une coupure, puis les renvoyer dans l'ordre.

GHOST, lui, reçoit sur une écoute **syslog sur TLS mutuel**. Il n'ajoute aucune fonction d'action à distance : un capteur ne fait que livrer des évènements.

| Exigence du rapport (§4.1.1) | Où elle est tenue |
|---|---|
| identité propre et certificat renouvelable par capteur | certificat client émis par l'autorité choisie par l'administrateur ; identité = premier nom DNS du certificat (sinon son nom commun) |
| communications chiffrées et authentifiées | TLS 1.2 au minimum, certificat client obligatoire et vérifié (chaîne, validité, usage « authentification client ») |
| mise en attente locale pendant une coupure, transmission ordonnée | file disque de l'agent (Fluent Bit `storage.type filesystem`, OpenTelemetry `file_storage`) |
| horodatage, source, identifiant, version de schéma | format d'évènement GHOST v1 ([BLUE-SOCLE.md](BLUE-SOCLE.md) §2), plus l'attribut `sensor` |
| doublons et désordre | dédoublonnage du collecteur ([BLUE-SOCLE.md](BLUE-SOCLE.md) §6) ; fenêtres sur l'heure de réception |
| capteurs silencieux | alerte `ghost.source.silent` ([BLUE-DETECTION.md](BLUE-DETECTION.md) §5) |
| pas de droits d'administration globaux | l'agent ne lit que des journaux ; GHOST ne lui envoie rien |
| mises à jour signées, progressives, annulables | celles de l'agent choisi, par le gestionnaire de paquets du client (hors de GHOST) |

## 2. Côté GHOST

Les variables d'environnement suivantes sont lues au démarrage. Elles ne contiennent que des chemins, jamais de secret dans Git :

```sh
GHOST_BLUE_SYSLOG_SOURCE=siem-relay          # source déclarée dans world.json
GHOST_BLUE_SYSLOG_PROTOCOL=tls
GHOST_BLUE_SYSLOG_LISTEN=0.0.0.0:6514
GHOST_BLUE_SYSLOG_ALLOW=10.0.0.0/8           # adresses autorisées (défense en profondeur)
GHOST_BLUE_SYSLOG_TLS_CERT=/etc/ghost/tls/server.crt
GHOST_BLUE_SYSLOG_TLS_KEY=/etc/ghost/tls/server.key
GHOST_BLUE_SYSLOG_TLS_CLIENT_CA=/etc/ghost/tls/sensors-ca.crt
GHOST_BLUE_SYSLOG_SENSORS=fw1.acme.example,web1.acme.example
```

Une connexion est acceptée seulement si ces quatre conditions sont réunies :
- le certificat est émis par l'autorité des capteurs ;
- il est en cours de validité ;
- il est prévu pour l'authentification client ;
- son identité figure dans `GHOST_BLUE_SYSLOG_SENSORS`.

L'adresse doit en plus être autorisée. Tout refus est compté (`refused_sender`), et rien n'est lu sur une connexion refusée. Les messages sont lus en cadrage RFC 6587 (comptage d'octets, ou une ligne par message). Chaque évènement reçoit l'attribut `sensor` avec l'identité vérifiée : il reste rattaché au capteur qui l'a livré, quel que soit l'hôte qu'il annonce.

**Retirer un capteur** : l'enlever de la liste, puis redémarrer. Aucune liste de révocation n'est téléchargée. **Renouveler** : émettre un nouveau certificat avec la même identité.

## 3. Côté poste : exemples

Fluent Bit (extrait). Le répertoire de stockage garde les évènements pendant une coupure :

```ini
[SERVICE]
    storage.path              /var/lib/fluent-bit/buffer
[INPUT]
    Name                      systemd
    storage.type              filesystem
[OUTPUT]
    Name                      syslog
    Match                     *
    Host                      ghost.acme.example
    Port                      6514
    Mode                      tls
    Syslog_Format             rfc5424
    tls                       on
    tls.verify                on
    tls.ca_file               /etc/fluent-bit/ghost-server-ca.crt
    tls.crt_file              /etc/fluent-bit/fw1.crt
    tls.key_file              /etc/fluent-bit/fw1.key
```

OpenTelemetry Collector : l'exportateur `syslog` (distribution *contrib*), en `protocol: rfc5424`, avec un bloc `tls` (`ca_file`, `cert_file`, `key_file`) et une file persistante (`sending_queue` avec l'extension `file_storage`).

Ces extraits sont indicatifs. Vérifiez les noms d'options dans la documentation de la version déployée de l'agent.

## 4. Limites

- Une identité déclarée peut livrer des évènements sur n'importe quel hôte : c'est voulu, car un relais en transmet plusieurs. L'attribut `sensor` permet de vérifier après coup qui a livré quoi.
- La révocation passe par la liste des capteurs. GHOST ne télécharge ni liste de révocation ni réponse OCSP : il fonctionne hors connexion.
- La file disque, l'ordre de transmission et les mises à jour signées dépendent de l'agent choisi. GHOST ne les teste pas.

## 5. Tests

`internal/blue/connect/tls_test.go`. L'autorité et les certificats sont générés à l'exécution : aucune clé n'est dans Git.
- Un capteur valide livre, et l'évènement porte son identité.
- Sont refusés, comptés, et ne livrent rien : un certificat expiré, un certificat d'une autre autorité, un capteur non déclaré, un certificat sans usage client, l'absence de certificat, une connexion TCP en clair.
- Une configuration incomplète est refusée : pas de TLS, pas de capteurs, certificat client facultatif, identité invalide, variables partielles.
