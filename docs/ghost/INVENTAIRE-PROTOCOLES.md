# Inventaire des protocoles : bases de données et SNMP

Moteurs d'inventaire en lecture seule, repris de la branche `ghost/smb-db-snmp` (commit `b23b2e8`) lors du nettoyage des branches du 22 novembre 2026. Le moteur SMB de cette branche n'a **pas** été repris : `main` avait déjà un moteur SMB plus complet ([SMB.md](SMB.md)).

## `dbaudit` — exposition des bases de données

- Technique `database-inventory`, niveau **L2**, entrée de catalogue `database-exposure-inventory`.
- Par adresse et port déclarés (`probes` : `port=kind`, kind = `mysql`, `postgresql` ou `redis`), seule l'**étape d'ouverture** du protocole a lieu :
  - MySQL : lecture du message d'accueil (version annoncée, prise en charge de TLS) ;
  - PostgreSQL : `SSLRequest` (TLS accepté ou non) ;
  - Redis : `PING` (une réponse `PONG` sans mot de passe = commandes exécutées sans authentification).
- Jamais de connexion à un compte, jamais de requête. Un port non déclaré est refusé.
- Règles : `DBAUDIT-NO-TLS` (moyenne), `DBAUDIT-NO-AUTHENTICATION` (élevée).
- MongoDB et MSSQL ne sont pas couverts.

## `snmpaudit` — communauté SNMP par défaut

- Technique `snmp-default-community-check`, niveau **L3** (campagne annoncée et approbation humaine), entrée de catalogue du même nom.
- Un seul `GET` SNMPv2c de `sysDescr.0` avec la communauté d'usine `public` par port déclaré (UDP 161) ; identifiant de requête vérifié ; jamais de `SET` ni de parcours.
- Règle : `SNMPAUDIT-DEFAULT-COMMUNITY` (élevée).
- **Limite connue** : sous `-engine-isolation=required`, seules les connexions TCP sont transmises au processus isolé. Un moteur UDP ne peut donc pas s'y exécuter et **échoue fermé**. `snmpaudit` ne fonctionne pour l'instant qu'en `degraded` ou `off`. Suite prévue : un relais de datagrammes mesuré dans le protocole d'isolation.

## Socle commun

`internal/engines/netinv` a été étendu (connexions par sonde, contrôle des paramètres, justification, utilitaires BER dans `netinv/ber.go`, aide aux tests `netinv/netinvtest`).
