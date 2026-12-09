# Conformité NIS2 — Labo GHOST, au 2026-12-09

Empreinte du rapport : `32de9796a61de2befb0e3d2121c20693dfa5e70d48227af211535f8181ba8ae1` (mêmes entrées et même date : même empreinte).

Couverts : 0 · partiels : 5 · écarts : 0 · non évalués : 5

Nature des preuves : *observée* (lue par GHOST), *déclarée* (réponse du client), *import tiers* (attestation d'un tiers), *estimation* (jugement).

## NIS2-21-2-a — Politiques d'analyse des risques et de sécurité des systèmes d'information

Statut : **non évalué** · propriétaire : non désigné · période : —


Lacunes :
- aucun propriétaire désigné
- aucune preuve

## NIS2-21-2-b — Gestion des incidents

Statut : **partiel** · propriétaire : RSSI · période : 2026-12-08 → 2026-12-08

- ✘ [observée] PC-COMPTA-01 : Journalisation des scripts PowerShell — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✔ [observée] PC-DIRECTION : Journalisation des scripts PowerShell — revue de configuration PC-DIRECTION, 2026-12-08T19:00:00Z

Lacunes :
- PC-COMPTA-01 : Journalisation des scripts PowerShell

## NIS2-21-2-c — Continuité des activités : sauvegardes, reprise après sinistre, gestion de crise

Statut : **non évalué** · propriétaire : DSI · période : —


Lacunes :
- aucune preuve

## NIS2-21-2-d — Sécurité de la chaîne d'approvisionnement

Statut : **non évalué** · propriétaire : non désigné · période : —


Lacunes :
- aucun propriétaire désigné
- aucune preuve

## NIS2-21-2-e — Sécurité de l'acquisition, du développement et de la maintenance, y compris le traitement des vulnérabilités

Statut : **partiel** · propriétaire : non désigné · période : 2026-12-08 → 2026-12-08

- ✘ [observée] PC-COMPTA-01 : Mises à jour Windows installées depuis moins de 35 jours — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✔ [observée] PC-DIRECTION : Mises à jour Windows installées depuis moins de 35 jours — revue de configuration PC-DIRECTION, 2026-12-08T19:00:00Z
- ✔ [observée] srv-sauvegarde : Protection mémoire ASLR complète — revue de configuration srv-sauvegarde, 2026-12-08T16:00:00Z
- ✔ [observée] srv-web-01 : Protection mémoire ASLR complète — revue de configuration srv-web-01, 2026-12-08T22:00:00Z
- ✘ [observée] PC-COMPTA-01 : Exécution automatique des clés USB désactivée — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✔ [observée] PC-COMPTA-01 : Protection antivirus en temps réel active — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✘ [observée] PC-COMPTA-01 : Protection de la mémoire des identifiants (LSA) activée — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✔ [observée] PC-DIRECTION : Exécution automatique des clés USB désactivée — revue de configuration PC-DIRECTION, 2026-12-08T19:00:00Z
- ✔ [observée] PC-DIRECTION : Protection antivirus en temps réel active — revue de configuration PC-DIRECTION, 2026-12-08T19:00:00Z
- ✔ [observée] PC-DIRECTION : Protection de la mémoire des identifiants (LSA) activée — revue de configuration PC-DIRECTION, 2026-12-08T19:00:00Z

Lacunes :
- aucun propriétaire désigné
- PC-COMPTA-01 : Mises à jour Windows installées depuis moins de 35 jours
- PC-COMPTA-01 : Exécution automatique des clés USB désactivée
- PC-COMPTA-01 : Protection de la mémoire des identifiants (LSA) activée

## NIS2-21-2-f — Évaluation de l'efficacité des mesures

Statut : **non évalué** · propriétaire : non désigné · période : —


Lacunes :
- aucun propriétaire désigné
- aucune preuve

## NIS2-21-2-g — Cyberhygiène de base et formation

Statut : **non évalué** · propriétaire : non désigné · période : —


Lacunes :
- aucun propriétaire désigné
- aucune preuve

## NIS2-21-2-h — Cryptographie et chiffrement

Statut : **partiel** · propriétaire : non désigné · période : 2026-12-08 → 2026-12-08

- ✘ [observée] PC-COMPTA-01 : Disque système chiffré (BitLocker) — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✔ [observée] PC-DIRECTION : Disque système chiffré (BitLocker) — revue de configuration PC-DIRECTION, 2026-12-08T19:00:00Z

Lacunes :
- aucun propriétaire désigné
- PC-COMPTA-01 : Disque système chiffré (BitLocker)

## NIS2-21-2-i — Sécurité des ressources humaines, contrôle d'accès et gestion des actifs

Statut : **partiel** · propriétaire : non désigné · période : 2026-12-08 → 2026-12-08

- ✔ [observée] srv-sauvegarde : Connexion SSH par mot de passe désactivée (clés uniquement) — revue de configuration srv-sauvegarde, 2026-12-08T16:00:00Z
- ✔ [observée] srv-sauvegarde : Connexion SSH directe de root interdite — revue de configuration srv-sauvegarde, 2026-12-08T16:00:00Z
- ✔ [observée] srv-sauvegarde : Seul root a les pleins pouvoirs (UID 0) — revue de configuration srv-sauvegarde, 2026-12-08T16:00:00Z
- ✘ [observée] srv-web-01 : Connexion SSH par mot de passe désactivée (clés uniquement) — revue de configuration srv-web-01, 2026-12-08T22:00:00Z
- ✘ [observée] srv-web-01 : Connexion SSH directe de root interdite — revue de configuration srv-web-01, 2026-12-08T22:00:00Z
- ✔ [observée] srv-web-01 : Seul root a les pleins pouvoirs (UID 0) — revue de configuration srv-web-01, 2026-12-08T22:00:00Z
- ✔ [observée] PC-COMPTA-01 : Peu d'administrateurs locaux sur la machine — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✔ [observée] PC-DIRECTION : Peu d'administrateurs locaux sur la machine — revue de configuration PC-DIRECTION, 2026-12-08T19:00:00Z

Lacunes :
- aucun propriétaire désigné
- srv-web-01 : Connexion SSH par mot de passe désactivée (clés uniquement)
- srv-web-01 : Connexion SSH directe de root interdite

## NIS2-21-2-j — Authentification multifacteur et communications sécurisées

Statut : **partiel** · propriétaire : non désigné · période : 2026-12-08 → 2026-12-08

- ✔ [observée] srv-sauvegarde : Pare-feu local actif — revue de configuration srv-sauvegarde, 2026-12-08T16:00:00Z
- ✔ [observée] srv-sauvegarde : Le serveur ne route pas le trafic des autres — revue de configuration srv-sauvegarde, 2026-12-08T16:00:00Z
- ✘ [observée] srv-web-01 : Pare-feu local actif — revue de configuration srv-web-01, 2026-12-08T22:00:00Z
- ✘ [observée] srv-web-01 : Le serveur ne route pas le trafic des autres — revue de configuration srv-web-01, 2026-12-08T22:00:00Z
- ✘ [observée] PC-COMPTA-01 : Pare-feu Windows actif sur tous les profils — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✘ [observée] PC-COMPTA-01 : Bureau à distance avec authentification préalable (NLA) — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✘ [observée] PC-COMPTA-01 : Signature des échanges SMB exigée — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✘ [observée] PC-COMPTA-01 : Ancien protocole SMBv1 désactivé — revue de configuration PC-COMPTA-01, 2026-12-08T21:00:00Z
- ✔ [observée] PC-DIRECTION : Pare-feu Windows actif sur tous les profils — revue de configuration PC-DIRECTION, 2026-12-08T19:00:00Z
- ✔ [observée] PC-DIRECTION : Signature des échanges SMB exigée — revue de configuration PC-DIRECTION, 2026-12-08T19:00:00Z
- ✔ [observée] PC-DIRECTION : Ancien protocole SMBv1 désactivé — revue de configuration PC-DIRECTION, 2026-12-08T19:00:00Z

Lacunes :
- aucun propriétaire désigné
- srv-web-01 : Pare-feu local actif
- srv-web-01 : Le serveur ne route pas le trafic des autres
- PC-COMPTA-01 : Pare-feu Windows actif sur tous les profils
- PC-COMPTA-01 : Bureau à distance avec authentification préalable (NLA)
- PC-COMPTA-01 : Signature des échanges SMB exigée
- PC-COMPTA-01 : Ancien protocole SMBv1 désactivé

