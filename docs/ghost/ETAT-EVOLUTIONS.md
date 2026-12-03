# État des évolutions E1 à E33 (point du 27/11/2026)

> **Document historique.** Il décrit l'état du 27 novembre 2026. L'état actuel, avec ses preuves, est dans [CAPACITES.md](CAPACITES.md) (registre des capacités, mis à jour à chaque chantier).

Point fait à partir de `main` (`bbd04f9`), des branches en cours et du code lui-même : une fonction comptée « présente » existe dans le code de `main`, même si son commit ne cite pas de numéro E. Référence : [PROMPT-EVOLUTIONS.md](PROMPT-EVOLUTIONS.md) (E1 à E26), [VALIDATION-ACTIVE.md](VALIDATION-ACTIVE.md) et [integrations/CI-CD.md](integrations/CI-CD.md) (E27 à E33).

Légende : ✅ fait sur `main` · 🔄 en cours sur une branche · 🟡 en partie présent · ⬜ à faire.

## Branches en cours

| Branche | Contenu | État |
|---|---|---|
| `claude/ghost-e2-e3-inventaire` | E2/E3 : coffre, inventaire central, collecte SSH, carte, découverte continue | fusionnée |
| `claude/ghost-e20-self-security` | E20 : empreinte d'intégrité, SBOM, fuzzing de l'import d'API, test de restauration, `SECURITY.md` | fusionnée |
| `claude/ghost-e20-securite` | E20 : deux correctifs de la CI (fuzzing relancé, exécution annulée) | fusionnée |
| `claude/ghost-e4-surveillance` | E4 : ce document, flux v9/IPFIX/sFlow, détection saisonnière, séries temporelles | poussée, non fusionnée |

Les deux branches E20 se complètent sans se recouvrir : l'une touche la CI, l'autre le code.

## Premier bloc (E1 à E8)

| E | Sujet | État | Ce qui existe / ce qui manque |
|---|---|---|---|
| E1 | Tout depuis l'interface, assistants | ✅ | Assistant du premier lancement et assistants par objectif (auditer un serveur, protéger un site, surveiller le réseau, préparer NIS2) ; commandes du labo en actions de la console : bases, évaluation, autorité, mandats, contrôles web, agents, et depuis le 3 décembre coffre (secret jamais journalisé ni conservé), collecte et écoute passive. |
| E2 | Collecte automatique, coffre | ✅ | Coffre (AES-256-GCM, clé Argon2id, D69) ; collecte SSH, WinRM (HTTPS, NTLMv2), SNMPv3 (authPriv SHA-2/AES seulement), hyperviseurs Proxmox et vCenter ; chaque collecte journalisée avant connexion (3 décembre). |
| E3 | Inventaire, carte, fiches | ✅ | Inventaire central, vue Parc, carte, découverte continue ; écoute passive ARP/DHCP/mDNS/LLDP (`ghostd listen`, 3 décembre) ; table des fabricants IEEE embarquée (`internal/oui`). Séries temporelles : E4. |
| E4 | Surveillance temps réel, anomalies | 🔄 | Branche `e4` ([BLUE-SURVEILLANCE.md](BLUE-SURVEILLANCE.md)) : NetFlow v9, IPFIX, sFlow ; lignes de base saisonnières ; volume sortant, nouvelle machine, nouveau service, nouveau port sortant, balayage interne, heures inhabituelles ; séries temporelles. Manquent : interrogation SNMP (à faire avec la collecte SNMP d'E2), métriques d'agent, graphiques dans la console, essai en laboratoire. |
| E5 | Audits plus profonds, avis fournisseurs | 🟡 | Existant : fins de support (C28, C33), correspondance NVD/CPE de la veille, OSV/KEV/EPSS. Manquent : CSAF, CERT-FR, NVD en direct, détection fine des technologies web, firmware. |
| E6 | Apicu pour tout le réseau | ⬜ | Apicu protège les sites et l'hôte. Manquent : mode passerelle, filtres de protocoles, apprentissage par zone. |
| E7 | Sécurité de GHOST, console interne | 🟡 | `ghostd selfcheck`, TOTP de la console. Manquent : console d'instance séparée, surveillance des connexions à GHOST, analyse `security-audit` complète. |
| E8 | Antivirus (agent, YARA) | ⬜ | Rien : ni agent d'analyse, ni moteur YARA. |

## Deuxième bloc (E9 à E21)

| E | Sujet | État | Ce qui existe / ce qui manque |
|---|---|---|---|
| E9 | Alertes vers l'extérieur, astreinte | 🟡 | `blue/notify` : webhook signé, Slack, Teams, Telegram, SMS, e-mail, PagerDuty, file persistante, plage de silence, canal de secours. Manquent : accusé de réception et escalade, planning d'astreinte, regroupement anti-avalanche, rappels des échéances NIS2. |
| E10 | Suivi des corrections, tickets | ⬜ | Manquent : actions de correction, preuve par nouvelle évaluation, GLPI/Jira/ServiceNow. |
| E11 | PDF, tableaux de direction, tendances | 🟡 | Rapports HTML scellés (cabinet, horodatage RFC 3161). Manquent : PDF, courbes de tendance. |
| E13 | Surface exposée sur Internet | 🟡 | Veille Certificate Transparency (confiance numérique). Manque le reste de la surface. |
| E14 | Préparation aux rançongiciels | ⬜ | — |
| E16 | Réponse à incident | 🟡 | Dossiers d'investigation (D6), registre NIS2 et échéances, réponses Blue L5. Manquent : guides cochables, collecte sur la machine. |
| E17 | Vue multi-clients | 🟡 | Rattachement des analystes par organisation (D8). Manquent : vue prestataire, file d'alertes, accès d'expert limité dans le temps. |
| E18 | SSO, WebAuthn | ⬜ | TOTP seulement. |
| E19 | Plusieurs langues | ⬜ | — |
| E20 | Sécurité de GHOST (complète E7) | ✅ | Branches fusionnées : empreinte d'intégrité, SBOM, fuzzing, test de restauration, `SECURITY.md` ; CI `govulncheck`, `gosec`, `staticcheck`, fuzzing. Coffre en Argon2id (D69). Signature et révocation des versions : B2. |
| E21 | Mise à jour automatique des bases | 🟡 | `ghostd cve update` et `ghost-pkgvuln update`, manuels. Manque le service planifié et signé. |

E12 et E15 ne sont définis nulle part.

## Troisième bloc (E22 à E26)

| E | Sujet | État | Ce qui existe / ce qui manque |
|---|---|---|---|
| E22 | Audit d'architecture | ⬜ | Dépend d'E2/E3. |
| E23 | Configuration des équipements | 🟡 | Linux, Windows, cloud (AWS, Azure, GCP) et dérive. Manquent : équipements réseau, sécurité, virtualisation. |
| E24 | Audit de code source | ⬜ | — |
| E25 | Investigation numérique | 🟡 | Dossiers, artefacts scellés et chronologie (D6). Manquent : collecte par agent ou SSH, stockage chiffré des preuves. |
| E26 | Audit à blanc, certification | 🟡 | Gouvernance : déclaration d'applicabilité, annexe A, EBIOS, PSSI. Manque la gestion des preuves. |

## Bloc « validation active » (E27 à E33)

| E | Sujet | État |
|---|---|---|
| E27 | Injection SQL confirmée par le temps | ✅ |
| E28 | Import de spécifications d'API | ✅ |
| E29 | — | non défini dans les documents |
| E30 | Profils d'évaluation et CI/CD | ✅ |
| E31 | Risque métier (B-Risk) | ✅ |
| E32 | Google Cloud, dérive, DORA et SOC 2 | ✅ |
| E33 | Assistant d'explication, niveau 1 | ✅ |
