# GHOST — registre des capacités

*Chantier A5 de la [feuille de route](FEUILLE-DE-ROUTE-2027.md). État au 18 décembre 2026, branche `main`. La console affiche le même état en tête de chaque page (pastille « essayé en réel », « testé en laboratoire », « simulé », « partiel » ou « non disponible ») : les deux doivent rester d'accord.*

Ce registre dit, pour chaque capacité de GHOST, **ce qui est vraiment prouvé**. Il fait foi sur les autres documents en cas de désaccord : plusieurs documents anciens (avant le 28 novembre 2026) décrivent un état dépassé, et ils le signalent maintenant en tête. Toute promesse commerciale doit pouvoir s'appuyer sur une ligne marquée ✅ (principe 10 du plan directeur : pas de revendication sans preuve).

## Légende

| Repère | Signification |
|---|---|
| ✅ **réel** | essayé en conditions réelles : vrais programmes, vrais systèmes en face (labo du conteneur ou VM de Samuel). La preuve dit quand et où. |
| 🧪 **tests** | prouvé par des tests automatiques, ou contre un simulateur fidèle de l'API d'en face ; pas encore essayé contre le vrai système |
| 🟡 **partiel** | existe, avec un manque connu (indiqué) |
| 🔬 **expérimental** | sur une branche non fusionnée, ou derrière une option de laboratoire |
| ⬜ **absent** | n'existe pas ; le chantier qui l'apporte est indiqué |

« Mode » indique si la capacité **agit vraiment** (réel) ou **simule** (rien n'est changé chez le client). Les preuves renvoient aux rapports de `docs/ghost/rapports/`, au banc de pannes ([PANNES.md](PANNES.md)) ou aux tests du code.

## Les deux consoles (à ne pas confondre)

| Programme | Ce que c'est | Accès |
|---|---|---|
| **`ghost-console`** | **la console de GHOST** : 7 espaces (Accueil, Évaluer, Résultats, Surveiller, Agir, Conformité, Administration), comptes et rôles, mot de passe et TOTP, clés physiques, connexion par l'annuaire, HTTPS, Apicu devant elle ([CONSOLE.md](CONSOLE.md)) | à distance, multi-utilisateurs |
| `ghostd web` | ancienne vue locale de développement, en lecture seule par défaut, sans comptes | `127.0.0.1` seulement ; **pas pour un client** |

Les documents qui parlent d'une « console en lecture seule, sans comptes » décrivent `ghostd web`, pas `ghost-console`.

## 1. Socle : contrôle, preuve, sécurité de GHOST

| Capacité | État | Mode | Commande ou écran | Rôle | Preuve | Limites |
|---|---|---|---|---|---|---|
| Point de décision (Cedar), mandats signés par le client | ✅ réel | réel | `ghostd`, Évaluer › Mandats | admin publie | campagne Red du 28/11 | — |
| Niveaux L1 à L5, campagne annoncée, L5 réservé à la préproduction (D57) | ✅ réel | réel | Évaluer › Campagnes | analyste | labo permanent, 02/12 (L2 à L5 au navigateur, rapport C1) ; campagne Red du 28/11 (L5 production refusé) | clause D57 à faire relire par un avocat |
| Demande incomplète refusée à la soumission (D61) | ✅ réel | — | Évaluer › Campagnes | analyste | rapport C10, essai du 02/12 | — |
| Refus expliqués : cause, prochaine étape, personne à contacter ; refus fréquents de ghostd rendus en français | 🧪 tests | — | toute la console | — | `TestExplainError` (18/12) | un refus de ghostd non répertorié reste présenté avec son texte d'origine (en anglais), introduit en français |
| Approbations : 1 en L3 ; 2 signées hors ligne en L4 et L5, dont le client | ✅ réel | — | Évaluer › Approbations, `ghostd approval sign` | approbateur | campagne Red du 28/11 | signature en ligne de commande (C4 : clé physique) |
| Jetons d'exécution à usage unique, débit borné (D60, D62) | ✅ réel | — | — | — | rapports C2, C11 ; blocage Nginx du 28/11 | — |
| Arrêt d'urgence (mandat, organisation, instance) | ✅ réel | réel | bouton ARRÊT D'URGENCE | signataire client, admin d'instance | campagne Red du 28/11 | — |
| Registre d'audit signé, vérifiable hors ligne | ✅ réel | — | Administration › Journal, `ghost-verify` | lecteur | banc de pannes P1 à P5 (02/12) | clé du registre logicielle (D11) |
| Refus si le journal ne peut pas s'écrire (fail closed) | ✅ réel | — | — | — | banc de pannes P1, P5b (02/12) | reprise par redémarrage après une erreur grave |
| Registre altéré détecté, ghostd refuse de démarrer | ✅ réel | — | `ghost-verify`, `ghostd serve` | — | banc de pannes P3 (02/12) | — |
| Identités liées aux comptes Linux (`local_users`) | 🧪 tests | — | `world.json` | — | `TestServerAuthenticatesLocalUsersOnSharedSocket` | sans `local_users`, identités déclarées (labo) |
| Délégation de la console à ghostd (`console_delegates`) | 🧪 tests | — | `world.json` | — | tests `ctl` | — |
| Isolation des moteurs (processus sans réseau) | 🧪 tests | — | `ghostd serve` | — | [ISOLATION.md](ISOLATION.md) ; sonde de disponibilité corrigée en C12 (confinement complet) | mode `degraded` sans isolation (labo) ; sonde non essayée sous AppArmor (Ubuntu 24.04) : **essai réel en attente d'une machine Ubuntu 24.04** |
| Auto-vérification et empreinte d'intégrité | ✅ réel | — | `ghostd selfcheck`, `ghostd integrity` | — | VM de Samuel le 28/11 | — |
| Versions signées, provenance, reconstruction identique, révocation (D67) | ✅ réel | — | `ghostd release …` | propriétaire | rapport B2 (flux rejoué localement le 02/12) | flux jamais exécuté sur GitHub (S1) |
| Compilation pour Windows (console, Apicu, hub, enforce, ghostd, agent) | 🧪 tests | — | — | — | rapports C9, C5 | lancement réel sous Windows non fait |
| Modèle de menace par composant | ✅ fait | — | [THREAT-MODEL.md](THREAT-MODEL.md) | — | rapport B1 | relecture indépendante à faire |

## 2. Console et accès

| Capacité | État | Mode | Commande ou écran | Rôle | Preuve | Limites |
|---|---|---|---|---|---|---|
| Comptes, rôles (lecteur, analyste, admin), mot de passe et TOTP | ✅ réel | — | `ghost-console init`, `user-add` | admin | VM de Samuel (28/11) | — |
| Clés physiques et clés d'accès (WebAuthn) | 🧪 tests | — | Préférences › Enregistrer une clé | tous | authentificateur virtuel dans un vrai navigateur (28/11) | **vraie YubiKey non essayée** |
| Connexion par l'annuaire, OIDC | ✅ réel | — | page de connexion | selon les groupes | Keycloak 26.0.7, 28/11 (analyste admis ; sans groupe et admin sans clé refusés) | Entra ID non essayé |
| Connexion par l'annuaire, SAML | 🧪 tests | — | page de connexion | selon les groupes | `TestSAMLLogin` | jamais essayé contre un vrai fournisseur |
| Apicu devant la console | ✅ réel | réel | — | — | essais du 28/11 | — |
| Console d'instance séparée | 🧪 tests | — | `-instance-addr` | admin d'instance | [CONSOLE-INSTANCE.md](CONSOLE-INSTANCE.md) | — |
| Compte de secours (journalisé, signalé) | 🧪 tests | — | `ghost-console break-glass` | admin | tests `console` | — |
| 7 espaces, palette Ctrl+K, préférences, parc 3D | ✅ réel | — | toute la console | — | parcours au navigateur, 28/11 (28 onglets sans erreur) | — |
| Langues (fr, en, de, es, it) | 🟡 partiel | — | Préférences | — | `TestNoUntranslatedText` | messages du serveur traduits ; une partie des libellés de l'interface (JavaScript) n'existe qu'en français ; les refus de ghostd non répertoriés restent en anglais |
| Parcours utilisateur complet sur une installation réelle (.deb) : collecte SSH, vulnérabilités, agent Apicu, comptes, code source, niveau 3 | ✅ réel | réel | Assistant, Résultats, Évaluer | admin, analyste, approbateur | labo « user audit on a real installation », GitHub Actions, 18/12 : 0 échec | — |

## 3. Red : évaluation de sécurité autorisée

| Capacité | État | Mode | Commande ou écran | Rôle | Preuve | Limites |
|---|---|---|---|---|---|---|
| Découverte réseau L2 (`discovery`) | ✅ réel | réel | Évaluer › Campagnes | analyste | campagne Red 28/11 ; banc de pannes | TCP seulement (UDP : B46) |
| Plages de ports, balayage complet par lots (D62) | 🧪 tests | réel | `ports=1-65535` | analyste | rapport C11 (4 lots réels) | balayage complet de bout en bout non mené |
| Versions des services (`fingerprint`) | 🧪 tests | réel | Évaluer › Campagnes | analyste | tests moteurs | — |
| Ressources exposées L3 (`active`) | 🧪 tests | réel | Évaluer › Campagnes | analyste + 1 approbation | tests moteurs ; essai C10 (refus à la soumission) | — |
| Contrôles web L3 (`webcheck`) | ✅ réel | réel | Évaluer › Campagnes ; Assistant (préparer, présenter, approuver, lancer) | analyste + 1 approbation | campagne Red 28/11 (8 constats) ; parcours console complet sur installation réelle, 18/12 (14 constats) | sans session connectée (B43) |
| Preuve sans dommage L5 (injection SQL par délai) | ✅ réel | réel | `sqltime_params=…` | 2 approbations signées | campagne Red 28/11, préproduction | sans session connectée (B43) |
| Modification réversible L5 (`remediate`) depuis la console | ✅ réel | réel | Évaluer › Campagnes, moteur `remediate` | 2 approbations signées | labo permanent, 04/12 (rapport C12) : demande au navigateur, plan de retour arrière rédigé par ghostd, double approbation, exécution contre le Nginx du labo | le labo ne contient pas de cible qui accepte la modification : seul le refus (405) est essayé en réel |
| Évaluation des API (OpenAPI) | 🧪 tests | réel | `ghostd apispec` | analyste | [VALIDATION-ACTIVE.md](VALIDATION-ACTIVE.md) | — |
| Tests applicatifs L3 (accès aux données d'autrui, CORS, en-tête Host, NTLM, interactions hors bande) | 🔬 expérimental | réel | moteur `webactive` | — | branche de Claude-C : se fusionne, tests verts (02/12) | non relue ; collecteur hors bande à examiner (THREAT-MODEL 5.13) |
| Import d'outils tiers (Trivy, ZAP, Nuclei) | 🧪 tests | — | `ghost-toolimport` | analyste | [INTEGRATIONS-OUTILS.md](INTEGRATIONS-OUTILS.md) | — |
| Découverte UDP (DNS, NTP, NetBIOS, SNMPv3 sans identifiant, SSDP, mDNS) | 🟡 partiel | réel | moteur `udpdiscovery` (L2) | analyste | essai réel du 02/12, sans isolation (rapport B46) | **pas encore en mode isolé (production)** : B49 |
| Balayage de grandes plages d'adresses (tranches de 64) | ✅ réel | réel | balayage par lots | analyste | `/23` en deux tranches, 02/12 (rapport B46) | — |
| Lecture d'Active Directory (LDAPS, en direct) | ✅ réel | lecture seule | `ghostd` collecteur `directory` | analyste | labo « live Active Directory reading » (vrai contrôleur Samba AD), GitHub Actions, 18/12 | Active Directory Microsoft non essayé |
| Évaluation web connectée, collecteurs Entra/cloud en direct, bases de données | ⬜ absent | — | — | — | — | B43, B44, B45 |

## 4. Audits

| Capacité | État | Mode | Commande ou écran | Rôle | Preuve | Limites |
|---|---|---|---|---|---|---|
| Configuration d'équipements (Cisco IOS, MikroTik, pfSense, Fortigate, Nginx, PostgreSQL) | ✅ réel | lecture seule | `ghostd confimport` puis `confaudit` | analyste | Cisco IOS volontairement faible, 28/11 (15 non-conformités) | à partir d'un export de configuration |
| Configuration Linux, Windows, Active Directory | 🟡 partiel | lecture seule | scripts `collect-*.ps1`, `collect-linux.sh` | analyste | [AUDIT-CONFIGURATION.md](AUDIT-CONFIGURATION.md) | scripts lancés à la main (A9 : agent Windows) |
| Audit de machine | ✅ réel | lecture seule | `ghostd host-audit` | analyste | conteneur de labo, 28/11 | — |
| Audit de code (faiblesses, secrets, dépendances) | ✅ réel | lecture seule | `ghostd codeaudit`, Résultats › Code source (dépôt d'archive) | analyste | projet d'essai, 28/11 ; dépôt d'archive par la console, installation réelle, 18/12 | analyse sans exécution |
| Cloud GCP et dérive ; AWS et Azure par export | 🟡 partiel | lecture seule | `ghostd confaudit` | analyste | [AUDIT-CONFIGURATION.md](AUDIT-CONFIGURATION.md) | connecteurs en direct : B11 |
| Vulnérabilités des machines relevées (base OSV d'une distribution) | ✅ réel | lecture seule | Assistant › « Télécharger la base d'une distribution », Résultats › Vulnérabilités | admin, lecteur | labo « user audit », 18/12 (Ubuntu 24.04 : 6 682 vulnérabilités, 255 corrigeables) | — |
| Bases KEV, EPSS, distributions (éditeur signé, sinon sources officielles) | ✅ | — | Assistant › « Mettre à jour les bases » | admin | tests `updater` | sans éditeur, téléchargement direct depuis CISA, EPSS et OSV, vérifié puis scellé par une clé locale ; la console affiche la date du dernier relevé de base |
| Architecture, organisation, audit à blanc, gouvernance | 🧪 tests | — | `ghostd archaudit`, `orgaudit`, `ghost-gouvernance` | analyste | docs AUDIT-* | — |
| Préparation aux rançongiciels | 🧪 tests | — | console | analyste | [RANCONGICIELS.md](RANCONGICIELS.md) | — |
| Surface exposée sur Internet | 🧪 tests | lecture | console | analyste | [SURFACE-EXPOSEE.md](SURFACE-EXPOSEE.md) | — |

## 5. Blue : surveillance, détection, réponse

| Capacité | État | Mode | Commande ou écran | Rôle | Preuve | Limites |
|---|---|---|---|---|---|---|
| Ingestion d'évènements, détection, alertes | ✅ réel | — | `ghostd blue ingest`, Surveiller › Alertes | lecteur | campagne Blue 28/11 (60 échecs → 2 alertes) | — |
| Connecteurs (syslog TLS, Windows via Winlogbeat ou NXLog, CloudTrail, Zeek, NetFlow) | 🧪 tests | — | [BLUE-CONNECTEURS.md](BLUE-CONNECTEURS.md) | — | tests `connect` | reprise générique : B9 ; rotation sans perte faite en A4 (voir ligne suivante) |
| Santé et fraîcheur des sources (dernier évènement, retard, débit, refus, quarantaine, erreurs du connecteur ; source muette jamais couverte ; compteurs persistants) | ✅ réel | lecture | `ghostd blue sources`, `GET /api/blue/sources/health` (écran : C6) | lecteur | [rapport A4](rapports/A4.md) : ghostd réel, connecteur fichier, `logrotate`, silence, arrêt et redémarrage, 03/12 | coupure de 24 h simulée par horloge ; `copytruncate` peut perdre des lignes ; pas d'écran console avant C6 |
| Astreinte (page, « Je prends ») | ✅ réel | — | Surveiller › Astreinte | analyste | campagne Blue 28/11 | exige un canal joignable |
| Courriel d'alerte (STARTTLS obligatoire) | ✅ réel | — | — | — | relais STARTTLS, 28/11 ; objet vérifié par le labo (`smtp.subject`), 04/12 (rapport C12) | — |
| Webhook, Slack, Teams, Telegram, SMS, PagerDuty, Signal | 🧪 tests | — | [ASTREINTE.md](ASTREINTE.md) | — | tests `notify` | aucun essai réel (C7) |
| Réponse « bloquer une adresse » : soumettre, 2 approbations signées, appliquer, lever | ✅ réel | réel | Surveiller › Réponses | analyste, approbateurs | 28/11 : vrai Nginx par `ghost-enforce` ; **rejoué au navigateur dans le labo permanent le 02/12** (rapport C1 : alerte, réponse, 403, levée, 200) | — |
| Pont d'application : Nginx | ✅ réel | réel | `ghost-enforce` | — | 28/11 | piège `return` de Nginx ([BLUE-WAF.md](BLUE-WAF.md)) |
| Pont d'application : nftables | ✅ réel | réel | `ghost-enforce` | — | rapport C3 (noyau réel, espace réseau jetable) | — |
| Pont d'application : Cloudflare | 🧪 tests | réel | `ghost-enforce` | — | simulateur | compte de test à fournir |
| Pont d'application : MikroTik (RouterOS v7, liste d'adresses dédiée) | ✅ réel | réel | `ghost-enforce` | — | rapport A3 : vrai RouterOS CHR 7.16, 03/12 (blocage IPv4 et IPv6 confirmé par relecture, idempotence, levée sur demande et à l'échéance, mauvais mot de passe refusé au démarrage, appareil muet refusé) | RouterOS joint à travers un relais TLS de labo (sa propre configuration HTTPS non essayée) |
| Pont d'application : OPNsense, pfSense (REST API v2), Fortigate | 🧪 tests | réel | `ghost-enforce` | — | rapport A3 : simulateurs des API documentées (relecture, idempotence, 401, liste absente, délai, appareil qui acquitte sans appliquer) | **essai réel en attente d'un équipement** (OPNsense en VM possible) |
| Autres réponses (session, compte, isolation de poste) | 🟡 partiel | simulé par défaut | Surveiller › Réponses | — | tests `respond` | exécuteurs réels : B24, B25 |
| Arrêt et reprise de toutes les réponses | ✅ réel | — | Surveiller › Réponses | analyste, admin | campagne Blue 28/11 | — |
| Chasse, dossiers, investigation, recherche | 🧪 tests | — | Surveiller | analyste | docs BLUE-* | corrélation en incidents : B17, B18 |
| Couverture MITRE ATT&CK datée, vérifiée contre la version publiée | ✅ réel | — | `ghostd attack-coverage -stix` | — | ATT&CK v20.1, 02/12 (rapport B48) | correspondance, pas mesure de détection (B16) |
| Assistant d'explication (sans action) | 🧪 tests | — | console | — | [BLUE-ASSISTANT.md](BLUE-ASSISTANT.md) | — |

## 6. Agents et protection

| Capacité | État | Mode | Commande ou écran | Rôle | Preuve | Limites |
|---|---|---|---|---|---|---|
| Apicu : protection d'un site web (8 couches, WAF) | ✅ réel | réel | `ghost-apicu` | — | 28/11 : 5 attaques bloquées, trafic normal admis, attaquant banni | — |
| Apicu : création et installation depuis la console | ✅ réel | réel | action « Créer et installer un agent Apicu » | admin | labo permanent, 02/12 (agent créé dans la console, politique signée, injection refusée, évènement remonté) ; 28/11 (deux défauts corrigés le même jour) | — |
| Apicu : passerelle réseau, filtre DNS | 🧪 tests | réel | [APICU-PASSERELLE.md](APICU-PASSERELLE.md) | — | tests `apicu` | — |
| Agent de poste : analyse de fichiers, intégrité | 🧪 tests | réel | `ghost-agent` | — | [AGENT-ANALYSE.md](AGENT-ANALYSE.md) | Linux essayé ; Windows : compilation seulement |
| Agent : aucune détection sans trace, file durable (D63) | ✅ réel | — | `ghost-agent` | — | rapport A1 (disque plein essayé) | — |
| Agent : ordres vérifiés par les signatures des approbateurs (D64) | 🧪 tests | réel | `ghost-agent order` | — | rapport A2 | ordres préparés à la main (pas depuis la console) |
| Enrôlement des agents depuis la console (jeton à usage unique, certificat client, D68) | ✅ réel | — | Administration › Agents des postes, `ghost-agent enroll` | admin | rapport A9 : essai Linux du 02/12 (jeton créé au navigateur, enrôlement, rejeu refusé, détection reçue par Blue sous l'identité enrôlée) | renouvellement et révocation : B6 |
| Agent Windows : service, journaux d'évènements natifs, inventaire sans PowerShell (A9) | 🧪 tests | — | `ghost-agent install`, `deploy/windows/install-agent.ps1` | admin du poste | rapport A9 : conversion testée sur des évènements types, compilation Windows | **essai réel en attente du poste Windows de Samuel** (procédure dans le rapport A9) |
| Télémétrie de poste (processus, réseau), intégration EDR | ⬜ absent | — | — | — | — | B5, B25 |

## 7. Conformité, rapports, exploitation

| Capacité | État | Mode | Commande ou écran | Rôle | Preuve | Limites |
|---|---|---|---|---|---|---|
| Rapports scellés, rapport cabinet, horodatage RFC 3161 | 🧪 tests | — | Conformité | lecteur | [RAPPORT-SCELLE.md](RAPPORT-SCELLE.md) | — |
| Rapports PDF, tableaux de direction, tendances | 🧪 tests | — | Conformité | lecteur | [RAPPORTS-DIRECTION.md](RAPPORTS-DIRECTION.md) | — |
| NIS2, DORA, SOC 2, gouvernance | 🟡 partiel | — | `ghost-nis2`, Conformité | analyste | docs | preuves par contrôle : B33. **Aide à rassembler des preuves, jamais une certification** (la console l'indique sur chaque référentiel) |
| Suivi des corrections, nouveau test après correction | 🧪 tests | — | Agir › « Retester » | analyste | `TestRetestProvesACorrection` (rapport B47) | essai réel à faire ; le cycle complet (échéances, exceptions) : B28 |
| Multi-clients (analystes par organisation) | 🟡 partiel | — | [EQUIPE-MULTICLIENTS.md](EQUIPE-MULTICLIENTS.md) | — | tests `ctl` | isolation complète : B36 |
| Mise à jour signée des bases | 🧪 tests | — | `ghost-updater` | — | tests `updater` | — |
| Sauvegarde et test de restauration | 🧪 tests | — | `ghost-backup.sh`, `ghost-restore-test.sh` | — | [EXPLOITATION-REPRISE.md](EXPLOITATION-REPRISE.md) | — |
| Installation sur une VM Linux (services systemd) | ✅ réel | — | `scripts/install-ghost-labo.sh` | — | VM de Samuel, 25 et 28/11 | installation en une commande : ligne suivante |
| Installation en une commande (Debian 12, Ubuntu 24.04) : comptes, systemd, certificat, console, premier administrateur, pare-feu de l'hôte, sauvegarde quotidienne, empreinte (A7) | ✅ réel | — | `ghost/deploy/install.sh` (`--dry-run`, `--record-current`) | root | conteneurs systemd Debian 12 et Ubuntu 24.04, 05/12 : 26 contrôles sur 26 (`ghost/labo/installation-systemd.sh`, rapport A7) | essai sur machine virtuelle ou serveur physique à faire ; Debian 12 essayé sur l'image `kindest/node` (miroirs Debian inaccessibles depuis le conteneur) |
| Démonstration intégrée, tenue à part des données réelles (A7) | ✅ réel | — | `ghost-console demo` | — | 05/12 : console servie, parcourue au navigateur (bandeau, alertes, réponses, import refusé) ; tests `TestDemo*` | données fictives fixes (pas de scénario animé) |
| Labo automatique (Keycloak, relais, Nginx) | 🔬 expérimental | — | `ghost/labo/ci` | — | rapport C1 (11 contrôles sur 11) | branche non fusionnée ; GitHub Actions bloqué |
| Banc de pannes | ✅ réel | — | `ghost/labo/pannes/run.sh` | — | rapport B3 (16 sur 16) | exige root |
| Labo permanent : Keycloak, relais STARTTLS, Nginx, ghostd, console, Red L2 à L5, Blue, Apicu, banc de pannes (C1) | ✅ réel | réel | `ghost/labo/ci/run.sh`, `.github/workflows/ghost-labo.yml` | — | 57/57 dans le conteneur et **sur GitHub Actions** le 02/12 (exécution 46965522315, [LABO-CI.md](LABO-CI.md)) | voir le rapport C1 |
| Intégration continue (vet, tests -race, fuzzing, staticcheck, gosec, govulncheck) | ✅ réel | — | `.github/workflows/ghost-ci.yml` | — | verte sur GitHub le 02/12 (exécution 46916500853) | — |

## Mettre ce registre à jour

Chaque chantier qui ajoute ou prouve une capacité met sa ligne à jour dans la même branche, avec la preuve. Une ligne ne passe à ✅ qu'avec un essai réel daté. Claude-A le vérifie lors de la relecture croisée (C5).
