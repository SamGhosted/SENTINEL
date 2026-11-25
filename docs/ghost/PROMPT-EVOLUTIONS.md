# Prompt de développement : évolutions E1 à E8 de GHOST

Ce document sert de cahier des charges pour une session de développement, humaine ou IA, qui réalise les évolutions demandées après les tests du laboratoire de novembre 2026. Il se transmet tel quel ; tout ce qui suit la ligne de séparation s'adresse à la personne qui développe.

---

## 1. Contexte

Tu travailles sur **GHOST**, dans le dépôt `SamGhosted/SENTINEL`, dossier `ghost/`, module Go `github.com/SamGhosted/SENTINEL/ghost`. GHOST est une plateforme professionnelle d'audit de sécurité et de défense, destinée aux PME européennes. Elle fonctionne comme un service (SaaS), avec des agents installés chez le client.

Elle comprend déjà :

- un point de décision Cedar, un registre d'audit signé (Ed25519) et l'isolation des moteurs ;
- une console unifiée (`internal/console`, `cmd/ghost-console`) : SOC, NOC, SIEM, Audit, Vulnérabilités, Conformité, NIS2, Gouvernance, Confiance numérique, Rapports ;
- l'audit de configuration (`internal/confaudit`), avec ses collecteurs dans `ghost/collectors` ;
- l'analyse authentifiée des paquets (`internal/pkgvuln`), alimentée par OSV, le catalogue KEV et les scores EPSS ;
- l'évaluation réseau (`cmd/ghostd assess`, `internal/netmap`, moteurs `discovery` et `fingerprint`) ;
- les contrôles web sous mandat (`ghostd autorun`, moteurs `active` et `webcheck`) ;
- **Apicu** (`internal/apicu`) : pare-feu et WAF à 8 couches, agent `ghost-apicu`, pare-feu de l'hôte nftables ;
- la confiance numérique (`internal/trust`, `cmd/ghost-trust`).

À lire **avant de commencer** :

- `CLAUDE.md` et `CONTRIBUTING.md` : règles non négociables ;
- `docs/ghost/ARCHITECTURE.md` : les numéros de section sont cités dans le code ;
- `docs/ghost/labo/EVOLUTIONS-DEMANDEES.md` : la demande du propriétaire ;
- `docs/ghost/labo/CORRECTIONS-A-FAIRE.md` : l'historique des défauts, avec C9 et C23 encore ouverts ;
- `docs/ghost/labo/INSTALLATION-VM.md` et `docs/ghost/CONSOLE.md`.

## 2. Règles à ne jamais enfreindre

1. **Aucune cryptographie maison.** Utiliser la bibliothèque standard Go ou des bibliothèques auditées, intégrées dans `ghost/vendor` : `GOFLAGS=-mod=vendor`, avec `CGO_ENABLED=0`. Mettre à jour `docs/ghost/LICENCES-TIERCES.md`. Le code est **fermé** : aucune dépendance GPL ou AGPL (pas de ClamAV, par exemple). Les licences MIT, BSD et Apache-2.0 conviennent.
2. **Aucun secret dans Git.** Les identifiants fournis par l'administrateur vont dans un coffre chiffré (voir §4.2), jamais en clair sur le disque ni dans les journaux.
3. **Tout passe par le point de décision.** Toute action vers une cible (découverte, collecte, connexion SSH, WinRM ou SNMP, requête vers un hyperviseur) passe par lui. Elle est **journalisée avant exécution**, et elle est refusée si la journalisation échoue (*fail closed*).
4. **Aucune extension de périmètre.** GHOST n'agit que sur les réseaux et les machines que l'administrateur a déclarés et autorisés. Une machine découverte hors périmètre est signalée, jamais examinée.
5. **Aucun effacement de traces.** GHOST ne lance aucune exploitation, ni aucune action destructive, sans le cadre existant : niveaux L1 à L5, approbations, campagne.
6. **Ce sont les actions en lecture qui s'approfondissent.** GHOST va plus loin en *lisant* davantage, grâce à des accès que l'administrateur choisit de donner. Il ne modifie rien sur les machines, sauf pour les réponses Blue qui sont déjà encadrées (approbation, retour arrière).
7. **Langue et vocabulaire.** Le code et les commentaires sont en anglais, la documentation et l'interface en français. Le vocabulaire est neutre, selon `docs/GLOSSAIRE.md` : « évaluation de sécurité autorisée », « faiblesse », « auditeur ».
8. **Une branche par chantier**, créée à partir de la branche **`claude/sweet-dijkstra-cv3pau`** (et non de `main`, qui ne contient pas encore les corrections C1 à C36 du laboratoire) : `claude/ghost-e2-e3-inventaire`, `claude/ghost-e5-audits`, etc. Si `claude/sweet-dijkstra-cv3pau` a été fusionnée dans `main` entre-temps, partir de `main`. Avant chaque chantier, récupérer la dernière version de la branche de départ et l'intégrer (`git merge`), car des corrections continuent d'y arriver pendant les tests du laboratoire. Ne jamais pousser sur `claude/sweet-dijkstra-cv3pau` ni sur `main`. Aucune pull request sans demande explicite.
9. Avant chaque push : `cd ghost && go vet ./... && go test ./...`. Chaque fonction arrive avec ses tests ; ceux qui ont besoin d'un réseau ou d'un service réel sont ignorés proprement quand celui-ci est absent.
10. Les commits se terminent par les lignes d'attribution demandées dans la session, et ne contiennent aucun identifiant de modèle.

## 3. Principe directeur : la profondeur se gagne par paliers, et c'est l'administrateur qui décide

| Palier | Ce que l'administrateur fournit | Ce que GHOST sait faire |
|---|---|---|
| **0 – Installation** | Rien, à part la confirmation des réseaux à surveiller (assistant du premier lancement, journalisée) | Découverte continue : machines (IP, MAC, constructeur de la carte réseau), ports, services, produits et versions annoncés, type d'équipement, sites web et certificats. Carte du réseau. Constats réseau, TLS et versions hors support. |
| **1 – Identifiants de lecture** | Comptes en lecture seule : SSH (Linux, équipements réseau), WinRM (Windows), SNMPv3 (routeurs, commutateurs, imprimantes), API d'hyperviseur (Proxmox, VMware vCenter ou ESXi, Hyper-V), annuaire (LDAP ou AD) | Collecte automatique sans agent : configuration, paquets, logiciels, correctifs, firmware, tables ARP et MAC, voisins LLDP et CDP, machines virtuelles, comptes. Audit de configuration et vulnérabilités authentifiées, sans aucun copier-coller. |
| **2 – Sources de télémétrie** | Exports de flux (NetFlow, IPFIX ou sFlow) configurés sur les routeurs et commutateurs, syslog envoyé à GHOST, interrogation SNMP périodique | Surveillance en temps réel : débits, consommation, nouvelles machines, nouveaux services, flux inhabituels, alertes dans le SOC et le NOC. |
| **3 – Agents** | Installation de l'agent GHOST (Linux, Windows) en un clic depuis la console, ou par déploiement de masse | Métriques fines, processus, intégrité des fichiers, analyse antivirus (YARA et empreintes de fichiers), réponse sur la machine (isolement), protection Apicu étendue. |

Dans la console, chaque fiche d'équipement indique son palier, **ce qui manque pour aller plus loin** et **comment le fournir** : un bouton « Ajouter un accès en lecture » et des explications. Rien n'est jamais exigé ; tout est proposé.

## 4. Travaux à réaliser

### E2 + E3 – Inventaire, collecte automatique et carte (fondation, à faire en premier)

**4.1 Inventaire central** (`internal/inventory`)

- Un modèle d'**équipement** avec :
  - identité stable : `machine-id` haché, adresses MAC, numéro de série ;
  - adresses IP, nom, type (routeur, commutateur, pare-feu, serveur, poste, imprimante, hyperviseur, machine virtuelle, objet connecté) et système ;
  - constructeur, modèle et firmware ;
  - services, logiciels, comptes ;
  - relations : « héberge » (hyperviseur vers machine virtuelle), « connecté à » (port de commutateur), « derrière » (passerelle).
- Fusion des sources (découverte, SNMP, SSH, WinRM, hyperviseur, agent). Chaque champ garde sa source, sa date et sa confiance.
- Historique : apparition, disparition et changements. Ces événements nourrissent E4.
- Stockage durable dans l'espace de travail, avec écritures atomiques et événements au journal.

**4.2 Coffre d'identifiants** (`internal/vault`)

- Chiffrement AES-256-GCM, avec une clé maîtresse dérivée par Argon2id (`golang.org/x/crypto/argon2`) d'un secret de l'administrateur ou d'un fichier clé hors de l'espace de travail, en mode 600.
- Types d'identifiants : SSH (mot de passe ou clé), WinRM (Kerberos ou NTLM sur HTTPS), SNMPv3 (authPriv : SHA-256 et AES), API d'hyperviseur (jeton), LDAP.
- Chaque identifiant porte sa **portée** : les machines ou réseaux où il est autorisé, jamais ailleurs. Chaque utilisation est journalisée, sans la valeur.
- Dans la console, on ajoute, teste (« connexion réussie, droits en lecture seulement ? »), fait tourner et supprime un identifiant. Seul le rôle administrateur peut le faire, et la double authentification est redemandée.

**4.3 Découverte continue** (palier 0)

- Elle s'appuie sur les moteurs existants `discovery` et `fingerprint`, via le point de décision, sur les réseaux confirmés à l'installation. Elle est planifiée (par exemple toutes les heures), à cadence limitée.
- S'y ajoutent l'écoute passive dans le segment de GHOST (ARP, mDNS, DHCP, LLDP) et l'OUI des adresses MAC (table IEEE intégrée).
- Elle remplit l'inventaire **sans aucune action manuelle**.

**4.4 Collecte sans agent** (palier 1), chaque collecteur étant un moteur soumis au point de décision :

- **SSH** (`golang.org/x/crypto/ssh`) :
  - Linux : réutiliser la logique de `collectors/collect-linux.sh`, exécutée à distance en lecture seule ;
  - équipements réseau : `show version`, `show running-config` lu seulement, ARP, MAC, LLDP et CDP, pour Cisco IOS et IOS-XE, MikroTik RouterOS, Fortinet, Juniper et pfSense. Prévoir un pilote par famille.
- **WinRM** sur HTTPS : réutiliser `collect-windows.ps1` et `collect-ad.ps1`.
- **SNMPv3** : `github.com/gosnmp/gosnmp` (BSD-2), intégré dans `vendor`. Lire les MIB standard : SNMPv2-MIB, IF-MIB, ENTITY-MIB (modèle, série, firmware), BRIDGE-MIB et Q-BRIDGE-MIB (tables MAC), LLDP-MIB, IP-MIB (ARP), HOST-RESOURCES-MIB. SNMP v1 et v2c ne sont acceptés que si l'administrateur le décide explicitement ; dans ce cas, un constat « SNMP non chiffré » est produit.
- **Hyperviseurs** : API Proxmox (jeton), API vSphere ou ESXi, Hyper-V par WinRM. On obtient la liste des machines virtuelles, leurs ressources et leur état, et la relation « héberge ».
- Planification, nouvel essai quand une machine ne répond pas, et état « dernière collecte réussie ou échouée » pour chaque machine.
- Tout résultat alimente automatiquement l'audit de configuration, l'analyse des paquets et l'inventaire, **sans import manuel**. L'import manuel reste possible pour les réseaux isolés.

**4.5 Carte du réseau et fiches** (console)

- Une vue **Carte** : graphe interactif construit avec les SVG faits main existants. Aucune bibliothèque externe, ou bien une bibliothèque MIT ou BSD intégrée.
  - Les équipements sont regroupés par réseau et par commutateur, avec une icône par type et par système.
  - Une couleur indique le plus haut niveau de gravité des constats.
  - Des filtres et une recherche sont disponibles.
- Une **fiche d'équipement** au clic :
  - identité, adresses, système, constructeur et firmware ;
  - services, logiciels, machines virtuelles hébergées (cliquables) ;
  - constats et vulnérabilités, avec leurs corrections ;
  - historique ;
  - palier atteint et accès à ajouter pour aller plus loin.
- Une vue **NOC enrichie** : métriques dans le temps (E4). Le stockage des séries temporelles est intégré, simple et borné (agrégation par minute, heure, jour), sans dépendance externe.

### E5 – Audits plus profonds et avis des fournisseurs

- **Technologies web** :
  - identifier le serveur, le langage et sa version (en-têtes, cookies, fichiers caractéristiques), le framework et le CMS (WordPress, Drupal, Joomla…) avec leurs versions ;
  - croiser ces versions avec les dates de fin de support (données de type endoflife.date, téléchargées hors bande et lues hors ligne) et avec les vulnérabilités connues ;
  - ces contrôles sont des moteurs de niveau L2 ou L3, soumis au point de décision.
- **Base de vulnérabilités pour les produits** (corrige C9) : le flux NVD CVE 2.0 est téléchargé hors bande (clé d'API NVD facultative, fournie par l'administrateur et rangée dans le coffre), puis indexé hors ligne par CPE. Il faut une table de correspondance « bannière ou version relevée → CPE ». Le moteur `vuln` l'utilise pendant `assess`.
- **Avis des constructeurs au format CSAF 2.0** : lire les fournisseurs CSAF (`provider-metadata.json`) de Cisco, Siemens, Red Hat, Microsoft, et des autres quand ils sont disponibles. Ajouter les avis et alertes du **CERT-FR**. Les rapprocher de l'inventaire : modèle, firmware, produit et version.
- **Cycle de vie des systèmes** : Windows (10, 11, Server), distributions Linux, firmwares. Signaler les versions hors support ou proches de la fin de support.
- **Firmware des équipements réseau** : à partir de SNMP ENTITY-MIB ou de SSH `show version`, rapprocher le firmware des avis constructeurs et du catalogue KEV.
- Chaque constat donne une **correction précise** : version cible, commande ou lien vers l'avis. Pas de texte générique (voir `internal/report/remediation.go`).

### E4 – Surveillance en temps réel et détection d'anomalies

- **Collecteur de flux** : NetFlow v5/v9, IPFIX et sFlow, sur un port UDP déclaré. Seules les adresses sources déclarées sont acceptées, avec un débit borné.
- **Syslog** : utiliser l'entrée Blue existante (`GHOST_BLUE_SYSLOG_*`), dont la configuration devient possible depuis la console.
- **Interrogation SNMP périodique** des débits et erreurs d'interfaces (IF-MIB), du processeur et de la mémoire.
- **Métriques des agents** (palier 3).
- **Détection** :
  - apprentissage du comportement normal par équipement : moyenne et écart sur des fenêtres horaires, avec saisonnalité jour et semaine ;
  - alertes sur les écarts : consommation anormale, flux vers une destination jamais vue, volume sortant inhabituel, nouvelle machine, nouveau service, balayage interne, connexions hors des heures habituelles ;
  - réputation des destinations à partir de listes publiques compatibles avec un code fermé.
- Les alertes arrivent dans le SOC et le NOC avec une explication en français, la preuve et une réponse proposée. Toute réponse active passe par le cadre Blue existant (approbation).

### E7 – Sécurité de GHOST lui-même

- Une **console interne d'administration de l'instance**, séparée : port ou socket dédié, rôle « administrateur d'instance » distinct, double authentification obligatoire, liste d'adresses autorisées. Elle montre en temps réel :
  - les connexions et tentatives, les sessions, les comptes ;
  - l'intégrité des programmes : empreintes comparées au manifeste signé de la version ;
  - la vérification continue du registre d'audit ;
  - les ressources, les flux de GHOST et ses alertes.
- **Apicu devant la console** : l'option est activée par défaut dans l'installation.
- Le durcissement est vérifié par `ghostd selfcheck` : droits, services systemd, certificats, versions.
- La surveillance de GHOST par lui-même fonctionne aussi pour l'instance : détection des connexions anormales à la console, alertes.
- Faire une **analyse de sécurité complète** du code de GHOST avec le skill `security-audit` (`.claude/skills/security-audit`), et corriger ce qu'elle trouve.

### E1 – Tout depuis l'interface, avec un assistant

- Chaque commande utilisée pendant le laboratoire devient une action de la console :
  - mise à jour des bases (OSV, KEV, EPSS, NVD, CSAF) ;
  - évaluation réseau ;
  - autorité interne et certificats ;
  - mandats ;
  - préparation, approbation et lancement des contrôles web (`autorun -prepare`, `approval`, `-resume`) ;
  - création et installation d'un agent (commande d'installation générée, avec le jeton copiable) ;
  - identifiants (coffre) et sources de télémétrie.
- Un **assistant du premier lancement** :
  1. confirmer les réseaux, ce qui vaut autorisation journalisée ;
  2. créer l'autorité et les certificats ;
  3. télécharger les bases ;
  4. lancer la première découverte ;
  5. proposer d'ajouter des accès.
- Un **assistant par objectif** : « auditer un serveur », « protéger un site », « surveiller le réseau », « préparer un audit NIS2 ». Il explique chaque étape, vérifie les prérequis et propose la suite.
- Toute action reste soumise au point de décision et au registre, comme les actions actuelles de la console.

### E6 – Apicu pour tout le réseau

- **Mode passerelle** : Apicu filtre entre deux zones (par exemple postes et serveurs) avec nftables, en mode *forward*. Les politiques sont signées, publiées depuis la console, avec un retour arrière automatique (mécanisme existant `ApplyWithRollback`).
- **Filtres de protocoles** :
  - SSH : limites de tentatives, liste d'autorisation ;
  - RDP : passerelle, double authentification ;
  - DNS : domaines malveillants, tunnels DNS ;
  - SMTP ;
  - bases de données : modèle positif des requêtes, quand c'est possible.
- **Réputation** : listes d'adresses malveillantes, mises à jour hors bande.
- **Apprentissage du trafic normal** par site et par zone, pour proposer des règles que l'administrateur valide.
- **Explication de chaque règle** dans la console : sur quoi elle repose (OWASP CRS, norme, comportement appris).

### E8 – Fonction de type antivirus (palier 3, agent)

- Un **agent GHOST** pour Linux et Windows : inventaire, métriques, intégrité des fichiers et analyse.
- **Moteur de signatures YARA** : bibliothèque Go compatible avec un code fermé (licence BSD ou MIT), ou interpréteur de règles écrit en Go pur s'il n'en existe pas. Ajouter les **empreintes** de fichiers malveillants connus, à partir de sources publiques dont la licence permet l'usage.
- Analyse **à la demande et planifiée**, avec surveillance des dossiers sensibles.
- Une alerte dans le SOC propose une réponse (mise en quarantaine, isolement réseau de la machine) qui passe par le cadre Blue : approbation, réversible.
- Les mises à jour des signatures sont signées, sur le modèle des packs de veille existants (`ghostd intel`).

### Points ouverts à traiter

- **C23** : une réservation de débit faite par un jeton dont l'exécution a échoué avant tout trafic doit pouvoir être rendue, sans affaiblir la règle. Le documenter dans `docs/DECISIONS.md`.
- Traduire en français les titres des constats des moteurs `active` et `webcheck`, sur le modèle de `internal/netmap/findings.go`.

## 5. Ordre de réalisation et critères de fin

1. **E2 + E3** :
   - un `ghost-console` fraîchement installé découvre seul les machines du réseau de laboratoire `10.66.0.0/24` ;
   - après ajout d'un compte SSH en lecture, il audite `lnx` sans aucun import manuel ;
   - les machines virtuelles d'un hyperviseur apparaissent dans sa fiche.
2. **E5** :
   - sur Metasploitable 2, les services trouvés sont rapprochés de leurs CVE (NVD) ;
   - les technologies web de Juice Shop et de DVWA sont identifiées ;
   - un firmware d'équipement réseau est rapproché des avis CSAF.
3. **E4 + E7** :
   - une hausse de trafic simulée sur `web` et l'arrivée d'une nouvelle machine déclenchent une alerte ;
   - la console interne montre en temps réel les connexions à GHOST.
4. **E1** : le scénario complet du laboratoire se fait **sans taper une seule commande** après l'installation.
5. **E6** : une règle de passerelle entre deux zones du laboratoire bloque un flux interdit, sans couper l'accès de GHOST.
6. **E8** : un fichier de test EICAR et une règle YARA de test sont détectés par l'agent sur `lnx`.

À la fin de chaque bloc :

- `go vet` et `go test` passent ;
- la documentation française est à jour : `CONSOLE.md`, `INSTALLATION-VM.md`, un nouveau document par module ;
- `LICENCES-TIERCES.md` est complété ;
- chaque décision d'architecture est ajoutée à `docs/DECISIONS.md` ;
- le travail est poussé sur la branche du bloc ;
- un résumé est rédigé : ce qui est fait, ce qui reste, ce qui a été vérifié et comment.

Ne jamais présenter une fonction comme terminée si elle n'a pas été testée. Dire clairement ce qui n'a pas pu être vérifié, faute de réseau ou d'équipement réel.

## 6. Second bloc : E9 à E21, à faire après E1 à E8

Mêmes règles (§2) et même principe de paliers (§3). Une branche par chantier.

### E9 – Alertes vers l'extérieur et astreinte

- **Canaux** :
  - e-mail (SMTP avec TLS ; identifiants rangés dans le coffre) ;
  - SMS, par une passerelle déclarée par l'administrateur ;
  - Microsoft Teams et Slack, par webhook ;
  - webhook générique signé (HMAC-SHA256) ;
  - notification push vers l'application mobile, quand elle existera.
- **Règles d'envoi** : par gravité, par client, par type d'alerte et par plage horaire ; regroupement anti-avalanche ; accusé de réception ; **escalade** au suivant de la liste d'astreinte si personne ne répond dans le délai fixé.
- **Planning d'astreinte** configurable dans la console.
- Les messages ne contiennent aucune donnée sensible (pas de secrets, juste un résumé), avec un lien vers la console. Chaque envoi est journalisé.
- **Échéances NIS2** : le registre existant (24 h, 72 h, 1 mois) déclenche des rappels automatiques avant chaque échéance.

### E10 – Suivi des corrections

- Chaque constat devient une **action de correction** : responsable, échéance proposée selon la gravité (élevée : 7 jours, moyenne : 30 jours, faible : 90 jours, réglable), statut (à faire, en cours, corrigé, risque accepté avec justification et date de réexamen).
- **Preuve de correction** : une action passe à « corrigé » seulement quand une nouvelle évaluation ne retrouve plus le constat. Sinon, elle est « déclarée corrigée, non vérifiée ».
- **Connecteurs de tickets** : GLPI (très répandu en France), Jira, ServiceNow, plus un webhook générique. La synchronisation se fait dans les deux sens pour le statut. Les jetons sont rangés dans le coffre.
- **Relances** automatiques (via E9) avant et après l'échéance.
- Indicateurs : délai moyen de correction, actions en retard, risques acceptés.

### E11 – Rapports PDF, tableaux de direction, tendances

- **Export PDF** des rapports (cabinet, audit, conformité NIS2, gouvernance). Le PDF est produit en Go pur, sans dépendance GPL ni navigateur externe : soit une bibliothèque MIT ou BSD intégrée dans `vendor`, soit un générateur maison limité à la mise en page (ce n'est pas de la cryptographie). Il est scellé (Ed25519) et horodaté (RFC 3161) comme les rapports actuels.
- Une **vue Direction** dans la console : score global, évolution sur 12 mois, cinq risques principaux en langage simple, avancement des corrections, conformité NIS2 en pourcentage.
- **Tendances** : chaque évaluation est conservée. Courbes de score par machine, par domaine et global. Comparaison entre deux dates (constats nouveaux, corrigés, persistants).
- Un rapport mensuel automatique envoyé au dirigeant (via E9), désactivable.

### E13 – Surveillance de la surface exposée sur Internet

Uniquement pour les domaines et adresses du client, avec une preuve de possession, comme aujourd'hui.

- Inventaire des **sous-domaines** : journaux de transparence des certificats (déjà dans `internal/trust`), DNS, sources publiques passives.
- Services exposés sur Internet, avec une évaluation de niveau L2 sous mandat et une surveillance des changements (« un nouveau port est apparu sur votre adresse publique »).
- Domaines ressemblants (déjà dans `domaincheck`) surveillés en continu.
- **Identifiants divulgués** : vérifier si des adresses e-mail du domaine du client apparaissent dans des fuites publiques, en passant par des services légitimes qui le permettent (API de type Have I Been Pwned pour les domaines vérifiés ; la clé d'API est fournie par l'administrateur). Ne jamais télécharger ni stocker de mots de passe divulgués : seulement le fait qu'une adresse figure dans une fuite, et la date. Recommandation associée : changer le mot de passe, activer la double authentification.
- Alertes via E9.

### E14 – Préparation aux rançongiciels

- **Vérification des sauvegardes** (palier 1 ou 3) :
  - les sauvegardes existent et sont récentes ;
  - au moins une copie est isolée ou immuable (hors ligne, verrouillage d'objet S3, rétention verrouillée) ;
  - le chiffrement est actif.
- Lecture par API des solutions courantes, avec les identifiants du coffre : Veeam, Proxmox Backup Server, Synology, restic ou borg, objets S3. Prévoir un pilote par solution.
- **Test de restauration guidé** : GHOST planifie et suit un essai de restauration fait par l'administrateur (date, résultat, durée) et le garde comme preuve (exigence NIS2 art. 21 c).
- **Score de préparation** : sauvegardes, comptes à privilèges, double authentification, segmentation, correctifs critiques, plan de reprise. Liste d'actions prioritaires.
- Modèle de **plan de reprise d'activité**, à rattacher au module de gouvernance existant (PSSI).

### E16 – Réponse à incident

- **Guides d'action** (rançongiciel, compte compromis, fuite de données, site défiguré, hameçonnage réussi) : des étapes cochables et horodatées, reliées automatiquement au registre NIS2 et aux échéances.
- **Collecte de preuves** sur une machine (palier 1 ou 3) : processus, connexions, comptes connectés, tâches planifiées, journaux récents. Seulement en lecture, avec l'empreinte SHA-256 de chaque élément et la chaîne de conservation inscrite dans le registre d'audit.
- **Chronologie de l'incident** construite à partir des alertes, des journaux et des actions.
- **Mesures de confinement** proposées (isoler une machine, désactiver un compte, bloquer une adresse) : toujours par le cadre Blue existant (niveau L5, approbation, retour arrière automatique).
- Rapport d'incident exportable (E11) et préparation de la notification à l'autorité (ANSSI, CNIL si des données personnelles sont touchées).

### E17 – Équipe d'experts et vue multi-clients

- **Vue prestataire** : tous les clients d'un prestataire sur un tableau, avec leurs alertes et actions en retard. Chaque client reste **strictement séparé** : espaces de travail, clés et registres distincts.
- **File d'alertes** pour les analystes humains : prise en charge, qualification (vrai ou faux positif), commentaire, escalade au client. Les faux positifs alimentent l'ajustement des règles.
- **Accès d'un expert limité dans le temps**, accordé par le client, journalisé, révocable, avec double authentification.
- Suivi du temps passé et des engagements de service (délais de prise en charge par gravité), pour la facturation et les contrats.
- Ces vues sont conformes au rôle « lecteur » ou « analyste » : un expert ne voit que les clients qui lui sont attribués.

### E18 – Connexion par l'annuaire et clés physiques

- **SSO** : OpenID Connect (Microsoft Entra ID, Google, Keycloak) et SAML 2.0, avec des bibliothèques auditées intégrées dans `vendor` (par exemple `github.com/coreos/go-oidc`, Apache-2.0), jamais une implémentation maison.
- Correspondance entre groupes de l'annuaire et rôles GHOST (admin, analyste, lecteur).
- **WebAuthn / clés d'accès** (YubiKey, empreinte, Windows Hello), avec une bibliothèque auditée (par exemple `github.com/go-webauthn/webauthn`, BSD-3). Ce sont des facteurs proposés en plus du TOTP ou à sa place, et ils sont **obligatoires** pour les administrateurs d'instance (E7).
- Compte de secours local qui reste possible, protégé et journalisé, pour le cas où l'annuaire est indisponible.

### E19 – Interface en plusieurs langues

- Extraire tous les textes de la console, des rapports et des constats dans des catalogues de traduction : français par défaut, puis anglais, allemand, espagnol et italien.
- Le choix de la langue se fait par utilisateur et par rapport.
- Les références réglementaires sont adaptées au pays : en France, l'ANSSI et la CNIL ; en Allemagne, le BSI ; et ainsi de suite, à partir des transpositions nationales de NIS2.
- Un test vérifie qu'aucun texte affiché ne reste codé en dur.

### E20 – Sécurité de GHOST lui-même (complète E7)

GHOST est une cible de choix : celui qui le compromet atteint tous ses clients. En plus d'E7 :

- **Moindre privilège partout** : chaque service sous son propre compte. Le coffre (E2) n'est déchiffré que par le composant qui collecte, jamais par la console web.
- **Chiffrement au repos** des espaces de travail, des rapports et du coffre. Clés séparées par client, rotation des clés documentée et testée.
- **Chaîne d'approvisionnement** :
  - versions **signées** (le manifeste existe ; les clés de version restent à créer par le propriétaire) ;
  - inventaire des composants (SBOM, format CycloneDX) à chaque version ;
  - `govulncheck` dans l'intégration continue, qui bloque une version vulnérable ;
  - construction reproductible ;
  - les agents vérifient la signature avant toute mise à jour.
- **Tests de sécurité continus** :
  - fuzzing des analyseurs (exports, politiques, flux réseau, SNMP, NetFlow, CSAF) ;
  - analyse statique (`gosec`, `staticcheck`) dans l'intégration continue ;
  - revue par le skill `security-audit` à chaque bloc ;
  - corpus d'attaques contre la console et le hub des agents.
- **Détection de compromission de l'instance** : alerte si un programme change d'empreinte, si le registre ne se vérifie plus, sur une connexion administrateur depuis une adresse inconnue, sur une exportation massive de données.
- **Séparation des réseaux** : la console, le hub des agents et la collecte écoutent sur des interfaces distinctes, avec un pare-feu de l'hôte (nftables d'Apicu) appliqué par défaut à l'installation.
- **Sauvegarde chiffrée** de l'instance, avec un test de restauration automatisé (le script `deploy/ghost-backup.sh` existe et est à compléter).
- **Programme de divulgation coordonnée** des faiblesses de GHOST (`SECURITY.md`) et procédure de correction d'urgence.
- Documenter dans `docs/DECISIONS.md` ce qui reste à faire par un **auditeur indépendant** : la revue externe du code et de l'infrastructure n'est pas automatisable.

### E21 – Mise à jour automatique des bases de vulnérabilités et de détection

Aujourd'hui, les mises à jour sont **manuelles** : `ghost-pkgvuln update` télécharge OSV, KEV et EPSS ; `ghostd intel` produit les packs de veille. Il faut les rendre automatiques, sûres et visibles.

- **Un service de mise à jour unique** (`ghost-updater`, timer systemd), **séparé** des moteurs : lui seul a accès au réseau pour ces téléchargements (décision D40 : les moteurs restent hors ligne). Il couvre :
  - OSV par distribution présente dans l'inventaire ;
  - catalogue CISA KEV et scores EPSS (quotidiens) ;
  - NVD (E5) et avis CSAF des constructeurs, avis et alertes du CERT-FR ;
  - fins de support des produits ;
  - règles OWASP CRS d'Apicu ;
  - signatures YARA et empreintes de fichiers (E8) ;
  - listes de réputation (E4, E6) ;
  - table OUI des adresses MAC.
- **Sûreté** : chaque base est vérifiée avant d'être utilisée (format, taille, analyse complète), écrite de façon atomique, et l'ancienne version est gardée pour un retour arrière. En cas d'échec, la base précédente reste en service et une alerte est émise ; jamais de remplacement partiel.
- **Mode SaaS** : l'éditeur construit les bases, les **signe** (Ed25519, sur le modèle des packs de veille), et les instances et agents les téléchargent puis vérifient la signature. Pour les réseaux isolés : export et import sur un support amovible, signature vérifiée.
- **Fréquences** : quotidienne par défaut, réglable ; KEV toutes les 6 heures. Une nouvelle entrée KEV qui concerne un équipement de l'inventaire déclenche **immédiatement** une alerte (E9) et une action de correction (E10), sans attendre la prochaine évaluation.
- **Réévaluation automatique** : après chaque mise à jour, les inventaires déjà collectés sont réévalués hors ligne (sans nouvelle connexion aux machines), et les nouveaux constats apparaissent.
- **Visibilité** : une vue « Bases et mises à jour » dans la console, avec pour chaque base sa date, sa version, sa source, son état et sa prochaine mise à jour, et un bouton « Mettre à jour maintenant ». Si une base date de plus de 7 jours, un avertissement s'affiche dans toutes les vues concernées.

### Ordre et critères de fin du second bloc

Ordre conseillé : **E21**, **E20**, **E9**, **E10**, **E11**, **E16**, **E14**, **E13**, **E18**, **E17**, **E19**.

Critères de fin :

1. **E21** : une base volontairement corrompue est refusée et l'ancienne reste en service. Une entrée KEV de test qui concerne un paquet de `lnx` produit une alerte sans nouvelle évaluation. La vue « Bases et mises à jour » montre les dates réelles.
2. **E20** : `govulncheck`, `gosec` et le fuzzing tournent dans l'intégration continue. Un programme GHOST modifié est détecté. La restauration d'une sauvegarde chiffrée est testée automatiquement.
3. **E9** : une alerte de gravité élevée arrive par e-mail et par webhook, puis passe à la personne suivante de l'astreinte si personne n'en accuse réception.
4. **E10** : un constat corrigé sur `lnx` passe à « corrigé » seulement après une nouvelle collecte, et un ticket GLPI de test est synchronisé.
5. **E11** : un rapport PDF scellé et horodaté est produit, et la courbe de score de `lnx` montre l'évolution de 16 à 77/100.
6. **E16** : un incident simulé (compte compromis) produit une chronologie, une collecte de preuves avec leurs empreintes au registre, et la notification NIS2 à 24 h préparée.
7. **E14** : les sauvegardes d'un Proxmox Backup Server de laboratoire sont vérifiées, et un test de restauration est consigné.
8. **E13** : un nouveau sous-domaine de test, publié dans les journaux de transparence, déclenche une alerte.
9. **E18** : connexion par OpenID Connect avec un Keycloak de laboratoire, et connexion par clé physique WebAuthn (ou par un authentificateur virtuel, dans les tests).
10. **E17** : deux clients de test restent strictement séparés, et un expert ne voit que le client qui lui est attribué.
11. **E19** : la console entière est disponible en anglais, et aucun texte n'est codé en dur.

## 7. Troisième bloc : types d'audit (E22 à E26), à faire après E1 à E21

Ce bloc couvre les types d'audit qui manquent ou sont incomplets. Mêmes règles qu'au §2 : lecture seule, point de décision, journal, identifiants du coffre, licences compatibles avec un code fermé. **Le test d'intrusion n'est pas ajouté** : aucune capacité d'exploitation n'entre dans GHOST. Il reste fait par des auditeurs humains avec des outils approuvés par le client ; GHOST l'encadre (convention, règles d'engagement, journal), importe les résultats et produit le rapport.

### E22 – Audit d'architecture

- **Modèle d'architecture** construit à partir de l'inventaire et de la carte (E2, E3), puis corrigé par l'auditeur dans la console :
  - zones (Internet, DMZ, serveurs, postes, administration, invités, industriel) ;
  - flux entre zones, lus dans les configurations des pare-feu et des routeurs (E23) et observés dans les flux réseau (E4) ;
  - emplacement des fonctions de sécurité : pare-feu, sauvegarde, chiffrement, authentification, journalisation, détection.
- **Import** de schémas existants (draw.io, Visio exporté en SVG ou XML) quand c'est possible, sinon une saisie guidée.
- **Contrôles automatiques** :
  - segmentation (un poste peut-il joindre directement une base de données ? l'administration est-elle isolée ?) ;
  - flux non justifiés ;
  - points uniques de défaillance (un seul pare-feu, un seul lien, un seul contrôleur de domaine) ;
  - redondance et sauvegardes (E14) ;
  - présence de la journalisation et de la détection sur chaque zone ;
  - chiffrement des flux sensibles ;
  - exposition de l'administration ;
  - **défense en profondeur**, comptée par le nombre de barrières entre Internet et chaque actif critique.
- **Grilles d'entretien et de visite sur site** : des questionnaires dans la console, avec les réponses, les photos et les documents rattachés (preuves, voir F+).
- Évaluation par **confidentialité, intégrité et disponibilité**, et comparaison aux recommandations de l'ANSSI (guides d'architecture, cloisonnement, administration sécurisée) et à l'ISO 27001 (annexe A, mesures 8.20 à 8.22, réseaux).
- Livrable : un rapport d'architecture avec le schéma généré (SVG), les écarts, les risques et un plan de cible, scellé et horodaté (E11).
- Critère de fin : sur le laboratoire, le modèle montre que `msf2`, `lnx` et `web` sont dans une seule zone sans filtrage, et le rapport recommande une segmentation précise.

### E23 – Configuration des équipements réseau, de sécurité, de virtualisation et applicatifs

- Étendre `confaudit` à de nouvelles plateformes. La collecte se fait par SSH, SNMP ou API, avec les identifiants en lecture du coffre (E2). Les configurations sont lues, **jamais modifiées**.
  - **Réseau** : Cisco IOS, IOS-XE et NX-OS, Juniper Junos, MikroTik RouterOS, HPE Aruba, Ubiquiti.
  - **Sécurité** : Fortinet FortiGate, pfSense et OPNsense, Palo Alto (API), Stormshield. Règles trop larges (any/any), règles jamais utilisées, administration exposée, journalisation absente, versions de firmware.
  - **Virtualisation** : Proxmox VE, VMware ESXi et vCenter, Hyper-V. Accès d'administration, mises à jour, isolement des réseaux de gestion, sauvegardes.
  - **Couche applicative** : Nginx, Apache, IIS (TLS, en-têtes, listing, version) ; MySQL, MariaDB, PostgreSQL, SQL Server (comptes, droits, écoute réseau, chiffrement, journalisation) ; téléphonie IP (Asterisk, FreePBX) si présente.
- **Références** : CIS Benchmarks, guides de l'ANSSI, recommandations des constructeurs et RFC concernées. Chaque contrôle cite sa référence, avec un risque et une correction précise (commande à appliquer), comme les contrôles Linux actuels.
- Aussi possible **hors ligne** : import d'une sauvegarde de configuration (fichier texte) quand l'équipement n'est pas joignable.
- Critère de fin : un MikroTik CHR ou un pfSense de laboratoire est audité par SSH ou API, et au moins 15 contrôles par plateforme sont vérifiés sur une configuration volontairement faible.

### E24 – Audit de code source

- **Entrée** : un dépôt Git (lecture seule, jeton du coffre) ou une archive déposée dans la console. Le code n'est **jamais exécuté**.
- **Analyses** :
  - analyse statique pour les langages courants (Go, Python, JavaScript et TypeScript, PHP, Java, C#) : injections SQL et de commandes, XSS, désérialisation, chemins de fichiers, contrôles d'accès absents ou contournables, redirections ouvertes, SSRF ;
  - **usage de la cryptographie** : algorithmes faibles, clés codées en dur, aléa non cryptographique, mauvais modes ou IV réutilisés, vérification de certificat désactivée ;
  - **secrets** dans le code et l'historique Git ;
  - **dépendances** : inventaire au format CycloneDX, puis rapprochement avec OSV, comme `pkgvuln` ;
  - configuration du socle : Dockerfile, Kubernetes, fichiers de configuration.
- **Outils** : uniquement des moteurs sous licence compatible avec un code fermé (MIT, BSD, Apache-2.0), intégrés dans `vendor` ou appelés comme programmes externes déclarés. **Vérifier chaque licence**, car certains outils connus sont sous LGPL ou GPL. À défaut, écrire des règles en Go sur les arbres syntaxiques (`go/ast` pour Go ; analyseurs MIT ou Apache pour les autres langages). Les résultats d'outils lancés par le client peuvent aussi être importés au format SARIF.
- **Revue assistée** : la console présente chaque constat avec l'extrait de code, le chemin d'exécution quand il est connu (de la source au point d'usage), la correction proposée et le statut de l'auditeur (confirmé, faux positif, risque accepté).
- Critère de fin : sur Juice Shop et DVWA (code public), les faiblesses connues d'injection, de XSS et de secrets codés en dur sont trouvées, avec un taux de faux positifs mesuré et documenté.

### E25 – Investigation numérique (réponse à incident et préservation des preuves)

- **Collecte par l'agent** (palier 3) ou par SSH et WinRM (palier 1), **uniquement en lecture**, sur décision explicite et journalisée de l'administrateur :
  - processus, connexions, modules chargés, tâches planifiées, services, comptes et sessions ;
  - journaux : journaux d'événements Windows, journal système, auth, historiques des interpréteurs de commandes ;
  - artefacts Windows : ruches du registre, Prefetch, Amcache, ShimCache, LNK, Volume Shadow Copy (liste et extraction ciblée) ;
  - artefacts Linux : connexions passées, clés SSH autorisées, crontab, binaires modifiés récemment ;
  - **mémoire vive** : capture par un outil d'acquisition déclaré, sous licence compatible ou fourni par le client. GHOST garde l'empreinte et la traçabilité ; l'analyse se fait hors ligne.
- **Chaîne de conservation conforme à l'ISO/IEC 27037** : pour chaque élément, l'empreinte SHA-256, l'heure, l'origine, l'auteur et l'outil sont inscrits au registre d'audit signé avant le transfert ; l'élément est stocké chiffré ; chaque accès ultérieur est journalisé. Rien n'est modifié sur la machine examinée, sauf ce que l'outil de collecte impose, et cet effet est documenté.
- **Analyse** : une chronologie unifiée (super-timeline) à partir des journaux et des artefacts ; la recherche d'indicateurs de compromission (veille existante, YARA d'E8) ; la détection d'**exfiltration** (volumes sortants, destinations inhabituelles, outils de transfert et d'archivage, flux d'E4).
- **Image disque complète** : elle reste faite avec des outils spécialisés et du matériel de blocage d'écriture. GHOST enregistre l'acquisition (empreintes, opérateur, scellé) et rattache l'image au dossier.
- **Dossier d'investigation** : faits, chronologie, preuves avec leurs empreintes et le rapport, exportables et scellés (E11). Il est relié au dossier d'incident (E16) et au registre NIS2.
- Critère de fin : sur `lnx`, après un scénario simulé (compte ajouté, tâche planifiée, fichier archivé et envoyé), la collecte retrouve chaque trace, la chronologie les ordonne et chaque preuve se vérifie par son empreinte au registre.

### E26 (complément de F) – Audit à blanc et préparation à la certification

- **Gestion des preuves** : déposer des documents (politiques, procédures, comptes rendus, captures, exports) et les rattacher à une ou plusieurs mesures de l'ISO 27001 (annexe A, 93 mesures), de l'ISO 27002, de NIS2 et des référentiels nationaux. Pour chaque preuve : version, propriétaire, date de validité et rappel de revue (E9). Stockage chiffré, chaque accès journalisé.
- **Preuves automatiques** : rattacher directement les résultats techniques de GHOST (configuration, vulnérabilités, sauvegardes, journal, corrections) aux mesures qu'ils démontrent, par exemple 8.8 (gestion des vulnérabilités techniques) ou 8.13 (sauvegarde).
- **Grilles d'entretien** par processus et par rôle (direction, informatique, ressources humaines, achats), avec les réponses et les constats rattachés, ainsi que des **comptes rendus de visite**.
- **Évaluation des écarts** pour chaque mesure : conforme, partiellement conforme, non conforme ou non applicable avec justification, puis non-conformités majeures et mineures et observations, comme dans un audit de certification.
- **Plan d'action vers la certification** : actions, responsables, échéances, suivi (E10), et estimation de l'état de préparation.
- **Suivi dans le temps** : comparaison de deux audits à blanc (progrès par mesure et par chapitre de la norme).
- **Livrables** : rapport d'audit à blanc (synthèse, écarts par chapitre et par mesure, preuves citées, plan d'action), déclaration d'applicabilité à jour (module de gouvernance existant), scellés et horodatés (E11).
- Critère de fin : pour une organisation fictive de laboratoire, les 93 mesures sont évaluées avec au moins une preuve documentaire ou technique chacune quand elle s'applique, et le rapport d'écarts et le plan d'action sont produits.

### Ordre du troisième bloc

E23, E26, E22, E25, E24. E23 alimente E22 avec les configurations des pare-feu ; E26 réutilise tous les résultats techniques ; E25 s'appuie sur E8, E16 et l'agent.
