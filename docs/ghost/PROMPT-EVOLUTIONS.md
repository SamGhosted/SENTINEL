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
8. **Une branche par chantier**, en partant de `main` : `claude/ghost-e2-e3-inventaire`, `claude/ghost-e5-audits`, etc. Aucune pull request sans demande explicite.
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
