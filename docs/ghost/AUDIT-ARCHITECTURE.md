# GHOST — audit d'architecture (évolution E22)

*Un audit d'architecture regarde comment le réseau est découpé, qui peut parler à qui, et ce qui protège les actifs critiques. E22 construit un modèle de l'architecture à partir de ce que GHOST a relevé, le fait corriger par l'auditeur, le contrôle automatiquement et produit un rapport avec un schéma et un plan cible.*

Code : `ghost/internal/archaudit`, et `ghostd archaudit`. Hors ligne : la commande ne lit que des fichiers déjà produits par GHOST ou écrits par l'auditeur.

## 1. Modèle

Le format est `ghost.architecture.v1` :
- **zones** : Internet, DMZ, serveurs, postes, administration, invités, industriel, ou « à plat » ;
- **équipements** : leur zone, leur type, leurs ports, leur caractère critique, et leurs **fonctions de sécurité** (pare-feu, sauvegarde, chiffrement, authentification, journalisation, détection) ;
- **liaisons** entre zones (par quel équipement, filtrantes ou non, redondées ou non) ;
- **flux** (port, chiffré ou non, **justifié** ou non, source : configuration, observé, déclaré) ;
- **grille d'entretien et de visite** (`Questions` : schéma à jour, matrice des flux, administration dédiée, local technique, sauvegardes isolées, redondance, journaux, accès des prestataires), avec réponses, commentaires et preuves.

Il se construit de trois façons, à combiner :
- **cartes réseau** (`ghostd assess`) : chaque équipement relevé est placé dans la zone dont les réseaux le contiennent. Sans zone déclarée, tout va dans une zone « à plat », puisqu'une carte ne voit pas le filtrage ;
- **schéma existant** : import d'un export **draw.io** non compressé (conteneurs → zones, formes → équipements, liens entre conteneurs → liaisons à qualifier). Visio exporté en SVG n'est pas lu : il faut le refaire dans draw.io ou passer par la saisie guidée ;
- **modèle corrigé par l'auditeur** : `-save-model` écrit le modèle complété, l'auditeur le corrige, puis `-model` le relit.

Les **flux observés** d'E4 (NetFlow, IPFIX, sFlow) s'ajoutent comme flux non justifiés (`Model.AddObserved`). Les flux lus dans les configurations des pare-feu viendront d'E23.

## 2. Contrôles automatiques

| Contrôle | Écart levé |
|---|---|
| Segmentation | réseau à plat (serveurs avec d'autres machines sans filtrage) ; poste qui joint directement une base de données ; zone d'administration reliée sans filtrage ; pas de zone d'administration |
| Flux | flux non justifiés ; flux sensibles en clair (FTP, Telnet, HTTP, POP3, IMAP, LDAP, SNMP, VNC, SMB) |
| Exposition de l'administration | ports d'administration (SSH, RDP, WinRM, VNC, Proxmox, SNMP…) joignables depuis Internet |
| Points uniques de défaillance | un seul pare-feu sans redondance, un seul lien Internet, un seul contrôleur de domaine |
| Sauvegardes | aucune fonction de sauvegarde (à rapprocher d'E14) |
| Journalisation et détection | zone qu'aucune fonction de journalisation et de détection ne couvre |
| **Défense en profondeur** | nombre de barrières filtrantes entre Internet et chaque actif critique, sur le chemin le moins protégé ; moins de deux, c'est un écart |

Chaque écart porte sa recommandation, ses références (ANSSI : interconnexion à Internet, cloisonnement, administration sécurisée ; ISO/IEC 27001 A.8.20, A.8.21, A.8.22, A.8.13 à A.8.16), et ce qu'il touche : **confidentialité, intégrité, disponibilité**.

## 3. Livrables

```sh
ghostd archaudit -netmap labo.json -org "Laboratoire" -out architecture.md -svg schema.svg -save-model modele.json
```

- **Rapport** (Markdown) :
  - synthèse par confidentialité, intégrité et disponibilité ;
  - écarts avec constat, recommandation et références ;
  - défense en profondeur ;
  - entretiens ;
  - **plan cible** : zones, filtrage par défaut refusé, administration par bastion, deux barrières, journalisation, redondance.
- **Schéma** SVG généré : zones, équipements (★ pour les critiques), liaisons filtrées en bleu et non filtrées en rouge pointillé.
- Le scellement et l'horodatage passent par l'export PDF d'E11 (branche `claude/ghost-e11-rapports`).

## 4. Vérifications

Tests :
- **critère de fin d'E22** : la carte du laboratoire (`msf2`, `lnx`, `web` sur `10.66.0.0/24`) donne une seule zone sans filtrage, l'écart « réseau à plat » et une recommandation de segmentation précise ;
- chacun des contrôles sur un modèle construit pour eux ;
- flux justifié et chiffré sans écart ;
- défense en profondeur comptée ;
- modèles invalides refusés ;
- import draw.io (zones, étiquettes HTML nettoyées, types, liaisons) ;
- schéma compressé refusé ;
- SVG bien formé.

**Non vérifié** : un vrai export draw.io ou Visio de client, et l'essai sur le laboratoire réel (le test utilise une carte qui imite celle du laboratoire).
