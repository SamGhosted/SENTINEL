# GHOST — mise à jour automatique des bases (évolution E21)

*Les bases de vulnérabilités et de détection se mettaient à jour à la main (`ghost-pkgvuln update`, `ghostd intel`). E21 les rend **automatiques, sûres et visibles**, sans casser la règle D40 : les moteurs et la console restent hors ligne, un seul service séparé télécharge.*

Code :
- `ghost/internal/updater` : enveloppe signée, contrôle complet, installation, retour arrière, état ;
- `ghost/cmd/ghost-updater` : le service ;
- `ghost/internal/console/bases.go` et `basesui/` : la vue « Bases et mises à jour », la réévaluation hors ligne et l'alerte ;
- `ghost/deploy/ghost-updater.service` : l'unité systemd.

## 1. Principe

| Qui | Fait quoi |
|---|---|
| L'éditeur (mode SaaS) | construit les bases (OSV par distribution, KEV, EPSS, pack de veille) et les **signe** (`ghost-updater seal`, Ed25519) |
| `ghost-updater` | télécharge les bases signées depuis le miroir, ou les lit sur un **support amovible** ; vérifie, installe, garde l'ancienne version |
| La console | montre l'état ; après chaque installation, **réévalue hors ligne** les inventaires déjà collectés et alerte |

Le service est le seul composant qui touche au réseau. La console ne télécharge rien : son bouton « Mettre à jour maintenant » **dépose une demande** que le service traite au plus tard dans la minute.

## 2. Bases prises en charge

| Base | Fichier installé (`<espace de travail>/pkgdb/`) | Fréquence par défaut | Contrôle complet avant usage |
|---|---|---|---|
| `kev` | `kev.json` | toutes les 6 heures | lecture du catalogue CISA KEV entier |
| `epss` | `epss.csv.gz` | quotidienne | lecture de tous les scores |
| `osv-<écosystème>` (ex. `osv-Debian_12`) | `osv-<écosystème>.idx.gz` | quotidienne | lecture de l'index entier ; il doit être celui de cet écosystème |
| `intel` | `intel.pack.json` | toutes les 6 heures | signature du pack lui-même et contenu (`ghost.intel.v1`) |

D'autres bases (YARA, réputation, OUI, règles CRS) suivront avec leurs fonctions : il suffit d'ajouter leur type (`updater.KindOf`), avec un lecteur qui valide tout le contenu.

## 3. Sûreté

Chaque base arrive dans une **enveloppe signée** (`ghost.base.v1`) : nom, version, date, source, taille, empreinte SHA-256, contenu, signature Ed25519 de la bibliothèque standard.

Avant de remplacer quoi que ce soit, le service vérifie :
1. la **signature**, par une clé du fichier de confiance (même format que les packs de veille). Sans clé reconnue, rien n'est installé ;
2. la **taille** (bornée par type) et l'**empreinte** ;
3. le **contenu entier**, lu par le lecteur que GHOST utilise ensuite. Une base qui échouerait plus tard est refusée maintenant ;
4. la **version** : une version plus ancienne que celle installée est refusée (pas de rejeu d'une ancienne base). La même version est simplement « à jour » ;
5. la **journalisation** dans le registre signé du service (`bases/ledger`) : sans elle, rien n'est installé (*fail closed*).

Ensuite, il **écrit de façon atomique** (fichier temporaire, synchronisation, renommage) et **garde la version précédente** pour un retour arrière (`ghost-updater rollback -base kev`, journalisé). Une base n'est jamais à moitié remplacée.

**En cas d'échec** (miroir injoignable, signature inconnue, contenu abîmé, version plus ancienne) : la base en service reste, son état passe à « échec » avec la raison, et une **alerte** part (journal et canaux de notification E9, variables `GHOST_BLUE_NOTIFY_*`).

## 4. Réévaluation et alerte immédiate

Après chaque installation, la console (qui détient l'inventaire) **réévalue hors ligne** tous les relevés d'équipements déjà collectés, contre les nouvelles bases, sans aucune nouvelle connexion aux machines.

Quand le catalogue KEV ajoute une entrée et que cette faiblesse est présente sur un équipement de l'inventaire, une **alerte de gravité élevée** part **immédiatement**, sans attendre la prochaine évaluation. Elle nomme les équipements et les CVE : d'abord au registre de la console, puis sur les canaux de notification.

## 5. Vue « Bases et mises à jour »

Elle est servie par la console à l'adresse `/bases`, avec les données de `/api/bases`. Pour chaque base, elle montre :
- la version, la source, la date d'installation ;
- l'état : à jour, échec (avec la raison), absente, ancienne ;
- la prochaine mise à jour.

Une base de **plus de 7 jours** est signalée en tête de vue. Le service envoie aussi une alerte, une fois par jour au plus. Le bouton **« Mettre à jour maintenant »** est réservé aux administrateurs et journalisé dans le registre de la console.

L'onglet de l'application principale de la console (`internal/console/web`) reste à ajouter par le chantier qui la modifie en ce moment. La page `/bases` fonctionne en attendant.

## 6. Utilisation

```sh
# Service (systemd) : vérifie chaque minute ce qui est dû
systemctl enable --now ghost-updater

# Un tour maintenant, toutes les bases
ghost-updater once -force -trust /etc/ghost/updater-trust.json -bases kev,epss,osv-Debian_12

# Réseau isolé : depuis une clé USB
ghost-updater import -dir /media/usb/ghost-bases -trust /etc/ghost/updater-trust.json

# État, retour arrière
ghost-updater status
ghost-updater rollback -base kev -trust /etc/ghost/updater-trust.json

# Côté éditeur (ou administrateur avec sa propre clé) : signer une base
ghost-updater seal -base kev -in known_exploited_vulnerabilities.json -key editor.key -key-id editor-1 -out kev.json
```

Variables : `GHOST_UPDATER_MIRROR`, `GHOST_UPDATER_BASES`, `GHOST_UPDATER_TRUST` (`.env.example`). Aucune n'est un secret.

**Moindre privilège** : l'unité systemd n'ouvre en écriture que `pkgdb/` et `bases/`. Les clés, comptes, relevés et registre de la console lui sont inaccessibles.

## 7. Vérifications et limites

Vérifié par les tests :
- installation, état et périodes (KEV toutes les 6 heures) ;
- retour arrière ;
- refus d'une clé inconnue, d'une enveloppe altérée, d'un contenu abîmé, d'une version plus ancienne, d'une autre base, d'un registre indisponible : à chaque fois, l'ancienne base reste en service et une alerte part ;
- alerte « ancienne » une fois par jour, demande « maintenant » ;
- import depuis un support ;
- index d'un autre écosystème refusé ;
- miroir HTTPS sans redirection ;
- réévaluation et alerte KEV immédiate côté console ;
- tout le parcours `seal`, `import`, `status`, `once` de la commande ;
- fuzzing de l'ouverture des enveloppes.

**Non vérifié** (pas de réseau dans le bac à sable) : le téléchargement depuis un vrai miroir de l'éditeur. La construction des bases chez l'éditeur et la création de ses clés de signature restent à organiser par le propriétaire, comme pour les clés de version. Le critère de fin d'E21 (« une entrée KEV de test qui concerne un paquet de `lnx` produit une alerte sans nouvelle évaluation ») est couvert par les tests, pas encore en laboratoire.

## Mode « sources officielles » (sans éditeur de bases)

Quand ni `GHOST_UPDATER_TRUST` ni `GHOST_UPDATER_MIRROR` ne sont configurés, ou avec `ghost-updater once -official`, GHOST télécharge directement :

- KEV depuis cisa.gov ;
- EPSS depuis epss.empiricalsecurity.com ;
- chaque distribution déjà téléchargée (« Télécharger la base d'une distribution ») depuis OSV, l'index étant reconstruit localement.

La confiance repose alors sur HTTPS vers ces sites. Chaque base est scellée par une clé propre à l'instance (`<espace>/bases/keys/official.key`, identifiant `local-official`), puis passe par les mêmes contrôles qu'une base signée : lecture complète du contenu, version croissante, journalisation avant installation, conservation de l'ancienne version pour le retour arrière.

L'éditeur signé reste prioritaire dès qu'il est configuré. La base `intel` ne vient que d'un éditeur.
