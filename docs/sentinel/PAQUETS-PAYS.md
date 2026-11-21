# SENTINEL – Paquets pays

> Code : `sentinel/crates/sentinel-pack`. Architecture : §6. Décision : D33.

## 1. Chaîne de confiance

Même racine hors ligne que les alertes : la racine (Ed25519 + ML-DSA-65) certifie une **clé de signature de paquets** limitée à **un pays** (validité ≤ 1 an, révocable). Cette clé signe le **manifeste** du paquet.

```
manifeste = pays, version (strictement croissante), date de création,
            pour chaque fichier : chemin, taille, SHA-256 du fichier, SHA-256 de chaque morceau de 64 Kio
```

On vérifie la signature puis on lit le JSON. Une clé certifiée pour le Japon ne peut pas signer un paquet français.

## 2. Mises à jour par différences

Les morceaux sont adressés par leur empreinte : une mise à jour ne télécharge que les morceaux absents de la version installée (test : un octet modifié dans une carte de 200 Kio → un seul morceau téléchargé).

## 3. Partage de pair à pair

Un voisin transmet le manifeste signé **tel quel** et sert les morceaux. Tout est vérifié contre le manifeste signé : un morceau altéré par un voisin est **refusé**, rien n'est installé, et une source honnête peut ensuite terminer l'installation (critère §14).

## 4. Installation atomique et anti-retour

- Les fichiers sont écrits dans un répertoire temporaire, vérifiés (empreinte de chaque morceau, taille et empreinte de chaque fichier), puis la nouvelle version remplace l'ancienne d'un seul coup.
- Une version **inférieure ou égale** à la version installée est refusée. Le compteur de version est monotone ; sur téléphone il vit dans la base chiffrée (`Store::bump_monotonic`).
- Les manifestes installés sont conservés dans la base chiffrée avec le compteur (`StoreVersionGuard`) ; au démarrage, un manifeste dont la version ne correspond pas au compteur (fichiers remis à une version antérieure sur le disque) est ignoré.
- La **date** du paquet (création du manifeste) est toujours disponible pour l'affichage.

## 3 bis. Partage par fichier (hors ligne)

Un paquet installé s'exporte en un seul fichier `.spkb` (`sentinel-pack::bundle`) :

```
"SPKB" 0x01 | longueur (u32) | manifeste signé, inchangé | (longueur (u32, 1 à 65 536) | morceau)*
```

Le fichier ne fait l'objet d'aucune confiance. Il fournit seulement un manifeste signé, vérifié comme un téléchargement, et des morceaux, chacun comparé au manifeste au moment de l'installation. Un fichier altéré, tronqué ou signé sous une autre racine n'installe rien. Le format est borné : manifeste de 4 Mio au plus, morceaux de 64 Kio au plus, nombre de morceaux limité par la taille maximale d'un paquet. Si le fichier change entre la lecture et l'installation, chaque morceau est revérifié à la lecture.

## 3 ter. Organisation du contenu

| Chemin | Contenu |
|---|---|
| `core.json` | obligatoire, voir §5 |
| fichiers JSON sous `docs/` | documents `{"meta", "sections"}` de l'assistant, d'ACADEMY et de FITNESS ; un document non validé n'est jamais cité |
| fichiers JSON sous `paths/` | parcours à niveaux ([MODULES.md](MODULES.md)) ; un parcours mal formé est ignoré |
| `.pmtiles` sous `maps/` | fond de carte vectoriel (tuiles MVT) ; le premier fichier dont l'en-tête PMTiles v3 est valide pour sa taille est utilisé, les autres sont ignorés |
| `.geojson` sous `maps/` | calques de points du paquet (`shelters`, `health`, `water`…) : un `FeatureCollection` de 4 Mio au plus, nommé par le fichier |
| `glyphs/NotoSans-Regular/<plage>.pbf` | polices des étiquettes (SIL OFL) ; sans elles, la carte s'affiche sans noms |
| autres | lus par chemin depuis le manifeste |

Données de test : `sentinel-keytool dev-pack <devdir> <CC> <version> <now> <outdir>` fabrique un petit paquet signé avec les clés jetables de `dev-ceremony`, dans les deux formes servies (manifeste et morceaux, fichier `.spkb`). Ses textes sont marqués `[TEST]`. Il est généré au lancement des tests, jamais versionné.

## 5. Contenu typé : `core.json`

Numéros d'urgence, autorités, langues, certificats des émetteurs d'alertes, dernière liste de révocation, **règles radio LoRa** (bandes, puissance, rapport cyclique). L'application refuse un réglage LoRa illégal pour le pays (fréquence hors bande, canal qui déborde, puissance ou rapport cyclique trop élevés). Les valeurs réglementaires réelles doivent être validées par un juriste (hors code).

## 6. Bornes

Chemins relatifs sans `..` ni caractères spéciaux, au plus 1 024 fichiers, 2 Gio au total, manifeste ≤ 4 Mio.

## 7. Tests

`tests/packs.rs` : partage par fichier (installation sans serveur, fichier altéré, tronqué, mauvais format, autre racine) ; installation complète puis mise à jour par différence, date affichée, persistance ; retour arrière refusé ; partage pair à pair sans serveur ; morceau altéré refusé ; manifeste altéré (chaque position), signataire d'un autre pays, racine inconnue, certificat expiré refusés. Tests unitaires : chemins dangereux, réglages radio.
