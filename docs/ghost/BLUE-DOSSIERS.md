# GHOST — module blue : investigation numérique et dossiers (palier D6)

*Sixième sous-chantier du palier D. C4 donnait la vue d'une alerte à l'instant présent ([BLUE-INVESTIGATION.md](BLUE-INVESTIGATION.md)) : les preuves encore dans la fenêtre de corrélation, rien de durable. D6 ajoute la **gestion de dossiers**. Un dossier rassemble des alertes, des notes, un statut et des **pièces** : des copies figées des évènements, sous empreinte, avec leur **chaîne de conservation**. S'y ajoutent une **chronologie** et un **export vérifiable**.*

Code :
- `ghost/internal/blue/cases` : dossiers, pièces, chaîne de conservation, chronologie, export ;
- `ghost/internal/ctl/blue_cases.go` : opérations et collecte ;
- `ghost/cmd/ghostd/blue.go` : `ghostd blue case …`.

## 1. Un dossier

- Ouvert pour **une organisation**, avec un titre, une gravité (`info` … `critical`) et, éventuellement, des alertes. Il est rattaché à celui qui l'ouvre.
- Statuts : `open`, `contained` (menace contenue, analyse en cours), `closed`. Chaque changement porte sa raison. Un dossier clos n'accepte plus rien : il faut le **rouvrir** explicitement.
- Contenu :
  - des **alertes**, de la même organisation uniquement ;
  - des **notes** d'analystes : texte imprimable, plusieurs lignes, 4 000 octets au plus ;
  - des **pièces**.
- Bornes : 10 000 dossiers ; par dossier, 5 000 étapes d'historique, 500 alertes, 200 pièces.

## 2. Pièces et chaîne de conservation

Une **pièce** est une copie figée d'évènements, sans interprétation :
- les **preuves d'une alerte** : les évènements qui ont déclenché la règle, pris dans la fenêtre de corrélation et, au-delà, retrouvés dans l'entrepôt (D1) par leur numéro ;
- ou le **résultat d'une requête** de l'entrepôt, toujours **limitée à l'organisation du dossier**.

À la collecte :
1. le contenu (JSON des évènements) est écrit **une seule fois**, sous son **empreinte SHA-256** : `DATA/blue-cases/artifacts/<empreinte>.json`, mode 0600, écrit à côté puis renommé. Un fichier existant n'est jamais écrasé ; s'il ne correspond plus à son empreinte, la collecte échoue ;
2. la collecte est **journalisée au registre** : dossier, pièce, empreinte, taille, nombre d'évènements, origine, qui ;
3. elle est inscrite au livre du dossier.

Les mêmes évènements collectés deux fois donnent la même pièce : pas de doublon.

**Chaîne de conservation** :
- Le livre des dossiers (`DATA/blue-cases/book.jsonl`) est un **journal chaîné** : chaque étape d'un dossier y est ajoutée, jamais réécrite (ouverture, alerte, note, statut, collecte, vérification, export).
- Chaque étape porte son rang dans l'histoire du dossier. Un livre modifié, ou dont des étapes ont été retirées ou déplacées, **refuse le démarrage**.
- Chaque étape est aussi **revalidée** à l'ouverture comme à son inscription (organisation, gravité, statut, alerte, empreinte et identifiant d'une pièce, auteur) : le livre est chaîné, pas signé, et l'empreinte d'une pièce nomme un fichier ; une entrée impossible refuse le démarrage (revue D16 passe 2).
- Chaque étape est **journalisée au registre GHOST avant** d'être écrite : si le registre refuse, rien n'est inscrit. Le registre, signé et ancré, est le témoin indépendant de la conservation : il fixe qui a collecté quelle empreinte, et quand.
- **Vérifier** un dossier (`blue case verify`) recalcule l'empreinte et la taille de chaque pièce et les compare à leur enregistrement. La vérification est elle-même journalisée (nombre de pièces intactes et en échec).
- Toute lecture d'une pièce (chronologie, export) revérifie son empreinte : une pièce modifiée fait échouer la lecture, jamais en silence.

## 3. Pas de donnée sensible exposée

- Le **registre** ne reçoit que des identifiants, des empreintes, des tailles et des statuts. Il ne reçoit **jamais** le titre d'un dossier, le texte d'une note (seulement son empreinte), le contenu d'une pièce ni les adresses ou comptes observés.
- Les dossiers et les pièces restent dans le répertoire des données (0700, fichiers 0600).
- **Lire** un dossier (`show`), sa chronologie (`timeline`) ou l'**exporter** montre des données du client. Ces lectures sont journalisées **avant** de répondre (`blue.case.viewed`, `blue.case.exported`) ; sans registre, rien n'est montré.
- Toutes les opérations exigent l'identité de qui agit (`-as`).

## 4. Chronologie

`blue case timeline` assemble, dans l'ordre :
- les **évènements** des pièces (une seule fois chacun, même présents dans plusieurs pièces ; 5 000 au plus, les premiers dans le temps) ;
- les **alertes** du dossier, et celles qui ne sont plus en mémoire (signalées comme telles) ;
- les **réponses** planifiées ou appliquées pour ces alertes (C3, D5) ;
- l'**histoire du dossier** lui-même.

Chaque évènement indique la pièce qui le contient.

## 5. Export vérifiable

`blue case export -id ID -out dossier.json -as NOM` produit un **paquet** :
- l'état et l'histoire du dossier ;
- chaque pièce avec son contenu ;
- l'empreinte SHA-256 du paquet entier.

Le fichier est créé en mode 0600 et n'est jamais écrasé. L'export est journalisé avec l'empreinte du paquet. Une pièce altérée empêche l'export.

Celui qui reçoit le paquet le vérifie **sans serveur** : `ghostd blue case verify-bundle -in dossier.json` contrôle l'empreinte du paquet et celle de chaque pièce. Il peut aussi comparer l'empreinte du paquet à celle inscrite au registre.

## 6. Commandes

```sh
./ghostd blue case open -org acme -title "…" -severity high -alerts ID1,ID2 -as analyste
./ghostd blue case list [-org acme] [-status open] -as analyste
./ghostd blue case link -id case-… -alert ID -as analyste
./ghostd blue case note -id case-… -text "…" -as analyste
./ghostd blue case collect -id case-… -alert ID -as analyste                 # preuves d'une alerte
./ghostd blue case collect -id case-… -src 203.0.113.0/24 -from T -to T -label "…" -as analyste
./ghostd blue case status -id case-… -status contained -reason "…" -as responsable
./ghostd blue case show|timeline|verify -id case-… -as NOM
./ghostd blue case export -id case-… -out dossier.json -as NOM
./ghostd blue case verify-bundle -in dossier.json                           # hors ligne
```

## 7. Limites et pistes

- Les pièces sont des évènements de GHOST. La collecte de fichiers ou d'images sur les machines surveillées (copie de disque, mémoire) agirait sur un système du client : elle passerait par le modèle d'autorisation, avec une technique et un niveau propres. C'est une piste, pas fait ici.
- Le résultat d'une chasse (D4) n'est pas encore rattachable tel quel ; on collecte la même requête.
- Un export passe par la socket, limitée à 16 Mio par réponse : un dossier plus gros s'exporte pièce par pièce (piste).
- Pas de suppression de dossier ni de pièce : c'est voulu (pas d'effacement de traces). Une politique de conservation des dossiers clos reste à définir avec le client.
- L'identité est déclarée (`-as`), comme partout dans `ghostd` (voir GHOSTD.md, « Limites »).
- La suppression des **dernières** étapes d'un livre garde une chaîne valide : elle se constate en comparant avec le registre d'audit, qui a reçu chaque étape (dossier, rang) avant son écriture, pas automatiquement au démarrage.

## 8. Tests

- `cases` :
  - vie d'un dossier ; refus d'une alerte d'une autre organisation ; dossier clos puis rouvert ;
  - fichier de pièce en 0600 ;
  - rien de sensible au registre, empreinte ancrée ;
  - reconstruction identique après réouverture ;
  - rien d'inscrit sans registre ;
  - pièce modifiée détectée par la vérification (journalisée), la lecture, la chronologie et l'export ; fichier jamais écrasé ;
  - livre modifié refusé ;
  - chronologie (ordre, dédoublonnage, alertes, réponses, histoire) ;
  - export vérifiable seul ; paquet ou dossier altéré refusé ;
  - validation ;
  - fuzzing `FuzzVerifyBundle`.
- `ctl` : de bout en bout depuis une vraie alerte :
  - ouverture et collecte des preuves ;
  - requête limitée à l'organisation ;
  - chronologie et accès journalisés ;
  - contenu absent du registre ;
  - export vérifiable, vérification ;
  - dossier conservé après redémarrage, clôture.
- `ghostd` : ouverture, collecte, export dans un fichier, vérification hors ligne, paquet altéré refusé, erreurs d'usage.
