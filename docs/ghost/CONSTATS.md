# Constats : représentation commune, re-test, export

Mise en œuvre de l'architecture §13 (qualité des résultats). Code : `ghost/internal/finding`, adaptateurs dans chaque moteur (`Findings(evidence)`), pilotage `ghostd findings`.

## Modèle

Un **constat** (`Finding`) est identique quel que soit le moteur :

| Champ | Contenu |
|---|---|
| `id` | `F-` + 16 hexa : empreinte SHA-256 de (moteur, technique, cible, règle, clé stable). Ni horloge, ni identifiant de demande : le même constat garde le même identifiant d'une exécution à l'autre. |
| `engine`, `technique`, `target`, `rule`, `title` | Origine, cible (nom, `adresse:port/tcp`…), règle du moteur, intitulé fixe. |
| `severity` | `high`, `medium`, `low`, `info`. |
| `confidence` | `confirmed`, `probable`, `theoretical` (§13), reprise telle quelle de l'existant. |
| `evidence` | `ref` = `sha256:<empreinte du rapport>#<pointeur JSON>` (l'empreinte est celle du registre d'audit, `evidence_sha256`) et `sha256` de l'extrait désigné par le pointeur : la chaîne `/findings/N/evidence` (passive, cbom) ou l'encodage JSON compact de `/hosts/I/services/J` (discovery). **Jamais la donnée** : valeur de cookie, bannière, etc. ne sont pas copiées. |
| `observed_at` | Heure de référence du rapport, donc de l'horloge injectée. Forme canonique seule : RFC 3339 UTC à la seconde (`2006-01-02T15:04:05Z`). |

Un **jeu de constats** (`ghost.findings/v1`) ajoute la source (moteur, technique, cibles, `basis` = empreinte de la demande sans identité ni heure), `complete` (faux si le rapport est partiel) et la liste triée. Mêmes entrées, mêmes octets. Le décodage échoue sur tout champ inconnu, valeur inconnue ou ordre non canonique.

La « clé stable » est choisie par l'adaptateur pour distinguer deux constats d'une même règle sans varier tant que la faiblesse reste la même. Une valeur qui change alors que la faiblesse demeure ne doit pas y entrer, sinon un re-test annoncerait une correction qui n'a pas eu lieu :

| Moteur | Clé |
|---|---|
| passive | nom du cookie pour `HDR-COOKIE-*` (jamais sa valeur) ; vide pour les autres règles, qui ne se déclenchent qu'une fois par sujet (un HSTS encore trop court, une CSP encore permissive restent le même constat). |
| cbom | le certificat (rôle, sujet, préfixe d'empreinte) pour les règles de certificat, sans le compte à rebours ; la version du protocole pour `CBOM-SUITE-*` (retirer une suite faible sur deux n'est pas une correction) ; vide pour `CBOM-CERT-UNTRUSTED` ; l'extrait (fixe) sinon. |
| discovery | vide : l'identité est le port ouvert (`adresse:port/tcp`). L'identification du service peut varier d'une exécution à l'autre ; elle apparaît comme un changement de confiance, jamais comme un port « disparu ». |

**Contenu admis** (le fichier peut être ouvert dans un outil de tickets ou d'analyse de code, qui affiche le texte) : moteur, technique et règle en identifiants simples ; cible en ASCII imprimable, sans espace ni balisage, commençant par une lettre, un chiffre, `[` ou `*` (au plus 512 octets, noms internationalisés sous forme A-label) ; intitulé en texte simple d'au plus 200 octets commençant par une lettre ou un chiffre, sans caractère de contrôle ni de mise en forme (inversion bidirectionnelle, largeur nulle…) ni `<>[]{}|`, accent grave, barre oblique inverse ou `$` ; référence de preuve au format strict. Tout constat ou toute source qui sort de ce cadre est refusé, à la production comme à la lecture. Un constat d'un autre moteur ou d'une autre technique que la source du jeu est refusé.

## Re-test

`finding.Compare(avant, après)` classe par identifiant : **nouveau**, **disparu**, **inchangé** (avec `changed` si gravité ou confiance ont bougé). `before_complete` et `after_complete` reprennent la complétude de chaque exécution : si la première était incomplète, un « nouveau » peut n'être qu'un constat non examiné la première fois. Garde-fous (échec fermé) :

- chaque jeu est revérifié (forme canonique, pas de doublon, constats valides), même construit en mémoire ;
- les deux jeux doivent avoir le même moteur, la même technique et les mêmes cibles, sinon la comparaison est refusée ;
- si le second rapport est incomplet (`complete: false`), les constats absents sont listés en `unverified`, jamais en `gone` : une absence non vérifiée ne prouve pas une correction ;
- `same_basis` indique si la demande était strictement la même.

## Export

- JSON simple : le jeu de constats lui-même.
- **SARIF 2.1.0** : règles et résultats triés, `partialFingerprints["ghostFindingId/v1"]` = identifiant (suivi d'un envoi à l'autre), `security-severity` par règle, localisation logique = cible. Aucun appel réseau : on produit le fichier.

## Commandes

```
ghostd findings get    -in REQUEST.json|- -as NAME [-format json|sarif] [-out FILE]
ghostd findings export -in FINDINGS.json [-format sarif|json] [-out FILE]
ghostd findings diff   -before A.json -after B.json
```

`diff` lit deux fichiers (pas l'entrée standard). `get` passe par le chemin autorisé habituel (décision, journal, jeton) ; rejouer le même fichier de demande est le re-test. `-out` refuse d'écraser un fichier existant (une référence de re-test ne se réécrit pas). `export` et `diff` sont hors ligne.

Le résultat de `ghostd submit` gagne un champ `findings` à côté de `evidence`, qui reste inchangé.

## Limites

- La demande de re-test doit être rejouée par l'opérateur : le démon ne conserve pas les preuves (seule leur empreinte est journalisée).
- Priorisation (exploitation connue, criticité de l'actif) et intégration directe aux outils de tickets : non faites ; l'export SARIF est le point d'entrée.
- Le fichier de constats ne porte pas de signature : sa cohérence avec le registre se vérifie par `evidence.ref`, pas par le fichier seul.
- Les constats du moteur de découverte sont tous `info` (inventaire, pas de jugement). Un changement de service sur un port resté ouvert, à confiance égale, n'apparaît pas dans `changed`.
- Deux constats d'un même identifiant dans un rapport (même cookie déclaré deux fois) n'en font qu'un : le plus grave est gardé.
- L'export SARIF n'a que des localisations logiques (pas de fichier source) : certains outils d'analyse de code exigent une localisation physique.
