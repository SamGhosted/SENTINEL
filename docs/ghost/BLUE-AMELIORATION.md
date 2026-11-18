# GHOST — module blue : amélioration continue (palier D7)

*Septième sous-chantier du palier D. Une détection qui ne s'améliore pas dérive : faux positifs qui lassent les analystes, techniques jamais vérifiées, règles retouchées qui perdent ce qu'elles détectaient. D7 ferme la boucle :*

- *les **verdicts** des analystes mesurent chaque règle et font **proposer** des réglages ;*
- *des **exercices** vérifient, technique par technique, ce que la détection voit réellement (§15.2) ;*
- *des **scénarios de non-régression** rejouent des cas réels sur les règles en service ;*
- *un **rapport périodique** rassemble le tout, avec une correspondance indicative vers les référentiels.*

Code :
- `ghost/internal/blue/improve` : verdicts et réglages, exercices, scénarios, rapport ;
- `ghost/internal/ctl/blue_improve.go` : opérations, lecture du registre ;
- `ghost/cmd/ghostd/blue.go` : commandes.

**GHOST propose, l'administrateur décide** : rien ici ne modifie une règle. Toute inscription (verdict, exercice, scénario) est **journalisée avant** d'être écrite dans un livre chaîné, `DATA/blue-improve/book.jsonl`. Le registre reçoit des identifiants, des règles, des verdicts et des nombres, **jamais** le commentaire d'un analyste, une entité ou le contenu d'un évènement.

## 1. Boucle de retour et réglage

```sh
./ghostd blue feedback -alert ID -verdict true_positive|false_positive|benign [-comment "…"] -as analyste
./ghostd blue tuning -as responsable
```

- Verdicts possibles :
  - `true_positive` : une menace réelle ;
  - `false_positive` : la règle s'est déclenchée à tort ;
  - `benign` : une activité réelle mais attendue, comme l'outil d'inventaire du client ou un test.

  Un nouveau verdict sur la même alerte remplace l'ancien dans les mesures ; les deux restent au livre.
- `blue tuning` mesure chaque règle en service : vrais, faux, attendus, **précision**, **délai médian de qualification** (de l'alerte au verdict).
- **Propositions** :
  - une règle à seuil (seuil, valeurs distinctes, séquence, pic) dont plus de la moitié des verdicts sont faux ou attendus, sur 10 verdicts au moins : relever son seuil de 50 % ;
  - une règle sans seuil dans le même cas : à revoir (filtre, exemptions) ;
  - une entité jugée attendue 3 fois au moins sur une règle, et **jamais** jugée menace réelle : l'exempter (`allow`). Une entité qui a été une fois une vraie menace n'est jamais proposée.
- La réponse contient un **extrait de `world.json`** (`blue.detection` : `tune`, `allow`), valide en l'état, que l'administrateur relit et applique s'il le veut.

## 2. Vérification de la détection (§15.2)

Le §15.2 prévoit que GHOST rejoue des techniques ATT&CK sans charge nuisible (L3, déconfliction), puis compare la liste exacte de ce qui a été fait à ce qui a été détecté. D7 construit le **côté défense** de cette comparaison. Un **exercice** déclare, pour une organisation et une période (31 jours au plus), les techniques émulées et leur heure : le registre de l'émulation, celui du module red ou celui d'un tiers autorisé, en donne la liste.

```json
{"id": "q4-check", "org": "acme", "title": "Vérification T4", "start": "…", "end": "…",
 "steps": [{"technique": "T1110.001", "at": "…"}, {"technique": "T1486", "at": "…"}]}
```

`blue exercise evaluate -id q4-check` lit les alertes **dans le registre vérifié** et classe chaque étape :
- `detected` : une alerte de l'organisation, de cette technique (ou de sa technique parente, ou d'une de ses sous-techniques), est levée dans les 30 minutes ;
- `missed` : une règle en service couvre la technique, mais rien n'a été levé à temps. C'est à analyser : source absente, seuil, fenêtre ;
- `not_covered` : aucune règle en service ne couvre la technique. C'est la **liste des règles à ajouter**.

Le résultat donne le taux de détection et les techniques à couvrir ; l'évaluation est journalisée. Le rejeu par le module red reste à construire (phase 7) ; cette comparaison est prête à le recevoir.

## 3. Non-régression de la détection

Un **scénario** est un cas réel figé : une pièce d'un dossier d'investigation (D6), avec les règles qui **doivent** se déclencher et, éventuellement, celles qui **ne doivent pas**.

```sh
./ghostd blue scenario save -id guessing -title "…" -case case-… -artifact art-… -expect auth.failures.source -as analyste
./ghostd blue regress -as responsable
```

- Les évènements sont stockés une fois, sous leur empreinte SHA-256. Un fichier altéré fait échouer le scénario, et l'échec est signalé.
- Le rejeu tourne sur un **moteur séparé**, avec le jeu de règles et les listes d'indicateurs en service. Il ne journalise ni n'émet aucune alerte ; seul le résultat est journalisé : empreinte du jeu de règles, réussis, en échec.
- **À chaque démarrage**, tous les scénarios sont rejoués sur les règles en service. Si un réglage de `world.json` (désactivation, seuil) perd une détection, un avertissement nomme le scénario et les règles manquantes ou en trop.

## 4. Rapport périodique et conformité

```sh
./ghostd blue report -org acme [-from T] [-to T] [-json] -as responsable
```

Par défaut, le rapport porte sur les 30 derniers jours (un an au plus). Il est construit à partir :
- du **registre vérifié**, source qui fait foi : évènements acceptés, alertes (par gravité, règle, technique), étapes des réponses ;
- des livres : dossiers ouverts, clos et encore ouverts ; verdicts, précision et délai médian ; exercices de la période ; non-régression ; propositions de réglage ;
- de la couverture ATT&CK des règles en service.

Une **correspondance indicative**, que le responsable de la conformité apprécie, relie la période à des mesures d'ISO/IEC 27001:2022 (annexe A) et de la directive NIS 2 :

| Référentiel | Mesure | Éléments fournis |
|---|---|---|
| ISO/IEC 27001:2022 | A.8.15 Journalisation | évènements acceptés et journalisés |
| ISO/IEC 27001:2022 | A.8.16 Activités de surveillance | alertes, couverture ATT&CK |
| ISO/IEC 27001:2022 | A.5.25 Appréciation des événements | verdicts, délai de qualification |
| ISO/IEC 27001:2022 | A.5.26 Réponse aux incidents | réponses, dossiers |
| ISO/IEC 27001:2022 | A.5.27 Enseignements des incidents | réglages, exercices, non-régression |
| ISO/IEC 27001:2022 | A.5.28 Recueil de preuves | pièces sous empreinte, chaîne de conservation |
| NIS 2 (UE 2022/2555) | art. 21 §2 b) Gestion des incidents | détection, qualification, réponse, dossiers |
| NIS 2 (UE 2022/2555) | art. 23 Notification | chronologie et export vérifiable des dossiers (la notification reste au client) |

### Délais (MTTD, MTTA, MTTC, MTTR)

Le rapport mesure quatre délais, chacun en **médiane, 95e centile et maximum** (jamais une simple moyenne : un incident lent doit rester visible), avec le nombre d'alertes mesurées :

| Délai | Depuis | Jusqu'à | Source |
|---|---|---|---|
| détection (MTTD) | réception de l'évènement qui complète la règle | alerte journalisée | registre (`last_seen` de l'alerte) |
| prise en charge (MTTA) | alerte journalisée | premier verdict, ou ouverture d'un dossier qui la contient | livre des verdicts, dossiers |
| confinement (MTTC) | alerte journalisée | première réponse exécutée (`execution.finish` de la demande) | registre |
| rétablissement (MTTR) | alerte journalisée | clôture du dossier qui la contient | dossiers |

La détection et la prise en charge sont aussi données par gravité. Les alertes propres à GHOST (`ghost.*` : saturation, perte de visibilité) n'entrent pas dans le délai de détection, faute d'évènement source. Les alertes journalisées avant l'ajout de `last_seen` n'ont pas de délai de détection. Pour un dossier, l'heure d'ouverture vaut prise en charge, même si l'alerte y a été rattachée plus tard : c'est une approximation. Les cibles (par exemple moins de 30 s au 95e centile pour les évènements critiques) restent à fixer par des essais de charge sur un environnement de référence.

Le rapport est **journalisé** (qui, organisation, période, empreinte SHA-256 du rapport) avant d'être montré.

Le rapport et l'évaluation d'un exercice lisent tout le registre : ils prennent le **verrou exclusif**, comme `verify`. Pendant ce temps, aucune écriture n'a lieu : les ingestions et les connecteurs attendent.

Plusieurs clients (D8, revue D16 passe 2) : un analyste rattaché à des organisations ne voit la mesure des règles et les propositions de réglage que **sur les verdicts de ses organisations**, ne liste que leurs exercices et scénarios et ne voit que leurs résultats de non-régression. Un scénario porte l'organisation de ses évènements (une pièce d'un seul dossier) ; il ne peut être tiré que d'un dossier que l'analyste peut lire. Un exercice ou un scénario ne change jamais d'organisation : un autre client ne peut pas le remplacer. Le nombre de propositions du rapport ne compte que celles de l'organisation du rapport.

## 5. Limites et pistes

- Un verdict ne peut être donné que sur une alerte encore en mémoire (les 1 000 dernières). Les alertes plus anciennes sont au registre.
- Le rejeu des techniques par le module red (§15.2, phase 7) n'est pas fait. L'exercice se déclare à la main ou à partir du registre de l'émulation.
- Les règles comportementales (D3) ont besoin d'apprentissage : un scénario court ne les déclenche pas, et l'attente doit en tenir compte.
- La correspondance avec les référentiels est indicative. Elle ne remplace pas une appréciation de conformité.
- La lecture complète du registre par le rapport bloque les écritures pendant sa durée. Un index des alertes par organisation est une piste pour les gros registres.

## 6. Tests

- `improve` :
  - mesures, dernier verdict retenu, délai de qualification ;
  - propositions (seuil relevé, exemption seulement d'une entité jamais réellement menaçante) ; extrait de `world.json` valide ; rien sous 10 verdicts ;
  - commentaire et entité absents du registre ;
  - exercice : détectée (y compris par technique parente), manquée (organisation ou délai), non couverte ; validation ;
  - non-régression : réussite, détection perdue par un réglage, scénario altéré, scénario conservé ;
  - journalisation d'abord ;
  - rapport et texte.
- `ctl` : la boucle de bout en bout sur une vraie alerte :
  - verdict ;
  - scénario tiré d'une pièce de dossier, réussi ;
  - exercice évalué sur le registre ;
  - rapport lu dans le registre et journalisé ;
  - rejeu au démarrage, détection perdue signalée après désactivation de la règle.
- `ghostd` : verdict, rapport texte, réglage, erreurs d'usage.
