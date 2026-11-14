# `ghostd autorun` — évaluation autonome à partir d'un objectif (R9)

Objet : à partir d'un **objectif** (mandat déjà publié, cibles couvertes par
ce mandat, niveau maximal, déclarations pour les moteurs), enchaîner
automatiquement les moteurs existants, **uniquement par le chemin gardé**, et
produire un rapport. C'est `internal/autorun` câblé en commande : voir le
code pour le contrat exact (`internal/autorun/doc.go`) et
`TODO-FINALISATION.md` §A pour le suivi.

## Ce que ce n'est pas

Aucune capacité nouvelle : chaque étape est un moteur existant, inoffensif
(découverte, identification, ressource exposée, conformité web,
caractérisation). La commande n'appelle jamais `Execute` : elle planifie
(`Plan`, qui n'exécute rien) puis soumet chaque requête au cœur en cours
d'exécution (`ghostd serve`), exactement comme `ghostd submit` — point de
décision, jeton d'exécution, contrôleur d'egress et journal s'appliquent sans
changement.

## Utilisation

```sh
ghostd autorun -mandate m-1 -as alice -targets 198.51.100.0/24 -max-level L3 \
                -campaign c-1 -campaign-techniques exposed-resource,web-exposure \
                -ports 80,443 -active-paths /backup.sql,/.git/config \
                -web-paths /portal,/docs/ \
                [-identities EXPORT.json -bindings BINDINGS.json] \
                [-format markdown|json] [-out rapport.md]
```

- `-mandate`, `-as`, `-targets`, `-max-level` sont **obligatoires** : un
  mandat déjà publié (`ghostd mandate publish`) couvrant les cibles, un
  opérateur de ce mandat, et le niveau maximal à planifier (jamais plus que
  L4 : L5 est hors de portée, quel que soit le mandat).
- `-campaign` et `-campaign-techniques` annoncent le cadre de campagne (§12) :
  à partir de L3, une technique non annoncée n'est pas planifiée.
- Les autres indicateurs (`-ports`, `-scheme`, `-host`, `-rate`,
  `-active-paths`, `-web-paths`, `-redirect-params`, `-reflect-params`,
  `-error-params`, `-investigate-paths`, `-signatures`) sont la déclaration de
  l'opérateur pour chaque moteur ; un moteur sans déclaration est **passé**
  (jamais deviné).
- `-identities` et `-bindings` (facultatifs, ensemble) composent les
  expositions trouvées avec un export d'identités du client
  (`idgraph.Export`) pour des chemins d'escalade hypothétiques, **hors
  ligne**.

## Jamais d'auto-approbation

Cette commande **ne détient aucun moyen d'approuver** une étape qui en a
besoin (le cadre `autorun.Config.Approve` reste `nil`). Si le point de
décision demande une approbation humaine, l'exécution **s'arrête net, fail
closed** : les étapes restantes sont marquées « not_run », le rapport porte
la mention PARTIAL. L'opérateur approuve la requête échoée
(`ghostd approval approve`, hors de cette commande) puis relance.

## Ce qu'elle affiche et écrit

Un résumé par étape (phase, moteur, niveau, statut, requêtes, constats) sur
la sortie standard, puis le rapport complet (Markdown par défaut, ou JSON)
dans `-out` (ou la sortie standard). Code de sortie non nul si l'exécution
s'est arrêtée fail closed.

## Limites honnêtes

- Plafond L4 : aucune étape d'exploitation/élévation « vivante » n'existe
  encore (voir `PREUVE-IMPACT.md`) ; la table `Spec` d'`internal/autorun` est
  le point d'extension pour un futur moteur, revu et borné de la même façon.
- Les chemins d'escalade composés depuis un export d'identités sont des
  **hypothèses**, jamais des preuves.
