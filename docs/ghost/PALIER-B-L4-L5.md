# Palier B — moteurs L4 et L5 (B3, B4)

Ce document décrit les deux moteurs d'évaluation autorisée des niveaux les plus
élevés. Les deux passent par le chemin gardé complet : mandat → point de
décision → cadre de campagne (§12.1) → approbation humaine → jeton → contrôleur
d'egress → isolation. Les deux refusent par défaut (*fail closed*) et respectent
la minimisation des données (§13). Vocabulaire neutre (voir `docs/GLOSSAIRE.md`).

## B3 — moteur L4 « investigation approfondie » — FAIT

Paquet `internal/engines/investigate`, technique `resource-characterization`
(niveau minimum L4, `FragileSafe=false`).

Il approfondit une observation L3 (« ce chemin répond publiquement ») en une
observation L4 (« ce chemin expose un contenu correspondant à un marqueur
sensible déclaré »).

- L'opérateur déclare les chemins et les marqueurs (`label=marqueur`,
  séparés par `;`) ; les deux font partie de l'empreinte canonique de la
  requête, donc l'approbateur voit exactement ce qui sera lu et recherché.
- Une requête GET minimale par chemin déclaré ; au plus 8 Kio du corps sont
  lus pour tester les marqueurs, puis écartés. La preuve ne retient que les
  *labels* qui ont correspondu, une empreinte SHA-256 de l'extrait et les
  métadonnées annoncées par le service — jamais le contenu brut (la vraie
  valeur secrète ne touche ni la preuve, ni un *finding*, ni le registre).
- Aucune redirection suivie, aucune authentification tentée ; validation
  stricte des chemins/hôtes/marqueurs écartant toute injection de ligne de
  requête ou d'en-tête. Pas d'actifs fragiles.
- Le point de décision exige déjà deux approbateurs distincts à L4.

## B4 — moteur L5 « remédiation approuvée » — À FAIRE (session cloud)

Paquet `internal/engines/remediate`, technique `reversible-config-change`
(niveau minimum L5, `FragileSafe=false`).

C'est le premier moteur qui **modifie** un système client. Il n'est donc permis
que sous les garanties les plus fortes.

Invariants non négociables :

1. **Réversibilité obligatoire.** La requête doit porter un plan de retour
   arrière complet (méthode + chemin + corps de l'opération inverse). Sans plan
   valide, le moteur refuse (*fail closed*). Le plan fait partie de l'empreinte
   de la requête : l'approbateur voit comment l'action sera annulée.
2. **Double approbation dont une côté client.** Le point de décision impose
   déjà à L5 deux approbateurs distincts dont un `ClientApprover`
   (`internal/approval/doc.go`) ; le moteur s'appuie dessus et n'a pas à
   recompter les rôles, mais il exige une justification non vide et le plan de
   retour arrière.
3. **Tout par l'egress.** Aucune connexion directe ; chaque requête passe par
   la session ouverte avec le jeton.
4. **Minimisation des données.** Les corps de réponse ne sont jamais stockés :
   seules des empreintes (état avant/après) et les codes de statut le sont.
5. **Déterminisme.** Preuve reproductible, horloge injectée.

Déroulé de `Execute` :

1. Valider ; refuser si le plan de retour arrière ou la justification manque,
   si la méthode n'est pas dans la liste blanche `{PUT, PATCH, POST, DELETE}`,
   ou si un chemin/hôte est invalide.
2. Capturer l'état avant (GET `verify_path` si fourni) → empreinte.
3. Soumettre le changement déclaré (une requête méthode + chemin + corps).
4. Capturer l'état après (GET `verify_path`) → empreinte.
5. Si le changement échoue (statut non 2xx) ou si la vérification montre qu'il
   n'a pas pris effet, exécuter le plan de retour arrière déclaré et consigner
   son résultat.
6. Preuve : chemin, méthode, empreinte avant, statut du changement, empreinte
   après, retour arrière tenté ou non et son statut, le plan de retour arrière
   (empreinte du corps, pas le corps brut), limites.

Le moteur se branche dans le module *red* (`register`, `factory`, `findings`)
exactement comme `investigate`, et les tests « doré » de la liste des moteurs
(`internal/ctl/modules_test.go`, `cmd/ghostd/cli_test.go`) sont mis à jour pour
le nouveau moteur (ordre alphabétique : …, `investigate`, `passive`,
`remediate`).
