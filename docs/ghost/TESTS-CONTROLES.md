# Tests contrôlés (volet 4)

Branche : `claude/ghost-volet4-tests-controles`. Code nouveau uniquement, l'existant n'est pas modifié.

Ce volet fournit le **cadre** des tests réalisés par les auditeurs : convention signée, portail de contrôle avant chaque étape, approbations, arrêt d'urgence et règles de preuve. Il ne contient aucune technique de test : celles-ci relèvent de la compétence et de la responsabilité d'auditeurs qualifiés (repère : qualification PASSI de l'ANSSI pour un cabinet).

## Déroulement d'une mission

1. **Convention** : rédiger et faire signer la convention (modèle : `CONVENTION-AUDIT-MODELE.md`), puis la traduire en fichier `ghost.convention.v1` (exemple : `exemples/convention.json`).
2. **Contrôle** : `ghost-roe check -convention convention.json`. Refus si une signature, un contact d'urgence de chaque côté, un créneau ou une interdiction obligatoire manque.
3. **Avant chaque étape**, l'auditeur décrit l'étape (`step.json` : cible, niveau, type, approbations) et interroge le portail :
   `ghost-roe gate -convention convention.json -step step.json -operator "A. Martin" -stop-file /var/lib/ghost/STOP -data /var/lib/ghost`.
   Le portail journalise la décision **avant** de répondre ; sans journal, la réponse est un refus.
4. **Arrêt d'urgence** : `ghost-roe stop -stop-file /var/lib/ghost/STOP -operator NOM -reason "..."`. Tant que le fichier existe, tout est refusé. L'arrêt prend effet même si le journal est indisponible. Pour reprendre, supprimer le fichier, après accord des deux parties.
5. **Preuve** : chaque faiblesse démontrée est décrite dans un enregistrement de preuve vérifié par `ghost-roe proof -in preuve.json` : données conservées « none » ou « masked », nettoyage déclaré, et arrêt de la procédure si une perturbation a été observée.
6. Les constats rejoignent le rapport de cabinet (`ghostd cabinet build`).

## Règles du portail

| Condition | Sinon |
|---|---|
| Convention complète et signée par le client et le cabinet | refus |
| Pas d'arrêt d'urgence en vigueur (fichier présent ou état inconnu = arrêt) | refus |
| Heure dans un créneau convenu | refus |
| Cible dans le périmètre et non exclue (l'exclusion prévaut) | refus |
| Niveau ≤ niveau maximal de la convention | refus |
| Type d'action non interdit (7 interdictions permanentes) ; ingénierie sociale seulement si cochée | refus |
| L3 : accord du cabinet ; L4-L5 : accord du client **et** du cabinet, deux personnes distinctes, donné après la signature et depuis moins de 12 heures | refus |

## Pour l'intégration (à faire par toi)

1. **Cœur GHOST** : le point de décision (`internal/policy`), les approbations (`internal/approval`) et le coupe-circuit existent déjà. Le plus propre est de reporter la convention dans le mandat :
   - `Scope`, `Exclusions` → `model.Mandate.AssetIDs` et `Exclusions` ;
   - `MaxLevel` → `Mandate.MaxLevel` ; `Windows` → `NotBefore`/`NotAfter` (ou une liste de créneaux à ajouter au modèle, à signaler dans la PR car `internal/model` est partagé) ;
   - `MaxRate` et `Prohibited` → `RulesOfEngagement.MaxRequestsPerSecond` et `ForbiddenTechniques` ;
   - la règle d'approbation double L4-L5 → vérifier qu'elle correspond à celle de `internal/approval`, sinon l'aligner.
2. **Arrêt d'urgence** : relier `ghost-roe stop` au coupe-circuit existant (`internal/emergency` et le kill switch du cœur) plutôt qu'à un simple fichier.
3. **ghostd** : si tu préfères une sous-commande, ajouter `"roe"` dans `cmd/ghostd/cli.go` en réutilisant `cmd/ghost-roe/main.go`.
4. **Rapport** : ajouter au rapport de cabinet une annexe « Déroulement des tests » listant les décisions du journal `roe-ledger` (autorisées, refusées, arrêts).

## Limites

- Le portail contrôle ce qu'on lui déclare : une étape non soumise au portail n'est pas couverte. D'où l'intérêt de l'intégrer au cœur, où rien ne s'exécute sans décision.
- La signature de la convention est attestée par l'empreinte du document signé, pas vérifiée cryptographiquement (signature électronique qualifiée à prévoir si besoin).
