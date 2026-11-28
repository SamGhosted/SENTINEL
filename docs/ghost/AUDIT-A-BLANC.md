# Audit à blanc et préparation à la certification (E26)

GHOST conduit un audit à blanc ISO/IEC 27001:2022 sur les 93 mesures de l'annexe A, comme le ferait un auditeur de certification. Il s'appuie sur la déclaration d'applicabilité du module de gouvernance. Un audit à blanc prépare la certification ; seul un organisme accrédité certifie.

## Le fichier d'audit

Le fichier d'audit (`ghost.mockaudit.v1`) contient :
- **documents** : politiques, procédures, comptes rendus, captures, exports. Chacun porte une version, un propriétaire, une date de validité, une périodicité de revue, et les mesures de l'annexe A qu'il démontre. Il peut aussi citer d'autres référentiels : ISO 27002 (même numérotation), NIS2, guides nationaux.
- **entretiens** par rôle (direction, informatique, ressources humaines, achats, services généraux) : réponses « oui », « partiel », « non » ou « sans objet », avec un commentaire et les documents cités.
- **visites** : constats sur site, positifs ou négatifs, rattachés aux mesures, avec photos et documents.
- **évaluations** de l'auditeur, qui priment sur la proposition de GHOST : « conforme », « partiellement conforme », « non conforme » ou « non applicable ». Un écart est qualifié de non-conformité majeure, mineure ou d'observation. « Non applicable » exige une justification.
- **exclusions** de la déclaration d'applicabilité, avec leur justification (§6.1.3 d).
- **actions** : responsable, échéance et état.

Exemple complet : `ghost/internal/mockaudit/testdata/lab-org.json`, une organisation fictive de laboratoire. Les grilles d'entretien couvrent ensemble les 93 mesures. Pour les afficher :

```
ghostd mockaudit grid -role informatique
```

## Preuves

- **Documentaires** : elles sont stockées chiffrées en AES-256-GCM (bibliothèque standard). La clé est `DATA/evidence.key`, hors de Git, à garder dans le coffre. Chaque dépôt et chaque accès est inscrit au registre signé **avant** d'avoir lieu, avec son motif. Le fichier d'audit garde l'empreinte de la version déposée ; une version différente est refusée à la lecture.
  ```
  ghostd mockaudit evidence-add -audit audit.json -id DOC-5-5.1 -file politique.pdf -operator alice
  ghostd mockaudit evidence-get -audit audit.json -id DOC-5-5.1 -operator bob -reason "audit à blanc" -out copie.pdf
  ```
- **Techniques, automatiques** :
  - les audits de configuration (`-exports`) ;
  - les jeux de constats des moteurs de GHOST (`-sets`), rattachés aux mesures qu'ils démontrent. Par exemple : vulnérabilités → 8.8, sauvegardes → 8.13, identités → 5.15, 5.18 et 8.2, journaux et détection → 8.16, code → 8.25 et 8.28.

  Une analyse complète sans constat significatif est une preuve ; des constats élevés sont un écart grave.
- **Rappels** : les documents expirés ou à revoir dans les 30 jours sont listés dans le rapport. Ils sont destinés aux canaux de notification (E9).

## Évaluation des écarts

Pour chaque mesure, GHOST propose une évaluation, que l'auditeur confirme ou remplace :

| Situation | Proposition |
|---|---|
| exclusion justifiée | non applicable |
| preuve documentaire, technique ou de visite, sans écart | conforme |
| preuve et écart | partiellement conforme, non-conformité mineure (majeure si un résultat technique est grave) |
| écart sans preuve, avec un « non » en entretien ou un résultat technique grave | non conforme, non-conformité majeure |
| écart sans preuve | non conforme, mineure |
| seulement déclaré en entretien, sans preuve | partiellement conforme, observation |
| rien | non évalué |

Un document expiré compte comme un écart, pas comme une preuve.

## Plan d'action et état de préparation

Le plan reprend les actions de l'organisation. Il en propose une pour chaque écart qui n'en a pas, avec un responsable « à désigner » et une échéance selon la gravité :
- majeure : 30 jours ;
- mineure : 90 jours ;
- observation : 180 jours.

Le suivi des actions se fait comme celui des corrections (E10).

L'état de préparation prend l'une des valeurs suivantes :
- « prêt pour l'audit de certification » : aucune majeure, au plus 3 mineures, au moins 90 % ;
- « presque prêt » : aucune majeure ;
- « non prêt » : au moins une majeure ;
- « évaluation incomplète » : au moins une mesure non évaluée.

La correspondance indicative avec l'article 21, paragraphe 2, de NIS2 est donnée mesure par mesure.

## Suivi dans le temps

`-previous audit-a-blanc.json` compare deux audits à blanc. Le rapport donne alors :
- le progrès par mesure ;
- le nombre de mesures conformes avant et après, par chapitre (5 organisationnel, 6 personnes, 7 physique, 8 technologique) ;
- l'évolution du taux de préparation.

## Livrables

```
ghostd mockaudit run -audit audit.json -exports srv1.json -sets vulns.json,ad.json -previous ancien/audit-a-blanc.json -operator alice -out livrables/
```

La commande produit, chacun avec un sceau Ed25519 détaché (comme les rapports, E11), et inscrit leurs empreintes au registre :
- le rapport d'audit à blanc (`audit-a-blanc.md`) : synthèse, NIS2, écarts par chapitre et par mesure avec les preuves citées, plan d'action, documents à revoir ;
- le résultat (`audit-a-blanc.json`) ;
- la déclaration d'applicabilité mise à jour (`.md` et `.csv`, au format du module de gouvernance).

## Critère de fin (test)

`TestLabOrgEndCriterion`, sur l'organisation fictive de laboratoire :
- les 93 mesures sont évaluées, et chacune des 92 mesures applicables a au moins une preuve documentaire ou technique (8.30 est exclue avec justification) ;
- un document expiré, une vulnérabilité élevée (8.8 en non-conformité majeure), une restauration jamais testée (8.13) et une porte de salle serveur ouverte (7.3) donnent les écarts attendus ;
- le rapport d'écarts et le plan d'action sont produits ;
- la décision de l'auditeur prime sur la proposition ;
- une comparaison six mois plus tard montre le progrès ;
- les quatre livrables se vérifient avec leur sceau.

## Limites

- Les libellés des mesures sont courts. Le texte des normes est protégé et n'est pas reproduit.
- La correspondance NIS2 est indicative. Les référentiels nationaux sont cités par référence (`refs`), sans grille propre.
- La page de la console est à faire : `internal/console/web` est en cours ailleurs. Le fichier d'audit et les livrables sont prêts à y être branchés.
