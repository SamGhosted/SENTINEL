# Gouvernance : PSSI, déclaration d'applicabilité ISO 27001, EBIOS RM

Branche : `claude/ghost-gouvernance`. Ajouts, plus une correction de référence dans le questionnaire organisationnel (voir la fin).

GHOST produit des **brouillons fondés sur des preuves**, à partir de ce qu'il sait déjà (revue organisationnelle `orgaudit`, revue de configuration `confaudit`, constats des autres volets). Chaque affirmation indique d'où elle vient, chaque manque est signalé, rien n'est présenté comme décidé. La direction valide ; la certification ISO 27001 relève d'un organisme accrédité. Les textes des normes ISO sont protégés : seuls les numéros et des intitulés courts en français sont repris.

```
ghost-gouvernance pssi  -org "Exemple SARL" -answers reponses.json -out pssi.md
ghost-gouvernance soa   -org "Exemple SARL" -answers reponses.json -config srv1.json,ad.json \
                        -decisions decisions.json -capabilities "GHOST Blue=8.15,8.16;Registre NIS2=5.24,5.26" \
                        -format csv -out ddA.csv
ghost-gouvernance ebios -org "Exemple SARL" -answers reponses.json -sets conf-set.json,org-set.json,zap-set.json -out ebios.md
```

## 1. Brouillon de PSSI

Politique en 13 thèmes (gouvernance, conformité, actifs, ressources humaines, accès, exploitation, réseau, données et sauvegardes, fournisseurs, journalisation et incidents, continuité, physique, développement), avec ses références ISO 27001 et ANSSI. Chaque engagement porte son état constaté : *en place*, *partiellement en place*, *à mettre en place*, *à vérifier* (pas de donnée) ou *sans objet*. Les engagements non tenus forment le plan d'action. Bloc d'approbation par la direction en fin de document.

## 2. Déclaration d'applicabilité (ISO/IEC 27001:2022, Annexe A)

- Les **93 contrôles**, chacun avec : applicable ou non, justification, état (*mis en œuvre*, *partiel*, *non mis en œuvre*, *à déterminer*, *non applicable*), preuves et écarts.
- Sources des preuves : réponses d'entretien (rattachées aux contrôles que cite chaque question), résultats de configuration (par domaine : identités → 8.2, 8.5, 5.17 ; réseau → 8.20 à 8.22 ; journaux → 8.15 à 8.17 ; durcissement → 8.9, 8.19 ; données → 8.24, 8.13 ; correctifs → 8.8), et outils déclarés en place (`-capabilities`).
- **« À déterminer » n'est jamais « en place »** : un contrôle sans information doit être examiné.
- Exclusions : fichier `ghost.soa.decisions.v1` ; une exclusion **sans justification est refusée** (§6.1.3 d de la norme).
- Sortie Markdown ou CSV (tableur ; les cellules commençant par `=`, `+`, `-`, `@` sont neutralisées contre l'injection de formules).

Exemple de décisions :
```json
{"format": "ghost.soa.decisions.v1",
 "controls": {"8.30": {"applicable": false, "justification": "Aucun développement externalisé."}}}
```

## 3. Dossier de préparation EBIOS Risk Manager

GHOST ne remplace pas les ateliers : il les prépare.

| Atelier | Ce que GHOST apporte |
|---|---|
| 1 — Cadrage et socle | biens supports observés ; **écarts au socle** (entretien et configuration) avec leurs références. Valeurs métier et événements redoutés : à compléter |
| 2 — Sources de risque | catalogue de départ pour une PME (rançongiciel, fraudeur, concurrent, interne, hacktiviste, prestataire compromis, opportuniste), à évaluer |
| 3 — Écosystème | parties prenantes à cartographier ; signale quand les contrats des prestataires manquent de clauses de sécurité |
| 4 — Scénarios opérationnels | **faiblesses réelles rangées par phase** (Connaître, Rentrer, Trouver, Exploiter), avec gravité, confiance et preuve, et une indication de facilité par phase. La cotation V1 à V4 reste décidée en atelier |
| 5 — Traitement | mesures par priorité (P1 30 jours, P2 90 jours, P3 6 mois) et phase qu'elles coupent ; acceptation des risques résiduels par la direction |

Le classement par phase se fait sur l'identifiant de la règle (par exemple SSH ou mot de passe → Rentrer ; Kerberos ou comptes à privilèges → Trouver ; sauvegardes ou journaux → Exploiter ; version annoncée → Connaître).

## Correction faite au passage

La question `ORG-GOV-RISK` (analyse de risques) citait à tort le contrôle 5.7 de l'Annexe A (renseignement sur les menaces). L'appréciation des risques relève des **clauses 6.1.2 et 8.2** de l'ISO/IEC 27001 (et de l'ISO/IEC 27005), pas de l'Annexe A. Référence corrigée dans `internal/orgaudit/questions.go`. **À reporter** si tu intègres d'abord une autre branche contenant ce fichier.

## Pour l'intégration (à faire par toi)

1. Sous-commandes `ghostd` si tu préfères aux binaires séparés.
2. Ajouter la déclaration d'applicabilité et la PSSI en annexes du rapport de cabinet.
3. Branche PME : `ghost-pme conformite` (NIS2 article 21) peut s'appuyer sur les mêmes rattachements.
4. Suivi dans le temps : conserver chaque déclaration d'applicabilité générée et comparer les états d'une version à l'autre (amélioration continue, clauses 9 et 10).
