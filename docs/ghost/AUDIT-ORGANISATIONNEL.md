# Revue organisationnelle (GHOST)

Volet « entretiens et documents » d'une évaluation de sécurité autorisée : vérifier la gouvernance, les processus et les pratiques, comme le fait un cabinet d'audit, à partir d'un questionnaire fondé sur l'ISO/IEC 27001:2022 (Annexe A) et le guide d'hygiène informatique de l'ANSSI.

## Déroulement

1. `ghostd orgaudit -template -org "Nom du client" -out reponses.json` : crée le fichier de réponses (31 questions, toutes « unknown ») et affiche les questions.
2. L'auditeur mène les entretiens et remplit pour chaque question : `yes`, `partial`, `no`, `na` (sans objet) ou `unknown`, plus la **preuve vue** (`evidence` : document, capture, constat) et un commentaire.
3. `ghostd orgaudit -in reponses.json` : maturité globale et par domaine, liste des écarts avec risque, recommandation et référence.
4. `ghostd orgaudit -in reponses.json -format findings -out org-set.json` : constats au format commun, pour le rapport de cabinet.

## Domaines couverts

Gouvernance, actifs, personnes, accès, exploitation, réseau, données, détection, incidents, continuité, physique, développement.

## Règles

- Une réponse positive **sans preuve** est comptée mais signalée « déclarée » ; un écart partiel sans preuve devient un constat de confiance « probable ».
- Une question **sans réponse** est un écart (constat « théorique »), jamais un point acquis.
- Pondération : critique 10, élevé 5, moyen 2, faible 1 ; « partiel » vaut la moitié.
- Références : numéro du contrôle de l'Annexe A de l'ISO/IEC 27001:2022 et thème du guide ANSSI (sans numéro de mesure inventé).
- Ce questionnaire ne remplace pas un audit de certification.
