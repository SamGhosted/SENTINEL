# Rapport de niveau cabinet (GHOST)

Le livrable d'une évaluation de sécurité autorisée, assemblé à partir des constats de tous les volets (revue de configuration, revue organisationnelle, contrôles techniques).

## Fabrication

```
ghostd confaudit -in srv1.json,ad.json -format findings -out conf-set.json
ghostd orgaudit  -in reponses.json -format findings -out org-set.json
ghostd cabinet build -mission mission.json -sets conf-set.json,org-set.json,autres-sets.json \
    -config srv1.json,ad.json -org reponses.json -out rapport.html -key cle-cabinet.key
ghostd cabinet verify -in rapport.html -seal rapport.html.seal.json -pub cle-cabinet.pem
```

`mission.json` (format `ghost.cabinet.mission.v1`) : client, cabinet, auditeurs, destinataires, dates, référence du mandat signé, périmètre, exclusions, objectifs, version, classification.

`-out` en `.md` (Markdown) ou `.html` (page imprimable). **PDF** : ouvrir le HTML dans un navigateur et « Imprimer en PDF », ou `chromium --headless --print-to-pdf=rapport.pdf rapport.html`. Le sceau porte sur le fichier HTML ou Markdown, pas sur le PDF dérivé.

## Contenu

1. Page de garde (client, cabinet, auditeurs, période, mandat, version, classification).
2. Synthèse pour la direction : niveau de risque global, nombre de constats par gravité, cinq principaux risques en langage clair, notes de conformité et de maturité.
3. Périmètre, objectifs, exclusions, volets réalisés, échelles de gravité et de confiance.
4. Matrice des risques (gravité × confiance).
5. Constats détaillés : référence (P1-01…), gravité, confiance, cible, contrôle, priorité et délai, preuve (référence et SHA-256), risque, recommandation, référentiel.
6. Plan d'action : P1 sous 30 jours, P2 sous 90 jours, P3 sous 6 mois ; responsable et statut à compléter avec le client.
7. Contre-audit (avec `-previous`) : corrigés, persistants, nouveaux. Un constat disparu n'est dit **corrigé** que si le volet a été rejoué en entier ; sinon il est « non revérifié ».
8. Annexes : limites, intégrité (sceau Ed25519), tableau de validation.

## Garanties

- Rien n'est inventé : chaque constat vient d'un ensemble de constats validé, avec sa preuve.
- Le niveau global découle des constats (≥ 3 élevés : Élevé ; ≥ 1 : Significatif ; moyens : Modéré ; sinon Faible).
- Sceau : Ed25519 de la bibliothèque standard Go, sur l'empreinte SHA-256 du fichier, la clé et la date. La clé publique doit être obtenue par un autre canal que le rapport.
- Échappement de tout texte fourni (HTML et Markdown).
