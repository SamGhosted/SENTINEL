# Contribuer à SENTINEL

Bienvenue. Avant toute contribution, lire le [README](README.md) et le [journal des décisions](docs/DECISIONS.md).

## Règles non négociables

Ces règles découlent du cahier des charges et des décisions du projet. Une contribution qui en enfreint une est refusée, même si elle fonctionne.

### Sécurité et cryptographie

1. **Aucune cryptographie inventée** ni implémentée à la main : uniquement des primitives et protocoles standardisés, via des bibliothèques auditées ([D5](docs/DECISIONS.md#d5--aucune-cryptographie-inventée)).
2. **Aucun secret dans le dépôt** : clés API, mots de passe, clés privées vont dans `.env` local ou un gestionnaire de secrets. Un secret poussé par erreur est révoqué immédiatement ([D12](docs/DECISIONS.md#d12--aucun-secret-dans-le-dépôt)).
3. Les serveurs SENTINEL ne doivent **jamais** pouvoir lire le contenu des conversations privées.
4. Une alerte non signée ou mal signée n'est **jamais** affichée comme officielle ([D6](docs/DECISIONS.md#d6--alertes-signées-avec-chaîne-de-confiance)).

### Fiabilité

5. « Livré » n'est jamais affiché sans confirmation technique du destinataire.
6. Faits, hypothèses et informations non vérifiées sont toujours distingués.
7. Les fonctions essentielles fonctionnent hors connexion.

### Vie privée

8. EYE surveille des **événements**, jamais des personnes. Aucune fonction de suivi d'individus, d'accès à des caméras privées ou de surveillance secrète.
9. Les données collectées sont minimisées.

### GHOST

10. Aucune action au-delà de L1 sans **mandat** valide et **preuve de propriété** des actifs.
11. Toute action passe par le point de décision et est journalisée **avant** exécution. Si le journal est indisponible, rien ne s'exécute.
12. Aucune fonction d'effacement de traces, d'évasion de détection ou d'extension automatique du périmètre.
13. Toute remédiation ou modification exige une validation humaine.
14. Les tests de GHOST se font uniquement sur des systèmes du projet (lab de test) ou sous mandat.

### Légèreté

15. Pas de dépendance lourde dans les fonctions essentielles sans justification. La vue avancée d'EYE reste optionnelle.

## Organisation du travail

- Une branche par chantier, intégration par pull request après relecture.
- Chaque fonctionnalité arrive avec ses tests.
- Une décision structurante est ajoutée au [journal des décisions](docs/DECISIONS.md) ; une décision ne se modifie pas, elle est remplacée par une nouvelle.
- Documentation en français.

## Droit d'auteur

Le dépôt est sous licence propriétaire (`LICENSE`). Chaque nouveau fichier source (Go, Rust, JavaScript, CSS, script) commence par l'en-tête de droit d'auteur, copié d'un fichier existant. Le code de tiers (`ghost/vendor/`, correctifs de `sentinel/eye-advanced/`) garde sa propre licence.
