# GHOST et SENTINEL — mode de fonctionnement de l'IA

*Rapport de novembre 2026, §8 et prompt 11 ; décision [D53](../DECISIONS.md). Deux sujets distincts : l'IA de développement qui fait avancer le dépôt, et l'assistant d'analyse intégré à GHOST.*

## 1. L'IA de développement (sessions sur le dépôt)

### Ce qu'elle fait seule

- Lire et analyser le dépôt, proposer des corrections.
- Travailler sur une branche par chantier (`sentinel/<chantier>`, `ghost/<chantier>`), avec des commits explicites.
- Développer dans le périmètre approuvé, écrire et lancer les tests, corriger les erreurs reproductibles.
- Tenir à jour la documentation, la feuille de route, le journal des décisions et l'[audit](../AUDIT-2026-11.md).

### Ce qui demande une décision du porteur de projet

- Un changement d'architecture fondamentale, de licence, de modèle économique ou de confidentialité. Par exemple D48 (`libsignal`, AGPL) ou D53 (agents, schéma, assistant).
- Toute action sur un système tiers, un environnement de production ou un périmètre non autorisé.
- Une suppression de données ou de branches. Les branches périmées `ext/*` sont listées dans l'audit, pas supprimées.
- L'exposition d'un secret. Les clés de test sont générées à l'exécution ; aucune n'est dans Git.

### Routine à chaque chantier

Lire, puis planifier, puis créer la branche, puis faire une modification limitée. Ensuite :
1. passer les vérifications : `gofmt`, `go vet`, `go test`, `go test -race`, `govulncheck` ; côté SENTINEL, Rust, Kotlin, Swift et PWA ;
2. relire la sécurité ;
3. mettre à jour la documentation ;
4. fusionner avec `--no-ff` dans `main`, puis pousser.

Aucun test n'est désactivé pour obtenir du vert. Un test n'est déclaré réussi que s'il a été lancé.

### Urgence

L'IA n'applique que des mesures de préservation déjà autorisées : suspendre une automatisation, préserver les journaux, empêcher une nouvelle action non autorisée. Elle informe ensuite le porteur de projet avec les faits, l'impact, ce qui a été fait et la décision attendue. Elle ne prend aucune décision irréversible au nom de l'urgence.

## 2. L'assistant d'analyse de GHOST

Détails : [BLUE-ASSISTANT.md](BLUE-ASSISTANT.md).

| Règle | Comment elle est tenue |
|---|---|
| il ne contourne ni le point de décision, ni les politiques Cedar, ni les approbations | il n'a aucun accès en écriture : il lit un dossier et rend un texte ; toute action passe par GHOST RESPONSE |
| les journaux sont des données non fiables | cités, bornés, nettoyés ; les textes de type consigne sont signalés et sans effet (test dédié) |
| faits, hypothèses et inconnues séparés | structure de la réponse ; chaque hypothèse a sa confiance et ses appuis |
| décision humaine quand le mandat est dépassé | liste `human_decisions` ; une recommandation de réponse est toujours marquée « un humain décide » |
| aucune donnée ne sort | moteur déterministe ; un modèle éventuel tourne sur l'instance du client |
| traçabilité | chaque analyse est journalisée (qui, alerte) avant d'être montrée |
