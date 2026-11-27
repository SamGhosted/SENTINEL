# Évaluation à chaque livraison (CI/CD) et planification (E30)

GHOST peut lancer une évaluation **à chaque livraison** depuis une chaîne d'intégration continue, et de façon **planifiée**. L'évaluation reste soumise au point de décision : mandat, périmètre, approbations et journal s'appliquent comme toujours.

## Profils d'évaluation

`ghostd autorun -profile <nom>` remplit le niveau et la cadence par défaut :

| Profil | Niveau | Cadence | Usage |
|---|---|---|---|
| `rapide` | L2 | 10 req/s | découverte et identification seulement ; à chaque commit |
| `standard` | L3 | 20 req/s | évaluation habituelle ; à chaque livraison |
| `approfondi` | L3 | 40 req/s | évaluation complète ; avant une mise en production |
| `personnalise` | — | — | les indicateurs fournis s'appliquent tels quels |

## GitHub Actions

À adapter ; les secrets (`GHOST_SOCK` ou l'accès au serveur GHOST) sont stockés dans les secrets du dépôt, jamais dans le fichier.

```yaml
name: Évaluation de sécurité GHOST
on:
  deployment_status:
jobs:
  ghost:
    if: github.event.deployment_status.state == 'success'
    runs-on: self-hosted   # un exécuteur qui joint le serveur GHOST
    steps:
      - name: Évaluation standard de la préproduction
        run: |
          ghostd autorun \
            -mandate "$GHOST_MANDATE" -as "$GHOST_OPERATOR" \
            -targets "$GHOST_TARGET" -profile standard \
            -campaign "$GHOST_CAMPAIGN" \
            -campaign-techniques exposed-resource-check,web-exposure-check \
            -web-paths / -prepare
        env:
          GHOST_MANDATE: ${{ secrets.GHOST_MANDATE }}
          GHOST_OPERATOR: ${{ secrets.GHOST_OPERATOR }}
          GHOST_TARGET: ${{ secrets.GHOST_TARGET }}
          GHOST_CAMPAIGN: ${{ secrets.GHOST_CAMPAIGN }}
```

Le niveau L3 demande une approbation : `-prepare` enregistre les demandes, un responsable les approuve (`ghostd approval approve`), puis une seconde exécution avec `-resume` lance l'évaluation. La chaîne ne s'auto-approuve jamais.

## GitLab CI

```yaml
ghost-eval:
  stage: test
  tags: [ghost-runner]
  rules:
    - if: '$CI_COMMIT_BRANCH == "main"'
  script:
    - ghostd autorun -mandate "$GHOST_MANDATE" -as "$GHOST_OPERATOR"
        -targets "$GHOST_TARGET" -profile rapide
```

## Planification

Une évaluation récurrente (mensuelle, trimestrielle) se planifie avec le planificateur du système (une unité `systemd` avec minuterie, sur le modèle de `ghost-intel.timer`), qui lance la même commande `ghostd autorun`. La fréquence et le profil sont au choix de l'administrateur. L'interface de planification depuis la console fait partie de l'évolution E1.

## Garde-fous

- L'évaluation d'un niveau 3 ou plus reste soumise à **approbation** : la chaîne CI ne peut pas s'en affranchir.
- Le périmètre reste celui du **mandat** : une cible hors mandat est refusée, même déclarée dans la chaîne.
- La **validation active** (injection SQL, etc.) au niveau L5 n'est possible que sur un actif déclaré `preproduction` (décision D57) : une chaîne CI qui vise la production ne peut pas l'atteindre.
