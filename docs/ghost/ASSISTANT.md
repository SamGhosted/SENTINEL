# Assistant d'explication (E33)

L'assistant aide à **comprendre** les résultats de GHOST. Il n'agit jamais : chaque action sur une cible passe par le point de décision, les approbations et le journal. L'assistant ne fait que décrire.

## Palier 1 — résumé déterministe, sans IA (par défaut)

GHOST produit un résumé en français clair à partir d'un rapport, pour deux publics :

- **direction** : niveau de risque global, grands thèmes, évolution depuis la dernière évaluation, en quelques phrases ;
- **technique** : répartition par gravité et les constats à traiter en priorité.

```sh
ghostd report -in constats.json -explain direction
ghostd report -in constats.json -explain technique
```

Ce palier ne nécessite **aucun modèle d'IA, aucun GPU** : il tourne sur une VM ordinaire. Le texte est reproductible et ne contient que des faits tirés du rapport.

## Palier 2 — reformulation par un modèle (en option)

Pour un style plus naturel, un modèle peut reformuler le résumé du palier 1, à travers l'interface `assistant.Explainer`. Le modèle **ne reçoit que le résumé déjà rédigé** et doit se contenter de le reformuler, sans inventer de faits ; en cas d'erreur, GHOST revient au texte déterministe.

Deux hébergements possibles :

- **modèle local** : un petit modèle (7 à 8 milliards de paramètres) sur processeur, sous licence compatible avec un code fermé (famille Qwen ou Mistral, Apache 2.0). Lent mais rien ne sort de l'instance ;
- **service externe**, à activer explicitement par l'administrateur : plus rapide, mais le résumé transite par le service. À réserver aux clients qui l'acceptent, et jamais pour des données sensibles.

Le choix de brancher un modèle, et lequel, revient à l'administrateur. Par défaut, aucun modèle n'est appelé.

## Garde-fous (décision D57, invariants)

- L'assistant **n'exécute rien** : il ne planifie pas d'action, il explique un rapport déjà produit.
- La planification des évaluations reste **déterministe** (`ghostd autorun`, par règles), soumise au point de décision.
- Un texte produit par un modèle est **un avis**, jamais une instruction : GHOST n'agit pas sur sa foi.
- Aucun secret ni aucune donnée sensible n'est envoyé à un modèle externe sans décision explicite de l'administrateur.
