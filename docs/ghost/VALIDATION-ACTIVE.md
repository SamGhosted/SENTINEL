# Validation active et contexte métier (E27, E28, E31, D57)

Ce document décrit les capacités ajoutées à GHOST après la comparaison avec les plateformes d'audit autonome (novembre 2026). Elles suivent la décision [D57](../DECISIONS.md) : prouver une faiblesse par une **validation active**, dans un cadre strict.

## Principe (D57)

- **Niveau L3 — validation sans dommage, toujours permise.** Une preuve démonstrative qui ne modifie rien et ne lit aucune donnée réelle.
- **Niveau L5 — exploitation encadrée, préproduction seulement.** Réservée à un actif déclaré `preproduction`, avec double approbation, campagne annoncée, journal avant exécution, retour arrière, et interdiction de toute action destructrice, persistante ou de lecture de vraies données.
- Le point de décision **refuse** toute technique de validation active au niveau L5 si une seule cible n'est pas en préproduction. Un actif de production ne peut jamais y arriver. Les réponses défensives Blue (bloquer une adresse, isoler une machine) ne sont pas concernées : elles agissent sur la production par conception.

Un actif déclare sa nature dans `world.json` :

```json
{ "id": "lab-web", "org": "labo", "kind": "host", "identifier": "10.66.0.20",
  "preproduction": true, "criticality": "high", "data_class": "personal", "internet_facing": true }
```

## E27 — Injection SQL confirmée par le temps

Le moteur `webcheck` (niveau L3) teste un paramètre déclaré avec `sqltime_params` : il envoie une requête normale, une requête contenant une expression qui demande à la base une pause (SLEEP/pg_sleep/WAITFOR), puis une normale, et mesure le délai. Il conclut à une injection SQL **seulement** si la requête retardée est plus lente que la référence d'environ la pause demandée. Il ne lit ni ne modifie aucune donnée.

```sh
ghostd autorun ... -sqltime-params "/recherche:q,/produit:id"
```

Constat : « Injection SQL confirmée sur /recherche (paramètre q) : réponse retardée de 3 s à la demande, preuve par le temps, sans lecture de données. » Correction : requêtes paramétrées.

Le XSS réfléchi (marqueur renvoyé sans encodage) et la redirection ouverte (vers un domaine témoin) étaient déjà couverts par `webcheck`.

## E28 — Évaluation des API

`ghostd apispec` lit une description d'API — **OpenAPI 3, Swagger 2** (JSON ou YAML) ou une **collection Postman** — sans aucun accès réseau, et en tire :

- l'**inventaire** des points d'accès (méthode, chemin, paramètres) ;
- les points d'accès **sans authentification déclarée** (à vérifier : contrôle d'accès) ;
- les points d'accès portant un **identifiant d'objet** dans le chemin (candidats BOLA/IDOR, à revoir) ;
- un **plan de test** qui alimente `ghostd autorun` :

```sh
ghostd apispec -in api.yaml -format autorun
#   -web-paths /produits,/commandes
#   -sqltime-params /produits:q,/commandes:statut
```

## E31 — Risque métier (B-Risk)

À côté du score technique (CVSS, KEV, EPSS), GHOST calcule un **score de risque métier** de 0 à 100 et une **fourchette d'impact** (faible, moyen, élevé, critique), à partir du profil déclaré de l'actif : criticité, sensibilité des données, exposition sur Internet. Une faiblesse moyenne sur le système de paie peut ainsi passer devant une faiblesse critique sur un serveur de test.

```sh
ghostd vuln ... -format priorities -world world.json
```

**C'est une estimation**, pas une mesure : la fourchette est un ordre de grandeur destiné à prioriser, jamais à être citée comme une perte exacte. Les actifs qui détiennent des données personnelles portent un rappel RGPD (notification sous 72 h).

## Reste à faire

- validation IDOR/BOLA active (objet témoin), qui demande un contexte d'authentification ;
- branchement de l'import d'API et du profil métier dans la console (interface) ;
- revue juridique de la clause « validation active en préproduction » de la convention d'audit, **avant tout usage sur un vrai réseau client** (D57).
