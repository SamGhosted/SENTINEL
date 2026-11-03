# GHOST – Moteur L1 « passif »

Premier moteur d'analyse passive (ARCHITECTURE §4.1, §8). Code : `ghost/internal/engines/passive`.

## Ce qu'il fait

Il analyse des **données publiques déjà collectées** sur un actif déclaré, transmises dans les paramètres de la demande :

| Technique | Entrée | Exemples de constats |
|---|---|---|
| `dns-records` | enregistrements DNS (`nom TYPE valeur`) | SPF permissif ou multiple, DMARC absent ou en simple surveillance, CAA absent, serveur de noms unique |
| `http-headers` | en-têtes d'une réponse publique | HSTS absent ou court, CSP permissive, version du serveur divulguée, cookies sans `Secure`/`HttpOnly` |
| `certificate` | certificat public au format PEM (par exemple issu d'un journal de transparence) | expiré ou proche de l'expiration, nom non couvert, signature ou clé faible, durée excessive, auto-signé |

## Ce qu'il ne fait pas

- **Aucune connexion** : le moteur ne reçoit pas le contrôleur de sortie et n'importe aucun paquet réseau. Collecter les données auprès de la cible serait un moteur L2, avec son propre jeton et sa session de sortie.
- **Rien au-dessus de L1** : `Execute` refuse tout autre niveau, même si le point de décision l'avait laissé passer.
- **Rien hors mandat** : la cible (`subject`) doit être l'unique cible de la demande ; le point de décision refuse tout actif hors périmètre.

## Chemin autorisé

`Plan` → demande L1 → orchestrateur → point de décision (journal) → jeton → `execution.start` → `Execute` → `execution.finish`. Le moteur déclare ses techniques au catalogue (`passive.Register`) ; la politique vérifie le niveau, elle ne lui fait pas confiance.

## Résultats (§13)

Rapport JSON canonique : preuve (extrait de l'entrée), niveau de confiance (*confirmée*, *probable*, *théorique*), empreinte SHA-256 de l'entrée, date de référence = celle de la demande. Même demande, mêmes octets. Le registre ne reçoit que l'empreinte du rapport et un résumé chiffré, jamais le contenu. Les valeurs de cookies et les en-têtes d'identification sont écartés.

## Limites

Les données fournies ne sont pas authentifiées (leur source est seulement étiquetée) ; l'absence d'un enregistrement dans un instantané n'est donc que « probable ».
