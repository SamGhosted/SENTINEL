# Surveiller (défense)

L'espace **Surveiller** reçoit les événements des agents et des sources déclarées, détecte, et aide à répondre. Il exige le module de défense (activé par l'installeur).

| Écran | À quoi il sert |
|---|---|
| Alertes | les détections, par gravité ; ouvrir une alerte montre les événements et la règle |
| Recherche | chercher dans les événements reçus (hôte, adresse, utilisateur, période) |
| Supervision | l'état des sources et des agents : reçoivent-ils des données, depuis quand |
| Couverture | quelles techniques d'attaque connues sont détectées, lesquelles ne le sont pas |
| Astreinte | qui est d'astreinte, et comment il est prévenu |
| Incidents | les dossiers d'incident : chronologie, preuves, décisions |
| Réponses | les réponses proposées (blocage, isolement), qui demandent approbation, et l'arrêt de la réponse automatique |

## Agents Apicu (protection des applications web)

Accueil › Assistant › **Créer et installer un agent Apicu** : nom, service protégé (ex. `http://127.0.0.1:8080`), adresse de la console. Copiez la commande affichée et exécutez-la **sur la machine protégée**. L'agent apparaît dans **Surveiller › Supervision** et **Administration › Protection Apicu**.

Agent injoignable ? La machine protégée doit être dans un réseau donné à `--allow` à l'installation, et son pare-feu doit laisser sortir vers la console.
