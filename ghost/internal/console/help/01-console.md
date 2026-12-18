# Prendre en main la console

GHOST est un outil d'audit de sécurité qui n'agit que dans un cadre autorisé. La console regroupe tout ce qu'il fait : évaluer, voir les résultats, surveiller, corriger, prouver la conformité.

## Se connecter

Ouvrez `https://ADRESSE-DU-SERVEUR:8770`. Saisissez votre nom, votre mot de passe et le code à 6 chiffres de l'application d'authentification de votre téléphone. Un avertissement de certificat ? **Ne vous connectez pas** : prévenez l'équipe informatique (voir « Installer GHOST », §3).

## Les rôles

| Rôle | Ce qu'il permet |
|---|---|
| Lecteur | consulter les résultats, les rapports, le journal ; aucune action |
| Analyste | lancer les actions de l'Assistant, préparer et approuver des évaluations, engager l'arrêt d'urgence |
| Administrateur | en plus : gérer les utilisateurs, l'autorité interne, les agents, lever un arrêt d'urgence (administrateur d'instance) |

Un bouton qui n'est pas permis à votre rôle n'apparaît pas, ou est refusé avec la raison.

## Se repérer

- **Menu de gauche** : les espaces (Accueil, Évaluer, Résultats, Surveiller, Agir, Conformité, Administration, Aide) et leurs écrans.
- **Ctrl+K** (ou ⌘K) : la palette. Tapez un mot pour aller à un écran, lancer une commande ou retrouver un équipement par son nom ou son adresse.
- **Mode Direction / Analyste** (palette ou Préférences) : Direction n'affiche que l'essentiel (risques, décisions, preuves) ; Analyste affiche tout.
- **Bouton rouge en haut** : l'arrêt d'urgence (voir « Arrêt d'urgence »).

## Lire un écran

- En haut d'un écran, un bandeau dit si les **données** sont absentes, anciennes ou indisponibles, avec le bouton pour les obtenir.
- Un second bandeau dit si la **fonction** est réelle, partielle ou en démonstration.
- Les tableaux se trient (boutons des en-têtes), se filtrent (champ de recherche) et se parcourent par pages de 100 lignes. Le bouton **Ouvrir** d'une ligne affiche le détail.

## Avant chaque action

Chaque action affiche d'abord une fiche : **cible**, **périmètre**, **effet**, **risque**, **approbations** nécessaires, **résultat attendu**. Rien ne part avant votre confirmation, et tout est **journalisé à votre nom avant d'être exécuté**.

## Quand quelque chose est refusé

Le message donne la **cause**, **ce qu'il faut faire** et **qui contacter**. La liste complète est dans l'Aide, rubrique « Messages d'erreur ».

## Préférences

Administration › Préférences : thème (sombre, clair, contraste élevé), taille du texte, rafraîchissement automatique, animations. Elles sont gardées dans votre navigateur.

## Le terminal GHOST

**Accueil › Terminal** offre une ligne de commande dans la console. Tapez `/help` pour la liste des commandes avec leurs explications, ou `/help site` pour le détail d'une commande. **Tab** complète, **↑ ↓** rappellent les commandes précédentes, **Ctrl+L** efface l'écran.

Exemples :

```
/site ouvrir boutique.exemple.fr
/reseau evaluer 10.66.0.0/24 web
/demandes
/approuver contrôles prévus avec le client
/constats high
/jobs
/sortie 1
/lancer bases.cve packages=npm:lodash
```

Ce n'est **pas** un shell du serveur. Chaque commande passe par les mêmes contrôles que les écrans : votre rôle, le journal (avant l'exécution) et la fiche de risque à confirmer. Les opérations qui demandent les droits du serveur ou une clé hors ligne restent au terminal du serveur ; `/help` les liste avec la commande à y taper.
