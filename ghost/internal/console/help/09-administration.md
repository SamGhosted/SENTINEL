# Administration

| Écran | À quoi il sert |
|---|---|
| Import | importer un inventaire ou des résultats d'autres outils |
| Protection Apicu | les agents de protection web et leurs règles |
| Agents des postes | les agents installés sur les postes de travail et serveurs |
| Bases | les bases de vulnérabilités et de détection, leur fraîcheur |
| Utilisateurs | créer un compte (mot de passe et QR code affichés **une seule fois**), réinitialiser un accès perdu, désactiver |
| Journal | le registre d'audit infalsifiable : chaque action, qui, quand. « INTÈGRE » signifie qu'aucune entrée n'a été modifiée |
| Préférences | thème, taille du texte, rafraîchissement |

## Créer un utilisateur

Administration › Utilisateurs › Créer : nom et rôle. Transmettez le mot de passe et le QR code **en main propre** : ils ne seront plus affichés. L'utilisateur ajoute le QR code dans son application d'authentification.

## Accès perdu

Un autre administrateur : Utilisateurs › **Réinitialiser**. Seul administrateur ? Sur le serveur, relancez l'installeur (mise à jour) : il propose la procédure de secours décrite dans le guide de déploiement.

## Vérifier le journal hors de la console

```
sudo -u ghost ghostd verify -data /var/lib/ghost/main
```
