# Administration

| Écran | À quoi il sert |
|---|---|
| Import | importer un inventaire ou des résultats d'autres outils |
| Protection Apicu | les agents de protection web et leurs règles |
| Agents des postes | les agents installés sur les postes de travail et serveurs |
| Bases | les bases de vulnérabilités et de détection, leur fraîcheur |
| Utilisateurs | créer un compte (**lien de premier accès** à envoyer à la personne), réinitialiser un accès perdu, désactiver |
| Journal | le registre d'audit infalsifiable : chaque action, qui, quand. « INTÈGRE » signifie qu'aucune entrée n'a été modifiée |
| Préférences | thème, taille du texte, rafraîchissement |

## Créer un utilisateur

Administration › Utilisateurs › Créer : nom et rôle. GHOST donne un **lien de premier accès** (une seule utilisation, 72 heures) : bouton **Copier le lien**, puis envoyez-le à la personne par un canal de confiance. En l'ouvrant, elle choisit son mot de passe, scanne le QR code avec son application d'authentification et confirme avec un premier code. Tant que le lien n'est pas utilisé, le compte apparaît « en attente du premier accès ».

## Accès perdu

Un autre administrateur : Utilisateurs › **Réinitialiser** (nouveau lien de premier accès). Seul administrateur, sur le serveur : `sudo -u ghost-console /usr/local/bin/ghost-console invite -workspace /var/lib/ghost-console/main -name VOTRE-NOM -public-url https://ADRESSE:8770` donne un nouveau lien. Seul administrateur ? Sur le serveur, relancez l'installeur (mise à jour) : il propose la procédure de secours décrite dans le guide de déploiement.

## Vérifier le journal hors de la console

```
sudo -u ghost ghostd verify -data /var/lib/ghost/main
```
