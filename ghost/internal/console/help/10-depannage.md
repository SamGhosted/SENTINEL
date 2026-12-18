# Dépannage

| Ce que vous voyez | Que faire |
|---|---|
| La console ne s'ouvre pas | votre poste doit être dans un réseau donné à `--allow` ; `systemctl status ghost-console@main` sur le serveur |
| Avertissement de certificat | ne pas se connecter ; faire distribuer l'autorité (« Installer GHOST », §3) |
| Une vue affiche « n'a pas pu se charger » | « Réessayer » ; si cela persiste : `systemctl status ghost@main` et `journalctl -u ghost@main -n 50` |
| « daemon unreachable » / démon injoignable | `sudo systemctl restart ghost@main` |
| Une exécution en **erreur** | Assistant › Exécutions récentes › **Sortie** : le message dit la cause et quoi faire |
| « kill switch engaged » | un arrêt d'urgence est en vigueur : voir « Arrêt d'urgence » |
| « a kill switch is recorded for this mandate » | le mandat est arrêté pour de bon : `sudo ghost-perimetre --remplacer NOM` |
| « confirmer d'abord les réseaux » | Assistant › Réseaux autorisés |
| Surveiller : « module not enabled » | relancer l'installeur (mise à jour) |
| « Évaluer le réseau » trouve 0 machine | le serveur doit avoir une adresse dans le réseau évalué (`ip -4 addr`) |

## Où sont les fichiers

| Quoi | Où |
|---|---|
| Données et journal | `/var/lib/ghost/main` |
| Espace de la console | `/var/lib/ghost-console/main` |
| Configuration | `/etc/ghost/main` |
| Programmes | `/opt/ghost/bin` |
| Journaux système | `journalctl -u ghost@main`, `journalctl -u ghost-console@main` |

Si un message n'est pas clair, c'est un défaut de GHOST : signalez-le avec la sortie complète.
