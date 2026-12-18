# Accès en lecture et relevé des machines

Pour lister les paquets installés et trouver les vulnérabilités d'une machine, GHOST s'y connecte avec un compte **en lecture seule** que vous lui confiez.

## Confier un accès (coffre)

Accueil › Assistant › **Confier un accès en lecture (coffre)** :

| Champ | Exemple |
|---|---|
| Nom de l'accès | `ssh-lnx` |
| Type | SSH (Linux), WinRM (Windows), SNMPv3 (équipements réseau) |
| Réseau où il sert | `10.66.0.40/32` ou `10.66.0.0/24` |
| Compte | un compte dédié, sans droits d'administration |
| Secret | mot de passe ou clé privée SSH |

Les secrets sont chiffrés et **jamais réaffichés**. **Lister les accès du coffre** montre les noms et réseaux ; **Supprimer un accès** le retire (l'opération est journalisée).

Redonner le **même nom** remplace l'accès existant.

## Relever les machines

Accueil › Assistant › **Relever les machines**. La sortie dit, machine par machine, « relevé réussi » ou la raison de l'échec. Résultats : **Résultats › Parc** et **Vulnérabilités**.

Ensuite, **Télécharger la base d'une distribution** (nom donné par le relevé, ex. `Ubuntu:24.04:LTS`) : les machines relevées sont réévaluées.

## Quand le relevé échoue

| Message | Que faire |
|---|---|
| compte ou mot de passe refusé par la machine | tester depuis le serveur : `ssh -o PubkeyAuthentication=no COMPTE@ADRESSE`. Si la connexion par mot de passe est refusée, activer `PasswordAuthentication yes` dans `/etc/ssh/sshd_config` de la machine (ou utiliser une clé), puis redonner l'accès sous le même nom |
| aucune machine à relever | la machine doit d'abord apparaître dans Parc (« Évaluer le réseau ») et le réseau de l'accès doit la contenir |
| serveur SSH trop ancien | la machine ne propose que des algorithmes abandonnés : GHOST refuse volontairement |
| hôte injoignable | vérifier le pare-feu de la machine (port 22 pour SSH, 5985/5986 pour WinRM) |

Si deux accès couvrent la même machine, le premier est utilisé : supprimez celui qui ne fonctionne pas.
