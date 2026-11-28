# GHOST — préparation aux rançongiciels (évolution E14)

*Face à un rançongiciel, ce qui sauve une organisation, c'est une sauvegarde saine, hors d'atteinte, et dont la restauration a été essayée. E14 vérifie les sauvegardes, suit les tests de restauration, calcule un score de préparation avec les actions prioritaires, et fournit un modèle de plan de reprise.*

Code :
- `ghost/internal/ransomready` : pilotes de sauvegarde, vérification, tests de restauration, score, modèle de plan de reprise ;
- `ghost/internal/console/ransomware.go` : vue et actions dans la console.

## 1. Vérification des sauvegardes

Pour chaque jeu de sauvegarde, GHOST vérifie trois choses :
- la **dernière réussite date de moins de 26 heures** ;
- **au moins une copie est isolée ou immuable** (hors ligne, verrouillage d'objet, rétention verrouillée, dépôt durci) ;
- le **chiffrement est actif**.

Une information que la solution ne donne pas reste « inconnue », et **inconnu ne vaut pas acquis**.

| Solution | Lecture | Variables (secrets : `.env` ou l'environnement du service, le coffre d'E2 ensuite) |
|---|---|---|
| **Proxmox Backup Server** | API (jeton en lecture, rôle `DatastoreAudit`) : instantanés par magasin. Le chiffrement est lu fichier par fichier (`crypt-mode`). Un instantané dont la vérification a échoué ne compte pas | `GHOST_BACKUP_PBS_URL`, `_TOKEN`, `_ISOLATED` (magasins isolés, par exemple un disque amovible) |
| **Veeam Backup & Replication** | API REST v1 (compte « Backup Viewer ») : état des tâches. Seul un succès ou un avertissement compte | `GHOST_BACKUP_VEEAM_URL`, `_USER`, `_PASSWORD`, `_ISOLATED` (tâches vers un dépôt durci ou verrouillé) |
| **Synology** (Hyper Backup) | API Web DSM (compte en lecture) : tâches, dernière réussite, chiffrement | `GHOST_BACKUP_SYNOLOGY_URL`, `_USER`, `_PASSWORD`, `_ISOLATED` |
| **restic** | sortie de `restic snapshots --json` (restic chiffre toujours) | `GHOST_BACKUP_RESTIC=repo=…,path=…[,isolated=1];…` |
| **borg** | sortie de `borg list --json` (mode de chiffrement du dépôt) | `GHOST_BACKUP_BORG=repo=…,path=…[,isolated=1];…` |
| **Objets S3** | sorties de l'AWS CLI `get-object-lock-configuration` et `get-bucket-encryption`, réunies dans un fichier avec la date du dernier objet. Le verrouillage d'objet avec rétention par défaut vaut copie **immuable** | `GHOST_BACKUP_S3=chemin;…` |

- Les pilotes **ne font que lire** : des requêtes `GET`, et la connexion que l'API impose.
- `https` est obligatoire et aucune redirection n'est suivie. Un secret n'apparaît jamais dans une erreur.
- Pour S3, GHOST ne signe pas lui-même de requêtes AWS (pas de réimplémentation de leur protocole d'authentification) : il lit la sortie de l'outil officiel.

## 2. Test de restauration guidé

`POST /api/restore-tests` (analyste) :
- `{"op": "plan", "planned": …, "scope": "serveur de fichiers"}` planifie un essai ;
- `{"op": "record", "id": "RT-…", "success": true, "duration_minutes": 80, "notes": …}` consigne le résultat : date, réussite, durée, auteur.

Chaque étape est **journalisée** dans le registre signé de la console : c'est la **preuve** exigée par NIS2 (article 21, 2 c). Un essai ne se consigne qu'une fois.

## 3. Score de préparation (sur 100)

| Élément | Points | Source |
|---|---|---|
| Sauvegardes | 25 (récentes 10, copie isolée 10, chiffrées 5) | pilotes |
| Test de restauration | 10 (réussi depuis moins de 6 mois ; 5 si moins d'un an) | tests consignés |
| Double authentification | 15 | audit organisationnel `ORG-IAM-MFA` |
| Comptes à privilèges dédiés | 10 | `ORG-IAM-PRIV` |
| Correctifs critiques | 15 | **analyse des paquets** : aucune faiblesse KEV ni élevée corrigeable en attente. À défaut, `ORG-OPS-PATCH` |
| Segmentation | 10 | `ORG-NET-SEGMENT` |
| Plan de reprise | 15 | `ORG-BCP-PLAN` |

Une réponse « partielle » ne donne pas les points, et un élément non évalué non plus. Chaque élément manquant devient une **action prioritaire** (P1 à P3), dans `GET /api/ransomware`.

## 4. Plan de reprise d'activité

`GET /api/ransomware/plan` produit un **modèle** en Markdown, rempli avec ce que GHOST sait :
- l'état des sauvegardes, les tests de restauration, les actions prioritaires ;
- les sections à compléter par l'organisation : périmètre, objectifs de reprise (RTO et RPO), rôles et contacts, procédure de reprise après un rançongiciel (isoler, alerter, ne pas payer, restaurer une sauvegarde saine, vérifier avant de remettre en service).

Il complète la PSSI du module de gouvernance. Son export PDF passe par E11.

## 5. Vérifications

Tests :
- les six pilotes contre des API et des sorties imitées : jeux récents ou anciens, instantané à vérification échouée ignoré, tâche Veeam en échec non comptée, chiffrement lu, copies isolées déclarées ou verrouillées ;
- secret absent des erreurs, `http` refusé, configuration incomplète refusée ;
- tests de restauration (planification, consignation unique, reprise, journal) ;
- score (100 quand tout est acquis, actions classées) ;
- modèle de plan ;
- console de bout en bout.

**Non vérifié** (pas de réseau ni de produit ici) : les API réelles de Proxmox Backup Server, Veeam et Synology. Les noms de champs suivent leur documentation publique et restent **à valider sur une vraie installation**, en particulier ceux de Synology (Hyper Backup) et de Veeam. Le critère de fin d'E14 (« les sauvegardes d'un Proxmox Backup Server de laboratoire sont vérifiées, et un test de restauration est consigné ») demande le laboratoire.
