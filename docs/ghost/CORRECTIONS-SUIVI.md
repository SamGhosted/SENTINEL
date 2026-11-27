# GHOST — suivi des corrections (évolution E10)

*Un constat qui n'est suivi par personne reste ouvert. E10 transforme chaque constat en **action de correction**, avec un responsable, une échéance et un état, et ne la déclare corrigée que lorsqu'une **nouvelle évaluation** ne retrouve plus le constat.*

Code :
- `ghost/internal/remediation` : actions, preuve de correction, relances, indicateurs, connecteurs de tickets ;
- `ghost/internal/console/remediation.go` : vue, mises à jour, tâche de fond.

## 1. Actions

- **Création** : chaque constat de l'espace de travail (configuration, paquets, réseau, web…) de gravité faible ou plus crée une action, à la première synchronisation. Les constats d'information n'en créent pas.
- **Échéance proposée** selon la gravité : élevée **7 jours**, moyenne **30 jours**, faible **90 jours**. Elle se règle par `GHOST_REMEDIATION_HIGH_DAYS`, `_MEDIUM_DAYS` et `_LOW_DAYS`, et peut être modifiée action par action.
- **États** :

| État | Sens | Qui le fixe |
|---|---|---|
| `todo` | à faire | GHOST (création, réouverture) ou une personne |
| `in_progress` | en cours | une personne |
| `declared_fixed` | **déclarée corrigée, non vérifiée** | une personne, ou l'outil de tickets quand le ticket y est résolu |
| `fixed` | **corrigée et vérifiée** | **GHOST seulement** : une nouvelle évaluation complète de la même portée ne retrouve plus le constat |
| `accepted` | risque accepté, avec une **justification** (10 caractères au moins) et une **date de réexamen** (trois ans au plus) | une personne. À la date de réexamen, l'action revient à `todo` |

- **Preuve de correction** : une évaluation ne vaut preuve que si elle est **complète** (`complete: true`), **plus récente** que la dernière fois où le constat a été vu, et de la **même portée** (même moteur, même technique, mêmes cibles). Personne ne peut passer une action à `fixed` à la main.
- **Régression** : un constat de nouveau présent après `fixed` rouvre l'action, avec une nouvelle échéance.
- **Journal** : chaque création, vérification, réouverture, modification et liaison de ticket est **journalisée avant** d'être appliquée, dans le registre signé de la console (`console.remediation.*`). Sans registre, rien ne change.

## 2. Console

- `GET /api/remediation` (lecteur) : les actions, les ouvertes et les plus urgentes d'abord, avec leurs **indicateurs** :
  - actions ouvertes, en retard, risques acceptés ;
  - corrections vérifiées, déclarées non vérifiées ;
  - **délai moyen de correction** (sur les corrections vérifiées) ;
  - actions ouvertes par gravité.
- `POST /api/remediation/{id}` (analyste) : responsable, état, échéance, acceptation du risque (`{"status":"accepted","justification":"…","review_at":"2027-05-01T00:00:00Z"}`).

L'onglet de l'application principale (`internal/console/web`) reste à ajouter par le chantier qui la modifie. L'API est prête.

## 3. Relances (via E9)

Toutes les 5 minutes, la console envoie :
- une relance **3 jours avant** l'échéance (`GHOST_REMEDIATION_REMIND_DAYS`) ;
- une relance **en retard** une fois l'échéance passée.

Chacune part une seule fois par étape, sur les canaux de notification de l'environnement (`GHOST_BLUE_NOTIFY_*`), et elle est journalisée.

## 4. Outils de tickets

| Outil | API | Création | Lecture de l'état | Quand GHOST a vérifié la correction |
|---|---|---|---|---|
| **GLPI** | `apirest.php` (jeton d'application et jeton utilisateur) | ticket (urgence selon la gravité) | état 5 (résolu) ou 6 (clos) = résolu | suivi ajouté, état passé à « résolu » |
| **Jira** | REST v2 (e-mail et jeton d'API) | tâche dans le projet, étiquettes `ghost`, `severity-…` | catégorie d'état « done » | commentaire. La transition vers « Terminé » dépend du flux de chaque équipe : elle lui est laissée |
| **ServiceNow** | Table API (utilisateur et mot de passe) | incident, catégorie sécurité | état 6 (résolu) ou 7 (clos) | état 6 et note de clôture |
| **Webhook générique** | JSON signé HMAC-SHA256 (`X-Ghost-Signature`, `X-Ghost-Timestamp`) | `POST` → `{"key": …}` | `GET <url>/<clé>` → `{"resolved": …, "status": …}` | `POST <url>/<clé>` (événement `action.fixed`) |

- La synchronisation va **dans les deux sens** :
  - un ticket résolu dans l'outil rend l'action **déclarée corrigée**, jamais « corrigée » : GHOST la vérifiera ;
  - une correction vérifiée par GHOST **résout le ticket**, avec une note qui le dit.
- `https` est obligatoire (`http` seulement vers une adresse de bouclage), et aucune redirection n'est suivie. La réponse de l'outil n'est jamais recopiée dans une erreur, et un secret n'apparaît jamais dans un message.
- Variables : `GHOST_TICKETS_SYSTEM`, `GHOST_TICKETS_URL`, `GHOST_TICKETS_GLPI_APP_TOKEN`, `GHOST_TICKETS_GLPI_USER_TOKEN`, `GHOST_TICKETS_JIRA_PROJECT`, `GHOST_TICKETS_USER`, `GHOST_TICKETS_TOKEN` (`.env.example`). **Ce sont des secrets** : à mettre dans `.env` ou l'environnement du service. Ils iront dans le coffre d'E2 quand celui-ci sera fusionné.

## 5. Vérifications

Tests :
- échéances par gravité, constats d'information ignorés ;
- « corrigé » impossible à la main ;
- évaluation incomplète ou plus ancienne sans effet ;
- vérification par une évaluation plus récente ;
- réouverture ;
- acceptation (justification et date obligatoires) et retour à « à faire » au réexamen ;
- indicateurs ;
- reprise du livre ;
- registre indisponible : rien ne change ;
- relances une fois par étape ;
- GLPI dans les deux sens (création, résolu dans l'outil = déclaré, vérifié par GHOST = ticket résolu, une seule fois) ;
- Jira, ServiceNow et webhook (création, lecture de l'état) ;
- erreurs sans secret ;
- configuration incomplète refusée ;
- console : création depuis un import, mise à jour, rôle lecteur refusé, journal, relances.

**Non vérifié** : la connexion à un vrai GLPI, Jira ou ServiceNow (pas de réseau ici ; les tests utilisent des serveurs qui imitent leurs API). Le critère de fin d'E10 (« un constat corrigé sur `lnx` passe à "corrigé" seulement après une nouvelle collecte, et un ticket GLPI de test est synchronisé ») est couvert par les tests, pas encore en laboratoire.
