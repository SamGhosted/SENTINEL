# GHOST et OCSF

GHOST convertit ses événements en OCSF 1.3.0 (`ghostd query -format ocsf`). Depuis B13, cette conversion est vérifiée contre le schéma officiel publié par le projet OCSF.

## Comment c'est vérifié

- **Schéma de référence** : l'export officiel `https://schema.ocsf.io/1.3.0/export/schema`. Une copie réduite aux classes émises par GHOST est intégrée au code (`ghost/internal/blue/ocsf/schema_1.3.0.json`).
- **Corpus** : un événement par action GHOST rattachée à OCSF, plus un par type d'événement (`ocsf.Samples`). Chacun est converti puis validé sur les points suivants :
  - classe connue, `category_uid` et `type_uid` cohérents ;
  - attributs obligatoires présents (ceux d'un profil seulement si le profil est déclaré) ;
  - aucun attribut hors schéma ;
  - types et énumérations respectés.
- **Tests unitaires** : à chaque exécution de la CI GHOST, contre la copie intégrée.
- **Workflow `GHOST OCSF`** : chaque semaine, et à chaque modification de la conversion, il valide contre l'export officiel en ligne et vérifie que la copie intégrée lui est identique.
- **Commande** : `ghostd ocsf-schema -schema export.json [-trim copie.json]`.

## Écarts assumés

| Point | Choix | Raison |
|---|---|---|
| `device.type_id` | 0 (inconnu) | GHOST ne sait pas toujours de quel type d'équipement il s'agit |
| `actor`, `user`, `process`, `group`, `dst_endpoint` | objet vide quand la source ne les fournit pas | la classe les exige |
| `file.name` | `unknown` si la source ne nomme pas le fichier (signalé dans les notes) | attribut obligatoire |
| `account.unlock` | `activity_id` 99 (Autre), `activity_name` conservé | OCSF 1.3.0 n'a pas d'activité « Unlock » |
| Actions sans activité OCSF | `activity_id` 99, `activity_name` = action GHOST | règle OCSF pour une activité non répertoriée |
| Types `config`, `system`, `other` | classe 0 (Base Event) | pas de classe générique équivalente |

## Extensions (dans `unmapped`)

- `ghost.mandate`, `ghost.asset` : le mandat et l'actif GHOST.
- `ghost.source_event_id` : l'identifiant de l'événement chez la source (`metadata.uid` porte l'empreinte GHOST).
- `ghost.message_truncated`.
- `attrs.*` : les attributs propres à la source.
- `ghost.<attribut>` : un attribut que la classe choisie n'a pas (par exemple les adresses réseau d'un événement de fichier, ou les champs d'un Base Event).

Rien n'est perdu sans être signalé : chaque champ placé dans `unmapped` figure aussi dans les notes de conversion, que `ghostd query` affiche sur la sortie d'erreur.
