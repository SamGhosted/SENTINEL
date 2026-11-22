# Modèle de convention d'évaluation de sécurité

> Modèle de travail à faire relire par un juriste avant tout usage. Il ne constitue pas un avis juridique.

**Entre** [Client], représenté par [nom, fonction], ci-après « le Client »,
**et** [Cabinet], représenté par [nom, fonction], ci-après « le Prestataire ».

## 1. Objet
Le Client autorise le Prestataire à réaliser une évaluation de sécurité de ses systèmes d'information, dans les seules limites de la présente convention. Toute action hors de ces limites est interdite.

## 2. Garantie du Client
Le Client déclare être propriétaire des systèmes listés ou disposer de l'autorisation écrite de leur propriétaire ou hébergeur (jointe en annexe). Les systèmes de tiers (hébergeurs, services en ligne, prestataires) sont exclus sauf accord écrit de ceux-ci.

## 3. Périmètre
- Cibles autorisées : [noms de domaine, adresses, plages, applications].
- Exclusions : [systèmes fragiles, production critique, filiales…]. Une exclusion prévaut toujours.
- Niveau maximal d'intervention : [L1 à L5, voir la grille GHOST].

## 4. Créneaux
Les tests n'ont lieu que pendant : [dates et heures]. Hors créneau, aucune action.

## 5. Actions interdites en toutes circonstances
Interruption de service, destruction ou modification de données, extraction de données au-delà de la preuve minimale, installation durable sur les systèmes, effacement de traces ou de journaux, action sur des systèmes de tiers. L'ingénierie sociale n'est réalisée que si elle est cochée ici : ☐.

## 6. Approbations
- Niveaux L1-L2 : dans le cadre de la convention.
- Niveau L3 : accord préalable du chef de mission du Prestataire.
- Niveaux L4-L5 : accord préalable écrit d'une personne désignée du Client **et** d'une personne du Prestataire, pour chaque étape.

## 7. Arrêt d'urgence et contacts
Contacts joignables pendant tous les créneaux : [Client : nom, téléphone] ; [Prestataire : nom, téléphone]. Chaque partie peut ordonner l'arrêt immédiat de toutes les actions, sans justification. Le Prestataire s'arrête aussi de lui-même au premier signe de perturbation et prévient le Client.

## 8. Preuves et données
Le Prestataire démontre l'existence des faiblesses sans les exploiter au-delà du nécessaire. Il conserve la preuve minimale, données personnelles et secrets masqués, et la détruit à [échéance] après la remise du rapport. Toutes les actions sont journalisées dans un registre signé que le Client peut vérifier.

## 9. Confidentialité
Les résultats sont confidentiels et ne sont remis qu'aux destinataires désignés : [liste].

## 10. Responsabilité et assurance
[À rédiger par le juriste : limites de responsabilité, assurance responsabilité civile professionnelle du Prestataire.]

## 11. Durée
Du [date] au [date]. Toute prolongation ou extension de périmètre fait l'objet d'un avenant signé.

Fait à [ville], le [date], en deux exemplaires.

| Pour le Client | Pour le Prestataire |
|---|---|
| Nom, fonction, signature | Nom, fonction, signature |

---
La version signée est numérisée ; son empreinte SHA-256 est reportée dans le fichier `ghost.convention.v1` (champ `document_sha256`) qui en reprend les termes pour GHOST.
