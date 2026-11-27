# GHOST — réponse à incident (évolution E16)

*Pendant un incident, on doit savoir quoi faire, dans quel ordre, garder les preuves intactes et déclarer à temps. E16 s'appuie sur les dossiers d'investigation de D6 ([BLUE-DOSSIERS.md](BLUE-DOSSIERS.md)), et ajoute les guides d'action, la collecte de preuves sur une machine, les propositions de confinement et le rapport d'incident avec ses déclarations.*

Code :
- `ghost/internal/blue/cases` : `playbooks.go` (guides), `AddEvidence`, `StartPlaybook` et `MarkStep` (`cases.go`), `report.go` ;
- `ghost/internal/ctl/blue_cases.go` : opérations `blue.case.playbooks`, `.playbook`, `.step`, `.evidence`, `.incident` ;
- `ghost/collectors/collect-incident-linux.sh`, `collect-incident-windows.ps1` ;
- `ghostd blue case playbooks|playbook|step|evidence|incident`.

## 1. Guides d'action

Cinq guides, chacun une liste d'**étapes cochables et horodatées**, par phase : qualifier, contenir, éradiquer, restaurer, déclarer, tirer les leçons.

| Guide | Exemples d'étapes | Données personnelles présumées |
|---|---|---|
| `ransomware` (rançongiciel) | isoler sans éteindre, bloquer les adresses de commande, ne pas payer, sauvegarde saine antérieure, reconstruire, vérifier par GHOST | oui |
| `account` (compte compromis) | révoquer les sessions, désactiver, établir les actions du compte, réinitialiser avec double authentification | oui |
| `leak` (fuite de données) | arrêter la fuite, identifier les données et les personnes | oui |
| `defacement` (site défiguré) | maintenance, copie du site modifié, point d'entrée, restaurer une version saine | non |
| `phishing` (hameçonnage réussi) | révoquer les sessions, bloquer le faux site, retirer le message des boîtes | oui |

```sh
ghostd blue case playbook -id C-… -as ana -guide ransomware
ghostd blue case step -id C-… -as ana -step isolate -state done -comment "srv-files isolé"
ghostd blue case step -id C-… -as ana -step no-pay -state skipped -comment "décision de la direction"
```

- Chaque étape cochée est **journalisée** dans le registre et dans le livre chaîné du dossier : qui, quand, commentaire.
- Une étape écartée exige sa raison.
- **Liens avec le registre NIS2** : chaque guide porte les étapes de déclaration (alerte précoce 24 h, notification 72 h, rapport final à un mois, et CNIL 72 h si des données personnelles sont touchées). La prise de connaissance est l'ouverture du dossier. Une étape de déclaration cochée vaut déclaration envoyée, une étape écartée vaut dispense avec sa raison, et les **échéances** se recalculent.

## 2. Collecte de preuves sur une machine

Les collecteurs `collect-incident-linux.sh` et `collect-incident-windows.ps1` **ne font que lire** : processus, connexions, sessions et dernières connexions, tâches planifiées, comptes et clés SSH, journaux des 24 dernières heures. Ils ne changent rien, n'arrêtent rien et n'envoient rien sur le réseau. Leur seul effet sur la machine est d'exécuter ces commandes de lecture, ce qui est documenté.

```sh
sh collect-incident-linux.sh > incident-srv-files.json      # sur la machine (palier 1 : par SSH)
ghostd blue case evidence -id C-… -as ana -in incident-srv-files.json
```

- **Chaque élément** devient une pièce du dossier :
  - écrite une seule fois sous son **empreinte SHA-256** ;
  - avec sa **chaîne de conservation** inscrite au registre d'audit signé (empreinte, taille, élément, machine, outil, auteur, heure) ;
  - jamais avec son contenu.
- Une pièce modifiée après coup est détectée à la relecture (`blue case verify`).
- Un élément est limité à 1 Mio par requête.
- La collecte automatique par SSH viendra avec la collecte sans agent d'E2 (branche `claude/ghost-e2-e3-inventaire`), sans changer cette chaîne.

## 3. Chronologie

La chronologie du dossier (D6) réunit les événements collectés, les alertes, les réponses, et désormais les preuves et les étapes du guide, dans l'ordre du temps.

## 4. Mesures de confinement proposées

La vue d'incident liste les **réponses Blue déjà planifiées** pour les alertes du dossier : isoler une machine, désactiver un compte, bloquer une adresse, révoquer des sessions. Elles passent **toujours par le cadre existant** : niveau L5, approbation (`ghostd blue respond`), retour arrière automatique à leur terme (D5). GHOST les propose et ne les applique jamais de lui-même.

## 5. Rapport d'incident et déclarations

`ghostd blue case incident -id C-…` donne :
- l'avancement du guide (« 4/13 étapes »), les échéances NIS2 et les propositions ;
- le **rapport d'incident** en Markdown : faits, guide coché, échéances, confinement, preuves avec leurs empreintes, chronologie. Sa lecture est journalisée (`blue.case.viewed`). Il est la source de l'export PDF scellé d'E11 ;
- les **brouillons de déclaration** à l'ANSSI (alerte précoce, notification, rapport final) et à la CNIL (violation de données), produits par le module NIS2, seulement pour les déclarations encore dues.

## 6. Vérifications

Tests :
- guides : étape refusée sans guide, guide inconnu, étape inconnue, étape écartée sans raison ;
- preuve : journalisée sans son contenu, relue, modification détectée ;
- reconstruction du livre ;
- chronologie ;
- avancement, échéance d'alerte précoce close par l'étape cochée ;
- rapport (empreintes, cases cochées, confinement) ;
- brouillons ANSSI et CNIL, et aucun brouillon pour une déclaration faite ;
- `ctl` de bout en bout depuis une alerte réelle, avec tout journalisé ;
- collecteur Linux exécuté ici en lecture : JSON valide, six éléments.

**Non vérifié** : le collecteur Windows (pas de Windows ici) et l'essai en laboratoire. Le critère de fin d'E16 (« un incident simulé (compte compromis) produit une chronologie, une collecte de preuves avec leurs empreintes au registre, et la notification NIS2 à 24 h préparée ») est couvert par le test `ctl`.
