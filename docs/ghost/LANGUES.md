# GHOST — interface en plusieurs langues (évolution E19)

*GHOST s'adresse aux PME européennes : leurs équipes doivent lire la console dans leur langue, et les textes réglementaires doivent nommer les autorités de leur pays.*

Code :
- `ghost/internal/i18n` : catalogues, choix de la langue, autorités par pays ;
- `ghost/internal/console` : `lang.go`, traduction de chaque message renvoyé (`fail`, `tr`).

## 1. Catalogues

- **Langues** : français par défaut, puis anglais, allemand, espagnol et italien.
- **Format** : comme gettext, la clé est le **texte français source**. Le code continue d'écrire en français, et les catalogues (`internal/i18n/catalogs/*.json`, intégrés au programme) donnent les traductions.
- Un texte inconnu ou une langue inconnue reste en français : rien n'est jamais vide.

**Test contre le texte codé en dur** : `TestNoUntranslatedText` lit les sources de la console (`go/ast`). Chaque texte littéral envoyé à une personne (messages de `fail`, de `tr`, et erreurs renvoyées) doit avoir sa traduction dans **chaque** catalogue, sinon le test échoue. `TestCatalogsAligned` vérifie que les catalogues ont tous les mêmes entrées, non vides.

## 2. Choix de la langue

- **Par utilisateur** : `POST /api/me/lang {"Lang": "de"}`. Le choix est gardé dans le compte, pris par la session et journalisé. `GET /api/me` donne la langue, les langues offertes et les autorités du pays.
- **Avant connexion** : la langue du navigateur (`Accept-Language`).
- **Par rapport** : voir les limites ci-dessous.

## 3. Autorités par pays

Le pays de l'organisation (`GHOST_COUNTRY`, code ISO, FR par défaut) choisit les autorités que nomment le registre NIS2, ses brouillons de déclaration et les rapports :

| Pays | Autorité NIS2 | Signalement des incidents | Protection des données | Transposition |
|---|---|---|---|---|
| FR | ANSSI | CERT-FR | CNIL | loi « résilience » |
| DE | BSI | CERT-Bund | autorité du Land / BfDI | NIS2UmsuCG |
| ES | CCN / INCIBE | INCIBE-CERT, CCN-CERT | AEPD | loi de coordination de la cybersécurité |
| IT | ACN | CSIRT Italia | Garante | D.lgs. 138/2024 |
| BE | CCB | CERT.be | APD | loi du 26 avril 2024 |
| LU, IE, NL, AT, PT, CH | voir `i18n.AuthoritiesOf` | | | |

Les noms des lois de transposition sont donnés à titre indicatif : à faire valider par un juriste du pays (point G de TODO-FINALISATION, « validation juridique par pays »).

## 4. Limites (ce qui reste)

- **Interface de la console** (`internal/console/web`) : ses textes sont dans l'application JavaScript, que le chantier en cours ailleurs modifie ; je n'y ai pas touché. Ils sont à extraire dans les mêmes catalogues, et l'application lit déjà la langue dans `GET /api/me`.
- **Rapports** (cabinet, PDF d'E11) et **titres des constats** des moteurs : encore en français seulement. L'infrastructure (catalogues, `T`, langue par rapport) est prête. L'extraction de ces textes, nombreux, est un chantier à part, à prolonger avec le même test.
- **Traductions** : faites ici, à faire relire par des locuteurs natifs avant une diffusion.

## 5. Vérifications

Tests :
- aucun texte de la console sans traduction (lecture du code) ;
- catalogues alignés ;
- message renvoyé dans la langue de l'utilisateur après son choix, langue inconnue refusée ;
- `Accept-Language` ;
- autorités allemandes dans le registre pour `DE` ;
- pays inconnu ramené à la France.

Le critère de fin d'E19 (« la console entière est disponible en anglais, et aucun texte n'est codé en dur ») n'est **atteint que pour la partie serveur** de la console. L'application web et les rapports restent à faire (§4).
