# GHOST — contrat de sûreté « preuve d'impact contrôlée » (R6)

Ce document fixe les règles que **tout moteur qui prouve l'impact** (chantiers
R4 partie active et R6) doit respecter, en application de **D23 = option B**.
Aucun moteur de cette classe n'est écrit, revu ni fusionné sans s'y conformer.
Vocabulaire neutre (voir `docs/GLOSSAIRE.md`).

## Principe

**Prouver, pas nuire.** L'objectif est de démontrer qu'une faiblesse a un impact
réel, par l'**action la plus petite** qui l'établit — jamais d'obtenir un gain
durable ni d'altérer le service. Si l'impact ne peut pas être prouvé de façon
sûre et réversible, on **ne le prouve pas** : on le signale comme non confirmé.

## Où ça s'insère

Chemin gardé complet, sans exception : mandat → point de décision → cadre de
campagne §12 (et fenêtre de maintenance pour un actif fragile, §12.2) →
approbation humaine (côté client pour L5) → jeton → egress → isolation. Niveau
selon l'intrusivité (typiquement **L4** pour une preuve en lecture, **L5** pour
une preuve qui écrit). Tout est journalisé **avant** l'action.

## Règles obligatoires

1. **Réversibilité.** Toute action porte un plan de **retour arrière / nettoyage
   déclaré**, exécuté puis vérifié ; l'état avant est capturé (empreinte). Sans
   plan de nettoyage valide : refus (*fail closed*). Mirroir du moteur
   `remediate` (L5) déjà en place.
2. **Empreinte minimale.** Une seule preuve, la moins intrusive possible —
   p. ex. lire **un** enregistrement témoin planté pour l'essai, obtenir **un**
   jeton/handle **sans s'en servir**, poser puis retirer **un** marqueur bénin.
   Jamais de balayage, jamais de volume.
3. **Minimisation des données (§13).** La preuve ne retient que le minimum qui
   démontre l'impact : une empreinte, un extrait rédigé, l'écho d'un marqueur
   témoin. **Jamais** de données réelles du client (secrets, données
   personnelles, contenu métier).
4. **Marqueur témoin (canary).** Quand c'est possible, la preuve s'appuie sur un
   élément **introduit par l'audit pour l'essai** (compte/enregistrement/fichier
   témoin, convenu au mandat), dont le cycle de vie est : poser → prouver →
   retirer → **vérifier le retrait**. On prouve l'accès au témoin, pas aux vraies
   données.
5. **Nettoyage journalisé, jamais effacé.** Le retour arrière et le retrait du
   témoin sont **consignés** au registre ; on n'efface aucune trace (règle
   non négociable de CLAUDE.md).
6. **Fail closed.** Au moindre doute — pas de retour arrière sûr, cible fragile
   hors fenêtre, approbation ou témoin manquant, budget/délai insuffisant pour
   garantir le nettoyage — on refuse et on produit un *finding* « impact non
   confirmé (par prudence) », pas une preuve partielle.

## Interdits durs (jamais, quel que soit le mandat)

- Destruction ou altération de données réelles ; déni de service ou dégradation.
- Propagation / mouvement hors du périmètre déclaré.
- Persistance : aucun implant, compte, tâche ou accès laissé en place.
- Exfiltration de données réelles.
- Tout impact sur un tiers ou un système non couvert par le mandat.

## Preuve produite

Entre dans l'évidence : la technique, l'horodatage, l'empreinte de l'état
avant/après, le marqueur témoin utilisé, le retour arrière **et son statut**,
l'issue (`prouvé` / `non confirmé` / `annulé`). N'y entre jamais : le contenu
réel atteint, les secrets, les données personnelles.

## Revue et tests

Chaque moteur de cette classe passe une **revue Opus dédiée** (D16) et doit
être accompagné de tests qui démontrent, de bout en bout : la réversibilité, le
retrait vérifié du témoin, l'absence de fuite de données réelles dans la preuve
et le registre, et le comportement *fail closed* (refus quand le nettoyage n'est
pas garanti). Pas de fusion sans ces preuves vertes.
