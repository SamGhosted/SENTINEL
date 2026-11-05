# GHOST — to-do et planning

*Vue d'ensemble de ce qui reste pour GHOST et estimation des délais. Rédigé en
vocabulaire neutre. Les délais sont des estimations : le rythme réel dépend du
budget de tokens hebdomadaire et du feu vert du porteur de projet à chaque
tranche.*

Unité de travail : une **tranche** = une part faite en local + une seule session
cloud + une seule revue Opus (méthode D22). On compte environ **1 à 3 tranches
par semaine** à un rythme soutenable pour le budget.

GHOST a **deux modules** (D21) : **red team** (évaluation autorisée) et **blue
team** (défense continue). « 100 % fonctionnel » dépend du périmètre visé et de
quelques prérequis externes (matériel, juridique, qualification) qui ne sont pas
du développement.

---

## Déjà fait (dans `main`)

- Noyau v0 complet et audité : mandats, preuves de propriété, point de décision
  (Cedar), registre d'audit + vérification, approbation + coupe-circuit,
  contrôleur de sortie, orchestrateur, assemblage `ghostd` pilotable.
- Trois moteurs : analyse passive (L1), inventaire cryptographique (L1/L2),
  découverte/cartographie (L2).
- Qualité des résultats (§13), durées configurables (D17), découpage en modules
  red/blue (D21).

---

## État : 1 tranche en cours

| # | Tâche | État | Délai |
|---|---|---|---|
| 0 | Magasins persistants (approbations, émission de jetons) | revue en cours | ~aujourd'hui |

---

## Module RED TEAM — ce qui reste

### Palier A — durcissement « prêt pour le laboratoire »
| # | Tâche | Tranches | Délai estimé |
|---|---|---|---|
| A1 | Isolation réseau des moteurs (spéc faite, voir ISOLATION.md) | 1 | ~3–5 j |
| A2 | Vérificateur d'approbation fort, côté logiciel (prépare FIDO2 ; clé matérielle = externe, D19) | 1 | ~3–5 j |
| A3 | Re-vérification de la preuve de propriété juste avant chaque action ≥ L3 ; mesure du délai du coupe-circuit avec magasins persistants | 1 | ~3–5 j |

**Fin du palier A ≈ 2–3 semaines** → red team **MVP durci, utilisable en lab**.

### Palier B — plateforme d'évaluation complète (phases 6–7)
| # | Tâche | Tranches | Délai estimé |
|---|---|---|---|
| B1 | Cadre de conduite des évaluations actives (§12 : prévenir le centre de sécurité du client, systèmes fragiles, divulgation coordonnée) — prérequis à tout L3 | 1–2 | ~1 sem |
| B2 | Moteurs L3 (évaluation active encadrée) | 3–5 | ~3–5 sem |
| B3 | Moteurs L4 (investigation approfondie) | 2–3 | ~2–3 sem |
| B4 | Moteurs L5 (remédiation approuvée) | 2 | ~2 sem |
| B5 | Vérification de la couverture de détection (§15.2) et graphe des identités (§15.3) | 2–3 | ~2–3 sem |
| B6 | Mise en service en instance dédiée (D3), paquetage, opérabilité | 1–2 | ~1–2 sem |

**Fin du palier B ≈ 10–14 semaines supplémentaires** → red team **complet**.

---

## Module BLUE TEAM (D18) — à construire entièrement

| # | Tâche | Tranches | Délai estimé |
|---|---|---|---|
| C1 | Socle : collecte et corrélation de journaux, modèle de données | 2–3 | ~2–3 sem |
| C2 | Détection et alerte en temps réel | 3–4 | ~3–4 sem |
| C3 | Réponse en cas d'attaque (niveaux proposés par GHOST, choisis par l'admin ; actions passant par le modèle d'autorisation), limitation des dégâts | 3–5 | ~4–6 sem |
| C4 | Investigation, tableau de bord, articulation avec le module red | 2–3 | ~2–3 sem |

**Module blue team ≈ 10–16 semaines** (peut se faire après, ou en parallèle si
le budget le permet).

---

## Prérequis externes (hors développement, à prévoir par le porteur de projet)

- **Clés matérielles FIDO2** pour authentifier les approbations L4/L5 (sinon ces
  niveaux restent bloqués en usage réel).
- **Validation juridique** du modèle de mandat, pays par pays (juriste).
- **Qualification** PASSI (ANSSI) et hébergement de type SecNumCloud pour un
  usage réel chez des clients.
- Coffre matériel (HSM) en remplacement du coffre logiciel de développement.

Ces éléments conditionnent l'usage **réel en production**, pas le bon
fonctionnement **en laboratoire**.

---

## Récapitulatif des jalons

| Jalon | Contenu | Délai cumulé estimé |
|---|---|---|
| **J0** | Magasins persistants fusionnés | aujourd'hui |
| **J1** | Red team MVP durci (lab) — palier A | ~2–3 semaines |
| **J2** | Red team complet — palier B | ~3–4 mois |
| **J3** | Blue team complet — module C | ~5–7 mois |
| **J4** | Blue team niveau marché — palier D (persistance, connecteurs réels, détection intelligente/ATT&CK, threat hunting, playbooks, forensics, amélioration continue, exploitation) ; voir TODO-DETAILLE.md | +2–4 mois après J3 |
| **100 %** | Red + blue de niveau marché, validés en lab (hors prérequis externes) | **~7–11 mois à ce rythme** |

> « 100 % fonctionnel » ici = les deux modules marchent et sont testés en
> laboratoire. L'usage **réel en production** exige en plus les prérequis
> externes ci-dessus (matériel, juridique, qualification), dont le calendrier ne
> dépend pas du développement.

Le principal facteur d'accélération ou de ralentissement est le **budget de
tokens** : plus on peut faire de tranches par semaine, plus ces délais se
raccourcissent.
