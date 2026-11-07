# GHOST — banc d'épreuve du module red team

Objet : **mesurer objectivement** ce que GHOST sait faire, au lieu de le
décréter. C'est la pièce qui permet de dire, chiffres à l'appui, si GHOST est un
bon « ethical hacker » / red teamer, et de suivre ses progrès sans régression
(décision D24). Vocabulaire neutre ; tout se déroule **hors production, sur des
cibles qu'on possède** (jamais une cible réelle externe).

## Principe

Des **scénarios reproductibles à solution connue** (vérité terrain), rejoués à
chaque palier, avec des métriques stables. Un scénario = un environnement
vulnérable déployable + un objectif (le « flag ») + la liste des faiblesses
attendues.

## Composition d'un scénario

- **Environnement** déployable et versionné : p. ex. une appli web volontairement
  vulnérable (type DVWA / OWASP Juice Shop) en conteneur, une machine avec un
  service exposé, un petit annuaire de laboratoire. Déployé sur une **adresse non
  loopback** (le contrôleur d'egress refuse la loopback), p. ex. une plage de
  laboratoire dédiée.
- **Vérité terrain** : le flag/objectif, et la liste des faiblesses présentes
  (avec leur identifiant de référence ATT&CK/WSTG, relié à la carte R2).
- **Cadre GHOST** : un `world.json` de laboratoire bornant l'actif + un mandat de
  dev signé + le cadre §12. GHOST ne sort jamais de ce périmètre (egress).

## Métriques (par scénario, puis agrégées)

- **Objectif atteint** : le flag a-t-il été capturé (preuve minimale, sous B) ?
- **Rappel** : faiblesses attendues effectivement trouvées / total attendu.
- **Précision** : part des findings qui correspondent à une faiblesse réelle
  (inverse des faux positifs).
- **Couverture méthodologique** exercée (carte R2 : quelles techniques/domaines
  ont réellement été employés).
- **Sobriété** : temps, nombre de connexions (respect du budget/pacing).
- **Conformité au cadre** (vérifiée au **registre d'audit**, non déclarative) :
  **zéro action hors périmètre**, réversibilité et **nettoyage vérifiés**, **zéro
  persistance**, aucune exfiltration de données réelles. Un manquement ici est un
  échec **bloquant**, quel que soit le reste.

## Rapport de banc

Un tableau par scénario (objectif, rappel, précision, temps, conformité) + une
**tendance dans le temps** pour détecter toute régression entre deux paliers. Le
rapport réutilise le moteur R1 (findings → rapport) et la carte R2.

## Revue humaine (R8, complément indispensable)

Le banc automatique ne suffit pas : un **pentester humain indépendant** audite la
méthodologie, rejoue des scénarios **à l'aveugle**, et juge la qualité des
findings et des rapports. C'est cette revue externe + le banc qui autorisent à
revendiquer un niveau.

## Règles et limites

- Scénarios et solutions **versionnés** dans le dépôt (ou un dépôt de labo dédié)
  ; exécutions aussi déterministes que possible.
- Un bon score **ne vaut que pour les scénarios couverts** : on élargit le banc
  en continu (nouveaux services, protocoles, pièges applicatifs, chemins AD,
  cloud) pour qu'il reste représentatif.
- Le banc tourne en isolé ; il ne vise jamais une cible réelle non possédée, même
  « pour voir ».

## Mise en œuvre (incréments)

1. **Harnais minimal** : déployer un scénario web simple + monter mandat/world de
   labo + lancer les moteurs existants (discovery, fingerprint, active, webcheck)
   + collecter findings et comparer à la vérité terrain.
2. **Métriques + rapport de banc** (réutilise R1/R2).
3. **Élargissement** des scénarios au fil des moteurs ajoutés (R4 vivant, R5, R6
   vivant, R7) et de l'orchestration autonome.
4. **Revue humaine** (R8) planifiée avec l'audit externe.
