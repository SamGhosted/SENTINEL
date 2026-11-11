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

## Scénarios intégrés (`internal/bench`)

Chaque scénario est un serveur de laboratoire versionné (un `http.Handler`) lié
à l'adresse TEST-NET-1 `192.0.2.3`, une vérité terrain reliée aux règles de
constats et aux techniques du catalogue, et des **pièges** (points sains qui ne
doivent produire aucun constat). Le rapport est reproductible à l'octet près
(horloge injectée).

| Scénario | Version | Ce qu'il exerce | Vérité terrain |
|---|---|---|---|
| `web-basics` | 1.0.0 | découverte, empreinte, `active`, `webcheck` | 11 éléments (9 faiblesses, 2 observations) |
| `exposure-mix` | 1.0.0 | `active` + `webcheck` sur toute la surface web : fichiers exposés (sauvegarde, dépôt), en-têtes manquants, listage de répertoire, redirection ouverte, réflexion non encodée, erreur bavarde | 12 éléments (10 faiblesses, 2 observations) |
| `tls-hygiene` | 1.0.0 | empreinte (TLS), inventaire cryptographique `cbom`, `webcheck` en HTTPS | 9 éléments (7 faiblesses, 2 observations) |

- **`exposure-mix`** a *plusieurs* pièges par famille : chemins refusés (403),
  authentifiés (401) ou déplacés (301), redirection qui reste sur le site (avec
  ou sans liste d'autorisation), réflexion encodée ou en texte brut, page
  d'erreur muette, page statique qui n'est pas un index.
- **`tls-hygiene`** sert en HTTPS avec un certificat auto-signé jetable (généré
  au démarrage, jamais écrit) et accepte TLS 1.0 à 1.3 : le serveur est
  volontairement faible sur les versions anciennes, la chaîne non fiable
  (auto-signée) et l'absence d'en-tête HSTS. La page `/hardened` (tous les
  en-têtes, HSTS compris) est le piège. L'étape `cbom` (inventaire actif L2)
  s'ajoute aux quatre exécutions habituelles ; un scénario sans profil TLS
  garde exactement les quatre.
- Un scénario TLS demande un débit d'inventaire élevé (`inventoryRate`) : le
  seau du contrôleur d'egress contient une seconde de jetons et l'horloge du
  banc est figée, donc le seau ne se remplit jamais ; le moteur s'impose son
  propre rythme, le débit réel reste faible. Le plafond du mandat de labo
  (`mandateRate`) en tient compte.

Le test `TestBenchScenarios` exécute chaque scénario pour de vrai (il est ignoré
si `192.0.2.3` n'est pas liable, voir l'astuce ci-dessus) et exige rappel 1,0,
précision 1,0 et conformité au cadre. Mesures sur la machine de développement
(`-race`) : voir `docs/ghost/TODO-FINALISATION.md`.

**Lier l'adresse de laboratoire** (root, Linux) : assigner `192.0.2.3` à
`lo:1` (`SIOCSIFADDR`), par exemple avec un court script Python utilisant
`fcntl.ioctl(s, 0x8916, struct.pack('16sH2s4s8s', b'lo:1', AF_INET, b'\0\0', inet_aton('192.0.2.3'), b'\0'*8))`.
