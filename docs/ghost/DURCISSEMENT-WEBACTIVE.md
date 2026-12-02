# Durcissement du moteur `webactive` — palier 4

*Palier 4 du « Chantier applicatif L3 » ([FEUILLE-DE-ROUTE-RED.md](FEUILLE-DE-ROUTE-RED.md),
décision D61). Établi le 02/12/2026.*

Ce document clôt le chantier `webactive` (techniques `bola-witness-check`,
`cors-witness-check`, `host-header-check`, `ntlm-info-check`) côté durcissement :
revue de sécurité du moteur lui-même, posture de minimisation des faux positifs
(second passage « sceptique »), et méthode de mesure au banc d'épreuve (R8). Il
ne rapporte que des faits vérifiés ; aucun chiffre de précision/rappel n'est
inventé — la méthode est posée, le corpus étiqueté reste à constituer.

## 1. Revue de sécurité du moteur (mode guidance)

Frontière de confiance examinée : **serveur cible (moins privilégié) → processus
moteur**. La cible contrôle le contenu des réponses HTTP (ligne de statut,
en-têtes, défi NTLM) ; le moteur ne lui fait jamais confiance. Revue
source-first, read-only, conforme au skill `security-audit` cité par `CLAUDE.md`.

Invariants vérifiés et tenus :

- **Corps jamais lu.** `fetch` ferme le corps sans le lire (`httpResp.Body.Close()`) ;
  la preuve ne contient que des en-têtes. Un marqueur secret placé dans un corps
  de réponse de test n'apparaît jamais dans la preuve ni le résumé (test e2e
  `secretMarker`).
- **Aucune donnée du client vers l'extérieur.** Les requêtes ne portent que des
  valeurs témoins fixes (Origin, X-Forwarded-Host, jeton NTLM Type-1 sans
  identifiant), le chemin (validé caractères non réservés, pas de `..`, ≤ 200
  octets) et un `User-Agent` générique sans mandat ni campagne. Le `Host` est
  validé (`validHost`), ce qui exclut toute injection CRLF dans la requête.
- **Fail-closed.** Toute erreur fatale (egress refusé/clos, budget épuisé,
  échéance, contexte annulé) stoppe la passe sans preuve partielle.
- **Budget / rythme.** Nombre de connexions borné avant tout socket
  (`addresses × ports × connPerCell ≤ MaxConnections`), plafonds durs, rythme
  plafonné, marge d'échéance vérifiée.
- **Sanitisation des en-têtes repris dans la preuve.** `clipLine` remplace les
  caractères de contrôle (CR/LF compris), force l'UTF-8 valide et borne la
  longueur.

Deux points de robustesse corrigés dans ce palier (entrée hostile de la cible) :

| # | Défaut | Conséquence observable | Correctif | Gravité |
|---|---|---|---|---|
| 1 | `readSecBuf` convertissait l'offset du *security buffer* NTLM en `int` ; sur plateforme 32 bits (build `CGO_ENABLED=0` sur ARM) un offset à bit de poids fort posé devient négatif et échappe au contrôle de bornes signé. | Panique de bornes de tranche dans le processus moteur (déni local), déclenchée par un défi Type-2 forgé. | Arithmétique `uint64` de bout en bout dans `readSecBuf`. | basse (auto-impact, processus isolé) |
| 2 | `http.ReadResponse` lit les en-têtes sans plafond d'octets ; un serveur qui diffuse des en-têtes sans fin n'était borné que par l'échéance (6 s). | Pointe mémoire par connexion (bornée dans le temps et par le rythme, mais non bornée en taille). | `io.LimitReader` à 64 Kio en amont du lecteur. | basse |

Tests de non-régression ajoutés : `TestParseType2HostileInput` (vide, non-base64,
tronqué, signature fausse, offsets mensongers, dépassement du plafond → jamais de
panique, jamais de divulgation faussement rapportée) et
`TestParseType2AVPairsTerminates` (pas de boucle infinie sur une paire AV de
longueur nulle).

Aucun défaut de franchissement de frontière à conséquence réelle (exécution,
lecture/écriture inter-locataires, contournement d'authentification) n'a été
trouvé : le moteur n'envoie aucun identifiant, ne suit aucune redirection,
n'écrit rien, et ne confirme qu'un accès *sans* authentification — il ne tente
jamais de franchir un contrôle.

## 2. Posture « sceptique » (minimisation des faux positifs)

Le second passage sceptique exigé par le palier 4 est réalisé **au niveau du
moteur par l'abstention en cas de doute**, pas par une heuristique a posteriori :

- **BOLA** : un objet qui répond 2xx *comme* un identifiant sibling inexistant
  est marqué `inconclusive` (preuve : info/théorique), pas `exposed`. Seul un 2xx
  qui diffère de la ligne de base devient un constat *confirmé* (moyen).
- **CORS** : une politique same-origin ou un `*` nu ne sont pas traités comme une
  origine arbitraire reflétée ; `credentials: true` combiné à la réflexion est la
  seule montée en gravité (haut).
- **Host-header** : seul le témoin effectivement reflété dans la `Location` est un
  constat ; une redirection vers un hôte fixe ne l'est pas.
- **NTLM** : un endpoint qui *propose* NTLM sans divulguer de nom n'est pas un
  constat ; seule la présence d'au moins un nom interne dans le Type-2 l'est
  (bas, information de reconnaissance, pas un défaut de contrôle d'accès).

**Reproductibilité (second passage inter-exécutions).** Grâce au déterminisme
(§13 — valeurs témoins fixes, horloge injectée, listes triées), rejouer la même
requête donne la même preuve. La confirmation par répétition est donc portée par
l'**orchestrateur** (exécuter deux fois et comparer les empreintes), pas par un
ré-essai interne au moteur : cela évite de doubler les connexions sous le budget
du jeton sans l'accord de l'approbateur. Décision à acter si l'on veut l'imposer
systématiquement (voir §4).

## 3. Banc d'épreuve R8 — méthode (corpus à constituer)

Objectif R8 : mesurer **précision**, **rappel** et **faux positifs pour
1 000 lignes** sur un corpus étiqueté, et non affirmer une qualité non mesurée.

Méthode proposée :

1. **Corpus** : un ensemble de serveurs de test locaux (comme les handlers e2e
   actuels) étiquetés *vulnérable* / *sain* par technique, exécutés dans le bac à
   sable (loopback isolé, pas de réseau externe). Chaque classe a au moins un cas
   positif et un cas négatif proche (le piège : same-origin pour CORS, hôte fixe
   pour host-header, endpoint NTLM sans noms, objet uniforme pour BOLA).
2. **Mesures** : précision = constats justes / constats émis ; rappel = cas
   vulnérables détectés / cas vulnérables ; FP/KLOC = faux constats rapportés aux
   milliers de lignes du moteur (`ghost/internal/engines/webactive`, mesurées par
   `scc`/`cloc`).
3. **Seuil de passage** : à définir par le porteur de projet (proposition :
   précision = 1,0 sur le corpus — le moteur doit s'abstenir plutôt que sur-
   déclarer —, rappel suivi mais non bloquant tant que la posture bénigne L3
   limite volontairement la détection).

État actuel honnête : les tests e2e couvrent, par technique, un cas positif et un
cas négatif proche (precision observée = 1,0 sur ces cas ; rappel non chiffrable
sans corpus plus large). Le corpus R8 étendu et les chiffres consolidés restent à
produire — ils ne sont pas inventés ici.

## 4. Décisions encore ouvertes (hors palier 4)

Portées par D61, suivies à part, **non** débloquées par le palier 4 :

- **Second passage par répétition imposé** (orchestrateur) : à acter si l'on veut
  exiger deux exécutions concordantes avant *confirmé*.
- **Collecteur hors-bande par instance** : débloquerait SSRF, XXE, OAuth/SAML,
  WebSocket (décision d'infra, dans le périmètre, journalisée).
- **Mécanisme sûr de référence d'identifiant** dans le jeton (§8) : prérequis de
  l'IDOR authentifié inter-comptes et des flux de la catégorie E — relève de
  **R6 / L5 préproduction**, pas du moteur L3.

## 5. Ce que ça donne

Le moteur `webactive` est clos pour les quatre paliers : socle (0), IDOR/BOLA (1),
classes web (2), techno/réseau avec `ntlm-info-check` (3), durcissement (4). Il
tient ses invariants de sûreté, résiste à une entrée serveur hostile (deux
correctifs de robustesse + tests), et sa posture est l'abstention en cas de
doute. Les extensions plus intrusives (hors-bande, flux authentifiés) sont
explicitement renvoyées à une décision du porteur de projet et au chantier
R6 / L5, conformément à D57 : prétendre les couvrir en L3 bénin serait faux.
