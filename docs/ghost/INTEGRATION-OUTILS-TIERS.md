# Intégration d'outils tiers à GHOST — note de cadrage

Statut : **proposition**, à valider avant tout code. Cette note fait le point sur cinq
dépôts publics de skills Claude orientés recherche de faiblesses, recense ce qu'ils
contiennent, et décrit comment chaque élément pourrait être repris dans GHOST **en langage
neutre et dans le cadre autorisé** (point de décision, mandat, niveau par technique,
journalisation avant action). Rien n'est copié : on reprend des idées, réécrites en Go, en
respectant les règles non négociables du `CONTRIBUTING.md` et la table « Vocabulaire de
rédaction » du `GLOSSAIRE.md`.

Principe directeur, valable pour tout ce document : **ce ne sont pas les techniques qui
posent problème, c'est leur mode d'exécution.** GHOST possède déjà le mécanisme qui rend ces
techniques licites — le point de décision (PDP, [ARCHITECTURE §4.2](ARCHITECTURE.md)), les
niveaux L1→L5 ([§4.1](ARCHITECTURE.md)), le contrat des moteurs ([§8](ARCHITECTURE.md)) et le
registre d'audit infalsifiable ([§6](ARCHITECTURE.md)). Reprendre un outil tiers, c'est le
faire passer par ce mécanisme.

---

## 1. Les cinq dépôts

| Dépôt | Licence | Contenu brut | Verdict d'ensemble |
|---|---|---|---|
| **elementalsouls/Claude-BugHunter** | MIT | 85 skills (dont 58 `hunt-*`), 16 commandes, un moteur Python (`engine/`) avec ~45 tests | Le plus riche. Les tests de périmètre et le moteur « cartographie d'abord » sont directement utiles ; les charges applicatives alimentent un moteur L3. |
| **codexstar69/bug-hunter** | MIT | Pipeline chercheur / sceptique / arbitre + schémas JSON, 12 modes d'exécution, mesures (précision, rappel, F1, FP/KLOC) | Modèle d'assistant anti-faux-positifs et métriques pour `internal/bench`. |
| **danpeg/bug-hunt** | MIT | 3 agents (chercheur, sceptique, arbitre) avec système de notation asymétrique | La version minimale et lisible du même principe. Base du notateur. |
| **yeswehack/claude-kit** | **GPL-3** | Règles « toujours actives » + 3 skills (rédaction, triage, pièges par classe) | **Écarté comme source** : licence GPL-3 incompatible avec GHOST ([voir §6](#6-contraintes-de-licence)). La même discipline de rédaction est reprise depuis les dépôts MIT. |
| **elementalsouls/Claude-OSINT** | MIT | 9 skills de reconnaissance externe, quantification de risque FAIR, sécurité e-mail | Surface externe de l'organisation + vérification SPF/DMARC, utile aussi à SENTINEL. |

---

## 2. Les 58 skills `hunt-*` → catalogue de techniques d'un moteur actif

### 2.1 Ce que c'est aujourd'hui

Des fiches par classe de faiblesse, déclenchées par sujet, sans garde-fou : chacune porte des
vecteurs de test, des tableaux de contournement et des modèles de chaîne, construits à partir
de rapports publics. Inventaire :

**Web applicatif (classes OWASP) — 40 fiches.** `hunt-idor` (26 rapports), `hunt-xss` (29),
`hunt-rce` (67), `hunt-sqli`, `hunt-nosqli`, `hunt-ssrf`, `hunt-ssti`, `hunt-xxe`, `hunt-lfi`,
`hunt-csrf`, `hunt-cors`, `hunt-oauth` (19), `hunt-saml`, `hunt-jwt-crypto`, `hunt-auth-bypass`,
`hunt-mfa-bypass`, `hunt-forgot-password`, `hunt-ato`, `hunt-session`, `hunt-business-logic`,
`hunt-race-condition`, `hunt-deserialization`, `hunt-file-upload`, `hunt-open-redirect`,
`hunt-host-header`, `hunt-cache-poison`, `hunt-http-smuggling`, `hunt-clickjacking`,
`hunt-html-injection`, `hunt-dom`, `hunt-websocket`, `hunt-graphql`, `hunt-grpc`,
`hunt-api-misconfig`, `hunt-shadow-api`, `hunt-spa-api`, `hunt-ldap`, `hunt-brute-force`,
`hunt-captcha-bypass`, `hunt-exceptional-conditions`, `hunt-misc`.

**Spécifiques à une technologie — 9 fiches.** `hunt-aspnet`, `hunt-springboot`, `hunt-laravel`,
`hunt-nextjs`, `hunt-nodejs`, `hunt-k8s`, `hunt-cicd`, `hunt-source-leak`, `hunt-tls-network`.

**Réseau / périmètre — 3 fiches.** `hunt-ntlm-info`, `hunt-sharepoint`, `hunt-subdomain`.

**IA / LLM — 2 fiches.** `hunt-llm-ai`, `hunt-rag-vector`.

**Hors cadre GHOST — 4 fiches.** `hunt-fintech-graphql`, `meme-coin-audit`, `web3-audit`,
`hunt-dispatch` (chargeur). Non retenues (pas de rapport avec le périmètre GHOST).

### 2.2 Comment les rendre intégrables

Le contrat d'un moteur est `décrire() / planifier() / exécuter(jeton)`
([ARCHITECTURE §8](ARCHITECTURE.md)). Chaque classe devient une **technique déclarée** d'un
moteur, et non un comportement déclenché tout seul :

- `décrire()` annonce la technique, **le niveau requis** (la plupart en **L3 — pentest
  contrôlé**) et l'impact attendu ;
- `planifier(objectif)` produit des `DemandeAction` — la requête exacte qu'on *propose* — **sans
  rien exécuter** ;
- `exécuter(jeton)` ne tire que ce que le jeton autorise, dans le périmètre et la fenêtre du
  mandat ; l'orchestrateur journalise avant l'appel.

Garde-fous déjà présents qui font la différence avec les fiches d'origine :

- le PDP **rejette un moteur qui sous-déclare son niveau** (une technique active annoncée en L1
  est refusée par la politique Cedar, pas par confiance) — une charge ne peut donc pas partir
  « parce que le modèle a décidé » ;
- L3 exige un mandat signé, une fenêtre active, les contacts d'urgence, le SOC du client prévenu
  ([§12.1](ARCHITECTURE.md)) et une approbation humaine par campagne ;
- vocabulaire neutralisé : « vecteur de test » et non « payload », « recherche de faiblesse » et
  non « exploit », « évaluation autorisée » et non « attaque ».

**Découpage proposé.** Un nouveau moteur `webactive` (test applicatif L3) qui étend `webcheck`,
nourri des 40 fiches web ; les 9 fiches technologiques et les 3 réseau se répartissent entre
`webactive`, `fingerprint` et les moteurs d'hôte existants (`smbaudit`, etc.). Les 2 fiches
IA/LLM relèvent d'un futur moteur dédié ou de SENTINEL.

### 2.3 Décision à trancher

**D-?? (Ouvert) : GHOST fait-il du test actif applicatif (L3) ou s'arrête-t-il à la découverte
(L2) ?** Les moteurs actuels sont surtout L1/L2 plus un moteur `active`. Intégrer les 58 fiches
muscle le L3. À inscrire dans `DECISIONS.md`.

---

## 3. La boucle de recherche autonome → boucle de décision assistée, bornée par le mandat

### 3.1 Ce que c'est aujourd'hui

- **BugHunter** : commande `autopilot` (« scope → recon → rank → hunt » en boucle), un registre
  JSONL (`findings.jsonl`, `negatives.jsonl`), et surtout un moteur `engine/` dont le principe
  affiché est **« cartographie d'abord, recherche active sur opt-in »** : un run par défaut
  s'arrête sur la carte et rend la main. Reconnaissance et classement sont du Python déterministe
  (coût nul, pas d'agent) ; l'agent n'est sollicité que pour la poignée de jugements de la phase
  active, qui est explicitement optionnelle.
- **OSINT** : `osint-autopilot`, `continuous-exposure-monitoring` (re-scan planifié).
- **codexstar** : 12 modes d'exécution (`loop`, `parallel`, `scaled`, `large-codebase`…).

### 3.2 Comment la rendre intégrable

Le moteur de BugHunter est déjà presque conforme au fonctionnement fail closed de GHOST.

On **garde** : l'enchaînement reconnaissance → classement → cartographie → proposition ; la
couverture systématique du périmètre (ne pas oublier d'actif) ; la séparation déterministe
(gratuit, reproductible) / jugement (agent, rare) ; le registre de ce qui a été testé et des
impasses, qui alimente le re-test ([§13](ARCHITECTURE.md)) et la reprise d'engagement.

On **retire** : la consigne « ne jamais s'arrêter » (`redteam-mindset`) et toute exécution sans
reprise. Règle de remplacement, déjà écrite : *l'autonomie est toujours le minimum entre niveau
demandé, niveau du mandat et règles d'engagement* ([§4.1](ARCHITECTURE.md)). La boucle tourne
librement tant qu'elle reste en **lecture seule (L1/L2)** ; dès qu'elle veut une action L3+, elle
s'arrête sur une porte d'approbation humaine. « Autonome » devient « déroule le plan et
propose », jamais « déroule le plan et exécute ». Le re-scan planifié passe par le mandat
(fenêtre, débit) et non par une planification libre.

**Où ça se branche.** L'orchestrateur (`internal/orchestrator`) et le suivi d'attaque
(`internal/attackpath`, `internal/surface`, `internal/trends`). Le registre JSONL correspond au
magasin d'engagement reprenable.

---

## 4. La validation d'identifiants → vérification d'exposition des identifiants de l'organisation

### 4.1 Le retournement

Un « credential validator » offensif teste des identifiants contre des cibles tierces. La version
licite teste si **un secret appartenant au client, déjà trouvé exposé, est encore vivant** — pour
prouver qu'il faut le révoquer. On passe d'une capacité offensive à une mesure défensive.

### 4.2 Ce qui existe déjà

L'audit de code ([AUDIT-CODE.md](AUDIT-CODE.md)) scanne les secrets dans les fichiers **et
l'historique Git** (clés AWS, GitHub, GitLab, Slack, Stripe, Google, JWT…) et les masque (deux
caractères puis `***`). Un secret trouvé est aujourd'hui signalé en l'état, en confiance
*probable*.

### 4.3 Ce qu'on ajoute

Une **étape de vérification optionnelle** : « ce jeton trouvé répond-il encore ? » Si oui, le
constat passe de *probable* à *confirmé* (les trois niveaux de confiance existent déjà,
[§13](ARCHITECTURE.md)) et la priorité de révocation monte. Les 9 « validateurs en lecture
seule » d'OSINT donnent la liste des appels d'identité non destructifs par fournisseur (type
`sts:GetCallerIdentity` pour AWS).

Garde-fous, tous déjà dans l'architecture :

- **uniquement les secrets des actifs déclarés** du client, preuve de propriété exigée
  ([§3.2](ARCHITECTURE.md)) ;
- **lecture seule** : on confirme que la clé vit, on ne s'en sert pas ; niveau **L2** ;
- **journalisé avant l'appel** (fail closed) ;
- secret **masqué** partout, y compris dans la trace de vérification.

**Où ça se branche.** `internal/codeaudit` (détection) + `internal/vault` ou un petit vérificateur
dédié ; la remontée de confiance est portée par `internal/finding` ([CONSTATS.md](CONSTATS.md)).

### 4.4 État d'implémentation (§4)

- **Vérificateur livré** : paquet `internal/credcheck` (lecture seule). Pour chaque fournisseur à
  point d'identité simple — **GitHub** (`GET /user`), **GitLab** (`GET /user`), **Slack**
  (`auth.test`), **Stripe** (`GET /v1/account`) — une **liste blanche dure** d'un seul appel fixe ;
  2xx = vivant, 401/403 = mort, tout le reste = indéterminé. AWS (signature requise), clé Google et
  JWT nus sont **non pris en charge** (pas d'appel tenté). Secret **jamais journalisé ni renvoyé**
  (seulement un indice masqué `xx***`). **Fail-closed** : sans client HTTP, sur erreur de transport
  ou statut non décisif → *indéterminé*, jamais *vivant*. Le client HTTP est **injecté** : le paquet
  n'ouvre aucune socket lui-même. Tests : vivant/mort/indéterminé, non-fuite du secret, fail-closed,
  fournisseur non pris en charge sans appel, `ProviderFromRule` (depuis les règles `SECRET-*` de
  `codeaudit`).
- **Reste (décision de conception, non câblé en vol)** : l'appel réel pendant un audit doit être
  **borné par le mandat**, **journalisé avant l'appel** et **routé par l'egress contrôlé** sur un
  **actif déclaré et prouvé** (L2). Or `codeaudit` est volontairement **sans réseau** : la
  vérification n'y a pas sa place ; elle relève d'une **action vérifiée dédiée** (technique de moteur
  ou action du point de décision) qui hérite de ces garanties. `credcheck` est écrit pour s'y
  brancher (client injecté = egress contrôlé) une fois l'emplacement décidé. Fait exprès : aucun
  appel réseau réel n'est émis tant que ce cadre n'est pas posé.

---

## 5. Qualité des résultats : chercheur / sceptique / arbitre + notation + rédaction

C'est le gain le plus transversal, directement au service du suivi du taux de faux positifs
([§13](ARCHITECTURE.md), [§14](ARCHITECTURE.md)).

### 5.1 Trois rôles qui se contredisent (danpeg + codexstar, MIT)

Un rôle **chercheur** liste toutes les faiblesses possibles (biaisé vers le signalement), un rôle
**sceptique** essaie de les réfuter, un rôle **arbitre** tranche en relisant le code de façon
indépendante. Chaque rôle travaille en contexte isolé pour éviter l'ancrage. codexstar ajoute des
rôles `recon`, `fixer`, `vulnerability-validation` et une revue STRIDE (`threat-model-generation`,
`security-review`).

Application : l'assistant GHOST (`internal/assistant`) et l'audit de code produisent un constat ;
un second passage « sceptique » doit le réfuter avant qu'il n'atteigne *confirmé*. S'aligne sur le
modèle SENTINEL qui distingue faits et hypothèses.

### 5.2 La notation asymétrique (danpeg)

Le sceptique gagne les points d'un faux positif réfuté mais **paie une pénalité double** s'il
écarte à tort une vraie faiblesse. L'arbitre a une notation symétrique (+1 / −1). Cette asymétrie
calibre la prudence : on ne tue un constat que si on en est sûr. Transposée en critères mesurables
pour `internal/bench`, pas en « score » affiché au client.

### 5.3 Mesures (codexstar)

Précision, rappel, F1, rappel pondéré par la gravité, **faux positifs pour 1 000 lignes**,
calibration, stabilité sur re-run, coût en jetons. Ce sont exactement les indicateurs attendus par
le suivi du taux de faux positifs. À intégrer au banc d'épreuve ([BANC-EPREUVE.md](BANC-EPREUVE.md)).
Les schémas JSON (constats, verdicts) sont à comparer au modèle `Finding` existant, pas à
substituer.

### 5.4 Discipline de rédaction (BugHunter, MIT)

Toute la discipline de rédaction est reprise des skills **MIT** de BugHunter ; claude-kit
(GPL-3) n'est pas utilisé ([§6](#6-contraintes-de-licence)).

- **Grille de 7 questions** et **piège de l'ordre des couches** (`triage-validation`) : par
  exemple, un 400 renvoyé par le filtre d'entrée se lit à tort comme un contournement
  d'authentification. Idées réutilisables, dépôt MIT.
- **Règles « ne jamais inventer, ne jamais écrire d'impact théorique »** : un constat n'affirme
  que ce qui est prouvé. Principe de métier déjà porté par `triage-validation` et
  `report-writing` (MIT) ; aucune reprise de claude-kit nécessaire.
- **Masquage des preuves** (`evidence-hygiene`) : à comparer au masquage déjà fait par GHOST.

Ces règles renforcent les niveaux confirmée / probable / théorique et la représentation commune
des constats ([CONSTATS.md](CONSTATS.md)).

### 5.5 État d'implémentation (§5)

- **Sceptique / arbitre livré** : paquet `internal/skeptic` (idées danpeg + codexstar réécrites en
  Go, déterministe, sans modèle ni réseau). Un passage **sceptique** essaie de **réfuter** chaque
  constat ; un **arbitre** décide la confiance finale. Règle de prudence **asymétrique** : seul un
  refutateur *certain* (prouvable depuis le constat) peut **abaisser** la confiance ; un doute
  heuristique est seulement annoté. Refutateur intégré : *un constat « confirmé » sans référence de
  preuve ne peut rester confirmé* (§13) → ramené à « probable ». `Rubric` chiffre l'asymétrie
  (réfuter un faux positif = +1 ; écarter à tort une vraie faiblesse = −2) pour calibrer les règles
  sur un corpus annoté. Le sceptique **ne monte jamais** la confiance. Tests : `skeptic_test.go`.
- **Métriques livrées** : `bench.Measure` (fichier `internal/bench/quality.go`) calcule précision,
  rappel, **F1**, **rappel pondéré par la gravité** et **faux positifs pour 1 000 lignes** à partir
  d'un corpus annoté (`Truth` par identifiant stable de constat), réutilisable au-delà du harnais de
  scénarios. Tests : `quality_test.go`. Chiffres mesurés, jamais inventés.
- **Reste** : calibration et stabilité au re-run, coût en jetons ; brancher le sceptique dans le
  chemin de l'assistant / audit de code (`internal/codeaudit`, en cours d'édition ailleurs) avant
  qu'un constat atteigne « confirmé ».

---

## 6. Contraintes de licence

**Décision retenue : GHOST n'intègre aucune source GPL.** Pour que ce chantier n'impose
**aucune contrainte de licence**, seuls les quatre dépôts MIT sont utilisés. claude-kit (GPL-3)
est écarté ; ce qu'on en voulait (discipline de rédaction) est soit un principe de métier non
protégeable, soit déjà présent dans les skills MIT de BugHunter. On ne copie donc jamais son
texte ni son code, et on n'a pas besoin de le faire.

| Dépôt | Licence | Ce qu'on peut faire |
|---|---|---|
| BugHunter, codexstar, bug-hunt, OSINT | MIT | Reprendre les idées et réécrire en Go ; citer le dépôt dans [LICENCES-TIERCES.md](LICENCES-TIERCES.md). Aucun fichier copié tel quel sans mention. |
| claude-kit | **GPL-3** | **Non utilisé.** Écarté pour rester sans contrainte de licence, conformément à l'exclusion GPL/LGPL de [AUDIT-CODE.md](AUDIT-CODE.md). Ni son texte ni son code ne sont lus ou repris. |

Une licence ne protège que l'expression (texte, code), pas les idées ni les faits : appliquer un
principe de métier est libre ; recopier des phrases ou du code ne l'est pas. En écartant
claude-kit et en ne prenant que du MIT, on reste du bon côté sans effort.

Dans tous les cas : aucune cryptographie maison, aucun secret dans Git, tout passe par le point de
décision et est journalisé avant exécution.

---

## 7. Synthèse : ce que ça donnerait

| Bloc tiers | Devient dans GHOST | Niveau | Module visé | Priorité |
|---|---|---|---|---|
| 40 fiches web + 9 techno + 3 réseau | Catalogue de techniques d'un moteur `webactive` (+ moteurs d'hôte) | L3 | `engines/webactive`, `fingerprint` | moyenne (dépend de D-??) |
| Boucle autonome | Boucle de proposition bornée par le mandat, arrêt L3+ | L1/L2 pour la boucle | `orchestrator`, `attackpath`, `surface` | moyenne |
| Validateurs d'identifiants | Vérification d'exposition des secrets du client (lecture seule) | L2 | `codeaudit` + `vault`/finding | **haute** (gain net, faible risque) |
| Chercheur/sceptique/arbitre + notation | Second passage de réfutation avant *confirmé* | — | `assistant`, `codeaudit` | **haute** |
| Mesures (précision/rappel/FP-KLOC) | Indicateurs du suivi FP | — | `bench` | **haute** |
| Grille 7 questions + pièges + rédaction | Règles de validation et de rédaction des constats | — | `finding`, `assistant` | moyenne |
| Fiches web3 / meme-coin / fintech | **Écartées** (hors périmètre) | — | — | — |
| OSINT offensif, validateurs « credential » offensifs, intégrations HackerOne/Burp | **Écartés** sous leur forme offensive ; seule la partie défensive ci-dessus est retenue | — | — | — |

Résultat attendu : GHOST gagne (1) un vrai moteur de test applicatif dont chaque technique est
déclarée, autorisée et tracée ; (2) une boucle d'engagement qui propose sans jamais agir seule
au-delà de la lecture ; (3) une vérification défensive des fuites de secrets ; (4) un dispositif
anti-faux-positifs mesurable. Le fil commun : la technique est permise, c'est le passage obligé
par le point de décision qui la rend légale.

---

## 8. Décisions à inscrire dans DECISIONS.md

- **D-?? (Ouvert)** : test actif applicatif L3 vs découverte L2 (voir [§2.3](#23-décision-à-trancher)).
- **D-?? (Proposé)** : vérification d'exposition des secrets du client en L2, lecture seule.
- **D-?? (Proposé)** : second passage « sceptique » obligatoire avant qu'un constat atteigne la
  confiance *confirmé*.
- **D-?? (Proposé)** : adoption des mesures précision / rappel / FP-KLOC au banc d'épreuve.
- **D-?? (Décidé)** : GHOST reste sans contrainte de licence sur ce chantier — claude-kit (GPL-3) écarté, sources MIT uniquement.
