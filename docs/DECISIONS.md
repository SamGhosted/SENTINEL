# Journal des décisions

Chaque décision indique sa date, ce qui a été décidé et pourquoi. Une décision ne se modifie pas : si elle change, on en ajoute une nouvelle qui la remplace, en le mentionnant.

Statuts : **Décidé** · **Proposé** (recommandation en attente de validation) · **Ouvert** (à trancher).

---

## Décisions prises

### D1 – GHOST : noyau en Go
*30 octobre 2026 – Décidé*

Binaire statique léger, bonne gestion de la concurrence pour orchestrer les moteurs, écosystème réseau et cryptographie mature. Alternative écartée : Rust.

### D2 – GHOST : politiques d'autorisation en Cedar
*30 octobre 2026 – Décidé*

Langage déclaratif conçu pour l'autorisation et analysable formellement : on peut prouver des propriétés sur les règles (par exemple « aucune règle n'autorise L3 sans mandat signé »). Alternative écartée : OPA/Rego.

### D3 – GHOST : une instance dédiée par client
*30 octobre 2026 – Décidé*

Chaque client a sa propre instance : il détient ses clés, ses données ne quittent pas son instance, et le registre d'audit est ancré chez lui. Un plan de contrôle central se limite aux mises à jour signées et aux licences. Facilite les exigences de type SecNumCloud. Une appliance totalement hors ligne reste possible plus tard sur la même base. Détails : [GHOST §14](ghost/ARCHITECTURE.md#14-déploiement-en-instance-dédiée).

### D4 – GHOST : priorités d'amélioration
*30 octobre 2026 – Décidé*

1. **Conduite des tests actifs** (prévenir le SOC du client, systèmes fragiles, divulgation coordonnée) : prérequis avant tout niveau L3.
2. **Qualité des résultats** (preuves reproductibles, niveaux de confiance, re-test, intégration aux outils de tickets) et **inventaire de la cryptographie / préparation post-quantique** : phase 6.
3. **Vérification de la détection** et **graphe des identités** : phase 7.

Détails : [GHOST §12 à §15](ghost/ARCHITECTURE.md#12-conduite-des-tests-actifs).

### D5 – Aucune cryptographie inventée
*30 octobre 2026 – Décidé*

L'idée d'un chiffrement créé uniquement pour SENTINEL a été étudiée et **écartée**. Un algorithme nouveau n'a jamais été attaqué publiquement : personne ne peut affirmer qu'il est solide, et l'histoire montre que presque tous les chiffrements « maison » finissent cassés. Le cahier des charges l'interdit aussi (§4.9 : « protocoles reconnus et audités, aucun mécanisme propriétaire non éprouvé »).

Ce qui est propre à SENTINEL, c'est **l'assemblage** de briques éprouvées : échange de clés hybride X25519 + ML-KEM (post-quantique), chiffrement authentifié, double ratchet pour les conversations à deux, MLS (RFC 9420) pour les groupes, vérification des clés en personne par QR code, alertes signées, minimisation des métadonnées. Détails : [SENTINEL §3](sentinel/ARCHITECTURE.md#3-sécurité-des-messages).

### D6 – Alertes signées avec chaîne de confiance
*30 octobre 2026 – Décidé*

Sans serveur, une fausse alerte pourrait se propager dans le réseau maillé. Toute alerte officielle est donc signée par une clé émettrice limitée à un pays et une zone, elle-même signée par une clé racine conservée hors ligne. Le téléphone vérifie la signature localement, même en mode avion. Une alerte non vérifiable n'est ni affichée comme officielle, ni relayée. Détails : [SENTINEL §5](sentinel/ARCHITECTURE.md#5-alertes-signées).

### D7 – gods-eye-view : couche avancée optionnelle d'EYE
*30 octobre 2026 – Décidé*

Le projet open source [gods-eye-view](https://github.com/bilawalsidhu/gods-eye-view) (licence MIT) sera forké, amélioré et intégré comme **vue avancée** d'EYE, pour les appareils capables et connectés. Il est trop lourd et trop dépendant d'Internet pour être la carte de base. La carte de base reste **MapLibre + PMTiles**, légère et hors ligne. Les couches permettant de suivre des personnes ou d'accéder à des caméras sont retirées ou désactivées. Détails : [Intégration gods-eye-view](eye/GODS-EYE-VIEW.md).

### D8 – Prototype du réseau maillé avancé aux phases 1–2
*30 octobre 2026 – Décidé*

Le cahier des charges place le réseau maillé en phase 4. C'est pourtant le cœur de l'autonomie et le plus gros risque technique (iOS limite fortement le Bluetooth en arrière-plan). Un prototype de faisabilité est donc avancé pour mesurer tôt ce qui est réellement possible. Détails : [SENTINEL §10](sentinel/ARCHITECTURE.md#10-prototype-de-faisabilité-du-réseau-maillé).

### D9 – Développement d'abord en local et sur GitHub
*30 octobre 2026 – Décidé*

Tout est développé et validé en local (machine du porteur de projet et environnement de développement) et sur GitHub. Sont repoussés à la fin du projet : hébergement, comptes développeur Apple et Google Play, cartes LoRa, coffre matériel, experts externes.

### D10 – Simulateur logiciel du réseau maillé
*30 octobre 2026 – Décidé*

Les téléphones ne peuvent pas être émulés de façon réaliste pour le maillé (portée radio, batterie, arrière-plan), et le développement se fait sans Mac. Le cœur Rust sépare donc la logique du transport radio, et un **simulateur** fait tourner des centaines de téléphones virtuels (portée, déplacements, pannes, attaquants). Il permet de valider l'essentiel du système sans matériel. Les mesures radio réelles se feront ensuite sur de vrais téléphones.

### D11 – Coffre logiciel en développement
*30 octobre 2026 – Décidé*

En développement, les clés de signature sont protégées par un coffre logiciel (SoftHSM, interface PKCS#11). Le code sera identique avec un coffre matériel (par exemple YubiHSM ou un service de clés d'hébergeur), acquis en fin de projet.

### D12 – Aucun secret dans le dépôt
*30 octobre 2026 – Décidé*

Aucune clé API, mot de passe ou clé privée dans Git, même dans un dépôt privé. Les secrets vont dans un fichier `.env` local, exclu par `.gitignore`. Une clé poussée par erreur doit être considérée comme compromise et révoquée : la supprimer ensuite ne suffit pas, elle reste dans l'historique.

### D13 – Validation fonctionnelle et validation externe sont distinctes
*30 octobre 2026 – Décidé*

Le bon fonctionnement sera démontré par des tests automatisés, des résultats de simulation et des scénarios rejoués en local. Cette validation fonctionnelle **ne remplace pas** l'audit cryptographique externe ni la validation médicale des contenus de premiers secours, qui restent **obligatoires avant toute ouverture au public**.

### D14 – Point de départ du développement
*30 octobre 2026 – Décidé, démarrage en attente du feu vert*

Le développement commencera par :

1. le **cœur Rust de SENTINEL** (identité et clés, messages chiffrés, alertes signées, acheminement) avec ses tests ;
2. le **simulateur du réseau maillé** ;
3. en parallèle, le **noyau GHOST v0** en Go (mandats, point de décision, registre d'audit).

Ces trois chantiers ne dépendent pas du choix natif / Flutter (P2).

### D15 – Organisation du travail
*30 octobre 2026 – Décidé*

Le développement est assuré par le porteur de projet avec Claude (assistant de développement) et plusieurs sessions de développement en parallèle, une par chantier, chacune sur sa propre branche, intégrées par pull request après relecture.

### D16 – Le code écrit par Sonnet est vérifié par Opus avant fusion
*30 octobre 2026 – Décidé*

Pour aller vite et économiser, les sessions de développement en parallèle utilisent le modèle Sonnet. Chaque travail terminé passe ensuite par une revue faite avec le modèle Opus : conformité au cahier des charges et à l'architecture, éléments manquants, sécurité, qualité des tests. La revue ne se limite pas à vérifier : Opus complète ce qui manque, ajoute les fonctions utiles et améliore la robustesse, dans le périmètre du composant et conformément à l'architecture. Elle inclut une revue adverse (recherche active de faiblesses) appuyée sur la méthode `security-audit` de Cloudflare (licence MIT, dans `.claude/skills/security-audit`) et des outils d'analyse automatiques. Rien n'est fusionné dans `main` sans revue favorable et tests réussis. Un bilan d'avancement est transmis au porteur de projet à chaque étape.

### D17 – Durées d'expiration renseignées par l'administrateur de chaque entreprise
*4 novembre 2026 – Décidé*

Il n'y a pas de durée d'expiration « par défaut » figée dans le produit (résout la question ouverte 7). Les durées — validité d'une approbation, durée d'une preuve de propriété avant re-vérification — sont **renseignées manuellement par l'administrateur de chaque instance cliente**, dans des bornes de sécurité. Conséquence pour le code : ces durées, aujourd'hui en dur (approbations 24 h en L3/L4, 4 h en L5 ; preuve ≤ 720 h), doivent devenir **configurables par instance/mandat**, avec un plafond non dépassable.

### D18 – GHOST inclura un volet défense continue (blue team) qui remplace un centre de sécurité
*4 novembre 2026 – Décidé (périmètre confirmé ; construction ultérieure)*

Résout la question ouverte 10. GHOST ne sera pas seulement un centre d'évaluation autorisée : il aura un **vrai volet blue team**, qui **remplace un centre de sécurité (SOC)** chez le client. Il assure :
- la **surveillance continue** (collecte et corrélation de journaux, détection, alerte en temps réel) ;
- la **réponse en cas d'attaque** : défendre, ou au moins **limiter les dégâts** (confinement, isolement d'un système, coupure d'un accès), et l'investigation.

Modèle d'autorisation : pour chaque type d'action défensive, **GHOST propose les niveaux d'autorisation ; l'administrateur du client choisit** ce qu'il permet (par exemple : alerter seulement, ou isoler automatiquement une machine, ou couper un accès). Toute action défensive qui modifie un système reste dans le modèle de GHOST (mandat, point de décision, journalisation avant action, coupe-circuit). C'est un **changement de périmètre majeur** (métier continu et temps réel) : il est inscrit comme objectif, et sera construit après le noyau et les moteurs d'évaluation. À détailler ensuite : quelles réponses GHOST peut déclencher seul une fois le niveau choisi par l'admin, et l'articulation avec SENTINEL.

### D19 – Développer tout en logiciel d'abord ; clé matérielle d'approbation ajoutée ensuite
*4 novembre 2026 – Décidé*

On fait **tout fonctionner d'abord en logiciel**. La vérification forte des approbations de haut niveau par clé matérielle (FIDO2) sera branchée **en fin de projet**, avec le reste du matériel (cohérent avec D9 et D11). En attendant, les niveaux L4/L5 restent **bloqués en usage réel** tant que ce vérificateur n'est pas en place — c'est volontaire.

### D20 – Coupe-circuit pendant une panne du registre : on accepte l'expiration naturelle des jetons
*4 novembre 2026 – Décidé*

Le coupe-circuit s'inscrit au registre d'audit avant de prendre effet (journalisation avant action, fail closed). Si le registre est indisponible, le coupe-circuit ne peut pas être engagé : les nouvelles demandes sont refusées, mais un **jeton déjà émis reste valable jusqu'à son expiration** (15 min maximum). On **accepte ce délai** : le cas est rare (panne du registre) et borné à la durée de vie du jeton. On n'ajoute pas pour l'instant de mécanisme d'arrêt d'urgence qui couperait les actions déjà en cours sans passer par le registre. **À revoir lors de la construction du volet blue team (D18)** : une réponse « en cas d'attaque » rendra l'arrêt immédiat plus important, et justifiera alors d'étudier une coupure d'urgence journalisée après coup.

### D21 – Red team et blue team sont deux modules distincts, souscrits séparément
*4 novembre 2026 – Décidé*

GHOST est organisé en **deux modules distincts** :
- **module red team** : l'évaluation autorisée (noyau, mandats, moteurs d'analyse et de découverte, point de décision, registre, contrôleur de sortie) — ce qui est construit aujourd'hui ;
- **module blue team** : la défense continue (surveillance, détection, réponse en cas d'attaque), voir D18 — à construire.

Une entreprise cliente peut souscrire **au module red team seul, au module blue team seul, ou aux deux**. L'accès à chaque module est donc une propriété de l'abonnement/licence de l'instance, et l'architecture doit permettre d'activer l'un sans l'autre. Les deux partagent les fondations communes de l'instance (identité, clés, registre d'audit, modèle d'autorisation, journalisation), mais leurs capacités sont séparées et activables indépendamment. Conséquence : prévoir dès maintenant un **découpage net** entre le socle commun et chaque module, et un contrôle d'accès par module.

### D22 – Méthode de développement économe en tokens
*4 novembre 2026 – Décidé*

Remplace l'organisation précédente (une session cloud par chantier, plus une revue chacune), trop coûteuse. Nouvelle méthode :

1. **Regrouper** : étudier l'ensemble des tâches à faire, en traiter **une partie en local** dans la session de coordination, et **confier le reste à UNE seule session cloud** (qui travaille plusieurs heures et ne renvoie **qu'un seul retour**), au lieu d'ouvrir plusieurs sessions en parallèle.
2. **Une seule revue** : réunir le travail local et le travail cloud, puis **une seule revue Opus 5.5** vérifie l'ensemble — la qualité ne baisse pas : la revue vérifie à fond, corrige et **ajoute** ce qui manque (D16 reste valable), avec les outils (go vet, go test -race, staticcheck, gosec, govulncheck, fuzzing). Fusion seulement si revue favorable et tests verts.
3. **Par petits bouts** : avancer par tranches, s'arrêter, et reprendre **sur demande du porteur de projet** ; pas de travail en continu.
4. **Sobriété de coordination** : peu de contrôles programmés, messages d'une ligne, pas de bilans non demandés.

Objectif : faire durer le budget hebdomadaire (réinitialisation le mercredi) sans bâcler le travail.

### D23 – Posture offensive : preuve d'impact contrôlée (red team)
*7 novembre 2026 – **Décidé : option B (preuve d'impact contrôlée et réversible)***

Choix retenu : **B**. GHOST pourra prouver l'impact de façon **minimale,
réversible et sans charge destructrice**, uniquement sous mandat + cadre §12 +
approbation, avec nettoyage journalisé, minimisation des données et *fail
closed* ; interdits durs maintenus (destruction, déni de service, propagation
hors périmètre, persistance, exfiltration réelle, impact sur un tiers). Les
options A et C ci-dessous sont conservées pour mémoire.

Question : jusqu'où le module red team va-t-il ? Aujourd'hui il **confirme
l'exposition** (le chemin répond, le contenu correspond à un marqueur) sans
jamais exploiter. Un red team de niveau marché **prouve l'impact**. C'est une
décision de posture (technique, éthique, juridique), pas un simple choix
d'implémentation. Trois options :

- **A — Confirmation seule (statu quo renforcé).** Jamais d'exploitation : on
  prouve l'exposition et la sensibilité, pas l'impact. Le plus sûr ; mais ce
  n'est pas un red team au sens du marché.
- **B — Preuve d'impact contrôlée et réversible *(recommandé)*.** Exploitation
  **minimale**, réversible, **sans charge destructrice**, uniquement sous
  mandat + cadre §12 + approbation (côté client pour le plus sensible), à
  l'empreinte la plus faible qui démontre la faiblesse (p. ex. lire un
  enregistrement témoin plutôt qu'exfiltrer une base ; obtenir un jeton sans
  s'en servir de façon destructrice ; poser puis retirer un marqueur bénin).
  Interdits durs : destruction, déni de service, propagation hors périmètre,
  persistance/implant laissé en place, exfiltration de données réelles, impact
  sur un tiers. Nettoyage **journalisé** (jamais effacé), minimisation des
  données (§13), *fail closed*. C'est ce qui rapproche du marché en gardant la
  gouvernance GHOST.
- **C — Exploitation large (red team offensif classique).** Implants,
  persistance, exfiltration de preuve. **Déconseillé** : hors de la philosophie
  GHOST (fail closed, pas d'extension de périmètre, pas d'effacement).

Recommandation : **B**. Conditionne les chantiers R4 (partie active) et R6 de
`docs/ghost/FEUILLE-DE-ROUTE-RED.md`. Tant que D23 n'est pas tranché, aucun
moteur exploitant n'est implémenté ; R1 (rapport) et R2 (méthodologie)
avancent sans dépendre de ce choix.

### D24 – Objectif : exploitation autonome encadrée (viser le « solve » de type CTF)
*7 novembre 2026 – Décidé*

GHOST vise à **enchaîner lui-même** reconnaissance → exploitation → élévation →
**capture de la preuve** (le « flag » d'un environnement de type CTF), le plus en
autonome possible — tout en restant **sous le contrat D23 = B** : chaque action
reste minimale, réversible, sans destruction, sans persistance, sans
exfiltration de données réelles ; dans un CTF, **lire le flag est la preuve
minimale** et rentre donc dans B.

Conditions, non négociables :
- **Cadre maintenu**, même en autonomie : mandat signé bornant les actifs, cadre
  §12, approbations, jeton, **egress qui confine aux cibles du jeton**,
  journalisation avant action, *fail closed*. L'orchestrateur autonome ne peut
  agir que dans le périmètre du mandat — il ne « sort » jamais tout seul.
- **Par étapes mesurées**, chaque moteur offensif sous le contrat
  `PREUVE-IMPACT.md` et avec **revue Opus dédiée** (D16) avant fusion.
- **Validation obligatoire par un banc d'épreuve** (voir
  `docs/ghost/BANC-EPREUVE.md`) : des environnements de type CTF/vulnérables **à
  solution connue**, pour mesurer taux de réussite, faux positifs/négatifs,
  couverture (carte R2), avant toute prétention de niveau.

Honnêteté : l'exploitation autonome fiable est un objectif **de recherche, très
difficile**, que les meilleurs outils n'atteignent pas pleinement en autonome.
On ne promet pas un « solveur de CTF » clé en main ; on construit la capacité
par incréments et on **mesure** en continu. Tant que le banc d'épreuve ne le
montre pas, on ne revendique pas le niveau.

### D25 – Puissance sous cadre de contrôle de l'administrateur : ce qui se débloque, et les trois invariants non négociables
*13 novembre 2026 – Décidé*

Précise D23 et D24. Le cadre de contrôle (mandat signé bornant les actifs,
niveaux L1–L5, double approbation L4/L5 dont un ClientApprover, cadre §12 /
notifications, fenêtres de maintenance, jeton d'exécution, **egress confiné aux
cibles du jeton**, journal avant action, coupe-circuit) **n'est pas une bride
sur la puissance de GHOST : c'est le mécanisme qui l'autorise**. Sous ce cadre,
l'administrateur peut autoriser GHOST à aller **aussi loin qu'un attaquant
irait**. Réponse à la question « peut-on atteindre ce qui serait possible *sans
le cadre* (malin), mais *avec* un cadre de contrôle de l'admin ? » : **oui pour
la puissance, non pour les dégâts.**

**Ce que le cadre admin débloque** (puissance d'un vrai *red team*, sur décision
ou approbation de l'administrateur) :
- exploitation réelle d'une faiblesse, **élévation de privilèges**, **mouvement
  latéral**, **pivot/relais** (R7), **enchaînement autonome** jusqu'à la capture
  de la preuve (R9) ;
- **preuve d'impact** concrète (D23 = B) ;
- **furtivité / évasion de détection** en tant que technique d'évaluation, sous
  mandat « test à l'aveugle » avec un responsable client informé (§12.1).

L'autorisation est un **acte de l'administrateur** : relever `MaxLevel`, accorder
les approbations, ouvrir une fenêtre de maintenance. L'orchestrateur autonome
n'élargit jamais le périmètre de lui-même.

**Les trois invariants qu'AUCUNE autorisation (même admin) ne lève** — la
frontière entre évaluation autorisée et acte malveillant, ce qui rend GHOST
opposable et légal :
1. **Périmètre** — uniquement des actifs que le client **possède/contrôle**
   (preuve de possession). Aucun administrateur ne peut autoriser une cible
   tierce ou non possédée : il n'en a pas le droit.
2. **Pas de dégât irréversible** — jamais de destruction, de déni de service, de
   **persistance** (implant survivant à la mission), ni d'**exfiltration de
   données réelles**. La preuve reste **minimale et réversible**, avec nettoyage
   journalisé ; GHOST prouve « j'aurais pu persister / exfiltrer », il ne le fait
   pas réellement.
3. **Traçabilité intouchable** — jamais d'**effacement ou d'altération de
   traces** (les siennes comme la télémétrie/forensique du client) ; tout est
   journalisé **avant** exécution, *fail closed*. « Effacer ses traces » n'est
   pas de l'audit, c'est de la dissimulation.

Conséquences de conception : **tout moteur d'exploitation / élévation / pivot
futur est construit dans ces bornes** et refuse par construction (*fail closed*)
toute action hors périmètre, irréversible, ou qui toucherait au journal — quel
que soit le niveau ou l'approbation obtenue. Un environnement de type CTF / labo
respecte **trivialement** les trois invariants (on possède tout, rien n'est en
production) : GHOST peut y déployer toute sa puissance sans retenue — d'où
l'attente que le « solve » d'un CTF soit du menu fretin.

### D26 – SENTINEL : organisation du code
*13 novembre 2026 – Décidé (session autonome, feu vert du porteur de projet)*

Le code SENTINEL vit dans `sentinel/`, parallèle à `ghost/` et sans dépendance avec lui. Il contient un **workspace Rust** (`sentinel/Cargo.toml`, une bibliothèque par brique : crypto, stockage, alertes, messagerie, maillé, paquets, modules, plus le simulateur) et un **module Go** pour le backend (`github.com/SamGhosted/SENTINEL/sentinel/backend`). Cela applique les propositions P1 (cœur Rust) et P3 (backend Go + PostgreSQL), qui restaient « proposées » : ce sont les choix les plus simples cohérents avec l'architecture, réversibles tant que les interfaces mobiles ne sont pas écrites. Une CI dédiée (`sentinel-ci.yml`) vérifie format, lint, tests, course de données et audit des dépendances. Détails : [Développement](sentinel/DEVELOPPEMENT.md).

### D27 – SENTINEL : bibliothèques cryptographiques et stockage
*13 novembre 2026 – Décidé (session autonome)*

- **AWS-LC** (via `aws-lc-rs`, validé FIPS 140-3) pour Ed25519, ML-DSA-65, ChaCha20-Poly1305, SHA-256, HKDF et l'aléa.
- **Échange de clés hybride** : X-Wing (X25519 + ML-KEM-768, draft IETF) dans **HPKE** (RFC 9180), fourni par `hpke-rs` sur **libcrux** (implémentation vérifiée formellement). On n'écrit pas nous-mêmes le combineur hybride : il vient de la bibliothèque. OpenMLS propose la même suite X-Wing, ce qui garde une seule famille de briques post-quantiques.
- **Stockage** : SQLCipher, clé enveloppée par une interface `KeyVault` (coffre matériel du téléphone en production, coffre logiciel en développement, D11).
- Toute signature et tout chiffrement portent une **étiquette de domaine** obligatoire.
- Avertissement connu de `cargo audit` : `proc-macro-error2` non maintenu (dépendance de compilation de libcrux, sans impact à l'exécution), suivi.

Détails : [Identité et stockage](sentinel/IDENTITE-STOCKAGE.md).

### D28 – SENTINEL : format et règles des alertes signées
*13 novembre 2026 – Décidé (session autonome)*

- Alertes au format **CAP 1.2 (sous-ensemble strict)**, encodées en JSON ; certificats d'émetteur en JSON ; **la signature porte sur les octets exacts reçus** et le JSON n'est lu qu'après vérification (pas de canonicalisation à risque).
- La signature d'une alerte inclut l'empreinte du certificat de l'émetteur (pas de substitution de certificat).
- Bornes fixes : certificat ≤ 180 jours (90 par défaut), alerte ≤ 7 jours, tolérance d'horloge 5 minutes, zones = rectangles + préfixes de géocodes du pays du certificat ; une alerte dont **une seule** forme sort des zones est refusée.
- `Exercise` est vérifié et affiché comme **exercice** (utile au pilote, phase 3), jamais comme alerte ; `Draft`, `System`, `Test` ne sont jamais affichés.
- Une alerte remplacée ou annulée ne peut pas être réinjectée (rejeu refusé jusqu'à son expiration).

Détails : [Alertes signées](sentinel/ALERTES.md).

### D29 – SENTINEL : hygiène des dépendances Rust
*13 novembre 2026 – Décidé (session autonome)*

- `cargo audit` est bloquant en CI. Les avis ignorés sont listés **avec leur justification** dans `sentinel/.cargo/audit.toml` : bibliothèques présentes dans `Cargo.lock` mais jamais compilées (fonction optionnelle d'OpenMLS non activée), courbes P-256/P-384 compilées mais jamais utilisées, macro de compilation non maintenue.
- OpenMLS déclare une dépendance optionnelle (stockage SQLite) qui épingle une ancienne version vulnérable de SQLite ; Cargo vérifie les conflits de liaison même pour les dépendances optionnelles. On la remplace par une **souche vide** (`sentinel/stubs/openmls_sqlite_storage`, via `[patch.crates-io]`), qui n'est jamais activée, plutôt que de rester sur un SQLite vulnérable.
- Version minimale de Rust : 1.90.

### D30 – SENTINEL : messagerie
*13 novembre 2026 – Décidé (session autonome)*

- Conversations à deux : **Olm (vodozemac, audité)**, format v1. Établissement post-quantique par **composition** : tout message d'établissement Olm voyage dans une enveloppe HPKE X-Wing. Aucune bibliothèque PQXDH auditée n'est disponible en Rust (libsignal non publiée, AGPL) ; la composition est isolée pour être remplaçable et **signalée à l'audit externe**.
- Groupes : **OpenMLS** avec le fournisseur RustCrypto et la suite hybride `MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519`. Le fournisseur libcrux (suite X-Wing) a été écarté car sa dernière version épingle une version de `libcrux-kem` vulnérable (plantages sur entrées courtes).
- Ajouts et retraits de membres réservés à l'administrateur (P6 appliquée), liaison signée entre clé MLS et identité SENTINEL.
- « Livré » uniquement sur accusé signé par le destinataire.

Détails : [Messagerie](sentinel/MESSAGERIE.md).

### D31 – SENTINEL : protocole maillé
*13 novembre 2026 – Décidé (session autonome)*

- Logique **sans entrées-sorties** (machine d'états) derrière l'interface `Transport`, pour que le simulateur et les radios réelles soient interchangeables.
- Alertes et SOS : diffusion épidémique ; autres messages : *spray and wait* binaire (8 copies), remise directe au destinataire reconnu par des étiquettes pseudonymes tournantes (6 h) présentées **salées** dans le bonjour.
- Trames à 4 tailles fixes, file bornée avec éviction par priorité, débit par voisin et par clé d'origine, quarantaine locale, coupure du relais sous 20 % de batterie sauf alertes et SOS.
- Choix fait après l'évaluation de Briar, Meshtastic et Reticulum ([évaluation](sentinel/EVALUATION-MAILLE.md)) : on garde notre propre format de colis, mais en s'inspirant de leurs mécanismes ; la question ouverte 6 reste ouverte jusqu'aux mesures sur vrais téléphones.

Détails : [Réseau maillé](sentinel/MAILLE.md).

### D32 – SENTINEL : simulateur et réglages issus de la simulation
*13 novembre 2026 – Décidé (session autonome)*

- Le simulateur fait tourner la vraie logique maillée, de vraies alertes signées et un vrai chiffrement authentifié, avec des acteurs non autorisés (fausses alertes, modification, inondation, rejeu, trous noirs). Les indicateurs de résistance doivent rester à zéro ; ils sont vérifiés par des tests automatisés.
- *Spray and wait* : **16 copies** par défaut (au lieu de 8), d'après le balayage (≈ +12 points de livraison pour +8 % d'octets).
- Les **SOS sont auto-signés** (format `SOS1`) : un relais ne peut pas les modifier, et la clé d'origine sert à limiter le débit par expéditeur. Un SOS reste affiché « non vérifié » sauf s'il vient d'un contact vérifié.
- Un contenu de message qui échoue à l'authentification de bout en bout est « oublié » par la couche maillée, pour qu'une copie authentique arrivée plus tard soit encore acceptée (la modification par un relais ne doit pas suffire à bloquer un message).

Détails : [Simulateur](sentinel/SIMULATEUR.md).

### D33 – SENTINEL : paquets pays
*13 novembre 2026 – Décidé (session autonome)*

- Même racine que les alertes ; clés de signature de paquets **limitées à un pays**, validité ≤ 1 an.
- Manifeste JSON signé (vérifier puis lire), morceaux de 64 Kio adressés par SHA-256 : mises à jour par différences et partage pair à pair avec vérification de chaque morceau.
- Installation atomique, refus de toute version ≤ à l'installée, date toujours affichable.
- `core.json` typé, dont les règles radio LoRa utilisées pour refuser les réglages illégaux (valeurs à faire valider juridiquement).

Détails : [Paquets pays](sentinel/PAQUETS-PAYS.md).

### D34 – SENTINEL : comptes mineurs
*13 novembre 2026 – Décidé (session autonome)*

Liste familiale signée par un parent épinglé en personne, versionnée (anti-retour), seule source des correspondants autorisés d'un compte mineur ; la messagerie l'applique dans les deux sens et à l'ajout de contacts ; les groupes d'un mineur doivent être administrés par un parent. Plusieurs parents possibles ; chacun peut signer la version suivante. Détails : [Mineurs](sentinel/MINEURS.md).

### D35 – SENTINEL : backend
*13 novembre 2026 – Décidé (session autonome)*

- Go + PostgreSQL (P3 appliquée), bibliothèque standard Go pour la cryptographie (Ed25519, SHA-256), pilote `pgx`.
- **Signataire isolé** : la clé d'émetteur vit dans un processus séparé, joignable par socket Unix, qui ne signe que des alertes et les **revérifie** (juridiction, validité) avant de signer ; un service web compromis ne peut pas obtenir de signature hors zone.
- Comptes sans mot de passe (clé Ed25519 + preuve de possession) ; compte mineur seulement avec l'approbation signée d'un adulte ; requêtes signées avec horodatage et nonce.
- Relais Internet aveugle et minimal (trames maillées de taille fixe, expiration arrondie à l'heure, pas d'IP) ; synchronisation opaque avec contrôle de version.
- Version minimale de Go : 1.25.14 (dernière corrective de la branche 1.25 au moment du choix) ; **portée à 1.26.11 le 15 novembre 2026** (D51).

Détails : [Backend](sentinel/BACKEND.md).

### D36 – SENTINEL : logique des modules
*13 novembre 2026 – Décidé (session autonome)*

- PREPARE en **Automerge** (P5 appliquée), synchronisé scellé par une clé familiale.
- AI niveau 1 = recherche locale **citant ses sources**, sans génération ; les contenus médicaux sans validation médicale enregistrée sont exclus ; urgence vitale → numéros d'urgence d'abord.
- EYE simple : liste fermée de types d'événements (aucune représentation de personnes) ; confiance et fraîcheur systématiques.
- COMMUNITY dans le maillé : signalements signés, positions arrondies, toujours « non vérifié ».
- MAP : validation PMTiles v3 avant usage, style MapLibre hors ligne avec variante contraste élevé.
- La vue avancée d'EYE (fork gods-eye-view) reste à faire en phase 5, derrière des variables d'environnement, en mode simulé par défaut.

Détails : [Modules](sentinel/MODULES.md).

### D37 – SENTINEL : PWA et accessibilité
*13 novembre 2026 – Décidé (session autonome)*

PWA sans dépendance (pas de cadriciel, pas de compilation), hors connexion, politique de sécurité du contenu stricte. **Refus par défaut pour les alertes** : faute de ML-DSA dans les navigateurs, la PWA n'affiche aucune alerte comme officielle (règle « zéro fausse alerte »). Mode urgence à contraste maximal, cibles de 48 px, RTL ; test d'accessibilité automatisé en CI. Détails : [PWA](sentinel/PWA.md).

### D38 – SENTINEL : durcissement issu de la revue de sécurité
*13 novembre 2026 – Décidé (session autonome)*

État maillé par voisin plafonné (256), cache borné des certificats d'émetteur dont la signature racine a déjà été vérifiée (dates et révocation revérifiées à chaque usage), limites de débit globales côté serveur sans conserver d'adresse IP. Synthèse et risques résiduels : [Revue de sécurité](sentinel/REVUE-SECURITE.md).

### D39 – SENTINEL : surface UniFFI
*13 novembre 2026 – Décidé (session autonome)*

Une caisse `sentinel-ffi` expose une surface réduite (vérification d'alertes et de paquets, nœud maillé piloté par la radio native, numéros de sécurité, détection d'urgence) via les macros UniFFI ; la génération des liaisons Kotlin et Swift est vérifiée. Choix compatible avec les deux options d'interface (natif ou Flutter, P2). Détails : [FFI](sentinel/FFI.md).

### D40 – GHOST : mise à jour automatique des vulnérabilités, sans casser l'air-gap du moteur
*13 novembre 2026 – Décidé*

GHOST doit être **tenu au courant en continu** des nouvelles vulnérabilités
connues, sans attendre qu'un humain fournisse un fichier. En même temps, le
moteur de corrélation `vuln` **ne doit jamais toucher au réseau** (propriété de
sûreté : la corrélation est hors ligne, déterministe, bornée). On concilie les
deux en **séparant deux composants** :

- **Le moteur `vuln` reste hors ligne** : il compare les produits/versions
  trouvés à un **jeu de données local** `ghost.cvedata.v1`. Il ne télécharge
  rien, n'a ni réseau ni horloge. Inchangé.
- **Un composant de *feed* séparé et autorisé au réseau** (`ghost/internal/cvefeed`,
  `ghostd cve update`) **récupère** les bases internationales (OSV d'abord — flux
  ouvert, agrège de nombreuses sources ; NVD en extension, nécessite une clé
  d'API donc traitée comme un secret), **normalise** vers `ghost.cvedata.v1`,
  **valide** le résultat (via `vuln.ParseDataset`, champs inconnus refusés) et
  l'écrit sur disque. Ce composant ne tourne **pas** dans le processus isolé des
  moteurs et n'intervient **jamais** pendant une évaluation.

Automatisation : une **planification deux fois par semaine** (minuteur systemd
ou cron fourni dans [`docs/ghost/MISE-A-JOUR-CVE.md`](ghost/MISE-A-JOUR-CVE.md)) lance
`ghostd cve update`. Les hôtes à autoriser sont documentés. Le feed est **borné**
(taille de réponse, nombre d'entrées, délai) et **piloté par l'inventaire** (les
paquets de l'hôte audité, par écosystème).

Invariant : **aucune connexion réseau n'est ajoutée au chemin d'évaluation**. La
fraîcheur vient d'un fichier mis à jour hors bande ; une évaluation reste
reproductible et hors ligne. Une mise à jour qui échoue laisse l'ancien jeu en
place (jamais de régression silencieuse).

*(Note : numérotée D40 pour éviter la collision avec les décisions D26–D39
prises en parallèle par la session autonome SENTINEL ; initialement rédigée
comme « D26 » côté GHOST.)*

### D59 – SENTINEL : preuve de possession pour le relais Internet
*14 novembre 2026 – Décidé (session autonome)*

*(Renumérotée le 28 novembre 2026 : elle portait aussi le numéro D40, déjà pris par la décision GHOST ci-dessus. Le contenu est inchangé.)*

Une étiquette de boîte aux lettres est connue des contacts ; pour qu'aucun d'eux ne puisse vider la boîte, le destinataire **réserve** chaque étiquette avec une clé Ed25519 propre à l'étiquette, dérivée (HKDF) d'un secret jamais partagé, et **signe** chaque retrait (horodatage, nonce). Premier arrivé, 48 h ; une étiquette non réservée ne peut pas être vidée (refus par défaut). Le téléphone réserve à l'avance les étiquettes des époques à venir. Vérifié de bout en bout entre le client Rust et le serveur Go (`scripts/interop.sh`).

### D41 – SENTINEL : plusieurs appareils par personne
*14 novembre 2026 – Décidé (session autonome)*

Diffusion par appareil (une session Olm par appareil) plutôt qu'un appareil « relais » : chaque appareil a ses clés, certifiées par l'identité de la personne (certificat déjà prévu en §3.3) et annoncées dans le canal chiffré ; « Livré » sur l'accusé signé de n'importe quel appareil de la personne ; les appareils de l'ancienne clé sont retirés lors d'un changement de clé. Au plus 8 appareils par personne.

### D42 – SENTINEL : genèse déterministe du plan familial
*14 novembre 2026 – Décidé (session autonome)*

Défaut trouvé par un test intermittent : deux plans familiaux créés indépendamment (hors connexion) créaient chacun leurs sections ; à la fusion, Automerge n'en conservait qu'une et des entrées disparaissaient de la vue. Les sections sont désormais créées par un changement initial identique sur tous les appareils (acteur et horodatage fixes), que la fusion dédoublonne. Test de non-régression ajouté.

### D43 – SENTINEL : signature XML des autorités et compilation mobile
*14 novembre 2026 – Décidé (session autonome)*

- **XML-DSig des flux CAP** : aucune implémentation auditée dans la bibliothèque standard Go. Une interface `AuthorityVerifier` est prête ; tant qu'aucune bibliothèque n'a été choisie et revue (candidates à évaluer : `goxmldsig`, utilisée par des bibliothèques SAML, ou `xmlsec`), aucun vérificateur n'est configuré et `authority_signature_verified` reste à `false`. Ce drapeau est informatif : la confiance des téléphones repose uniquement sur la chaîne SENTINEL.
- **Compilation Android et iOS** : jobs CI (`cargo-ndk`, `aarch64-apple-ios`) ajoutés, **non bloquants** jusqu'à un premier passage réussi (le NDK n'était pas téléchargeable depuis la session autonome, et la CI GitHub est suspendue pour un problème de facturation du compte).

### D44 – GHOST : choix de sûreté sur quatre chantiers (autorun CLI, action web, rapport scellé, moteur SSH)
*14 novembre 2026 – Décidé (session autonome)*

Quatre chantiers de la feuille de route (`TODO-FINALISATION.md`) ont demandé
des choix sur des points que les documents ne tranchaient pas explicitement.
Chaque fois, l'option prise est la plus sûre (périmètre minimal, fail
closed, lecture seule), documentée ici comme demandé :

- **`ghostd autorun` (R9, sous-commande)** : la commande ne reçoit **aucun**
  `Approver` — `autorun.Config.Approve` reste `nil`. Une étape qui demande une
  approbation humaine arrête l'exécution net (fail closed, rapport PARTIAL) ;
  l'opérateur approuve la requête échoée hors de cette commande
  (`ghostd approval approve`) puis relance. Jamais d'auto-approbation, par
  construction du code, pas seulement par convention.
- **Action web `ghostd web -allow-assess`** : (1) off par défaut, un seul
  drapeau au démarrage l'active ; (2) le sweep déclenché depuis le web
  journalise sous son **propre répertoire** (`DATA/web-assess/`), jamais celui
  de `ghostd serve`, pour qu'aucun des deux processus n'écrive jamais dans le
  même registre ; (3) confirmation explicite (nom d'opérateur + case cochée)
  à **chaque** requête, jamais une présomption par défaut ; (4) défense CSRF
  par `Content-Type: application/json` strictement exigé, faute de mécanisme
  à jeton dans le code existant à réutiliser (la console n'envoie aucun
  en-tête CORS, donc une page d'une autre origine ne peut pas poser cet
  en-tête sur une requête « simple ») ; (5) une évaluation à la fois (verrou
  par canal) ; (6) ni fichier CVE ni choix d'isolation acceptés depuis le
  web (seulement les deux drapeaux CLI qui prennent un chemin de fichier ou
  changent l'isolation — gardés hors de portée du navigateur).
- **Rapport scellé (`ghostd report -format sealed`)** : les octets du rapport
  signé sont portés par un champ `[]byte` Go (base64 automatique
  d'`encoding/json`), jamais par un `json.RawMessage` imbriqué — celui-ci
  aurait été recompacté/réindenté à chaque ré-encodage de l'enveloppe,
  changeant silencieusement les octets signés et invalidant la signature
  sans que personne ne le remarque. `VerifySealed` ne fait jamais confiance
  à la clé publique que le document revendique lui-même : seule une liste de
  clés fournie par l'appelant (normalement le `ledger-pub.pem` déjà utilisé
  par `ghostd verify`) compte.
- **Moteur SSH (`internal/engines/sshaudit`)** : nouveau paquet dédié plutôt
  qu'une troisième technique ajoutée à `cbom` (déjà spécifique à TLS/X.509,
  avec sa propre logique de plan de migration post-quantique) — garde `cbom`
  inchangé et évite de faire porter à un seul moteur deux protocoles sans
  rapport. Modelé sur `internal/engines/discovery` (ports/adresses venant du
  jeton, jamais reparsés depuis la requête) plutôt que sur `fingerprint`
  (déclarations par port) : plus proche de ce qu'une lecture de préambule
  SSH, sans authentification, a réellement besoin de faire.

### D69 – GHOST : le coffre dérive sa clé avec Argon2id

*3 décembre 2026 – Décidé par le porteur de projet (« passe à Argon2id »)*

- Le coffre des identifiants (`internal/vault`, E2) dérive sa clé avec **Argon2id** (`golang.org/x/crypto/argon2`). Les paramètres suivent la deuxième recommandation de la RFC 9106 : 3 passes, 64 Mio de mémoire, 4 fils. Ils sont enregistrés dans le fichier, ce qui permet de les relever plus tard.
- Format `ghost.vault.v2`. Un coffre v1 (PBKDF2) s'ouvre encore. Il est aussitôt réécrit en v2 : nouveau sel, chaque entrée rechiffrée, remplacement atomique.
- L'interface du coffre (`Get`, `Put`, `List`) ne change pas. Le courtier d'identifiants de Claude-C (`credbroker.VaultResolver`) n'a rien à modifier.

### D68 – GHOST : enrôlement des agents par la console et conversion Windows unique

*2 décembre 2026 – Décidé (feuille de route 2027, chantier A9).*

- **Enrôlement** :
  - la console crée, pour un agent nommé, un **jeton à usage unique** valable 24 h, dont seule l'empreinte SHA-256 est gardée ;
  - l'agent génère sa clé sur la machine et envoie le jeton et une demande de certificat au serveur des agents de la console ;
  - il vérifie ce serveur par l'**empreinte de son certificat**, affichée par la console avec le jeton ;
  - la console signe un certificat client (90 jours) avec une **autorité réservée aux agents**. L'identité vient du jeton, jamais de la demande ;
  - jeton, enrôlement et refus sont journalisés d'abord.
- **Connecteur agent de Blue** : `GHOST_BLUE_AGENTS=*` accepte tout certificat de cette autorité, qui ne doit servir qu'aux agents. Chaque évènement reste rattaché à l'identité du certificat. Le renouvellement et la révocation par agent sont le chantier B6. D'ici là, retirer un agent veut dire changer d'autorité, ou ne lister que les identités voulues dans `GHOST_BLUE_AGENTS`.
- **Une seule conversion des évènements Windows** (`internal/winevt`), pour ceux que Winlogbeat ou NXLog relaient comme pour ceux que l'agent lit lui-même. Un même évènement donne le même enregistrement, et les mêmes règles s'appliquent. L'identifiant stable (canal, numéro d'enregistrement, machine) permet au collecteur de refuser un évènement lu deux fois.
- **Ce que l'agent journalise** : ses actions et ses détections, comme en A1. La télémétrie relayée (connexions, processus, inventaire) passe par sa file durable sans être journalisée une par une sur le poste ; ghostd la journalise à l'ingestion.

Écarté : des jetons d'API permanents pour les agents (un secret à protéger sur chaque poste, sans identité vérifiable par TLS), et une installation qui ferait confiance au premier certificat présenté par la console (premier usage non vérifié).

### D67 – GHOST : versions avec provenance, reproductibilité vérifiée et révocation

*2 décembre 2026 – Décidé (feuille de route 2027, chantier B2). Les numéros D65 et D66 sont réservés aux décisions D61 et D62 de la branche de Claude-C, renumérotées à sa fusion.*

Une version publiée porte sa **provenance** (in-toto, SLSA v1), couverte par la signature de la liste des empreintes ; `ghostd release verify` exige qu'elle décrive exactement les fichiers publiés. Le flux de publication **reconstruit** chaque binaire depuis une copie propre et refuse toute différence. Le fichier de confiance, distribué avec GHOST et jamais avec une version, porte la **révocation** des clés, des versions et des fichiers, chacune avec un motif affiché à l'installation.

Raison : le plan directeur (étape 1) et l'audit externe (constat 8) demandent des artefacts signés, reproductibles, avec provenance et une procédure de révocation d'une version compromise. Limites : provenance de niveau SLSA 1 tant que GitHub Actions n'est pas rétabli ; clé de signature logicielle (secret GitHub).

### D64 – GHOST : l'agent vérifie lui-même les signatures des approbateurs

*2 décembre 2026 – Décidé (feuille de route 2027, chantier A2).*

L'agent comptait deux noms d'approbateurs écrits dans un ordre signé par la console (constat P1 de l'audit externe). Une console compromise pouvait donc faire exécuter une quarantaine sans aucune approbation réelle.

Désormais :
- chaque approbateur signe l'ordre avec **sa propre clé Ed25519**, avec le message d'approbation existant (`approval.ApprovalSigningMessage`) ;
- l'empreinte signée couvre l'ordre entier (identifiant, nonce, agent, action, fichier et empreinte, alerte, mandat, demandeur, échéance), le rôle de l'approbateur et l'échéance de l'approbation ;
- l'agent vérifie ces signatures contre une **liste de clés d'approbation signée par la console**, de version strictement croissante, avec révocation et règle d'approbation (au moins deux approbateurs, dont un nombre réglable du client) ;
- **anti-rejeu persistant** : un ordre (identifiant et nonce) est retenu sur disque avant son exécution ;
- aucune cryptographie nouvelle : `crypto/ed25519` et le format d'approbation de ghostd.

Limite assumée : la liste est signée par la clé de la console. Une console compromise pourrait donc diffuser une nouvelle liste avec ses propres clés. Le changement est toutefois journalisé sur chaque agent (`av.approvers.install`), et la version ne peut que croître. Séparer la clé qui signe cette liste de celle de la console est à prévoir dans un chantier ultérieur.

### D63 – GHOST : les agents livrent par un connecteur avec accusé de réception

*1er décembre 2026 – Décidé (feuille de route 2027, chantier A1).*

L'agent ignorait les erreurs de son registre et de son envoi (constat P1 de l'audit externe). Une détection pouvait donc partir sans trace, ou se perdre sans que personne le sache. Syslog, son seul transport, n'a pas d'accusé de réception : des octets écrits sur une connexion TCP peuvent encore se perdre dans la file d'un récepteur.

Désormais :
- **Registre d'abord** : un évènement que le registre de l'agent refuse n'est pas envoyé. Il est compté perdu (`journal_failed`) et l'agent se déclare dégradé.
- **File d'envoi durable et bornée**, avec identifiant stable par évènement. Les compteurs (en attente, envoyés, perdus par motif) survivent au redémarrage.
- **Connecteur agent dans GHOST Blue** (`connect.KindAgent`) : HTTPS en TLS mutuel, agents déclarés, adresses autorisées.
  - Chaque requête est un lot. La réponse n'arrive qu'après le traitement du lot par le collecteur : évènements acceptés, ou refusés avec un motif journalisé.
  - Un lot refusé en bloc (mandat inactif, arrêt d'urgence) n'est pas acquitté : l'agent le garde.
  - Les doublons sont refusés par identifiant : le mécanisme existait déjà au collecteur, et l'adaptateur syslog lit aussi `id=`.
- **Battement de cœur** : il publie les compteurs et l'état ; il alimentera la santé des sources (A4).

Écarté : un accusé dans le flux syslog. Aucun format syslog normalisé n'en prévoit, et les relais du marché ne le comprendraient pas. Écarté aussi : passer par la console. Le collecteur est dans ghostd, et l'accusé doit dire que le collecteur a traité le lot, pas qu'un relais l'a reçu.

### D62 – GHOST : plages de ports, balayage complet par lots, budget de débit rendu en fin d'exécution

*1er décembre 2026 – Décidé (feuille de route 2027, chantier C11).*

- **Plages** : `ports` accepte `1-1024` ou `1-65535` (point de décision, `policy.ParsePortRange`). Le jeton porte la liste des ports ; le contrôle de sortie la cherche par dichotomie.
- **Balayage complet** (`red.sweep.*` dans ghostd, pas dans le navigateur) : la liste est découpée en lots de 512 connexions au plus, tenant dans 60 % de la durée du jeton au débit déclaré. **Chaque lot est une demande ordinaire** (point de décision, jeton, journal avant exécution, arrêt d'urgence). Il n'existe pas d'« autorisation globale » : ce que les lots partagent, c'est la déclaration de l'opérateur, journalisée au départ (`sweep.start`), et l'identifiant du balayage dans leurs paramètres. Le balayage s'arrête au premier lot qui n'est pas exécuté. Il est réservé à L2.
- **Budget de débit** : jusqu'ici, un jeton réservait sa part du budget du mandat **jusqu'à son expiration**, même après la fin de l'exécution. Un balayage de 128 lots aurait donc attendu 5 minutes tous les quelques lots. Désormais, l'orchestrateur rend la réservation (`policy.Engine.ReleaseToken`) **après** la fermeture de la sortie réseau du jeton, et **seulement si le moteur a rendu la main**. Un moteur abandonné garde la réservation jusqu'à l'expiration. La libération est journalisée d'abord (`token.released`). Si le journal échoue, rien n'est rendu (côté sûr). Elle est aussi enregistrée dans le journal des émissions, rejoué au démarrage. Le jeton reste « émis » pour toujours : une demande n'obtient jamais un second jeton.

Écarté : piloter les lots depuis le navigateur, car le balayage s'arrêterait avec l'onglet et la règle dépendrait de la console. Écarté aussi : une approbation unique pour tous les lots, qui n'a pas de sens en L2 (pas d'approbation) et serait dangereuse dès L3.

### D61 – GHOST : une demande incomplète est refusée à la soumission, jamais après l'approbation

*30 novembre 2026 – Décidé (feuille de route 2027, chantier C10).*

Au labo du 28 novembre, une demande sans `ports` pour une technique sans port par défaut, ou sans `paths` pour `active`, partait en approbation puis échouait **après** l'approbation (« no port for a tcp or udp token », « active: paths is required »). L'approbateur avait validé une demande qui ne pouvait pas s'exécuter.

Désormais, ghostd refuse ces demandes dès la soumission, quel que soit l'émetteur (console, `ghostd submit`, script) :
- **paramètres du moteur** : un moteur peut implémenter `orchestrator.RequestChecker`. Son `CheckRequest` lit la demande seule (ni réseau, ni fichier), avec **le même code** que son `Execute`. L'orchestrateur l'appelle juste après la réception journalisée et **avant** la décision. Un refus est journalisé (`request.stopped`, erreur `ErrInvalidParams`) ; aucune approbation n'est ouverte. Les moteurs `active`, `webcheck`, `detectcheck`, `investigate`, `remediate` et `cbom` l'implémentent. L'isolation (§9 d'ISOLATION.md) relaie l'appel dans le processus hôte, comme `Plan` ;
- **ports** : le point de décision calcule les ports et protocoles du futur jeton dès `Decide`. Une demande qui ne pourrait jamais obtenir de jeton (tcp sans port, port ou protocole invalide) est refusée avec le motif `ports_missing` ou `ports_invalid`. Ce contrôle vient **après** les règles Cedar, dont les motifs disent davantage sur la demande ;
- **déclaration** : chaque technique déclare ses paramètres (`orchestrator.Param` : nom, obligatoire, groupe « au moins un de », exemple). `ghostd engines` les publie avec les ports par défaut du catalogue. La console construit son formulaire à partir de cette déclaration et refuse avant l'envoi ; la règle reste dans ghostd. Un test commun (`orchestrator/paramtest`) vérifie, moteur par moteur, que la déclaration est exactement ce que `CheckRequest` impose.

Écarté : faire planifier par ghostd toute demande reçue (`Plan`). Cela aurait changé le contrat de `submit` (une demande peut devenir plusieurs) sans être nécessaire pour refuser tôt.

### D60 – GHOST : débit obligatoire ou plafonné au point de décision

*29 novembre 2026 – Décidé (feuille de route 2027, chantier C2).*

Une demande qui ne déclarait pas son débit (`rate_rps`) recevait un jeton au débit maximal du mandat et **réservait tout le budget** jusqu'à son expiration : toute autre demande sur ce mandat était refusée (« mandate rate budget exhausted »). Le cas s'est produit au labo le 28 novembre avec la levée d'un blocage Blue.

Désormais :
- une demande sans débit déclaré reçoit un jeton **plafonné** à 1 requête par seconde (`Config.UndeclaredRate`, réglable, jamais au-dessus du budget du mandat) ;
- le plafonnement est **journalisé avant la réservation** (`token.rate.undeclared`). Si le journal le refuse, aucun jeton n'est émis et rien n'est réservé (fail closed) ;
- `token.issued` indique si le débit était déclaré (`rate_declared`).

Le refus pur et simple des demandes sans débit a été écarté : il aurait cassé les demandes manuelles existantes (`ghostd submit`, console) sans gain de sécurité, puisque le plafond libère le budget de la même façon. Les moteurs planifiés et la console déclarent déjà leur débit.

---

### D45 – SENTINEL : application Android native au-dessus du cœur Rust
*15 novembre 2026 – Décidé (session autonome, sur consigne « Android Kotlin/Compose d'abord »)*

- **Interfaces natives** (P2 et question ouverte 1 : voie native retenue par la consigne) : Kotlin + Jetpack Compose sur Android, SwiftUI sur iOS, au-dessus du cœur Rust exposé par UniFFI. Toute la sécurité (vérification d'alertes, chiffrement, signatures, stockage chiffré) reste dans le cœur ; le code natif ne transporte que des octets opaques.
- **Façade `SentinelDevice`** (UniFFI) : ouvre la base SQLCipher dont la clé est enveloppée par un **coffre natif** (`NativeVault`, interface étrangère : Android Keystore AES-256-GCM non exportable, StrongBox si présent ; Secure Enclave/Keychain sur iOS), charge ou crée l'identité, et **persiste chaque changement d'état avant de rendre la main**. Plan familial (`PlanHandle`) et assistant (`Assistant`, AI niveau 1) exposés de même.
- **Deux modules Gradle** : `:core` (Kotlin/JVM : liaisons générées à la compilation, jamais commitées, et logique de l'app : fil d'alertes, pilote du maillé, conversations, mode urgence, découpage des trames BLE), testé sur la JVM contre le cœur compilé pour l'hôte, **sans SDK Android** ; `:app` (Compose, radio BLE, service au premier plan), inclus seulement si le SDK est présent.
- **Mode urgence** : proposé (jamais imposé) quand une alerte officielle, grave, non expirée **couvre la position de l'utilisateur** (nouveau `verify_for` : zone de l'alerte contre position/codes administratifs, calculé localement ; position inconnue = l'utilisateur ne peut pas être exclu).
- **Minimisation** : pas de permission INTERNET dans cette version, Bluetooth marqué `neverForLocation`, aucun nom d'appareil annoncé, identifiants de lien aléatoires par session, sauvegarde cloud et transfert d'appareil exclus.
- **Vérification sans SDK** : le SDK et le NDK Android (`dl.google.com`) étant inaccessibles depuis la session, les sources de `:app` sont vérifiées par un **contrôle de typage** (`mobile/android/tools/typecheck` : classes Android de Robolectric, API 36, et Compose Multiplatform bureau) ; la compilation réelle reste le job CI `android` (non bloquant jusqu'au premier passage), le job `android-core` est bloquant.
- **Mise à jour du 15 novembre** : SDK et NDK devenus accessibles. L'APK se construit et passe le lint, et le job `android` devient bloquant. `SentinelKit` compile et passe ses tests sous Linux (job bloquant `ios-core`). Les bibliothèques des apps sont livrées sans informations de débogage (`strip = "debuginfo"` dans le profil `release`).
- **Outillage Android** : AGP 9.5.1 (Kotlin intégré), Gradle 9.9.1, SDK 37 et AndroidX à jour. Les dernières versions d'AndroidX exigent AGP 9.1 ou plus ; la migration n'a demandé que le retrait du plugin `kotlin-android` et le passage à `tasks.register`. Build, lint, tests JVM et tests d'interface passent.
- **iOS** : même découpage (`SentinelKit` testable avec `swift test`, app SwiftUI générée par XcodeGen). Le coffre utilise une clé P-256 de la Secure Enclave avec l'ECIES standard d'Apple (`eciesEncryptionCofactorVariableIVX963SHA256AESGCM`), la finalité étant authentifiée dans le texte chiffré. Sans Mac ni chaîne Swift dans la session, seule l'analyse syntaxique a été faite ; le job CI `ios` (non bloquant jusqu'au premier passage) compile et teste.

### D46 – SENTINEL : vérification XML-DSig des flux des autorités
*15 novembre 2026 – Décidé (session autonome)*

- **Bibliothèque** : `github.com/russellhaering/goxmldsig` (v1.6.1, avec `beevik/etree`). C'est l'implémentation XML-DSig utilisée par les principales bibliothèques SAML en Go ; elle s'appuie sur `crypto/x509`, `crypto/rsa` et `crypto/ecdsa` de la bibliothèque standard. Elle a des correctifs de sécurité publiés, mais **pas d'audit formel connu** : elle est isolée dans le paquet `internal/authority`, derrière l'interface `AuthorityVerifier`, et à faire couvrir par l'audit externe. Aucun code cryptographique ni de canonicalisation n'a été écrit.
- **Politique stricte ajoutée** :
  - certificats **épinglés par flux** (égalité exacte et période de validité ; aucune chaîne de confiance générique) ;
  - SHA-2 uniquement, pour la signature comme pour l'empreinte ;
  - exactement une signature, enfant direct de la racine CAP 1.2, avec une seule référence qui couvre tout le document ;
  - DTD et entités refusées.
- **Pas d'emballage de signature** : l'interface rend le document **vérifié**, et c'est lui seul qui est converti puis signé par SENTINEL. Ce qui part vers les téléphones est donc exactement ce que l'autorité a signé.
- **Portée** : `authority_signature_verified` passe à `true` quand l'autorité signe. Le drapeau reste informatif : la confiance des téléphones repose sur la chaîne SENTINEL, vérifiée localement.
- **Configuration** : `SENTINEL_CAP_AUTHORITY_CERTS` (certificats publics, facultatif).

### D47 – SENTINEL : historique des conversations et rattrapage d'un appareil ajouté
*15 novembre 2026 – Décidé (session autonome)*

- L'historique (texte, sens, horodatage, interlocuteur) est stocké **uniquement sur l'appareil**, dans la base SQLCipher. Il est borné (10 000 messages, avec une marge de 256 pour que l'élagage reste peu coûteux sur un téléphone modeste) et dédoublonné par (heure, interlocuteur, identifiant, sens).
- Le rattrapage n'existe qu'**entre ses propres appareils liés en personne** :
  - l'appareil principal envoie, chiffrés de bout en bout, la liste de contacts puis l'historique ;
  - le serveur ne garde aucun historique ;
  - un message d'historique venant d'un autre contact est refusé.
- Un message trop gros pour tenir seul dans un envoi, une fois échappé en JSON, est exclu du rattrapage plutôt que de produire un envoi que le destinataire refuserait.

### D48 – SENTINEL : PQXDH, état et renforcement de la composition actuelle
*15 novembre 2026 – Décidé (session autonome)*

- **État** (novembre 2026) : aucune bibliothèque PQXDH auditée n'est publiée en Rust sous une licence utilisable ici.
  - `libsignal` contient une PQXDH (et le ratchet post-quantique SPQR), mais elle n'est diffusée que par Git et sous **AGPL-3.0**, alors que le dépôt est « UNLICENSED ». Son adoption est une **décision de licence à prendre par le porteur du projet**.
  - Les crates `pqxdh-*` publiées sont récentes, peu utilisées et sans audit connu : écartées.
  - `vodozemac` (audité par Least Authority) ne propose pas encore d'établissement post-quantique.
- **Décision** : on garde la composition Olm + enveloppe HPKE X-Wing, sans jamais descendre sous ce niveau. Elle est désormais **isolée** dans `sentinel-msg/src/pq_init.rs` (interface `InitialEnvelope`). L'enveloppe est en plus **liée à l'empreinte du destinataire** dans les données associées HPKE.
- **Tests de propriétés ajoutés** :
  - la clé de base n'apparaît jamais en clair ;
  - un message d'établissement glissé dans une trame normale est refusé ;
  - l'enveloppe est liée à son destinataire et toute altération est détectée ;
  - personne ne peut se faire passer pour un contact vérifié.
- **Limites assumées et documentées** (MESSAGERIE §1) : pas de confidentialité persistante post-quantique (la clé X-Wing est de long terme) et ratchet classique après l'établissement. Pistes à évaluer avec l'audit externe : `libsignal`, si la licence est acceptée, ou une rotation des clés post-quantiques transmises dans le canal chiffré.

### D49 – SENTINEL : vue globe d'EYE
*15 novembre 2026 – Décidé (session autonome)*

- **Pas de fork à ce stade** : gods-eye-view n'était pas accessible depuis la session (GitHub bloqué). *Correction du 15 novembre : le dépôt d'origine était bien identifié dans D7 (`bilawalsidhu/gods-eye-view`) ; le fork a été fait ensuite, voir D52.* Une vue globe a été écrite pour SENTINEL :
  - projection orthographique en Canvas 2D, sans bibliothèque tierce ni CDN ; la CSP reste limitée au site lui-même ;
  - fond Natural Earth du domaine public ;
  - fonctionne hors connexion une fois chargée.
- **Modes** pilotés par `SENTINEL_EYE_ADVANCED` (`off`, `simulated` par défaut, `live`). Le mode `live` n'est annoncé que si l'agrégateur tourne. Le mode simulé est toujours étiqueté comme tel.
- **Événements, jamais des personnes** :
  - liste fermée des types, appliquée côté Rust, Go **et** dans la page (défense en profondeur) ;
  - aucune couche de suivi de personnes, de véhicules, de navires (AIS) ni de caméras ; la variable `AISSTREAM_API_KEY` a été retirée de `.env.example`.
- **Confiance et fraîcheur** : mêmes formules en Rust (référence), en Go (désormais incluses dans la réponse de `/v1/eye`) et en JavaScript, vérifiées par des vecteurs de test partagés.

### D50 – SENTINEL : AI niveau 2 (génération embarquée facultative)
*15 novembre 2026 – Décidé (session autonome)*

- **Le cœur garde toutes les règles, le modèle est interchangeable.** Le modèle tourne dans la couche native, derrière l'interface UniFFI `NativeGenerator` ; aucun modèle n'est livré pour l'instant. Le cœur (`sentinel-modules::ai2`) décide quand générer et vérifie ce qui sort.
- **Règles** :
  - une urgence vitale ne passe jamais par le modèle : numéros d'urgence d'abord ;
  - pas d'extrait validé, pas de génération ; le prompt ne contient que les extraits retenus, et la question y est isolée ;
  - la sortie doit citer ses sources `[n]` à chaque phrase et ne citer que des sources existantes ;
  - aucun lien, ni aucun chiffre absent des extraits (numéros de téléphone, doses) ;
  - en cas d'échec, retour aux citations du niveau 1, qui restent de toute façon toujours affichées.
- **Téléchargement** :
  - seulement sur un appareil capable (mémoire minimale indiquée par le paquet, 4 cœurs, trois fois la taille du modèle en stockage libre) ;
  - en Wi-Fi, en charge, avec au moins 50 % de batterie ;
  - fichier vérifié par SHA-256 (lecture en flux) contre le paquet pays signé, et pas plus gros que la taille annoncée.
- **Limite** : ces contrôles réduisent les erreurs de génération mais ne les rendent pas impossibles (une reformulation fausse avec un chiffre présent dans les sources reste possible). C'est pourquoi le résumé est étiqueté « à vérifier dans les extraits cités » et s'affiche toujours avec ces extraits. Le choix du modèle et son évaluation sur des contenus validés relèvent de la validation médicale (hors de portée).

### D51 – SENTINEL : passage à Go 1.26.11 (vulnérabilités de la bibliothèque standard)
*15 novembre 2026 – Décidé (session autonome)*

- Premier passage de `govulncheck`, désormais joignable : 11 vulnérabilités de la bibliothèque standard Go 1.25.14 sont **atteintes par le code** (`net/http`, `net/textproto`, `crypto/tls`, `crypto/x509`). Leurs correctifs ne sont publiés que dans Go 1.26.x, jusqu'à 1.26.11.
- Le module backend exige donc `go 1.26.11`. Les dépendances indirectes signalées ont été mises à jour : `etree` 1.8.1, `x/sync` 0.25.0, `x/text` 0.44.0.
- Résultat : `govulncheck` ne signale plus aucune vulnérabilité ; `go vet`, `go test`, `go test -race` et le test d'interopérabilité passent.
- Le test du flux USGS réel (`SENTINEL_EYE_LIVE=1`) passe lui aussi : 49 événements, tous valides.

### D52 – SENTINEL : fork de gods-eye-view en série de correctifs
*15 novembre 2026 – Décidé (session autonome)*

- **Forme** : pas de copie du projet amont dans le dépôt (166 Mo). Le fork est un commit amont épinglé, plus des fichiers SENTINEL et 5 correctifs courts (`sentinel/eye-advanced/`). Une mise à jour amont se fait en changeant le commit épinglé et en rejouant `fork.sh build`, qui lance aussi toute la suite amont.
- **Événements, jamais des personnes**, appliqué en trois couches indépendantes :
  1. catalogue : liste blanche avec **refus par défaut**, qui vaut aussi pour les couches futures ;
  2. serveur : les routes de suivi renvoient 403 avant tout fournisseur ;
  3. interface : les points d'entrée de suivi sont masqués.
- **Imagerie** : l'imagerie Sentinel-2 (GhostMaps, 10 m) est conservée, car aucune personne n'y est identifiable. L'imagerie de rue (Mapillary, Street Level) est refusée.
- **Couche SENTINEL events** : elle utilise les mêmes règles de filtrage et les mêmes formules de confiance et de fraîcheur que le téléphone, le serveur et la PWA (`eye-core.js` copié, vecteurs partagés). Elle est simulée par défaut, sans clé.
- **Identité** : le nom, le logo et le bandeau « TOP SECRET » de l'amont sont remplacés (D7 §3.4 : ne pas réutiliser les visuels promotionnels).
- **Tests amont** : 4 attentes sont modifiées, uniquement là où SENTINEL change volontairement le comportement ; aucun test n'est désactivé. Résultat : 13 019 tests réussis, 0 échec, plus 6 tests SENTINEL et un test navigateur. Un job CI bloquant `eye-advanced` est ajouté.

### D53 – GHOST : reprise du rapport de novembre 2026 (Blue Team en priorité)
*18 novembre 2026 – Décidé par le porteur de projet, sur proposition de la session autonome ([audit](AUDIT-2026-11.md))*

- **Périmètre** : la session autonome travaille aussi sur `ghost/` et `docs/ghost/`. Les branches `ghost/*` en attente sont revues et fusionnées avant tout nouveau chantier.
- **Capteurs** : pas d'agent de poste GHOST. Les postes utilisent des agents existants (Fluent Bit, OpenTelemetry Collector), qui gardent les événements sur disque pendant une coupure. GHOST ajoute une réception syslog sur TLS mutuel : chaque capteur a son certificat, rattaché à une source déclarée.
- **Schéma d'événement** : le format GHOST v1 reste le format interne. Un exporteur OCSF est ajouté ; il signale tout champ qu'il ne sait pas convertir (aucune perte silencieuse).
- **Échelle B0–B4** : c'est un vocabulaire de présentation, traduit vers les niveaux L1–L5 et les modes de réponse existants ([index Blue Team](ghost/BLUE-TEAM-INDEX.md) §3). B2 (« préautorisé ») reste indisponible tant que les réponses préautorisées ne sont pas décidées. B4 n'ouvre que des mesures de préservation.
- **Assistant d'analyse** : un moteur déterministe, sans IA générative. Il expose une interface pour brancher plus tard un modèle exécuté sur l'instance du client. Aucune donnée client ne sort de l'instance, et l'assistant n'agit jamais directement.
- **Ouvert** : le chiffrement des pièces d'investigation au repos (clé locale, KMS du client ou HSM).

### D54 – SENTINEL : acheminement des paquets pays vers les téléphones
*19 novembre 2026 – Décidé par le porteur de projet : « les deux : téléchargement direct et partage hors ligne »*

- **Téléchargement direct** : l'app reçoit la permission Internet, utilisée par un seul morceau de code : le téléchargement des paquets (`GET /v1/packs/{pays}`, `GET /v1/chunks/{empreinte}`). Connexions HTTPS seulement, avec les autorités de certification du système (pas celles ajoutées par l'utilisateur). Rien n'identifie le téléphone : pas de cookie, pas de compte, un agent utilisateur fixe, aucune redirection suivie. L'adresse du serveur est fixée à la construction de l'app ; si elle est vide, seul le partage par fichier fonctionne.
- **Partage hors ligne** : un paquet installé s'exporte en **un seul fichier** (`.spkb` : manifeste signé et morceaux). Ce fichier passe par n'importe quel moyen : partage du téléphone, Bluetooth, clé USB, application de fichiers.
- **Confiance** : aucune source n'est de confiance, ni le serveur, ni un proche, ni un fichier. Seul un manifeste signé sous une racine embarquée est accepté. Chaque morceau est comparé au manifeste et l'installation est atomique. Une version égale ou plus ancienne que celle installée est refusée, grâce à un compteur gardé dans la base chiffrée.
- **Ce que l'app tire du paquet** : les certificats des émetteurs d'alertes, les numéros d'urgence, les documents de l'assistant et d'ACADEMY / FITNESS, et les parcours.

### D55 – SENTINEL : carte hors ligne avec MapLibre Native
*21 novembre 2026 – Décidé par le porteur de projet (« oui, ajoute MapLibre pour la carte hors ligne »)*

- **Bibliothèque** : MapLibre Native, licence BSD-2-Clause, sans compte ni télémétrie.
  - Android : `org.maplibre.gl:android-sdk` 13.7.1 ;
  - iOS : paquet Swift `maplibre-gl-native-distribution` 6.31.0. La version 7.0.0, une version majeure publiée le 28 octobre, est écartée pour l'instant.
- **Données** : le fond de carte est le fichier PMTiles du paquet pays, vérifié à l'installation (D54), lu depuis le stockage de l'app. Le style est construit par le cœur et ne nomme **que des fichiers locaux** : aucune adresse distante, donc aucune requête réseau pour afficher la carte.
- **Étiquettes** : le paquet fournit lui-même les polices (`glyphs/NotoSans-Regular/…`). Sans police dans le paquet, la carte s'affiche sans noms de lieux plutôt que de les chercher en ligne.
- **Sans carte** dans le paquet, ou sans paquet, l'app garde le dessin simple des points.
- **Coût** : l'APK grossit. La bibliothèque native de MapLibre est ajoutée pour chaque architecture.

### D56 – GHOST : R7, modèle de relais en réseau segmenté (première tranche)
*18 novembre 2026 – Décidé (porteur de projet). Numérotée D53 sur la branche `ghost/r7-conception`, renumérotée D56 à la reprise du 22 novembre 2026 (D53 à D55 étaient déjà pris sur `main`).*

Applique R7 dans les bornes de D25 (les trois invariants priment sur toute
autorisation). Conception : `docs/ghost/RELAIS-SEGMENT.md`.

Première tranche autorisée, telle que tranchée par le porteur de projet :
- **Mécanisme : option A seule** — rebond par un **accès en lecture fourni par le
  client** (compte borné, transport SSH) sur une machine-relais. GHOST s'en sert
  pour ouvrir, depuis le relais, des connexions vers les cibles joignables. Aucun
  dépôt, aucune exécution de commande arbitraire sur le relais (SSH sert au seul
  transfert de connexions). Les options B et C restent **fermées** jusqu'à une
  décision ultérieure.
- **Transit : TCP uniquement.** L'extension du *hand-off* d'isolation aux
  datagrammes (UDP) n'est pas financée dans cette tranche (voir
  `RELAIS-SEGMENT.md` §7) : un relais UDP est refusé *fail closed*.
- **Portée : laboratoire / banc d'épreuve uniquement**, jusqu'à la revue externe
  R8. Pas de relais sur un réseau client de production dans cette tranche.
- **Niveau : L4**, approbation humaine requise, chemin gardé complet (mandat →
  point de décision → §12 → approbation → jeton → egress → isolation).

Invariants rappelés et gatés par construction : le relais **et** chaque cible
sont des actifs déclarés au mandat (preuve de possession) ; l'**egress reste
confiné aux cibles du jeton à travers le relais** (une cible hors jeton est
refusée, relayée comme directe) ; le mécanisme est **éphémère** (la connexion SSH
est ouverte pour la mission puis fermée ; rien ne survit sur le relais) ; **aucun
effacement de trace** ; *fail closed* au moindre doute. La bibliothèque SSH est
auditée (`golang.org/x/crypto/ssh`), jamais de cryptographie maison.

Implémentation **par étapes mesurées**, sous **revue D16 dédiée**, avec des tests
de bout en bout (confinement d'egress à travers le relais, fermeture vérifiée,
absence de fuite, refus UDP, refus hors périmètre). Aucune fusion sans ces
preuves vertes.

### D57 – GHOST : validation active encadrée des faiblesses (exploitation L5 en préproduction)

*26 novembre 2026 – Décidé (porteur de projet), à la suite de la comparaison avec des plateformes concurrentes d'audit autonome (AntroSec/ZeroWeak).*

Lève, dans des bornes strictes, l'interdiction d'exploitation qui plafonnait GHOST à L4 (voie 2 du 26/11/2026). Objectif : prouver une faiblesse par une **validation active**, pas seulement par signature ou version.

**Deux degrés, selon le niveau :**

- **Validation sans dommage (L3) — par défaut, toujours permise dans le cadre existant.** Une preuve démonstrative qui ne modifie rien et ne lit aucune donnée réelle :
  - XSS réfléchi : un marqueur inoffensif propre à l'exécution est renvoyé tel quel dans la page ;
  - injection SQL : différence de temps de réponse mesurée (`SLEEP`/`pg_sleep` borné), sans extraire aucune donnée ;
  - SSRF : requête vers un domaine témoin que GHOST contrôle et qui ne résout pas ailleurs ;
  - IDOR/BOLA : accès à un **objet témoin** créé pour le test, jamais à l'objet d'un tiers.
  La preuve est reproductible, bornée, et le corps des réponses n'est pas conservé (§13).

- **Exploitation encadrée (L5) — uniquement sur un actif déclaré « préproduction ».** Preuves plus poussées, réservées à un environnement sans données réelles, avec **toutes** les conditions suivantes, sans exception (fail closed) :
  1. l'actif porte la marque `preproduction` dans `world.json`, et une **preuve de propriété fraîche** (D17) ;
  2. **double approbation** : prestataire **et** client (comme tout L5) ;
  3. **cadre de campagne annoncé** (§12.1) couvrant la technique et les dates ;
  4. **journalisation avant exécution** ; un échec de journalisation refuse l'action ;
  5. **aucune action destructrice, persistante ou latérale** : pas d'effacement, pas de modification de données, pas de dépôt de fichier, pas de création de compte, pas de mouvement vers une autre machine, pas de déni de service ;
  6. **aucune donnée réelle lue** : une preuve se limite à un enregistrement témoin créé pour le test ;
  7. **retour arrière** : toute trace laissée par la preuve (enregistrement témoin) est supprimée à la fin, et la suppression est journalisée ;
  8. un actif de **production** ne peut jamais atteindre L5 : le point de décision le refuse même si un mandat le permet.

**Ce qui reste interdit, à tout niveau :** les charges d'exploitation réutilisables comme armes — exécution de commandes à distance pour prendre le contrôle d'une machine, lecture de vraies données clients, élévation de privilèges effective, persistance, effacement de traces, déni de service, évasion de détection à fin malveillante. GHOST **démontre** une faiblesse ; il ne la **transforme pas** en intrusion.

**Mise en œuvre :** une marque `preproduction` sur l'actif (`model.Asset`), vérifiée par le point de décision à l'émission du jeton L5 ; les moteurs de validation produisent la preuve démonstrative puis nettoient ; la convention d'audit (modèle `CONVENTION-AUDIT-MODELE.md`) ajoute une clause « validation active en préproduction » que le client signe. Une revue juridique de cette clause reste à faire par le porteur de projet avant tout usage sur un vrai réseau client.

### D58 – GHOST : sécurité de la plateforme elle-même (E20) et part réservée à l'auditeur indépendant

*27 novembre 2026 – Décidé (porteur de projet).*

GHOST est une cible de choix : qui le compromet atteint tous ses clients. Au-delà du point de décision, du journal infalsifiable et de l'isolation des moteurs (déjà en place), la sécurité de l'instance repose sur ces éléments, automatisables et donc tenus par le code :

- **Empreinte d'intégrité (`internal/integrity`)** : le binaire, le monde de politique (`world.json`) et les fichiers déclarés sont empreintés (SHA-256) à l'installation (`ghostd integrity record`). `ghostd selfcheck` vérifie l'empreinte à chaque démarrage : un fichier modifié est traité comme une compromission possible et **empêche le démarrage** (fail closed). Absence d'empreinte = avertissement, l'enregistrement est volontaire.
- **Inventaire des composants (SBOM, CycloneDX 1.5)** : `ghostd sbom` liste le module principal et chaque dépendance avec sa version, à numéro de série déterministe (construction reproductible), pour retrouver après coup un composant vulnérable d'une version.
- **Tests de sécurité continus** : analyseurs d'entrées non fiables soumis au fuzzing (politiques, flux réseau, exports, et désormais les documents d'API E28) ; `govulncheck` et l'analyse statique dans l'intégration continue.
- **Sauvegarde vérifiée et test de restauration** : `deploy/ghost-backup.sh` archive et **vérifie le journal dans l'archive** avant toute rotation ; `deploy/ghost-restore-test.sh` **restaure** une sauvegarde dans un espace jetable, re-vérifie le journal, contrôle l'empreinte d'intégrité et compare l'arbre restauré à l'instance vivante — une sauvegarde jamais restaurée n'est pas une sauvegarde.
- **Chiffrement au repos** : le coffre (E2) est déjà chiffré ; les archives le sont par `age` (clé par client).

**Ce qui n'est pas automatisable et reste explicitement à la charge d'un auditeur indépendant, avant tout usage sur un vrai réseau client :**

1. **Revue externe du code et de la conception** : cryptographie (D13), point de décision Cedar, isolation, chaîne d'approvisionnement. L'auto-analyse de GHOST par lui-même ne remplace pas un regard extérieur.
2. **Revue de l'infrastructure de déploiement** : séparation réseau effective (console, hub des agents, collecte sur interfaces distinctes), pare-feu d'hôte, moindre privilège des comptes de service, gestion et **rotation des clés** par client.
3. **Génération des clés de signature de version** par le propriétaire (le manifeste existe ; les clés restent à créer et à conserver hors ligne).
4. **Revue juridique** de la clause « validation active en préproduction » (D57) et de la convention d'audit.
5. **Test d'intrusion de la plateforme elle-même** (console, hub des agents) par un tiers, et programme de divulgation coordonnée (`SECURITY.md`) rodé avec une procédure de correction d'urgence.

Ces points sont suivis comme des prérequis de mise en production, pas comme du code à écrire.

### D61 – GHOST : intégration de référentiels de techniques tiers comme source de R2/R4 (test applicatif L3 retenu)

*30 novembre 2026 – Décidé (porteur de projet).*

Cinq dépôts publics de *skills* orientés recherche de faiblesses ont été étudiés et retenus comme **matière** pour élargir la bibliothèque de techniques (R2, `internal/catalog`) et construire les moteurs de **test applicatif actif de niveau L3** (R4). Le détail de l'inventaire et de la transposition est dans [INTEGRATION-OUTILS-TIERS.md](ghost/INTEGRATION-OUTILS-TIERS.md).

**Ce qui est retenu (cap L3 confirmé).** On vise le test actif applicatif de niveau **L3**, dans les bornes déjà posées par **D23** (preuve d'impact contrôlée, option B) et **D57** (validation sans dommage L3 : marqueur inoffensif, mesure de temps bornée, domaine témoin, objet témoin — jamais de donnée réelle). Les 58 fiches `hunt-*` (dont 40 classes web, 9 technologies, 3 réseau) servent de **cahier de ce qu'il faut implémenter**, réécrit en Go dans le contrat de moteur (`décrire/planifier/exécuter`), chaque technique déclarant son niveau et contrôlée par le point de décision.

**Nature réelle du travail.** Une fiche `hunt-*` n'est **pas du code** : c'est un document (≈400-500 lignes de prose). Le moteur de référence tiers est en Python et n'est pas repris. Chaque classe est donc un développement Go neuf (logique + vecteurs de test neutralisés + tests unitaires/e2e + entrée de politique Cedar), pas un simple branchement.

**Aussi retenu**, en langage neutre : la boucle de reconnaissance « cartographie d'abord, action sur validation » bornée par le mandat (alimente R9) ; la vérification défensive d'exposition des secrets du client en lecture seule (L2, greffée sur `internal/codeaudit`) ; le dispositif chercheur/sceptique/arbitre et les mesures précision/rappel/faux positifs pour 1 000 lignes au banc d'épreuve (R8, `BANC-EPREUVE.md`).

**Écarté.** Les fiches hors périmètre (web3, meme-coin, fintech) ; la reconnaissance offensive et les validateurs d'identifiants sous leur forme offensive ; la consigne « ne jamais s'arrêter » des boucles autonomes (contraire au *fail closed* et à la validation humaine) ; les intégrations HackerOne/Burp.

**Licence : aucune contrainte.** Seuls les **quatre dépôts MIT** sont utilisés (idées réécrites en Go, dépôts cités dans [LICENCES-TIERCES.md](ghost/LICENCES-TIERCES.md)). `yeswehack/claude-kit` (**GPL-3**) est **écarté comme source** pour que GHOST ne porte aucune contrainte de licence, conformément à l'exclusion GPL/LGPL de [AUDIT-CODE.md](ghost/AUDIT-CODE.md) : ni son texte ni son code ne sont lus ou repris. Ce qu'on en voulait — la discipline de rédaction des constats — est soit un principe de métier non protégeable, soit déjà présent dans les skills MIT de BugHunter (`triage-validation`, `report-writing`).

Suivi du chantier : section « Chantier applicatif L3 » de [FEUILLE-DE-ROUTE-RED.md](ghost/FEUILLE-DE-ROUTE-RED.md), portée par la session de coordination.

### D62 – GHOST : ouverture des deux chantiers hors-L3 (collecteur hors-bande + référence d'identifiant), conception d'abord

*2 décembre 2026 – Décidé (porteur de projet).*

Le moteur applicatif `webactive` est clos sur ses quatre paliers (socle, IDOR/BOLA, classes web, techno/réseau avec `ntlm-info-check`) plus le durcissement (revue de sécurité, deux correctifs de robustesse sur entrée hostile, [DURCISSEMENT-WEBACTIVE.md](ghost/DURCISSEMENT-WEBACTIVE.md)). Les deux extensions qui sortaient du **L3 bénin** sont désormais ouvertes, mais **en conception d'abord, pas en code** : ouvrir un écouteur réseau exposé et manipuler des identifiants sont des actions structurantes qui se valident avant.

1. **Collecteur hors-bande par instance** — [COLLECTEUR-HORS-BANDE.md](ghost/COLLECTEUR-HORS-BANDE.md). Un **récepteur de rappel**, pas un amplificateur : il prouve le *canal* (« la cible a contacté notre témoin »), jamais le *contenu* (pas un puits d'exfiltration — contrainte D57/§13). Signal **binaire L3** (interaction oui/non) ; toute preuve plus forte relève de R6/L5. Débloque SSRF aveugle, XXE hors-bande, OAuth/SAML, WebSocket.
2. **Référence d'identifiant sûre dans le jeton** — [REFERENCE-IDENTIFIANT.md](ghost/REFERENCE-IDENTIFIANT.md). Une **poignée opaque** dans `ExecutionToken`, jamais la valeur ; le secret est injecté côté egress, le moteur ne le voit jamais. Posture **témoin contre témoin** (compte témoin A → objet témoin de B, aucune donnée réelle). Relève de **R6 / L5 préproduction** ([PREUVE-IMPACT.md](ghost/PREUVE-IMPACT.md)) ; touche `internal/model` (à signaler en PR).

Chaque document liste les sous-décisions à trancher avant tout codage. Rien n'est implémenté tant qu'ils ne sont pas revus.

## Propositions en attente de validation

| # | Sujet | Proposition | Référence |
|---|---|---|---|
| P1 | Cœur partagé SENTINEL | Rust, exposé à Kotlin et Swift (UniFFI) | [SENTINEL §12](sentinel/ARCHITECTURE.md#12-choix-techniques-proposés-à-valider) |
| P2 | Interfaces mobiles | natives (Kotlin/Compose, SwiftUI) ou Flutter au-dessus du cœur Rust | idem |
| P3 | Backend SENTINEL | Go + PostgreSQL + stockage objet | idem |
| P4 | Groupes chiffrés | OpenMLS (implémentation Rust de MLS) | idem |
| P5 | Synchronisation hors ligne des plans familiaux | CRDT (par exemple Automerge) | [SENTINEL §7.4](sentinel/ARCHITECTURE.md#74-prepare) |
| P6 | Groupes hors connexion | ajouts/retraits de membres réservés à un administrateur | [SENTINEL §3.4](sentinel/ARCHITECTURE.md#34-groupes-hors-connexion) |
| P7 | GHOST E4 : séries temporelles et portée des adresses | séries en mémoire, bornées, reconstruites depuis l'entrepôt d'événements au démarrage (pas de base de séries externe) ; « interne » = RFC 1918, RFC 6598, ULA, bouclage, lien local, sans liste de réseaux déclarés par client pour l'instant ; pas d'alerte par nouvelle adresse Internet (trop bruyant), mais par nouveau port sortant et par réputation | [BLUE-SURVEILLANCE.md](ghost/BLUE-SURVEILLANCE.md) |
| P8 | GHOST E18 : bibliothèques d'authentification | **décidé et fait (2026-11-28, accord du propriétaire)** : `coreos/go-oidc/v3` (+ `go-jose/v4`, `x/oauth2`), `crewjam/saml` (+ `etree`, `goxmldsig`) et `go-webauthn/webauthn` (+ `fxamacker/cbor`, `golang-jwt/jwt/v5`, `google/go-tpm`…) intégrés dans `vendor` ; licences Apache-2.0, BSD et MIT, listées dans LICENCES-TIERCES.md | [SSO-CLES.md](ghost/SSO-CLES.md) |
| P9 | GHOST : post-quantique et agilité cryptographique | accord de principe du propriétaire (2026-12-05) : signatures hybrides Ed25519 + ML-DSA-65 (`crypto/mldsa`, bibliothèque standard), échanges de clés hybrides ML-KEM, identifiant d'algorithme dans chaque format signé ; côté clients, score de préparation quantique et exposition « récolter maintenant, déchiffrer plus tard ». Paramètres et ordre à valider | [POST-QUANTIQUE.md](ghost/POST-QUANTIQUE.md) |

---

## Questions ouvertes

### SENTINEL

1. Interfaces natives ou Flutter (P2) ?
2. Appareils de référence « anciens et modestes » pour les tests de légèreté.
3. Pays pilote.
4. Organisation de la cérémonie de clé racine (qui détient quoi, combien de personnes nécessaires).
5. Cabinet d'audit cryptographique et calendrier.
6. Adopter un protocole maillé existant (Briar, Meshtastic, Reticulum) ou développer le nôtre, selon les résultats du prototype.

### GHOST

7. ~~Durées d'expiration par défaut des approbations et des preuves de propriété.~~ — **tranché, voir D17** (renseignées par l'administrateur de chaque entreprise).
8. Modèle de mandat (lettre d'autorisation), à faire valider par un juriste, pays par pays.
9. Cible de qualification : PASSI (ANSSI) pour l'audit en France, exigences de type SecNumCloud pour l'hébergement des instances.
10. ~~Volet défense continue (blue team) dans GHOST.~~ — **tranché, voir D18** (surveillance + réponse en cas d'attaque ; GHOST propose les niveaux, l'administrateur choisit ; GHOST remplace un centre de sécurité). Restent à détailler lors de la construction : les réponses que GHOST peut déclencher seul une fois le niveau choisi, et l'articulation avec SENTINEL.
