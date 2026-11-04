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

---

## Propositions en attente de validation

| # | Sujet | Proposition | Référence |
|---|---|---|---|
| P1 | Cœur partagé SENTINEL | Rust, exposé à Kotlin et Swift (UniFFI) | [SENTINEL §12](sentinel/ARCHITECTURE.md#12-choix-techniques-proposés-à-valider) |
| P2 | Interfaces mobiles | natives (Kotlin/Compose, SwiftUI) ou Flutter au-dessus du cœur Rust | idem |
| P3 | Backend SENTINEL | Go + PostgreSQL + stockage objet | idem |
| P4 | Groupes chiffrés | OpenMLS (implémentation Rust de MLS) | idem |
| P5 | Synchronisation hors ligne des plans familiaux | CRDT (par exemple Automerge) | [SENTINEL §7.4](sentinel/ARCHITECTURE.md#74-prepare) |
| P6 | Groupes hors connexion | ajouts/retraits de membres réservés à un administrateur | [SENTINEL §3.4](sentinel/ARCHITECTURE.md#34-groupes-hors-connexion) |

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

7. Durées d'expiration par défaut des approbations et des preuves de propriété.
8. Modèle de mandat (lettre d'autorisation), à faire valider par un juriste, pays par pays.
9. Cible de qualification : PASSI (ANSSI) pour l'audit en France, exigences de type SecNumCloud pour l'hébergement des instances.
10. **Volet défense continue (blue team) dans GHOST** — *piste à trancher, demandée par le porteur de projet.* Aujourd'hui GHOST est un centre d'**évaluation autorisée** (il agit par campagnes et appuie la défense : vérification de la détection, graphe des identités, inventaire cryptographique, remédiation approuvée). Le porteur de projet veut en plus un **vrai volet blue team complet** :
    - **surveillance continue** (collecte et corrélation de journaux, détection, alerte en temps réel) ;
    - **réponse à incident** : défendre pendant une attaque, ou au moins **limiter les dégâts** (confinement, isolement d'un système, coupure d'un accès), et investigation.

    Points à trancher avant de l'inscrire au cahier des charges :
    - c'est un **changement de périmètre majeur** (métier continu et temps réel, catégorie de produit différente de l'évaluation par campagnes) ;
    - toute **action défensive** qui modifie un système reste soumise au modèle d'autorisation de GHOST (mandat, point de décision, journalisation avant action, approbation humaine selon le niveau, coupe-circuit) — à définir précisément, surtout pour une réponse automatique « en cas d'attaque » ;
    - articulation avec le centre de sécurité (SOC) du client : GHOST remplace-t-il, complète-t-il, ou copilote-t-il ?
    - priorité et calendrier : après le noyau et les moteurs d'évaluation, ou en parallèle ?

    Décision attendue : confirmer le périmètre de ce volet, son modèle d'autorisation pour les actions de défense, et sa place dans la feuille de route.
