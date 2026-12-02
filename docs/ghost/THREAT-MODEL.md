# GHOST — modèle de menace

*Rapport de novembre 2026, §11 et §12 ; approfondit [ARCHITECTURE.md](ARCHITECTURE.md) §10. Voir aussi [ISOLATION.md](ISOLATION.md) et [AUDIT-NOYAU-V0.md](AUDIT-NOYAU-V0.md).*

*Mis à jour le 2 décembre 2026 (feuille de route 2027, chantier B1) : sections 5 à 7, par composant, avec les cas d'abus et les risques acceptés. Ce document est le « modèle de menace » demandé par le plan directeur (étape 0) et l'audit externe ; il doit être relu par une personne indépendante (B38).*

## 1. Ce qu'on protège

| Actif | Pourquoi |
|---|---|
| le **pouvoir d'agir** sur les systèmes des clients (moteurs, réponses L5) | le détourner, c'est obtenir un outil pointé sur leurs infrastructures |
| le **registre d'audit** | c'est la preuve de ce que GHOST a fait ou refusé |
| les **données des clients** (évènements, dossiers, pièces, constats) | confidentialité, secret des affaires, données personnelles |
| les **clés** : signature du registre, signataires des mandats, approbateurs, jetons d'exécution | elles fondent l'autorisation |
| la **visibilité** : capteurs, détection | un défenseur aveugle sans le savoir est pire qu'un défenseur averti |

## 2. Frontières de confiance

```
 postes et équipements du client ──(syslog TLS mutuel, API, fichiers)──▶ collecteur ──▶ détection ──▶ réponse ──▶ point de décision ──▶ orchestrateur ──▶ contrôleur de sortie ──▶ systèmes du client
        non fiables                                                       │                                   │
                                                                         registre d'audit ◀────────────── tout est journalisé avant d'agir
 opérateurs, approbateurs, signataires ──(socket locale, signatures)──▶ interface de contrôle
 flux de renseignement (KEV, EPSS, STIX, CVE) ──(fichiers fournis hors ligne)──▶ priorisation, détection
```

Tout ce qui vient d'un système surveillé est **non fiable** : journaux, noms d'hôtes, messages, heures annoncées. Il en va de même pour les flux de renseignement et pour la sortie d'un éventuel modèle de langue.

## 3. Menaces et mesures

| Menace | Mesure | Où |
|---|---|---|
| opérateur malveillant qui vise une cible hors mandat | point de décision Cedar, mandat signé par le client, contrôleur de sortie, actifs hors périmètre jamais ajoutés | `policy`, `mandate`, `egress` |
| réponse automatique inadaptée (coupure d'un service critique) | toute réponse = L5, deux approbations dont une client, durée bornée, plan de retour arrière ; hôtes `critical` jamais en automatique, hôtes `fragile` jamais isolés ; sujets protégés | `respond` ([BLUE-REPONSE.md](BLUE-REPONSE.md)) |
| évènements forgés pour provoquer une réponse contre un tiers | une réponse ne vise que des actifs du client ; une adresse extérieure n'est qu'un paramètre d'un blocage chez le client | `respond` |
| capteur usurpé (UDP falsifié) | syslog sur TLS mutuel, identité déclarée par capteur, attribut `sensor` | `connect` ([BLUE-CAPTEURS.md](BLUE-CAPTEURS.md)) |
| aveuglement : capteur coupé, journalisation désactivée, inondation | alerte de perte de visibilité, règle d'effacement de traces, alerte de saturation, débits bornés et pertes comptées | `detect`, `monitor` |
| contournement par l'heure annoncée | fenêtres sur l'heure de réception GHOST | `monitor`, `detect` |
| falsification du registre | chaîne de hachage, points de contrôle signés, ancrage chez le client, `ghost-verify` | `audit` |
| registre indisponible pendant un incident | arrêts appliqués quand même et inscrits au journal local d'urgence signé, rapprochés ensuite ; aucune autre action sans registre | `emergency` |
| altération d'une pièce d'investigation | empreinte SHA-256 vérifiée à chaque lecture, chaîne de conservation journalisée | `cases` |
| moteur compromis ou bogué | processus enfant isolé sans réseau, jeton à usage unique, durée courte | `isolation`, `orchestrator` |
| usurpation d'approbateur | signatures liées à la demande exacte ; L4/L5 refusées sans vérificateur fort (D19) | `approval` |
| injection d'instructions dans les journaux pour tromper l'assistant | données non fiables citées, jamais suivies ; motifs signalés ; l'assistant n'agit sur rien ; un modèle n'écrit que si chaque phrase cite des faits | `analyst` ([BLUE-ASSISTANT.md](BLUE-ASSISTANT.md)) |
| renseignement empoisonné ou périmé | champs validés et bornés, texte libre ignoré, fraîcheur affichée, aucune action déclenchée par un indicateur isolé | `vulnprio`, `intel` |
| fuite de données client | journal sans contenu (comptes, empreintes), lecture par organisation, consultations journalisées, aucun envoi hors de l'instance | `ctl`, `store`, `cases` |
| compromission de la chaîne de mise à jour | dépendances épinglées (`go.sum`), `govulncheck`, binaire statique | CI |

## 4. Menaces résiduelles (hors de portée du code)

Voir la section 7, qui les reprend et les complète.

## 5. Par composant

Pour chaque composant : ce qu'un attaquant y gagnerait, les mesures en place (avec la preuve), et ce qui reste. « Preuve » renvoie à un test, au banc de pannes ([PANNES.md](PANNES.md)) ou à un essai réel décrit dans un rapport de `docs/ghost/rapports/`.

### 5.1 Console web (`ghost-console`)

**Enjeu :** c'est la porte d'entrée des personnes. Un accès volé permet de demander des évaluations, d'approuver au niveau L3, de lire les données des clients et de piloter les réponses Blue.

| Menace | Mesures | Preuve |
|---|---|---|
| vol de mot de passe, hameçonnage | bcrypt et TOTP ; clés physiques WebAuthn (l'origine est vérifiée : un site d'hameçonnage échoue) ; option `-require-admin-key` ; un administrateur passant par l'annuaire doit présenter un facteur résistant à l'hameçonnage, attesté par le fournisseur | `TestPhysicalKeyLogin`, `TestDirectoryLogin`, essai Keycloak du 28/11 |
| attaque de la connexion par l'annuaire (OIDC, SAML) | PKCE S256, `state` et `nonce` à usage unique, signature, audience et émetteur vérifiés par des bibliothèques auditées ; assertion SAML non sollicitée refusée ; sans groupe reconnu, aucun accès | `TestOIDCLogin`, `TestSAMLLogin`, essai Keycloak |
| vol de session, CSRF, XSS | cookie `HttpOnly`, `Secure`, `SameSite=Strict`, 8 h ; jeton CSRF propre à la session, exigé sur chaque mutation ; CSP stricte, aucun script tiers ; aucun style en ligne | tests `internal/console` |
| attaques web sur la console elle-même | Apicu (8 couches, WAF) devant la console ; jeton de façade : le port privé refuse ce qui n'est pas passé par Apicu ; bannissement après répétition | `TestFrontToken`, `TestFrontLetsSettingsNameIPs` |
| session ouverte sans trace | la connexion est journalisée **avant** l'ouverture de la session ; journal impossible à écrire : refus 503 | banc de pannes, P5a et P5b |
| administration de l'instance depuis n'importe où | console d'instance sur un port à part, avec une liste d'adresses autorisées et des comptes distincts | `console.env` |
| compte de secours abusé | chaque usage est journalisé à part et signalé immédiatement | `break-glass` |

**Console compromise** (son hôte, ou son processus). La console **ne décide rien** : elle relaie à ghostd sous l'identité de la personne connectée. ghostd n'accepte d'elle que les sujets listés dans `console_delegates`. Une console compromise peut donc agir **au nom de ces sujets**, dans les limites du point de décision :
- elle peut demander des évaluations L1 et L2 et approuver des L3 ;
- elle ne peut **pas** produire une approbation L4 ou L5, qui doit être signée hors ligne avec la clé de l'approbateur ;
- elle ne peut pas élargir un mandat, dont le signataire est le client.

**Risque accepté** : approbation L3 par une console compromise. Le relever passerait par une approbation signée dès L3 (C4).

### 5.2 Serveur de contrôle (`ghostd`, socket locale)

**Enjeu :** quiconque parle au socket peut tout demander au point de décision.

| Menace | Mesures | Preuve |
|---|---|---|
| un compte local se fait passer pour un opérateur, un approbateur ou un administrateur | `local_users` : l'identité est liée au compte Linux de l'appelant (`SO_PEERCRED`), et seuls les sujets listés pour ce compte sont acceptés ; groupe du socket restreint | `peercred_linux.go`, tests `ctl` |
| identités simplement déclarées | sans `local_users`, ghostd l'annonce au démarrage (« identities given with -as are declared, not authenticated ») : c'est un mode de laboratoire | avertissement au démarrage |
| modification de `world.json` (actifs, approbateurs, clés d'approbation) | fichier `0600` du compte `ghost` ; empreinte d'intégrité (`ghostd integrity record`), vérifiée par `selfcheck` à chaque démarrage | `selfcheck`, `integrity_test.go` |

**Risque accepté et principal** : **root sur la machine GHOST contrôle tout.** Il peut réécrire `world.json` (ajouter un actif, remplacer une clé d'approbation), recalculer l'empreinte et redémarrer. Le registre garde la trace de ce qui est fait ensuite, mais pas l'intention. Mesures hors code : machine dédiée, accès root nominatif et journalisé à part, ancrage du registre chez le client. Une séparation plus forte (configuration signée par le client, clés d'approbation hors de la machine) est à étudier avec B36.

### 5.3 Point de décision, mandats, approbations, jetons

| Menace | Mesures | Preuve |
|---|---|---|
| cible hors mandat | point de décision Cedar ; mandat signé par le client ; actifs et preuves de possession dans `world.json` ; contrôleur de sortie qui n'ouvre que les adresses et ports du jeton | tests `policy`, `egress` |
| niveau trop élevé, technique non annoncée | niveau maximal du mandat ; L3 et plus : campagne annoncée avec ses techniques et ses dates ; L5 seulement sur un actif marqué préproduction (D57), avec un plan de retour arrière | tests `policy` ; essai Red du 28/11 (L5 sur la production refusé) |
| demande incomplète approuvée puis inexécutable | refus dès la soumission (D61) | rapport C10, essai réel du 02/12 |
| approbation usurpée ou rejouée | L4 et L5 : deux approbations signées Ed25519 sur la demande exacte, dont une du client ; aucune auto-approbation | tests `approval` ; essai Red |
| jeton réutilisé, trop large ou trop rapide | jeton à usage unique, de courte durée (5 min par défaut), lié aux adresses et ports ; débit déclaré ou plafonné (D60), budget rendu en fin d'exécution (D62) | tests `policy` |
| arrêt d'urgence contourné | arrêt par mandat (signataire client) ou instance (administrateur), qui survit au redémarrage et s'applique même si le registre est indisponible (journal d'urgence) | tests `emergency` |

### 5.4 Moteurs et isolation

| Menace | Mesures | Preuve |
|---|---|---|
| moteur bogué ou compromis | processus enfant sans réseau propre, la sortie passe par le contrôleur de sortie et le jeton ; binaire statique | [ISOLATION.md](ISOLATION.md) |
| mode « isolation dégradée » | annoncé au démarrage, réservé au développement | avertissement au démarrage |

**Risque accepté** : en mode dégradé (laboratoire), les moteurs ne sont pas isolés du réseau.

### 5.5 Registre d'audit

| Menace | Mesures | Preuve |
|---|---|---|
| falsification, suppression, réordonnancement | chaîne de hachage, points de contrôle signés, ancrage externe possible, `ghost-verify` | tests `internal/audit` (par exemple `TestValidLedgerVerifiesAndReopens`) ; banc de pannes P3 : altération détectée, ghostd refuse de démarrer |
| écriture partielle (disque, arrêt brutal) | écriture durable ; après une erreur grave, le registre se désactive jusqu'au redémarrage, qui revérifie tout | banc de pannes P1, P2, P5 |
| clé de signature du registre volée | clé sur disque, `0600` | — |

**Risque accepté** : clé du registre logicielle (D11, module matériel prévu).

### 5.6 Agent de poste (`ghost-agent`)

| Menace | Mesures | Preuve |
|---|---|---|
| détection perdue sans trace | journal local avant tout envoi ; file d'envoi durable avec accusé de réception du collecteur ; pertes comptées (D63) | rapport A1 (disque plein essayé) |
| ordre de réponse forgé ou rejoué | l'agent vérifie lui-même les signatures des deux approbateurs sur l'ordre exact (cible, empreinte, action, expiration) et n'exécute jamais deux fois le même ordre (D64) | rapport A2 |
| liste des clés d'approbateurs remplacée | liste signée par la clé de la console ; tout changement est journalisé sur l'agent | rapport A2 |
| agent arrêté par un administrateur local | — | — |

**Risques acceptés :**
- une console compromise peut diffuser une nouvelle liste de clés : une clé de signature distincte, hors de la console, est prévue (D64) ;
- un administrateur local peut arrêter l'agent, faute de protection anti-arrêt : son silence est détecté par la santé des sources (A4) ;
- les certificats de l'agent s'installent à la main, en attendant l'enrôlement (A9, B6).

### 5.7 Apicu (agents de protection web et hub)

| Menace | Mesures | Preuve |
|---|---|---|
| faux agent qui récupère une politique | jeton par agent, affiché une seule fois ; hub en TLS, autorité épinglée dans la commande d'installation | essai réel du 28/11 |
| politique forgée envoyée à un agent | politique signée par la clé Apicu de la console, vérifiée par l'agent | tests `apicu` |
| agent qui ne reçoit plus de politique | politique intégrée de protection en vigueur ; échec de synchronisation journalisé | essai réel du 28/11 |

**Risque accepté** : l'agent applique les règles du pare-feu de l'hôte (droit `CAP_NET_ADMIN`). Une politique signée mais mal conçue peut couper l'accès au site ; c'est pourquoi le retour arrière par l'agent existe.

### 5.8 Pont d'application (`ghost-enforce`)

| Menace | Mesures | Preuve |
|---|---|---|
| blocage forgé | TLS obligatoire, jeton comparé en temps constant ; seules les adresses publiques peuvent être bloquées ; adresses protégées jamais bloquées ; durée bornée ; vérification par relecture (nftables) | tests `enforce` ; essais réels Nginx (28/11) et nftables (29/11) |
| état perdu, blocage éternel | état persistant ; échéance tenue par le pont même si GHOST est arrêté ; si l'état ne peut pas être écrit, le blocage est levé (fail closed) | tests `enforce` |

**Risque accepté** : un jeton du pont volé permet de bloquer des adresses publiques non protégées (déni de service) jusqu'à leur échéance. La liste des adresses protégées doit couvrir les partenaires critiques.

### 5.9 Collecte et détection Blue

Couvert en section 3 : capteurs sur TLS mutuel, débits bornés, évènements non fiables, réponses limitées aux actifs du client. À ajouter quand B9 et B10 existeront : les connecteurs vers les API des fournisseurs (Microsoft, cloud) et la protection de leurs jetons.

### 5.10 Notifications

Relais de messagerie avec STARTTLS obligatoire (rien n'est envoyé en clair) et autorité de confiance du système ; l'astreinte refuse une personne injoignable. Un message ne contient pas de secret. Preuve : essai réel du 28/11 (relais STARTTLS).

### 5.11 Versions et mises à jour

| Menace | Mesures | Preuve |
|---|---|---|
| version piégée | signature Ed25519 avec une clé de confiance distribuée avec GHOST ; provenance (commit, flux, Go) couverte par la signature ; reconstruction identique exigée ; révocation des clés, versions et fichiers (D67) | rapport B2, flux rejoué localement |
| base de connaissances piégée | bases signées, vérifiées avant installation, retour arrière | tests `updater` |

**Risques acceptés :**
- la clé de signature des versions est un secret GitHub (une clé matérielle dépend du propriétaire) ;
- la provenance est de niveau SLSA 1.

### 5.12 Assistant et copilote

Couvert en section 3 : les données sont citées, jamais suivies ; l'assistant n'agit sur rien. Le copilote B21 devra garder cette règle.

### 5.13 Red applicatif (branche de Claude-C, pas encore fusionnée)

Composants : le moteur `webactive` (L3), le **collecteur hors bande** `internal/oob` (un service joignable depuis Internet, qui reçoit les rappels des tests et répond à des requêtes DNS) et le **gestionnaire d'identifiants de test** `internal/credbroker`. Menaces à traiter **avant leur fusion** :
- le collecteur détourné en résolveur ou en réflecteur ;
- les données d'un client reçues par les rappels et conservées ;
- une corrélation usurpée, attribuant un rappel au mauvais test ;
- les identifiants de test d'un client, à protéger comme les autres secrets du coffre.

Cette section est à compléter à la relecture de la branche (C5).

## 6. Cas d'abus

| Qui | Ce qu'il tente | Ce qui l'arrête | Ce qui reste |
|---|---|---|---|
| opérateur malveillant | évaluer une cible hors contrat, ou plus fort que prévu | mandat signé par le client, point de décision, contrôleur de sortie ; L3 et plus approuvés par un autre ; L4 et L5 signés par le client | tout est journalisé ; les demandes L1 et L2 dans le mandat ne demandent pas d'approbation |
| approbateur complice d'un opérateur | approuver une L3 abusive | la L3 reste dans le mandat et la campagne annoncée ; trace | — |
| attaquant avec un mot de passe de la console | agir comme la victime | TOTP ; clé physique exigée pour les administrateurs (option) ; alerte de connexion inhabituelle | sans clé physique, un vol du mot de passe et du TOTP suffit |
| attaquant sur le réseau du client | forger des journaux pour déclencher un blocage contre un tiers | une réponse ne vise que les actifs du client ; blocage L5 approuvé, ou automatique et borné | en mode automatique, une adresse publique non protégée peut être bloquée à tort, temporairement |
| administrateur local d'un poste | couper l'agent | silence détecté (A4) | pas de protection anti-arrêt |
| fournisseur d'identité compromis | se donner un groupe GHOST | administrateurs : facteur fort attesté (mais par le même fournisseur) ; compte de secours local | confiance dans le fournisseur |
| chaîne de construction compromise | publier une version piégée | signature, provenance, reconstruction identique, révocation | une machine de construction et une clé toutes deux compromises |
| root sur la machine GHOST | tout | trace dans le registre, ancrage externe | voir 5.2 : risque principal, à réduire hors du code |

## 7. Risques acceptés et travaux qui les réduisent

| Risque | Réduit par |
|---|---|
| root sur la machine GHOST contrôle la configuration | exploitation (machine dédiée, accès root journalisé à part) ; configuration signée par le client, à étudier (B36) |
| clé du registre logicielle | module matériel (D11) |
| clé de signature des versions dans GitHub | clé matérielle ou KMS (propriétaire) ; attestations GitHub (après S1) |
| approbation L3 possible depuis une console compromise | approbation signée dès L3, par clé physique (C4) |
| liste des clés des agents signée par la console | clé distincte, hors de la console (D64) |
| agent arrêtable par un administrateur local | santé des sources (A4) ; protection anti-arrêt seulement si un EDR complet est visé (plan, étape 3) |
| certificats d'agents installés à la main | enrôlement par jeton (A9), identité courte et révocable (B6) |
| pièces d'investigation non chiffrées au repos | décision ouverte (D53) |
| points d'application des clients hors du contrôle de GHOST | vérification après action (B23) |
| composants Red applicatifs pas encore relus | relecture avant fusion (5.13, C5) |
| aucun audit indépendant | audit cryptographique et test d'intrusion externes (B38) |
