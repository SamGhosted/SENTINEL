# Collecteur hors-bande par instance — conception (D61, D62)

*Chantier applicatif L3+ ([FEUILLE-DE-ROUTE-RED.md](FEUILLE-DE-ROUTE-RED.md),
décisions D61/D62). **Conception seulement** : aucun code n'est écrit avant revue
de ce document par le porteur de projet. Vocabulaire neutre
([GLOSSAIRE.md](../GLOSSAIRE.md)).*

## 1. Pourquoi

Certaines faiblesses ne se prouvent pas dans la réponse HTTP directe : la cible
effectue (ou non) une **interaction réseau sortante** vers un emplacement que
l'audit contrôle. Prouver proprement, sans dommage, demande un **récepteur de
rappel** : un composant que l'instance GHOST exploite et dont l'unique rôle est
d'**enregistrer qu'une interaction a eu lieu** vers un identifiant témoin unique.

Classes débloquées (en confirmation binaire, voir §6) : SSRF aveugle, XXE
hors-bande, redirection OAuth/SAML vers témoin, exfiltration de requête aveugle,
certaines injections à effet différé.

## 2. Principe directeur : récepteur, pas amplificateur

Le collecteur **ne fait qu'écouter**. Il ne renvoie jamais de contenu
actionnable (pas de redirection, pas de charge, pas de relais), ne rend aucun
service à un tiers, et **n'est pas un puits d'exfiltration**. Il prouve le
*canal* (« le serveur cible a bien contacté notre témoin »), **jamais le
contenu** que la cible tenterait d'y faire transiter.

C'est l'invariant de sûreté central : une SSRF peut amener la cible à lire un
secret interne et à le poster vers le collecteur. Par D57/§13, GHOST ne retient
**aucune donnée réelle du client**. Le collecteur traite donc tout corps entrant
comme hostile et non retenu : il enregistre les métadonnées minimales qui
prouvent l'interaction, jamais le corps (voir §4).

## 3. Où ça s'insère (chemin gardé)

Identique au reste de GHOST, sans exception :

```
mandat (déclare le domaine témoin du collecteur + fenêtre)
  → point de décision (autorise la technique + le domaine témoin au niveau requis)
  → cadre de campagne §12 (déconfliction) [→ approbation humaine selon niveau]
  → jeton → egress (la sonde SORTANTE vers la cible passe par egress)
  → isolation (le moteur s'exécute en enfant sans réseau direct)
```

Deux flux distincts :

- **Sortant** (sonde) : le moteur place un **identifiant témoin unique** (URL,
  nom d'hôte, adresse de rappel) dans sa requête à la cible. Ce flux passe par
  `egress`, comme aujourd'hui.
- **Entrant** (rappel) : si la cible contacte l'identifiant témoin, le trafic
  arrive sur le **collecteur**, qui est une infrastructure **de GHOST**, exposée,
  déclarée au mandat. Ce flux n'est pas un egress de moteur : c'est un service
  d'instance, journalisé.

Le moteur **ne lit jamais le collecteur directement** : il interroge, via le
point de décision / la session, l'enregistrement d'interaction corrélé à son
`RequestID` (comme il n'écrit jamais le journal lui-même).

## 4. Minimisation des données (contrainte dure)

Le collecteur enregistre, par interaction, **uniquement** :

- l'empreinte du jeton de corrélation (voir §5) — pour rattacher au mandat/requête ;
- l'horodatage (horloge d'instance) ;
- le protocole (DNS, HTTP(S), éventuellement SMTP) et le type de requête ;
- l'adresse source observée et le nom/chemin témoin sollicité ;
- un **drapeau** « un corps était présent » + sa taille bornée, **jamais le corps**.

Tout corps entrant est lu dans un `io.LimitReader` étroit puis **jeté** ; au plus
une empreinte SHA-256 tronquée peut être conservée pour corréler deux rappels,
jamais le clair. Aucun en-tête ni paramètre au-delà de ce qui prouve le canal
n'est retenu, et tout est passé par la même sanitisation que `webactive`
(`clipLine` : contrôle supprimés, UTF-8 valide, borné).

## 5. Jetons de corrélation

- **Non devinables** : `crypto/rand`, encodés en libellé DNS valide.
- **Liés** au `MandateID` + `RequestID` + nonce, de sorte qu'un rappel ne peut
  être attribué qu'à la requête qui l'a émis.
- **À durée de vie du mandat** : expirés avec la fenêtre de campagne ; un rappel
  tardif est enregistré comme *hors fenêtre* et n'est pas un constat.
- Empêchent d'utiliser le collecteur comme service générique : seul un
  identifiant témoin minté pour une requête autorisée est reconnu ; tout autre
  trafic est compté et jeté.

## 6. Niveau d'autorisation

- **L3 bénin** : le signal **binaire** « interaction observée : oui/non » vers le
  témoin, sans aucun contenu retenu. C'est une preuve sans dommage et sans
  lecture de donnée réelle, dans l'esprit de D57.
- **L4/L5 (R6)** : toute preuve plus forte — ce que la cible a pu *atteindre* ou
  *lire* via le canal — relève de la preuve d'impact contrôlée
  ([PREUVE-IMPACT.md](PREUVE-IMPACT.md)), avec réversibilité, témoin et niveau
  adapté. Le collecteur L3 ne franchit jamais cette ligne.

## 7. Durcissement du collecteur (frontière : Internet → collecteur)

Le collecteur reçoit du trafic **non sollicité de n'importe qui**. Il est donc
traité comme une surface hostile de premier plan :

- lecture bornée (taille et temps), pas d'exécution, pas de désérialisation ;
- aucune réponse actionnable, aucun relais ouvert, aucune amplification ;
- limitation de débit et quotas par source ;
- *fail closed* : s'il ne peut pas journaliser une interaction **avant** d'y
  répondre (même par un simple accusé), il ne répond rien ;
- pas d'effacement de traces ; journal d'interactions infalsifiable
  (`internal/audit`).

## 8. Esquisse d'intégration (à valider, non codée)

- Nouveau composant d'instance `internal/oob` (récepteur + registre
  d'interactions corrélées), **hors** des moteurs isolés.
- `model.ActionRequest` d'une technique hors-bande porte, dans ses `Params`, le
  domaine témoin (fourni par le mandat) ; le point de décision mint le jeton de
  corrélation et l'inscrit.
- Après exécution, le moteur rend un constat **non concluant par défaut** ; le
  constat devient *confirmé* seulement si une interaction corrélée a été
  enregistrée dans la fenêtre.
- `world.json` / mandat : champ déclarant le domaine témoin du collecteur de
  l'instance ; le point de décision refuse toute technique hors-bande si ce
  domaine n'est pas déclaré (*fail closed*).

## 9. Décisions actées (porteur de projet, 2026-12-02)

1. **Une instance = un domaine** : chaque instance expose un seul domaine témoin,
   déclaré au mandat.
2. **Protocoles au départ : DNS + HTTP(S)** seulement (pas de SMTP pour l'instant).
3. **Signal binaire L3 confirmé** : « interaction oui/non » ; toute preuve plus
   forte est renvoyée à R6/L5.
4. Rétention du registre : bornée en mémoire (voir §10) ; le scellement durable
   via `internal/audit` reste à câbler.

## 10. État d'implémentation

Paquet d'instance **`internal/oob`** écrit et testé (hors des moteurs isolés) :

- `registry.go` : mint de jeton de corrélation non devinable (`crypto/rand`,
  base32, préfixe lettre, sûr DNS/URL), lié à mandat+requête, expirant avec la
  fenêtre ; enregistrement **fail-closed** (jeton inconnu/expiré/hors-capacité →
  non enregistré, le récepteur reste muet) ; caps durs (jetons vifs,
  interactions totales et par jeton) ; éviction des jetons expirés ;
  `InteractionsFor(requestID)` pour la confirmation. **Aucun corps n'est stocké**
  (seulement présence + taille bornée) — c'est structurel, le type `Interaction`
  n'a pas de champ corps.
- `name.go` : extraction du jeton sous le domaine d'instance (label adjacent au
  domaine, insensible à la casse, validé par forme).
- `http.go` : récepteur HTTP(S) — lit et **jette** un préfixe borné du corps,
  réponse 204 vide non actionnable, fermeture silencieuse si rien n'est
  journalisé ; n'écho jamais la requête.
- `dns.go` : parseur de QNAME strictement borné (entrée hostile, pointeurs de
  compression rejetés, pas de panique), réponse **NODATA** non actionnable par
  défaut, ou **un enregistrement A/AAAA** vers l'adresse propre du collecteur
  (`SetAnswer`) pour qu'un rappel HTTP puisse suivre la résolution DNS.
- `serve.go` : boucles de service minces (UDP DNS, lecture bornée) ; la logique
  est pure et testée sans socket.
- `audit.go` : `LedgerSealer` scelle chaque interaction dans un journal
  `internal/audit` **avant** de la servir (preuve infalsifiable, pas
  d'effacement) ; métadonnées sans contenu de corps.
- Tests : mint/record/confirmation, rejet inconnu/expiré, caps, extraction de
  nom, récepteur HTTP (corps jamais retenu, témoin seulement), récepteur DNS
  (enregistrement + réponse NODATA et A), parseur sur entrées malformées,
  scellement fail-closed et sans contenu, **test de bout en bout sur vraies
  sockets** (UDP DNS + HTTP loopback).

**Technique consommatrice livrée** : `interaction-check` dans `webactive` (voir
[COUVERTURE-WEBACTIVE.md](COUVERTURE-WEBACTIVE.md)) place un témoin minté dans un
paramètre déclaré (`ssrf_param`) ; le moteur **ne confirme rien** (preuve
hors-bande). Un **test de bout en bout en processus** prouve la boucle complète :
mint → le moteur place le témoin → une cible vulnérable rappelle le collecteur →
`Registry.Confirmed(token)` passe à vrai. Méthodes de corrélation ajoutées :
`InteractionsForToken`, `Confirmed`.

**Câblage par contrat livré (additif, nul par défaut)** : les deux points de
jonction sont désormais codés et testés, sans toucher aux fichiers en cours
d'édition par les autres chantiers :

- **Mint côté plan** : `webactive.Config.Minter` (interface `WitnessMinter`) ;
  quand il est fourni, `Plan` minte **un témoin distinct par requête**, lié à son
  `requestID`, sous le domaine d'instance. L'adaptateur est `oob.WitnessSource`
  (`minter.go`) ; test `TestPlanAutoMintsWitness`.
- **Corrélation post-exécution** : `orchestrator.Config.Collector` (interface
  `InteractionConfirmer`) ; après une exécution réussie, l'orchestrateur appelle
  `ConfirmFor(req)` et inscrit `oob_token` / `oob_confirmed` dans les données du
  constat `execution.finish`. Nul-sûr : un collecteur absent n'ajoute rien, ne
  change jamais si l'exécution a lieu. L'adaptateur est `oob.Confirmer`
  (`confirm.go`, lit `oob_witness`) ; tests `orchestrator_oob_test.go`.

**Assemblage livré (`internal/app`, opt-in, nul par défaut)** : `app.New`
accepte un `OOBConfig` (domaine, adresses DNS/HTTP facultatives, TTL). Quand le
domaine est posé, l'assemblage :

- crée **un seul `oob.Registry`**, scellé au grand livre (`oob.NewLedgerSealer`) ;
- injecte le minteur partagé dans **chaque moteur** qui l'accepte, via un setter
  à type-fonction (`SetWitnessFunc`) — `app` n'importe pas `webactive` ;
- branche le `Collector` de l'orchestrateur (`oob.NewConfirmer`) ;
- ouvre les écouteurs DNS/HTTP **seulement pour les adresses fournies** ; un
  écouteur qui ne peut pas s'ouvrir **fait échouer le démarrage** (fail closed :
  un collecteur demandé doit réellement écouter). Sans adresse, rien n'est ouvert
  et le registre corrèle les interactions pilotées en processus (tests).

Tests : `internal/app/oob_test.go` (registre nul par défaut ; avec domaine, mint
automatique d'un témoin distinct par requête, injecté par l'assemblage).

**Activation en service livrée (`world.json` → daemon)** : le collecteur
s'active par un bloc `oob` de `world.json` (`WorldOOB` : `domain`, `dns_addr`,
`http_addr`, `https`, `ttl_minutes`), validé au chargement (domaine requis, TTL
0–1440). Le serveur (`internal/ctl`) en remplit `app.Config.OOB`, ce qui crée le
registre partagé, injecte le minteur dans les moteurs et ouvre les écouteurs.
Le **domaine témoin est ainsi déclaré à l'instance**.

Point d'isolation réglé : le wrapper d'isolation **relaie `SetWitnessFunc`** au
moteur interne (comme `CheckRequest`). `Plan` tourne dans le parent sur ce
moteur interne, donc le minteur injecté est bien celui qui place le témoin ; le
processus enfant qui exécute ne le détient jamais. Tests : relais d'isolation,
validation `world.oob`.

**Reste (raffinement, pas une capacité)** : le mint reste lié à mandat+requête
dans le registre partagé (côté `app`) ; un **mint au point de décision** et un
champ de mandat dédié restent un raffinement ultérieur, qui n'ajoute aucune
capacité. L'exposition du domaine témoin en **DNS public délégué vers le
collecteur** est une étape de déploiement de l'opérateur, hors code.
