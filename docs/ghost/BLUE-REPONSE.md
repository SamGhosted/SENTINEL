# GHOST — module blue : réponse en cas d'incident (palier C3)

*Troisième palier du module blue ([D18](../DECISIONS.md#d18--ghost-inclura-un-volet-défense-continue-blue-team-qui-remplace-un-centre-de-sécurité)). Quand une alerte est levée ([BLUE-DETECTION.md](BLUE-DETECTION.md)), GHOST peut préparer ou soumettre une **réponse** pour défendre un système du client, ou au moins limiter les dégâts. Toute réponse qui modifie un système passe par le modèle d'autorisation de GHOST, sans exception.*

Code : `ghost/internal/blue/respond` (catalogue, réglages, planification, moteur, arrêt d'urgence), `ghost/internal/modules/blue` (moteur `blue-response`, chaîne alertes → réponses), `ghost/internal/ctl/blue_respond.go` (opérations), `ghost/cmd/ghostd/blue.go` (commandes).

## 1. Principe : GHOST propose, l'administrateur choisit

Pour chaque type de réponse, GHOST **propose** un niveau d'autorisation et les modes possibles. L'administrateur du client **choisit**, règle par règle, ce que GHOST fait (`world.json`, section `blue.response`).

| Réponse | Ce qu'elle fait | Niveau | Modes proposés | Appliquée sur |
|---|---|---|---|---|
| `address-block` | bloque une adresse au point de filtrage du client, pour une durée bornée | L5 | off, propose, auto | le point de filtrage déclaré |
| `session-revoke` | ferme les sessions ouvertes d'un compte (le compte reste utilisable) | L5 | off, propose, auto | le service d'identité déclaré |
| `account-disable` | désactive un compte pour une durée bornée | L5 | off, propose (**jamais** auto) | le service d'identité déclaré |
| `host-isolate` | isole une machine surveillée du réseau (canal d'administration conservé) | L5 | off, propose, auto | la machine elle-même |

- **Alerter** n'est pas une réponse au sens de ce palier : c'est l'émission des alertes (C2), toujours active, qui ne modifie rien.
- Toutes les réponses qui modifient un système sont **L5** : l'architecture (§4.1) range révocation et blocage en « remédiation approuvée ».
- Modes :
  - `off` : jamais ;
  - `propose` : GHOST prépare la demande et un opérateur la soumet ;
  - `auto` : GHOST soumet la demande lui-même dès que l'alerte est journalisée.

## 2. Un seul chemin : celui du cœur

```
alerte journalisée ─▶ répondeur ─▶ registre « blue.response.planned » ─▶ (auto, ou opérateur) registre « blue.response.submitted »
                                                                                  │
          contrôle d'accès du module blue ◀────────────────────────────────────────┘
                     │
                     ▼
   orchestrateur : réception journalisée ─▶ point de décision (mandat, périmètre, preuve de propriété,
                   opérateur, coupe-circuit, niveau, plan de retour arrière, 2 approbations dont 1 client)
                     │ autorisé
                     ▼
   début journalisé ─▶ jeton ─▶ moteur blue-response (revérifie tout, arrêt d'urgence) ─▶ exécuteur
                                         │ interrompu si le coupe-circuit s'engage
                                         ▼
                              résultat journalisé (résumé + empreinte des preuves)
```

- La réponse est une demande d'action ordinaire : moteur `blue-response`, technique = type de réponse, niveau L5, demandeur = l'identité du répondeur déclarée par l'administrateur. Elle passe par **le même chemin** que les moteurs d'évaluation : rien n'est contourné, aucune règle du point de décision n'est modifiée.
- **Pas d'extension de périmètre** : la cible est toujours un **actif du client** couvert par le mandat (le point de filtrage ou la machine). Une adresse extérieure ou un compte n'est qu'un **paramètre** de l'action, appliquée sur le système du client : GHOST n'agit jamais sur un système extérieur. Une cible hors mandat est refusée par le point de décision (test dédié).
- **Systèmes fragiles** : aucune réponse n'est déclarée sûre pour un actif fragile ; le point de décision la refuse.
- **Bornée et réversible** : durée de 1 min à 24 h (60 min par défaut), plan de retour arrière dans la demande (exigé en L5), levée automatique à l'échéance.
- **Le moteur revérifie** la demande avant d'agir, indépendamment du répondeur : type connu, niveau L5, une seule cible, sujet valide (adresse ni boucle locale, ni non spécifiée, ni multidiffusion, ni lien local, ni diffusion générale ; compte sans caractère de contrôle ni espace en bordure ; machine = cible pour un isolement), durée bornée, jeton de **cette** demande. Il refuse aussi si l'arrêt d'urgence est engagé.
- **Le moteur applique les choix de l'administrateur**, y compris pour une demande soumise à la main par l'opération générique `submit` : la réponse doit être activée dans le playbook pour la règle de la demande (mode autre que `off`), sa durée ne doit pas dépasser celle choisie, sa cible doit être le point de filtrage déclaré, son sujet ne doit pas être protégé, et elle doit appartenir à la campagne `blue-response`. Sans playbook, le moteur refuse tout. Une réponse plus intrusive que ce que l'administrateur a permis est donc refusée, même approuvée.
- **Sujets protégés** : l'administrateur déclare ce qu'aucune réponse ne doit jamais viser (`protected` : adresses ou préfixes, comptes sans distinction de casse, machines). Les alertes viennent de données observées, qu'un tiers peut fabriquer (par exemple de faux échecs de connexion « depuis » l'adresse d'administration) ; une réponse sur un sujet protégé n'est ni planifiée (compteur `protected`) ni appliquée. Les points de filtrage déclarés sont toujours protégés contre l'isolement.
- **Soumission à la main** (`ghostd blue respond`) : réservée aux opérateurs du mandat de la réponse et aux administrateurs de l'instance. Tout autre demandeur est refusé, et le refus est journalisé (`blue.response.refused`) ; sans cela, le mode `propose` laisserait n'importe quelle identité déclarée décider à la place d'un responsable.
- **Registre** : le plan, la soumission (avec qui l'a demandée), la décision, le début et le résultat sont journalisés. L'adresse ou le compte visé n'y figure pas : le point de décision ne journalise que l'empreinte de la demande et ses cibles, le résumé du résultat ne nomme que l'action, et les détails restent dans les preuves, dont seule l'empreinte est journalisée.

### Ce que « auto » veut dire aujourd'hui

Au niveau L5, le point de décision exige **deux approbations distinctes, dont une côté client**, liées à la demande exacte. En développement, les approbations L4/L5 sont même refusées tant qu'il n'existe pas de vérificateur fort (clé matérielle, [D19](../DECISIONS.md#d19--développer-tout-en-logiciel-dabord--clé-matérielle-dapprobation-ajoutée-ensuite)). En mode `auto`, la **soumission** est donc automatique (sans attendre un opérateur), mais l'exécution attend toujours les approbations. Une fois celles-ci données, `ghostd blue respond -id ID` resoumet la même demande. Un test d'intégration le montre : réponse soumise automatiquement, approbations de développement refusées, rien d'appliqué.

Permettre à GHOST d'**isoler seul** une machine (sans approbation par action) demande une décision : voir §5, proposition 1.

## 3. Mise en place

Ce que l'administrateur déclare (`world.json`) :

```json
"modules": ["red", "blue"],
"operators": [{"mandate": "m-1", "subject": "ghost-responder"}],
"notifications": [{"mandate": "m-1", "campaign": "blue-response",
                   "techniques": ["address-block", "session-revoke"],
                   "not_before": "2026-11-01T00:00:00Z", "not_after": "2027-11-01T00:00:00Z"}],
"instance_admins": ["admin-instance"],
"blue": {
  "sources": [ ... ],
  "response": {
    "responder": "ghost-responder",
    "executor": "simulated",
    "enforcement": {"address-block": "fw.acme.example", "session-revoke": "idp.acme.example"},
    "playbook": [
      {"rule": "auth.failures.source", "action": "address-block", "mode": "auto", "duration_minutes": 60},
      {"rule": "auth.success-after-failures", "action": "session-revoke", "mode": "propose"}
    ],
    "protected": {"addresses": ["198.51.100.0/24"], "accounts": ["admin"], "hosts": ["jump.acme.example"]}
  }
}
```

- Le **mandat** doit être de niveau L5 et couvrir les actifs visés (points de filtrage, machines), avec leurs preuves de propriété.
- Le **répondeur** est un opérateur du mandat, et les **approbateurs** (dont un côté client) sont déclarés comme pour toute demande L5.
- La **campagne** `blue-response` est enregistrée comme notifiée : l'équipe du client sait que GHOST peut lancer des réponses défensives (déconfliction, §12.1).
- **Exécuteur** :
  - sans exécuteur (par défaut), toute exécution est refusée ;
  - `simulated` enregistre les ordres sans rien changer (laboratoire) ;
  - `api` (palier D5) applique les réponses par l'API d'application du client, à travers le contrôleur de sortie : voir [BLUE-REPONSE-AVANCEE.md](BLUE-REPONSE-AVANCEE.md).
- **Validation au démarrage** : une règle inconnue (ou désactivée), un mode non proposé par GHOST, un point de filtrage manquant, une durée hors bornes, un sujet protégé invalide ou un exécuteur inconnu arrêtent le démarrage. Les réglages sont validés **avant** la construction du moteur, qui reçoit les mêmes choix que le répondeur.

### Criticité des actifs

*Ajout de novembre 2026 (§4.4 du rapport, D53).* Une réponse ne se comporte pas de la même façon sur un poste de travail, un contrôleur de domaine ou un appareil médical. La section `blue.response.criticality` de `world.json` classe les hôtes, par leur identifiant d'actif :

```json
"criticality": {
  "critical": ["dc1.acme.example", "erp.acme.example"],
  "fragile":  ["infusion-pump-3.acme.example", "plc-line2.acme.example"]
}
```

| Classe | Exemples | Réponses appliquées sur l'hôte lui-même (isolement) |
|---|---|---|
| (non classé) | poste de travail | le playbook s'applique tel qu'écrit |
| `critical` | contrôleur de domaine, serveur de production | jamais automatique : un mode `auto` devient `propose`, un humain soumet (compteur `downgraded`) |
| `fragile` | appareil médical, automate industriel | aucune réponse planifiée (compteur `fragile`) |

La classe ne joue que pour les réponses appliquées **sur l'hôte**. Un blocage d'adresse ou une révocation de session s'applique sur un point d'application (pare-feu, service d'identité) ; ce qu'ils ne doivent jamais viser se déclare dans `protected`. Un même hôte ne peut pas être à la fois critique et fragile.

Pour la correspondance avec l'échelle B0–B4 du rapport, voir l'index Blue Team (`BLUE-TEAM-INDEX.md` §3, à venir).

## 4. Arrêt d'urgence et question D20

**Le problème** ([D20](../DECISIONS.md#d20--coupe-circuit-pendant-une-panne-du-registre--on-accepte-lexpiration-naturelle-des-jetons)) : le coupe-circuit du cœur est journalisé **avant** de prendre effet. Pendant une panne du registre, on ne peut donc pas l'engager, et un jeton déjà émis reste valable jusqu'à son expiration (15 min au plus). D20 l'a accepté pour l'évaluation, mais demande de le revoir pour le volet blue : une réponse agit sur les systèmes du client pendant un incident.

**Ce qui est fait dans ce palier** (à valider, proposition 2) : un **arrêt d'urgence des réponses**, local au module blue.

- `ghostd blue halt -as NOM [-reason TEXTE]` prend effet **immédiatement, en mémoire, même sans registre**. Toute réponse est alors refusée :
  - avant d'être soumise (statut `held`) ;
  - de nouveau par le moteur, juste avant d'agir, même avec un jeton valide.
- L'arrêt est journalisé **après coup**, dès que le registre l'accepte : les nouvelles tentatives se font à chaque opération blue. C'est sans risque : arrêter ne fait que refuser.
- Il ne prend aucun verrou (comme le coupe-circuit) : il n'attend jamais une vérification en cours, ni une écriture lente au registre (test dédié).
- Il **annule l'action en cours** : le contexte d'exécution passé à l'exécuteur est annulé dès l'arrêt, même sans registre ; le résultat (échec, arrêt d'urgence) est journalisé par le cœur comme toute exécution.
- Il ne demande que le module blue activé, pas la surveillance en marche : un arrêt doit toujours être possible.
- **Reprise** (`ghostd blue resume`) :
  - réservée aux administrateurs de l'instance ;
  - refusée tant qu'un arrêt n'est pas journalisé ;
  - journalisée **avant** de prendre effet ;
  - perdante face à un nouvel arrêt engagé pendant son écriture.
  
  Le registre ne montre donc jamais une reprise sans l'arrêt qui la précède.
- Le coupe-circuit du cœur reste prioritaire et inchangé : quand il est engagé, le point de décision refuse toute réponse (test dédié).

**Ce qui reste ouvert** : un exécuteur réel devra respecter l'annulation de son contexte (coupe-circuit du cœur ou arrêt d'urgence) ; une action déjà appliquée chez le client n'est pas défaite par l'arrêt, elle reste levée à l'échéance ou par une réponse de levée (à faire avec les exécuteurs réels).

## 5. Décisions à prendre (propositions)

1. **Réponses pré-autorisées** (pour un vrai mode automatique). Le client signe dans son mandat une autorisation permanente, limitée à certains types de réponse, à certains actifs, et pour une durée maximale par action. Elle remplacerait l'approbation par action pour ces seules réponses. Cela demande une règle supplémentaire au point de décision (politique protégée : ajout seulement, avec revue), et sans doute un champ du mandat. Tant que ce n'est pas décidé, `auto` = soumission automatique, exécution après approbations.
2. **Arrêt d'urgence local journalisé après coup** (§4) : à confirmer comme réponse à D20 pour le volet blue.
3. **Coupe-circuit et surveillance** (rappel de C1) : le coupe-circuit arrête aujourd'hui aussi la **collecte**. Pendant un incident, on pourrait vouloir arrêter les **actions** (réponses) mais garder la **surveillance** passive.

## 6. Commandes

```sh
./ghostd blue responses [-status awaiting_approval]      # réponses planifiées, avec la demande exacte à approuver
./ghostd approval present -in DEMANDE.json -as APPROBATEUR
./ghostd approval approve -in DEMANDE.json -as APPROBATEUR
./ghostd blue respond -id resp-… -as OPÉRATEUR           # soumettre (mode propose), ou resoumettre une fois approuvée
./ghostd blue halt -as RESPONSABLE -reason "…"           # arrêt d'urgence immédiat
./ghostd blue resume -as ADMIN-INSTANCE                  # reprise, journalisée d'abord
./ghostd blue status                                     # état : arrêt, exécuteur, compteurs, règles de réponse, catalogue
```

`ghostd blue respond` est réservé aux opérateurs du mandat et aux administrateurs de l'instance.

Statuts d'une réponse : `proposed`, `awaiting_approval`, `denied`, `executed`, `failed` (refus du cœur ou échec de l'exécuteur), `held` (arrêt d'urgence). Une réponse `proposed`, `awaiting_approval`, `failed` ou `held` peut être soumise de nouveau. Deux soumissions simultanées de la même réponse sont refusées.

## 7. Limites

- Depuis D5 : exécuteur réel (`api`), levée anticipée (`blue release`, L5) et playbooks enchaînés : voir [BLUE-REPONSE-AVANCEE.md](BLUE-REPONSE-AVANCEE.md).
- L'état des réponses est en mémoire (10 000 au plus, les terminées oubliées d'abord) ; chaque étape est au registre.
- Une réponse ne s'applique qu'aux alertes dont l'entité correspond : `address-block` aux alertes sur une adresse source, `session-revoke` et `account-disable` aux alertes sur un compte, `host-isolate` aux alertes sur une machine. Les autres sont comptées (`inapplicable`).

## 8. Tests

- `internal/blue/respond` :
  - catalogue (tout en L5, désactivation de compte jamais automatique, déclaration au point de décision, non sûr pour les actifs fragiles) ;
  - une quinzaine de réglages refusés ;
  - demande planifiée complète (cible = point de filtrage, adresse normalisée, plan de retour arrière, campagne) ; isolement sur la machine elle-même ; alertes non applicables ;
  - mode auto exécuté de bout en bout avec un cœur simulé (ordre appliqué, sujet absent du registre et du résumé) ;
  - chemin d'approbation puis resoumission, refus, échec ;
  - plan non journalisé → rien n'est fait, alertes reprises ; soumission non journalisée → rien n'est soumis ;
  - arrêt d'urgence (refus avant soumission et dans le moteur, reprise) ; arrêt sans registre journalisé après coup ; `Halted` jamais bloqué par une écriture lente ; nouvel arrêt pendant une reprise ;
  - raison d'arrêt nettoyée ; une dizaine de demandes refusées par le moteur, jeton d'une autre demande, pas d'exécuteur ;
  - preuves ; soumissions simultanées refusées ; bornes de suivi ; copies ;
  - revue Opus : le moteur refuse ce que le playbook n'active pas (autre type, autre règle, durée plus longue, autre cible que le point de filtrage, autre campagne, mode `off`, pas de playbook) ; sujets protégés (adresses, préfixes, comptes sans casse, machines, points de filtrage) ni planifiés ni appliqués ; adresses de lien local et de diffusion refusées ; soumission à la main refusée et journalisée pour un demandeur non autorisé ; arrêt d'urgence qui annule l'ordre en cours sans registre ; même alerte traitée deux fois en parallèle → une seule réponse ; identités d'arrêt et de reprise contrôlées.
- Fuzzing : `FuzzOrderOf` (seules des demandes valides et bornées sont appliquées), `FuzzSettingsValidate` (les réglages acceptés restent dans ce que GHOST propose).
- `internal/ctl/blue_respond_test.go` : réponse automatique par le **vrai** point de décision (approbations L5 exigées, approbations de développement refusées, rien d'appliqué, adresse absente du registre) ; cible hors mandat refusée ; mode propose ; soumission refusée et journalisée pour un non-opérateur, acceptée pour un administrateur ; sujets protégés validés au démarrage et jamais planifiés ; coupe-circuit ; arrêt d'urgence et reprise réservée à l'administrateur ; module désactivé ; absence de règles de réponse ; réglages refusés au démarrage.
- `cmd/ghostd` : arrêt d'urgence par la CLI, reprise refusée à un non-administrateur, usages.
