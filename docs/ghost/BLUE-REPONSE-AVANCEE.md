# GHOST — module blue : réponse avancée (palier D5)

*Cinquième sous-chantier du palier D, le plus sensible. C3 avait posé le cadre : chaque réponse est une demande d'action L5 qui passe par le point de décision, avec un arrêt d'urgence local. Il restait trois manques :*

- *les réponses ne pouvaient pas s'**enchaîner** ;*
- *aucun **connecteur réel** ne les appliquait ;*
- *une réponse appliquée ne pouvait pas être **levée** avant son terme.*

*D5 les comble sans rien changer au chemin d'autorisation, et reprend la question [D20](../DECISIONS.md#d20--coupe-circuit-pendant-une-panne-du-registre--on-accepte-lexpiration-naturelle-des-jetons).*

Code :
- `ghost/internal/blue/respond` : `api.go` (connecteur), `engine.go` et `plan.go` (levée), `responder.go` (enchaînements, levée, réponses en vigueur), `settings.go` ;
- `ghost/internal/ctl` : `server.go` (choix de l'exécuteur, jetons), `blue_respond.go` (opérations) ;
- `ghost/cmd/ghostd/blue.go` : `blue release`.

Le cadre de C3 ([BLUE-REPONSE.md](BLUE-REPONSE.md)) reste entier : GHOST propose les niveaux et les modes, l'administrateur choisit ; tout passe par le mandat, le point de décision, les approbations, la journalisation avant action et le coupe-circuit.

## 1. Playbooks enchaînés

Une entrée du playbook peut maintenant **suivre** une autre (`after`) et ne viser que les alertes **assez graves** (`min_severity`) :

```json
"playbook": [
  {"rule": "auth.success-after-failures", "action": "session-revoke", "mode": "auto"},
  {"rule": "auth.success-after-failures", "action": "account-disable", "mode": "propose",
   "after": "session-revoke", "min_severity": "high", "duration_minutes": 240}
]
```

- Une entrée `after` n'est planifiée qu'une fois la réponse dont elle dépend **appliquée** (statut `executed`) pour la **même alerte**. Une réponse en attente d'approbation, refusée ou retenue par l'arrêt d'urgence n'enchaîne rien.
- Chaque étape est une demande à part entière, avec son mode :
  - en `auto`, elle est soumise d'elle-même ;
  - en `propose`, elle attend un opérateur ;
  - dans les deux cas, elle passe par le point de décision.

  **Enchaîner n'élargit aucune autorisation.**
- `min_severity` (`info` … `critical`) écarte les alertes moins graves ; elles sont comptées (`below_severity`).
- À la validation, au démarrage :
  - une entrée ne peut suivre qu'une autre entrée **active** de la **même règle**, jamais elle-même ;
  - une chaîne ne boucle jamais ;
  - une gravité inconnue est refusée.
- Si le plan d'une étape ne peut pas être journalisé, rien n'est fait. L'étape est replanifiée au traitement suivant.

## 2. Levée avant terme

Une réponse appliquée reste en place jusqu'à son terme (1 min à 24 h). Pour la lever plus tôt, après une fausse alerte ou une fois l'incident traité :

```sh
./ghostd blue release -id resp-… -as OPÉRATEUR
```

- La levée **modifie le système du client**, comme la réponse. C'est donc une **demande à part entière**, de la technique `response-release`, en **L5**. Elle passe par :
  - le point de décision ;
  - deux approbations, dont une côté client ;
  - un jeton ;
  - l'exécution journalisée.

  Elle reprend la cible, le sujet et la référence de l'exécuteur.
- Elle est réservée aux opérateurs du mandat et aux administrateurs de l'instance. Tout autre demandeur est refusé, et le refus est journalisé.
- Elle est journalisée dès qu'elle est demandée (`blue.response.release.planned`). Si le registre refuse, rien n'est soumis.
- Une seule levée par réponse. Une levée ne se lève pas. Seule une réponse **appliquée** peut être levée.
- Le moteur revérifie tout : action connue, cible unique (le point de filtrage déclaré, ou la machine elle-même), sujet valide, référence sûre, campagne.
- Une fois appliquée, la réponse levée est marquée (`released`) et sort des réponses en vigueur.
- Une réponse **en vigueur** n'est jamais oubliée pour faire de la place (au plus 10 000 réponses suivies) : un afflux d'alertes ne peut ni la cacher à l'arrêt d'urgence ni empêcher sa levée (revue D16).

## 3. Connecteurs d'exécution réels : l'API d'application

GHOST ne parle pas directement à chaque pare-feu, agent de poste ou service d'identité du marché. Il parle **un protocole neutre et minimal** à une **API d'application** placée devant ces équipements, chez le client. L'API traduit vers l'équipement, comme le format neutre d'agent de poste de D2.

```
POST   <base>/orders         {"order","action","target","subject","duration_seconds","expires_at"}
                             → 200/201 {"ref","expires_at"}
DELETE <base>/orders/<ref>   → 200/202/204, ou 404 (déjà levée)
```

- En-têtes : `Authorization: Bearer <jeton>`, `Idempotency-Key: <identifiant de la réponse>`. L'API doit s'en servir pour ne pas appliquer deux fois le même ordre renvoyé.
- **Le terme est appliqué par l'API elle-même** (`expires_at`) : un confinement se lève à son terme même si GHOST est arrêté ou injoignable. GHOST retient le terme **annoncé par l'API** (c'est lui qui vaut sur le système), borné à 24 h : une réponse que l'API garde plus longtemps reste visible dans les réponses en vigueur et peut être levée (revue D16 ; auparavant GHOST retenait le sien et la perdait de vue trop tôt).

Configuration (`world.json`, section `blue.response`) :

```json
"executor": "api",
"enforcement": {"address-block": "fw.acme.example", "session-revoke": "idp.acme.example"},
"endpoints": {
  "address-block":  {"url": "https://fw.acme.example:8443/ghost/v1"},
  "session-revoke": {"url": "https://idp.acme.example/ghost/v1", "ca_file": "/etc/ghost/acme-ca.pem"},
  "host-isolate":   {"url": "https://target:9443/agent"}
}
```

- Chaque **jeton d'API** vient de l'environnement, jamais de `world.json` :
  - une variable par type de réponse, par exemple `GHOST_BLUE_ENFORCE_TOKEN_ADDRESS_BLOCK` (voir `.env.example`) ;
  - un jeton manquant refuse le démarrage, avec le nom de la variable dans le message ;
  - le jeton n'apparaît dans aucune erreur, aucun journal, aucun état.
- L'**hôte de l'URL** doit être le point de filtrage déclaré, ou `target` (la cible de la demande : la machine elle-même pour `host-isolate`). Une URL vers un autre hôte est refusée au démarrage. Sont aussi refusés : `https` absent, identifiants dans l'URL, paramètres de requête, `..` dans le chemin.

**Contrôle de chaque connexion** :
- Elle passe par le **contrôleur de sortie**, avec le jeton d'exécution de la demande.
- Elle ne vise que les **adresses que le point de décision a résolues pour la cible**, sur le **port de l'API**. La demande porte `ports` et `protocols` : les approbateurs les voient, et le jeton ne couvre rien d'autre.
- Le nom demandé par HTTP est ignoré : GHOST ne résout rien lui-même.
- Le **certificat est vérifié au nom de la cible**, en TLS 1.2 au moins, avec les autorités publiques ou le fichier `ca_file` du client.
- Pas de redirection suivie, pas de proxy, pas de connexion réutilisée, réponse bornée à 64 Kio, délai de 30 s.
- La connexion s'arrête quand le jeton expire, quand le mandat est suspendu ou quand un coupe-circuit est engagé.
- Une réponse illisible, un statut inattendu ou une référence invalide font échouer la réponse (statut `failed`). La réponse de l'API n'est jamais recopiée dans une erreur.

**Mode simulé** : `"executor": "simulated"` (C3) enregistre les ordres, levées comprises, sans rien toucher. Les tests du connecteur utilisent un vrai serveur HTTPS de test et un contrôleur de sortie simulé, qui vérifie que chaque connexion vise une adresse et un port du jeton.

## 4. Arrêt d'urgence (D20) : ce que D5 change

Rappel de C3 : `ghostd blue halt` arrête les réponses **immédiatement, en mémoire, même sans registre**. Il est journalisé après coup, et sa levée est réservée à un administrateur, journalisée d'abord.

D5 ajoute trois choses :

1. **L'arrêt interrompt vraiment l'appel en cours.** Le connecteur suit l'annulation de son contexte : un ordre en cours d'envoi est coupé, et la réponse échoue avec la mention « interrupted ». C'est testé avec une API qui ne répond pas.
2. **L'arrêt montre ce qui reste appliqué.** `blue halt` et `blue status` listent les réponses **en vigueur** (appliquées, non levées, avant leur terme). Arrêter empêche de nouvelles actions ; cela ne défait pas les confinements déjà posés. L'API les lèvera à leur terme ; on peut aussi les lever tout de suite.
3. **L'arrêt ne bloque pas les levées.** Une levée ne fait que défaire ce que GHOST a appliqué. Elle reste possible pendant l'arrêt, mais toujours par le point de décision : approbations, jeton, journalisation. Le **coupe-circuit du cœur**, lui, la refuse comme tout le reste.

**Proposition pour D20** (à décider par le responsable) : pour le volet blue, retenir la combinaison suivante comme réponse au délai d'expiration des jetons pendant une panne du registre :
- l'arrêt d'urgence local journalisé après coup (C3) ;
- l'annulation des appels en cours ;
- le terme appliqué par le point d'application lui-même ;
- la levée autorisée pendant l'arrêt.

Pendant une panne du registre, l'arrêt coupe tout de suite les réponses à venir et en cours ; ce qui est déjà appliqué reste borné par son terme, indépendamment de GHOST.

**Novembre 2026 (D53)** : l'arrêt posé pendant une panne du registre n'est plus seulement en mémoire. Il est inscrit dans le journal local d'urgence, signé, qui survit à un redémarrage ; la reprise attend son rapprochement avec le registre ([GHOSTD.md](GHOSTD.md) §7).

## 5. Ce qui ne change pas

- Toutes les réponses et les levées restent **L5**. En développement, les approbations L4/L5 sont refusées sans vérificateur fort (D19) : rien n'est appliqué tant que les approbations réelles n'existent pas.
- Le **mode `auto`** soumet sans attendre un opérateur, mais l'exécution attend toujours les approbations. La proposition de réponses pré-autorisées (BLUE-REPONSE.md §5) reste ouverte.
- **Sujets protégés**, durée bornée, cible dans le mandat, campagne `blue-response`, vérification par le moteur avant d'agir : inchangés.

## 6. Commandes

```sh
./ghostd blue responses                    # chaque réponse : référence, terme, étape suivie (after), levée
./ghostd blue release -id resp-… -as OP     # lever une réponse appliquée (L5, journalisé)
./ghostd blue halt -as RESP -reason "…"     # arrêt immédiat ; montre les réponses encore en vigueur
./ghostd blue status                        # exécuteur (none, simulated, api), réponses en vigueur, compteurs
```

## 7. Limites et pistes

- **Un protocole neutre, pas de connecteur par éditeur.** Chaque équipement du marché demande une API d'application qui traduit. Des traducteurs de référence (pare-feu courants, SCIM pour les comptes, consoles d'agents de poste) sont une piste.
- `host-isolate` vise la machine elle-même (un agent local). Isoler par la console centrale d'un agent de poste demanderait une demande à deux cibles (console et machine), à concevoir avec le point de décision.
- L'état des réponses est en mémoire. Après un redémarrage, les références des réponses appliquées sont au registre (dans les preuves, dont seule l'empreinte est journalisée) et dans l'API, mais `blue release` ne les connaît plus : la levée se fait alors à son terme.
- L'authentification auprès de l'API se fait par jeton porteur. L'authentification mutuelle TLS est une piste.

## 8. Tests

- `respond` :
  - enchaînements : étape après application, gravité minimale, rien tant que l'étape précédente attend une approbation, reprise après un échec de journalisation ;
  - levée : par un opérateur seulement, journalisée d'abord, possible pendant l'arrêt d'urgence (qui retient les nouvelles réponses), unique, jamais d'une levée ni d'une réponse non appliquée ; réponses en vigueur et terme ;
  - le moteur refuse les levées mal formées : autre cible, référence ou réponse invalides, action inconnue, sans campagne, mauvais sujet, mauvais niveau, deux cibles, jeton d'une autre demande, sans playbook ;
  - validation : URL et hôtes, ports, chaînes (inconnue, elle-même, autre règle, boucle, entrée désactivée), gravité ;
  - connecteur API contre un vrai serveur HTTPS de test :
    - ordre et levée, en-têtes, corps, chemin ;
    - « déjà levée » acceptée ;
    - référence dangereuse jamais envoyée ;
    - statut, référence invalide, réponse trop grosse, redirection ;
    - certificat d'un autre nom ;
    - adresse hors jeton ;
    - sortie refusée (aucun appel) ;
    - terme plus lointain ignoré ;
    - jeton jamais dans une erreur ;
    - annulation en cours d'appel ;
  - mutations : la retenue des levées par l'arrêt, le nom vérifié du certificat, le filtre des étapes enchaînées et la planification après application sont chacun couverts par un test qui échoue sans eux ;
  - fuzzing : `FuzzSettingsValidate` (chaînes et URL), `FuzzReleaseOrderOf`, `FuzzOrderOf`.
- `ctl` :
  - jeton d'API exigé au démarrage et absent du registre ;
  - URL vers un autre hôte refusée ;
  - demande limitée au port de l'API ;
  - levée refusée pour une réponse non appliquée, sans identité ou inconnue ;
  - l'arrêt montre les réponses en vigueur.
- `ghostd` : erreurs d'usage de `blue release`.
