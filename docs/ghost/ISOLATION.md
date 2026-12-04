# Isolation réseau des moteurs (spécification)

*Dernière condition d'ingénierie de l'audit du noyau (voir AUDIT-NOYAU-V0.md).
Rédigé en vocabulaire neutre.*

## 1. Problème

Le contrôleur de sortie (§4.3) n'autorise une connexion que si un jeton valide
la couvre. Mais aujourd'hui les moteurs tournent **dans le même processus** que
le reste de GHOST. Rien n'empêche techniquement un moteur défaillant ou piégé
d'ouvrir une connexion **en direct**, sans passer par le contrôleur de sortie :
la protection ne tient que parce que les moteurs actuels sont écrits pour passer
par lui. L'audit demande une **isolation réelle** : qu'un moteur soit
*incapable* de joindre le réseau autrement que par le jeton.

## 2. Objectif

Un moteur ne doit pouvoir émettre du trafic réseau **que** par le canal fourni
par le contrôleur de sortie. Toute tentative de connexion directe (socket TCP/UDP,
résolution de nom, requête brute) doit **échouer**, pas être laissée au bon
vouloir du code du moteur.

## 3. Approche retenue : moteur dans un processus enfant sans accès réseau direct

- Chaque exécution de moteur tourne dans un **processus enfant** dédié.
- L'enfant est privé d'accès réseau direct. Sur Linux : nouveau *network
  namespace* sans interface (hormis `lo` éventuellement désactivée), de sorte
  qu'aucune socket sortante ne peut partir. À défaut de privilèges pour créer un
  namespace, repli documenté (voir §6).
- Le seul moyen de sortie est un **descripteur de connexion** (socket déjà
  ouverte) passé par le parent, obtenu **via le contrôleur de sortie** après
  émission d'un jeton. Le parent résout, applique le contrôle d'adresse au moment
  de la connexion (comme aujourd'hui), puis **transfère la socket connectée** à
  l'enfant. L'enfant lit/écrit sur ce descripteur mais ne peut pas en ouvrir
  d'autre.
- Le parent reste l'unique détenteur du jeton et du registre : l'enfant ne
  journalise rien lui-même, il renvoie son résultat au parent qui journalise.

## 4. Interface (à implémenter)

- Un « lanceur de moteur » (`engine runner`) côté parent : prépare l'enfant,
  relaie les demandes d'ouverture (chaque demande passe par le point de décision
  + le contrôleur de sortie existants), transfère les sockets, collecte le
  résultat.
- Le protocole parent↔enfant est **strict** : messages bornés, typés, pas de
  données sensibles, échec fermé à la moindre anomalie.
- Les moteurs existants (passive, cbom, discovery) doivent fonctionner derrière
  cette interface **sans changer leur logique métier** : seule leur façon
  d'obtenir une connexion change (ils reçoivent un descripteur au lieu d'appeler
  `egress.Open` en direct). Idéalement, l'adaptation est concentrée dans la
  couche commune, pas réécrite moteur par moteur.

## 5. Règles de sécurité

- Aucune cryptographie maison.
- Échec fermé partout : si l'enfant ne peut pas être isolé, l'exécution est
  **refusée**, pas dégradée silencieusement en mode non isolé.
- Pas d'effacement de traces, pas d'extension de périmètre : l'enfant ne reçoit
  que ce dont il a besoin pour une demande (le descripteur, les paramètres), pas
  les clés, pas le registre, pas le jeton brut.
- L'enfant ne doit pas pouvoir contourner l'isolation même s'il est entièrement
  contrôlé par un contenu hostile (le moteur traite des données non fiables).

## 6. Limites d'environnement et repli

- Créer un *network namespace* peut exiger des privilèges absents du conteneur
  de développement. Dans ce cas :
  - en développement/test, un repli **documenté** est acceptable (par exemple un
    garde-fou qui vérifie l'absence d'appel réseau direct dans l'enfant), mais il
    doit être **explicite** et ne jamais être pris pour une isolation réelle ;
  - en production (instance dédiée, D3), l'isolation réelle est **obligatoire** ;
    si elle ne peut pas être mise en place, les moteurs ne s'exécutent pas.
- macOS/Windows : hors périmètre pour l'instant (le déploiement cible est Linux).

## 7. Critères d'acceptation (testables ici)

1. Un moteur qui tente une connexion **directe** (socket, résolution de nom) à
   l'intérieur de l'enfant **échoue** ; un test le démontre.
2. Un moteur passant par le canal fourni (descripteur transféré après jeton)
   atteint bien sa cible autorisée, et le registre montre l'ordre attendu
   (demande → décision → jeton → ouverture → connexion → fin).
3. Une cible **hors périmètre** est refusée avant toute connexion (inchangé).
4. Si l'isolation ne peut pas être établie, l'exécution est **refusée** (échec
   fermé), et c'est journalisé.
5. L'enfant ne reçoit ni clé, ni jeton brut, ni accès au registre (vérifié).
6. Les trois moteurs existants continuent de passer tous leurs tests derrière la
   nouvelle interface.

## 8. Découpage local / cloud (méthode D22)

- **Local (fait)** : cette spécification.
- **Cloud (une seule session)** : l'implémentation complète du lanceur de moteur,
  du transfert de socket, du repli documenté, et l'adaptation des trois moteurs,
  avec les tests des critères §7.
- **Revue Opus 5.5 (une seule)** : vérifie, corrige, complète, lance les outils
  (go vet, go test -race, staticcheck, gosec, govulncheck, fuzzing) ; fusion si
  favorable et tests verts.

## 9. Réalisation (paquet `internal/isolation`)

*Chantier A1, implémenté. Vocabulaire neutre.*

**Principe.** `isolation.Factory` enveloppe la fabrique d'un moteur : `Describe`
et `Plan` (qui n'exécutent rien) restent dans le processus hôte, sur un moteur
construit **sans** contrôleur de sortie ; `Execute` tourne dans un processus
enfant. L'enfant est le même programme relancé (`isolation.MaybeRunChild`, à
appeler en tout début de `main`/`TestMain`).

**Isolation de l'enfant** (vérifiée de l'extérieur par le parent après le
démarrage, sinon l'exécution est refusée) :

| Mesure | Effet |
|---|---|
| nouveau *network namespace* (`netns`, sinon `userns+netns` sans privilège) | aucune interface sortante, pas de socket de l'hôte (même abstraite) |
| nouveau *PID namespace* | l'enfant (processus 1 chez lui) ne voit, ne signale ni ne trace aucun processus de l'hôte — ni le parent, ni un autre enfant ; à sa mort, le noyau tue tout ce qu'il a lancé |
| filtre seccomp (tous les fils, irrévocable, avant tout code du moteur) | seules les sockets Unix peuvent être créées (pas d'AF_VSOCK, AF_INET, AF_PACKET…), pas d'io_uring, appel d'une autre architecture = processus tué |
| racine vide (`chroot` fait par le noyau avant l'exécution), copie **privée** et en lecture seule du programme (jamais un lien vers celui de l'hôte) | aucun fichier de l'hôte lisible : clé de signature, registre, données ; le programme de l'hôte ne peut pas être modifié |
| limites `RLIMIT_FSIZE` = `RLIMIT_CORE` = 0 | aucun fichier ne peut grossir (pas de remplissage du disque) |
| utilisateur sans privilège, aucune capacité après `exec` | ne peut ni sortir de la racine, ni rejoindre un autre espace de noms |
| environnement vide, un seul descripteur (la socket de contrôle) | ni clé, ni variable, ni registre |
| jeton **sans signature ni identifiant de clé** | l'enfant ne voit que la portée (adresses, ports, débit, expiration) |

**Canal.** Une socket Unix, trames bornées (1 Mio, 32 Mio pour un résultat),
typées, décodées strictement ; toute anomalie tue l'enfant (échec fermé). Le
moteur demande `open` puis `dial` ; le parent ouvre la session et la connexion
par le contrôleur de sortie existant (`Session.DialHandoff`), puis envoie la
socket **déjà connectée**. Seul TCP est transféré (un datagramme UDP ne pourrait
plus être compté). Le résultat revient par le même canal ; le parent journalise.
Un descripteur inattendu (ou un second) est refusé dès sa réception, sans
attendre la fin de la trame. Le parent ne croit jamais l'enfant : adresse et port
sont contrôlés par le contrôleur de sortie au moment de la connexion.

**Ordre dans le registre** : `request.received` → `decision` → `token.issued` →
`execution.start` → `isolation.engine.started` → `egress.session.opened` →
`egress.connect` → `egress.session.closed` → `isolation.engine.exited` →
`execution.finish`. Un refus d'isolation donne `isolation.refused` (puis
`execution.failed`).

**Coupe-circuit.** Les sockets transférées échappent à la session : quand la
session de sortie se termine (coupe-circuit, expiration, mandat arrêté), le
parent **tue le processus enfant** (< 1 s, testé). Quand l'enfant « ferme » sa
session, le parent refuse toute nouvelle connexion mais **garde la session
ouverte** tant que l'enfant vit : un enfant qui garderait ses sockets après
fermeture reste donc soumis au coupe-circuit. La session n'est fermée qu'une
fois l'enfant mort et les connexions en cours terminées.

**Repli documenté.** `Config.AllowDegraded` (option `-engine-isolation=degraded`
de `ghostd serve`) : si aucun espace de noms n'est possible (pas de privilège,
programme lié dynamiquement), l'enfant tourne **sans** isolation, journalisé
`isolation.degraded` avec l'avertissement. À n'utiliser qu'en développement. Par
défaut (`required`) : refus. `off` (moteurs dans le processus hôte) est réservé
aux tests. La politique choisie est journalisée au démarrage de `ghostd`
(`isolation.policy`, `engine_isolation` = `required`, `degraded` ou `off`).

**Contraintes de construction.** Le programme doit être **statique**
(`CGO_ENABLED=0`) pour tourner dans une racine vide ; sinon le mode isolé est
refusé. Les ancres de confiance de `cbom` (non lisibles dans l'enfant) lui sont
transmises par l'hôte (certificats publics).

**Limites connues.** Linux seulement ; pas de limites de ressources (mémoire,
processus) sur l'enfant ; l'octet compté par le contrôleur ne couvre plus les
sockets transférées (le résumé de fermeture indique 0 octet) ; le moteur
`cbom` de l'enfant utilise la configuration par défaut (pas de `Roots`/`Clock`
personnalisés) ; un enfant entièrement hostile peut encore saturer le parent de
demandes, bornées par le débit du jeton et par `MaxDials`, et faire allouer au
parent jusqu'à 32 Mio par trame ; en mode `userns+netns`, l'enfant possède sa
racine (vide) et peut y créer des répertoires (fichiers de taille nulle) ; le
filtre seccomp n'existe que pour amd64 et arm64 (ailleurs l'enfant refuse de
s'exécuter : échec fermé).

**Revue Opus (D16).** Faiblesses trouvées et corrigées, chacune reproduite par un
test (`hardening_test.go`, `proto_test.go`) : enfant pouvant signaler le parent et
tout processus du même utilisateur (absence de PID namespace) ; coupe-circuit
contourné par un enfant ayant fermé sa session ; lien physique vers le programme
de l'hôte, modifiable par l'enfant en mode `userns+netns` ; familles de sockets
non couvertes par le network namespace (AF_VSOCK, io_uring) ; accumulation de
descripteurs dans le parent ; écriture de fichiers dans la racine ; compilation
hors Linux.

## Ubuntu 24.04 et les espaces de noms sans privilège

*Ajouté le 2 décembre 2026, après le premier passage de la CI publique.*

- **En production**, ghostd tourne sous systemd avec `CAP_SYS_ADMIN` et `CAP_NET_ADMIN` (`ghostd-labo.service`) : il isole les moteurs en mode `netns`, sans espace de noms utilisateur. La restriction d'Ubuntu 24.04 ne le gêne pas.
- **Sans privilège** (tests, poste de développement), l'isolation passe par le mode `userns+netns`. Ubuntu 24.04 l'interdit par défaut (`kernel.apparmor_restrict_unprivileged_userns=1`) : GHOST **refuse alors d'exécuter** le moteur (« engine cannot be isolated, execution refused »), ce qui est le comportement voulu. Pour les tests : `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (c'est ce que fait la CI).
- **Sonde corrigée (C12, 4 décembre 2026)** : `isolation.Available()` ne se contente plus de vérifier qu'un processus témoin naît dans un nouvel espace réseau. Pour chaque mode, elle tente aussi tout le confinement d'un vrai enfant (espaces de noms, racine vide, utilisateur sans privilège) jusqu'au lancement d'un programme absent de la racine vide : seule l'erreur « programme introuvable » prouve que toutes les étapes précédentes ont été accordées. Un refus de `chroot` ou du changement d'utilisateur (ce que fait la restriction AppArmor d'Ubuntu 24.04) rend le mode indisponible, et `selfcheck` ne l'annonce plus. Test : `TestConfinementProbeSeesLaterRefusals` (refus reproduits par une racine qui n'est pas un répertoire et un utilisateur non projeté dans l'espace de noms ; exécuté en root et en utilisateur sans privilège). La machine Ubuntu 24.04 elle-même n'a pas été essayée : le conteneur n'a pas AppArmor.
