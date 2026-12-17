# Moteur de découverte non intrusive (L2)

Mise en œuvre de `ARCHITECTURE.md` §4.1 (niveau L2). Code : `ghost/internal/engines/discovery`.

## Ce que le moteur cartographie

Sur les actifs autorisés par le mandat, une vue de la surface exposée :

- **hôtes qui répondent** : une adresse est « up » dès qu'un port s'ouvre ou refuse la connexion ; une adresse muette n'est que comptée ;
- **ports ouverts** et **service qui se présente** : bannière envoyée spontanément par le serveur (SSH, SMTP, FTP, POP3, IMAP…) ou poignée de main TLS sur les ports TLS (version, suite, empreinte SHA-256 du certificat, sujet, noms) ;
- **relations simples** : `shares-certificate` (même certificat sur plusieurs points d'accès) et `same-banner` (même bannière) ;
- **noms candidats** (§4.4) : noms vus dans les certificats. Ce sont des candidats : aucune action n'est possible dessus sans mandat qui les couvre.

## Une technique, un niveau

| Technique | Niveau | Entrées |
|---|---|---|
| `surface-discovery` | L2 | `ports` (liste, sinon 13 ports courants), `tls_ports` (ports où le service parle TLS d'emblée, en plus de 443, 465, 636, 993, 995, 8443 ; doivent figurer dans `ports`), `rate_rps` (5 par défaut), `run_id` |

Le moteur implémente `orchestrator.Engine` (§8) et passe par le chemin habituel : orchestrateur → point de décision → jeton → contrôleur de sortie. Il ne se connecte qu'aux adresses et ports **du jeton**, par la session de sortie ouverte avec ce jeton, sans résoudre aucun nom ni ouvrir de socket lui-même (un test d'analyse des sources vérifie l'absence d'appel réseau direct). Il n'est pas sûr pour un actif fragile (§12.2) : le point de décision le limite alors à L1, sauf levée explicite dans le mandat.

## Comment il reste non intrusif

- une connexion TCP par adresse et par port (ports du jeton dédoublonnés), **aucune écriture**, sauf la poignée de main TLS standard sur les ports TLS (TLS 1.0 à 1.3 proposés, pour qu'un service ancien se montre tel qu'il est ; aucun `close_notify` ensuite) ; aucune requête, aucun identifiant, aucune charge, aucune nouvelle tentative ;
- **une seule connexion à la fois par adresse** ; au plus 16 adresses traitées en même temps, pour qu'une plage surtout vide (attente de 2 s par adresse muette) tienne dans la durée de vie du jeton ;
- un service muet n'est pas sollicité : il est signalé « ouvert », service déduit de la convention du port (confiance *probable*) ou *non identifié* (*théorique*) ;
- cadence uniforme, sans rafale, partagée par toutes les adresses (5 connexions/s par défaut, plafonnée par le jeton **et** par le plafond propre du moteur, 20/s : le budget du mandat n'est pas un objectif) ; un hôte qui ne répond pas à 3 connexions consécutives est laissé tranquille ;
- aucun nom de serveur (SNI) n'est présenté : les hôtes virtuels ne sont pas énumérés.

## Bornes

- une plage du jeton est parcourue mais **au plus 256 adresses** par exécution ; au-delà, la demande est refusée avant toute connexion (« découper la demande »). Bornes exclues : adresses réseau et diffusion d'une plage IPv4 de /24 ou plus large, adresse anycast « Subnet-Router » (la première) d'une plage IPv6 de /64 ou plus large. Une plage plus étroite est le plus souvent une **tranche** d'un réseau plus grand (évaluation découpée en /29 pour tenir son budget, lot d'un balayage) : ses bornes y sont des machines ordinaires et sont examinées (correction du 17/12/2026 : une adresse sur quatre était perdue, dont 10.66.0.40 au labo) ; une plage IPv4 écrite sous forme IPv6 (`::ffff:a.b.c.d/n`) est ramenée à sa forme IPv4 ;
- budget de connexions : 512 par exécution. Le pire cas (adresses × ports) doit y tenir **avant** la première connexion, sinon refus ;
- durée : au rythme retenu, le pire cas doit tenir dans la durée de vie restante du jeton (moins 2 s), sinon refus avant toute connexion. Si le temps manque malgré tout, le moteur cesse d'ouvrir des connexions avant l'expiration et rend un rapport marqué **incomplet** (`complete: false`, `stats.not_probed`, limite écrite) plutôt que de tout perdre et d'obliger à recommencer ;
- plafonds durs de la configuration : 4096 adresses, 8192 connexions, 100 connexions/s, 64 adresses en parallèle ;
- refus du contrôleur de sortie, jeton expiré ou invalide, coupe-circuit, connexion coupée par la session de sortie, budget épuisé ou contexte annulé arrêtent l'exécution de toutes les adresses (échec fermé) : jamais rapportés comme « service injoignable » ou « service muet ».

## Résultat

Preuve JSON `ghost.discovery.v1` : listes triées (adresses numériquement, ports croissants), horloge injectée, donc mêmes entrées et même réseau = mêmes octets (§13). Chaque service porte un niveau de confiance (*confirmée*, *probable*, *théorique*). Le registre ne reçoit que des comptes et l'empreinte SHA-256 de la preuve ; les bannières et certificats restent dans la preuve. Les limites sont écrites dans le rapport.

Le serveur distant n'est pas fiable : bannière lue une seule fois (256 octets au plus, première ligne, 120 caractères imprimables) ; champs de certificat nettoyés et bornés (sujet et émetteur : 200 octets, caractères imprimables) ; seuls des noms DNS valides (minuscules, 253 caractères au plus) deviennent des noms candidats, 20 par certificat, les autres sont comptés (`names_omitted`).

## Revue Opus (D16)

Faiblesses trouvées dans la première version, chacune reproduite par un test (`review_test.go`, `review_e2e_test.go`) puis corrigée :

| Réf. | Gravité | Faiblesse | Correction |
|---|---|---|---|
| DISC-R1 | élevée | parcours strictement séquentiel : une /24 surtout vide demandait environ 25 min (254 × 3 × 2 s) pour un jeton de 5 min ; le jeton expirait en cours, tout était perdu et l'opérateur devait relancer (charge doublée chez le client) | adresses traitées en parallèle (16), une connexion à la fois par adresse, cadence partagée ; refus avant toute connexion si le pire cas ne tient pas ; arrêt propre avant l'expiration, rapport marqué incomplet |
| DISC-R2 | moyenne | une connexion coupée par la session de sortie (coupe-circuit, expiration) pendant la lecture de bannière ou la poignée de main TLS était notée « service muet » ; sur la dernière connexion, l'exécution se terminait en succès malgré le coupe-circuit | coupure (`net.ErrClosed`, `ErrSessionEnded`) traitée comme fatale ; une erreur fatale arrête toutes les adresses, sa cause est conservée (`%w`) |
| DISC-R3 | moyenne | sujet, émetteur et noms des certificats copiés sans borne ni contrôle : preuve de plusieurs centaines de Mo possible, n'importe quelle chaîne devenait « nom candidat » | champs nettoyés et bornés, noms DNS validés |
| DISC-R4 | faible | depuis Go 1.22 le client TLS ne propose que TLS ≥ 1.2 : un service TLS 1.0/1.1, précisément ce qu'une cartographie doit révéler, était noté « pas de TLS » | TLS 1.0 à 1.3 proposés ; une poignée de main ratée sur un port TLS non conventionnel est « non identifié » (le nom de service était vide) |
| DISC-R5 | faible | aucun plafond de débit propre au moteur (rythme = budget du mandat, 200/s et plus) ; configuration non bornée (`max+2` débordait avec `MaxInt`) | plafond moteur 20/s, plafonds durs de configuration |
| DISC-R6 | faible | plages IPv6 : première adresse (anycast routeur) sondée ; plage IPv4 sous forme IPv6 : réseau et diffusion sondés, puis refus du contrôleur de sortie qui arrêtait toute l'exécution | bornes exclues, plage ramenée à la forme IPv4 |
| DISC-R7 | faible (défense en profondeur) | ports du jeton pris tels quels : un doublon aurait donné deux connexions au même couple adresse:port | ports dédoublonnés et validés (1–65535) |

Vérifié conforme : passage obligé par la session de sortie (test d'analyse des sources), aucune résolution de nom, actif fragile dans une plage refusé à L2 par le point de décision sans aucune connexion, registre limité à des comptes et à l'empreinte SHA-256, aucun octet envoyé à un service en clair. Fuzzing : `FuzzExpand`, `FuzzBanner`, `FuzzCertificateFields`.

Limites restantes : la cadence est mesurée sur l'horloge système alors que le contrôleur de sortie suit la sienne (identiques en production) ; la durée pire cas vérifiée avant exécution ne compte que l'espacement des connexions, pas les attentes de bannière (l'arrêt avant expiration couvre ce cas) ; pas de découverte UDP ni ICMP.
