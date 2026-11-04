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

- une connexion TCP par adresse et par port, **aucune écriture**, sauf le `ClientHello` TLS standard sur les ports TLS ; aucune requête, aucun identifiant, aucune charge, aucune nouvelle tentative ;
- un service muet n'est pas sollicité : il est signalé « ouvert », service déduit de la convention du port (confiance *probable*) ou *non identifié* (*théorique*) ;
- cadence uniforme, sans rafale (5 connexions/s par défaut, plafonnée par le jeton) ; un hôte qui ne répond pas à 3 connexions consécutives est laissé tranquille ;
- aucun nom de serveur (SNI) n'est présenté : les hôtes virtuels ne sont pas énumérés.

## Bornes

- une plage du jeton est parcourue (adresses réseau et diffusion IPv4 exclues) mais **au plus 256 adresses** par exécution ; au-delà, la demande est refusée avant toute connexion (« découper la demande ») ;
- budget de connexions : 512 par exécution. Le pire cas (adresses × ports) doit y tenir **avant** la première connexion, sinon refus ;
- refus du contrôleur de sortie, jeton expiré ou invalide, coupe-circuit, budget épuisé ou contexte annulé arrêtent l'exécution (échec fermé) : jamais rapportés comme « service injoignable ».

## Résultat

Preuve JSON `ghost.discovery.v1` : listes triées (adresses numériquement, ports croissants), horloge injectée, donc mêmes entrées et même réseau = mêmes octets (§13). Chaque service porte un niveau de confiance (*confirmée*, *probable*, *théorique*). Le registre ne reçoit que des comptes et l'empreinte SHA-256 de la preuve ; les bannières et certificats restent dans la preuve. Les limites sont écrites dans le rapport.
