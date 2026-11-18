# Inventaire de protocole SMB (`internal/engines/smbaudit`)

Objet : élargir GHOST au-delà de HTTP/bannières et de SSH, en lecture d'abord
(`TODO-FINALISATION.md` §A). Moteur `smbaudit`, catalogue
`smb-protocol-inventory` (domaine réseau, niveau L2) : la négociation SMB de
pré-authentification par port déclaré, pour lire la **politique de signature**
du service et savoir si **SMBv1** répond encore — jamais une authentification,
jamais une session, jamais d'accès à un partage ou à un fichier.

## Ce que le moteur fait, exactement

Par adresse et port déclaré, au plus deux échanges, chacun sur sa propre
connexion (par le contrôleur d'egress, comme tout moteur) :

1. **SMB2 NEGOTIATE** (MS-SMB2 §2.2.3) : envoie une requête proposant les
   dialectes jusqu'à SMB 3.0.2, lit la réponse NEGOTIATE (§2.2.4) — le dialecte
   que le serveur choisit et son `SecurityMode` (la signature des messages
   est-elle *requise*).
2. **SMB1 SMB_COM_NEGOTIATE** (MS-CIFS) : envoie la négociation héritée
   (dialecte « NT LM 0.12 »), uniquement pour savoir si le serveur répond
   encore en SMBv1.

Puis ferme la connexion. **Rien au-delà de la négociation n'est jamais envoyé
ni lu** : pas d'authentification, pas de `SESSION_SETUP`, pas de `TREE_CONNECT`.

Aucune cryptographie maison : `internal/engines/smbaudit/wire.go` n'implémente
que le **cadrage du protocole** (en-tête Direct TCP, entiers petits-boutistes à
des décalages documentés) — ni chiffrement, ni dérivation, ni signature.

## Constats

Un constat n'est émis **que** depuis une réponse réellement analysée (jamais
une supposition sur ce qui n'a pas été lu) :

- `SMBAUDIT-SMBV1-ENABLED` (élevé) — le service a répondu à la négociation
  SMBv1 héritée : le protocole SMBv1 est joignable.
- `SMBAUDIT-SIGNING-NOT-REQUIRED` (moyen) — un service SMB2 qui n'**exige** pas
  la signature des messages (ouvre la voie aux attaques par relais SMB).

Le dialecte SMB2 négocié est **enregistré dans la preuve mais pas jugé** : le
moteur ne propose que des dialectes jusqu'à SMB 3.0.2 (SMB 3.1.1 exige des
« negotiate contexts » que ce moteur en lecture seule n'émet pas), donc le
dialecte retenu est un plancher, pas le maximum réel du serveur — aucune
affirmation que le moteur ne pourrait pas tenir.

Un port fermé, un service qui ne parle pas SMB, ou une négociation non lue ne
produit **aucun constat** (voir `Service.Note` dans la preuve). Par
construction, le moteur ne peut que **sous-signaler**, jamais revendiquer une
faiblesse qu'il n'a pas observée.

## Utilisation

Comme tout moteur, par le chemin gardé (`ghostd submit`) :

```json
{"mandate": "m-1", "engine": "smbaudit", "technique": "smb-inventory",
 "targets": ["198.51.100.7/32"], "params": {"ports": "445", "rate_rps": "5"},
 "level": 2, "justification": "inventaire du protocole SMB"}
```

Chaque port ouvert coûte jusqu'à deux connexions (SMB2 puis SMB1) ; le budget
de connexions de l'exécution en tient compte avant d'ouvrir quoi que ce soit
(échec fermé).

## Limites honnêtes

- Port **445 (Direct TCP) uniquement** ; le port 139 (service de session
  NetBIOS) n'est pas sondé (il demande une mise en place de session NetBIOS que
  le moteur ne fait pas).
- Le dialecte est un **plancher** (voir ci-dessus), pas le maximum du serveur.
- N'identifie que ce qui répond en SMB sur les ports déclarés ; mesure
  l'exposition du protocole, pas la configuration réellement appliquée aux
  clients.
- LDAP, SNMP, bases de données restent à faire (même principe : lecture
  d'abord, borné, jamais d'authentification par défaut).
