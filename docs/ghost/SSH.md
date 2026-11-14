# Inventaire d'algorithmes SSH (`internal/engines/sshaudit`)

Objet : élargir GHOST au-delà de HTTP/bannières en lecture d'abord
(`TODO-FINALISATION.md` §A). Moteur `sshaudit`, catalogue
`ssh-crypto-inventory` (domaine crypto, niveau L2) : une seule négociation
d'échange de clés SSH par port déclaré, pour lister les algorithmes que le
service propose — jamais une authentification, jamais un chiffrement
réellement convenu.

## Ce que le moteur fait, exactement

1. Se connecte (par le contrôleur d'egress, comme tout moteur).
2. Lit la ligne d'identification du service (`SSH-2.0-OpenSSH_9.6`,
   RFC 4253 §4.2) — en clair, avant tout chiffrement.
3. Envoie sa propre identification, puis son propre paquet
   `SSH_MSG_KEXINIT` (RFC 4253 §7.1) — une proposition plausible mais sans
   importance : la négociation n'est jamais poursuivie.
4. Lit le `SSH_MSG_KEXINIT` du service : la liste des algorithmes d'échange
   de clés, de clé d'hôte, de chiffrement, de MAC et de compression qu'il
   propose.
5. Ferme la connexion. **Rien d'autre n'est jamais envoyé ni lu.**

Aucune cryptographie maison : ce fichier (`internal/engines/sshaudit/wire.go`)
implémente seulement le **cadrage du protocole** (longueurs, listes de
noms) — ni chiffrement, ni dérivation de clé, ni signature. Les octets
aléatoires (cookie, bourrage) viennent de `crypto/rand`, la bibliothèque
standard.

## Constats

Un constat par catégorie de faiblesse détectée dans ce que **le service
propose lui-même** (jamais une supposition sur ce qui n'a pas été lu) :

- `SSHAUDIT-LEGACY-PROTOCOL` — version SSH-1.x (protocole fondamentalement
  cassé, pas seulement daté).
- `SSHAUDIT-WEAK-KEX` — aucun algorithme d'échange de clés moderne proposé.
- `SSHAUDIT-WEAK-HOST-KEY` — `ssh-dss` (DSA, cassé), ou `ssh-rsa` seul sans
  alternative moderne.
- `SSHAUDIT-WEAK-CIPHER` — mode CBC, RC4/arcfour, 3DES, ou `none`.
- `SSHAUDIT-WEAK-MAC` — MD5, SHA-1 nu (sans « encrypt-then-MAC »), ou `none`.

Un service qui ne répond pas en SSH, ou dont la négociation n'a pas pu être
lue, ne produit **aucun constat** : le moteur ne revendique rien sur ce qu'il
n'a pas observé (voir `Service.Note` dans la preuve).

## Utilisation

Comme tout moteur, par le chemin gardé (`ghostd submit`, ou composé dans
`ghostd autorun`/`ghostd assess` une fois ajouté à leur table de moteurs) :

```json
{"mandate": "m-1", "engine": "sshaudit", "technique": "ssh-inventory",
 "targets": ["198.51.100.7/32"], "params": {"ports": "22", "rate_rps": "5"},
 "level": 2, "justification": "inventaire des algorithmes SSH"}
```

## Limites honnêtes

- N'identifie que ce qui répond en SSH sur les ports déclarés ; un service
  sur un port non standard n'est vu que si le port est demandé.
- Ne mesure pas la configuration réellement appliquée en production (des
  algorithmes proposés mais jamais sélectionnés par un client réel restent
  signalés : c'est l'exposition, pas l'usage).
- SMB, LDAP, SNMP, bases de données restent à faire (même principe : lecture
  d'abord, borné, jamais d'authentification par défaut).
