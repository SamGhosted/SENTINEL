# Audit d'hôte local (`ghostd host-audit`)

Couche « connaissance du terrain » de GHOST : installé sur une machine, GHOST
peut découvrir **tout ce que cette machine expose et contient**, en **lecture
seule**. Code : `ghost/internal/hostaudit`. Preuve : format `ghost.hostaudit.v1`.

## Utilisation

```sh
ghostd host-audit -i-own-this-machine -operator NOM [-format text|json|findings] [-out FICHIER]
```

- `-i-own-this-machine` et `-operator` sont **obligatoires** : sans eux rien
  n'est lu (code de sortie 2). L'opérateur confirme posséder ou administrer la
  machine (énoncé : « I own or administer this machine and authorize a
  read-only audit of it »).
- `-format text` : synthèse lisible. `json` : la preuve complète
  (`ghost.hostaudit.v1`). `findings` : un jeu de constats §13 que
  `ghostd report` sait mettre en forme.
- `-data DIR` / `-key FILE` : emplacement du registre d'audit et de la clé de
  signature de développement (mêmes règles que `ghostd serve`).

## Modèle d'exécution

L'audit doit **lire l'hôte** ; il ne passe donc **pas** par l'isolation réseau
des moteurs (`ISOLATION.md`, qui coupe précisément cet accès). Il s'exécute dans
le processus hôte, mais reste encadré comme toute action GHOST :

1. **Autorisation explicite** : confirmation de propriété + nom de l'opérateur.
2. **Journalisé avant d'agir** : une entrée `hostaudit.start` est écrite dans un
   registre d'audit signé (`DATA/hostaudit-ledger`, vérifiable avec
   `ghost-verify`) **avant la première lecture**. Si le registre ne peut pas être
   ouvert ou écrit, rien n'est lu (fail closed). Une entrée `hostaudit.done`
   consigne ensuite des comptes et l'empreinte SHA-256 de la preuve — jamais
   l'inventaire.
3. **Aucune modification** du système, **aucun trafic réseau**, aucun effacement
   de traces : le registre est en ajout seul.
4. **Bornes** : nombre d'entrées par section (5 000 par défaut, 50 000 au plus),
   octets lus par fichier, délai global (60 s par défaut, 10 min au plus).

## Ce qu'il voit (Linux)

| Section | Source (lecture seule) | Contenu retenu |
|---|---|---|
| hôte | `/proc/sys/kernel`, `/etc/os-release` | nom d'hôte, distribution, version, noyau, architecture |
| interfaces | bibliothèque standard | nom, MTU, état, adresses |
| sockets | `/proc/net/{tcp,tcp6,udp,udp6}` + liens `/proc/<pid>/fd` | port, protocole, portée (toutes interfaces / boucle locale / adresse), propriétaire (utilisateur ; processus quand lisible) |
| processus | `/proc/<pid>/{stat,status}` | pid, parent, **nom**, utilisateur |
| services | `/etc/systemd/system/*.wants` | noms des services activés |
| paquets | `/var/lib/dpkg/status`, `/lib/apk/db/installed`, `rpm -qa` (requête fixe) | gestionnaire, nom, version, architecture |
| utilisateurs / groupes | `/etc/passwd`, `/etc/group` | nom, uid/gid, dossier, shell, membres |
| durcissement | bits de permission, `sshd_config` | observations ci-dessous |

### Observations de durcissement

| Règle | Gravité | Sens |
|---|---|---|
| `HOSTAUDIT-LISTENING-SERVICE` | info | un service écoute (un constat par port et portée) |
| `HOSTAUDIT-RISKY-LISTENER` | medium | protocole ancien ou base de données joignable sur toutes les interfaces (telnet, FTP, SMB, Redis, bases…) |
| `HOSTAUDIT-WEAK-PERMISSION` | medium / high | fichier sensible inscriptible par le groupe ou tous, plus ouvert que prévu, clé d'hôte SSH lisible, `/tmp` sans bit « sticky » |
| `HOSTAUDIT-EXTRA-ROOT` | medium | un second compte d'identifiant 0 |
| `HOSTAUDIT-SSH-ROOT-LOGIN` | medium | `PermitRootLogin yes` dans la configuration sshd (seul ce fait est extrait) |

## Ce qu'il ne voit pas — et ne lit jamais

- **Jamais** : contenu de fichier, `/etc/shadow` (seules ses permissions sont
  contrôlées), champ mot de passe et champ commentaire de `/etc/passwd`, lignes de
  commande et environnements des processus (ils peuvent contenir des secrets),
  clés privées (seules leurs permissions sont contrôlées).
- **Limites** : sans droits d'administrateur, le processus propriétaire de
  certains sockets reste illisible (section `sockets` marquée *partial*) ; les
  logiciels installés à la main ou dans des conteneurs ne sont pas dans les bases
  de paquets ; les observations sont une courte liste fixe, pas un audit de
  conformité complet.
- Tout ce qui vient de la machine est borné et nettoyé (`oneLine` : caractères de
  contrôle retirés, UTF-8 valide, 120 octets au plus).

## Autres systèmes (dégradation propre)

Sur macOS et Windows, GHOST relève ce que la bibliothèque standard permet (nom
d'hôte, système, architecture, interfaces) ; toutes les autres sections sont
marquées `unavailable` dans la preuve (champ `sections`), sans erreur.
Collecteurs natifs à ajouter ensuite.

## Déterminisme

Listes triées, horloge injectée : le même état de machine donne les mêmes octets.
