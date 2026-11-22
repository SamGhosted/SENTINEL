# `ghostd assess` — l'évaluation en une seule commande

Objet : rendre GHOST utilisable **sans connaître les commandes**. Une seule
commande détecte le réseau, demande **une confirmation** (« je possède ce
réseau »), fait tout le travail et rend un **bilan clair** plus un rapport.
C'est la brique « bouton » : derrière, c'est le chemin gardé habituel.

## Utilisation

```sh
ghostd assess -i-own-this-network -operator "Sam" [-range CIDR] \
              [-cve CVEDATA.json] [-ports P,..] [-out FICHIER] [-format text|markdown|json]
```

- `-i-own-this-network` et `-operator` sont **obligatoires** : c'est ton
  autorisation explicite (lecture seule, dans ton périmètre). Rien ne tourne
  sans elle.
- `-range` est **facultatif** : sans lui, GHOST prend les **réseaux privés de
  tes propres interfaces** (ex. `192.168.1.0/24`). Jamais la loopback.
  Avec `-range`, la plage doit être **privée** (RFC 1918 ou ULA `fc00::/7`) et
  **contenue dans un réseau directement branché sur cette machine**. Toute
  autre plage (adresse publique, site distant joint par VPN, réseau d'un
  client) est refusée : `assess` fabrique son mandat à partir de ta seule
  déclaration, ce qui n'est acceptable que pour ton propre réseau local. Pour
  le reste, publie un mandat avec une **preuve de possession vérifiée** (DNS
  TXT, `.well-known` ou attestation signée) et utilise `ghostd netmap
  -mandate` ou `ghostd autorun` (audit du 22/11/2026, AUD-01).
- `-cve` (facultatif) compare les versions trouvées à une base CVE fournie
  **hors ligne** (format `ghost.cvedata.v1`). Sans elle, pas de comparaison.

## Ce qu'elle fait, toute seule

1. **Détecte** le réseau (ou prend `-range`).
2. **Assemble tout le noyau dans un seul processus** — pas besoin de lancer
   `serve`, ni de signer/publier un mandat à la main. Un mandat de
   développement (L2) est créé et signé en mémoire, autorisé par ta
   confirmation de possession (le vrai module de preuve de possession viendra).
3. **Découpe** automatiquement les grandes plages pour respecter le budget de
   connexions du moteur de découverte (un `/24` est balayé en tranches).
4. **Cartographie** chaque tranche (découverte puis identification), **chaque
   requête passant par le point de décision, le jeton signé, le contrôleur
   d'egress et le journal**.
5. **Corrèle** les CVE si une base est fournie.
6. **Écrit un rapport** (Markdown ou JSON) et affiche un **résumé en langage
   simple** : appareils trouvés (type probable, ports en clair) et « à regarder
   en priorité » (services exposés, trié par gravité).

## Isolation des moteurs

`-engine-isolation` : `auto` (défaut), `required`, `degraded`, `off`.

- **Linux** : `auto` isole les moteurs. Si l'isolation est indisponible
  (espaces de noms utilisateur désactivés, conteneur restreint), `assess`
  **refuse de démarrer** et explique comment corriger la machine. Lancer les
  moteurs sans isolation reste possible, mais seulement par un choix explicite :
  `-engine-isolation degraded` (audit du 22/11/2026, AUD-03).
- **Autres systèmes** (Windows, macOS) : il n'y a pas d'isolation noyau ; `auto`
  bascule en dégradé avec un avertissement (moteur dans le processus, toujours
  derrière le contrôleur d'egress).

## Ce que le bilan vérifie, et ce qu'il ne vérifie pas

Le bilan liste toujours, à la fin, **ce qui a été vérifié** et **ce qui ne l'a
pas été**. « Aucun problème trouvé » ne veut jamais dire « réseau sûr ».

Sans trafic supplémentaire, à partir de ce que la cartographie a déjà observé :

| Règle | Gravité | Constat |
|---|---|---|
| `NETMAP-EXPOSED-SERVICE` | faible à moyenne | service sensible joignable (Telnet, FTP, SMB, RDP, VNC, bases de données) |
| `NETMAP-CLEARTEXT-WEB` | faible | site ou interface web sans chiffrement (HTTP) |
| `NETMAP-VERSION-DISCLOSED` | faible | logiciel qui annonce son nom et sa version (en-tête `Server`, bannière) |
| `NETMAP-CERTIFICATE` | élevée (expiré) ou moyenne (moins de 30 jours) | certificat TLS expiré ou proche de l'expiration |
| `NETMAP-OLD-TLS` | moyenne | TLS 1.0 ou 1.1, ou SSL 3.0 |

Les en-têtes de sécurité, les pages et les formulaires d'un site ne sont **pas**
examinés par `assess` : c'est le moteur `webcheck`, de niveau L3, qui exige une
campagne annoncée et une approbation humaine (`ghostd autorun`, sous mandat).

## Depuis la console web

`ghostd web -allow-assess` ajoute un bouton « Run assessment » qui lance ce
même sweep (sans `-cve` ni choix d'isolation) par une action explicitement
confirmée, journalisée à part : voir `ESSAYER-EN-LOCAL.md` §« -allow-assess ».
Sans ce drapeau, la console reste strictement en lecture seule.

## Limites honnêtes

- Un **réseau NAT** (VM en NAT) est quasi vide : pour voir ton vrai réseau,
  mets la VM en **pont (bridged)**.
- Un **type** d'appareil et une **version** sont des hypothèses (ce que le
  service annonce), jamais une certitude. GHOST ne fait que de la lecture
  (bannière, requête HEAD, poignée de main TLS) — pas d'exploitation.
- Le périmètre **ne s'étend jamais** tout seul : GHOST évalue ce que tu
  déclares posséder, rien d'autre.
