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

`-engine-isolation` : `auto` (défaut : isole si l'OS le permet — Linux —, sinon
dégradé avec avertissement), `required`, `degraded`, `off`. Sous Windows, il n'y
a pas d'isolation noyau : `auto` bascule en dégradé (moteur en processus, mais
toujours derrière le contrôleur d'egress). Pour l'isolation complète : Linux.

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
