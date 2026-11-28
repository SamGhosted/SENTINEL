# GHOST — surveillance du réseau en temps réel (évolution E4)

*E4 demande que GHOST surveille en continu ce qui se passe dans le réseau, apprenne le comportement normal de chaque équipement et alerte quand il s'en écarte ([PROMPT-EVOLUTIONS.md](PROMPT-EVOLUTIONS.md), E4). Ce document décrit ce qui est fait, comment l'utiliser, et ce qui reste.*

Code :
- `ghost/internal/blue/connect` : `flowtmpl.go` (NetFlow v9, IPFIX), `sflow.go` (sFlow v5), volume dans `flows.go` ;
- `ghost/internal/blue/detect` : portée des adresses, mesure et saisonnalité des pics, champ `time_slot`, six règles intégrées ;
- `ghost/internal/blue/metrics` : séries temporelles bornées ;
- `ghost/internal/ctl/blue_series.go` : opérations `blue.series` et `blue.series.list` ;
- `ghostd blue series`, et l'API web `/api/blue/series`.

Rien ne change dans le chemin d'autorisation. Les flux arrivent par des sources **déclarées**, rattachées à un mandat ; chaque lot est journalisé avant d'être traité. Toute réponse active passe par le cadre Blue existant (point de décision, approbation, retour arrière).

## 1. Collecte des flux

| Format | Réception | Variables |
|---|---|---|
| NetFlow v5, **v9** et **IPFIX** | un seul port UDP ; la version de chaque datagramme choisit le décodeur | `GHOST_BLUE_NETFLOW_SOURCE`, `_LISTEN`, `_ALLOW`, `_HOST` (inchangées depuis D2) |
| **sFlow v5** (commutateurs) | un second port UDP | `GHOST_BLUE_SFLOW_SOURCE`, `_LISTEN`, `_ALLOW`, `_HOST` |
| Zeek `conn.log` | fichier suivi (D2) | `GHOST_BLUE_FILES` |

- **Émetteurs autorisés** obligatoires : tout autre émetteur est refusé et compté.
- **NetFlow v9 et IPFIX** fonctionnent par gabarits : l'exportateur annonce d'abord la liste de ses champs, puis envoie des enregistrements qui suivent ce gabarit.
  - GHOST garde les gabarits **par exportateur et par domaine d'observation**, pendant une heure : les exportateurs les renvoient régulièrement.
  - Une donnée dont le gabarit est inconnu (pas encore reçu, ou expiré) est **refusée et comptée** (`flow_no_template`), jamais devinée.
  - Les éléments propres à un constructeur et les champs de longueur variable sont sautés proprement.
- **sFlow** échantillonne un paquet sur N. GHOST lit l'en-tête du paquet échantillonné (Ethernet, étiquettes 802.1Q, IPv4 ou IPv6, ports TCP ou UDP) et estime le volume : longueur de la trame × taux d'échantillonnage. Un seul paquet ne dit pas si une session TCP a abouti : le résultat reste « inconnu ».
- Chaque flux porte désormais ses **octets** et ses **paquets** (attributs `bytes` et `packets`), y compris en NetFlow v5 et pour Zeek (`bytes` envoyés par l'initiateur, `bytes_back` reçus).
- **Bornes** :
  - 1 024 couples exportateur × domaine, 64 gabarits de 64 champs chacun ;
  - enregistrements de 1 Kio au plus, 1 000 flux par datagramme ;
  - 256 échantillons sFlow par datagramme, 32 enregistrements par échantillon.
  - Au-delà, l'état le plus ancien est oublié et compté (`flow_domains_evicted`).
- Les entrées sont traitées comme des données hostiles : tests sur datagrammes construits et fuzzing (`FuzzFlowDecoders`).

## 2. Détection

### 2.1 Ce que le langage de règles sait faire en plus

- **Portée des adresses** : `src_scope` et `dst_scope` gardent les événements dont l'adresse source ou destination est `internal` ou `external`.
  - Interne : RFC 1918, espace partagé RFC 6598, ULA IPv6, bouclage et lien local.
  - Externe : tout le reste.
- **Pics mesurés** : une règle `spike` peut additionner un attribut (`measure`: `bytes` ou `packets`) au lieu de compter les événements. Le seuil est alors dans cette unité.
- **Saisonnalité** : `seasonal: true` garde une ligne de base **par créneau de la semaine** : l'heure de la journée, jours ouvrés séparés du week-end, soit 48 créneaux. La nuit est comparée aux nuits passées, le lundi matin aux matins passés.
  - Il faut une case d'au plus une heure qui divise l'heure, au moins 7 jours d'apprentissage, et deux cases déjà vues pour le créneau.
- **Heures habituelles** : le champ `time_slot` (`weekday-14`, `weekend-03`) permet à une règle `new_value` d'apprendre les heures d'activité d'un compte ou d'une machine.
- **Fuseau horaire** : `blue.detection.timezone` dans `world.json` (nom IANA, par exemple `Europe/Paris`, vérifié). Les heures sont lues dans ce fuseau ; sans lui, en UTC.

Une alerte de volume indique **la quantité envoyée et la quantité habituelle** pour ce créneau (`volume`, `usual`). Le registre les garde, mais jamais l'adresse concernée en clair (seulement son empreinte, comme toutes les alertes).

### 2.2 Règles intégrées

| Règle | Ce qu'elle repère | Gravité | ATT&CK |
|---|---|---|---|
| `network.internal-scan.source` | une adresse interne qui joint au moins 30 adresses internes en 5 minutes (balayage interne) | moyenne | T1046 |
| `network.new-device.sensor` | une adresse interne jamais vue depuis 30 jours par un capteur (après 7 jours d'apprentissage) | moyenne | T1200 |
| `network.new-service.host` | une machine interne qui répond sur un port nouveau pour elle | faible | T1543 |
| `network.new-outbound-port.source` | une machine interne qui utilise vers Internet un port nouveau pour elle (après 14 jours) | faible | T1571 |
| `network.outbound-volume.source` | un envoi vers Internet bien au-dessus de l'habitude de ce créneau : au moins 500 Mo dans l'heure et 4 écarts au-dessus de la moyenne, après 14 jours | élevée | T1048, T1041 |
| `auth.off-hours.account` | un compte qui se connecte à une heure où il n'est jamais utilisé (après 14 jours ; comptes techniques exclus) | faible | T1078 |

Elles s'ajoutent aux règles existantes : balayage de ports (`network.many-ports.source`), nouvelles sources d'un compte, pics d'échecs, listes d'indicateurs (D3). Chaque règle a son explication en français pour les notifications. Les seuils se règlent par `blue.detection.tune`, comme les autres règles.

**Destinations jamais vues** : une alerte par nouvelle adresse Internet serait bien trop bruyante pour un poste de travail (chaque site visité en ajoute). GHOST alerte donc sur le **port** nouveau et sur les **listes de réputation** (indicateurs D3). Pour un serveur qui ne parle qu'à quelques partenaires, l'administrateur peut ajouter sa propre règle `new_value` sur `dst_ip`.

**Lignes de base après un redémarrage** : elles sont réapprises depuis l'entrepôt d'événements, comme en D3.

## 3. Séries temporelles (vue NOC)

Pour chaque adresse interne :
- `bytes_sent` : octets envoyés ;
- `bytes_received` : octets reçus ;
- `bytes_internet` : octets envoyés vers Internet ;
- `flows` : flux lancés.

Pour chaque source, `events` : le nombre d'événements livrés.

- **Agrégation** par minute (24 heures gardées), par heure (30 jours) et par jour (400 jours).
- **Bornes** : 2 048 séries par défaut (`blue.max_series`, environ 20 Kio chacune). Au-delà, la série nourrie le moins récemment est oubliée et comptée.
- **Aucune base externe** : les séries vivent en mémoire et sont **reconstruites depuis l'entrepôt** au démarrage, sur 30 jours. L'entrepôt reste la référence.
- **Lecture** : `ghostd blue series -as NOM -org ORG -entity 10.0.0.5 -metric bytes_internet -resolution hour -since 24h`.
  - Chaque lecture est **journalisée** (`blue.series.read`) avant que rien ne soit montré.
  - Elle est limitée aux organisations de l'analyste (cloisonnement D8).
  - `-list` liste les séries gardées.
- **API web** (`ghostd web`) : `/api/blue/series?org=…&entity=…&metric=…&resolution=hour&since=24h` et `/api/blue/series/list`. Elle est prête pour les graphiques de la vue NOC de la console.

## 4. Ce qui reste pour E4

- **Interrogation SNMP périodique** des interfaces (IF-MIB), du processeur et de la mémoire. Elle demande une bibliothèque SNMPv3 auditée intégrée dans `vendor` (`gosnmp`, BSD-2), à partager avec la collecte SNMP d'E2 (branche `claude/ghost-e2-e3-inventaire`). Elle est à faire avec ce chantier, pour ne pas intégrer deux fois la même dépendance.
- **Métriques des agents** (palier 3) : il n'y a pas encore d'agent GHOST (E8).
- **Consommation anormale de processeur, de mémoire ou de disque** : elle dépend des deux points précédents. Le mécanisme de pics saisonniers mesurés est prêt à les recevoir (`measure` sur un attribut numérique).
- **Graphiques dans la console** : l'API existe, la vue NOC de `ghost-console` doit encore l'afficher.
- **Configuration de la réception syslog depuis la console** : elle relève d'E1.
- **Nouvelle machine depuis l'inventaire** : quand l'inventaire central d'E2/E3 sera fusionné, ses événements d'apparition pourront alimenter directement `network.new-device.sensor`.

## 5. Vérifications

Ce qui est vérifié :
- `go vet ./...` et `go test -race` sur `blue`, `ctl` et `ghostd`.
- Fuzzing du décodeur de flux : 1,5 million d'entrées.
- Tests :
  - datagrammes NetFlow v9, IPFIX (éléments de constructeur, longueur variable, IPv6, retrait de gabarit) et sFlow (VLAN, échantillon étendu) construits octet par octet ;
  - gabarit inconnu ou expiré refusé, bornes ;
  - chaque règle E4, y compris une sauvegarde nocturne qui reste habituelle alors que le même volume une heure plus tard ressort ;
  - séries, lecture journalisée, cloisonnement, reconstruction après redémarrage.

Ce qui **n'a pas pu être vérifié** : la réception depuis de vrais équipements (routeur Cisco, Fortinet, MikroTik, commutateur sFlow) et le comportement sur le réseau de laboratoire `10.66.0.0/24`. Le critère de fin d'E4 (« une hausse de trafic simulée sur `web` et l'arrivée d'une nouvelle machine déclenchent une alerte ») est couvert par les tests sur flux simulés, pas encore en laboratoire.
