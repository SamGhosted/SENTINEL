# SENTINEL – Revue de sécurité du code (session autonome du 13 novembre 2026)

> Revue interne de chaque chantier avant fusion (D16), selon la grille demandée : pas de cryptographie maison, dépendances auditées, pas de secret, vérification d'alerte locale et infalsifiable, relais aveugle, entrées hostiles bornées, anti-rejeu, tailles fixes. **Elle ne remplace pas l'audit cryptographique externe** obligatoire avant ouverture au public (D13).

## 1. Grille

| Point | Constat |
|---|---|
| Cryptographie maison | aucune primitive écrite à la main. Rust : AWS-LC (`aws-lc-rs`), `hpke-rs`/libcrux (X-Wing), `vodozemac` (Olm), OpenMLS. Go : bibliothèque standard. **Compositions** à soumettre à l'audit : enveloppe HPKE X-Wing autour de l'établissement Olm (D30) ; liaison clé MLS ↔ identité ; signatures à étiquette de domaine |
| Dépendances | `cargo audit` propre, avis ignorés justifiés (D29) ; `govulncheck` propre (15 novembre, Go 1.26.11, D51) et en CI |
| Secrets | aucun secret dans Git ; clés de test générées à l'exécution ; `.sentinel-dev/` ignoré ; fichiers de clé exigés en 0600 côté serveur |
| Alertes | vérification 100 % locale, « vérifier puis lire », juridiction (pays, zone, catégorie), expiration, révocation anti-retour ; rien de non vérifié n'est affiché comme officiel ni relayé ; le signataire serveur revérifie avant de signer ; la PWA refuse par défaut |
| Relais aveugle | contenus chiffrés de bout en bout (Olm, MLS, HPKE) ou signés ; expéditeur jamais en clair ; trames à tailles fixes ; relais Internet sans IP ni contenu lisible |
| Entrées hostiles | toutes les longueurs bornées à la lecture (alertes, certificats, paquets, cartes de contact, trames, bonjour, SOS, signalements, CAP XML, plan familial, requêtes HTTP) ; tests d'octets aléatoires et de modification de chaque octet |
| Anti-rejeu | alertes (registre local), messages (clés Olm à usage unique + mémoire des identifiants), colis maillés (identifiants vus), requêtes serveur (horodatage + nonce), paquets et listes familiales (versions monotones) |

## 2. Corrections apportées pendant la revue

- Rejeu d'une alerte remplacée par une mise à jour (registre des alertes).
- Générateur pseudo-aléatoire du simulateur : deux nœuds partageaient la même graine (identifiants de colis en double).
- État par voisin non borné dans le nœud maillé (identifiants radio tournants) : plafonné à 256 voisins.
- Revérification ML-DSA à chaque alerte reçue : cache borné des certificats déjà vérifiés (la validité et la révocation restent contrôlées à chaque usage ; un certificat modifié change d'empreinte et n'est jamais pris dans le cache).
- Limitation de débit globale côté serveur (comptes, relais, synchronisation).
- Session du 15 novembre : vérification de toutes les entrées hostiles par mutations aléatoires à travers l'interface des applications (`robustness.rs`) ; découpage BLE testé (tailles 512 à 32 768, ordre quelconque, liens séparés) ; drapeau d'authenticité CAP fondé uniquement sur le document vérifié ; types d'événements EYE refiltrés jusque dans la page web ; variable de suivi de navires (AIS) retirée.
- Durcissement complémentaire : la radio Bluetooth n'alloue plus de lien au-delà de 6 voisins (un appareil qui change d'adresse ou de nombreux appareils proches ne peuvent plus faire grossir ses tables), les écritures d'un appareil refusé reçoivent un échec ; le contrôle du résumé AI niveau 2 refuse aussi les noms de domaine nus et les chiffres non latins, qui échappaient à la vérification des chiffres. Le réassemblage des trames Bluetooth limite chaque voisin à 8 trames partielles : un voisin qui commence des milliers de trames sans les finir n'évince plus celles des autres.
- Dépendances : SQLite vulnérable évité (souche vide pour une dépendance optionnelle d'OpenMLS), fournisseur MLS libcrux vulnérable écarté.

## 3. Risques résiduels connus

| Risque | Mesure actuelle | Suite |
|---|---|---|
| Un acteur qui connaît une étiquette de relais peut retirer (supprimer) les trames | réservation par une clé dérivée d'un secret du destinataire, retrait signé, refus si non réservée | **traité** (14 novembre) ; le téléphone doit réserver ses étiquettes à l'avance (époques suivantes) pour ne pas être devancé |
| Inondation coûteuse en débit et batterie | quarantaine locale, limites de débit | mesures sur téléphones réels |
| SOS rejoué sous un nouvel identifiant de colis | SOS signé et daté (24 h) ; `SosBook` dédoublonne par (clé d'origine, date) | **traité** (14 novembre) |
| Premier message vers un nouveau contact : étiquette dérivée de l'empreinte publique | la clé de boîte aux lettres voyage dans le canal chiffré ; étiquettes secrètes dès la première réponse | **traité** (14 novembre) ; seul le tout premier message reste exposé |
| Manifestes de paquets rechargés depuis le disque au démarrage | conservés dans la base chiffrée avec le compteur de version ; un manifeste en désaccord avec le compteur est ignoré | **traité** (14 novembre) |
| Signature XML des autorités (CAP) | `internal/authority` : goxmldsig isolé, certificats épinglés par flux, SHA-2, une seule référence, document vérifié seul ingéré (D46) | **traité** (15 novembre) ; bibliothèque à couvrir par l'audit externe |
| Composition Olm + HPKE (post-quantique) | isolée dans `pq_init` derrière une interface remplaçable, liée au destinataire, propriétés testées (D48) | **audit externe** ; pas de confidentialité persistante post-quantique tant qu'aucune PQXDH auditée et compatible n'existe |
| Résumé généré par l'AI niveau 2 | jamais en urgence vitale ; ancré dans les extraits ; citations et chiffres contrôlés ; extraits toujours affichés (D50) | une reformulation fausse reste possible : évaluation du modèle et validation médicale hors de portée |
| Applications mobiles | sécurité entièrement dans le cœur ; coffre matériel (Keystore, Secure Enclave) ; pas de sauvegarde cloud ; aucun nom Bluetooth annoncé ; réseau limité au téléchargement des paquets pays (HTTPS, autorités du système, rien d'identifiant, D54), paquet vérifié par le cœur quelle que soit la source, y compris un fichier reçu hors ligne ; carte MapLibre au style 100 % local (aucune adresse distante, testé) ; position approximative facultative, gardée sur le téléphone (jamais envoyée, sauf arrondie dans un signalement envoyé par l'utilisateur) | tests sur téléphones réels hors de portée |
