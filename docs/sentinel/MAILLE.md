# SENTINEL – Réseau maillé (logique)

> Code : `sentinel/crates/sentinel-mesh`. Architecture : §4. Décisions : D10, D31. Évaluation des protocoles existants : [EVALUATION-MAILLE.md](EVALUATION-MAILLE.md).

## 1. Séparation logique / radio

Le nœud maillé est une **machine d'états sans entrées-sorties** : on lui signale des événements (voisin apparu ou disparu, trame reçue, minuterie) et il répond par des actions (envoyer telle trame à tel voisin, remettre tel colis à l'application, colis accepté par un relais, colis expiré, voisin mis en quarantaine). Une radio réelle (Bluetooth LE, Wi-Fi Direct, LoRa…) ou le simulateur implémente l'interface `Transport` et exécute ces actions. La logique ne dépend d'aucune radio (D10).

## 2. Colis et trames

- Chaque colis a un **identifiant unique** (16 octets), une **date d'expiration**, un **nombre de sauts maximal**, une **priorité**, un nombre de copies et une **étiquette de destination pseudonyme**.
- Trames de **tailles fixes** : 512, 2 048, 8 192 ou 32 768 octets (en-tête de 64 octets + contenu complété selon ISO/IEC 7816-4). Un relais n'apprend qu'une classe de taille.
- Le contenu est déjà chiffré de bout en bout (messages) ou signé (alertes) : le relais ne peut ni le lire ni le modifier sans que le destinataire le rejette.

## 3. Acheminement

| Classe | Diffusion | Sauts max |
|---|---|---|
| Alerte officielle signée, liste de révocation | épidémique (à tous les voisins qui ne l'ont pas) | 32 |
| SOS | épidémique | 32 |
| Familial, autre, contenu | *spray and wait* binaire, 16 copies (D32) : un porteur de n > 1 copies en donne n/2 à un nouveau voisin ; avec une seule copie il attend et ne la remet qu'au destinataire | 16 |

- Priorités : alerte > SOS > familial > autre > contenu > signalement COMMUNITY, pour l'ordre d'envoi **et** pour l'éviction.
- **Signalements COMMUNITY** (classe 5, novembre 2026) : diffusés à tous comme les alertes et les SOS, mais **jamais vitaux**. Ils ne sont pas relayés en mode éco, ni en mode coupé, ni sous le seuil de batterie. Le validateur du cœur n'accepte qu'un signalement signé par son auteur, récent, à position arrondie. L'auteur sert d'origine : le budget par origine du maillé limite chaque auteur, et une copie déjà vue est ignorée. L'application garde en plus son propre filtre anti-inondation pour l'affichage (`Feed`). Un signalement reste toujours affiché « non vérifié ».
- À chaque rencontre, les voisins échangent un **bonjour** : préfixes des colis déjà détenus (pas de copies inutiles) et étiquettes de réception **salées** (le voisin ne peut que tester s'il détient un colis pour nous ; aucune étiquette n'est réutilisable d'une rencontre à l'autre).
- Un relais qui accepte un colis renvoie un accusé : l'expéditeur affiche « Reçu par un relais » (jamais « Livré »).

## 4. Destinataires pseudonymes tournants

Étiquette = HKDF(clé de boîte aux lettres, époque de 6 h). La clé de boîte aux lettres n'est connue que du destinataire et de ses contacts (transmise dans le canal chiffré). Le téléphone écoute sur l'époque précédente, courante et suivante. Le tout premier message à un nouveau contact utilise une étiquette dérivée de l'empreinte publique (plus faible). Chaque message et chaque accusé transporte, **dans le canal chiffré**, la clé de boîte aux lettres de l'expéditeur : dès la première réponse, les deux côtés utilisent les étiquettes secrètes (`Messenger::destination_tag`). La clé peut être renouvelée (`rotate_mailbox`) ; elle est conservée avec l'état de la messagerie.

## 5. Anti-abus

- Limite de débit **par voisin** (seau à jetons) et **par clé d'origine** pour les contenus signés.
- File de relais **bornée** (nombre et octets) : on évince d'abord le moins prioritaire puis le plus ancien ; une alerte ou un SOS n'est jamais évincé par un autre colis de même classe ou de classe inférieure.
- **Quarantaine locale** : un voisin qui accumule les fautes (trames invalides, alertes non vérifiées, dépassement de débit) est ignoré 10 minutes.
- Mémoire des identifiants vus (anti-rejeu) bornée.
- Une alerte qui ne passe pas le vérificateur est **jamais relayée** ; sans vérificateur configuré, toute alerte est refusée (*fail closed*).

## 6. Batterie

Mode relais : actif, économe (alertes, SOS, familial), désactivé (alertes et SOS seulement). Sous le seuil (20 % par défaut), seuls les alertes et SOS sont relayés. Les messages de l'utilisateur lui-même partent toujours.

## 7. Tests

`tests/mesh.rs` : acheminement sur une chaîne jamais connectée d'un bout à l'autre ; limite des copies du *spray and wait* ; alerte signée diffusée partout et alerte forgée arrêtée dès le premier saut ; coupure du relais sous le seuil de batterie sauf alertes et SOS (critère §14) ; quarantaine d'un voisin qui inonde ; limite de débit ; rejeu, limite de sauts, expiration ; rotation des étiquettes ; refus des alertes sans vérificateur.

## 8. Hors de portée du code

Portée radio réelle, comportement en arrière-plan (iOS surtout), consommation réelle, rotation des identifiants Bluetooth au niveau système : à mesurer sur de vrais téléphones (§10).
