# SENTINEL – Logique des modules

> Code : `sentinel/crates/sentinel-modules`. Architecture : §7. Décision : D36. Interfaces : voir la PWA (`sentinel/pwa`, D37) ; interfaces natives à venir (P2).

| Module | Ce que fait le code | Garde-fous |
|---|---|---|
| **PREPARE** | plan familial en CRDT **Automerge** : points de rendez-vous, contacts, kit, notes ; chaque membre modifie hors connexion, les copies fusionnent automatiquement, dans n'importe quel ordre | identifiants aléatoires par entrée (pas de collision), champs bornés, plan ≤ 4 Mio ; synchronisation **scellée** par la clé familiale (ChaCha20-Poly1305) : le serveur ne lit pas le plan, une copie modifiée est refusée |
| **ACADEMY / FITNESS** | métadonnées de contenu : responsable, date de validation, date de révision ; progression locale fusionnable | un contenu non validé n'est jamais présenté comme référence ; un contenu **médical** sans validation médicale enregistrée est marqué « non validé médicalement » ; révision dépassée signalée |
| **AI niveau 1** | recherche locale (BM25, insensible aux accents) dans les documents du paquet pays ; réponse = **extraits cités** (document, section, responsable, date) | aucune génération de texte ; contenus médicaux non validés exclus ; **urgence vitale détectée → numéros d'urgence en premier** ; pas de réponse plutôt qu'une réponse inventée ; rappel « pas un avis médical, consignes officielles prioritaires » |
| **EYE (vue simple)** | événements autour d'un point, triés par nature (officiel, modélisé, non vérifié), **indice de confiance** et **fraîcheur** | liste fermée de types d'événements : impossible de représenter une personne, une caméra privée ou une trace individuelle ; événements « du futur » écartés ; un signalement non vérifié, même corroboré, reste sous un signalement officiel |
| **COMMUNITY (maillé)** | signalements locaux signés par leur auteur, catégories fermées | **toujours « non vérifié »** dans le maillé ; position arrondie (~100 m) ; texte ≤ 280 ; durée de vie 48 h ; statut « modéré » seulement avec une décision signée par la clé de modération du service (en ligne) |
| **MAP** | validation de l'en-tête **PMTiles v3** d'une carte du paquet (sections dans le fichier, zooms, limites) ; style **MapLibre** hors ligne avec couches SENTINEL (abris, santé, eau, zones touchées) et variante **contraste élevé** pour le mode urgence | refus d'un fichier dont les sections débordent ou dont les valeurs sont incohérentes |

## Vue avancée d'EYE (gods-eye-view)

Non intégrée dans cette session : le fork de gods-eye-view (D7) est un projet JavaScript séparé (phase 5) qui dépend d'Internet et de clés d'API (Cesium ion, NASA FIRMS, etc.). Préparé : variables documentées dans `.env.example` (`SENTINEL_EYE_ADVANCED`, `CESIUM_ION_TOKEN`, …) avec **mode simulé par défaut** ; la vue simple ci-dessus fonctionne sans aucune clé et hors connexion. Elle n'est jamais nécessaire aux fonctions essentielles.

## Hors code

Rédaction et validation des contenus ACADEMY/FITNESS, **validation médicale** des contenus de premiers secours (D13), modération humaine de COMMUNITY.
