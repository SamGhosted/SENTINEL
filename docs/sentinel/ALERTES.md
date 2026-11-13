# SENTINEL – Alertes signées

> Code : `sentinel/crates/sentinel-alert`. Architecture : §5. Décisions : [D6](../DECISIONS.md#d6--alertes-signées-avec-chaîne-de-confiance), D28.

## 1. Chaîne de confiance

```
Clé racine (hors ligne, Ed25519 + ML-DSA-65, les deux signatures obligatoires)
  └─ certificat d'émetteur : un pays, des zones (rectangles + préfixes de géocodes),
     des catégories CAP (type de source), validité ≤ 180 jours (90 par défaut)
       └─ alerte CAP signée Ed25519 par la clé de l'émetteur
```

- Le certificat est émis par `RootAuthority::issue`, qui **refuse** un certificat mal formé : durée trop longue, géocodes d'un autre pays, aucune zone.
- La signature d'une alerte couvre l'**empreinte du certificat** et les octets exacts de l'alerte : une alerte reste liée à la juridiction prévue par l'émetteur.
- Règle de format : **on vérifie, puis on lit**. Le JSON n'est analysé qu'après la vérification de la signature, sur les octets reçus.

## 2. Ce que vérifie le téléphone (100 % local)

| Contrôle | Refus si… |
|---|---|
| racine | certificat signé par une racine inconnue, ou signature racine invalide |
| certificat | pas encore valide, expiré, durée > 180 jours, révoqué (numéro de série ou clé) |
| signature de l'alerte | absente, invalide, ou faite avec une autre clé que celle du certificat |
| contenu | champ hors bornes, aucune zone, durée de vie > 7 jours |
| juridiction | pays différent de celui du certificat, catégorie non autorisée, **une seule** forme hors des zones du certificat |
| temps | alerte expirée, envoyée dans le futur (tolérance 5 min), envoyée hors de la validité du certificat |
| retrait | alerte retirée par une liste de révocation |
| statut | `Draft`, `System`, `Test` jamais affichés ; `Exercise` affiché comme **exercice**, jamais comme alerte |

Résultat : `Officielle` (affichée, relayée), `Exercice` (affiché comme tel, relayé) ou `Rejetée` (jamais affichée comme officielle, **jamais relayée**).

Aucun appel réseau : la vérification n'utilise que les racines embarquées, les certificats du paquet pays et les listes de révocation déjà reçues. Elle marche en mode avion.

## 3. Révocation

- Liste cumulative signée par la racine, avec un **numéro de série strictement croissant** : une liste plus ancienne ou rejouée est ignorée (anti-retour arrière) ; une liste signée par une autre racine ou modifiée est refusée.
- Elle révoque des certificats (numéro de série), des clés d'émetteur (quel que soit le certificat qui les porte) et des alertes précises.
- Elle circule dans les paquets pays et dans le maillé avec la priorité des alertes.

## 4. Registre local des alertes

`AlertBook` garde les alertes en cours : une mise à jour remplace l'alerte référencée, une annulation la retire, et **le rejeu** d'une alerte déjà connue, remplacée ou annulée est ignoré. Les alertes expirées sont purgées ; le registre est borné (1 024 alertes).

## 5. Format sur le fil

```
"SAL1" | réf. émetteur | longueur (u32) | alerte JSON | signature Ed25519 (64)
réf. émetteur = 0x00 | longueur (u16) | certificat signé   (autonome, défaut dans le maillé)
              | 0x01 | empreinte du certificat (32)       (certificat connu via le paquet pays)
```

Avec la référence par empreinte, une alerte tient sous 2 Kio. Avec le certificat embarqué (qui porte une signature ML-DSA de 3,3 Ko), environ 5 Ko.

## 6. Tests d'acceptation (§14)

`crates/sentinel-alert/tests/acceptance.rs` : alerte valide officielle ; alerte non signée, mal signée, modifiée (chaque bit de chaque octet), tronquée, expirée, venue du futur, d'un autre pays, hors zone, d'une catégorie interdite, d'une racine inconnue ; certificat expiré ou pas encore valide ; révocation (série, clé, alerte) et anti-retour ; vérification hors connexion par empreinte ; octets aléatoires sans plantage ; registre : mise à jour, annulation, rejeu.

## 7. Hors code

La clé racine réelle sera générée lors d'une **cérémonie** documentée, dans un coffre matériel (D11, question ouverte 4). Les tests génèrent des racines jetables à l'exécution.
