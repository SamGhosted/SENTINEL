# SENTINEL – Évaluation des protocoles maillés existants

> Demandée par l'architecture (§10) avant de développer notre propre protocole. Évaluation documentaire (connaissance publique des projets, sans essai sur matériel). Elle **ne tranche pas** la question ouverte 6 : les mesures sur vrais téléphones restent décisives.

## 1. Exigences SENTINEL utilisées pour la comparaison

1. Android **et** iOS (Bluetooth LE comme seul lien commun).
2. Stocker-porter-transmettre **par des inconnus** (un message traverse des téléphones qui ne sont pas des contacts).
3. Alertes officielles signées, prioritaires, vérifiables hors connexion.
4. Chiffrement de bout en bout avec confidentialité persistante, et préparation post-quantique.
5. Métadonnées minimisées (pas d'expéditeur visible, tailles fixes, identifiants tournants).
6. Option LoRa.
7. Licence compatible avec une application diffusée sur les magasins.

## 2. Briar

| | |
|---|---|
| Principe | messagerie pair à pair (protocoles Bramble), synchronisation **entre contacts** par Bluetooth, Wi-Fi local ou Tor |
| Sécurité | très bonne : contacts ajoutés en personne (QR) ou par lien, chiffrement authentifié, confidentialité persistante ; audit Cure53 (2017) |
| Relais par des inconnus | **non** : les messages ne passent que de contact à contact (plus un « boîtier » personnel optionnel) |
| Plates-formes | Android (Java), ordinateur ; **pas d'iOS** |
| Licence | GPL v3 |
| Ce qu'on reprend | l'ajout de contact en personne par QR code sans serveur, le modèle « l'identité, c'est la clé » |

## 3. Meshtastic

| | |
|---|---|
| Principe | micrologiciel pour boîtiers **LoRa** ; inondation gérée (réémission avec délai fonction du signal, limite de sauts par défaut 3, max 7) ; le téléphone parle au boîtier en Bluetooth |
| Sécurité | canaux chiffrés par clé partagée (AES-CTR), messages directs à clé publique (X25519) depuis la version 2.5 ; **pas de confidentialité persistante**, authentification limitée |
| Taille | ~230 octets utiles par paquet |
| Licence | GPL v3 |
| Ce qu'on reprend | l'**option LoRa** passera par un adaptateur `Transport` vers un boîtier compatible Meshtastic, avec fragmentation de nos trames ; la sécurité reste assurée par **nos** couches (E2E, alertes signées), jamais par la clé de canal |

## 4. Reticulum (et LXMF)

| | |
|---|---|
| Principe | pile réseau cryptographique : destinations = empreintes de clés publiques, annonces, nœuds de transport ; LXMF ajoute la messagerie avec **nœuds de propagation** (stocker-transmettre) |
| Sécurité | X25519, Ed25519, AES + HMAC, liens avec confidentialité persistante ; **pas d'audit public** connu |
| Plates-formes | implémentation de référence en Python ; mobile via l'application Sideband (Android) ; pas d'iOS natif |
| Licence | licence propre au projet (dérivée MIT avec restrictions d'usage) : à faire valider par un juriste |
| Ce qu'on reprend | adresses dérivées de clés → nos **étiquettes pseudonymes tournantes** ; nœuds de propagation → porteurs du *spray and wait* |

## 5. Retour d'expérience Bridgefy

Les analyses publiées (2021, puis 2022 après passage au protocole Signal) ont montré : absence d'authentification, usurpation et interception, **suivi des utilisateurs** par des identifiants visibles, attaque par décompression (« bombe zip ») provoquant un déni de service. Mesures prises dans SENTINEL :

- tout est authentifié avant d'être interprété (« vérifier puis lire » pour les alertes, AEAD pour les messages) ;
- **aucune décompression** de données non authentifiées ; toutes les entrées sont bornées ;
- pas d'identifiant d'expéditeur visible ; étiquettes de destination tournantes et salées ;
- tailles fixes.

## 6. Conclusion

| Exigence | Briar | Meshtastic | Reticulum | SENTINEL (proposé) |
|---|---|---|---|---|
| Android + iOS | non | via boîtier | non | oui (Bluetooth LE, à mesurer) |
| Relais par des inconnus | non | oui | oui | oui |
| Alertes signées prioritaires | non | non | non | oui |
| E2E avec confidentialité persistante | oui | non | oui | oui |
| Préparation post-quantique | non | non | non | oui (X-Wing, ML-KEM) |
| Métadonnées minimisées | partiel | non | partiel | oui |
| LoRa | non | oui | oui | via adaptateur Meshtastic |

Aucun projet ne couvre l'ensemble. Décision provisoire (D31) : **format de colis propre** à SENTINEL, construit avec des briques standard et des mécanismes éprouvés repris de ces projets, validé d'abord par le simulateur (D10), puis par les mesures sur vrais téléphones qui pourront remettre ce choix en cause.
