# Glossaire

| Terme | Signification |
|---|---|
| **AEAD** | Chiffrement authentifié : chiffre le message **et** détecte toute modification. Un message altéré, même d'un caractère, est rejeté. |
| **Ancrage externe** | Publication régulière de l'empreinte du journal d'audit hors du système, pour qu'on ne puisse pas réécrire l'historique sans être détecté. |
| **CAP** (Common Alerting Protocol) | Format standard international d'échange d'alertes, utilisé par de nombreuses autorités. |
| **CBOM** | Inventaire des usages de la cryptographie dans un système (algorithmes, clés, certificats). |
| **Cedar** | Langage de règles d'autorisation, choisi pour le point de décision de GHOST. |
| **Chaîne de hachage** | Journal où chaque entrée contient l'empreinte de la précédente : modifier une entrée casse toute la suite. |
| **Chiffrement de bout en bout (E2E)** | Seuls l'expéditeur et le destinataire peuvent lire le message ; ni les serveurs, ni les relais. |
| **Clé racine / clé émettrice** | La clé racine, conservée hors ligne, signe les clés émettrices ; les clés émettrices signent les alertes d'un pays ou d'une zone. |
| **Coffre matériel (HSM)** | Boîtier qui conserve des clés sans jamais les laisser sortir. **SoftHSM** en est l'équivalent logiciel pour le développement. |
| **Coupe-circuit** | Bouton qui arrête instantanément toutes les actions de GHOST en cours chez un client. |
| **CRDT** | Structure de données qui fusionne automatiquement des modifications faites hors connexion par plusieurs personnes. |
| **Déconfliction** | Prévenir l'équipe de sécurité du client avant un test, pour qu'elle ne le prenne pas pour une vraie attaque. |
| **Divulgation coordonnée** | Signaler une faille à l'éditeur d'un logiciel et lui laisser le temps de la corriger avant de la rendre publique. |
| **Double ratchet** | Protocole de conversation chiffrée (utilisé par Signal) qui change les clés à chaque message. |
| **Instance dédiée** | Installation de GHOST propre à un seul client. |
| **L1 à L5** | Niveaux d'autorisation de GHOST : analyse passive, découverte non intrusive, pentest contrôlé, investigation approfondie, remédiation approuvée. |
| **LoRa** | Radio basse consommation longue portée (plusieurs kilomètres), option matérielle de SENTINEL. |
| **Mandat** | Autorisation signée par le propriétaire des actifs, qui définit ce que GHOST a le droit de faire, sur quoi et quand. |
| **MapLibre / PMTiles** | Bibliothèque de cartes vectorielles et format de fichier qui permet d'embarquer une région entière pour un usage hors ligne. |
| **MCP** | Protocole qui permet à un assistant IA de piloter un logiciel (ici, le globe de gods-eye-view). |
| **Métadonnées** | Informations autour du message (qui, à qui, quand, taille), distinctes de son contenu. |
| **ML-KEM / ML-DSA** | Algorithmes post-quantiques standardisés par le NIST (FIPS 203 et 204), pour l'échange de clés et la signature. |
| **MLS** | Standard IETF (RFC 9420) de chiffrement de bout en bout pour les groupes. |
| **Paquet pays** | Ensemble signé de données propres à un pays : numéros d'urgence, autorités, sources d'alertes, cartes, contenus, réglementation. |
| **PASSI** | Qualification de l'ANSSI pour les prestataires d'audit de sécurité en France. |
| **PDP** (point de décision) | Composant de GHOST qui décide si une action est autorisée, avant toute exécution. |
| **Post-quantique** | Résistant aux attaques des futurs ordinateurs quantiques. |
| **Preuve de propriété** | Démonstration technique qu'un client possède bien un actif (par exemple un enregistrement DNS). |
| **Réseau maillé** | Réseau où chaque téléphone relaie les messages des autres, sans antenne ni serveur. |
| **SOC** | Centre opérationnel de sécurité : l'équipe qui surveille et répond aux incidents. |
| **SecNumCloud** | Référentiel de l'ANSSI pour les hébergeurs de confiance. |
| **Stocker puis transmettre** | Un téléphone garde un message et le transmet dès qu'un relais ou le destinataire est à portée. |

## Vocabulaire de rédaction (langage neutre)

GHOST est un outil d'audit de sécurité qui n'agit que dans un cadre autorisé. On le décrit en langage neutre : même sens, sans jargon « offensif ». Cette table donne les termes à préférer, dans la documentation comme dans les consignes aux sessions de développement.

| Au lieu de… | Écrire… |
|---|---|
| hacker, pirate | analyste, auditeur |
| « tout puissant » | complet, à large périmètre autorisé |
| attaque, attaquant | cas défavorable, acteur non autorisé |
| exploit, exploitation | déclenchement d'une faiblesse |
| pentest, test d'intrusion | évaluation de sécurité autorisée |
| scan offensif | découverte, inventaire |
| revue adverse | revue approfondie, recherche de faiblesses |
| faille, vulnérabilité | faiblesse, défaut |
