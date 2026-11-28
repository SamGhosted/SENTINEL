# Politique de sécurité

SENTINEL est en phase de conception : aucune version n'est encore publiée.

## Signaler une vulnérabilité

Si vous découvrez une faille dans le code ou la conception (y compris dans les documents d'architecture) :

- **ne la publiez pas** dans une issue publique ;
- signalez-la en privé au porteur du projet via la fonction **« Report a vulnerability »** de l'onglet *Security* du dépôt GitHub, ou directement au propriétaire du dépôt.

Merci d'indiquer : le composant concerné, la description de la faille, son impact estimé et, si possible, les étapes pour la reproduire.

## Avant toute ouverture au public

Conformément à la décision [D13](docs/DECISIONS.md#d13--validation-fonctionnelle-et-validation-externe-sont-distinctes), un audit cryptographique externe de la messagerie, du réseau maillé et des alertes signées est obligatoire avant toute ouverture au public.

## GHOST — sécurité de la plateforme d'audit

GHOST est un outil d'audit de sécurité autorisé : qui le compromet atteint tous ses clients. Sa propre sécurité est une priorité (décisions [D58](docs/DECISIONS.md#d58) et [D13](docs/DECISIONS.md)).

### Signaler une faiblesse dans GHOST

Même procédure privée que ci-dessus (onglet *Security* → « Report a vulnerability », ou contact direct du propriétaire du dépôt). **Ne publiez rien publiquement** avant correction. Merci de préciser : le composant (`ghost/…`), la version ou le commit, l'impact estimé et les étapes de reproduction. Un objet témoin suffit : n'utilisez jamais de données réelles d'un tiers pour démontrer une faiblesse.

### Périmètre

Dans le périmètre : le point de décision (Cedar), le journal d'audit, l'isolation des moteurs, le coffre de secrets, la console et le hub des agents, la chaîne d'approvisionnement (versions signées, SBOM, empreinte d'intégrité). Hors périmètre : les réseaux des clients audités (ils relèvent de leur propre convention d'audit).

### Procédure de correction d'urgence

1. Confirmer et reproduire la faiblesse sur une instance de test.
2. Évaluer l'exposition (quelles instances, quelles versions).
3. Corriger, ajouter un test de non-régression, publier une version **signée** et un avis.
4. Les agents vérifient la signature avant toute mise à jour ; `ghostd integrity verify` permet à un opérateur de contrôler son binaire.
5. Journaliser l'incident et, le cas échéant, prévenir les clients concernés.

### Vérifications outillées

- `ghostd selfcheck` — contrôle l'installation et l'empreinte d'intégrité avant démarrage (refuse de démarrer si un fichier a changé).
- `ghostd integrity record|verify` — empreinte des fichiers de l'instance, détection de modification.
- `ghostd sbom` — inventaire des composants (CycloneDX) pour retrouver un composant vulnérable.
- `deploy/ghost-backup.sh` et `deploy/ghost-restore-test.sh` — sauvegarde vérifiée et test de restauration automatisé.

Les points qui ne sont pas automatisables (revue externe du code, de l'infrastructure, test d'intrusion de la plateforme, génération des clés de version, revue juridique) sont listés dans [D58](docs/DECISIONS.md#d58) comme prérequis de mise en production, à la charge d'un auditeur indépendant.
