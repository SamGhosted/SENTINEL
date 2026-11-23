# GHOST face aux concurrents : manques comblés, avance, limites

Mise à jour du 23 novembre 2026, après la branche `claude/ghost-analyse-authentifiee`.

## Manques identifiés et état

| Manque | État | Où |
|---|---|---|
| Analyse authentifiée des systèmes (paquets installés vs correctifs de la distribution) | **comblé pour Linux** (Debian, Ubuntu, AlmaLinux, Rocky, Alpine) | `ghost-pkgvuln`, `ANALYSE-AUTHENTIFIEE.md` |
| Base de vulnérabilités riche et à jour | **comblé** : base OSV complète par distribution (75 000 fiches pour Ubuntu), mise à jour par `ghost-pkgvuln update` | idem |
| Priorisation par l'exploitation réelle | **comblé** : KEV et EPSS intégrés au calcul de gravité | idem |
| Analyse de parc | **comblé** : collecte Ansible (Linux) et PowerShell Remoting (Windows) | `collectors/fleet/` |
| Versions de Windows hors support | **comblé** : contrôle `WIN-OS-SUPPORTED` | `confaudit` |
| Console en français, lisible | **amélioré** : interface en français, plus de JSON brut | console `ghostd web` |
| Applications web en profondeur | **comblé par intégration** : import ZAP, Nuclei, Trivy, filtré par le mandat | branche volet 3 |
| Correctifs Windows mensuels manquants (KB) | **à faire** : bulletins Microsoft (API MSRC) | — |
| Logiciels tiers Windows | **à faire** : base NVD | — |
| Console multi-utilisateurs (comptes, rôles, double authentification) | **à faire** | — |
| Descriptions d'impact des moteurs en français | **à faire** (textes dans chaque moteur) | — |

## Ce qui ne se règle pas en codant

| Manque | Ce qu'il faut |
|---|---|
| Qualification PASSI, SecNumCloud, ISO 27001 de l'éditeur, visa de sécurité ANSSI | démarches et audits externes, plusieurs mois |
| Équipe d'analystes 24 h/24 | recrutement (ta décision : monter l'équipe) |
| Preuve terrain | pilote chez un client et laboratoire (`docs/ghost/labo/`) |
| Agent de protection (EDR) | **choix délibéré** : GHOST pilote l'EDR du client plutôt que d'en être un ; concurrencer CrowdStrike n'est pas réaliste et diluerait le produit |
| Validation par l'exploitation (type Pentera) | **refusé par conception** : GHOST démontre sans exploiter (règle non négociable du projet). La boîte noire profonde reste une prestation d'auditeurs humains, encadrée par GHOST (volet 4) |

## Où GHOST va plus loin que les concurrents

1. **Une seule chaîne de preuve, de la mesure à la décision** : la même faiblesse, vue par l'analyse authentifiée, apparaît dans le rapport de cabinet scellé, dans la déclaration d'applicabilité ISO 27001 (contrôle 8.8), dans la conformité NIS2 (article 21, e), dans le dossier EBIOS RM (phase « Rentrer ») et dans le plan d'action. Les concurrents vendent ces briques séparément, sans lien de preuve.
2. **Traçabilité opposable** : chaque action est journalisée avant exécution dans un registre signé vérifiable par le client ; chaque rapport est scellé. C'est ce qu'un assureur, un juge ou une autorité NIS2 demande, et que les scanners ne fournissent pas.
3. **Précision honnête** : jamais « conforme » ou « absent » faute de donnée (non évalué) ; une requête DNS bloquée n'est pas un enregistrement manquant ; « corrigé » seulement après revérification complète ; comparateur de versions confronté à l'outil de référence.
4. **Souveraineté** : tout fonctionne installé chez le client ou en Europe ; la base de vulnérabilités est un index local ; aucun envoi de l'inventaire à un tiers (les scanners en ligne envoient l'inventaire du client dans leur nuage).
5. **Pensé pour la PME européenne** : français, NIS2 (registre et délais), RGPD, dossier assurance, PSSI, EBIOS RM, prix et effort adaptés.

## Positionnement recommandé

« L'audit et la conformité de sécurité des PME européennes, prouvés de bout en bout » : analyse authentifiée + configuration + organisation + conformité + rapport scellé, en un outil souverain. Ne pas se présenter comme un EDR ni comme un outil d'exploitation automatique.
