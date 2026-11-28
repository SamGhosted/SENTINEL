# Plan directeur pour GHOST Blue Team et confiance numérique

## De la version actuelle à une plateforme de protection de premier plan

**Document de stratégie produit, architecture et réalisation**  
**Base de départ :** audit du dépôt SENTINEL / GHOST, révision `b6895c56d607e6aec10386cb699df82d2a801fa5`, 28 novembre 2026.

---

## 1. Décision et objectif

Ce document définit le programme complet pour faire évoluer GHOST vers une plateforme Blue Team couvrant détection, protection, audit, réponse et confiance numérique. Il est destiné à être suivi progressivement par le responsable du produit et l’équipe de réalisation. Il distingue ce qui existe dans la version auditée, ce qu’il faut d’abord fiabiliser, ce qu’il faut construire ensuite et les capacités différenciantes à préparer pour l’avenir.

La conclusion de départ est nette : GHOST dispose d’un socle logiciel ambitieux, notamment des contrôles d’accès, un journal signé, des mandats, une console, des moteurs d’audit et plusieurs briques Blue. L’audit n’a cependant pas démontré une couverture de production de bout en bout ni une validation indépendante à l’échelle. L’agent endpoint reste limité, des connecteurs peuvent perdre leur continuité, des actions Blue n’ont pas encore d’exécuteur réel par défaut, et la CI du commit audité était rouge sans journaux disponibles pour établir la cause. Le travail prioritaire consiste donc à rendre les preuves, capteurs et réponses fiables avant d’élargir la promesse commerciale.

**Vision proposée :** GHOST doit devenir un centre de confiance opérationnel qui relie les actifs, identités, logiciels, données, événements et décisions de sécurité en une chaîne vérifiable. Il doit aider une équipe à savoir ce qui existe, ce qui est exposé, ce qui se passe, pourquoi c’est important, quelle action est autorisée, si elle a réussi et comment revenir à un état sain.

« Le meilleur » n’est pas un état qu’on peut déclarer à l’avance. Il doit être démontré dans un segment choisi par des résultats publics, des pilotes, des évaluations indépendantes et des engagements de qualité. L’ambition reste large ; la première promesse doit être focalisée et prouvée.

## 2. Principes de conception non négociables

1. **La vérité avant le tableau de bord.** Une source muette, en retard ou en erreur n’est jamais présentée comme couverte.
2. **La preuve accompagne chaque conclusion.** Une alerte, un score, une recommandation et une action renvoient aux événements, règles, versions, heures et actifs qui les justifient.
3. **Refus sûr et reprise explicite.** Si le journal, la politique, l’approbation ou l’intégrité d’une entrée ne peut pas être vérifié, une action à risque ne s’exécute pas. La panne est visible et récupérable.
4. **Automatisation graduelle.** Simulation, approbation, action bornée et automatisation complète sont des modes distincts, configurables par organisation, actif et action.
5. **Interopérabilité d’abord.** GHOST s’intègre aux EDR, IdP, SIEM, pare-feu, cloud et outils ITSM existants avant de tenter de les remplacer.
6. **Minimisation et contrôle des données.** Collecter le nécessaire, expliquer pourquoi, permettre rétention et suppression et protéger les secrets.
7. **Sécurité mesurée.** Les taux de détection, pertes, faux positifs, disponibilité et efficacité des réponses ont des méthodes de calcul versionnées.
8. **Données ouvertes et exportables.** L’utilisateur peut récupérer ses événements, preuves, règles, rapports et décisions dans des formats documentés.
9. **Compatibilité et réversibilité.** Agents, connecteurs et schémas supportent une mise à niveau progressive, un retour arrière et l’export.
10. **Pas de revendication sans preuve.** Une fonction expérimentale, un prototype ou une simulation est étiqueté comme tel dans le produit et la documentation.

## 3. Périmètre de la plateforme cible

GHOST doit raisonner sur un graphe de ressources, et non seulement sur une liste d’alertes. Les objets de première classe seront : organisation, tenant, site, actif, appareil, identité, compte de service, application, workload cloud, certificat, clé, logiciel, vulnérabilité, événement, indicateur, alerte, incident, preuve, politique, mandat, action, approbation et tâche de remédiation.

Chaque objet doit avoir un identifiant stable, des alias, un propriétaire, une criticité, des relations, une première et dernière observation, une source, une confiance dans l’attribution et un historique. Les changements d’identité ou d’adresse IP ne doivent pas créer de faux actifs ni fusionner par erreur des machines différentes.

### Domaines de couverture

- Gouvernance, risque, fournisseurs et préparation opérationnelle.
- Inventaire de parc, réseau, cloud, SaaS, logiciels et dépendances.
- Endpoint : prévention, antivirus, contrôle d’intégrité, événements système et comportements.
- Identité : annuaire, authentification, privilèges, sessions, MFA, comptes de service et secrets.
- Réseau : DNS, proxy, pare-feu, VPN, flux, segmentation et équipements de sécurité.
- Messagerie et collaboration : phishing, pièces jointes, partage, OAuth et règles de transfert.
- Applications, API, bases, données sensibles et chaîne de livraison logicielle.
- Vulnérabilités, configuration, exposition externe et posture cloud.
- Détection, investigation, chasse, réponse, récupération et preuve d’audit.
- Confiance numérique : certificats, clés, signatures, identité des workloads, SBOM, provenance et intégrité des artefacts.

Le NIST CSF 2.0 peut servir de cadre d’organisation des résultats (Govern, Identify, Protect, Detect, Respond, Recover). ATT&CK permet de cartographier des comportements adverses. Aucun de ces cadres ne certifie à lui seul la qualité de GHOST ; ils servent à structurer la couverture et les tests. Références officielles : [NIST CSF 2.0](https://csrc.nist.gov/glossary/term/csf_function), [MITRE ATT&CK Enterprise](https://attack.mitre.org/).

## 4. Architecture cible

### 4.1 Plans séparés

**Plan de données :** reçoit les événements des agents et connecteurs, valide leur schéma, horodate, déduplique, enrichit, conserve et transmet au moteur de détection. Il doit fonctionner même si l’interface est indisponible.

**Plan de contrôle :** identités, rôles, politiques, périmètres, mandats, approbations, déploiement des agents, configuration des connecteurs et réponse. Tout changement est versionné et audité.

**Plan d’investigation :** incidents, relations entre actifs, chronologie, preuves, notes, décisions, tâches, commentaires et requêtes de chasse.

**Plan de confiance :** identité de la plateforme et des agents, certificats, clés, signatures de code, provenance, SBOM, rotation et révocation.

### 4.2 Flux attendu

```text
Agents / API fournisseurs / Syslog / Cloud / Import
             ↓ validation, identité, horodatage, déduplication
        Bus d’événements + file durable + contrôle de pertes
             ↓ normalisation avec schéma versionné
     Stockage brut immuable + index analytique + catalogue d’actifs
             ↓ enrichissement, règles, corrélation, scoring explicable
       Détections → Alertes → Incidents → Enquêtes et preuves
             ↓ politique + autorisation + approbation si requise
         Action via connecteur → vérification → rollback / reprise
             ↓
        Journal de décision et export client vérifiable
```

Les événements originaux ne doivent pas être remplacés par une normalisation destructive. Conserver une référence à la donnée reçue et sa transformation, avec règles de rétention. Utiliser un modèle commun tel qu’OCSF seulement avec validation contre la version publiée du schéma et conserver les champs fournisseur utiles.

### 4.3 Résilience et isolation

- Déploiement mono-client isolé au début ; architecture tenant explicite avant offre MSSP/SaaS multi-tenant.
- TLS mutuel pour agents et services, rotation de certificats, révocation et bootstrap contrôlé.
- File persistante bornée, chiffrement au repos, quotas et backpressure ; alerte avant saturation.
- Idempotence par source et identifiant d’événement ; reprise après interruption sans perte silencieuse.
- Sauvegarde chiffrée, restauration vérifiée, réplication selon l’offre, migration avec compatibilité de schéma.
- Séparation des secrets par tenant, accès support limité et audité.
- Mode dégradé défini : consultation peut rester disponible, mais action risquée refusée si les dépendances de décision ne sont pas vérifiables.

## 5. Programme de réalisation complet

Les étapes sont ordonnées par dépendance. Ne pas ouvrir une automatisation à risque avant d’avoir un journal fiable, un périmètre exact et une vérification post-action.

### Étape 0 — Gouvernance du programme et mesure de départ

**À faire**
- Nommer un responsable produit, un responsable sécurité/architecture et un responsable de chaque chantier.
- Geler le commit audité comme baseline ; relever l’état des tests, docs, workflows et couverture.
- Créer un registre de capacités avec colonnes : état (existant, incomplet, expérimental, absent), composant, risque, dépendance, propriétaire, version cible, critères de sortie et preuve.
- Définir un segment de lancement : par exemple entreprises européennes avec SOC réduit, environnement hybride Linux/Windows, Microsoft Entra et EDR existant.
- Définir les exigences de résidence, rétention, taille de parc, SLA et modèle d’installation pour ce segment.

**Livrables** : vision validée, profil client, registre de capacités, modèle de menace, critères de succès mesurables.

**Sortie** : chaque promesse de la page produit a un statut et un test associé.

### Étape 1 — Fiabilité de la livraison et des preuves

**Chantiers**
1. Rendre la CI verte sur Linux pour `go test ./...`, `go vet`, compilation, race detector sur les paquets pris en charge et tests de build reproductible. Ajouter jobs Windows/macOS séparés pour le code réellement supporté.
2. Diagnostiquer le workflow GitHub actuellement rouge et ajouter conservation des logs, résumé d’échec lisible et propriétaire d’alerte.
3. Supprimer les erreurs ignorées dans les chemins critiques. Les fonctions d’agent renvoient résultat et erreur ; une détection ne disparaît ni du journal ni de l’outbox.
4. Construire un outbox local durable : identifiant d’événement, tentative, accusé de réception serveur, retry borné, déduplication. Compter précisément les pertes et erreurs.
5. Ajouter tests de panne : disque plein, journal verrouillé/corrompu, réseau interrompu, redémarrage pendant envoi, horloge incorrecte et clé expirée.
6. Signer les binaires et paquets de mise à jour ; produire SBOM, provenance de build et notes de sécurité. Définir la révocation d’une version compromise.

**Sortie** : CI verte pendant 30 jours de changements normaux, tests de panne répétables, journal/outbox démontrés sans perte silencieuse.

### Étape 2 — Inventaire exact et couverture déclarée

Construire un catalogue d’actifs unifié : endpoint, VM, conteneur, compte cloud, identité, application, workload cloud, certificat, domaine, dépôt logiciel et base de données. Dédupliquer par plusieurs attributs stables, donner une confiance de rapprochement et permettre la correction manuelle avec journal.

Pour chaque actif afficher : propriétaire, criticité, environnement, exposition, sources qui l’observent, dernière vue, agents/version, vulnérabilités, identités associées, dépendances et données traitées. Représenter l’incertitude ; ne pas transformer une découverte réseau en identité certaine.

**Configuration client nécessaire** : import initial CMDB/annuaire/cloud, tags de production, propriétaires, plages autorisées, actifs critiques et exclusions justifiées. Alerter sur un actif inconnu, un agent hors ligne et une source vieillissante.

**Sortie** : pour un périmètre pilote, taux d’actifs rapprochés, inconnus et silencieux mesuré ; l’interface indique la fraîcheur et la provenance.

### Étape 3 — Agents endpoint et intégrité

Élargir l’agent actuel par une architecture modulaire et des collecteurs spécifiques OS : inventaire matériel/logiciel, processus et parent/enfant, chargement et signature de modules, fichiers importants, tâches planifiées/services, authentification locale et connexions réseau. Prioriser les événements exploitables et minimiser les données personnelles.

**Agent minimum de production**
- identité machine robuste et certificat court, renouvelable et révocable ;
- démarrage sécurisé du service et contrôle anti-altération proportionné ;
- mises à jour signées, canary, retour arrière et canal de support ;
- file locale chiffrée et limitée avec mesure du retard ;
- heartbeat et santé (version, dernière collecte, CPU, mémoire, erreurs) ;
- configuration signée, versionnée et retour à la dernière politique valide ;
- protection du journal local, rotation et limites de disque ;
- désinstallation/révocation explicite et visible ;
- mode collecte seule pour le pilote avant action.

Éviter de prétendre remplacer un EDR établi tant que les capteurs noyau/OS, la prévention et le tamper protection n’ont pas été conçus et validés indépendamment. Au début, intégrer l’EDR client et utiliser GHOST pour réunir ses preuves avec les autres domaines.

**Sortie** : matrice OS/version supportée, test de mise à jour/reprise, benchmarks CPU/RAM, latence de collecte et résistance à la perte réseau.

### Étape 4 — Connecteurs, normalisation et qualité de données

Construire un SDK de connecteur avec identité, permissions minimales, pagination/checkpoint, rate limits, reprise, healthcheck, métriques, version d’API et contrat de schéma. Chaque connecteur déclare ses événements pris en charge et ses limitations.

**Priorités de sources selon le segment**
- Microsoft Entra ID / Microsoft 365 / Defender ;
- Active Directory et Windows Event Forwarding ;
- Linux audit/journald et syslog ;
- pare-feu, DNS, VPN, proxy ;
- AWS, Azure et GCP selon la demande pilote ;
- EDR tiers, ticketing/ITSM et CMDB ;
- messagerie et applications critiques.

Établir un pipeline de validation de schéma, quarantaine des événements invalides, compatibilité rétroactive et tableaux de retard. La documentation OCSF décrit un schéma commun : utiliser les validations officielles et exposer les extensions plutôt que déclarer une conformité sans tests.

**Sortie** : coupure 24 h puis reprise, rotation de journaux, quotas API, doublons, événements mal formés et changement de version fournisseur sont testés avec résultat visible.

### Étape 5 — Détection, corrélation et chasse

Mettre les règles dans un dépôt versionné avec revue obligatoire, tests positifs/négatifs, données de replay, version minimum de schéma et expiration/révision. Les règles doivent exprimer la source nécessaire, les champs utilisés, le seuil, la fenêtre, les exclusions, l’explication analyste et le niveau de confiance.

**Moteur de détection**
- détection en flux et recherche historique ;
- corrélation entité/temps entre identité, endpoint, réseau, cloud, mail et application ;
- regroupement alertes vers incidents sans masquer les événements d’origine ;
- suppression du bruit versionnée et auditée ;
- détection d’absence de télémétrie et d’altération des sources ;
- règles comportementales et signaux de menace avec date d’expiration ;
- chasse par requêtes avec limites de coût et journal d’accès ;
- explicabilité des scores et possibilité d’examiner les facteurs.

**Validation** : maintenir un corpus interne contrôlé et des scénarios de lab inspirés d’ATT&CK. Mesurer precision, recall, faux positifs, délai, couverture de source et effet d’une mise à jour. Ne pas utiliser la seule couverture ATT&CK comme score commercial.

**Sortie** : rapports de résultats reproductibles, règle par règle et version par version ; analystes pilotes capables de comprendre une alerte à partir de ses preuves.

### Étape 6 — Incident, enquête et workflow SOC

Chaque incident doit contenir résumé, priorité justifiée, chronologie unifiée, entités touchées, blast radius estimé, preuves source, hypothèses, éléments contradictoires, actions possibles, propriétaire, SLA, statut et journal d’activité.

Ajouter tâches, commentaires, assignation, fusion/scission d’incidents, recherche globale, export de preuve, rôles SOC, liens vers EDR/IdP/ITSM et procédures d’escalade. Un assistant IA peut résumer et proposer des requêtes, mais chaque affirmation doit pointer vers des preuves consultables ; aucune action risquée ne doit être exécutée sur la seule sortie d’un modèle.

**Sortie** : tests utilisateur avec analyste L1/L2, mesure temps de triage et enquête, audit des accès et conservation des preuves.

### Étape 7 — Réponse sûre et automatisation gouvernée

Mettre en œuvre un registre d’actions : isoler appareil, tuer processus, quarantaine fichier, révoquer session, désactiver compte, retirer privilège, bloquer domaine/IP, désactiver clé/API, désactiver règle dangereuse et ouvrir ticket.

Chaque action passe par les états : proposée → prévisualisée → autorisée → approuvée si nécessaire → envoyée → confirmée par le système cible → surveillée → terminée ou annulée. Les échecs et timeouts sont explicites.

**Garde-fous**
- dry-run par défaut ;
- politique par type d’actif, criticité et environnement ;
- double approbation cryptographique pour actions à fort impact ;
- validité courte, idempotence, nonce anti-rejeu et cible/digest liés à la décision ;
- vérification après action depuis le système d’origine ;
- expiration automatique des blocages temporaires ;
- liste de comptes et infrastructures protégés des actions automatiques ;
- limites de débit et déploiement canary ;
- procédure de restauration et arrêt d’urgence testé ;
- audit signé indépendant du service qui exécute.

Commencer par des actions réversibles de faible risque dans un bac à sable et un mode approbation humaine. Automatiser uniquement après preuve de précision et validation du client. Les suites existantes distinguent actions automatiques et actions en attente d’approbation ; GHOST doit proposer le même contrôle et une vérification post-action explicite. [Microsoft AIR](https://learn.microsoft.com/en-us/defender-xdr/m365d-autoir), [centre d’actions](https://learn.microsoft.com/en-us/microsoft-365/security/defender/m365d-action-center).

### Étape 8 — Vulnérabilités, posture et remédiation

Relier inventaire, SBOM, versions, advisories, exposition, exploitabilité, criticité métier, contrôles compensatoires et statut de correction. Prioriser par risque expliqué, pas uniquement CVSS. Afficher la source et la date de chaque renseignement vulnérabilité.

**Workflow** : nouveau constat → validation → propriétaire → échéance selon risque → correction ou acceptation motivée → retest automatique → clôture avec preuve. Connecter scanners existants et systèmes ITSM pour éviter les doubles inventaires. Inclure gestion des exceptions, actifs impossibles à corriger et fin de support.

**Sortie** : temps de correction par sévérité, taux de retest confirmé, vulnérabilités réouvertes et risque résiduel.

### Étape 9 — Confiance numérique différenciante

Ce domaine peut distinguer GHOST s’il fournit des preuves utiles, pas seulement un tableau de conformité.

1. **Certificats et PKI** : inventaire interne/externe, propriétaire, chaîne, usages, expiration, algorithmes, révocation et dépendances ; alertes avec période d’action et preuve de renouvellement.
2. **Identité de workload** : attestations pour agents, services, conteneurs et jobs CI ; rotation d’identifiants éphémères et détection des secrets statiques.
3. **Intégrité logicielle** : SBOM pour builds et runtime, provenance signée, comparaison entre artefact approuvé et artefact déployé, vulnérabilités transitoires et dépendances abandonnées.
4. **Chaîne de build** : identité du workflow, attestations, contrôle des actions/plugins tiers, séparation des rôles et journal de publication.
5. **Confiance des données** : classification, localisation, flux vers tiers, clés de chiffrement, politiques de rétention et preuve de suppression.
6. **Transparence** : journal d’audit append-only exportable, signatures vérifiables hors ligne et preuves d’intégrité périodiques.
7. **Résilience aux algorithmes futurs** : inventaire des usages cryptographiques et dépendances, capacité à renouveler les certificats et à migrer les algorithmes quand les normes évoluent. Éviter les promesses prématurées ; suivre les publications normatives et valider par cryptographes.

**Différenciation concrète** : créer une « fiche de confiance vérifiable » par actif ou service qui relie identité, propriétaire, logiciel réellement observé, provenance du build, certificat, exposition, événements, vulnérabilités et actions de réponse. Elle doit donner les sources, dates, confiance et trous de preuve. Cette vue transverse est plus durable qu’un score opaque.

### Étape 10 — Audit et gouvernance intégrés

Créer des profils contrôlables pour NIST CSF 2.0, ISO 27001, NIS2 et exigences sectorielles, avec version et juridiction. Pour chaque contrôle, rattacher : preuve technique, propriétaire, date, période couverte, source, statut, commentaire et lacune. Distinguer « preuve observée », « déclaration utilisateur », « import tiers » et « estimation ».

Les rapports doivent pouvoir être reproduits à une date donnée et inclure limites, couverture, sources absentes et exceptions. La conformité n’est pas une garantie de sécurité. Prévoir approbation de politique, revue périodique d’accès, fournisseurs et gestion d’incidents.

### Étape 11 — Sécurité produit, assurance et exploitation

- Threat model par composant et flux de données ; abuse cases pour agent, console, relay, tenant, signature et mise à jour.
- Revue indépendante de l’authentification, des signatures, du journal et des actions de réponse.
- Tests d’intrusion périodiques de l’API/console et audit des dépendances.
- Programme de divulgation coordonnée et gestion de CVE.
- Secrets dans KMS/HSM pour signatures de release et opérateurs ; séparation des clés de données, tenant, agent et audit.
- SBOM, provenance de build, scanning dépendances, contrôle de licences, build reproductible et publication d’avis de sécurité.
- Plan de sauvegarde/restauration testé, objectifs RPO/RTO, upgrades, rollback, surveillance et astreinte.
- Politique de données, résidence, rétention, effacement, accès support et notification d’incident.
- Audit externe et qualifications du marché visé avant toute revendication réglementaire.

### Étape 12 — Préparation d’échelle et modèle commercial

Décider délibérément entre appliance par client, service SaaS, hybride ou MSSP. Chacun exige isolation, exploitation et support différents. Avant multi-tenant : modèle d’autorisation tenant central, tests d’isolation croisée, quotas, clés séparées, export/suppression, facturation et audit administratif.

Publier des éditions qui n’obscurcissent pas les limites : Community/Lab, Team, Enterprise ou MSSP selon stratégie. Les fonctions critiques de sécurité et d’export ne doivent pas devenir ambiguës. Documenter tailles testées, sources supportées, matrice de responsabilité et SLA.

## 6. Configuration de référence d’un client pilote

### Phase A — Préparation
- Définir sponsor, responsable sécurité, administrateurs, analystes et astreinte.
- Choisir 50–200 actifs représentatifs et non critiques pour la première vague, avec un jeu de lab séparé.
- Documenter périmètre autorisé, données collectées, région et rétention.
- Créer comptes nominatifs SSO/MFA, rôles à privilèges minimaux et comptes break-glass contrôlés.
- Enregistrer sources et permissions minimales ; stocker les secrets dans le coffre client.

### Phase B — Observation seule
- Connecter identité, endpoints, réseau et cloud prioritaires.
- Vérifier événements test, retard, propriétaire, actif rapproché et métriques de perte.
- Laisser les actions en mode simulation ; calibrer les règles avec l’analyste.
- Vérifier le journal, export, sauvegarde et restore.

### Phase C — Réponse supervisée
- Autoriser une action réversible sur un groupe de test.
- Exiger prévisualisation et approbation ; vérifier état final auprès de l’API cible.
- Tester timeout, duplicate, clé révoquée, cible modifiée, rollback et stop d’urgence.
- N’activer une automatisation limitée qu’après revue du client et critères de qualité satisfaits.

### Phase D — Extension
- Étendre par groupes et sources avec fenêtre de changement.
- Suivre couverture, latence, pertes, coûts et expérience analyste.
- Organiser revue mensuelle des règles, accès, exceptions et objectifs.

## 7. Critères de qualité et tableau de bord produit

Ne publiez pas un score global unique qui masque les inconnues. Fournir des mesures définies, par environnement et période.

| Mesure | Définition à figer | Condition de lancement initiale proposée |
|---|---|---|
| Fraîcheur des sources | Part des sources sous le délai de fraîcheur défini par client | Aucune source silencieuse présentée comme active ; alarme de retard testée. |
| Perte d’événements | Événements confirmés source mais non confirmés ingestion / total, quand la source permet de le calculer | Compteur et alerte validés par coupure/reprise ; pas de perte silencieuse. |
| Latence détection | Temps événement source → alerte, par source et scénario | Objectif établi par profil de client après benchmark ; P50/P95 visibles. |
| Précision / rappel | Résultats sur corpus versionné, avec échantillon et méthode | Publication des résultats et limites avant revendication de couverture. |
| Réponse vérifiée | Actions confirmées par système cible / actions envoyées | Chaque intégration distingue envoyé, confirmé, échoué et annulé. |
| Disponibilité | Définition précise du service, fenêtre et exclusions | SLO de pilote convenu ; incident et maintenance mesurés. |
| Temps de triage | Première alerte à classification initiale | Mesuré en test utilisateur, segmenté par expérience analyste. |
| Retest remédiation | Corrections revalidées / corrections annoncées | Pas de clôture automatique sans preuve de retest ou motif. |

Les seuils chiffrés doivent être définis avec les pilotes selon le secteur et le coût opérationnel ; ne pas inventer des résultats en l’absence de données. Publier une fiche de benchmark reproductible, comprenant version de GHOST, matériel, volumes, sources, scénarios, exclusions et limites.

## 8. Différenciation pour concurrencer et anticiper

Les grandes plateformes ont déjà des capacités de corrélation, investigation et réponse, ainsi qu’un vaste écosystème de sources. GHOST ne les dépassera pas en copiant une liste de fonctions. Il peut choisir quelques avantages difficiles à ajouter à des produits historiques :

### A. Preuve de sécurité vérifiable de bout en bout
Chaque constat peut remonter à sa source, chaque transformation et règle sont versionnées, chaque décision et action signées, chaque résultat confirmé par le système cible. L’utilisateur peut exporter et vérifier cette chaîne hors ligne.

### B. Couverture honnête et quantifiée
La plateforme montre non seulement les détections, mais aussi ce qu’elle ne voit pas : sources absentes, agents en retard, journaux incomplets, capteurs insuffisants et hypothèses. Cette transparence aide les clients à piloter le risque réel.

### C. Réponse sûre avec preuve de retour à l’état normal
Les actions ont une portée bornée, un mode aperçu, une autorisation contextualisée, un rollback et une confirmation. Une politique peut autoriser une action sur un serveur test et l’interdire sur un actif critique.

### D. Graphe de confiance numérique vivant
Relier certificat, identité de service, code source, build, SBOM, artefact, workload déployé, propriétaire, données accessibles et incidents. Alerter quand une chaîne de confiance se brise ou qu’un artefact déployé ne correspond plus à celui approuvé.

### E. Copilote d’investigation ancré dans les preuves
Permettre des questions en langage naturel, génération de requêtes, résumé de chronologie et proposition de prochaines étapes. Chaque réponse cite événements et règles ; indiquer l’incertitude, protéger les données par tenant et interdire l’exécution autonome d’actions sensibles. Mesurer hallucinations, omissions et fuite inter-tenant avant usage.

### F. Tests continus de capacité défensive
Un bac à sable privé exécute périodiquement des scénarios bénins sur les sources connectées et mesure si l’agent, le connecteur, la règle et le workflow répondent. Les résultats servent à détecter une régression de couverture sans lancer de techniques dangereuses sur la production.

### G. Préparation aux ruptures cryptographiques
Inventorier certificats, algorithmes et dépendances, associer propriétaires et périodes de renouvellement, simuler le coût d’une migration et suivre les standards publiés. Préparer la crypto-agilité sans déployer prématurément un mécanisme non validé.

Ces axes sont des paris produit, pas des capacités existantes. Les mettre derrière des prototypes évalués avec des clients, puis ne les industrialiser qu’après validation de l’utilité, des risques et de la charge d’exploitation.

## 9. Organisation et responsabilités

Même une petite équipe doit couvrir explicitement les rôles suivants, parfois cumulés :

- **Produit / recherche utilisateur** : segment, parcours, priorités, critères d’acceptation.
- **Architecture / sécurité produit** : modèle de menace, isolation, signatures, politiques, revue de conception.
- **Agent / endpoint** : collecte OS, mises à jour, résilience, performance et intégrité.
- **Connecteurs / données** : intégrations, schémas, files, qualité et compatibilité.
- **Détection / threat research** : règles, corpus, ATT&CK, simulation et métriques.
- **SOC / réponse** : investigation, workflows, actions, playbooks et intégration ITSM.
- **SRE / release** : CI/CD, disponibilité, capacité, backup, alertes et astreinte.
- **Assurance / conformité** : privacy, contrats, preuves, audits et qualifications ciblées.
- **Design / accessibilité** : interface analyste et direction, densité et efficacité des tâches.

La feuille de route est bloquée si une capacité n’a ni propriétaire, ni test, ni plan de support en production.

## 10. Jalons de livraison proposés

Les durées sont des ordres de grandeur, pas des dates promises ; elles dépendent de la taille de l’équipe et des décisions d’architecture.

| Jalon | Fenêtre indicative | Résultat vérifiable |
|---|---|---|
| M0 Fiabilité | 0–6 semaines | CI cible verte, journal/outbox robustes, documentation et état des fonctions réconciliés. |
| M1 Pilote instrumenté | 1–3 mois | Inventaire, premières sources réelles, santé/perte/latence, collecte seule, dashboard de couverture. |
| M2 SOC utilisable | 3–5 mois | Incidents corrélés, recherche, preuves, assignation, corpus replay et mesures de qualité. |
| M3 Réponse supervisée | 4–7 mois | Trois intégrations sandbox, workflow d’approbation, vérification, expiration et rollback testés. |
| M4 Confiance logicielle | 6–9 mois | Certificats, SBOM/provenance, secrets et chaîne de build reliés aux actifs et preuves. |
| M5 Préparation entreprise | 9–15 mois | HA/restore, isolation validée, support, sécurité externe, SLO, dossier d’assurance. |
| M6 Différenciation avancée | 12–24 mois | Graphe de confiance, assurance continue et copilote probant évalués sur pilotes. |

Ne pas ouvrir M3 si la collecte de M1 perd des événements sans alerte. Ne pas commercialiser M5 avant test indépendant d’isolation et exercice de restauration.

## 11. Gestion des risques du programme

| Risque | Mesure préventive | Signal d’alerte |
|---|---|---|
| Trop de périmètre et retard | Segment d’entrée et score de priorité client | Beaucoup de modules, aucun pilote répétable. |
| Faux sentiment de sécurité | Couverture et fraîcheur visibles ; limites dans rapports | Actifs sans télémétrie affichés « protégés ». |
| Actions nuisibles | Dry-run, RBAC, double validation, canary, rollback | Action envoyée sans confirmation ou impact non borné. |
| Dette de connecteurs | SDK, contrat de version, tests fournisseurs | Fixes ponctuels et ruptures récurrentes d’API. |
| Fuite de données sensibles | Minimisation, chiffrement, tenant tests, rétention | Données non classées ou accès support invisible. |
| Dépendance à un fournisseur | Abstraction de schéma, export ouvert, multi-sources | Détection essentielle dépendant d’un seul feed. |
| IA trompeuse | Réponses ancrées, citation preuve, revue humaine | Résumé impossible à relier à un événement. |
| Échelle non maîtrisée | Bench, limites, quotas, backpressure | Retards augmentent sans alerte avant saturation. |
| Réclamation marketing excessive | Validation des claims par sécurité et produit | « Détecte tout » sans benchmark vérifiable. |

## 12. Ce qu’il ne faut pas faire

- Ne pas développer simultanément un antivirus complet, un EDR complet, un SIEM, un scanner web universel et un GRC exhaustif sans équipe et validation correspondantes.
- Ne pas activer des actions automatiques sur les systèmes de production comme démonstration commerciale.
- Ne pas traiter ATT&CK, CVSS, un score d’IA ou un rapport conformité comme preuve que le client est protégé.
- Ne pas masquer les limites de données ou les composants simulés dans l’interface.
- Ne pas ajouter de connecteur sans tests de reprise, compatibilité, permissions et qualité.
- Ne pas annoncer de certification, qualification ou niveau de détection avant audit et mesure correspondant.
- Ne pas laisser les clés de signature ou d’approbation dans le même périmètre que le service web qui relaie une action.

## 13. Les dix premières actions à lancer

1. Créer le registre des capacités et fixer le segment pilote.
2. Obtenir une CI Linux verte et analyser intégralement le workflow rouge.
3. Corriger les erreurs silencieuses d’écriture au journal dans l’agent AV.
4. Concevoir l’outbox persistante avec accusé de réception et test de coupure.
5. Ajouter tableau de fraîcheur, erreurs, retard, perte et santé par source.
6. Définir modèle commun d’actif et de preuve avec identité et provenance.
7. Sélectionner 5–10 scénarios Blue de lab pour le premier corpus de replay.
8. Brancher 2–3 sources du segment cible dans un pilote collecte seule.
9. Construire le modèle de réponse avec aperçu, approbation, confirmation et rollback avant executor réel.
10. Faire relire par une personne indépendante le threat model de la console, des mandats, signatures et mises à jour.

## 14. Comment suivre ce document

Créer un backlog par chantier. Chaque ticket doit contenir : problème utilisateur, menace ou résultat visé, état actuel dans la révision, proposition, dépendances, critères d’acceptation, test automatique, métrique de production, documentation et propriétaire. Découper le travail en lots livrables de deux à quatre semaines. À chaque revue, noter ce qui a été réellement prouvé, les limites restantes, les décisions et le prochain objectif.

Pour chaque version, publier une fiche : capacités incluses, OS/sources supportés, limites connues, changements de schéma, impact sur données, migration, rollback, vulnérabilités corrigées, SBOM et résultats des tests. Garder l’audit de départ comme baseline et répéter les mêmes tests pour démontrer le progrès.

## 15. Références de travail

Les sources suivantes servent de repères officiels pour organiser la couverture et les parcours ; elles ne signifient pas que GHOST possède déjà ces capacités.

- NIST CSF 2.0 définit six fonctions de cybersécurité : [Gouverner, Identifier, Protéger, Détecter, Répondre, Récupérer](https://csrc.nist.gov/glossary/term/csf_function).
- MITRE ATT&CK décrit les comportements adverses Enterprise et évolue avec les observations : [matrice Enterprise](https://attack.mitre.org/). Le modèle historique de data sources a été déprécié à ATT&CK v18 : [page officielle des data sources](https://attack.mitre.org/datasources/).
- OCSF fournit un schéma ouvert de données de cybersécurité : [documentation du projet](https://ocsf.io/).
- Microsoft documente des investigations et remédiations, certaines automatiques et d’autres soumises à validation : [AIR XDR](https://learn.microsoft.com/en-us/defender-xdr/m365d-autoir), [Action Center](https://learn.microsoft.com/en-us/microsoft-365/security/defender/m365d-action-center).
- Microsoft documente les workflows de triage, investigation, confinement, récupération et amélioration : [planification de réponse aux incidents](https://learn.microsoft.com/en-us/defender-xdr/plan-incident-response).

## Conclusion

Pour concurrencer les acteurs établis, GHOST doit d’abord devenir une source de vérité fiable : inventaire exact, télémétrie fraîche, preuve vérifiable, détection mesurée et réponse confirmée. Ensuite, il peut se distinguer par une vue de confiance numérique qui relie identité, logiciel, build, certificat, données et action, et par une couverture transparente qui rend visibles les angles morts.

Le chemin le plus crédible est de choisir un segment, réussir des pilotes, publier les mesures et élargir les domaines un à un. Le but est de construire la plateforme la plus fiable et la plus utile pour ses clients dans les domaines où elle s’engage, pas de faire une promesse impossible à vérifier.
