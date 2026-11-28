# Audit technique et utilisateur de GHOST

**Dépôt :** `SamGhosted/SENTINEL`  
**Branche / révision locale :** `main` — `b6895c56d607e6aec10386cb699df82d2a801fa5`  
**Date de l’audit :** 28 novembre 2026  
**Périmètre :** dépôt complet, documentation, parcours décrits et implémentés, contrôles statiques, compilation et tests réalisables dans cet environnement Windows.  
**Nature :** audit de code et de préparation produit, sans déploiement chez un client ni test intrusif d’un système tiers.

## Synthèse exécutive

GHOST est un projet ambitieux qui réunit deux produits distincts : une plateforme Blue Team (collecte, détection, investigation, réponse et gouvernance) et un outil Red Team (évaluation sous mandat). Le dépôt a une profondeur technique réelle : moteur de politiques et mandats, journal d’audit signé, approbations hors ligne pour les niveaux élevés, plusieurs moteurs réseau, ingestion et stockage Blue, connecteurs, agents, console avec MFA/SSO/WebAuthn, imports de résultats et génération de rapports.

**Le constat central : le dépôt décrit une plateforme en construction avancée, mais ne démontre pas encore une solution de protection prête à rivaliser en production avec les plateformes XDR/SIEM et les scanners de sécurité établis.** Les plus grands écarts sont la validation avec des environnements clients réels, la couverture et qualité mesurées des détections, les capteurs endpoint limités, les intégrations de réponse effectivement opérationnelles, les parcours Red authentifiés et à impact contrôlé, et l’exploitation fiable à grande échelle.

Je classe les priorités de cette façon :

| Priorité | Constat | Risque produit |
|---|---|---|
| P0 | Les suites Go ne sont pas validées de bout en bout sur la plateforme cible ; CI HEAD est rouge sans logs explicatifs exploitables. | Impossible d’établir un niveau de fiabilité de livraison. |
| P1 | L’agent Blue ignore les erreurs d’écriture au journal avant d’émettre des événements. | Perte silencieuse de traçabilité, précisément lors d’une panne du stockage d’audit. |
| P1 | Les capacités agent et connecteurs ne démontrent pas encore une couverture endpoint/XDR complète ni des intégrations de réponse client prêtes à l’emploi. | Détection et confinement moins complets que les produits établis. |
| P1 | La couverture Red est principalement non authentifiée et encadrée par un catalogue restreint ; l’impact/exploitation et les identités/cloud sont incomplets. | Couverture trop faible pour un pentest récurrent complet. |
| P1 | Aucune validation avec un parc client représentatif, charge/soak, pertes, reprise et objectifs de service publiés n’a été démontrée par cet audit. | Risque de disponibilité, de bruit et de perte d’événements en production. |
| P2 | Documentation de déploiement et parcours utilisateur ne reflètent pas uniformément l’état récent de la console SSO/MFA. | Installation et vente difficiles, attentes client mal alignées. |
| P2 | Qualification externe, audit crypto indépendant, HSM/FIDO2 pour les clés opérateur et preuves de conformité produit restent à obtenir. | Frein pour les clients réglementés et grands comptes. |

## Méthode et limites

- Revue du dépôt cloné et des documents GHOST, notamment la console, le déploiement, le parcours client, les tests Blue, les connecteurs, la réponse Blue, la feuille de route Red et la liste de finalisation.
- Compilation Linux : `GOOS=linux GOARCH=amd64 go build ./...` **réussie**.
- Analyse statique Go : `GOOS=linux GOARCH=amd64 go vet ./...` **réussie**.
- Tests natifs Windows : plusieurs paquets passent, mais `go test ./...` **n’est pas une validation exploitable de la cible Linux**. Les échecs observés incluent des hypothèses POSIX sur les permissions, les fsync de répertoires, des tests Linux-only, des fixtures `/proc` et le nettoyage de descripteurs. Ils indiquent surtout qu’il faut exécuter les tests sur Linux/CI cible.
- Le test AV avec l’échantillon EICAR standard a été perturbé sur cet hôte Windows : le fichier de test semble avoir été intercepté par l’antivirus local et un test secondaire panique quand le résultat est vide. Le test isolé du détecteur intégré passe. Je ne traite donc pas cela comme une vulnérabilité de détection de GHOST.
- Le dernier workflow GitHub Actions observé pour HEAD est en échec, mais les journaux d’étapes n’étaient pas récupérables via le connecteur disponible. **La cause n’a pas été établie** ; le statut est un signal de release bloqué, pas le diagnostic d’un défaut précis.
- Aucun environnement client, domaine réel autorisé, tenant cloud, Active Directory, EDR tiers ou parc d’agents n’était disponible. Les essais de parcours client réels revendiqués dans la documentation sont rapportés comme documentation, non reproduits indépendamment ici.
- L’audit de code ne constitue ni une certification, ni un test de pénétration indépendant, ni une analyse exhaustive de chaque dépendance.

## Ce qui existe déjà et mérite d’être conservé

### Blue Team

- Pipeline de réception/normalisation d’événements, règles de détection, corrélation, alertes/cas et stockage avec séquences et contrôles d’intégrité.
- Plusieurs entrées de télémétrie et connecteurs documentés : syslog, journaux Windows/EDR et flux cloud selon le connecteur ; les documents décrivent des mécanismes de limites, files et refus en cas de configuration invalide.
- Console unifiée avec rôles admin/analyste/lecteur, bcrypt + TOTP, SSO OIDC/SAML, WebAuthn, cookie HttpOnly, protection CSRF, CSP et journalisation préalable des mutations dans les parcours concernés.
- Réponses Blue conçues autour d’un niveau de risque, d’approbations et d’un arrêt d’urgence ; les actions incluent blocage d’adresse, révocation de session, désactivation de compte et isolation d’hôte. Le mode sans executor ne réalise pas de confinement réel, ce qui est une limite explicite.
- Import de résultats et fonctions de conformité/rapport permettant un produit plus large qu’un simple collecteur d’alertes.

### Red Team

- Modèle de mandat et contrôles de périmètre/niveau, échéances et approbations renforcées pour les niveaux élevés.
- Catalogue de moteurs d’audit et de reconnaissance réseau, limites et garde-fous qui privilégient l’observation contrôlée.
- Parcours d’engagement avec preuve de contrôle du domaine dans le parcours auto-service documenté, et import de constats tiers.
- Plusieurs correctifs récents sont visibles dans l’historique de commits : approbations hors ligne L4/L5, parcours de réponse Blue et fixes du login de domaine. Le dépôt évolue activement ; ce rapport décrit l’état au commit ci-dessus.

## Constats techniques détaillés

### 1. Traçabilité de détection de l’agent AV — P1

Dans `ghost/internal/av/agent.go`, `Agent.report` ignore l’erreur de `Journal.Append`, puis continue à former et envoyer les lignes à Blue. `CheckIntegrity` ignore aussi les erreurs du journal et de l’envoi. Une panne, un disque plein, un journal verrouillé ou une erreur d’intégrité peut donc produire un signal Blue sans preuve locale correspondante, sans compteur d’échec retourné et sans état dégradé clair.

**Correction attendue :** journaliser chaque détection avec résultat vérifié avant l’envoi ; si le journal échoue, ne pas prétendre que le chemin est traçable, rendre l’échec visible, compter les événements retenus/perdus et appliquer une politique durable (file locale chiffrée ou arrêt contrôlé). Faire remonter l’erreur à l’appelant au lieu d’un `void` silencieux.

Exemple de forme, à adapter à l’API :

```go
func (a *Agent) report(ctx context.Context, ds []Detection) error {
    for _, d := range ds {
        if _, err := a.Journal.Append(ctx, detectionEvent(d)); err != nil {
            a.metrics.JournalFailures.Inc()
            return fmt.Errorf("journaliser la détection %s: %w", d.Path, err)
        }
    }
    return a.sendDetections(ds)
}
```

La politique de reprise doit ensuite garantir qu’une erreur sur un événement ne perde pas les suivants ; utiliser un outbox durable avec accusé de réception, identifiants stables et déduplication côté serveur.

### 2. Le capteur endpoint n’est pas encore un EDR complet — P1

L’agent AV inspecte des fichiers, parcourt des répertoires, surveille des changements et compare une base FIM. La surveillance des modifications s’appuie sur un `seen` en mémoire et l’horodatage de modification. Elle ne constitue pas une télémétrie comportementale persistante de processus, scripts, connexions réseau, chargements de modules, registre Windows ou événements système. Un redémarrage remet à zéro l’état de détection incrémental.

**À ajouter :** inventaire logiciel matériel avec version et source, événements processus/réseau/file/identité selon l’OS, tamper protection et mises à jour signées, gestion de versions d’agent, file persistante, santé/dernière vue, collecte avec confidentialité et politique de rétention explicites. Commencer par un agent Linux durci et un capteur Windows natif, avec matrice de couverture publiée.

### 3. Approbations de réponse et confiance de l’agent — P1, durcissement requis

Le format des commandes de `ghost/internal/av/signed.go` contient des approbations sous forme de noms et dates. `OpenOrder` vérifie la signature de la console puis compte deux noms d’approbateurs distincts du demandeur ; il ne vérifie pas lui-même de signatures cryptographiques distinctes pour ces approbations. Cela peut être acceptable si `ghostd` est l’unique autorité de validation et que l’agent fait confiance à sa clé. En revanche, l’agent ne peut pas indépendamment prouver que les deux approbateurs ont signé, en cas de compromission ou de mauvais usage de l’autorité console.

**À clarifier dans le modèle de menace :** soit prouver que seul un service de décision peut produire ce format et protéger sa clé dans HSM/KMS, soit inclure les approbations signées, leurs clés, rôles, mandat, demandeur, cible, digest, action et expiration dans le message signé puis les vérifier côté agent. Ajouter tests négatifs pour approbateur dupliqué, rôle insuffisant, clé révoquée, approbation expirée, cible modifiée et rejeu.

### 4. Connecteurs et continuité de collecte — P1/P2

La documentation Blue signale des pertes possibles de fin de fichier à la rotation/arrêt, des erreurs de connecteur qui ne repartent qu’au redémarrage, des compteurs remis à zéro au redémarrage et des flux réseau/syslog dépendant de la rétention amont. Il manque aussi des connecteurs dédiés à certaines sources cloud/identité et une preuve de compatibilité par version fournisseur.

**À ajouter :** checkpoints persistants, backoff avec jitter et circuit breaker, reprise sans doublons, métriques de débit/latence/pertes par source, alarmes sur retard de collecte, buffer local borné et chiffré, procédure de replay, tests de rotation et de coupure prolongée, contrat d’intégration/version supportée. Valider les sorties OCSF contre le schéma officiel et publier les écarts.

### 5. Réponse réelle et boucle de remédiation — P1

Le répondeur documenté est prudent : l’exécuteur par défaut ne fait pas d’action réelle, les actions de production nécessitent un executor client et des approbations. Cette sécurité est saine, mais le produit ne peut revendiquer une protection active compétitive tant que les connexions vers EDR, IAM, pare-feu, IdP et cloud ne sont pas industrialisées et testées en sandbox puis chez un client pilote.

**À ajouter :** intégrations versionnées, idempotence, vérification de l’état après action, rollback/expiration de confinement, approbation avec contexte, simulateur, mode aperçu, journal append-only, mécanisme stop global, et workflows de ticket/remédiation avec responsable, SLA, preuve de correction et retest. Garder « détecté », « recommandé », « approuvé », « exécuté », « confirmé » comme états distincts.

### 6. Couverture Red Team encore étroite — P1

Les documents de feuille de route et de finalisation rapportent une couverture limitée du catalogue ATT&CK, pas de collecteurs live complets AD/Entra/cloud, pas de preuve d’impact/exploitation contrôlée généralisée, pas de scanner authentifié de bout en bout et des moteurs de bases absents. Le parcours self-service public décrit essentiellement une évaluation L2, non authentifiée, limitée aux ports 80/443 et à un nombre restreint de cibles. Les benchmarks rapportés portent sur quelques familles de tests et ne remplacent pas un jeu représentatif indépendant.

**À ajouter :** scanner web authentifié avec gestion de session/SSO, crawl JS, API OpenAPI, environnements multi-rôles, preuves reproductibles sans exfiltration ; collecteurs identité/cloud en lecture seule ; support DB ; couverture réseau UDP et plages découpées ; preuves d’impact non destructives, quotas et environnement de lab ; rapports de couverture par technique et versions des jeux de règles. Ajouter un contrôle explicite de périmètre, propriété des cibles, fenêtre, débit et arrêt.

Burp documente un crawler piloté par navigateur et les parcours authentifiés, qui illustrent les attentes de couverture d’un scanner web moderne ([crawl](https://portswigger.net/burp/documentation/scanner/crawling), [scan authentifié](https://portswigger.net/burp/documentation/scanner/authenticated-scanning)). Pour GHOST, c’est une référence de maturité de parcours, pas une obligation de copier leur architecture.

### 7. Qualité de détection et opération SOC — P1

Les docs décrivent des règles et un mappage ATT&CK, mais les preuves accessibles ne démontrent pas un taux de faux positifs, un rappel sur télémétrie diverse, la qualité de corrélation multi-entités, ni les performances sous charge. Certains objectifs MTTD et métriques restent des objectifs ; les pertes sont comptées, mais pas toujours converties en taux et alertes de service.

**À ajouter :** corpus de télémétrie anonymisé, tests de replay versionnés, précision/rappel par source/règle, taux de bruit, latence P50/P95/P99, couverture MITRE datée, tests adversariaux simulés, règles de suppression avec audit, boucle de feedback analyste, détection de panne capteur et tableaux de santé. Publier la méthode, taille et limite des benchmarks.

Les plateformes établies mettent en avant incidents corrélés, chronologies, investigation automatique et confinement paramétrable ; GHOST doit démontrer les résultats par télémétrie et tests, plutôt que par seule présence d’une règle ([Microsoft Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/respond-first-incident-remediate), [attaque interrompue automatiquement](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption)). Elastic expose notamment l’évaluation de couverture et le cycle de tuning des règles ([détection Elastic](https://www.elastic.co/docs/solutions/security/detect-and-alert)).

### 8. Exploitation, déploiement et chaîne de livraison — P0/P1

Le dépôt a compilé et passé `vet` en cible Linux, mais les tests n’ont pas été exécutés dans un environnement Linux reproductible pour cet audit et le workflow HEAD est rouge sans diagnostic. Il faut rendre ce statut bloquant à la release. Les docs de déploiement signalent aussi l’absence de binaires signés/SBOM et d’auto-update mature. La disponibilité, upgrade/rollback, migration de schéma, sauvegarde/restauration et dimensionnement multi-tenant n’ont pas été démontrés.

**À ajouter :** CI Linux multi-architecture, tests intégration et E2E, race detector, fuzz ciblé, tests de reprise/crash, artefacts reproductibles signés, provenance/SLSA, SBOM SPDX/CycloneDX, scan de dépendances et politique de patch, release canary, rollback, schémas compatibles, test de restauration et exercice de compromission de build. Les tests Windows/macOS et les agents doivent être des jobs distincts sur runners appropriés.

### 9. Documentation et parcours utilisateurs — P2

La documentation de console décrit une interface 7 espaces avec MFA, OIDC/SAML, WebAuthn et des scénarios intégrés. D’autres documents de déploiement disent encore que l’authentification distante n’est pas implémentée et décrivent uniquement une console locale en lecture seule. Il existe bien deux parcours distincts : le serveur web local de `ghostd` et la console unifiée `ghost-console`; ils doivent être nommés et reliés sans ambiguïté. Les limites de mode simulé et les dépendances `ghostd` doivent être visibles avant l’installation.

**À ajouter :** matrice « capacité / commande / composant / rôle / mode réel ou simulé / version », guide de démarrage Linux et Windows, parcours d’onboarding guidé, jeux de démo, diagnostics collectables, modèle de licence et architecture tenant. Indiquer le statut des fonctions dans l’interface : disponible, lab, aperçu, en développement.

### 10. Assurance, sécurité et marché réglementé — P1/P2

Les documents recensent des prérequis externes encore en attente : audit cryptographique indépendant, gestion de clés opérateur par matériel, revue légale par juridiction et qualifications adaptées au marché visé. Les clients sensibles exigeront aussi politique de traitement des données, rétention, résidence, contrôle d’accès support, gestion d’incident fournisseur, SLA et preuves de développement sécurisé.

**À ajouter :** threat model public interne, audit indépendant du protocole de mandat/journal/signature, pentest de la console et API, revue supply-chain, politique divulgation vulnérabilités, processus CVE, DPA et dossier d’assurance. Ne pas revendiquer de qualification avant obtention formelle.

## Audit utilisateur : parcours et expérience

| Persona | Valeur actuelle | Friction / manque à résoudre |
|---|---|---|
| RSSI / direction | Vue de posture, rapports, risques, gouvernance et incidents. | Séparer mesures observées des estimations ; montrer date fraîcheur, périmètre couvert, preuves et niveau de confiance. |
| Analyste SOC | Alertes, recherche, supervision, enquête et actions. | Démontrer une vraie chronologie unifiée, contexte entité, pivot rapide, assignation/collaboration, réduction du bruit et intégrations SIEM/ticketing. |
| Admin plateforme | Console MFA/SSO et rôles, agent et connecteurs. | Installation/upgrade, backup, alertes de santé, gestion de parc, rotation secrets et compatibilités doivent être testés, pas seulement documentés. |
| Équipe Red Team | Mandat, campagne, approbations et résultats. | Le libre-service non authentifié couvre mal les applications modernes ; manque de couverture identité/cloud/DB, orchestration et retest de remédiation. |
| Client non spécialiste | Synthèse et rapports. | Clarifier « simulation » vs action réelle, ce qui a été testé/non testé, pourquoi un risque est prioritaire et le prochain geste concret. |

### Parcours à mesurer avant pilote

1. Installation propre, connexion SSO/MFA, configuration journal et sauvegarde, retour à l’état sain.
2. Ajout d’une source, coupure réseau, rotation de logs, reprise, mesure de pertes et alerte de santé.
3. Détection d’un événement de lab connu, enrichissement, triage, assignation, clôture avec motif.
4. Action Blue en mode aperçu, approbation double, exécution sandbox, vérification et rollback.
5. Engagement Red sur cible de lab, preuve de propriété, mandat, refus hors périmètre, arrêt d’urgence, export et retest.
6. Mise à niveau, redémarrage, restauration, migration et révocation de clé/compte.

Pour chaque parcours : taux de réussite, temps de réalisation, erreurs, demandes de support et résultat final. Inclure utilisateurs SOC et utilisateurs occasionnels dans des tests modérés.

## Positionnement concurrentiel et feuille de route

La comparaison ci-dessous s’appuie sur les capacités présentées dans les documentations officielles, pas sur des essais de produits concurrents. Defender XDR décrit corrélation et réponse inter-domaines ; Wazuh décrit l’inventaire agent et sa corrélation avec les données de vulnérabilité ; Rapid7 documente priorisation par risque et workflow de remédiation. Ces éléments créent un niveau d’attente élevé en Blue ([Defender XDR](https://learn.microsoft.com/en-us/defender-xdr/m365d-autoir), [Wazuh](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html), [Rapid7](https://docs.rapid7.com/insightvm/remediation-workflow/)).

### 0–30 jours : crédibilité de livraison

- Faire passer CI Linux cible sur HEAD ; corriger ou documenter chaque échec, rendre le badge/release cohérent.
- Corriger les erreurs de journal silencieuses dans l’agent, ajouter tests d’échec disque/journal/envoi.
- Unifier la documentation : distinguer `ghostd web` et `ghost-console`, mettre à jour auth et limites réelles.
- Générer SBOM et artefacts signés en pré-release ; publier matrice OS/architecture supportée.
- Ajouter métriques de pertes, retard, santé des sources, âge des dernières données.

### 1–3 mois : pilotes Blue et Red fiables

- Pilote 2–3 organisations, télémétrie anonymisée et critères d’acceptation convenus.
- Parc Linux réel, premier agent Windows défini, upgrade/rollback et tampon durable.
- Intégrations de réponse en sandbox pour un EDR, un IdP et un pare-feu, avec vérification post-action.
- Corpus de détections et de replay ; résultats précision/rappel/bruit/latence publiés.
- Parcours web authentifié (d’abord APIs et applications web), tests de non-régression et preuve d’impact sûre.
- Connecteurs Microsoft Entra / cloud prioritaires selon segment et demandes pilote.

### 3–6 mois : différenciation

- Corrélation incident/entités, gestion de cas et workflow ticketing/remédiation complet.
- Scoring métier qui combine exploitabilité, exposition, criticité de l’actif et contexte de menace, avec explication. Rapid7 fournit un exemple public de workflows de risque/remédiation à suivre comme référence ([risk strategy](https://docs.rapid7.com/insightvm/working-with-risk-strategies-to-analyze-threats/)).
- Couverture identité/cloud/DB et benchmark externe Red ; cartographie ATT&CK versionnée.
- Test de charge/soak, objectifs de disponibilité et limites d’échelle documentés.
- Audit indépendant du protocole d’approbation, du journal et de la console.

### 6–12 mois : préparation grands comptes

- Haute disponibilité, multi-tenant maîtrisé ou modèle MSSP explicite, résidence/rétention des données, contrôle fin des accès support.
- HSM/KMS et gestion du cycle de vie des clés ; séparation des fonctions de signature et d’administration.
- Intégrations ticketing/CMDB/ITSM, API stable, webhooks sécurisés et catalogue d’intégrations.
- Dossier d’assurance, SLA, support, qualification légale/réglementaire du marché choisi.

## Indicateurs de maturité à publier

- **Blue :** couverture de sources et fraîcheur, pertes et duplications, disponibilité ingestion, P95/P99 détection, rappel/précision par scénario, taux de faux positifs, temps de triage, action confirmée/rollback.
- **Agent :** taux de check-in, version, retard d’update, CPU/RAM/disque, redémarrages, événements en attente/perdus, état de protection contre altération.
- **Red :** taux de couverture par technique/cible, vérifications authentifiées, faux positifs vérifiés, temps de scan, respect du débit, arrêt d’urgence testé, retest après correction.
- **Produit :** activation, temps de première valeur, tâches terminées, abandon, support par parcours, satisfaction des analystes, incidents par version.

## Conclusion

GHOST a déjà un socle original et plusieurs contrôles de sécurité sérieux. Le travail prioritaire est maintenant de transformer les fonctions documentées en capacités opérationnelles mesurées et reproductibles. Le lancement compétitif devrait commencer par une promesse étroite mais démontrée : par exemple une Blue Team Linux/SOC avec quelques intégrations solides et une Red Team d’évaluation web/API sous mandat. Étendre ensuite la couverture à partir des pilotes et des métriques.

**Décision de maturité suggérée :** *prototype avancé / pilote contrôlé après correction CI et tests Linux*. Je ne recommanderais pas encore de le présenter comme une suite XDR/EDR ou pentest généraliste prête pour déploiement large.

## Sources de marché et références

- [Microsoft Defender XDR — répondre au premier incident](https://learn.microsoft.com/en-us/defender-xdr/respond-first-incident-remediate)
- [Microsoft Defender XDR — interruption automatique des attaques](https://learn.microsoft.com/en-us/defender-xdr/automatic-attack-disruption)
- [Microsoft Defender XDR — investigation automatisée](https://learn.microsoft.com/en-us/defender-xdr/m365d-autoir)
- [Elastic Security — détecter et alerter](https://www.elastic.co/docs/solutions/security/detect-and-alert)
- [Wazuh — fonctionnement de la détection de vulnérabilités](https://documentation.wazuh.com/current/user-manual/capabilities/vulnerability-detection/how-it-works.html)
- [Burp Scanner — crawl](https://portswigger.net/burp/documentation/scanner/crawling) et [authentification](https://portswigger.net/burp/documentation/scanner/authenticated-scanning)
- [Rapid7 InsightVM — stratégie de risque](https://docs.rapid7.com/insightvm/working-with-risk-strategies-to-analyze-threats/) et [workflow de remédiation](https://docs.rapid7.com/insightvm/remediation-workflow/)
- [MITRE ATT&CK Enterprise](https://attack.mitre.org/matrices/enterprise/) et [mise à jour v19.1, avril 2026](https://attack.mitre.org/resources/updates/updates-april-2026/)
