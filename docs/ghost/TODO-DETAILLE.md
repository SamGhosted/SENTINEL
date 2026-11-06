# GHOST — to-do détaillé (qui fait quoi, et comment)

*Complément de PLANNING.md. Pour chaque tâche : les sous-étapes, **qui la fait**
et **comment**. Rédigé en vocabulaire neutre.*

**Qui fait quoi (méthode D22)**
- **[LOCAL]** = fait ici, dans la session de coordination (Opus 5.5) : conception,
  spécifications, petites parties de code non conflictuelles, assemblage,
  fusions, lancement des outils.
- **[CLOUD]** = confié à **une seule** session cloud (Sonnet) par tranche, qui
  reçoit plusieurs tâches groupées et renvoie un seul retour.
- **[REVUE]** = une seule revue Opus 5.5 par tranche : vérifie, corrige,
  **complète** (D16), lance les outils (go vet, go test -race, staticcheck,
  gosec, govulncheck, fuzzing). Peut être faite en local si la tranche est
  petite, sinon en session dédiée.

Règle de fusion : rien dans `main` sans revue favorable + tests verts.

---

## Palier A — durcissement « prêt pour le laboratoire »

### A1. Isolation réseau des moteurs
Spéc déjà écrite : `ISOLATION.md`.
- **[LOCAL, fait]** Spécification (objectif, interface, repli, critères de test).
- **[CLOUD]** Implémenter le « lanceur de moteur » : exécuter chaque moteur dans
  un **processus enfant** sans accès réseau direct ; le parent résout + applique
  le contrôle d'adresse + **transfère la socket connectée** à l'enfant ; protocole
  parent↔enfant strict et borné ; adapter les 3 moteurs pour qu'ils reçoivent une
  socket au lieu d'ouvrir eux-mêmes ; repli documenté si les privilèges manquent
  (échec fermé en production).
- **[REVUE]** Vérifier qu'un moteur ne peut PAS ouvrir de connexion directe
  (test), que l'enfant n'a ni clé ni jeton brut ni registre, échec fermé si
  l'isolation échoue, non-régression des 3 moteurs.

### A2. Vérificateur d'approbation fort (préparation FIDO2)
- **[LOCAL]** Définir l'interface du vérificateur de signature d'approbation et
  comment les niveaux L4/L5 l'exigent (la clé matérielle réelle = externe, D19).
- **[CLOUD]** Implémenter un vérificateur logiciel (signatures d'approbation
  vérifiées cryptographiquement avec la bibliothèque standard), brancher dans le
  service d'approbation et le point de décision ; un authentifieur de test tient
  lieu de clé en attendant le matériel ; L4/L5 refusés si le vérificateur n'est
  pas présent.
- **[REVUE]** Confusions d'identité, rejeu de signature, L4/L5 toujours bloqués
  sans vérificateur réel, journalisation de la signature.

### A3. Re-vérification de la preuve avant action ≥ L3 + mesure du coupe-circuit
- **[LOCAL]** Décrire le point exact où re-vérifier la preuve de propriété juste
  avant une action ≥ L3, et le protocole de mesure du délai du coupe-circuit avec
  les magasins persistants.
- **[CLOUD]** Implémenter la re-vérification côté point de décision ; ajouter la
  mesure du délai réel du coupe-circuit (org / mandat / instance) avec stockage
  sur fichier ; tests.
- **[REVUE]** Aucune action ≥ L3 sans preuve fraîche, délai mesuré fiable, échec
  fermé.

*A1+A2+A3 peuvent être regroupés en 1 à 2 tranches cloud.*

---

## Palier B — plateforme d'évaluation complète (red team, phases 6–7)

### B1. Cadre de conduite des évaluations actives (§12) — prérequis à tout L3
*Statut : mis en œuvre dans le point de décision, le modèle de mandat et le registre de divulgation (voir ARCHITECTURE §12.4) ; reste la revue.*
- **[LOCAL]** Spécifier : notification du centre de sécurité du client, fenêtre
  de maintenance, protection des systèmes fragiles, divulgation coordonnée,
  liaison d'une campagne à ses techniques et dates.
- **[CLOUD]** Implémenter ces règles dans le point de décision et le modèle de
  mandat (une campagne L3 n'est autorisée que si le cadre est respecté).
- **[REVUE]** Impossible de lancer du L3 hors cadre ; liens campagne↔technique
  solides.

### B2. Moteurs L3 (évaluation active encadrée)
- **[LOCAL]** Choisir et spécifier les premiers moteurs L3 (ex. vérification
  encadrée de faiblesses connues, sans charge destructrice), leurs techniques,
  leurs preuves, leurs limites.
- **[CLOUD]** Implémenter, chaque moteur passant par le chemin autorisé +
  isolation (A1) + cadre actif (B1) ; résultats au format commun des constats.
- **[REVUE]** Respect strict du niveau et du périmètre, non-intrusivité au-delà
  du mandat, reproductibilité, robustesse face aux cibles hostiles.
*(Plusieurs tranches ; un ou deux moteurs par tranche.)*

### B3. Moteurs L4 (investigation approfondie) — même découpage LOCAL/CLOUD/REVUE.
### B4. Moteurs L5 (remédiation approuvée) — même découpage ; L5 exige approbation
côté client et plan de retour arrière.

### B5. Vérification de la couverture de détection (§15.2) + graphe des identités (§15.3)
- **[LOCAL]** Spécifier le rejeu de techniques connues sans charge nuisible et la
  comparaison avec ce que le centre de sécurité détecte ; le graphe des chemins
  d'élévation de privilèges (lecture seule, L2).
- **[CLOUD]** Implémenter + tests.
- **[REVUE]** Sûreté, lecture seule, pas d'effet de bord.

### B6. Mise en service en instance dédiée (D3) + paquetage + opérabilité
- **[LOCAL]** Spécifier le déploiement d'une instance par client (clés, données,
  ancrage du registre chez le client).
- **[CLOUD]** Scripts/paquetage, configuration, documentation opérateur.
- **[REVUE]** Aucun secret embarqué, échec fermé, procédure claire.

---

## Palier C — module blue team (D18), à construire entièrement

### C1. Socle de surveillance
- **[LOCAL]** Modèle de données des journaux, sources, corrélation ; contrat du
  module blue (derrière le contrôle d'accès par module, D21).
- **[CLOUD]** Collecte et corrélation de journaux.
- **[REVUE]** Intégrité, pas de fuite, performances raisonnables.

### C2. Détection et alerte en temps réel
- **[LOCAL]** Spécifier les règles de détection et le format d'alerte.
- **[CLOUD]** Moteur de détection + alertes.
- **[REVUE]** Faux positifs maîtrisés, pas de contournement.

### C3. Réponse en cas d'attaque (défendre / limiter les dégâts)
- **[LOCAL]** Spécifier chaque type de réponse (alerter, isoler une machine,
  couper un accès) et **les niveaux d'autorisation proposés** ; l'admin choisit
  ce que GHOST peut faire seul (D18). Rappel D20 : revoir l'arrêt d'urgence ici.
- **[CLOUD]** Implémenter les réponses, toutes passant par le modèle
  d'autorisation (mandat, décision, journalisation, coupe-circuit).
- **[REVUE]** Aucune action défensive hors du cadre choisi par l'admin ; échec
  fermé ; traçabilité complète.

### C4. Investigation + tableau de bord + articulation avec le module red
- **[LOCAL]** Spécifier. **[CLOUD]** Implémenter. **[REVUE]** Vérifier.

---

## Palier D — renforcement du module blue team (niveau marché)

*Objectif : faire du module blue un vrai centre de défense de niveau marché —
fonctionnant sur n'importe quel réseau et équipement, avec surveillance
permanente, détection intelligente, réponse de qualité, chasse aux menaces,
investigation numérique et amélioration continue. Dépend du palier C fusionné
(socle monitor/detect/respond/investigate). Toute action de défense reste dans
le modèle d'autorisation de GHOST (D18/D20). Un sous-chantier = une branche =
une pull request, relus par Opus avant fusion. Les intégrations externes réelles
sont derrière des variables d'environnement documentées, avec un mode
test/simulé ; aucun secret dans Git.*

### D1. Persistance et mise à l'échelle de l'entrepôt d'évènements
- **[CLOUD]** Stockage durable des évènements et de la corrélation (aujourd'hui
  en mémoire), rétention configurable, requêtes efficaces sur l'historique,
  bornes mémoire/disque. Prérequis au threat hunting (D4).
- **[REVUE]** Intégrité, pas de perte, performance raisonnable, fail closed.

### D2. Connecteurs de sources réels (derrière les interfaces de C1)
- **[CLOUD]** Syslog, journaux Windows, agents de poste (EDR), journaux cloud
  (AWS/Azure/GCP), flux réseau. Chaque connecteur derrière une variable
  d'environnement, avec mode simulé pour les tests. Entrées traitées comme non
  fiables.
- **[REVUE]** Robustesse face à des entrées hostiles, pas d'injection, aucun
  secret dans Git, bornage.

### D3. Détection intelligente
- **[CLOUD]** Cartographie **MITRE ATT&CK** des détections ; détection
  **comportementale / par anomalie** ; intégration de **renseignement sur les
  menaces** (indicateurs, listes). En plus des règles de C2, pas à leur place.
- **[REVUE]** Faux positifs maîtrisés, pas de contournement, reproductibilité.

### D4. Chasse aux menaces (threat hunting)
- **[CLOUD]** Moteur de requêtes sur l'historique (D1), hypothèses et chasses
  sauvegardées, résultats reproductibles reliés aux constats (§13).
- **[REVUE]** Périmètre respecté, pas d'effet de bord, performances.

### D5. Réponse avancée (playbooks + exécution réelle)
- **[CLOUD]** **Playbooks** (enchaînements de réponses, type SOAR) et connecteurs
  d'exécution réels (pare-feu, EDR, gestion des identités) pour que « isoler » ou
  « couper un accès » agisse vraiment. **Chaque action** passe par le modèle
  d'autorisation (mandat, point de décision, journalisation avant action,
  coupe-circuit) ; niveaux proposés par GHOST, choisis par l'admin (D18) ;
  traiter D20 (arrêt d'urgence).
- **[REVUE]** Aucune action hors du cadre choisi, fail closed, traçabilité,
  connecteurs en mode simulé pour les tests.

### D6. Investigation numérique
- **[CLOUD]** Chronologie des évènements, collecte d'artefacts, **chaîne de
  preuve**, gestion de cas. Au-delà du tableau de bord de C4.
- **[REVUE]** Intégrité des preuves, pas de donnée sensible exposée.

### D7. Amélioration continue
- **[CLOUD]** Ajustement des détections, **mesure de couverture** (relier à la
  vérification de la détection §15.2 côté red), boucle de retour, rapports et
  conformité.
- **[REVUE]** Cohérence, pas de régression de détection.

### D8. Exploitation (niveau marché)
- **[CLOUD]** Intégrations d'alerte (courriel, messagerie, astreinte),
  multi-client, haute disponibilité, performance, rétention/journaux
  d'exploitation.
- **[REVUE]** Pas de secret en clair, robustesse, dégradation maîtrisée.

**Ordre conseillé :** D1 → D2 → D3 → D4 → D5 → D6 → D7 → D8 (D4 dépend de D1 ;
D5 est le plus sensible, à relire seul). Gros palier : plusieurs semaines, à
confier au collaborateur externe, revues Opus avant fusion.

---

## Hors développement — prérequis externes (porteur de projet)
- Clés matérielles **FIDO2** (débloque L4/L5 en usage réel).
- **Validation juridique** du modèle de mandat (juriste), pays par pays.
- **Qualification** PASSI (ANSSI) + hébergement de type SecNumCloud.
- Coffre matériel (**HSM**) à la place du coffre logiciel.

---

## Ordre proposé
A (1–2 tranches) → B1 → B2…B6 → C1…C4. Les prérequis externes se préparent en
parallèle, quand tu veux. On avance **une tranche à la fois, sur ton signal**, en
surveillant le budget de tokens.
