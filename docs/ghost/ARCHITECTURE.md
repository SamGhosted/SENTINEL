# GHOST – Architecture du cœur (autorisation, journal, validation humaine)

> Statut : **brouillon v0.1** – octobre 2026
> Référence : *SENTINEL – Cahier des charges version 2*, section 5.
> Périmètre de ce document : le **noyau** de GHOST, c'est-à-dire ce par quoi passe toute action, quel que soit le moteur. Les moteurs eux-mêmes (Discovery, Network, Vulnerability…) feront l'objet de documents séparés.

---

## 1. Rôle du noyau

GHOST est un centre de cybersécurité défensif et offensif **autorisé**, destiné aux professionnels, administrateurs et équipes SOC, sur des actifs qu'ils possèdent ou qu'ils sont mandatés pour tester.

Le cahier des charges fixe quatre garanties. Le noyau existe pour les rendre **techniquement impossibles à contourner**, pas seulement documentées :

| Exigence (CdC §5.2) | Mécanisme dans le noyau |
|---|---|
| Périmètre explicitement autorisé | **Mandats** signés, bornés dans le temps, évalués par un point de décision unique (§4) |
| Preuve d'autorisation et de propriété avant toute action intrusive | **Preuves de propriété** vérifiées automatiquement et rattachées à chaque actif (§3.2) |
| Journalisation complète et infalsifiable | **Registre d'audit** en chaîne de hachage, signé, ancré à l'extérieur, exportable par le client (§6) |
| Validation humaine de toute remédiation ou modification | **Service d'approbation** : l'approbation porte sur l'action exacte qui sera exécutée (§7) |

Deux règles complémentaires du CdC :

- **GHOST n'efface jamais ses traces et ne cherche pas à échapper à la détection.** Le noyau n'expose aucune API de suppression du journal, et les moteurs s'identifient (User-Agent, en-têtes, plages IP déclarées) pour que le client puisse corréler ce qu'il voit.
- **GHOST n'étend jamais lui-même son périmètre** (§5.4). Un actif découvert hors mandat devient un *candidat*, jamais une cible (§4.4).

---

## 2. Vue d'ensemble

```
                         ┌──────────────────────────────┐
  Opérateur / SOC ──────▶│  API GHOST (mTLS + authN)    │◀────── SENTINEL (API seule)
                         └──────────────┬───────────────┘
                                        │
         ┌──────────────────────────────┼───────────────────────────────┐
         │                              ▼                               │
         │   ┌────────────┐   ┌──────────────────┐   ┌──────────────┐   │
         │   │  Mandats & │──▶│ Point de décision│◀──│ Approbations │   │
         │   │  actifs    │   │   (PDP, policy)  │   │  (humaines)  │   │
         │   └────────────┘   └────────┬─────────┘   └──────────────┘   │
         │                             │ jeton d'exécution signé        │
         │                             ▼                                │
         │   ┌──────────────────────────────────────────────────────┐   │
         │   │ Orchestrateur ── moteurs isolés (bacs à sable)       │   │
         │   └──────────────────────────┬───────────────────────────┘   │
         │                              │ tout le trafic sortant        │
         │                              ▼                               │
         │   ┌──────────────────────────────────────────────────────┐   │
         │   │ Contrôleur de sortie (egress) : liste blanche du     │   │
         │   │ jeton, débit, fenêtre horaire, coupe-circuit         │   │
         │   └──────────────────────────┬───────────────────────────┘   │
         │                              ▼                               │
         │                       Actifs autorisés                       │
         │                                                              │
         │   Tous les composants écrivent dans ──▶ Registre d'audit     │
         │   Base de connaissances embarquée (mises à jour signées)     │
         └──────────────────────────────────────────────────────────────┘
```

Principe directeur : **défense en profondeur**. Le contrôle de périmètre est fait deux fois, par deux composants indépendants :

1. le **PDP** décide si l'action est autorisée et émet un jeton qui décrit précisément ce qui est permis ;
2. le **contrôleur de sortie** ne laisse passer, au niveau réseau, que le trafic conforme à ce jeton.

Un bogue ou une compromission d'un moteur ne suffit donc pas à toucher une cible hors mandat.

---

## 3. Modèle de données

### 3.1 Entités principales

```
Organisation ──< Actif ──< PreuvePropriété
     │             │
     └──< Mandat >─┘   (un mandat couvre un ensemble d'actifs)
            │
            └──< DemandeAction ──< Décision
                       │
                       └──< Approbation
                       └──< Exécution ──< Preuve (evidence)

Tout ──▶ ÉvénementAudit (registre append-only)
```

| Entité | Champs clés |
|---|---|
| **Organisation** | identité légale, responsables désignés, clés de signature des signataires |
| **Actif** | type (domaine, plage IP, hôte, compte cloud, tenant M365, dépôt de code, image conteneur…), identifiant canonique, organisation, statut de propriété |
| **PreuvePropriété** | méthode, valeur attendue, date de vérification, date d'expiration, résultat |
| **Mandat** | actifs couverts, niveau maximal (L1–L5), fenêtre temporelle, exclusions, règles d'engagement (débit max, horaires, techniques interdites), signataires, version |
| **DemandeAction** | moteur, technique, cibles, paramètres, niveau requis, justification, empreinte (hash) canonique |
| **Décision** | autorisé / refusé / approbation requise, règles évaluées, version de la politique |
| **Approbation** | approbateur, empreinte de l'action approuvée, expiration, commentaire |
| **Exécution** | jeton utilisé, début/fin, résultat, empreinte des preuves produites |

### 3.2 Preuves de propriété

Aucune action au-delà de L1 sur un actif sans preuve **valide et non expirée** :

| Type d'actif | Méthodes de preuve |
|---|---|
| Domaine | enregistrement DNS TXT contenant un jeton GHOST |
| Site web | fichier `/.well-known/ghost-verification` |
| Plage IP | entrée RDAP/WHOIS au nom de l'organisation **et** attestation signée |
| Compte cloud / tenant | connexion via rôle en lecture créé par le client (le fait de pouvoir créer le rôle prouve l'accès administrateur) |
| Dépôt de code | jeton dans un fichier du dépôt ou installation d'une application |
| Hôte interne | agent installé par le client, ou attestation signée par un responsable désigné |

Les preuves sont **revérifiées** périodiquement et juste avant chaque action de niveau ≥ L3. Une preuve qui disparaît suspend immédiatement les mandats concernés.

Cas d'un prestataire mandaté par un tiers : la preuve porte sur l'organisation **propriétaire**, et le mandat doit être signé par elle. Le prestataire n'est qu'opérateur.

---

## 4. Autorisation

### 4.1 Niveaux L1 à L5 (CdC §5.6)

| Niveau | Nature | Prérequis minimaux | Approbation humaine |
|---|---|---|---|
| **L1 – Analyse passive** | Sources publiques et données déjà détenues sur les actifs de l'organisation (certificats, DNS public, fuites publiées, configuration fournie) | Actif déclaré par l'organisation | Non |
| **L2 – Découverte non intrusive** | Énumération et inventaire sans tentative d'exploitation (résolution, ports, bannières, versions) | Preuve de propriété valide + mandat ≥ L2 | Non, dans les limites de débit du mandat |
| **L3 – Pentest contrôlé** | Tests actifs de vulnérabilités dans le cadre des règles d'engagement | Mandat L3 signé, fenêtre active, contacts d'urgence renseignés | Oui, 1 approbateur, par campagne |
| **L4 – Investigation approfondie** | Forensique, threat hunting sur systèmes de l'organisation, collecte de preuves | Mandat L4, base légale de la collecte documentée | Oui, 2 approbateurs (principe des quatre yeux) |
| **L5 – Remédiation approuvée** | Modification de configuration, correctif, révocation, blocage | Mandat L5 + plan de retour arrière | Oui, **par action**, 2 approbateurs dont un côté client |

L'autonomie de GHOST est toujours le **minimum** entre le niveau demandé, le niveau du mandat et les règles d'engagement.

### 4.2 Point de décision (PDP)

Toutes les demandes d'action passent par **un seul** point de décision, sans état, qui évalue une politique déclarative versionnée. Ordre d'évaluation (le premier refus l'emporte) :

1. coupe-circuit global ou du mandat actif → refus ;
2. demandeur authentifié et habilité pour ce mandat ;
3. chaque cible appartient au périmètre du mandat et n'est pas exclue ;
4. preuve de propriété valide pour chaque cible (si niveau ≥ L2) ;
5. niveau requis ≤ niveau du mandat ;
6. fenêtre temporelle et horaires autorisés ;
7. technique non interdite par les règles d'engagement ;
8. budget de débit et de volume disponible ;
9. approbations requises présentes, valides et liées à l'empreinte de **cette** demande.

Sortie : une décision journalisée et, si autorisé, un **jeton d'exécution** signé, à courte durée de vie, qui contient : identifiant de la demande, cibles exactes (adresses résolues), ports et protocoles permis, débit maximal, expiration.

Le PDP ne fait **jamais** confiance aux cibles fournies par un moteur sans les re-résoudre lui-même (protection contre une résolution DNS manipulée qui ferait pointer un nom autorisé vers une adresse hors périmètre).

### 4.3 Contrôleur de sortie

Chaque moteur tourne dans un environnement isolé sans accès réseau direct. Tout le trafic sort par le contrôleur, qui :

- n'autorise que les destinations et ports du jeton ;
- applique le débit maximal ;
- refuse tout trafic après expiration du jeton ;
- obéit au coupe-circuit en moins d'une seconde ;
- journalise les métadonnées de connexion (pas le contenu) dans le registre.

### 4.4 Actifs découverts hors périmètre

Quand un moteur découvre un actif qui n'est pas dans le mandat (sous-domaine, IP voisine, compte lié) :

1. l'actif est enregistré comme **candidat**, avec la raison de sa découverte ;
2. aucune action n'est possible dessus, le PDP le refusera ;
3. l'opérateur peut proposer à l'organisation de l'ajouter ; il faut alors une preuve de propriété **et** un amendement de mandat signé.

---

## 5. Cycle de vie d'une action

```
Moteur ──propose──▶ DemandeAction (empreinte canonique calculée)
                         │
                         ▼
                      PDP ──refus──▶ journalisé, fin
                         │
            approbation requise ? ──oui──▶ Service d'approbation
                         │                        │ (approbateurs voient l'action exacte)
                         ▼                        ▼
                jeton d'exécution  ◀───── approbations liées à l'empreinte
                         │
                         ▼
          Orchestrateur lance le moteur avec le jeton
                         │
                         ▼
          Contrôleur de sortie applique le jeton
                         │
                         ▼
         Résultats + preuves (chiffrées) ──▶ registre d'audit
```

Chaque étape écrit au moins un événement dans le registre, **avant** de passer à la suivante. Si l'écriture du journal échoue, l'action ne s'exécute pas (*fail closed*).

---

## 6. Registre d'audit infalsifiable

### 6.1 Ce qui est journalisé

Pour chaque événement : horodatage, acteur (humain, service ou moteur), action, mandat, cibles, empreinte des paramètres, décision, empreinte des résultats, version de la politique et du moteur.

Les données sensibles (identifiants découverts, extraits de fichiers…) ne vont **pas** dans le registre. Elles vont dans le magasin de preuves, chiffrées, et seul leur hash est journalisé.

### 6.2 Structure

- **Ajout seul** : aucune API de modification ni de suppression, même pour les administrateurs de GHOST.
- **Chaîne de hachage** : chaque entrée contient le hash de la précédente. Toute modification casse la chaîne.
- **Signature** : chaque lot d'entrées est signé (Ed25519) avec une clé qui ne quitte pas un module matériel (HSM, TPM ou enclave selon le déploiement).
- **Arbre de Merkle** : les entrées sont regroupées en lots, ce qui permet de prouver qu'un événement précis figure dans le journal sans révéler les autres.
- **Ancrage externe** : la racine de chaque lot est publiée régulièrement hors de GHOST : copie chez le client, horodatage RFC 3161, et option de journal de transparence public. Un opérateur de GHOST ne peut donc pas réécrire l'historique sans que le client le détecte.

### 6.3 Visibilité client

Le client dispose :

- d'un accès en lecture à tous les événements de ses mandats ;
- d'un export complet (événements, preuves d'inclusion, racines signées) ;
- d'un **outil de vérification autonome**, open source, qui revérifie la chaîne et les signatures sans faire confiance à GHOST.

### 6.4 Rétention et droit à l'effacement

Le registre lui-même n'est jamais effacé. Quand une preuve doit être supprimée (fin de contrat, RGPD), on détruit sa **clé de chiffrement** (effacement cryptographique). La preuve devient illisible, mais l'entrée du registre et son hash restent, et la chaîne reste vérifiable.

### 6.5 Mode hors connexion

En déploiement isolé, le registre est local et continue d'être chaîné et signé. Les racines sont exportées sur support amovible et ancrées à la prochaine connexion. Le CdC exige seulement de la transparence, pas une connexion permanente.

---

## 7. Validation humaine

- **Ce qu'on approuve est ce qui s'exécute** : l'approbation est liée à l'empreinte canonique de la demande. Si un paramètre change, l'approbation devient invalide.
- **Présentation lisible** : l'approbateur voit les cibles, la technique, l'impact attendu, le plan de retour arrière (L5) et le niveau de risque, pas seulement un identifiant.
- **Séparation des rôles** : le demandeur ne peut pas approuver sa propre demande. Pour L4 et L5, au moins deux approbateurs distincts, dont un côté client pour L5.
- **Expiration** : une approbation non utilisée expire (par défaut 24 h pour L3, 4 h pour L5).
- **Révocation** : une approbation peut être retirée à tout moment tant que l'action n'a pas commencé.
- **Coupe-circuit** : tout signataire du mandat côté client peut suspendre instantanément l'ensemble des actions en cours sur son organisation. Le coupe-circuit est prioritaire sur tout.
- **Signature forte** : les approbations L4/L5 sont signées par l'approbateur (clé matérielle FIDO2/passkey), et la signature va dans le registre.

---

## 8. Interface avec les moteurs

Les moteurs sont des **greffons isolés** au contrat minimal :

```
décrire()        → techniques proposées, niveau requis par technique, impact
planifier(obj)   → liste de DemandeAction (sans rien exécuter)
exécuter(jeton)  → résultats + preuves, uniquement dans les limites du jeton
```

Règles :

- un moteur ne possède **aucun secret** permanent ; les identifiants éventuels (rôle cloud en lecture, par exemple) sont injectés à l'exécution, limités au jeton ;
- un moteur ne peut pas écrire dans le registre directement : l'orchestrateur le fait pour lui, ce qui empêche un moteur de falsifier ses propres traces ;
- chaque moteur déclare le niveau requis par technique ; le PDP rejette un moteur qui sous-déclare (contrôle par la politique, pas par confiance).

Cela permet d'ajouter les moteurs du CdC §5.3 un par un sans toucher au noyau.

---

## 9. Base de connaissances et mises à jour

Seule dépendance externe acceptée par le CdC (§5.4) : les mises à jour de vulnérabilités et menaces.

- Paquets de mise à jour **signés** (CVE, catalogue de failles activement exploitées, scores de probabilité d'exploitation, règles de détection, référentiels de conformité).
- Vérification de signature et de version avant import ; refus de tout retour à une version antérieure.
- Import en ligne **ou** par support amovible (clé USB) pour les déploiements isolés.
- Chaque import est un événement du registre (version, empreinte, source).

---

## 10. Sécurité de GHOST lui-même

GHOST est une cible de grande valeur : le compromettre, c'est obtenir un outil d'audit pointé sur les infrastructures des clients. Le modèle de menace prioritaire :

| Menace | Contre-mesure |
|---|---|
| Opérateur malveillant qui vise une cible hors mandat | PDP + contrôleur de sortie + mandat signé par le client |
| Moteur compromis ou bogué | isolation, pas d'accès réseau direct, pas de secret permanent |
| Falsification du journal pour masquer une action | chaîne de hachage, signature matérielle, ancrage chez le client |
| Vol de jetons d'exécution | durée de vie courte, liaison à l'orchestrateur (mTLS), usage unique |
| Usurpation d'approbateur | signatures FIDO2 pour L4/L5, séparation des rôles |
| Résolution DNS manipulée | re-résolution par le PDP, vérification au contrôleur de sortie |
| Compromission de la chaîne de mise à jour | paquets signés, anti-retour arrière |

Pratiques générales : moindre privilège, comptes de service distincts par composant, mTLS entre composants, secrets dans un coffre dédié, environnements séparés, tests d'intrusion de GHOST lui-même avant chaque version majeure.

---

## 11. Relation avec SENTINEL

Conformément au CdC (§3, §5.1, §6) :

- **infrastructure séparée**, base de données séparée, clés séparées ;
- SENTINEL n'accède à GHOST que par son **API publique documentée**, comme n'importe quel client ;
- une compromission de SENTINEL ne donne aucun droit dans GHOST, et inversement ;
- usage grand public envisageable : un « bilan de sécurité numérique » pour les familles, limité à **L1** sur les comptes et domaines de l'utilisateur lui-même (exposition dans des fuites publiques, configuration de comptes). Tout ce qui dépasse L1 reste réservé aux comptes professionnels.

---

## 12. Choix techniques proposés (à valider)

| Sujet | Proposition | Raison |
|---|---|---|
| Langage du noyau | **Go** (alternative : Rust) | binaire statique léger, bonne concurrence pour l'orchestration, écosystème réseau et crypto mature |
| Politiques d'autorisation | **Cedar** (alternative : OPA/Rego) | langage déclaratif, analysable formellement, conçu pour l'autorisation |
| Stockage | PostgreSQL (état) + registre en fichiers segmentés append-only | simple à sauvegarder, vérifiable hors base |
| Signature | Ed25519, clés en HSM/TPM | standard, rapide, bien audité |
| Horodatage / ancrage | RFC 3161 + option journal de transparence (type Sigstore Rekor) | preuves vérifiables par des tiers |
| Isolation des moteurs | conteneurs sans réseau + gVisor ou micro-VM (Firecracker) | limite l'impact d'un moteur compromis |
| Contrôleur de sortie | proxy dédié + règles réseau générées depuis le jeton (nftables) | double barrière application + réseau |
| Authentification | OIDC + FIDO2/passkeys pour les approbateurs | pas de mot de passe seul sur les actions sensibles |

Le CdC impose « protocoles reconnus et audités, aucun mécanisme propriétaire non éprouvé » : aucune primitive cryptographique ne sera écrite à la main, on utilise les bibliothèques standard du langage et des implémentations auditées.

---

## 13. Découpage proposé

Aligné avec la feuille de route (phases 6 et 7 du CdC) :

1. **Noyau v0** : modèle de données, mandats, preuves de propriété (DNS et fichier web), PDP, registre d'audit chaîné et signé, outil de vérification client, coupe-circuit.
2. **GHOST initial (phase 6)** : moteurs L1 et L2 uniquement (Discovery, Mapping, Vulnerability) + tableaux de conformité. Pas encore d'approbations complexes car L1/L2 n'en exigent pas.
3. **Service d'approbation** complet + contrôleur de sortie durci.
4. **GHOST avancé (phase 7)** : L3 (pentest encadré), L4 (SOC, forensics), L5 (remédiation).

Ce découpage permet de livrer de la valeur tôt (inventaire, vulnérabilités, conformité) en n'exposant que des niveaux à faible risque, pendant que les garde-fous des niveaux supérieurs mûrissent.

---

## 14. Critères d'acceptation du noyau

- Une demande sur un actif sans preuve de propriété valide est refusée (≥ L2).
- Une demande hors fenêtre temporelle du mandat est refusée.
- Un moteur qui tente de joindre une adresse hors jeton est bloqué par le contrôleur de sortie, et la tentative est journalisée.
- Modifier, supprimer ou réordonner une entrée du registre est détecté par l'outil de vérification client.
- Une approbation donnée pour une demande A ne permet pas d'exécuter une demande A' aux paramètres différents.
- Le demandeur ne peut pas approuver sa propre demande.
- Le coupe-circuit arrête toute action en cours en moins d'une seconde.
- Si le registre est indisponible, aucune action ne s'exécute.
- Un actif découvert hors mandat apparaît comme candidat et reste non ciblable.

---

## 15. Décisions ouvertes

1. Go ou Rust pour le noyau ?
2. Cedar ou OPA pour les politiques ?
3. Modèle de déploiement prioritaire : SaaS mutualisé, instance dédiée par client, ou appliance isolée (hors ligne) ? Cela change la gestion des clés et l'ancrage du registre.
4. Durées d'expiration par défaut des approbations et des preuves de propriété.
5. Cadre contractuel type du mandat (modèle de lettre d'autorisation) : à faire valider par un juriste, pays par pays (CdC §8).
