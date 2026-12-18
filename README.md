# SENTINEL

> **Écosystème numérique de résilience** pour les particuliers et les familles, avec un centre de cybersécurité professionnel intégré, **GHOST**.

*English summary: SENTINEL is an offline-first resilience app for individuals and families (alerts, maps, preparedness, training, infrastructure-free mesh messaging with end-to-end encryption, on-device AI). GHOST is a separate, authorization-bound cybersecurity platform for professionals and SOC teams, with tamper-evident audit logging and mandatory human approval. Documentation is in French.*

---

## Statut du projet

**Développement en cours, avant tout pilote terrain.** Le code est là et testé localement ; rien n'est encore déployé ni ouvert au public.

- **SENTINEL** (`sentinel/`) : cœur Rust (identité, chiffrement, alertes signées, réseau maillé, messagerie, paquets pays, modules), simulateur du maillé, backend Go, PWA, applications Android et iOS (couche logique testée ; application iOS à compiler sur un Mac). État détaillé : [feuille de route](docs/ROADMAP.md).
- **GHOST** (`ghost/`) : noyau Go (mandats, point de décision Cedar, registre d'audit, approbations, coupe-circuit), moteurs d'évaluation de sécurité autorisée, module blue (collecte, détection, réponse, investigation, renseignement) et console. État détaillé : [to-do de finalisation](docs/ghost/TODO-FINALISATION.md) et [index Blue Team](docs/ghost/BLUE-TEAM-INDEX.md).
- **Hors de portée du code** : tests sur vrais téléphones, comptes de publication, cérémonie de la clé racine, audits externes, validations médicale et juridique, pilote terrain ([besoins externes](docs/BESOINS-EXTERNES.md)).

---

## En une page

### SENTINEL

SENTINEL accompagne les utilisateurs **avant, pendant et après** un événement perturbateur : catastrophe naturelle, accident industriel, crise sanitaire, panne, coupure des télécommunications, cyberattaque.

Principes structurants :

- **Autonomie maximale** : les fonctions essentielles marchent sans opérateur, sans fournisseur d'accès, sans serveur.
- **Hors connexion** : exigence structurante, pas une option.
- **Légèreté** : rapide, économe en batterie, utilisable sur des téléphones anciens.
- **Fiabilité** : zéro fausse alerte, distinction claire entre faits, hypothèses et informations non vérifiées.
- **Confidentialité** : chiffrement de bout en bout obligatoire pour les conversations privées.
- **Portée mondiale** : un socle commun et des « paquets pays » (numéros d'urgence, autorités, alertes, langues, réglementation).
- **Pas de commerce** : aucune marketplace, aucune vente.

| Module | Rôle |
|---|---|
| **ALERT** | alertes fiables selon la localisation, **signées et vérifiables hors connexion** |
| **EYE** | veille sur les **événements** (jamais sur les personnes), à partir de sources légales |
| **MAP** | cartes hors ligne : abris, santé, secours, points d'eau, zones affectées |
| **PREPARE** | diagnostic, plan familial, listes, exercices de simulation |
| **ACADEMY** | formations (premiers secours, risques, autonomie, sécurité numérique) |
| **FITNESS** | programmes d'exercices sans équipement |
| **COMMUNICATE** | messagerie chiffrée, y compris **sans réseau** via un maillage de téléphones |
| **AI** | assistant embarqué qui fonctionne hors connexion et indique ses limites |
| **COMMUNITY** | entraide modérée, informations non vérifiées clairement identifiées |

### GHOST

Centre de cybersécurité **défensif et d'évaluation de sécurité autorisée**, pour professionnels, administrateurs et équipes SOC, sur des actifs qu'ils possèdent ou qu'ils sont mandatés pour tester. Techniquement indépendant de SENTINEL (infrastructure et API propres).

GHOST est **puissant et éthique par conception** :

- périmètre explicitement autorisé, preuve de propriété des actifs avant toute action intrusive ;
- niveaux d'autorisation **L1** (passif) → **L5** (remédiation approuvée) ;
- journal d'audit **infalsifiable**, vérifiable par le client ; GHOST n'efface jamais ses traces ;
- validation humaine pour toute remédiation ou modification ;
- GHOST n'étend jamais lui-même son périmètre.

---

## Comment lire ce dépôt

Pour un expert qui découvre le projet, dans cet ordre :

1. [Cahier des charges v2](docs/cahier-des-charges/SENTINEL-cahier-des-charges-v2.pdf) : la référence fonctionnelle.
2. [Décisions](docs/DECISIONS.md) : tout ce qui a été tranché, avec les raisons, et les questions encore ouvertes.
3. [Architecture SENTINEL](docs/sentinel/ARCHITECTURE.md) : sécurité des messages, réseau maillé, alertes signées, modules.
4. [Architecture GHOST](docs/ghost/ARCHITECTURE.md) : autorisation, journal infalsifiable, validation humaine, moteurs.
5. [Intégration de gods-eye-view](docs/eye/GODS-EYE-VIEW.md) : le projet open source réutilisé pour la vue avancée d'EYE.
6. [Feuille de route](docs/ROADMAP.md) : phases, estimations, ce qui est volontairement repoussé.
7. [Besoins externes](docs/BESOINS-EXTERNES.md) : matériel, comptes, expertises, et quand on en aura besoin.
8. [Règles de contribution](CONTRIBUTING.md) : les règles non négociables du projet.
9. [Glossaire](docs/GLOSSAIRE.md) : les termes techniques utilisés.

---

## Structure du dépôt

```
.
├── README.md                  ce fichier
├── CONTRIBUTING.md            règles non négociables
├── SECURITY.md                signalement de vulnérabilités
└── docs/
    ├── cahier-des-charges/    cahier des charges v2 (PDF)
    ├── DECISIONS.md           journal des décisions
    ├── ROADMAP.md             feuille de route et estimations
    ├── BESOINS-EXTERNES.md    matériel, comptes, expertises
    ├── GLOSSAIRE.md           termes techniques
    ├── AUDIT-2026-11.md       audit du dépôt (inventaire, écarts, matrice)
    ├── sentinel/              documentation SENTINEL
    ├── ghost/                 documentation GHOST
    └── eye/GODS-EYE-VIEW.md
sentinel/                      SENTINEL : crates Rust, backend Go, PWA, mobile, fork EYE
ghost/                         GHOST en Go : ghostd, ghost-verify, noyau, moteurs, module blue
```

---

## Ce qui est volontairement repoussé

Le développement se fait **d'abord en local et sur GitHub**. Sont prévus pour la fin du projet : hébergement, comptes développeur Apple et Google Play, cartes LoRa, coffre matériel pour les clés, audit cryptographique, validation médicale, juridique, tests terrain. Détails dans [Besoins externes](docs/BESOINS-EXTERNES.md).

**Avant toute ouverture au public**, l'audit cryptographique externe et la validation des contenus médicaux sont **obligatoires**, même si tout fonctionne.

## Licence

Logiciel propriétaire : © 2026 SamGhosted, tous droits réservés. La publication du dépôt ne vaut pas licence ; voir [LICENSE](LICENSE).
