# GHOST — index de la Blue Team

*Point d'entrée de la documentation défensive de GHOST. Le rapport « SENTINEL/GHOST — rapport d'analyse et plan d'exécution » (novembre 2026, §11) proposait une série de documents `BLUE-TEAM-*.md`. La plupart de ces contenus existaient déjà sous d'autres noms : ce fichier fait la correspondance au lieu de créer des doublons. Audit complet : [AUDIT-2026-11.md](../AUDIT-2026-11.md).*

## 1. Chaîne de référence

```
collecte ─▶ normalisation ─▶ enrichissement ─▶ détection ─▶ corrélation ─▶ qualification ─▶ réponse ─▶ investigation ─▶ amélioration
connect      monitor           intel / vuln       detect        monitor/detect   cases            respond     cases / investigate  improve
```

Chaque maillon est un paquet de `ghost/internal/blue/` et reste soumis au modèle d'autorisation du noyau : mandat, périmètre, point de décision, registre d'audit et coupe-circuit ([ARCHITECTURE.md](ARCHITECTURE.md) §4–§7).

## 2. Correspondance des documents

| Document proposé (rapport §11) | Document(s) du dépôt | Contenu |
|---|---|---|
| `BLUE-TEAM-ARCHITECTURE.md` | [ARCHITECTURE.md](ARCHITECTURE.md), [BLUE-SOCLE.md](BLUE-SOCLE.md) (dont l'export OCSF), ce fichier | composants, flux, frontières |
| `BLUE-TEAM-POLICIES.md` | [ARCHITECTURE.md](ARCHITECTURE.md) §4, [BLUE-REPONSE.md](BLUE-REPONSE.md), §3 ci-dessous | niveaux, rôles, approbations |
| `BLUE-TEAM-INGESTION.md` | [BLUE-CONNECTEURS.md](BLUE-CONNECTEURS.md), [BLUE-SOCLE.md](BLUE-SOCLE.md), [BLUE-CAPTEURS.md](BLUE-CAPTEURS.md), [BLUE-ENTREPOT.md](BLUE-ENTREPOT.md) | sources, format, identité des capteurs, reprise |
| `BLUE-TEAM-WEB.md` | [BLUE-WEB.md](BLUE-WEB.md) | site web et boutique en ligne : journal d'accès Nginx/Apache, sonde de disponibilité et de certificat, règles `web.*` |
| `BLUE-TEAM-DETECTION.md` | [BLUE-DETECTION.md](BLUE-DETECTION.md), [BLUE-DETECTION-AVANCEE.md](BLUE-DETECTION-AVANCEE.md), [BLUE-CHASSE.md](BLUE-CHASSE.md) | règles, ATT&CK, anomalies, faux positifs, chasse |
| `BLUE-TEAM-RESPONSE.md` | [BLUE-REPONSE.md](BLUE-REPONSE.md), [BLUE-REPONSE-AVANCEE.md](BLUE-REPONSE-AVANCEE.md) | catalogue, playbooks, retour arrière |
| `BLUE-TEAM-FORENSICS.md` | [BLUE-DOSSIERS.md](BLUE-DOSSIERS.md), [BLUE-INVESTIGATION.md](BLUE-INVESTIGATION.md), [RAPPORT-SCELLE.md](RAPPORT-SCELLE.md) | dossiers, pièces, chronologie, export |
| `BLUE-TEAM-THREAT-INTEL.md` | [BLUE-DETECTION-AVANCEE.md](BLUE-DETECTION-AVANCEE.md) §3, [CORRELATION-CVE.md](CORRELATION-CVE.md) (dont la priorisation KEV et EPSS), [MISE-A-JOUR-CVE.md](MISE-A-JOUR-CVE.md) | indicateurs, CVE, KEV, EPSS, fraîcheur |
| `BLUE-TEAM-TESTING.md` | [BLUE-TESTS.md](BLUE-TESTS.md), [BANC-EPREUVE.md](BANC-EPREUVE.md), [BLUE-AMELIORATION.md](BLUE-AMELIORATION.md) | scénarios, mesures, banc d'essai |
| `BLUE-TEAM-ROADMAP.md` | [TODO-FINALISATION.md](TODO-FINALISATION.md), [ROADMAP.md](../ROADMAP.md) | phases et état |
| `AI-OPERATING-MODE.md` | [AI-OPERATING-MODE.md](AI-OPERATING-MODE.md), [BLUE-ASSISTANT.md](BLUE-ASSISTANT.md) | autonomie de l'IA de développement et de l'assistant d'analyse |
| `THREAT-MODEL.md` | [THREAT-MODEL.md](THREAT-MODEL.md) (approfondit [ARCHITECTURE.md](ARCHITECTURE.md) §10) | actifs, menaces, frontières de confiance |
| `OPERATIONS-AND-RECOVERY.md` | [DEPLOIEMENT.md](DEPLOIEMENT.md) §10–§11, [BLUE-EXPLOITATION.md](BLUE-EXPLOITATION.md), [EXPLOITATION-REPRISE.md](EXPLOITATION-REPRISE.md) | supervision, sauvegarde, mode dégradé |

## 3. Niveaux de réponse B0–B4 et niveaux d'autorisation L1–L5

Le rapport propose une échelle B0–B4. GHOST a déjà une échelle d'autorisation, L1–L5 ([ARCHITECTURE.md](ARCHITECTURE.md) §4.1), et des modes par réponse (`off`, `propose`, `auto`). Pour ne pas avoir deux échelles concurrentes, B0–B4 sert de **vocabulaire de présentation** et se traduit ainsi :

| Niveau B | Sens (rapport) | Dans GHOST | Modification d'un système ? |
|---|---|---|---|
| B0 — Observer | collecter, analyser | collecte et détection (`monitor`, `detect`), rattachées au mandat ; aucun niveau L requis côté système surveillé | non |
| B1 — Alerter | créer un incident, informer | alerte journalisée, notification (`notify`), dossier (`cases`) | non |
| B2 — Réponse limitée préautorisée | mesure temporaire, réversible, préautorisée | **non disponible** : les réponses préautorisées ne sont pas décidées ([BLUE-REPONSE.md](BLUE-REPONSE.md) §5, point 1). Une réponse demandée en B2 suit le chemin B3 | oui (L5) |
| B3 — Approbation | préparer et attendre la validation | réponse L5 en mode `propose` ou `auto` : deux approbations distinctes, dont une côté client, liées à la demande exacte, avec plan de retour arrière et durée bornée | oui (L5) |
| B4 — Urgence encadrée | procédure d'urgence, journal renforcé | **aucune exécution d'exception** : l'urgence n'ouvre que des mesures de préservation (coupe-circuit, arrêt d'urgence D20, suspension des automatismes, journal local d'urgence), jamais une action sans autorisation | non (préservation seulement) |

La criticité de l'actif module ce que GHOST accepte : voir [BLUE-REPONSE.md](BLUE-REPONSE.md), section « Criticité des actifs ». Un hôte `critical` ramène B2 et un mode `auto` à B3 (un humain soumet) ; un hôte `fragile` n'admet aucune réponse sur lui-même.

## 4. Assistant d'analyse et IA

L'assistant (`ghostd blue analyze`, [BLUE-ASSISTANT.md](BLUE-ASSISTANT.md)) sépare faits, hypothèses et inconnues, traite les journaux comme des données non fiables, et n'agit sur rien. Les règles de l'IA de développement et de l'assistant sont dans [AI-OPERATING-MODE.md](AI-OPERATING-MODE.md).

## 5. Limite absolue

GHOST n'agit que sur les actifs du client couverts par un mandat valide. Il ne cherche jamais à pénétrer, perturber ou prendre le contrôle d'un système extérieur supposé être à l'origine d'un incident : une adresse extérieure n'est qu'un paramètre d'une mesure appliquée chez le client (par exemple un blocage sur son pare-feu).
