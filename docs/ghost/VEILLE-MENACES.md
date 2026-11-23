# GHOST — veille et intelligence des menaces

Audit du 22 novembre 2026, AUD-06. Une faiblesse nouvellement publiée ne doit pas seulement entrer dans une base : elle doit dire **quels clients sont concernés, comment le vérifier sans rien casser, quoi surveiller et quoi corriger**.

## 1. Chaîne

```
Éditeur GHOST (vous)                                Instance du client (hors ligne possible)
 ghostd intel build  (toutes les 6 h, timer)          ghostd intel verify  (signature, avant tout usage)
   KEV (CISA) + EPSS (FIRST) + NVD par produit   →    ghostd intel match -in INVENTAIRE -prev ANCIEN
   + données OSV (ghostd cve update, -cvedata)          → menaces qui concernent CET inventaire,
   → paquet ghost.intel.v1 signé Ed25519                  nouveautés d'abord, explication en français,
     (version, version précédente, sources datées)        vérification Red proposée, règles Blue proposées
```

- **Sources.** CISA KEV (exploitées), FIRST EPSS (probabilité d'exploitation), NVD API 2.0 (versions touchées par produit, au moyen d'une table produit → CPE dans `internal/threatintel/nvd.go`), OSV par `ghostd cve update`. Toutes publiques et gratuites. `NVD_API_KEY` (gratuite) accélère la collecte.
- **Paquet signé.** `ghost.intel.v1` : données de corrélation, KEV, EPSS limité aux CVE utiles, résumés NVD (score, vecteur, description **citée** telle quelle, jamais réécrite), sources avec date et empreinte, version précédente. Signature Ed25519 avec un préfixe de domaine. Une installation **refuse** un paquet non signé, altéré ou signé par une clé inconnue (`-trust`).
- **Rapprochement.** Corrélation des versions (`internal/vuln`), puis priorité P1 à P4 (`internal/vulnprio`).
  - Statuts : **potentiellement applicable** (la version annoncée tombe dans une plage touchée : hypothèse) ou **non évalué** (aucune source ne couvre le produit : inconnu, jamais « sûr »).
  - GHOST ne dit jamais « vulnérable » d'après la seule version.
- **Nouveautés.** Avec `-prev`, les faiblesses ajoutées depuis le paquet précédent, surtout les entrées KEV nouvelles, passent en tête, marquées `[NOUVEAU]`.
- **Propositions, jamais d'action.** Pour chaque exposition :
  - **Red** : une vérification non intrusive (relire la version par `fingerprint`, L2 sous mandat, ou l'inventaire de la machine, L1) ;
  - **Blue** : les règles qui verraient une tentative d'exploitation pour ce type de logiciel (web, accès à distance, messagerie, base de données, rançongiciel).

  Rien n'est appliqué : la décision reste humaine et passe par le point de décision.

## 2. Commandes

```sh
ghostd intel keygen -out /etc/ghost/intel.key -pub intel-trust.json -key-id intel-2026   # éditeur, une fois
ghostd intel build  -key /etc/ghost/intel.key -key-id intel-2026 -from carte.json -out pack.json [-prev ancien.json] [-cvedata osv.json]
ghostd intel verify -pack pack.json -trust intel-trust.json
ghostd intel match  -pack pack.json -trust intel-trust.json -in carte.json -prev ancien.json [-format json]
```

Planification : `ghost/deploy/ghost-intel.service` et `ghost-intel.timer` (toutes les 6 h).

## 3. Vérifié le 22 novembre 2026

- Paquet réel construit : KEV 2026.11.20 (1 790 entrées), EPSS du jour (411 249 scores, dont 1 830 gardés), NVD pour nginx (41 entrées de corrélation). Signature vérifiée.
- Rapprochement avec un nginx 1.20.0 : 6 expositions, dont **CVE-2023-44487** (exploitée, KEV) en P1 et CVE-2021-23017 (EPSS 53 %) en P2.
- Paquet modifié d'un seul octet : refusé.
- Tests : `internal/threatintel` (NVD simulé avec plages exclusives et inclusives, signature, altération, mauvaise clé, nouveauté KEV en tête, version corrigée qui fait disparaître l'exposition).

## 4. Limites

- La table produit → CPE couvre 25 logiciels courants ; les autres sont listés « non évalués ».
- Les plages « à partir de X exclu » sont élargies à « X inclus » (un peu plus, jamais moins).
- Pas encore de bulletins d'éditeurs en CSAF, de client TAXII, ni d'ATT&CK structuré par CVE.
- Pas d'IA : les explications sont des modèles fixes. Une IA ne pourrait que résumer des sources citées, jamais produire des versions ou des règles.
- Les vérifications Red et les règles Blue sont proposées, pas déclenchées : le lien automatique, sous approbation, avec `autorun` et les réglages Blue reste à faire.
- La distribution des paquets vers les instances (téléchargement, miroir) n'est pas fournie : c'est un fichier signé à copier.
