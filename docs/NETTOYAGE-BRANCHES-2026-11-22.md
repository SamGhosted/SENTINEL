# Nettoyage des branches — 22 novembre 2026

Suite de l'audit du 22 novembre 2026 ([AUDIT-2026-11-22.md](AUDIT-2026-11-22.md), partie 7). Objectif : ne garder que `main`, après avoir vérifié qu'aucune branche ne contient un travail à reprendre.

## 1. Méthode de vérification

Pour chacune des 125 branches (hors `main` et `claude/sweet-dijkstra-cv3pau`) :

1. **Commits** : nombre de commits absents de `main` (`git rev-list main..branche`).
2. **Fichiers** : chemins présents dans la branche et absents de `main`.
3. **Fonctions** : noms de toutes les fonctions et de tous les tests Go et Rust de la branche, comparés à ceux de `main`. C'est ce contrôle qui a révélé des fonctionnalités réellement absentes de `main`, que le seul contrôle des chemins de l'audit initial ne voyait pas.
4. **Lecture** du code de chaque fonction propre à une branche, pour décider : reprise, renommage déjà présent, ou version périmée.

62 branches sont entièrement contenues dans `main`. 63 ont des commits absents de `main`. Parmi ces 63 :

- **3 contenaient du travail utile, désormais repris** sur la branche `claude/sweet-dijkstra-cv3pau`, tests verts :
  - `ghost/smb-db-snmp` : moteurs d'inventaire bases de données (`dbaudit`) et SNMP (`snmpaudit`) ;
  - `ghost/r7-conception` : transport relais borné pour réseaux segmentés (décision renumérotée D56) ;
  - `codex/red-team-center` : identités liées aux comptes Linux (`SO_PEERCRED`) et **approbations signées**, sans lesquelles L4 et L5 restaient toujours refusés.
- **60 sont périmées.** L'historique de `main` a été réécrit, ce qui laisse 52 branches sans base commune. Leur contenu se retrouve sur `main` en version plus récente. Les rares noms qui leur sont propres sont des renommages ou des comportements remplacés (tableau ci-dessous).

**Correction de l'audit initial.** La partie 7 de l'audit affirmait que les fichiers `peercred` de `codex/red-team-center` étaient « déjà couverts par `ctl` sur `main` ». C'était faux : `main` n'avait aucune authentification des opérateurs par le système. Cette fonctionnalité est maintenant reprise.

## 2. Ce que la session n'a pas pu faire

Le proxy Git de la session n'autorise la poussée que sur la branche de travail : la poussée des étiquettes a reçu un **refus 403**, et les outils GitHub disponibles ne savent pas supprimer une branche. Les étiquettes d'archive existent dans le clone de la session, mais **pas sur GitHub**. Aucune branche n'a été supprimée.

## 3. Ce que le propriétaire doit faire

1. **Faire de `main` la branche par défaut sur GitHub.** Le 22 novembre, la branche par défaut était `claude/ghost-architecture`, une branche périmée de 4 commits. C'est elle qu'on voit en ouvrant le dépôt, et GitHub refuse de supprimer la branche par défaut. Le script s'arrête tant que `main` n'est pas la branche par défaut.
2. Relire puis fusionner `claude/sweet-dijkstra-cv3pau` dans `main`.
3. Lancer le script, d'abord à blanc, puis pour de bon :

```sh
sh scripts/cleanup-branches.sh            # simulation : affiche chaque action
sh scripts/cleanup-branches.sh --apply    # étiquettes archive/<branche>, puis suppression
```

Le script :
- pose une étiquette `archive/<branche>` sur le dernier commit de chaque branche non fusionnée, et la pousse **avant** toute suppression ;
- refuse de supprimer une branche « fusionnée » qui aurait reçu des commits depuis la vérification.

Pour retrouver une branche archivée : `git checkout -b <nom> archive/<nom>`.

## 4. Verdict par branche

| Branche | Commits absents de `main` | Dernier commit | Verdict | Justification |
|---|---|---|---|---|
| `claude/ghost-architecture` | 4 | 2026-10-30 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `claude/ghost-skeleton` | 5 | 2026-10-30 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `codex/red-team-center` | 188 | 2026-11-10 | archiver | **repris** à la main : identités liées aux comptes Linux (b9dfbaa) et approbations signées L4/L5 (b2dc750). Le reste (anciennes commandes d'analyse) est remplacé sur `main` par `idgraph`, `attackpath` et `idacquire` |
| `docs/audit-followup` | 0 | 2026-11-19 | supprimer | entièrement contenue dans `main` |
| `ext/claude-blue-c1` | 77 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-c2` | 82 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-c3` | 85 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-c4` | 87 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-d1` | 90 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-d2` | 91 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-d3` | 92 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-d4` | 93 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-d5` | 94 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-d6` | 95 | 2026-11-06 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-d7` | 96 | 2026-11-06 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-blue-d8` | 97 | 2026-11-06 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-ci` | 75 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func TestModulesBlueEnabledIsNotAvailable` (ancien comportement (le module blue est désormais disponible)); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-ci-cancelled` | 81 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ext/claude-ci-demo` | 76 | 2026-11-05 | archiver | test volontairement cassé (« DO NOT MERGE ») |
| `ext/claude-fix-fuzzexpand` | 79 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/active-conduct` | 101 | 2026-11-06 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/analysis-assistant` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `ghost/approval-keyed-verifier` | 89 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/approval-service` | 22 | 2026-10-30 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/audit-ledger` | 9 | 2026-10-30 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/audit-noyau-v0` | 35 | 2026-10-31 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/autorun-r9` | 166 | 2026-11-11 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/bench-harness` | 147 | 2026-11-10 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func TestBenchWebBasics` (remplacé par `TestBenchScenarios`) |
| `ghost/bench-widen-detect-tune` | 162 | 2026-11-11 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/blue-connectors-d2` | 151 | 2026-11-10 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/blue-palier-d` | 114 | 2026-11-06 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/bump-go-1.26.11` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `ghost/configurable-durations` | 58 | 2026-11-04 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/crypto-inventory-cbom` | 42 | 2026-11-04 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/cve-os-release` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `ghost/egress-controller` | 22 | 2026-10-31 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/emergency-journal` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `ghost/engine-fingerprint-r3` | 140 | 2026-11-07 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/engine-isolation` | 98 | 2026-11-06 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/engine-l1-passive` | 41 | 2026-11-04 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/engine-l2-discovery` | 53 | 2026-11-04 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/engine-l3-active` | 103 | 2026-11-06 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/engine-l3-detectcheck` | 127 | 2026-11-06 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/engine-l5-remediate` | 122 | 2026-11-06 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/finding-quality` | 61 | 2026-11-04 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/ghostd-engines-cli` | 48 | 2026-11-04 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/gofmt-drift` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `ghost/idacquire-cli` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `ghost/idacquire-r5` | 151 | 2026-11-10 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/idgraph-attackpath` | 1 | 2026-11-18 | archiver | `ghostd idacquire` déjà sur `main` sous une autre forme (`cmd/ghostd/analysis.go`) ; `clipFormat` et `detectSource` remplacés |
| `ghost/ingest-quarantine` | 0 | 2026-11-19 | supprimer | entièrement contenue dans `main` |
| `ghost/integrate-pending` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `ghost/integration-ghostd` | 38 | 2026-10-31 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/l3-proof-freshness` | 91 | 2026-11-05 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/module-split` | 64 | 2026-11-04 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func TestModulesBlueEnabledIsNotAvailable` (ancien comportement (le module blue est désormais disponible)); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/ocsf-criticality` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `ghost/orchestrator` | 22 | 2026-10-31 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/ownership-mandates` | 8 | 2026-10-30 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `ghost/pdp-ledger-wiring` | 22 | 2026-10-31 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/persistent-stores` | 67 | 2026-11-04 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func TestModulesBlueEnabledIsNotAvailable` (ancien comportement (le module blue est désormais disponible)); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/policy-engine` | 7 | 2026-10-30 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func maxApprovalAge` (remplacé par `Durations.ApprovalAge`); `func overlapsFragile` (remplacé par `overlapsAny(fragile, …)` (politique)) |
| `ghost/prometheus-metrics` | 0 | 2026-11-19 | supprimer | entièrement contenue dans `main` |
| `ghost/r7-conception` | 2 | 2026-11-18 | archiver | **repris** après revue : conception R7 et transport relais du contrôleur de sortie (commits 186f7a7, e7d1d97) ; décision renumérotée D56 |
| `ghost/scenarios-docs` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `ghost/sensor-mtls` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `ghost/sigma-import` | 0 | 2026-11-19 | supprimer | entièrement contenue dans `main` |
| `ghost/smb-db-snmp` | 2 | 2026-11-18 | archiver | **repris** : moteurs `dbaudit` et `snmpaudit` (commit 8d3d7e3). Non repris : son `smbaudit`, plus ancien que celui de `main`, et une régression de `cvefeed/hostaudit.go` |
| `ghost/smb-protocol-engine` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `ghost/terrain-layer` | 0 | 2026-11-13 | supprimer | entièrement contenue dans `main` |
| `ghost/todo-sync-point-e` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `ghost/visibility-timings` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `ghost/vuln-priorities` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `ghost/web-console-d` | 162 | 2026-11-11 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `func TestBenchWebBasics` (remplacé par `TestBenchScenarios`) |
| `ghost/web-netmap` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `ghost/webcheck-attackpath` | 144 | 2026-11-07 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `sentinel/academy-paths` | 0 | 2026-11-19 | supprimer | entièrement contenue dans `main` |
| `sentinel/ai-level2` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/android-app` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/android-ui-tests` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/androidx-update` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/approx-position` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `sentinel/authority-xmldsig` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/backend` | 0 | 2026-11-13 | supprimer | entièrement contenue dans `main` |
| `sentinel/community-mesh-ui` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `sentinel/country-packs` | 13 | 2026-11-13 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `fn set_allowed_senders` (renommé `set_allowed_peers`) |
| `sentinel/e2e-acceptance` | 0 | 2026-11-13 | supprimer | entièrement contenue dans `main` |
| `sentinel/eye-advanced-fork` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/eye-aggregator` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `sentinel/eye-globe` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/ffi` | 0 | 2026-11-13 | supprimer | entièrement contenue dans `main` |
| `sentinel/fmt-fix` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `sentinel/go-vuln-fixes` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/hardening` | 0 | 2026-11-13 | supprimer | entièrement contenue dans `main` |
| `sentinel/hardening-coverage` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/history-catch-up` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/identity-store` | 3 | 2026-11-13 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `sentinel/ios-app` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/mailbox-keys` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `sentinel/maplibre-offline` | 0 | 2026-11-21 | supprimer | entièrement contenue dans `main` |
| `sentinel/mesh` | 9 | 2026-11-13 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `fn set_allowed_senders` (renommé `set_allowed_peers`) |
| `sentinel/mesh-fairness` | 0 | 2026-11-16 | supprimer | entièrement contenue dans `main` |
| `sentinel/mesh-revocations` | 0 | 2026-11-13 | supprimer | entièrement contenue dans `main` |
| `sentinel/messaging` | 7 | 2026-11-13 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `fn set_allowed_senders` (renommé `set_allowed_peers`) |
| `sentinel/minors` | 15 | 2026-11-13 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `sentinel/mls-persistence` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `sentinel/mobile-builds` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/mobile-ci-authority` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `sentinel/modules` | 0 | 2026-11-13 | supprimer | entièrement contenue dans `main` |
| `sentinel/modules-report-nov` | 0 | 2026-11-18 | supprimer | entièrement contenue dans `main` |
| `sentinel/msg-persistence` | 0 | 2026-11-13 | supprimer | entièrement contenue dans `main` |
| `sentinel/multi-device` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `sentinel/own-device-sync` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `sentinel/pack-contents-use` | 0 | 2026-11-20 | supprimer | entièrement contenue dans `main` |
| `sentinel/pack-delivery` | 0 | 2026-11-19 | supprimer | entièrement contenue dans `main` |
| `sentinel/plan-editing` | 0 | 2026-11-19 | supprimer | entièrement contenue dans `main` |
| `sentinel/pq-init-hardening` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/prepare-scenarios` | 0 | 2026-11-19 | supprimer | entièrement contenue dans `main` |
| `sentinel/pwa` | 0 | 2026-11-13 | supprimer | entièrement contenue dans `main` |
| `sentinel/relay-claims` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `sentinel/residual-fixes` | 0 | 2026-11-14 | supprimer | entièrement contenue dans `main` |
| `sentinel/roadmap-status` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/robustness-hardening` | 0 | 2026-11-15 | supprimer | entièrement contenue dans `main` |
| `sentinel/signed-alerts` | 5 | 2026-11-13 | archiver | périmée : tous ses fichiers et toutes ses fonctions existent sur `main` en version plus récente |
| `sentinel/simulator` | 11 | 2026-11-13 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `fn set_allowed_senders` (renommé `set_allowed_peers`) |
| `sentinel/structure` | 1 | 2026-11-13 | archiver | périmée : tous ses fichiers existent sur `main` en version plus récente ; noms propres à la branche : `fn wire_version_is_one` (test trivial retiré) |
