#!/bin/sh
# Copyright (c) 2026 SamGhosted. All rights reserved.
# Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
# without the author's written permission (see LICENSE at the repository root).
# Branch clean-up of SamGhosted/SENTINEL, prepared by the audit of
# 2026-11-22 (docs/NETTOYAGE-BRANCHES-2026-11-22.md). To be run by the
# repository owner: the audit session could only push to its own branch.
#
# 1. Every branch NOT merged into main is first kept as a tag
#    archive/<branch> pointing at its exact last commit (nothing is lost:
#    `git checkout archive/<branch>` brings it back).
# 2. Then every branch except main is deleted on GitHub.
#
# Run from a clone with push rights, AFTER merging
# claude/sweet-dijkstra-cv3pau into main (it carries what was taken from
# ghost/smb-db-snmp, ghost/r7-conception and codex/red-team-center).
# Dry run by default; pass --apply to act.
set -eu
apply=0
[ "${1:-}" = "--apply" ] && apply=1
run() { if [ $apply = 1 ]; then "$@"; else echo "would run: $*"; fi; }

git fetch --prune origin

# GitHub refuses to delete the default branch, and main must be it before
# anything else is removed (on 2026-11-22 the default was
# claude/ghost-architecture). Settings > General > Default branch > main.
default="$(git ls-remote --symref origin HEAD | sed -n 's|^ref: refs/heads/\(.*\)\tHEAD$|\1|p')"
if [ "$default" != "main" ]; then
	echo "stop: the default branch on GitHub is '$default', not main; make main the default branch first" >&2
	exit 1
fi

# Branches with commits not in main: archived as tags first.
UNMERGED="
claude/ghost-architecture
claude/ghost-skeleton
codex/red-team-center
ext/claude-blue-c1
ext/claude-blue-c2
ext/claude-blue-c3
ext/claude-blue-c4
ext/claude-blue-d1
ext/claude-blue-d2
ext/claude-blue-d3
ext/claude-blue-d4
ext/claude-blue-d5
ext/claude-blue-d6
ext/claude-blue-d7
ext/claude-blue-d8
ext/claude-ci
ext/claude-ci-cancelled
ext/claude-ci-demo
ext/claude-fix-fuzzexpand
ghost/active-conduct
ghost/approval-keyed-verifier
ghost/approval-service
ghost/audit-ledger
ghost/audit-noyau-v0
ghost/autorun-r9
ghost/bench-harness
ghost/bench-widen-detect-tune
ghost/blue-connectors-d2
ghost/blue-palier-d
ghost/configurable-durations
ghost/crypto-inventory-cbom
ghost/egress-controller
ghost/engine-fingerprint-r3
ghost/engine-isolation
ghost/engine-l1-passive
ghost/engine-l2-discovery
ghost/engine-l3-active
ghost/engine-l3-detectcheck
ghost/engine-l5-remediate
ghost/finding-quality
ghost/ghostd-engines-cli
ghost/idacquire-r5
ghost/idgraph-attackpath
ghost/integration-ghostd
ghost/l3-proof-freshness
ghost/module-split
ghost/orchestrator
ghost/ownership-mandates
ghost/pdp-ledger-wiring
ghost/persistent-stores
ghost/policy-engine
ghost/r7-conception
ghost/smb-db-snmp
ghost/web-console-d
ghost/webcheck-attackpath
sentinel/country-packs
sentinel/identity-store
sentinel/mesh
sentinel/messaging
sentinel/minors
sentinel/signed-alerts
sentinel/simulator
sentinel/structure
"
# Branches whose every commit is already in main.
MERGED="
docs/audit-followup
ghost/analysis-assistant
ghost/bump-go-1.26.11
ghost/cve-os-release
ghost/emergency-journal
ghost/gofmt-drift
ghost/idacquire-cli
ghost/ingest-quarantine
ghost/integrate-pending
ghost/ocsf-criticality
ghost/prometheus-metrics
ghost/scenarios-docs
ghost/sensor-mtls
ghost/sigma-import
ghost/smb-protocol-engine
ghost/terrain-layer
ghost/todo-sync-point-e
ghost/visibility-timings
ghost/vuln-priorities
ghost/web-netmap
sentinel/academy-paths
sentinel/ai-level2
sentinel/android-app
sentinel/android-ui-tests
sentinel/androidx-update
sentinel/approx-position
sentinel/authority-xmldsig
sentinel/backend
sentinel/community-mesh-ui
sentinel/e2e-acceptance
sentinel/eye-advanced-fork
sentinel/eye-aggregator
sentinel/eye-globe
sentinel/ffi
sentinel/fmt-fix
sentinel/go-vuln-fixes
sentinel/hardening
sentinel/hardening-coverage
sentinel/history-catch-up
sentinel/ios-app
sentinel/mailbox-keys
sentinel/maplibre-offline
sentinel/mesh-fairness
sentinel/mesh-revocations
sentinel/mls-persistence
sentinel/mobile-builds
sentinel/mobile-ci-authority
sentinel/modules
sentinel/modules-report-nov
sentinel/msg-persistence
sentinel/multi-device
sentinel/own-device-sync
sentinel/pack-contents-use
sentinel/pack-delivery
sentinel/plan-editing
sentinel/pq-init-hardening
sentinel/prepare-scenarios
sentinel/pwa
sentinel/relay-claims
sentinel/residual-fixes
sentinel/roadmap-status
sentinel/robustness-hardening
"

for b in $UNMERGED; do
	git rev-parse -q --verify "refs/remotes/origin/$b" >/dev/null || { echo "skip $b (gone)"; continue; }
	run git tag -f "archive/$b" "origin/$b"
done
if [ $apply = 1 ]; then
	git push origin $(for b in $UNMERGED; do printf 'refs/tags/archive/%s ' "$b"; done)
else
	echo "would push the archive/* tags"
fi

for b in $MERGED $UNMERGED; do
	# Never delete a branch that gained commits since this script was written
	# without looking at it again.
	if [ -n "$(printf '%s\n' $MERGED | grep -x "$b")" ] && [ "$(git rev-list --count origin/main..origin/$b 2>/dev/null || echo 0)" != 0 ]; then
		echo "KEEP $b: it now has commits that are not in main; review it first"
		continue
	fi
	run git push origin --delete "$b"
done
echo "done (apply=$apply)"
