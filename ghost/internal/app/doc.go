// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package app assembles the GHOST core on top of the real file-backed audit
// ledger (docs/ghost/ARCHITECTURE.md §4 to §8).
//
// It owns no decision logic: audit.FileLedger records, policy.Engine decides,
// approval.Service approves and engages kill switches, egress.Controller
// bounds the traffic and orchestrator.Orchestrator drives the lifecycle. The
// package wires them onto the same stores (the MandateBook for mandates, one
// approval store for approvals, kill switches and execution state, one
// ledger), makes the orchestrator's egress and start hooks mandatory, and
// provides the production kill authority for the organisation, mandate and
// instance scopes. It also loads or generates the development signing key
// (decision D11) and offers a demo data set.
package app
