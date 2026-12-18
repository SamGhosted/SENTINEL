// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package ctl makes the GHOST core drivable by an operator on one machine
// (docs/ghost/GHOSTD.md).
//
// It adds no authority of its own. A Server wraps the assembly of package app
// (decision point, approval service, orchestrator, egress controller, the one
// ledger) with the passive, cbom and discovery engines registered, and exposes a small
// JSON-lines protocol on a Unix socket reachable by its owner only. Every
// request goes through app.Submit, hence through the authorized path:
// orchestrator, decision point, journal, token, egress controller. A client
// (Call) sends one operation and reads one answer.
//
// State that must survive a restart is kept in the data directory (.ghost-dev
// by default, ignored by Git): the public keys of mandate signatories, every
// published mandate version, and the kill switches that were engaged. A
// restart can only restore a stop, never lift one: the stops are those of
// kill.jsonl and every killswitch.engaged entry of the verified ledger, and a
// mandate is never restored at an older version than the latest one saved. Approvals are kept in
// memory only: after a restart a request needs its approvals again (fail
// closed).
//
// Nothing secret is stored or printed here. The ledger signing key and the
// development signatory keys are files created by package app (mode 0600,
// refused inside a Git work tree unless ignored); only their paths appear.
package ctl
