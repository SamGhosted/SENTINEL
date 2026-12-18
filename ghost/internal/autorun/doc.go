// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package autorun is GHOST's autonomous assessment launcher (workstream R9).
//
// From one Objective (a mandate, targets, the highest level the mandate
// grants, the operator's declarations and, optionally, a client identity
// export) the Runner plans a sequence of the engines that already exist,
// executes every step by the guarded path only, composes the findings and
// produces one report.Report.
//
// What it is not: it introduces no capability. Every step is an existing,
// benign engine; the Runner never calls an engine's Execute. It calls Plan
// (which executes nothing) and hands each planned request to the guard
// (app.App.Submit), where the decision point, the ledger (journaled before
// execution, fail closed), the execution token and the egress controller
// apply exactly as for a manual request. When the decision point asks for a
// human approval the Runner asks the Approver it was given; with none, it
// stops (it never approves on its own).
//
// Planning (§12): reconnaissance (discovery, fingerprint, L2), exposure
// confirmation (active, L3), web conformity (webcheck, L3), characterization
// (investigate, L4). A step is planned only if its level does not exceed the
// objective's maximum level (itself capped at L4) and, from L3 up, its
// technique is announced in the campaign frame of the objective. Anything
// else is listed as skipped, with the reason.
//
// The Runner halts, fail closed, at the first denied step, interrupted
// execution or error from the guard (egress refusal, kill switch, token): the
// remaining steps are reported as not run and the report states it is
// partial. Findings already collected stay in the report.
//
// Composition is offline: with an identity export, internal/idgraph and
// internal/attackpath relate the exposures found to escalation paths toward
// critical assets (hypotheses, not proofs).
//
// Living proof of impact is out of scope (docs/ghost/PREUVE-IMPACT.md): no
// such engine exists here. The Spec table is the extension point: a future
// engine, once reviewed, is one more Spec and runs through the same guarded
// path, under the same level, campaign and halt rules.
//
// The Runner is deterministic given its injected clock and bounded in targets
// and steps.
package autorun
