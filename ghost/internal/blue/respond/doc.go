// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package respond is the response part of the blue module (decision D18,
// palier C3): what GHOST may do when an alert is raised, to defend a
// monitored system or at least limit the damage, and how every such action
// stays inside the authorization model of GHOST.
//
// GHOST proposes, for each type of response, an authorization level and the
// modes the administrator may choose from (Catalog). The administrator's
// playbook maps detection rules to responses with a mode:
//   - off: never;
//   - propose: GHOST prepares the request and an operator submits it;
//   - auto: GHOST submits the request itself as soon as the alert is
//     journaled.
//
// In every mode the request goes through the one authorized path of the
// core: the blue module's access control, the decision point (mandate,
// scope, ownership proof, operator, kill switch, level, rollback plan,
// approvals), the orchestrator (journaled before execution, interrupted by
// the kill switch) and the egress controller. Every response that modifies a
// system is level L5 (architecture §4.1: revocation, blocking): today it
// needs two approvals, one of them on the client side, bound to the exact
// request; "auto" then means that the submission is automatic, not that the
// approvals are skipped. Nothing here weakens a rule of the decision point.
//
// A response never targets anything outside the mandate: the target is
// always an asset of the client (the host itself, or the enforcement point
// the administrator declared for that response type); an outside address or
// an account is only a parameter of the action, which is applied on the
// client's own system. Responses are bounded in time and carry their
// rollback plan.
//
// Emergency stop (D20): Guard.Halt takes effect immediately and in memory,
// even when the ledger is unavailable, and is journaled as soon as it can be
// (a stop only refuses, so acting before journaling it is safe). Resuming is
// journaled before it takes effect, and only once every stop is journaled.
package respond
