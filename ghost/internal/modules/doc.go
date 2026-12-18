// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package modules draws the boundary between the common base of a GHOST
// instance and its optional modules (decision D21).
//
//   - Base (always on): identity, keys, audit ledger, authorization model
//     (decision point, mandates, approval, kill switch), egress controller,
//     logging. Lives in internal/app, policy, audit, approval, egress, ...
//   - Module red (internal/modules/red): the authorized assessment engines
//     (passive, cbom, discovery) and their registration. Enabled by default.
//   - Module blue (internal/modules/blue): continuous defense (D18). This
//     version provides monitoring (collection and correlation,
//     internal/blue/monitor), detection (internal/blue/detect) and
//     response (internal/blue/respond); its one engine, blue-response,
//     applies authorized defensive responses through the core. The
//     investigation and overview (internal/blue/investigate) read both
//     modules: the red module's executions annotate blue alerts. A module with no
//     implementation would answer ErrNotAvailable.
//
// An instance declares its enabled modules (world.json "modules"). A request
// that belongs to a module that is not enabled, or not available, is refused
// and journaled (fail closed) by the caller using Registry and Set.
package modules
