// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package idgraph is GHOST's identity-graph analysis (architecture §15.3,
// CdC §5.5). It is the read-only core of the L2 "identity graph" capability:
// given a client-provided snapshot of principals (users, groups, roles,
// service identities), the access relations between them, and which assets are
// critical, it maps the privilege-escalation paths that lead from an entry
// identity to a critical asset, and points out the relations that appear on the
// most of those paths — the cuts a client gets the most risk reduction from.
//
// It is deliberately offline and pure: it reads a snapshot and computes, it
// never touches a directory, a cloud tenant or the network. Acquiring the
// snapshot (reading Active Directory, Entra ID or cloud roles through a
// client-provided read account) is a separate L2 step that goes through the
// guarded path like any other engine; this package is what that step's data is
// fed into, and what turns it into findings (§13). Keeping the analysis
// separate from the acquisition means the risk-bearing part (a read account on
// the client's directory) is small and auditable, and the graph reasoning is
// deterministic and fully testable on fixtures.
//
// The reasoning is reachability-based, so it stays polynomial and bounded: for
// each declared entry principal it computes the critical assets reachable by
// following access relations, and one shortest example path to each. It does
// not enumerate every path (that is exponential); the relations it recommends
// cutting are ranked by how many of the example escalation paths traverse them,
// which the report states plainly rather than claiming a guaranteed minimum
// cut. Everything is bounded (node, edge and result ceilings) and produced in a
// fixed order, so the same snapshot always yields the same bytes.
package idgraph
