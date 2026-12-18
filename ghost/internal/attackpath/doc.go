// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package attackpath is GHOST's offline path-composition analysis (R6). It
// joins two things GHOST already produces separately: an exposure finding on
// a host (a finding.Set from an engine such as webcheck, active or
// fingerprint) and a privilege-escalation graph (an idgraph.Export). Where
// the client says which identity runs on an exposed host, it composes the
// two into ordered, scored path hypotheses: "an exposure on this host could
// be a first step toward that critical asset".
//
// It is deliberately offline and pure, like idgraph: it reads one input
// document and computes. It never opens a socket, resolves a name, touches a
// directory or executes anything. A scenario is a hypothesis, never a proof:
// the exposure and the escalation path were each established (or deduced) on
// their own, and nothing shows that the first leads to the second. Every
// scenario and every finding says so, and a finding is "probable" at best.
//
// Everything is bounded (input size, bindings, scenarios, path length) and
// produced in a fixed order, so the same input and time always give the same
// bytes (§13).
package attackpath
