// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package cvefeed keeps GHOST's offline CVE data set fresh WITHOUT breaking the
// air-gap of the correlation engine (decision D40).
//
// The engine internal/vuln never touches the network: it correlates products
// and versions against a local ghost.cvedata.v1 data set, offline and
// deterministic. This package is the separate, network-allowed component that
// FEEDS that data set: given a list of packages (by ecosystem), it queries an
// international vulnerability database (OSV first — an open feed that
// aggregates many sources), normalises the answers to the exact
// ghost.cvedata.v1 shape, validates them with vuln.ParseDataset (unknown
// fields refused), and returns the bytes to write to disk.
//
// It runs out of band (ghostd cve update, on a twice-weekly schedule, see
// docs/ghost/MISE-A-JOUR-CVE.md), never inside the isolated engine process and
// never during an assessment. A run that fails or finds nothing leaves the
// previous data set untouched: no silent regression. Everything is bounded
// (response size, entries, per-entry ranges) and keyed to a CVE identifier
// (an OSV record without a CVE alias is skipped, since the engine's ids are
// CVE ids).
package cvefeed
