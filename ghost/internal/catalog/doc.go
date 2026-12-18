// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package catalog is GHOST's methodology catalogue (feuille de route R2): a
// shared library of assessment techniques, each anchored to the recognised
// frameworks (MITRE ATT&CK, OWASP WSTG, PTES), and a coverage map that says
// honestly which techniques a GHOST engine exercises today and which are still
// gaps.
//
// Why it exists: an audit is only credible if it is methodical and its scope is
// legible. Until now the engines named techniques ad hoc (detectcheck carried
// free-text ATT&CK identifiers). This package turns that into one validated
// library: every entry has an internal identifier, a domain (network,
// infrastructure, application, cloud, identity, crypto), the authorization
// level it needs, the observable trace it is expected to leave, its framework
// references, and — when one exists — the GHOST engine and technique that
// perform it. Entries with no engine are declared gaps, so the coverage map
// doubles as a to-do list and a client-facing statement of what the assessment
// does and does not cover.
//
// It is pure data and logic: no network, deterministic output, fully testable.
// The coverage of the current engines is cross-checked against their real
// Name/Technique constants in the tests, so the catalogue cannot silently claim
// coverage an engine does not provide.
package catalog
