// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package detect is the detection engine of the blue module (decision D18,
// palier C2): declarative rules evaluated in real time on the stream of
// accepted events, and the alerts they raise.
//
// The engine is a monitor.Sink: the collector hands it every accepted event,
// in order, after the batch was journaled. Rules are data, not code: a rule
// has a type (match, threshold, distinct, sequence), event filters, the
// entity it groups on, a threshold and a window. The built-in catalogue is
// versioned; the instance administrator can disable or tune a rule within
// bounds, allow known entities (a scanner of the client's own, for
// instance), and declare rules of the same form. Nothing a source sends can
// add or change a rule.
//
// Robustness against evasion:
//   - windows run on the GHOST clock (monitor.Event.Received), so backdated
//     records cannot slip out of a window;
//   - rules group per organization, across all its sources, so spreading
//     events over several sources does not split a count;
//   - user names are compared case-insensitively, so case variations of one
//     account do not split a count;
//   - state is bounded; when live state has to be evicted, or alerts cannot
//     be queued, the engine raises its own saturation alert instead of
//     going silently blind.
//
// False positives are kept in check by per-entity suppression (one alert per
// rule and entity per cooldown), thresholds that need several events, the
// administrator's allow-list, and tests on benign traffic.
//
// Every alert is journaled (rule, severity, entity digest, evidence range;
// never the entity itself or event content) before it is handed to the
// emitters. If the ledger is unavailable, alerts stay pending and are
// retried: they are neither lost nor shown unjournaled. Detection modifies
// no monitored system; responses are C3.
package detect
