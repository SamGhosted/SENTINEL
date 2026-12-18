// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package monitor is the monitoring base of the blue module (decision D18,
// palier C1): the normalized security event, the sources that deliver raw
// records, the collector that validates and attributes them, and the
// correlator that indexes recent events by entity.
//
// Everything a source delivers is untrusted: a monitored system may be in the
// hands of an unauthorized actor, who then controls its logs. Records are
// therefore bounded in size, strictly decoded, checked field by field, and
// refused as a whole on the first anomaly (no repair, no partial event). Free
// text is the only field that is cleaned rather than refused.
//
// Monitoring is bound to the authorization model of GHOST, like every other
// capability:
//   - a source is declared by the instance administrator for one
//     organization and one mandate; a batch is refused while that mandate is
//     unknown, belongs to another organization, is outside its window or
//     suspended, or while the organization's kill switch is engaged;
//   - an event is kept only when its host is an asset of that mandate, by
//     exact identifier or inside a declared address range, and not excluded:
//     events about anything else are refused, never used to widen the scope;
//   - every batch is journaled (counts and digest, never the content, §6.1)
//     before any accepted event reaches the sinks; if the ledger cannot
//     record it, nothing is processed (fail closed).
//
// Correlation windows run on the GHOST clock (the time a record is received),
// not on the time a source claims: a backdated record cannot slip out of a
// window. The claimed time is kept, bounded, for the investigation.
//
// Nothing here modifies a monitored system. Detection (C2) and response (C3)
// plug in as sinks.
package monitor
