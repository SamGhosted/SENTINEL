// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package store is the durable event store of the blue module (palier D1):
// every accepted event is kept on disk, for the historical queries of the
// investigation and of threat hunting (D4), and so that a restart does not
// lose the monitoring history.
//
// Layout. The store is a directory of segments. A segment is a
// hash-chained journal (internal/persist) of events in Seq order, one JSON
// line each, bound to its file name. The last segment is active and
// receives the batches; it is sealed when it reaches its size or its time
// span. Sealing writes a small manifest (sequence range, count, reception
// times, organizations, head hash, size) and anchors the head hash in the
// audit ledger (blue.store.sealed): removing the last events of a sealed
// segment, which the chain alone cannot detect, then shows.
//
// Integrity. A sealed segment is re-verified (chain, head hash and count
// against its manifest) every time a query reads it; any mismatch is an
// error, never silently skipped. The active segment is verified when the
// store opens. A batch is recorded with one write and one fsync, all or
// nothing.
//
// Retention. Events are client data: they are kept only as long as the
// administrator decided (age) and within a disk budget (size). Expiry
// removes whole sealed segments, oldest first, and is journaled in the
// ledger (blue.store.expired, with the segment's head hash) before the
// files are removed; if the ledger refuses, nothing is removed. The audit
// ledger itself is never expired (architecture §6.4). The active segment is
// never removed.
//
// Queries are always scoped to one organization, bounded in results, and
// read only the segments whose time range and organizations can match.
package store
