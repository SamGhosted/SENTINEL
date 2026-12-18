// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package persist is the append-only, hash-chained journal behind GHOST's
// durable stores (approvals, token issuance; docs/ghost/ARCHITECTURE.md §5-§7).
//
// A journal is one file of JSON lines. Every line carries its sequence number,
// the hash of the previous line and its own hash (SHA-256 from the standard
// library; the first line chains from a seed naming the journal, so a file
// cannot be swapped for another store's). Opening a journal reads and
// re-verifies every line: a line that is torn, unparsable, out of sequence or
// whose hash does not match makes Open fail, and so the start of the process.
// There is no silent recovery.
//
// Appends store the payload in its canonical encoding/json form (what is
// hashed is what is read back), write one whole line, fsync it, and only then
// return. A failed append poisons the journal: every later append fails, and
// the file is cut back to its last acknowledged entry so that an entry
// reported as not recorded does not come back at the next start. The directory is created 0700 and the file
// 0600; a symbolic link or a file writable by others is refused. One writer
// process: an exclusive advisory lock on a sidecar file is held until Close.
//
// Limits: the chain detects modification, reordering and removal in the
// middle of the file, not the removal of its last lines (nothing later
// refers to them); anchoring the head hash outside the file is the answer
// and is not done here. This is integrity against accidents and casual
// editing, not against an attacker who can rewrite the whole file.
package persist
