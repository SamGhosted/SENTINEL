// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package audit is GHOST's tamper-evident, append-only audit ledger
// (docs/ghost/ARCHITECTURE.md §5 and §6).
//
// # Writing
//
// OpenFileLedger opens or creates a ledger directory and re-verifies all of
// it first; a corrupted or torn ledger is refused, never repaired. Append
// returns only once the entry is fsynced. Any Append error means the event
// was not recorded and the audited action must not run (fail closed); after
// an error that leaves the disk in an unknown state, the ledger refuses all
// further writes. There is no update or delete. Checkpoint signs, through a
// Signer, the Merkle root of the entries added since the previous checkpoint.
// The caller must anchor each returned Checkpoint outside GHOST (§6.2).
//
// # Format
//
// The directory holds segment-<first seq, 20 digits>.jsonl files, one JSON
// object per line, plus checkpoints.jsonl and a LOCK file. Each entry carries
// its sequence number (from 1, no gaps), the hash of the previous entry (zero
// for the first) and its own hash. Hashes are SHA-256 over a binary canonical
// encoding with domain separation (canonical.go), so they do not depend on
// JSON formatting; the JSON itself must also be in the exact form the ledger
// writes, or it is rejected. Times are UTC. Lines are limited to MaxLineSize.
//
// Checkpoints cover contiguous, non-overlapping ranges starting at 1. Their
// root is an RFC 6962 Merkle tree whose leaves are the entry hashes; the
// signature binds the key id, the range and the root. Because every entry
// hash includes the previous one, a checkpoint also commits to all history
// before its range.
//
// # Verifying
//
// Verify, VerifyAnchored and ReadVerified trust nothing in the directory but
// the public keys given by the caller. Prove builds an InclusionProof that
// VerifyInclusion checks with no access to the ledger. Errors that mean "not
// trustworthy" wrap ErrInvalid; other errors are I/O or usage problems. The
// ghost-verify command wraps these functions for clients (§6.3).
//
// # Known limits
//
// Entries after the last anchored checkpoint are covered by no signature:
// someone with write access to the disk can remove or rewrite them unnoticed
// until the next checkpoint is anchored. Checkpoint often and anchor every
// checkpoint. Likewise, only a comparison with anchored checkpoints
// (VerifyAnchored) reveals a history truncated together with its checkpoints,
// or two histories signed with the same key. Without flock (non-Unix), the
// caller must guarantee a single writer process.
package audit
