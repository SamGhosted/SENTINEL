// Package app assembles the GHOST decision point on top of the real
// file-backed audit ledger (docs/ghost/ARCHITECTURE.md §5, §6).
//
// It owns no logic of its own: audit.FileLedger records, policy.Engine
// decides. The package only wires them together, loads or generates the
// development signing key (decision D11) and offers a demo data set backed by
// the in-memory stores of the policy package.
package app
