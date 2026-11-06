// Package isolation runs an engine's Execute in a child process that has no
// network of its own (docs/ghost/ISOLATION.md, architecture §4.3).
//
// The parent keeps the execution token, the keys and the ledger. For one
// execution it re-executes the program (MaybeRunChild) in a new network
// namespace, with an empty root and no capability, and relays the engine's
// requests: the engine asks for a connection, the parent opens it through the
// egress controller (same token, address and rate checks, same journaling),
// then hands the connected TCP socket to the child (SCM_RIGHTS). The child
// has no other way out. Its result comes back over the same channel and the
// parent journals it.
//
// Isolation is verified from the outside after the child starts (own network
// namespace, empty root, no capability); if it cannot be established the
// execution is refused and the refusal journaled (ErrNotIsolated). The only
// exception is Config.AllowDegraded, an explicit development fallback that is
// journaled as "isolation.degraded" and is not an isolation.
//
// Linux only (the target deployment); the engine program must be statically
// linked (CGO_ENABLED=0) to run in an empty root.
package isolation
