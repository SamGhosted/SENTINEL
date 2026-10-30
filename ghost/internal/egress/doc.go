// Package egress implements the egress controller (architecture §4.3): the
// only way out of an engine's isolated environment. A connection leaves only
// if an execution token verified by the policy package covers it.
//
// The destination is checked at connection time, on the address the socket is
// really being connected to (net.Dialer.Control), never on an address supplied
// by the caller or resolved earlier. A name may resolve to anything, including
// something that changes between two lookups (DNS rebinding): only the
// resulting socket address matters.
//
// Every refusal is fail closed. A token opens one session, once: it cannot be
// replayed after the session ends, and a session cannot outlive the token.
package egress
