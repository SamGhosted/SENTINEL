// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package egress implements the egress controller (architecture §4.3): the
// only way out of an engine's isolated environment. A connection leaves only
// if an execution token verified by the policy package covers it.
//
// The destination is checked at connection time, on the address the socket is
// really being connected to (net.Dialer ControlContext), never on an address
// supplied by the caller or resolved earlier. The controller does not resolve
// names: the decision point already resolved the targets into the token
// (§4.2), and a lookup made on an engine's behalf would itself be traffic
// leaving the isolated environment, outside the token (a DNS exfiltration
// channel). Loopback, link-local, multicast and IPv4-embedding IPv6 prefixes
// are refused whatever the token says.
//
// The token's rate limit applies to connection attempts and to each UDP
// datagram. Every refusal is fail closed and journaled (bounded, so refusals
// cannot flood the ledger; engine-supplied strings are sanitized so the
// ledger never refuses the record). A token opens one session, once: it
// cannot be replayed after the session ends. A session cannot outlive its
// token: at expiry, or when a kill switch is engaged, its connections and
// connection attempts in progress are cut.
//
// The controller reads the same kill switches (global and organisation) and
// the same mandate state (suspension, window) as the decision point and the
// orchestrator: a session does not open, and an open one is cut within the
// polling period, while any of them stops the mandate, so an engine that
// ignores its cancellation loses its network access too. The orchestrator
// retires an execution's token when the execution ends (Retire): no traffic
// follows the journaled end.
//
// The set of consumed tokens lives in memory; so that a restart cannot reopen
// a used token, a controller refuses tokens issued before it started. Two
// controllers sharing one signing key do not share that set: each instance
// must run a single controller. ICMP and raw sockets are not supported.
package egress
