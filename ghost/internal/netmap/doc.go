// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package netmap is the GHOST autonomous network discovery and mapping layer
// (layer "terrain knowledge"). From ONE objective, a network range declared
// in an active mandate, it chains the existing read-only engines and builds a
// map of the network: which devices answer, what runs on each, and what kind
// of device each probably is.
//
// It is a driver, not an engine: it never opens a socket. Every connection is
// made by the discovery and fingerprint engines, each request going through
// the guarded path (decision point, execution token, egress session,
// journal), exactly as an operator's request would:
//
//  1. discovery sweeps the range (one request, one token, journaled), on a
//     bounded list of usual ports and at a calm rate;
//  2. for each device that answered with an open port, fingerprint reads only
//     that host (its "hosts" parameter, which must lie inside the token) and
//     only the ports that were found open (banner, one HEAD request, or the
//     TLS handshake): service, version, certificate;
//  3. the two evidences are merged into a deterministic map
//     (format ghost.netmap.v1) with a "probable" device type per host and
//     simple observable relations (same certificate, same banner, same
//     software).
//
// Safety, in addition to what the engines already guarantee:
//
//   - the range must be exactly an asset of the mandate (the decision point
//     matches targets to registered assets: a sub-range is refused);
//   - the range size is bounded (at most 1024 addresses, 256 by default) and
//     so are the ports (at most 32) and the rate (at most 20 per second);
//   - the first refusal, incomplete result or error stops the whole run and
//     no map is produced (fail closed): there is no partial map that could be
//     mistaken for a complete one;
//   - the driver only plans requests inside the declared range: it never
//     widens the scope, never follows a name or an address it saw in a
//     banner or a certificate;
//   - everything that comes from the network is bounded and sanitized again
//     when the evidence is merged;
//   - device types are inferences from ports, banners and certificate hints,
//     never "confirmed".
package netmap
