// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ownership

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
)

// ErrForbiddenAddress is returned when a connection would reach an address
// that is not public unicast (private, loopback, link-local, multicast,
// reserved, documentation, translation prefixes, cloud metadata…).
var ErrForbiddenAddress = errors.New("ownership: destination address not allowed")

// blockedPrefixes complements netip.Addr's predicates with special-purpose
// ranges (IANA IPv4/IPv6 special-purpose registries) that must never be
// reached by the verifier.
var blockedPrefixes = func() []netip.Prefix {
	var ps []netip.Prefix
	for _, s := range []string{
		"0.0.0.0/8",          // "this network"
		"100.64.0.0/10",      // shared address space (CGNAT; Alibaba metadata 100.100.100.200)
		"192.0.0.0/24",       // IETF protocol assignments (Oracle metadata 192.0.0.192)
		"192.0.2.0/24",       // TEST-NET-1
		"192.88.99.0/24",     // 6to4 relay anycast
		"198.18.0.0/15",      // benchmarking
		"198.51.100.0/24",    // TEST-NET-2
		"203.0.113.0/24",     // TEST-NET-3
		"240.0.0.0/4",        // reserved, includes broadcast
		"::/96",              // IPv4-compatible (deprecated), ::, ::1
		"::ffff:0:0/96",      // IPv4-mapped (checked after Unmap, kept for safety)
		"64:ff9b::/96",       // NAT64 well-known prefix: could reach internal IPv4
		"64:ff9b:1::/48",     // local-use NAT64
		"100::/64",           // discard-only
		"2001::/23",          // IETF protocol assignments (Teredo, ORCHID…)
		"2001:db8::/32",      // documentation
		"2002::/16",          // 6to4: embeds an arbitrary IPv4 address
		"3fff::/20",          // documentation
		"5f00::/16",          // SRv6 SIDs
		"fc00::/7",           // unique local (AWS metadata fd00:ec2::254)
		"fec0::/10",          // site-local (deprecated)
		"169.254.169.254/32", // cloud metadata (also link-local; explicit for clarity)
	} {
		ps = append(ps, netip.MustParsePrefix(s))
	}
	return ps
}()

// publicAddr reports whether a is a public unicast address the verifier may
// connect to.
func publicAddr(a netip.Addr) bool {
	a = a.Unmap().WithZone("")
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() ||
		a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsInterfaceLocalMulticast() ||
		a.IsMulticast() || a.IsUnspecified() {
		return false
	}
	for _, p := range blockedPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// dialControl returns a net.Dialer Control function that checks the address
// actually being connected to, after DNS resolution. Checking here rather than
// when resolving the name defeats DNS rebinding: whatever a name resolves to,
// and whichever of its addresses the dialer tries, the socket is only
// connected to a permitted address.
func dialControl(allow func(netip.Addr) bool) func(network, address string, _ syscall.RawConn) error {
	if allow == nil {
		allow = publicAddr
	}
	return func(network, address string, _ syscall.RawConn) error {
		if network != "tcp4" && network != "tcp6" {
			return fmt.Errorf("%w: network %q", ErrForbiddenAddress, network)
		}
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			return fmt.Errorf("%w: %q", ErrForbiddenAddress, address)
		}
		if !allow(ap.Addr()) {
			return fmt.Errorf("%w: %s", ErrForbiddenAddress, ap.Addr())
		}
		return nil
	}
}
