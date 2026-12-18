// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package egress

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// FuzzAuthorize checks the connection-time decision against an independent
// reading of the token: whatever the destination string, an allowed one is a
// parsable, unscoped, ordinary address inside a listed range, on a listed
// port.
func FuzzAuthorize(f *testing.F) {
	for _, s := range []string{
		"192.0.2.7:443", "[::ffff:192.0.2.7]:443", "[2001:db8::1]:443", "[2001:db8::1%eth0]:443",
		"198.51.100.255:443", "0.0.0.0:443", "[::]:443", "[64:ff9b::c000:207]:443", "192.0.2.7:0",
		"192.0.2.7:65979", "[::ffff:c000:207]:443", "192.000.002.007:443", " 192.0.2.7:443",
	} {
		f.Add("tcp4", s)
	}
	f.Add("udp4", "192.0.2.7:53")
	f.Add("tcp", "192.0.2.7:443")
	ranges := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.7/32"),
		netip.MustParsePrefix("198.51.100.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	f.Fuzz(func(t *testing.T, network, dest string) {
		clock := &fakeClock{t: t0}
		c, err := New(testConfig(clock, nil))
		if err != nil {
			t.Fatal(err)
		}
		c.cfg.allowLoopback = false
		s, err := c.Open(bg, token(clock, "r1", []string{"192.0.2.7", "198.51.100.0/24", "2001:db8::/32"}, []int{53, 443}, 1<<30))
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		if s.authorize(bg, network, dest, nil) != nil {
			return
		}
		if network != "tcp4" && network != "tcp6" {
			t.Fatalf("allowed network %q", network)
		}
		ap, err := netip.ParseAddrPort(dest)
		if err != nil || ap.Addr().Zone() != "" {
			t.Fatalf("allowed unparsable or scoped %q", dest)
		}
		if !slices.Contains([]int{53, 443}, int(ap.Port())) {
			t.Fatalf("allowed port %d", ap.Port())
		}
		ip := ap.Addr().Unmap()
		if ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsLinkLocalUnicast() {
			t.Fatalf("allowed special %s", ip)
		}
		for _, r := range ranges {
			if r.Addr().Is4() == ip.Is4() && r.Contains(ip) {
				return
			}
		}
		t.Fatalf("allowed %s outside the token", ip)
	})
}

// Whatever an engine passes, what reaches the ledger is valid UTF-8 and
// bounded.
func FuzzClean(f *testing.F) {
	f.Add("tcp\xff")
	f.Add(strings.Repeat("é", 400))
	f.Fuzz(func(t *testing.T, s string) {
		c := clean(s)
		if !utf8.ValidString(c) || len(c) > maxJournalField+len("…") {
			t.Fatalf("clean(%q) = %q", s, c)
		}
		if utf8.ValidString(s) && len(s) <= maxJournalField && c != s {
			t.Fatalf("clean changed a short valid string: %q -> %q", s, c)
		}
	})
}
