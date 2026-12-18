// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package apicu

import (
	"strings"
	"testing"
)

// The rule plan is built from nftables expressions (Linux only, C9).
func TestHostFirewallPlan(t *testing.T) {
	h := HostFirewall{OpenTCP: []uint16{443, 80}, AdminTCP: map[uint16][]string{22: {"192.0.2.0/24", "2001:db8::/32"}},
		EgressRestrict: true, EgressAllow: []string{"198.51.100.10"}, Resolvers: []string{"9.9.9.9"}}
	if err := h.Check(); err != nil {
		t.Fatal(err)
	}
	in, out := h.Rules()
	if len(in) != 4+2+2 || len(out) != 2+2+1 {
		t.Fatalf("%d input, %d output rules", len(in), len(out))
	}
	if !strings.Contains(h.Render(), "TCP 22 réservé à 192.0.2.0/24, 2001:db8::/32") {
		t.Fatal(h.Render())
	}
	for _, bad := range []HostFirewall{{}, {OpenTCP: []uint16{443}, EgressRestrict: true}, {AdminTCP: map[uint16][]string{22: {"x"}}}} {
		if bad.Check() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
