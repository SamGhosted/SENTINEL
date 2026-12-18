// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package apicu

import (
	"os"
	"testing"

	"github.com/google/nftables"
)

// TestNftablesLive applies the ruleset on the real kernel; it runs only
// with GHOST_NFT_LIVE=1 (needs CAP_NET_ADMIN, changes the host firewall).
func TestNftablesLive(t *testing.T) {
	if os.Getenv("GHOST_NFT_LIVE") != "1" {
		t.Skip("set GHOST_NFT_LIVE=1 on a disposable machine")
	}
	h := HostFirewall{OpenTCP: []uint16{1}, AdminTCP: map[uint16][]string{2: {"192.0.2.0/24", "2001:db8::/32"}},
		EgressRestrict: false}
	if err := h.Apply(); err != nil {
		t.Fatal(err)
	}
	defer RemoveHostFirewall()
	c, _ := nftables.New()
	tables, err := c.ListTables()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tb := range tables {
		if tb.Name == nftTable {
			found = true
			chains, _ := c.ListChains()
			n := 0
			for _, ch := range chains {
				if ch.Table.Name == nftTable {
					rules, err := c.GetRules(tb, ch)
					if err != nil {
						t.Fatal(err)
					}
					n += len(rules)
				}
			}
			if n != 4+1+2 {
				t.Fatalf("%d rules in the kernel", n)
			}
		}
	}
	if !found {
		t.Fatal("table not in the kernel")
	}
}
