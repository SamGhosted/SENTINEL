// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package addrslice

import "testing"

func TestApply(t *testing.T) {
	tok := []string{"192.0.2.0/23", "198.51.100.7"}
	if got, err := Apply(tok, ""); err != nil || len(got) != 2 {
		t.Fatalf("no slice: %v %v", got, err)
	}
	if got, err := Apply(tok, "192.0.3.0/24,198.51.100.7"); err != nil || len(got) != 2 || got[0] != "192.0.3.0/24" || got[1] != "198.51.100.7/32" {
		t.Fatalf("slice: %v %v", got, err)
	}
	for _, bad := range []string{"192.0.4.0/24", "192.0.2.0/22", "10.0.0.1", "nonsense"} {
		if _, err := Apply(tok, bad); err == nil {
			t.Fatalf("%s must be refused: it widens or leaves the token", bad)
		}
	}
}
