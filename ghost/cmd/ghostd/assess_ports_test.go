// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"slices"
	"testing"
)

// The console's "Évaluer le réseau" form passes these values to -ports
// (internal/console/actions.go rePorts): each must be accepted.
func TestAssessPortsAcceptsConsoleValues(t *testing.T) {
	for _, v := range []string{"", "infra", "web", "80", "22,80,3000,5000,8080", "8000-8010", "22,8000-8002"} {
		if _, err := assessResolvePorts(v); err != nil {
			t.Errorf("%q refused: %v", v, err)
		}
	}
	got, _ := assessResolvePorts("22,8000-8002,22")
	if !slices.Equal(got, []int{22, 8000, 8001, 8002}) {
		t.Errorf("ranges/duplicates: %v", got)
	}
	for _, v := range []string{"abc", "0", "70000", "90-80", "1-2000", "infra,web"} {
		if _, err := assessResolvePorts(v); err == nil {
			t.Errorf("%q accepted", v)
		}
	}
}
