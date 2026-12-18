// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package red

import "testing"

// TestChildRegistryCoversEveryEngine guards the integration between the host
// side and the isolated child: the host wraps every engine Factories() builds
// for isolation, so each engine the module declares MUST be buildable in the
// child. A name declared by the module but missing from ChildRegistry() means
// that engine cannot run through "ghostd serve" (it fails at request time with
// "engine X is not available in the isolated process"), which is exactly the
// kind of mismatch this test exists to catch.
func TestChildRegistryCoversEveryEngine(t *testing.T) {
	reg := ChildRegistry()
	for _, name := range (Module{}).Engines() {
		if _, ok := reg[name]; !ok {
			t.Errorf("engine %q is declared by the red module but cannot be built in the isolated child", name)
		}
	}
	if len(reg) != len((Module{}).Engines()) {
		t.Errorf("child registry has %d engines, the module declares %d: they must match", len(reg), len((Module{}).Engines()))
	}
}
