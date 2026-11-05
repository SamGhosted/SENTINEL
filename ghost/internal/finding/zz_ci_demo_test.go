package finding

import "testing"

// TestCIDemoDeliberatelyBroken exists only to show that GHOST CI fails on a
// broken test. This branch must never be merged.
func TestCIDemoDeliberatelyBroken(t *testing.T) {
	if got, want := 1+1, 3; got != want {
		t.Fatalf("deliberately broken test: got %d, want %d", got, want)
	}
}
