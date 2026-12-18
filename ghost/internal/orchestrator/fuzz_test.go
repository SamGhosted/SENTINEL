// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package orchestrator

import (
	"testing"
	"unicode/utf8"
)

// FuzzTruncate: whatever an engine returns, what reaches the ledger is valid
// UTF-8 and bounded, so the ledger never refuses an outcome entry for it.
func FuzzTruncate(f *testing.F) {
	for _, s := range []string{"", "ok", "\xff", "é", string(make([]byte, 600)), "a\xe2\x82"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := truncate(s)
		if !utf8.ValidString(out) || len(out) > 512 {
			t.Fatalf("truncate(%q) = %q", s, out)
		}
		if utf8.ValidString(s) && len(s) <= 512 && out != s {
			t.Fatalf("short valid text changed: %q -> %q", s, out)
		}
	})
}
