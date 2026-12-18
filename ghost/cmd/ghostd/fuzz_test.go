// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"encoding/json"
	"testing"
)

// The -in file of submit and approval is untrusted: a bare request or the
// answer of submit. Never a panic; what is accepted reads back the same.
func FuzzRequestFile(f *testing.F) {
	f.Add([]byte(`{"mandate":"m-1","engine":"passive","technique":"dns-records","targets":["a.example"],"level":"L1","justification":"j"}`))
	f.Add([]byte(`{"status":"awaiting_approval","request":{"id":"r","mandate":"m","engine":"e","technique":"t","targets":[],"level":3,"justification":"","created_at":"2026-11-04T00:00:00Z"}}`))
	f.Add([]byte(`{"request":null}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := requestFile(b)
		if err != nil {
			return
		}
		again, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := requestFile(again); err != nil && r.Check() == nil {
			t.Fatalf("accepted request does not read back: %v\n%s", err, again)
		}
	})
}
