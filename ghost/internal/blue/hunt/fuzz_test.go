// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hunt

import (
	"encoding/json"
	"reflect"
	"testing"
)

// Whatever JSON an analyst sends, Validate refuses it or accepts a
// hypothesis that stays valid and identical through the book's encoding.
func FuzzHypothesis(f *testing.F) {
	for _, h := range Templates() {
		h.Org = "acme"
		b, _ := json.Marshal(h)
		f.Add(b)
	}
	f.Add([]byte(`{"id":"x","title":"t","hypothesis":"h","org":"o","query":{"attrs":{"k":"*"}},"stack":["attr:k"]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var h Hypothesis
		if json.Unmarshal(raw, &h) != nil || h.Validate() != nil {
			return
		}
		b, err := json.Marshal(h)
		if err != nil {
			t.Fatal(err)
		}
		var again Hypothesis
		if err := json.Unmarshal(b, &again); err != nil || again.Validate() != nil {
			t.Fatalf("a valid hypothesis does not survive the book: %v", err)
		}
		if !reflect.DeepEqual(normalize(h), normalize(again)) {
			t.Fatal("round trip changed the hypothesis")
		}
	})
}

// normalize ignores the nil/empty distinction JSON does not keep.
func normalize(h Hypothesis) string {
	b, _ := json.Marshal(h)
	return string(b)
}
