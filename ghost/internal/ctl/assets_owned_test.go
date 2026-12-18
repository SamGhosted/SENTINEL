// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"testing"
)

// E13: the proven assets are listed (the surface watch reads them).
func TestAssetsOwned(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	raw, err := r.op(s, OpAssetsOwned, "", nil)
	var out []OwnedAsset
	if err != nil || json.Unmarshal(raw, &out) != nil || len(out) == 0 {
		t.Fatalf("%s %v", raw, err)
	}
	for _, a := range out {
		if a.Identifier == "" || a.Expires.IsZero() {
			t.Fatalf("%+v", a)
		}
	}
}
