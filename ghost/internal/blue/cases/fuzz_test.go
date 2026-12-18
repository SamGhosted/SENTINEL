// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cases

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
)

// Whatever bytes are presented as an export, VerifyBundle refuses them or
// they are a bundle whose digests all match.
func FuzzVerifyBundle(f *testing.F) {
	f.Add([]byte(`{"case":{"id":"case-0000000000000000"},"artifacts":[],"digest":""}`))
	f.Add([]byte(`{"artifacts":[{"digest":"x","content":[]}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if VerifyBundle(raw) != nil {
			return
		}
		var bd Bundle
		if err := json.Unmarshal(raw, &bd); err != nil {
			t.Fatal(err)
		}
		for _, a := range bd.Artifacts {
			s := sha256.Sum256(a.Content)
			if hex.EncodeToString(s[:]) != a.Digest {
				t.Fatal("artifact accepted with another digest")
			}
		}
	})
}
