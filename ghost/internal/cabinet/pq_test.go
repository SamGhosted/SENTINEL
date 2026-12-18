// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cabinet

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

func TestSealHybrid(t *testing.T) {
	k, _ := pqsig.GenerateKey()
	s, err := SealHybrid([]byte("rapport"), k, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(s)
	if _, err := Verify([]byte("rapport"), raw, k.Public().Bytes()); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify([]byte("rapport modifié"), raw, k.Public().Bytes()); err == nil {
		t.Fatal("modified document accepted")
	}
}
