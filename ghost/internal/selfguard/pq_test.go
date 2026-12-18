// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package selfguard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

func TestBuildHybrid(t *testing.T) {
	f := filepath.Join(t.TempDir(), "prog")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	k, _ := pqsig.GenerateKey()
	m, err := BuildHybrid("1", []string{f}, k, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(m)
	if _, err := Open(raw, k.Public().Bytes()); err != nil {
		t.Fatal(err)
	}
}
