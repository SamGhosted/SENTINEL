// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"os"
	"testing"
)

// B16: the published corpus measures are those of the current rules.
// After a rule change, regenerate: go run ./cmd/ghostd blue corpus > ../docs/ghost/CORPUS-REJEU.txt
func TestCorpusPublished(t *testing.T) {
	var out, errb bytes.Buffer
	if code := cmdBlueCorpus(context.Background(), nil, &out, &errb); code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, errb.String(), out.String())
	}
	pub, err := os.ReadFile("../../../docs/ghost/CORPUS-REJEU.txt")
	if err != nil {
		t.Skip("published file not in this checkout")
	}
	if !bytes.Equal(pub, out.Bytes()) {
		t.Fatal("docs/ghost/CORPUS-REJEU.txt is stale: regenerate it")
	}
}
