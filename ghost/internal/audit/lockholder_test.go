// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build linux

package audit

import (
	"fmt"
	"os"
	"strings"
	"testing"
)

// TestSecondOpenNamesTheHolder: the refusal says which process holds the
// ledger (lab correction C20).
func TestSecondOpenNamesTheHolder(t *testing.T) {
	dir := t.TempDir()
	unlock, err := lockDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	_, err = lockDir(dir)
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("process %d", os.Getpid())) {
		t.Fatalf("%v", err)
	}
}
