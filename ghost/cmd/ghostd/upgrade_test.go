// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestB34UpgradeCLI(t *testing.T) {
	d := t.TempDir()
	var o, e bytes.Buffer
	if run([]string{"upgrade", "migrate", "-data", d}, &o, &e) != 0 {
		t.Fatal(e.String())
	}
	o.Reset()
	if run([]string{"upgrade", "status", "-data", d}, &o, &e) != 0 || !strings.Contains(o.String(), "schéma des données 2") {
		t.Fatal(o.String(), e.String())
	}
	if run([]string{"upgrade", "migrate", "-data", d, "-to", "1"}, &o, &e) != 0 {
		t.Fatal(e.String())
	}
}
