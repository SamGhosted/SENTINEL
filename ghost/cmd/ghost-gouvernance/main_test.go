// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func TestCommands(t *testing.T) {
	now := func() time.Time { return time.Date(2026, 11, 23, 0, 0, 0, 0, time.UTC) }
	for cmd, want := range map[string]string{"pssi": "PSSI", "ebios": "Atelier 4", "soa": "Déclaration d'applicabilité"} {
		var o, e bytes.Buffer
		if c := run([]string{cmd, "-org", "PME", "-capabilities", "GHOST Blue=8.15,8.16"}, now, &o, &e); c != 0 || !strings.Contains(o.String(), want) {
			t.Errorf("%s: %d %s", cmd, c, e.String())
		}
	}
	var o, e bytes.Buffer
	if run([]string{"soa"}, now, &o, &e) == 0 {
		t.Error("accepted without -org")
	}
}
