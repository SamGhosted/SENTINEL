// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"os"
	"strings"
	"testing"
)

func TestHelp(t *testing.T) {
	h, err := loadHelp()
	if err != nil {
		t.Fatal(err)
	}
	if len(h.Topics) < 10 || len(h.Errors) < 10 {
		t.Fatalf("help too small: %d topics, %d errors", len(h.Topics), len(h.Errors))
	}
	for _, tp := range h.Topics {
		if tp.ID == "" || tp.Title == "" || !strings.HasPrefix(tp.Text, "# ") {
			t.Fatalf("topic without title: %+v", tp.ID)
		}
	}
	// The installation topic is the user guide itself: they must not drift.
	guide, err := os.ReadFile("../../../docs/ghost/GUIDE-UTILISATEUR.md")
	if err != nil {
		t.Skip("docs not available:", err)
	}
	copyB, _ := helpFS.ReadFile("help/02-installer.md")
	if string(guide) != string(copyB) {
		t.Fatal("help/02-installer.md differs from docs/ghost/GUIDE-UTILISATEUR.md: copy the guide again")
	}
}
