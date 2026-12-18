// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package confaudit

import (
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// TestFailTitleSaysWhatWasFound: a failed check reads as a gap with the
// observed value, in French; key-only root login is graded medium (C7).
func TestFailTitleSaysWhatWasFound(t *testing.T) {
	raw := []byte(`{"format":"ghost.confcollect.v1","platform":"linux","host":"lnx","collected_at":"2026-11-25T10:00:00Z","collector":"t",
	"data":{"sshd":{"permitrootlogin":"prohibit-password","permitemptypasswords":"yes"}}}`)
	r, err := Audit(raw)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := Findings(r)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]finding.Finding{}
	for _, f := range fs {
		got[f.Rule] = f
	}
	root, empty := got["LNX-SSH-ROOT"], got["LNX-SSH-EMPTY"]
	if !strings.HasPrefix(root.Title, "Écart : ") || !strings.Contains(root.Title, "relevé : sshd.permitrootlogin = prohibit-password (attendu : no)") || root.Severity != finding.Medium {
		t.Fatalf("root: %q %s", root.Title, root.Severity)
	}
	if !strings.Contains(empty.Title, "relevé : sshd.permitemptypasswords = yes (attendu : no)") || empty.Severity != finding.High {
		t.Fatalf("empty: %q %s", empty.Title, empty.Severity)
	}
	r2, _ := Audit([]byte(`{"format":"ghost.confcollect.v1","platform":"linux","host":"g","collected_at":"2026-11-25T10:00:00Z","collector":"t","data":{"sshd":{"permitrootlogin":"without-password"}}}`))
	fs2, _ := Findings(r2)
	for _, f := range fs2 {
		if f.Rule == "LNX-SSH-ROOT" && f.Severity != finding.Medium {
			t.Fatalf("without-password graded %s", f.Severity)
		}
	}
	if strings.Contains(root.Title, "disabled") {
		t.Fatalf("English expected state still in the title: %q", root.Title)
	}
}
