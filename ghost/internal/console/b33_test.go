// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/conformite"
)

// B33: the NIS2 report of the lab workspace, with its gaps, dated and
// reproducible. GHOST_WRITE_DOCS=1 rewrites the published copy.
func TestB33NIS2LabReport(t *testing.T) {
	dir := t.TempDir() + "/demo"
	at := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	if err := PrepareDemo(dir, at); err != nil {
		t.Fatal(err)
	}
	w, err := OpenWorkspace(dir, "Labo GHOST")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	if _, err := FillDemo(w, at); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(w.path(ComplianceFile), []byte(`{"owners":{"NIS2-21-2-b":"RSSI","NIS2-21-2-c":"DSI"}}`), 0o600)
	d, err := w.ConformityReport(conformite.NIS2, at)
	if err != nil {
		t.Fatal(err)
	}
	d2, _ := w.ConformityReport(conformite.NIS2, at)
	if d.Digest != d2.Digest || len(d.Lines) != 10 {
		t.Fatalf("not reproducible or incomplete: %s %s %d", d.Digest, d2.Digest, len(d.Lines))
	}
	md := d.Markdown("Labo GHOST")
	if !strings.Contains(md, "Lacunes") {
		t.Fatal("no gaps reported")
	}
	if os.Getenv("GHOST_WRITE_DOCS") == "1" {
		if err := os.WriteFile("../../../docs/ghost/CONFORMITE-NIS2-LABO.md", []byte(md), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}
