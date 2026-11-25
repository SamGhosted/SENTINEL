package console

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func export(host, mid, addr, at string) []byte {
	return []byte(`{"format":"ghost.confcollect.v1","platform":"linux","host":"` + host + `","identity":{"machine_id":"` + mid +
		`","addresses":["` + addr + `"]},"collected_at":"` + at + `","collector":"t","data":{"accounts":{"uid0":["root"]}}}`)
}

// TestSameNameMachinesStayApart: two machines called "ubuntu" are two hosts,
// and a new export of the same machine keeps the previous one (C15).
func TestSameNameMachinesStayApart(t *testing.T) {
	w, _, _ := setup(t)
	if _, err := w.AddExport(export("ubuntu", "aaaaaaaa11112222", "10.66.0.10", "2026-11-25T10:00:00Z")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.AddExport(export("ubuntu", "bbbbbbbb33334444", "10.66.0.40", "2026-11-25T11:00:00Z")); err != nil {
		t.Fatal(err)
	}
	reps := w.ConfigReports()
	if len(reps) != 2 {
		t.Fatalf("%d hosts, want 2", len(reps))
	}
	targets := map[string]bool{}
	for _, r := range reps {
		targets[r.Target()] = true
	}
	if !targets["linux:ubuntu@10.66.0.10"] || !targets["linux:ubuntu@10.66.0.40"] {
		t.Fatalf("%v", targets)
	}
	msg, err := w.AddExport(export("ubuntu", "bbbbbbbb33334444", "10.66.0.40", "2026-11-25T12:00:00Z"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(msg, "remplace le relevé du 2026-11-25T11:00:00Z") {
		t.Fatalf("no replacement notice: %s", msg)
	}
	if len(w.ConfigReports()) != 2 {
		t.Fatal("re-import added a host")
	}
	hist, _ := filepath.Glob(filepath.Join(w.Dir, "exports", "history", "*.json"))
	if len(hist) != 1 {
		t.Fatalf("history: %v", hist)
	}
	if _, err := os.Stat(hist[0]); err != nil {
		t.Fatal(err)
	}
}

// TestImportAfterDirectoriesMoved: results moved aside while the console
// runs (lab, 25/11/2026) must not break the next import (C25).
func TestImportAfterDirectoriesMoved(t *testing.T) {
	w, _, _ := setup(t)
	for _, d := range []string{"exports", "sets", "pkgvuln"} {
		if err := os.RemoveAll(filepath.Join(w.Dir, d)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := w.AddExport(export("lnx", "cccccccc55556666", "10.66.0.40", "2026-11-25T12:00:00Z")); err != nil {
		t.Fatalf("import after the directories were moved: %v", err)
	}
	if len(w.ConfigReports()) != 1 {
		t.Fatal("export not stored")
	}
}
