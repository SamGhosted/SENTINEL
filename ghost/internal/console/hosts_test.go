// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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

// TestRetireHost: an obsolete host leaves the views, its files are archived
// and nothing else is touched (lab correction C29).
func TestRetireHost(t *testing.T) {
	w, h, users := setup(t)
	if _, err := w.AddExport(export("lnx", "", "", "2026-11-25T07:55:05Z")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.AddExport(export("lnx", "dddddddd77778888", "10.66.0.40", "2026-11-25T22:37:41Z")); err != nil {
		t.Fatal(err)
	}
	if len(w.ConfigReports()) != 2 {
		t.Fatal("setup")
	}
	reader := login(t, h, "lea", users["lea"])
	if r := reader.do("POST", "/api/hosts/retire", map[string]string{"Target": "linux:lnx"}); r.Code != 403 {
		t.Fatalf("reader retired a host: %d", r.Code)
	}
	admin := login(t, h, "sam", users["sam"])
	if r := admin.do("POST", "/api/hosts/retire", map[string]string{"Target": "linux:lnx"}); r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	reps := w.ConfigReports()
	if len(reps) != 1 || reps[0].Target() != "linux:lnx@10.66.0.40" {
		t.Fatalf("%v", reps)
	}
	if got, _ := filepath.Glob(filepath.Join(w.Dir, "retired", "*", "exports", "*.json")); len(got) != 1 {
		t.Fatalf("archive: %v", got)
	}
	if r := admin.do("POST", "/api/hosts/retire", map[string]string{"Target": "linux:absent"}); r.Code == 200 {
		t.Fatal("unknown host accepted")
	}
}

// TestInventoryFedOnImport: importing a collector export populates the
// central inventory, and /api/inventory returns the device (E2/E3).
func TestInventoryFedOnImport(t *testing.T) {
	w, h, users := setup(t)
	raw := []byte(`{"format":"ghost.confcollect.v1","platform":"linux","host":"lnx",
	"identity":{"machine_id":"1122334455667788","addresses":["10.66.0.40"]},
	"collected_at":"2026-11-27T10:00:00Z","collector":"t","data":{"accounts":{"uid0":["root"]}}}`)
	if _, err := w.AddExport(raw); err != nil {
		t.Fatal(err)
	}
	devs := w.Inventory().List()
	if len(devs) != 1 || devs[0].Hostname.Value != "lnx" {
		t.Fatalf("inventory not fed: %+v", devs)
	}
	c := login(t, h, "lea", users["lea"])
	resp := c.do("GET", "/api/inventory", nil)
	if resp.Code != 200 || !strings.Contains(resp.Body.String(), "lnx") || !strings.Contains(resp.Body.String(), "10.66.0.40") {
		t.Fatalf("api inventory: %d %s", resp.Code, resp.Body)
	}
}
