// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pkgvuln"
	"github.com/SamGhosted/SENTINEL/ghost/internal/updater"
)

// E21: the view reads the service's state, flags old bases, and the
// button leaves a journaled request (administrators only).
func TestBasesView(t *testing.T) {
	ws, h, users := setup(t)
	admin := login(t, h, "sam", users["sam"])
	w := admin.do("GET", "/api/bases", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"service":"absent"`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	old := time.Now().Add(-9 * 24 * time.Hour)
	st := updater.State{Format: updater.StateFormat, Updated: time.Now(), Bases: []updater.BaseState{
		{Base: "kev", Version: "20261118T060000Z", Installed: old, State: "ok"},
		{Base: "epss", Version: "20261127T060000Z", Installed: time.Now(), State: "ok"},
	}}
	writeState(t, ws, st)
	w = admin.do("GET", "/api/bases", nil)
	if !strings.Contains(w.Body.String(), `"stale":["kev"]`) || !strings.Contains(w.Body.String(), `"service":"seen"`) {
		t.Fatalf("%s", w.Body)
	}
	reader := login(t, h, "lea", users["lea"])
	if w := reader.do("POST", "/api/bases/update", nil); w.Code != 403 {
		t.Fatalf("reader asked an update: %d", w.Code)
	}
	if w := admin.do("POST", "/api/bases/update", nil); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if s, _ := updater.ReadState(ws.BasesDir()); s.Requested.IsZero() || len(s.Bases) != 2 {
		t.Fatalf("%+v", s)
	}
	if j := admin.do("GET", "/api/journal", nil); !strings.Contains(j.Body.String(), "bases.update-requested") {
		t.Fatal("request not journaled")
	}
	// The page and its script are served (same origin, no inline script).
	if w := admin.do("GET", "/bases", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "Mettre à jour maintenant") || strings.Contains(w.Body.String(), "<script>") {
		t.Fatalf("%d", w.Code)
	}
	if w := admin.do("GET", "/bases.js", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "/api/bases/update") {
		t.Fatalf("%d", w.Code)
	}
}

func writeState(t *testing.T, ws *Workspace, st updater.State) {
	t.Helper()
	b, _ := json.MarshalIndent(st, "", " ")
	if err := os.WriteFile(filepath.Join(ws.BasesDir(), "state.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Reassess re-reads the stored exports against the installed index and
// names the hosts carrying a watched CVE.
func TestReassessAfterUpdate(t *testing.T) {
	ws, _, _ := setup(t)
	var idx bytes.Buffer
	db := pkgvuln.Database{Ecosystem: "Debian:12", Records: 1, ByPackage: map[string][]pkgvuln.Advisory{
		"openssl": {{ID: "DSA-1", CVEs: []string{"CVE-2026-0001"}, Package: "openssl", Events: []pkgvuln.Event{{Introduced: "0"}, {Fixed: "3.0.2-1"}}}},
	}}
	if err := pkgvuln.WriteIndex(&idx, db, "x", "2026-11-27"); err != nil {
		t.Fatal(err)
	}
	export := `{"host":"lnx","collected_at":"2026-11-27T06:00:00Z","data":{"packages":{"ecosystem":"Debian:12","manager":"dpkg","items":[{"name":"openssl","version":"3.0.1-1"}]}}}`
	if err := os.WriteFile(filepath.Join(ws.path("exports"), "linux-lnx.json"), []byte(export), 0o600); err != nil {
		t.Fatal(err)
	}
	// Before the index: nothing assessed.
	if hits, err := ws.Reassess(context.Background(), "kev", map[string]bool{"CVE-2026-0001": true}); err != nil || len(hits) != 0 {
		t.Fatalf("%v %v", hits, err)
	}
	if err := os.WriteFile(filepath.Join(ws.PkgDBDir(), "osv-Debian_12.idx.gz"), idx.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	hits, err := ws.Reassess(context.Background(), "osv-Debian_12", map[string]bool{"CVE-2026-0001": true})
	if err != nil || len(hits) != 1 || hits[0].Host != "lnx" {
		t.Fatalf("%v %v", hits, err)
	}
	if len(ws.VulnReports()) != 1 {
		t.Fatal("the reassessed report was not stored")
	}
}

// After the updater installs a KEV catalogue with new entries, the
// console reassesses once and alerts at once (ledger, then channels).
func TestReassessPendingAlertsOnNewKEV(t *testing.T) {
	ws, _, _ := setup(t)
	var idx bytes.Buffer
	db := pkgvuln.Database{Ecosystem: "Debian:12", Records: 1, ByPackage: map[string][]pkgvuln.Advisory{
		"openssl": {{ID: "DSA-1", CVEs: []string{"CVE-2026-0001"}, Package: "openssl", Events: []pkgvuln.Event{{Introduced: "0"}, {Fixed: "3.0.2-1"}}}},
	}}
	_ = pkgvuln.WriteIndex(&idx, db, "x", "2026-11-27")
	_ = os.WriteFile(filepath.Join(ws.PkgDBDir(), "osv-Debian_12.idx.gz"), idx.Bytes(), 0o600)
	export := `{"host":"lnx","collected_at":"2026-11-27T06:00:00Z","data":{"packages":{"ecosystem":"Debian:12","manager":"dpkg","items":[{"name":"openssl","version":"3.0.1-1"}]}}}`
	_ = os.WriteFile(filepath.Join(ws.path("exports"), "linux-lnx.json"), []byte(export), 0o600)
	now := time.Date(2026, 11, 27, 12, 0, 0, 0, time.UTC)
	writeState(t, ws, updater.State{Format: updater.StateFormat, Updated: now, Bases: []updater.BaseState{
		{Base: "kev", Version: "20261127T120000Z", Installed: now, State: "ok", NewKEV: []string{"CVE-2026-0001", "CVE-2026-9999"}},
	}})
	ch := &notify.Simulated{}
	al := BasesAlerter{W: ws, Channels: map[string]notify.Channel{"simulated": ch}}
	got, err := ws.ReassessPending(context.Background(), al, now)
	if err != nil || len(got) != 1 || got[0].Severity != "high" || strings.Join(got[0].Hosts, ",") != "lnx" || strings.Join(got[0].CVEs, ",") != "CVE-2026-0001" {
		t.Fatalf("%+v %v", got, err)
	}
	if m := ch.Messages(); len(m) != 1 || m[0].Severity != "high" || !strings.Contains(m[0].Title, "CVE-2026-0001") {
		t.Fatalf("%+v", m)
	}
	// Done once: the same install is not reassessed again.
	if again, _ := ws.ReassessPending(context.Background(), al, now.Add(time.Minute)); len(again) != 0 || len(ch.Messages()) != 1 {
		t.Fatalf("%+v", again)
	}
}
