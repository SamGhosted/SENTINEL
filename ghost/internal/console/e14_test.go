// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ransomready"
)

type fakeBackups []ransomready.Job

func (fakeBackups) Name() string                                      { return "fake" }
func (f fakeBackups) Jobs(context.Context) ([]ransomready.Job, error) { return f, nil }

// E14: readiness from the backups and the restore tests, journaled tests,
// the recovery plan model.
func TestRansomwareFromConsole(t *testing.T) {
	ws, _, users := setup(t)
	now := time.Now()
	h := New(Config{Workspace: ws, Backups: []ransomready.Driver{fakeBackups{{Source: "pbs", Name: "main/vm/100", LastOK: now.Add(-2 * time.Hour),
		Encrypted: ransomready.Yes, Isolated: ransomready.Yes}}}})
	admin := login(t, h, "sam", users["sam"])
	var v RansomView
	if w := admin.do("GET", "/api/ransomware", nil); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &v) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	before := v.Readiness.Score
	if before != 25 || len(v.Readiness.Actions) == 0 {
		t.Fatalf("%+v", v.Readiness)
	}
	w := admin.do("POST", "/api/restore-tests", map[string]any{"op": "plan", "planned": now.Add(time.Hour), "scope": "serveur de fichiers"})
	var rt ransomready.RestoreTest
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &rt) != nil {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if w := admin.do("POST", "/api/restore-tests", map[string]any{"op": "record", "id": rt.ID, "success": true, "duration_minutes": 80}); w.Code != 200 {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	_ = json.Unmarshal(admin.do("GET", "/api/ransomware", nil).Body.Bytes(), &v)
	if v.Readiness.Score != before+10 || len(v.Tests) != 1 {
		t.Fatalf("%+v", v.Readiness)
	}
	if j := admin.do("GET", "/api/journal", nil); !strings.Contains(j.Body.String(), "restore.recorded") {
		t.Fatal("not journaled")
	}
	if p := admin.do("GET", "/api/ransomware/plan", nil); !strings.Contains(p.Body.String(), "Plan de reprise") || !strings.Contains(p.Body.String(), "serveur de fichiers") {
		t.Fatalf("%s", p.Body)
	}
	reader := login(t, h, "lea", users["lea"])
	if w := reader.do("POST", "/api/restore-tests", map[string]any{"op": "plan", "planned": now, "scope": "x"}); w.Code != 403 {
		t.Fatalf("reader planned a test: %d", w.Code)
	}
}
