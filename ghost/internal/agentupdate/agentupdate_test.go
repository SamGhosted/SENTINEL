// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package agentupdate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

func TestSignVerify(t *testing.T) {
	k, _ := pqsig.GenerateKey()
	prog := []byte("agent v2")
	r, err := Sign(prog, "2.0.0", "linux/amd64", k, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	trusted := [][]byte{k.Public().Bytes()}
	if _, err := Verify(raw, trusted, prog); err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(raw, trusted, []byte("agent v2 altered")); err == nil {
		t.Fatal("altered program accepted")
	}
	other, _ := pqsig.GenerateKey()
	if _, err := Verify(raw, [][]byte{other.Public().Bytes()}, prog); err == nil {
		t.Fatal("untrusted key accepted")
	}
	r.Version = "9.9.9"
	raw, _ = json.Marshal(r)
	if _, err := Verify(raw, trusted, nil); err == nil {
		t.Fatal("altered manifest accepted")
	}
}

func TestWaves(t *testing.T) {
	var a []string
	for i := 0; i < 9; i++ {
		a = append(a, string(rune('a'+i)))
	}
	w := Waves(a, 1)
	if len(w) != 3 || len(w[0].Agents) != 1 || len(w[1].Agents) != 2 || len(w[2].Agents) != 6 {
		t.Fatalf("%+v", w)
	}
}

// TestFaultyVersionWithdrawn: the canary goes silent on the new version;
// the release is withdrawn before the next wave is offered it.
func TestFaultyVersionWithdrawn(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	ro := NewRollout(Release{Version: "2.0.0"}, []string{"a", "b", "c", "d", "e"}, now)
	if !ro.Offered("a") || ro.Offered("b") {
		t.Fatal("only the canary gets the release first")
	}
	reps := map[string]Report{"a": {Version: "2.0.0", Heartbeat: now.Add(time.Minute)}}
	ro = ro.Step(reps, now.Add(2*time.Minute))
	if ro.State != StateRunning || ro.Current != 0 {
		t.Fatalf("%+v", ro)
	}
	ro = ro.Step(reps, now.Add(time.Hour)) // silent for 59 minutes
	if ro.State != StateWithdrawn || ro.Offered("b") || ro.Offered("a") {
		t.Fatalf("faulty version not withdrawn: %+v", ro)
	}
}

func TestHealthyRolloutAdvances(t *testing.T) {
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	ro := NewRollout(Release{Version: "2.0.0"}, []string{"a", "b", "c"}, now)
	at := now.Add(25 * time.Hour)
	reps := map[string]Report{"a": {Version: "2.0.0", Heartbeat: at}}
	ro = ro.Step(reps, at)
	if ro.Current != 1 || !ro.Offered("b") {
		t.Fatalf("%+v", ro)
	}
	at = at.Add(25 * time.Hour)
	for _, x := range []string{"b", "c"} {
		reps[x] = Report{Version: "2.0.0", Heartbeat: at}
	}
	reps["a"] = Report{Version: "2.0.0", Heartbeat: at}
	ro = ro.Step(reps, at)
	at = at.Add(25 * time.Hour)
	for _, x := range []string{"a", "b", "c"} {
		reps[x] = Report{Version: "2.0.0", Heartbeat: at}
	}
	ro = ro.Step(reps, at)
	if ro.State != StateDone {
		t.Fatalf("%+v", ro)
	}
}

func TestApplyRecoverRollback(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "ghost-agent")
	_ = os.WriteFile(bin, []byte("v1"), 0o755)
	now := time.Now()
	if err := Apply(bin, []byte("v2"), Release{Version: "2.0.0"}, dir, "1.0.0", now, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "v2" {
		t.Fatal("not installed")
	}
	// The new version crashes at every start.
	for i := 1; i <= MaxStarts; i++ {
		o, _, err := Recover(bin, dir, "2.0.0", now)
		if err != nil || o != Trial {
			t.Fatalf("start %d: %v %v", i, o, err)
		}
	}
	o, _, err := Recover(bin, dir, "2.0.0", now)
	if err != nil || o != RolledBack {
		t.Fatalf("%v %v", o, err)
	}
	if b, _ := os.ReadFile(bin); string(b) != "v1" {
		t.Fatal("previous program not restored")
	}
	if b, _ := os.ReadFile(bin + ".failed"); string(b) != "v2" {
		t.Fatal("failed program not kept")
	}
	// A good update is confirmed and stays.
	if err := Apply(bin, []byte("v3"), Release{Version: "3.0.0"}, dir, "1.0.0", now, 10*time.Minute); err != nil {
		t.Fatal(err)
	}
	if o, _, _ := Recover(bin, dir, "3.0.0", now); o != Trial {
		t.Fatal("trial expected")
	}
	if err := Confirm(dir); err != nil || Due(dir, now.Add(time.Hour)) {
		t.Fatal("confirm")
	}
	if o, _, _ := Recover(bin, dir, "3.0.0", now.Add(time.Hour)); o != Nothing {
		t.Fatal("confirmed update rolled back")
	}
}
