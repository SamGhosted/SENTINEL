// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// rigIntel writes a world with one indicator list (DATA/intel/bad.txt) and
// an instance administrator.
func rigIntel(t *testing.T, list string) *rig {
	t.Helper()
	r := rigBlue(t, []string{"red", "blue"}, map[string]any{
		"sources": oneSource["sources"],
		"detection": map[string]any{"intel": []map[string]any{
			{"id": "bad", "path": "intel/bad.txt", "format": "lines", "severity": "high", "attack": []string{"T1071"}},
		}},
	})
	var w map[string]any
	b, _ := os.ReadFile(filepath.Join(r.data, WorldFile))
	_ = json.Unmarshal(b, &w)
	w["instance_admins"] = []string{"root-admin"}
	b, _ = json.Marshal(w)
	if err := os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	r.writeList(list)
	return r
}

func (r *rig) writeList(content string) {
	r.t.Helper()
	dir := filepath.Join(r.data, "intel")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "bad.txt"), []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// event builds a v1 record received now on app.acme.example.
func (r *rig) event(kind, action, outcome string, extra ...string) json.RawMessage {
	s := `{"time":"` + r.clock.Now().Format(time.RFC3339) + `","kind":"` + kind + `","action":"` + action +
		`","outcome":"` + outcome + `","host":"app.acme.example"`
	for _, e := range extra {
		s += "," + e
	}
	return json.RawMessage(s + "}")
}

func (r *rig) conn(dst string) json.RawMessage {
	return r.event("network", "conn.open", "success", `"dst_ip":"`+dst+`"`)
}

func alertRules(t *testing.T, raw json.RawMessage) []string {
	t.Helper()
	var res struct {
		Alerts []detect.Alert `json:"alerts"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatal(err)
	}
	out := []string{}
	for _, a := range res.Alerts {
		out = append(out, a.Rule)
	}
	return out
}

func (r *rig) intelAlerts(s *Server, dst string) []string {
	r.t.Helper()
	raw, err := r.op(s, OpBlueIngest, "relay", BlueIngestRequest{Source: "s-1", Records: []json.RawMessage{r.conn(dst)}})
	if err != nil {
		r.t.Fatal(err)
	}
	r.clock.Add(time.Hour) // past the cooldown
	return alertRules(r.t, raw)
}

// The lists are journaled at start, then compared with every event; a
// reload by an administrator is journaled before it applies; a reload that
// fails keeps the lists in use.
func TestBlueIntelListsAndReload(t *testing.T) {
	r := rigIntel(t, "# test list\n203.0.113.9\n")
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(48*time.Hour))
	s := r.start()
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	if !r.ledgerHas(s, `"blue.intel.loaded"`) {
		t.Fatal("list not journaled")
	}
	if got := r.intelAlerts(s, "203.0.113.9"); strings.Join(got, ",") != "intel.bad" {
		t.Fatalf("alerts %v", got)
	}
	if got := r.intelAlerts(s, "203.0.113.10"); len(got) != 0 {
		t.Fatalf("alerts %v", got)
	}
	st := r.status(s)
	if len(st.Intel) != 1 || st.Intel[0].Addresses != 1 {
		t.Fatalf("%+v", st.Intel)
	}

	r.writeList("203.0.113.10\n")
	if _, err := r.op(s, OpBlueIntelReload, "alice", nil); err == nil || !strings.Contains(err.Error(), "administrator") {
		t.Fatalf("reload by a non-administrator: %v", err)
	}
	if _, err := r.op(s, OpBlueIntelReload, "root-admin", nil); err != nil {
		t.Fatal(err)
	}
	if r.ledgerCount(`"blue.intel.loaded"`) != 2 || !r.ledgerHas(s, `"root-admin"`) {
		t.Fatal("reload not journaled with who")
	}
	if got := r.intelAlerts(s, "203.0.113.10"); len(got) != 1 {
		t.Fatalf("new list not used: %v", got)
	}
	if got := r.intelAlerts(s, "203.0.113.9"); len(got) != 0 {
		t.Fatalf("old indicator still used: %v", got)
	}

	// A list another user could write: refused, the lists in use stay.
	if err := os.Chmod(filepath.Join(r.data, "intel", "bad.txt"), 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := r.op(s, OpBlueIntelReload, "root-admin", nil); err == nil {
		t.Fatal("writable list accepted")
	}
	if !r.ledgerHas(s, `"blue.intel.failed"`) {
		t.Fatal("failed reload not journaled")
	}
	if got := r.intelAlerts(s, "203.0.113.10"); len(got) != 1 {
		t.Fatalf("lists in use lost after a failed reload: %v", got)
	}
}

func TestBlueIntelRefusesStart(t *testing.T) {
	r := rigIntel(t, "203.0.113.9\n")
	if err := os.Remove(filepath.Join(r.data, "intel", "bad.txt")); err != nil {
		t.Fatal(err)
	}
	if _, err := NewServer(t.Context(), r.cfg()); err == nil || !strings.Contains(err.Error(), "intel list bad") {
		t.Fatalf("missing list: %v", err)
	}
	r = rigIntel(t, "nothing usable here\n")
	s := r.start()
	defer r.stop(s)
	if !strings.Contains(strings.Join(r.warns, "\n"), "no usable indicator") {
		t.Fatalf("%v", r.warns)
	}
}

func TestBlueCoverage(t *testing.T) {
	r := rigIntel(t, "203.0.113.9\n")
	s := r.start()
	defer r.stop(s)
	raw, err := r.op(s, OpBlueCoverage, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	var cov detect.Coverage
	if err := json.Unmarshal(raw, &cov); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, tc := range cov.Techniques {
		found[tc.ID] = true
	}
	if !found["T1110"] || !found["T1071"] || len(cov.Tactics) != 15 { // ATT&CK v20: 15 tactics
		t.Fatalf("%+v", cov)
	}
	if !r.ledgerHas(s, `"attack_techniques"`) {
		t.Fatal("coverage not journaled at start")
	}
}

// After a restart, the behavioural baselines are learned again from the
// stored history: an account learned before the restart is not relearned.
func TestBlueBaselinesSurviveRestart(t *testing.T) {
	r, s := startBlue(t)
	login := func(src string) json.RawMessage {
		return r.event("auth", "login", "success", `"user":"alice"`, `"src_ip":"`+src+`"`)
	}
	// startBlue's mandate lasts 24 h: publish a longer one.
	if _, err := r.op(s, OpMandatePublish, "officer", r.signed(2, []string{"a-dom", "a-net"}, r.clock.Now().Add(30*24*time.Hour))); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ingestFull(s, "f", login("198.51.100.5")); err != nil {
		t.Fatal(err)
	}
	r.clock.Add(8 * 24 * time.Hour)
	res, err := r.ingestFull(s, "f", login("198.51.100.5"))
	if err != nil || len(res.Alerts) != 0 {
		t.Fatalf("%+v %v", res.Alerts, err)
	}
	r.stop(s)

	s = r.start()
	defer r.stop(s)
	if !r.ledgerHas(s, `"detect_learned_events":"2"`) {
		t.Fatalf("baselines not restored from the store (%d entries)", r.ledgerCount(`detect_learned_events`))
	}
	res, err = r.ingestFull(s, "f", login("192.0.2.66"))
	if err != nil {
		t.Fatal(err)
	}
	rules := []string{}
	for _, a := range res.Alerts {
		rules = append(rules, a.Rule)
	}
	if strings.Join(rules, ",") != "auth.new-source.account" {
		t.Fatalf("alerts after restart: %v", rules)
	}
}
