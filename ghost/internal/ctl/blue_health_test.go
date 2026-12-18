// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

func (r *rig) health(s *Server, as string) SourcesHealth {
	r.t.Helper()
	raw, err := r.op(s, OpBlueSourcesHealth, as, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	var h SourcesHealth
	if err := json.Unmarshal(raw, &h); err != nil {
		r.t.Fatal(err)
	}
	if len(h.Sources) != 1 {
		r.t.Fatalf("%+v", h)
	}
	return h
}

// A4: a source cut for 23 hours is shown silent and not covered (and
// alerted); its counters and its last event survive a restart, so the
// restart neither resets its history nor hides its silence; it is covered
// again when it delivers.
func TestSourcesHealthCutRestartResume(t *testing.T) {
	r, s := startBlue(t)
	recs := []json.RawMessage{
		r.record("app.acme.example", `"id":"e1"`),
		r.record("app.acme.example", `"id":"e2"`),
		r.record("app.acme.example", `"id":"e1"`), // duplicate
		json.RawMessage(`{"time":"x"}`),           // unreadable time
	}
	if _, err := r.ingest(s, "forwarder-1", recs...); err != nil {
		t.Fatal(err)
	}
	h := r.health(s, "alice")
	src := h.Sources[0]
	if src.Status != HealthOK || !src.Covered || h.Blind != 0 || src.Received != 4 || src.Accepted != 2 ||
		src.Rejected[string(monitor.ReasonDuplicate)] != 1 || src.Rejected[string(monitor.ReasonBadTime)] != 1 ||
		src.ExpectedSeconds != int64(detect.DefaultSilenceAfter/time.Second) || src.LastEvent == nil {
		t.Fatalf("%+v", src)
	}
	r.clock.Add(detect.DefaultSilenceAfter / 2)
	if st := r.health(s, "alice").Sources[0]; st.Status != HealthLate || !st.Covered {
		t.Fatalf("%+v", st)
	}
	r.clock.Add(23 * time.Hour)
	if got, err := s.CheckSilence(context.Background()); err != nil || len(got) != 1 {
		t.Fatalf("%v %v", got, err)
	}
	h = r.health(s, "alice")
	if st := h.Sources[0]; st.Status != HealthSilent || st.Covered || h.Blind != 1 || st.LagSeconds < 23*3600 {
		t.Fatalf("%+v", h)
	}
	r.stop(s)
	if _, err := os.Stat(filepath.Join(r.data, "blue-health.json")); err != nil {
		t.Fatal("health counters not saved at shutdown:", err)
	}

	// Restart with the same data directory.
	s = r.start()
	defer r.stop(s)
	h = r.health(s, "alice")
	if st := h.Sources[0]; st.Status != HealthSilent || st.Covered || st.Received != 4 || st.Accepted != 2 ||
		st.Rejected[string(monitor.ReasonDuplicate)] != 1 {
		t.Fatalf("after restart: %+v", st)
	}
	// The silence is still reported after the restart (counted from the
	// last event before it, not from the restart).
	if got, err := s.CheckSilence(context.Background()); err != nil || len(got) != 1 {
		t.Fatalf("silence hidden by the restart: %v %v", got, err)
	}
	if _, err := r.ingest(s, "forwarder-1", r.record("app.acme.example", `"id":"e3"`)); err != nil {
		t.Fatal(err)
	}
	h = r.health(s, "alice")
	if st := h.Sources[0]; st.Status != HealthOK || !st.Covered || h.Blind != 0 || st.Received != 5 || st.Accepted != 3 {
		t.Fatalf("after resume: %+v", st)
	}
}

// A source that never delivered is "never", not covered.
func TestSourcesHealthNever(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	h := r.health(s, "alice")
	if st := h.Sources[0]; st.Status != HealthNever || st.Covered || h.Blind != 1 || st.LastEvent != nil {
		t.Fatalf("%+v", h)
	}
}

// A damaged health file is set aside, not fatal.
func TestSourcesHealthDamagedFile(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	if err := os.WriteFile(filepath.Join(r.data, "blue-health.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := r.start()
	defer r.stop(s)
	m, _ := filepath.Glob(filepath.Join(r.data, "blue-health.json.damaged-*"))
	if len(m) != 1 {
		t.Fatal("damaged health file not set aside")
	}
}
