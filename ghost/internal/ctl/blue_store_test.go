// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
)

func (r *rig) bqry(s *Server, as string, q BlueQueryRequest) (store.Result, error) {
	r.t.Helper()
	raw, err := r.op(s, OpBlueQuery, as, q)
	var res store.Result
	if err == nil {
		if uerr := json.Unmarshal(raw, &res); uerr != nil {
			r.t.Fatal(uerr)
		}
	}
	return res, err
}

func (r *rig) status(s *Server) BlueStatus {
	r.t.Helper()
	raw, err := r.op(s, OpBlueStatus, "alice", nil)
	if err != nil {
		r.t.Fatal(err)
	}
	var st BlueStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		r.t.Fatal(err)
	}
	return st
}

// Events survive a restart: numbering resumes, the correlator is warmed,
// and the history can be queried (journaled).
func TestBlueStoreSurvivesRestart(t *testing.T) {
	r, s := startBlue(t)
	res, err := r.ingestFull(s, "f", r.failures(5, "203.0.113.5")...)
	if err != nil || res.Batch.LastSeq != 5 {
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := os.Stat(filepath.Join(r.data, StoreSubdir)); err != nil {
		t.Fatal("store directory missing")
	}
	r.stop(s)

	s = r.start() // mandates and kill switches are restored from disk
	defer r.stop(s)
	st := r.status(s)
	if st.Store == nil || st.Store.LastSeq != 5 || st.Store.Events != 5 || st.Correlation.Observed != 5 {
		t.Fatalf("store %+v correlation %+v", st.Store, st.Correlation)
	}
	res, err = r.ingestFull(s, "f", r.failures(1, "203.0.113.5")...)
	if err != nil || res.Batch.FirstSeq != 6 {
		t.Fatalf("numbering did not resume: %+v %v", res.Batch, err)
	}
	if !r.ledgerHas(s, `"store_warmed_events":"5"`) {
		t.Fatal("warm-up not journaled")
	}

	q, err := r.bqry(s, "analyst", BlueQueryRequest{Org: "acme", SrcIP: "203.0.113.0/24"})
	if err != nil || len(q.Events) != 6 || q.Events[0].Seq != 1 {
		t.Fatalf("%d %v", len(q.Events), err)
	}
	if !r.ledgerHas(s, JournalBlueQuery) {
		t.Fatal("query not journaled")
	}
	if q, _ := r.bqry(s, "analyst", BlueQueryRequest{Org: "other"}); len(q.Events) != 0 {
		t.Fatal("organizations mixed")
	}
	if _, err := r.bqry(s, "", BlueQueryRequest{Org: "acme"}); err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatalf("anonymous query: %v", err)
	}
	if _, err := r.bqry(s, "analyst", BlueQueryRequest{}); err == nil {
		t.Fatal("query without organization")
	}
}

func TestBlueStoreDisabled(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, map[string]any{"sources": oneSource["sources"], "store": map[string]any{"disabled": true}})
	s := r.start()
	defer r.stop(s)
	if _, err := r.bqry(s, "analyst", BlueQueryRequest{Org: "acme"}); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("%v", err)
	}
	warned := false
	for _, w := range r.warns {
		warned = warned || strings.Contains(w, "event store is disabled")
	}
	if !warned || r.status(s).Store != nil {
		t.Fatal("disabled store not reported")
	}
	if _, err := os.Stat(filepath.Join(r.data, StoreSubdir)); !os.IsNotExist(err) {
		t.Fatal("disabled store created a directory")
	}
}

func TestBlueStoreSettingsValidated(t *testing.T) {
	for name, st := range map[string]map[string]any{
		"retention too long": {"retention_days": 3651},
		"negative size":      {"max_gigabytes": -1},
		"huge segments":      {"segment_events": 1_000_001},
		"long segments":      {"segment_minutes": 1441},
		"unknown field":      {"retention": 3},
	} {
		r := rigBlue(t, []string{"blue"}, map[string]any{"sources": oneSource["sources"], "store": st})
		if s, err := NewServer(context.Background(), r.cfg()); err == nil {
			_ = s.Close(context.Background())
			t.Errorf("%s: accepted", name)
		}
	}
}

// A store damaged while the server was down refuses the start.
func TestBlueStoreTamperingRefusesStart(t *testing.T) {
	r, s := startBlue(t)
	if _, err := r.ingestFull(s, "f", r.failures(3, "203.0.113.5")...); err != nil {
		t.Fatal(err)
	}
	r.stop(s)
	matches, _ := filepath.Glob(filepath.Join(r.data, StoreSubdir, "seg-*.jsonl"))
	if len(matches) != 1 {
		t.Fatalf("%v", matches)
	}
	b, _ := os.ReadFile(matches[0])
	if err := os.WriteFile(matches[0], []byte(strings.Replace(string(b), "app.acme.example", "app.acmf.example", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := NewServer(context.Background(), r.cfg()); err == nil {
		_ = s.Close(context.Background())
		t.Fatal("tampered store accepted at start")
	}
}
