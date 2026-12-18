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
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/blue"
)

// rigBlue writes the review world with the given modules and blue section
// (nil = absent).
func rigBlue(t *testing.T, mods []string, blueSection any) *rig {
	t.Helper()
	r := newRig(t)
	var w map[string]any
	if err := json.Unmarshal([]byte(reviewWorld), &w); err != nil {
		t.Fatal(err)
	}
	if mods != nil {
		w["modules"] = mods
	}
	if blueSection != nil {
		w["blue"] = blueSection
	}
	b, _ := json.Marshal(w)
	if err := os.WriteFile(filepath.Join(r.data, WorldFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

var oneSource = map[string]any{"sources": []map[string]any{{"id": "s-1", "org": "acme", "mandate": "m-1", "rate_per_second": 100, "burst": 100}}}

// startBlue starts a red+blue server with m-1 covering both assets.
func startBlue(t *testing.T) (*rig, *Server) {
	t.Helper()
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	m := r.signed(1, []string{"a-dom", "a-net"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	return r, s
}

func (r *rig) record(host string, extra ...string) json.RawMessage {
	s := `{"time":"` + r.clock.Now().Format(time.RFC3339) + `","kind":"auth","action":"login","outcome":"failure","host":"` + host + `"`
	for _, e := range extra {
		s += "," + e
	}
	return json.RawMessage(s + "}")
}

func (r *rig) ingest(s *Server, as string, recs ...json.RawMessage) (monitor.BatchResult, error) {
	r.t.Helper()
	res, err := r.ingestFull(s, as, recs...)
	return res.Batch, err
}

func (r *rig) ingestFull(s *Server, as string, recs ...json.RawMessage) (blue.IngestResult, error) {
	r.t.Helper()
	raw, err := r.op(s, OpBlueIngest, as, BlueIngestRequest{Source: "s-1", Records: recs})
	var res blue.IngestResult
	if len(raw) > 0 {
		if uerr := json.Unmarshal(raw, &res); uerr != nil {
			r.t.Fatal(uerr)
		}
	}
	return res, err
}

func TestBlueStartIsJournaled(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	if !r.ledgerHas(s, JournalBlueStarted) {
		t.Fatal("monitoring start not journaled")
	}
}

func TestBlueIngestAndStatus(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	res, err := r.ingest(s, "forwarder-1",
		r.record("app.acme.example", `"user":"alice"`, `"src_ip":"203.0.113.9"`),
		r.record("198.51.100.20", `"src_ip":"203.0.113.9"`),
		r.record("other.example"),
		json.RawMessage(`{"time":"x"}`),
	)
	if err != nil {
		t.Fatal(err)
	}
	if res.Accepted != 2 || res.Rejected[monitor.ReasonOutOfScope] != 1 || res.Rejected[monitor.ReasonBadTime] != 1 {
		t.Fatalf("%+v", res)
	}
	if !r.ledgerHas(s, monitor.JournalIngest) || !r.ledgerHas(s, res.Digest) {
		t.Fatal("batch not journaled")
	}
	if r.ledgerHas(s, "alice") || r.ledgerHas(s, "203.0.113.9") {
		t.Fatal("event content reached the ledger")
	}
	raw, err := r.op(s, OpBlueStatus, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	var st BlueStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Sources) != 1 || st.Sources[0].Accepted != 2 || st.Sources[0].Received != 4 ||
		st.Correlation.Observed != 2 || st.CorrelationWindowSeconds != 900 {
		t.Fatalf("%+v", st)
	}
	// host x2, user, src_ip (shared by both events)
	if st.Correlation.Entities != 4 {
		t.Fatalf("entities %d", st.Correlation.Entities)
	}
}

func TestBlueIngestNeedsIdentity(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	if _, err := r.ingest(s, "", r.record("app.acme.example")); err == nil || !strings.Contains(err.Error(), "identity") {
		t.Fatalf("anonymous ingest: %v", err)
	}
}

func TestBlueRefusedWhenModuleDisabled(t *testing.T) {
	r := rigBlue(t, nil, oneSource) // red only (default), blue section ignored
	s := r.startWithM1()
	defer r.stop(s)
	warned := false
	for _, w := range r.warns {
		warned = warned || strings.Contains(w, "blue section")
	}
	if !warned {
		t.Fatal("no warning for an ignored blue section")
	}
	if _, err := r.ingest(s, "forwarder-1", r.record("app.acme.example")); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("ingest: %v", err)
	}
	if _, err := r.op(s, OpBlueStatus, "alice", nil); err == nil || !strings.Contains(err.Error(), "not enabled") {
		t.Fatalf("status: %v", err)
	}
	if !r.ledgerHas(s, "module.refused") || r.ledgerHas(s, JournalBlueStarted) {
		t.Fatal("refusal not journaled, or monitoring started")
	}
}

func TestBlueRefusedAfterKillSwitch(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	if _, err := r.op(s, OpKill, "carol", KillRequest{Scope: "organisation", ID: "acme"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ingest(s, "forwarder-1", r.record("app.acme.example")); err == nil || !strings.Contains(err.Error(), "kill switch") {
		t.Fatalf("ingest after stop: %v", err)
	}
	if !r.ledgerHas(s, monitor.JournalIngestRefused) {
		t.Fatal("refused batch not journaled")
	}
}

func TestBlueRefusedWithoutPublishedMandate(t *testing.T) {
	r := rigBlue(t, []string{"blue"}, oneSource)
	s := r.start()
	defer r.stop(s)
	if _, err := r.ingest(s, "forwarder-1", r.record("app.acme.example")); err == nil || !strings.Contains(err.Error(), "mandate is not active") {
		t.Fatalf("ingest without mandate: %v", err)
	}
}

func TestBlueIngestRequestIsStrict(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	if _, err := r.op(s, OpBlueIngest, "f", map[string]any{"source": "s-1", "records": []any{}, "extra": 1}); err == nil {
		t.Fatal("unknown field accepted")
	}
	if _, err := r.op(s, OpBlueIngest, "f", nil); err == nil {
		t.Fatal("missing data accepted")
	}
}

func TestBlueWorldValidation(t *testing.T) {
	for name, section := range map[string]any{
		"duplicate source":        map[string]any{"sources": []map[string]any{{"id": "s", "org": "acme", "mandate": "m-1"}, {"id": "s", "org": "acme", "mandate": "m-1"}}},
		"bad source id":           map[string]any{"sources": []map[string]any{{"id": "../s", "org": "acme", "mandate": "m-1"}}},
		"missing mandate":         map[string]any{"sources": []map[string]any{{"id": "s", "org": "acme"}}},
		"rate too high":           map[string]any{"sources": []map[string]any{{"id": "s", "org": "acme", "mandate": "m-1", "rate_per_second": monitor.MaxRatePerSecond + 1}}},
		"window too long":         map[string]any{"correlation_window_minutes": 1441},
		"age too long":            map[string]any{"max_event_age_minutes": 10081},
		"negative window":         map[string]any{"correlation_window_minutes": -1},
		"unknown field":           map[string]any{"sourcez": []any{}},
		"silence too long":        map[string]any{"silence_minutes": 10081},
		"source silence negative": map[string]any{"sources": []map[string]any{{"id": "s", "org": "acme", "mandate": "m-1", "silence_minutes": -1}}},
	} {
		r := rigBlue(t, []string{"blue"}, section)
		if s, err := NewServer(context.Background(), r.cfg()); err == nil {
			_ = s.Close(context.Background())
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBlueWorldBoundsApply(t *testing.T) {
	r := rigBlue(t, []string{"blue"}, map[string]any{"sources": oneSource["sources"], "correlation_window_minutes": 5, "max_event_age_minutes": 10})
	m := r.signed(1, []string{"a-dom"}, r.clock.Now().Add(24*time.Hour))
	s := r.start()
	defer r.stop(s)
	if _, err := r.op(s, OpMandatePublish, "officer", m); err != nil {
		t.Fatal(err)
	}
	old := json.RawMessage(`{"time":"` + r.clock.Now().Add(-11*time.Minute).Format(time.RFC3339) + `","kind":"auth","action":"login","host":"app.acme.example"}`)
	res, err := r.ingest(s, "f", old, r.record("app.acme.example"))
	if err != nil || res.Accepted != 1 || res.Rejected[monitor.ReasonTimeRange] != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	raw, _ := r.op(s, OpBlueStatus, "alice", nil)
	var st BlueStatus
	_ = json.Unmarshal(raw, &st)
	if st.CorrelationWindowSeconds != 300 {
		t.Fatalf("%+v", st)
	}
}

// A mandate-scope stop also stops the monitoring bound to that mandate.
func TestBlueRefusedAfterMandateKillSwitch(t *testing.T) {
	r, s := startBlue(t)
	defer r.stop(s)
	if _, err := r.ingest(s, "forwarder-1", r.record("app.acme.example")); err != nil {
		t.Fatal(err)
	}
	if _, err := r.op(s, OpKill, "carol", KillRequest{Scope: "mandate", ID: "m-1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.ingest(s, "forwarder-1", r.record("app.acme.example")); err == nil {
		t.Fatal("ingest accepted after the mandate stop")
	}
}
