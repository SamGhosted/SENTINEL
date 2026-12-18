// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package blue

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

type movingClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *movingClock) Now() time.Time  { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *movingClock) set(t time.Time) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

func silenceMonitor(t *testing.T, l *ledger, clk *movingClock) *Monitor {
	t.Helper()
	stores := policy.NewMemStore()
	stores.PutAsset(model.Asset{ID: "a", OrgID: "acme", Kind: model.AssetHost, Identifier: "web.acme.example"})
	stores.PutMandate(model.Mandate{ID: "m-1", OrgID: "acme", AssetIDs: []string{"a"}, MaxLevel: model.L1,
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(24 * time.Hour)})
	rules, err := detect.Settings{}.Build()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Module{}.NewMonitor(MonitorConfig{
		Collector: monitor.Config{Clock: clk, Mandates: stores, Assets: stores, Kill: noKill{}, Journal: l.fn,
			Sources: []monitor.SourceSpec{{ID: "fw", Org: "acme", MandateID: "m-1"}, {ID: "backup", Org: "acme", MandateID: "m-1"}}},
		Detection:       rules,
		SilenceBySource: map[string]time.Duration{"backup": 2 * time.Hour},
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func silenceAlerts(m *Monitor) []detect.Alert {
	var out []detect.Alert
	for _, a := range m.Alerts.List(0, 0) {
		if a.Rule == detect.SilenceRule {
			out = append(out, a)
		}
	}
	return out
}

// Scenario 4 of the report (§10.1): a sensor stopped on purpose raises a
// visibility-loss alert, journaled before it is shown, once per silence.
func TestStoppedSensorRaisesVisibilityLossAlert(t *testing.T) {
	ctx := context.Background()
	l := &ledger{}
	clk := &movingClock{t: t0}
	m := silenceMonitor(t, l, clk)
	if _, err := m.Ingest(ctx, "fw", "f", failures(1)); err != nil {
		t.Fatal(err)
	}
	if got, err := m.CheckSilence(ctx, t0.Add(10*time.Minute)); err != nil || len(got) != 0 {
		t.Fatalf("alive source reported: %v %v", got, err)
	}
	got, err := m.CheckSilence(ctx, t0.Add(16*time.Minute))
	if err != nil || len(got) != 1 || got[0] != "fw" {
		t.Fatalf("stopped sensor not reported: %v %v", got, err)
	}
	a := silenceAlerts(m)
	if len(a) != 1 || a[0].Entity.Kind != detect.EntitySource || a[0].Entity.Value != "fw" || a[0].MandateID != "m-1" ||
		a[0].Severity != detect.SevHigh || !a[0].FirstSeen.Equal(t0) {
		t.Fatalf("%+v", a)
	}
	if l.kinds[len(l.kinds)-1] != detect.JournalAlert {
		t.Fatal("silence alert not journaled")
	}
	// Same silence: not reported again.
	if got, _ := m.CheckSilence(ctx, t0.Add(40*time.Minute)); len(got) != 0 {
		t.Fatalf("reported twice: %v", got)
	}
	// The sensor comes back, then stops again: a new alert.
	clk.set(t0.Add(50 * time.Minute))
	if _, err := m.Ingest(ctx, "fw", "f", failures(1)); err != nil {
		t.Fatal(err)
	}
	if got, _ := m.CheckSilence(ctx, t0.Add(55*time.Minute)); len(got) != 0 {
		t.Fatalf("alive source reported: %v", got)
	}
	if got, _ := m.CheckSilence(ctx, t0.Add(70*time.Minute)); len(got) != 1 {
		t.Fatalf("second silence not reported: %v", got)
	}
	if len(silenceAlerts(m)) != 2 {
		t.Fatal("expected a second alert")
	}
}

// A source that never delivered anything, and a quiet source with its own
// delay.
func TestNeverSeenAndPerSourceSilence(t *testing.T) {
	ctx := context.Background()
	m := silenceMonitor(t, &ledger{}, &movingClock{t: t0})
	got, _ := m.CheckSilence(ctx, t0.Add(20*time.Minute))
	if len(got) != 1 || got[0] != "fw" {
		t.Fatalf("only the firewall is late after 20 min: %v", got)
	}
	got, _ = m.CheckSilence(ctx, t0.Add(2*time.Hour+time.Minute))
	if len(got) != 1 || got[0] != "backup" {
		t.Fatalf("backup has a 2 h delay: %v", got)
	}
}

// With the ledger down, the alert waits; it is never shown unjournaled and
// never lost.
func TestSilenceAlertWaitsForTheLedger(t *testing.T) {
	ctx := context.Background()
	l := &ledger{failAlert: true}
	m := silenceMonitor(t, l, &movingClock{t: t0})
	if _, err := m.CheckSilence(ctx, t0.Add(time.Hour)); err == nil {
		t.Fatal("ledger failure hidden")
	}
	if len(silenceAlerts(m)) != 0 || m.Detector.Pending() == 0 {
		t.Fatal("alert shown without ledger entry, or lost")
	}
	l.failAlert = false
	if _, err := m.CheckSilence(ctx, t0.Add(61*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(silenceAlerts(m)) != 1 {
		t.Fatal("pending silence alert not delivered after recovery")
	}
}
