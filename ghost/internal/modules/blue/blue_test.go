// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package blue

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var t0 = time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)

type ledger struct {
	mu        sync.Mutex
	kinds     []string
	failAlert bool
}

func (l *ledger) fn(_ context.Context, kind, _, _ string, _ map[string]string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.failAlert && kind == detect.JournalAlert {
		return errors.New("ledger down")
	}
	l.kinds = append(l.kinds, kind)
	return nil
}

type noKill struct{}

func (noKill) Engaged(context.Context, string) (bool, error) { return false, nil }

func newMonitor(t *testing.T, l *ledger) *Monitor {
	t.Helper()
	stores := policy.NewMemStore()
	stores.PutAsset(model.Asset{ID: "a", OrgID: "acme", Kind: model.AssetHost, Identifier: "web.acme.example"})
	stores.PutMandate(model.Mandate{ID: "m-1", OrgID: "acme", AssetIDs: []string{"a"}, MaxLevel: model.L1,
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour)})
	rules, err := detect.Settings{}.Build()
	if err != nil {
		t.Fatal(err)
	}
	m, err := Module{}.NewMonitor(MonitorConfig{
		Collector: monitor.Config{Clock: policy.FixedClock{T: t0}, Mandates: stores, Assets: stores, Kill: noKill{},
			Journal: l.fn, Sources: []monitor.SourceSpec{{ID: "s", Org: "acme", MandateID: "m-1"}}},
		Detection: rules,
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func failures(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		out[i] = []byte(fmt.Sprintf(`{"time":%q,"kind":"auth","action":"login","outcome":"failure","host":"web.acme.example","src_ip":"203.0.113.5","user":"u%d"}`,
			t0.Format(time.RFC3339), i%2))
	}
	return out
}

func TestIngestJournalsBatchThenAlerts(t *testing.T) {
	l := &ledger{}
	m := newMonitor(t, l)
	res, err := m.Ingest(context.Background(), "s", "f", failures(20))
	if err != nil {
		t.Fatal(err)
	}
	if res.Batch.Accepted != 20 || len(res.Alerts) == 0 || res.PendingAlerts != 0 {
		t.Fatalf("%+v", res)
	}
	if l.kinds[0] != monitor.JournalIngest || l.kinds[1] != detect.JournalAlert {
		t.Fatalf("ledger order %v", l.kinds)
	}
	if len(m.Alerts.List(0, 0)) != len(res.Alerts) || m.Correlator.Stats().Observed != 20 {
		t.Fatal("pipeline incomplete")
	}
}

func TestAlertsPendingWhenLedgerRefusesThem(t *testing.T) {
	l := &ledger{failAlert: true}
	m := newMonitor(t, l)
	res, err := m.Ingest(context.Background(), "s", "f", failures(20))
	if !errors.Is(err, ErrAlertsPending) || res.Batch.Accepted != 20 || res.PendingAlerts == 0 || len(res.Alerts) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if len(m.Alerts.List(0, 0)) != 0 {
		t.Fatal("alert shown without its ledger entry")
	}
	l.failAlert = false
	got, _, err := m.FlushAlerts(context.Background())
	if err != nil || len(got) != res.PendingAlerts || m.Detector.Pending() != 0 {
		t.Fatalf("%d %v", len(got), err)
	}
}

func TestRunFlushesAlerts(t *testing.T) {
	l := &ledger{}
	m := newMonitor(t, l)
	if err := m.Run(context.Background(), monitor.NewSliceSource("s", failures(10), failures(10))); err != nil {
		t.Fatal(err)
	}
	if len(m.Alerts.List(0, 0)) == 0 || m.Detector.Pending() != 0 {
		t.Fatal("alerts not flushed by Run")
	}
	if err := m.Run(context.Background(), monitor.NewSliceSource("nope", failures(1))); !errors.Is(err, monitor.ErrUnknownSource) {
		t.Fatal(err)
	}
}

func TestModuleContract(t *testing.T) {
	if (Module{}).Name() != "blue" || len((Module{}).Engines()) != 1 || (Module{}).Engines()[0] != respond.EngineName || (Module{}).Activate() != nil {
		t.Fatal("contract")
	}
	// A zero module builds an engine that applies nothing (no guard: halted).
	eng := (Module{}).Factories()[0](nil)
	if eng.Describe().Name != respond.EngineName || len((Module{}).Findings()) != 0 {
		t.Fatal("engine")
	}
	stores := policy.NewMemStore()
	(Module{}).Register(stores)
	if info, err := stores.Technique(context.Background(), respond.EngineName, string(respond.ActionHostIsolate)); err != nil || info.MinLevel != model.L5 {
		t.Fatalf("%+v %v", info, err)
	}
}
