// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var t0 = time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type fakeMandates struct {
	m   map[string]model.Mandate
	err error
}

func (f *fakeMandates) Mandate(_ context.Context, id string) (model.Mandate, error) {
	if f.err != nil {
		return model.Mandate{}, f.err
	}
	m, ok := f.m[id]
	if !ok {
		return model.Mandate{}, policy.ErrNotFound
	}
	return m, nil
}

type fakeAssets struct {
	a   map[string]model.Asset
	err error
}

func (f *fakeAssets) Asset(_ context.Context, id string) (model.Asset, error) {
	if f.err != nil {
		return model.Asset{}, f.err
	}
	a, ok := f.a[id]
	if !ok {
		return model.Asset{}, policy.ErrNotFound
	}
	return a, nil
}

type fakeKill struct {
	on  map[string]bool
	err error
}

func (f *fakeKill) Engaged(_ context.Context, org string) (bool, error) { return f.on[org], f.err }

type journaled struct {
	Kind, Mandate, Actor string
	Data                 map[string]string
}

type fakeJournal struct {
	mu      sync.Mutex
	entries []journaled
	fail    error
	onCall  func() // runs inside the journal call (ordering checks)
}

func (j *fakeJournal) fn(_ context.Context, kind, mandate, actor string, data map[string]string) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.onCall != nil {
		j.onCall()
	}
	if j.fail != nil {
		return j.fail
	}
	cp := map[string]string{}
	for k, v := range data {
		cp[k] = v
	}
	j.entries = append(j.entries, journaled{kind, mandate, actor, cp})
	return nil
}

func (j *fakeJournal) last(t *testing.T) journaled {
	t.Helper()
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.entries) == 0 {
		t.Fatal("nothing journaled")
	}
	return j.entries[len(j.entries)-1]
}

type recSink struct {
	mu  sync.Mutex
	evs []Event
}

func (s *recSink) Observe(e Event) { s.mu.Lock(); s.evs = append(s.evs, e); s.mu.Unlock() }
func (s *recSink) len() int        { s.mu.Lock(); defer s.mu.Unlock(); return len(s.evs) }

// rig is a collector on one organization with a host, a domain and a range,
// one excluded address, and one source.
type rig struct {
	clock    *fakeClock
	mandates *fakeMandates
	assets   *fakeAssets
	kill     *fakeKill
	journal  *fakeJournal
	sink     *recSink
	c        *Collector
}

func newRig(t *testing.T, specs ...SourceSpec) *rig {
	t.Helper()
	r := &rig{
		clock: &fakeClock{t: t0},
		mandates: &fakeMandates{m: map[string]model.Mandate{
			"m-1": {ID: "m-1", OrgID: "org-1", AssetIDs: []string{"a-web", "a-net", "a-other-org", "a-missing"},
				Exclusions: []string{"192.0.2.66"}, MaxLevel: model.L1, NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(24 * time.Hour)},
			"m-2": {ID: "m-2", OrgID: "org-2", AssetIDs: []string{"a-other-org"}, MaxLevel: model.L1,
				NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(24 * time.Hour)},
		}},
		assets: &fakeAssets{a: map[string]model.Asset{
			"a-web":       {ID: "a-web", OrgID: "org-1", Kind: model.AssetHost, Identifier: "web-1.example.test"},
			"a-net":       {ID: "a-net", OrgID: "org-1", Kind: model.AssetIPRange, Identifier: "192.0.2.0/24"},
			"a-other-org": {ID: "a-other-org", OrgID: "org-2", Kind: model.AssetHost, Identifier: "db.example.test"},
		}},
		kill:    &fakeKill{on: map[string]bool{}},
		journal: &fakeJournal{},
		sink:    &recSink{},
	}
	if len(specs) == 0 {
		specs = []SourceSpec{{ID: "s-1", Org: "org-1", MandateID: "m-1"}}
	}
	c, err := NewCollector(Config{
		Clock: r.clock, Mandates: r.mandates, Assets: r.assets, Kill: r.kill,
		Journal: r.journal.fn, Sinks: []Sink{r.sink}, Sources: specs,
	})
	if err != nil {
		t.Fatal(err)
	}
	r.c = c
	return r
}

// rec builds a record for host with optional extra JSON members.
func rec(host string, extra ...string) []byte {
	s := fmt.Sprintf(`{"time":%q,"kind":"auth","action":"login","outcome":"failure","host":%q`, t0.Format(time.RFC3339Nano), host)
	for _, e := range extra {
		s += "," + e
	}
	return []byte(s + "}")
}

func recs(rs ...[]byte) [][]byte { return rs }

var errBoom = errors.New("boom")
