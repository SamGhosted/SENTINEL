// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connsdk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"
)

// fakeAPI serves numbered records, pageSize per page; the cursor is the
// next index. down makes it fail until the clock passes it.
type fakeAPI struct {
	total, pageSize int
	clock           *time.Time
	downUntil       time.Time
	quotaOnce       bool
	calls           int
	dupEvery        int
}

func (a *fakeAPI) Fetch(_ context.Context, cursor string) (Page, error) {
	a.calls++
	if a.clock.Before(a.downUntil) {
		return Page{}, errors.New("connection refused")
	}
	if a.quotaOnce {
		a.quotaOnce = false
		return Page{}, &QuotaError{RetryAfter: 90 * time.Second}
	}
	i := 0
	if cursor != "" {
		fmt.Sscan(cursor, &i)
	}
	var p Page
	for j := i; j < a.total && j < i+a.pageSize; j++ {
		p.Records = append(p.Records, json.RawMessage(fmt.Sprintf(`{"id":"r%d","time":"t"}`, j)))
		if a.dupEvery > 0 && j%a.dupEvery == 0 {
			p.Records = append(p.Records, json.RawMessage(fmt.Sprintf(`{"id":"r%d","time":"t"}`, j)))
		}
	}
	next := i + len(p.Records)
	if a.dupEvery > 0 {
		next = min(i+a.pageSize, a.total)
	}
	if next >= a.total {
		next = a.total
	}
	p.Next = fmt.Sprint(next)
	p.More = next < a.total
	return p, nil
}

var desc = Descriptor{Name: "test-api", APIVersion: "v1", Permissions: []string{"read:events"},
	Contract: Contract{Required: []string{"id", "time"}, IDField: "id"}}

func newRunner(t *testing.T, dir string, a *fakeAPI) *Runner {
	t.Helper()
	r, err := New(desc, a, Config{StateDir: dir, Rate: 10, Now: func() time.Time { return *a.clock },
		Sleep: func(_ context.Context, d time.Duration) error { *a.clock = a.clock.Add(d); return nil }})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func drain(t *testing.T, r *Runner, want int) []string {
	t.Helper()
	var ids []string
	for len(ids) < want {
		recs, err := r.Next(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, rec := range recs {
			var m map[string]string
			_ = json.Unmarshal(rec, &m)
			ids = append(ids, m["id"])
		}
		if err := r.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	return ids
}

// TestOutage24h: the API is down for 24 hours; the connector reports it,
// backs off, and resumes from its checkpoint without loss or duplicate,
// even across a restart in the middle of the outage.
func TestOutage24h(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	a := &fakeAPI{total: 30, pageSize: 10, clock: &now}
	dir := t.TempDir()
	r := newRunner(t, dir, a)
	first := drain(t, r, 10)
	a.downUntil = now.Add(24 * time.Hour)
	a.total = 60
	// A restart during the outage: the checkpoint is on disk.
	r = newRunner(t, dir, a)
	rest := drain(t, r, 50)
	all := append(first, rest...)
	seen := map[string]bool{}
	for _, id := range all {
		if seen[id] {
			t.Fatalf("duplicate %s", id)
		}
		seen[id] = true
	}
	if len(seen) != 60 {
		t.Fatalf("%d records, want 60", len(seen))
	}
	h := r.Health()
	if h.State != Healthy || h.Failures != 0 || !now.After(a.downUntil) {
		t.Fatalf("%+v", h)
	}
	// The backoff kept the calls few over 24 hours (capped at 15 min:
	// about 96 tries, not one per second).
	if a.calls > 200 {
		t.Fatalf("%d calls during the outage", a.calls)
	}
}

func TestHealthGoesDownThenBack(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	a := &fakeAPI{total: 5, pageSize: 5, clock: &now}
	r := newRunner(t, t.TempDir(), a)
	for i := 0; i < 6; i++ {
		r.failed(errors.New("down"), i)
	}
	if r.Health().State != Down {
		t.Fatal("not down after repeated failures")
	}
	drain(t, r, 5)
	if r.Health().State != Healthy {
		t.Fatal("not healthy after recovery")
	}
}

func TestQuotaHonoursRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	start := now
	a := &fakeAPI{total: 5, pageSize: 5, clock: &now, quotaOnce: true}
	r := newRunner(t, t.TempDir(), a)
	drain(t, r, 5)
	if now.Sub(start) < 90*time.Second || r.Health().Quota != 1 {
		t.Fatalf("waited %s, quota %d", now.Sub(start), r.Health().Quota)
	}
}

func TestDuplicatesAndContract(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	a := &fakeAPI{total: 20, pageSize: 10, clock: &now, dupEvery: 3}
	r := newRunner(t, t.TempDir(), a)
	ids := drain(t, r, 20)
	if len(ids) != 20 || r.Health().Duplicates == 0 {
		t.Fatalf("%d ids, %d duplicates", len(ids), r.Health().Duplicates)
	}
	bad := FetchFunc(func(context.Context, string) (Page, error) {
		return Page{Records: []json.RawMessage{json.RawMessage(`{"id":"x"}`), json.RawMessage(`{"id":"y","time":"t"}`)}}, nil
	})
	r2, _ := New(desc, bad, Config{StateDir: t.TempDir(), Now: func() time.Time { return now }, Sleep: func(context.Context, time.Duration) error { return nil }})
	recs, _ := r2.Next(context.Background())
	if len(recs) != 1 || r2.Health().Contract != 1 {
		t.Fatalf("%d records, %d violations", len(recs), r2.Health().Contract)
	}
}

func TestNoCommitRefetches(t *testing.T) {
	now := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	a := &fakeAPI{total: 10, pageSize: 5, clock: &now}
	dir := t.TempDir()
	r := newRunner(t, dir, a)
	if recs, _ := r.Next(context.Background()); len(recs) != 5 {
		t.Fatal("first page")
	}
	// Crash before Commit: the same records come again.
	r = newRunner(t, dir, a)
	recs, _ := r.Next(context.Background())
	if string(recs[0]) != `{"id":"r0","time":"t"}` {
		t.Fatalf("records lost: %s", recs[0])
	}
}

func TestDescriptorRequired(t *testing.T) {
	if _, err := New(Descriptor{Name: "x-api", APIVersion: "v1"}, FetchFunc(nil), Config{StateDir: t.TempDir()}); err == nil {
		t.Fatal("connector without permissions accepted")
	}
}
