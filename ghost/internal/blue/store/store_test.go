// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

var (
	ctx     = context.Background()
	t0      = time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	errBoom = errors.New("ledger down")
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type ledger struct {
	mu      sync.Mutex
	entries []map[string]string
	kinds   []string
	fail    map[string]bool
}

func (l *ledger) fn(_ context.Context, kind, _, _ string, data map[string]string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail[kind] {
		return errBoom
	}
	l.kinds = append(l.kinds, kind)
	l.entries = append(l.entries, data)
	return nil
}

func (l *ledger) count(kind string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, k := range l.kinds {
		if k == kind {
			n++
		}
	}
	return n
}

type rig struct {
	t   *testing.T
	dir string
	clk *clock
	l   *ledger
	s   *Store
	seq uint64
	cfg Config
}

func newRig(t *testing.T, mod ...func(*Config)) *rig {
	t.Helper()
	r := &rig{t: t, dir: filepath.Join(t.TempDir(), "events"), clk: &clock{t: t0}, l: &ledger{fail: map[string]bool{}}}
	r.cfg = Config{Dir: r.dir, Journal: r.l.fn, Clock: r.clk, SegmentEvents: 5}
	for _, m := range mod {
		m(&r.cfg)
	}
	r.open()
	return r
}

func (r *rig) open() {
	r.t.Helper()
	s, err := Open(ctx, r.cfg)
	if err != nil {
		r.t.Fatal(err)
	}
	r.s = s
	r.seq = s.LastSeq()
}

func (r *rig) reopen() {
	r.t.Helper()
	_ = r.s.Close()
	r.open()
}

func (r *rig) ev(org, host, user string) monitor.Event {
	r.seq++
	e := monitor.Event{Seq: r.seq, Source: "s-1", Org: org, MandateID: "m-1", AssetID: "a", Received: r.clk.Now(),
		Time: r.clk.Now().Add(-time.Second), Kind: monitor.KindAuth, Action: "login", Outcome: monitor.OutcomeFailure,
		Host: host, User: user, SrcIP: netip.MustParseAddr("203.0.113.5"), DstPort: 22,
		Attrs: map[string]string{"k": "v"}, Digest: sha256.Sum256([]byte(fmt.Sprint(r.seq)))}
	return e
}

func (r *rig) add(n int, org string) []monitor.Event {
	r.t.Helper()
	evs := make([]monitor.Event, n)
	for i := range evs {
		evs[i] = r.ev(org, "web-1.acme.example", fmt.Sprintf("User%d", i%3))
	}
	if err := r.s.Append(ctx, evs); err != nil {
		r.t.Fatal(err)
	}
	return evs
}

func (r *rig) query(q Query) Result {
	r.t.Helper()
	res, err := r.s.Query(ctx, q)
	if err != nil {
		r.t.Fatal(err)
	}
	return res
}

func TestAppendSealsAndRoundTrips(t *testing.T) {
	r := newRig(t)
	written := r.add(3, "acme")
	written = append(written, r.add(3, "acme")...) // 3+3 > 5: the first segment is sealed
	if r.l.count(JournalSealed) != 1 {
		t.Fatalf("seals %v", r.l.kinds)
	}
	st := r.s.Stats()
	if st.Segments != 2 || st.Events != 6 || st.LastSeq != 6 || st.Bytes == 0 {
		t.Fatalf("%+v", st)
	}
	res := r.query(Query{Org: "acme"})
	if len(res.Events) != 6 || res.SegmentsRead != 2 {
		t.Fatalf("%+v", res)
	}
	for i, e := range res.Events {
		w := written[i]
		if e.Seq != w.Seq || e.Host != w.Host || e.User != w.User || e.SrcIP != w.SrcIP || e.DstPort != 22 ||
			e.Digest != w.Digest || !e.Received.Equal(w.Received) || e.Attrs["k"] != "v" || e.MandateID != "m-1" {
			t.Fatalf("event %d: %+v", i, e)
		}
	}
	seal := r.l.entries[0]
	if seal["first_seq"] != "1" || seal["last_seq"] != "3" || seal["count"] != "3" || len(seal["head"]) != 64 {
		t.Fatalf("seal %v", seal)
	}
}

func TestSegmentSpanSeals(t *testing.T) {
	r := newRig(t, func(c *Config) { c.SegmentEvents = 1000; c.SegmentSpan = time.Hour })
	r.add(2, "acme")
	r.clk.add(61 * time.Minute)
	r.add(1, "acme")
	if r.l.count(JournalSealed) != 1 || r.s.Stats().Segments != 2 {
		t.Fatal("span did not seal")
	}
}

func TestReopenResumes(t *testing.T) {
	r := newRig(t)
	r.add(4, "acme")
	r.add(3, "acme") // seals 1-4, active 5-7
	r.reopen()
	if r.s.LastSeq() != 7 {
		t.Fatalf("last %d", r.s.LastSeq())
	}
	r.add(1, "acme")
	if res := r.query(Query{Org: "acme"}); len(res.Events) != 8 || res.Events[7].Seq != 8 {
		t.Fatalf("%d", len(res.Events))
	}
	recent, err := r.s.Recent(ctx, t0.Add(-time.Second), 100)
	if err != nil || len(recent) != 8 {
		t.Fatalf("%d %v", len(recent), err)
	}
	if recent, _ := r.s.Recent(ctx, t0.Add(-time.Second), 3); len(recent) != 3 {
		t.Fatal("recent limit")
	}
}

func TestAppendChecksSequence(t *testing.T) {
	r := newRig(t)
	r.add(2, "acme")
	bad := r.ev("acme", "h.acme.example", "")
	bad.Seq = 9
	if err := r.s.Append(ctx, []monitor.Event{bad}); !errors.Is(err, ErrSequence) {
		t.Fatal(err)
	}
	noOrg := monitor.Event{Seq: 3, Received: t0}
	if err := r.s.Append(ctx, []monitor.Event{noOrg}); !errors.Is(err, ErrSequence) {
		t.Fatal(err)
	}
	if err := r.s.Append(ctx, nil); err != nil {
		t.Fatal(err)
	}
}

func TestSealNotJournaledRefusesAppend(t *testing.T) {
	r := newRig(t)
	r.add(5, "acme")
	r.l.fail[JournalSealed] = true
	r.seq = 5
	if err := r.s.Append(ctx, []monitor.Event{r.ev("acme", "h.acme.example", "")}); err == nil {
		t.Fatal("appended past an unjournaled seal")
	}
	r.l.fail[JournalSealed] = false
	r.seq = 5
	r.add(1, "acme")
	if r.s.Stats().Segments != 2 {
		t.Fatal("not sealed on retry")
	}
}

func TestQueryFiltersAndIsolation(t *testing.T) {
	r := newRig(t, func(c *Config) { c.SegmentEvents = 3 })
	evs := []monitor.Event{r.ev("acme", "web-1.acme.example", "Admin"), r.ev("beta", "web-1.acme.example", "Admin"),
		r.ev("acme", "db.acme.example", "bob"), r.ev("acme", "web-1.acme.example", "carol")}
	evs[2].Kind, evs[2].Action, evs[2].SrcIP = monitor.KindNetwork, "conn.open", netip.MustParseAddr("198.51.100.20")
	evs[3].Outcome, evs[3].Received = monitor.OutcomeSuccess, t0.Add(time.Hour)
	if err := r.s.Append(ctx, evs); err != nil {
		t.Fatal(err)
	}
	r.clk.add(2 * time.Hour)
	cases := []struct {
		q    Query
		want []uint64
	}{
		{Query{Org: "acme"}, []uint64{1, 3, 4}},
		{Query{Org: "beta"}, []uint64{2}},
		{Query{Org: "nobody"}, nil},
		{Query{Org: "acme", User: "ADMIN"}, []uint64{1}},
		{Query{Org: "acme", Host: "WEB-1.acme.example."}, []uint64{1, 4}},
		{Query{Org: "acme", Kinds: []monitor.Kind{monitor.KindNetwork}}, []uint64{3}},
		{Query{Org: "acme", Actions: []string{"login"}, Outcomes: []monitor.Outcome{monitor.OutcomeSuccess}}, []uint64{4}},
		{Query{Org: "acme", SrcIP: "198.51.100.0/24"}, []uint64{3}},
		{Query{Org: "acme", SrcIP: "203.0.113.5"}, []uint64{1, 4}},
		{Query{Org: "acme", From: t0.Add(30 * time.Minute)}, []uint64{4}},
		{Query{Org: "acme", To: t0.Add(30 * time.Minute)}, []uint64{1, 3}},
		{Query{Org: "acme", Newest: true}, []uint64{4, 3, 1}},
		{Query{Org: "acme", Limit: 2}, []uint64{1, 3}},
	}
	for i, c := range cases {
		res := r.query(c.q)
		var got []uint64
		for _, e := range res.Events {
			got = append(got, e.Seq)
		}
		if fmt.Sprint(got) != fmt.Sprint(c.want) {
			t.Errorf("case %d: got %v want %v", i, got, c.want)
		}
		if c.q.Limit == 2 && !res.Truncated {
			t.Error("truncation not reported")
		}
	}
	for _, q := range []Query{{}, {Org: "../x"}, {Org: "acme", Limit: MaxLimit + 1}, {Org: "acme", Host: "192.0.2.0/24"},
		{Org: "acme", SrcIP: "not-an-ip"}, {Org: "acme", From: t0, To: t0.Add(-time.Hour)}} {
		if _, err := r.s.Query(ctx, q); !errors.Is(err, ErrQuery) {
			t.Errorf("%+v accepted: %v", q, err)
		}
	}
}

func TestQuerySkipsSegmentsThatCannotMatch(t *testing.T) {
	r := newRig(t, func(c *Config) { c.SegmentEvents = 2 })
	r.add(2, "acme")
	r.add(2, "beta")
	r.add(1, "acme")
	res := r.query(Query{Org: "beta"})
	if len(res.Events) != 2 || res.SegmentsRead != 1 {
		t.Fatalf("%+v", res)
	}
}

func TestTamperedSealedSegmentFailsQuery(t *testing.T) {
	r := newRig(t)
	r.add(5, "acme")
	r.add(1, "acme")
	p := filepath.Join(r.dir, segName(1)+".jsonl")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), "web-1.acme.example", "web-9.acme.example", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.s.Query(ctx, Query{Org: "acme"}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("tampering not detected: %v", err)
	}
}

// Removing the last lines of a sealed segment keeps a valid chain: the
// sealed head (anchored in the ledger) and count reveal it.
func TestTruncatedSealedSegmentIsDetected(t *testing.T) {
	r := newRig(t)
	r.add(5, "acme")
	r.add(1, "acme")
	p := filepath.Join(r.dir, segName(1)+".jsonl")
	b, _ := os.ReadFile(p)
	lines := strings.SplitAfter(string(b), "\n")
	cut := strings.Join(lines[:len(lines)-2], "")
	if err := os.WriteFile(p, []byte(cut), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.s.Query(ctx, Query{Org: "acme"}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("truncation not detected by the query: %v", err)
	}
	_ = r.s.Close()
	if _, err := Open(ctx, r.cfg); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("truncation not detected at open: %v", err)
	}
}

func TestMissingMiddleSegmentRefusesOpen(t *testing.T) {
	r := newRig(t, func(c *Config) { c.SegmentEvents = 2 })
	r.add(2, "acme")
	r.add(2, "acme")
	r.add(2, "acme")
	_ = r.s.Close()
	for _, ext := range []string{".jsonl", ".manifest.json"} {
		if err := os.Remove(filepath.Join(r.dir, segName(3)+ext)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := Open(ctx, r.cfg); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("gap not detected: %v", err)
	}
}

func TestUnsealedSegmentIsResealedAtOpen(t *testing.T) {
	r := newRig(t, func(c *Config) { c.SegmentEvents = 2 })
	r.add(2, "acme")
	r.add(1, "acme")
	_ = r.s.Close()
	// A crash between the seal entry and the manifest write.
	if err := os.Remove(filepath.Join(r.dir, segName(1)+".manifest.json")); err != nil {
		t.Fatal(err)
	}
	before := r.l.count(JournalSealed)
	r.open()
	if r.l.count(JournalSealed) != before+1 || r.s.LastSeq() != 3 {
		t.Fatal("not resealed")
	}
	if res := r.query(Query{Org: "acme"}); len(res.Events) != 3 {
		t.Fatal("events lost")
	}
}

func TestRetentionByAge(t *testing.T) {
	r := newRig(t, func(c *Config) { c.SegmentEvents = 2; c.MaxAge = 24 * time.Hour })
	r.add(2, "acme")
	r.add(2, "acme")
	r.clk.add(48 * time.Hour)
	r.add(1, "acme") // seals 3-4; then expires the two old segments
	st := r.s.Stats()
	if st.Expired != 2 || st.ExpiredEvents != 4 || st.Segments != 1 || r.l.count(JournalExpired) != 2 {
		t.Fatalf("%+v %v", st, r.l.kinds)
	}
	if _, err := os.Stat(filepath.Join(r.dir, segName(1)+".jsonl")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expired file kept")
	}
	if res := r.query(Query{Org: "acme"}); len(res.Events) != 1 || res.Events[0].Seq != 5 {
		t.Fatalf("%+v", res.Events)
	}
	r.reopen()
	if r.s.LastSeq() != 5 {
		t.Fatal("reopen after expiry")
	}
}

func TestRetentionNotJournaledKeepsData(t *testing.T) {
	r := newRig(t, func(c *Config) { c.SegmentEvents = 2; c.MaxAge = time.Hour })
	r.add(2, "acme")
	r.clk.add(3 * time.Hour)
	r.l.fail[JournalExpired] = true
	r.add(2, "acme") // seals segment 1, now expired; its removal cannot be journaled
	if st := r.s.Stats(); st.Expired != 0 || st.ExpireError == "" {
		t.Fatalf("%+v", st)
	}
	if err := r.s.Expire(ctx); !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, segName(1)+".jsonl")); err != nil {
		t.Fatal("data removed without a journal entry")
	}
	r.l.fail[JournalExpired] = false
	if err := r.s.Expire(ctx); err != nil || r.s.Stats().Expired != 1 || r.s.Stats().ExpireError != "" {
		t.Fatal(err)
	}
}

func TestRetentionBySize(t *testing.T) {
	r := newRig(t, func(c *Config) { c.SegmentEvents = 500; c.MaxBytes = minMaxBytes })
	for i := 0; i < 16; i++ { // about 4 MiB
		r.add(500, "acme")
	}
	st := r.s.Stats()
	perSegment := st.Bytes / int64(st.Segments)
	if st.Expired == 0 || st.Bytes > minMaxBytes+perSegment {
		t.Fatalf("%+v", st)
	}
	if r.l.entries[len(r.l.entries)-1]["reason"] == "" {
		t.Fatal("reason not journaled")
	}
}

func TestActiveSegmentIsNeverExpired(t *testing.T) {
	r := newRig(t, func(c *Config) { c.MaxAge = time.Hour })
	r.add(2, "acme")
	r.clk.add(10 * time.Hour)
	if err := r.s.Expire(ctx); err != nil || r.s.Stats().Events != 2 {
		t.Fatal("active segment removed")
	}
}

func TestBrokenStoreRefuses(t *testing.T) {
	r := newRig(t)
	r.add(1, "acme")
	r.s.broken = errBoom
	r.seq = 1
	if err := r.s.Append(ctx, []monitor.Event{r.ev("acme", "h.acme.example", "")}); !errors.Is(err, ErrBroken) {
		t.Fatal(err)
	}
}

func TestConfigChecks(t *testing.T) {
	l := &ledger{}
	for _, c := range []Config{
		{}, {Dir: t.TempDir(), Clock: &clock{}}, {Dir: t.TempDir(), Journal: l.fn},
		{Dir: t.TempDir(), Journal: l.fn, Clock: &clock{}, SegmentEvents: -1},
		{Dir: t.TempDir(), Journal: l.fn, Clock: &clock{}, SegmentSpan: time.Second},
		{Dir: t.TempDir(), Journal: l.fn, Clock: &clock{}, MaxAge: time.Minute},
		{Dir: t.TempDir(), Journal: l.fn, Clock: &clock{}, MaxBytes: 10},
	} {
		if _, err := Open(ctx, c); err == nil {
			t.Fatalf("accepted %+v", c)
		}
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(ctx, Config{Dir: dir, Journal: l.fn, Clock: &clock{}}); err == nil {
		t.Fatal("world-writable directory accepted")
	}
}

func TestConcurrentAppendAndQuery(t *testing.T) {
	r := newRig(t, func(c *Config) { c.SegmentEvents = 7 })
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			r.add(3, "acme")
		}
	}()
	for i := 0; i < 50; i++ {
		if _, err := r.s.Query(ctx, Query{Org: "acme", User: "user1"}); err != nil {
			t.Error(err)
		}
	}
	wg.Wait()
	if res := r.query(Query{Org: "acme", Limit: MaxLimit}); len(res.Events) != 150 {
		t.Fatalf("%d", len(res.Events))
	}
}
