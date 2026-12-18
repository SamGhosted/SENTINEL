// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package hunt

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
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
)

var ctx = context.Background()

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type ledger struct {
	mu      sync.Mutex
	entries []string
	fail    bool
}

func (l *ledger) fn(_ context.Context, kind, _, who string, data map[string]string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail && strings.HasPrefix(kind, "blue.hunt") {
		return errors.New("ledger down")
	}
	l.entries = append(l.entries, fmt.Sprintf("%s %s %v", kind, who, data))
	return nil
}

func (l *ledger) has(s string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	n := 0
	for _, e := range l.entries {
		if strings.Contains(e, s) {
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
	st  *store.Store
	b   *Book
	seq uint64
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, dir: t.TempDir(), clk: &clock{t: time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)}, l: &ledger{}}
	st, err := store.Open(ctx, store.Config{Dir: filepath.Join(r.dir, "events"), Journal: r.l.fn, Clock: r.clk})
	if err != nil {
		t.Fatal(err)
	}
	r.st = st
	t.Cleanup(func() { _ = st.Close() })
	r.open()
	return r
}

func (r *rig) open() {
	r.t.Helper()
	b, err := Open(Config{Dir: filepath.Join(r.dir, "hunts"), Journal: r.l.fn, Clock: r.clk, Store: r.st})
	if err != nil {
		r.t.Fatal(err)
	}
	r.b = b
	r.t.Cleanup(func() { _ = b.Close() })
}

func (r *rig) proc(org, host, process string) monitor.Event {
	r.seq++
	return monitor.Event{Seq: r.seq, Source: "s", Org: org, MandateID: "m", AssetID: "a", Received: r.clk.Now(), Time: r.clk.Now(),
		Kind: monitor.KindProcess, Action: "process.start", Outcome: monitor.OutcomeSuccess, Host: host, Process: process,
		SrcIP: netip.MustParseAddr("198.51.100.1"), Digest: sha256.Sum256([]byte(fmt.Sprint(r.seq)))}
}

func template(id, org string) Hypothesis {
	for _, h := range Templates() {
		if h.ID == id {
			h.Org = org
			return h
		}
	}
	panic(id)
}

// A template saved for an organization finds the program run on one host
// only; the run is journaled; it only sees its organization and period.
func TestSaveAndRun(t *testing.T) {
	r := newRig(t)
	var evs []monitor.Event
	for i := 0; i < 30; i++ {
		evs = append(evs, r.proc("acme", fmt.Sprintf("ws-%d.acme.example", i%5), "C:\\Windows\\explorer.exe"))
	}
	evs = append(evs, r.proc("acme", "ws-3.acme.example", "C:\\Users\\Public\\tool.exe"))
	evs = append(evs, r.proc("other", "x.other.example", "C:\\other.exe"))
	if err := r.st.Append(ctx, evs); err != nil {
		t.Fatal(err)
	}
	r.clk.add(time.Hour)

	h, err := r.b.Save(ctx, template("rare-processes", "acme"), "analyst-1")
	if err != nil {
		t.Fatal(err)
	}
	if h.Version != 1 || h.Author != "analyst-1" || h.Query.Org != "acme" || h.Query.Limit != DefaultShown || r.l.has("blue.hunt.saved analyst-1") != 1 {
		t.Fatalf("%+v %v", h, r.l.entries)
	}
	res, err := r.b.Run(ctx, RunRequest{ID: "rare-processes"}, "analyst-2")
	if err != nil {
		t.Fatal(err)
	}
	if res.Summary.Matched != 31 || res.Summary.Shown != 31 || res.Summary.Version != 1 {
		t.Fatalf("%+v", res.Summary)
	}
	if p := res.Stacks.Stacks[0]; p.Field != "process" || p.Rarest[0].Value != "C:\\Users\\Public\\tool.exe" || p.Rarest[0].Count != 1 {
		t.Fatalf("%+v", p)
	}
	if r.l.has("blue.hunt.run analyst-2") != 1 || r.l.has("matched:31") != 1 {
		t.Fatalf("run not journaled: %v", r.l.entries)
	}
	if e := r.b.List("acme", false); len(e) != 1 || e[0].LastRun == nil || e[0].LastRun.By != "analyst-2" {
		t.Fatalf("%+v", e)
	}
	// Outside the look-back period, nothing.
	r.clk.add(8 * 24 * time.Hour)
	if res, err := r.b.Run(ctx, RunRequest{ID: "rare-processes"}, "analyst-2"); err != nil || res.Summary.Matched != 0 {
		t.Fatalf("%+v %v", res.Summary, err)
	}
	// An explicit period reaches it again.
	from := r.clk.Now().Add(-10 * 24 * time.Hour)
	if res, err := r.b.Run(ctx, RunRequest{ID: "rare-processes", From: from}, "analyst-2"); err != nil || res.Summary.Matched != 31 {
		t.Fatalf("%+v %v", res.Summary, err)
	}
	if _, err := r.b.Run(ctx, RunRequest{ID: "rare-processes", From: r.clk.Now(), To: from}, "a"); err == nil {
		t.Fatal("inverted period")
	}
	if _, err := r.b.Run(ctx, RunRequest{ID: "nope"}, "a"); err == nil {
		t.Fatal("unknown hunt")
	}
	if _, err := r.b.Run(ctx, RunRequest{ID: "rare-processes"}, ""); err == nil {
		t.Fatal("anonymous run")
	}
}

// Versions and retirement survive a reopening; nothing is erased; the book
// is verified.
func TestVersionsRetireAndReopen(t *testing.T) {
	r := newRig(t)
	h := template("audit-tampering", "acme")
	if _, err := r.b.Save(ctx, h, "a"); err != nil {
		t.Fatal(err)
	}
	h.Title = "Audit trails cleared"
	v2, err := r.b.Save(ctx, h, "b")
	if err != nil || v2.Version != 2 {
		t.Fatalf("%+v %v", v2, err)
	}
	other := h
	other.Org = "other"
	if _, err := r.b.Save(ctx, other, "c"); err == nil {
		t.Fatal("hypothesis moved to another organization")
	}
	if _, err := r.b.Retire(ctx, "audit-tampering", "b"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.Run(ctx, RunRequest{ID: "audit-tampering"}, "a"); err == nil {
		t.Fatal("retired hypothesis ran")
	}
	if len(r.b.List("", false)) != 0 || len(r.b.List("", true)) != 1 {
		t.Fatal("retired listing")
	}
	_ = r.b.Close()
	r.open()
	got, ok := r.b.Get("audit-tampering")
	if !ok || got.Version != 3 || !got.Retired || got.Title != "Audit trails cleared" {
		t.Fatalf("%+v", got)
	}
	// Re-saving brings it back, as version 4.
	if v4, err := r.b.Save(ctx, h, "a"); err != nil || v4.Version != 4 || v4.Retired {
		t.Fatalf("%+v %v", v4, err)
	}

	// A tampered book is refused.
	_ = r.b.Close()
	p := filepath.Join(r.dir, "hunts", "book.jsonl")
	b, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(b), "Audit trails cleared", "Audit trails cleaned", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{Dir: filepath.Join(r.dir, "hunts"), Journal: r.l.fn, Clock: r.clk}); err == nil {
		t.Fatal("tampered book opened")
	}
}

// Nothing is saved or shown without its ledger entry.
func TestJournalFirst(t *testing.T) {
	r := newRig(t)
	if _, err := r.b.Save(ctx, template("rare-processes", "acme"), "a"); err != nil {
		t.Fatal(err)
	}
	r.l.fail = true
	if _, err := r.b.Save(ctx, template("account-sources", "acme"), "a"); err == nil {
		t.Fatal("saved without the ledger")
	}
	if _, ok := r.b.Get("account-sources"); ok {
		t.Fatal("kept without the ledger")
	}
	if _, err := r.b.Run(ctx, RunRequest{ID: "rare-processes"}, "a"); err == nil || !strings.Contains(err.Error(), "nothing shown") {
		t.Fatalf("results shown without the ledger: %v", err)
	}
	_ = r.b.Close()
	r.l.fail = false
	r.open()
	if _, ok := r.b.Get("account-sources"); ok {
		t.Fatal("written to the book without the ledger")
	}
}

func TestValidation(t *testing.T) {
	base := template("rare-processes", "acme")
	mk := func(f func(*Hypothesis)) Hypothesis { h := base; f(&h); return h }
	for name, h := range map[string]Hypothesis{
		"id":          mk(func(h *Hypothesis) { h.ID = "Bad ID" }),
		"title":       mk(func(h *Hypothesis) { h.Title = "" }),
		"control":     mk(func(h *Hypothesis) { h.Hypothesis = "a\x1bb" }),
		"bidi":        mk(func(h *Hypothesis) { h.Title = "a\u202eb" }),
		"long":        mk(func(h *Hypothesis) { h.Hypothesis = strings.Repeat("x", maxStatement+1) }),
		"technique":   mk(func(h *Hypothesis) { h.Attack = []string{"X1"} }),
		"org":         mk(func(h *Hypothesis) { h.Org = "" }),
		"query org":   mk(func(h *Hypothesis) { h.Query.Org = "other" }),
		"absolute":    mk(func(h *Hypothesis) { h.Query.From = time.Now() }),
		"lookback":    mk(func(h *Hypothesis) { h.LookbackHours = MaxLookbackHours + 1 }),
		"limit":       mk(func(h *Hypothesis) { h.Query.Limit = store.MaxLimit + 1 }),
		"stack field": mk(func(h *Hypothesis) { h.Stack = []string{"password"} }),
		"stack many": mk(func(h *Hypothesis) {
			h.Stack = strings.Split("host,user,src_ip,dst_ip,dst_port,process,action,kind,outcome", ",")
		}),
		"top":          mk(func(h *Hypothesis) { h.Top = -1 }),
		"no statement": mk(func(h *Hypothesis) { h.Hypothesis = "" }),
	} {
		if err := h.Validate(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, h := range Templates() {
		h.Org = "acme"
		if err := h.Validate(); err != nil {
			t.Errorf("template %s: %v", h.ID, err)
		}
	}
	r := newRig(t)
	if _, err := r.b.Save(ctx, base, ""); err == nil {
		t.Fatal("anonymous save")
	}
	if _, err := r.b.Retire(ctx, "nope", "a"); err == nil {
		t.Fatal("unknown retire")
	}
}

func TestRunWithoutStore(t *testing.T) {
	r := newRig(t)
	b, err := Open(Config{Dir: filepath.Join(r.dir, "h2"), Journal: r.l.fn, Clock: r.clk})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = b.Close() }()
	if _, err := b.Save(ctx, template("rare-processes", "acme"), "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Run(ctx, RunRequest{ID: "rare-processes"}, "a"); err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("%v", err)
	}
}
