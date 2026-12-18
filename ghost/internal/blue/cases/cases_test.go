// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cases

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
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
	if l.fail {
		return errors.New("ledger down")
	}
	l.entries = append(l.entries, fmt.Sprintf("%s %s %v", kind, who, data))
	return nil
}

func (l *ledger) all() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.entries, "\n")
}

type rig struct {
	t   *testing.T
	dir string
	clk *clock
	l   *ledger
	b   *Book
	seq uint64
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, dir: t.TempDir(), clk: &clock{t: time.Date(2026, 11, 6, 9, 0, 0, 0, time.UTC)}, l: &ledger{}}
	r.open()
	return r
}

func (r *rig) open() {
	r.t.Helper()
	b, err := Open(Config{Dir: r.dir, Journal: r.l.fn, Clock: r.clk})
	if err != nil {
		r.t.Fatal(err)
	}
	r.b = b
	r.t.Cleanup(func() { _ = b.Close() })
}

func (r *rig) events(org string, n int) []monitor.Event {
	var out []monitor.Event
	for i := 0; i < n; i++ {
		r.seq++
		out = append(out, monitor.Event{Seq: r.seq, Org: org, Source: "s", MandateID: "m", Received: r.clk.Now().Add(time.Duration(i) * time.Second),
			Time: r.clk.Now(), Kind: monitor.KindAuth, Action: "login", Outcome: monitor.OutcomeFailure, Host: "web-1.acme.example",
			User: "alice", SrcIP: netip.MustParseAddr("203.0.113.9"), Message: "secret <payload>", Digest: sha256.Sum256([]byte{byte(i)})})
	}
	return out
}

const alertID = "0123456789abcdef0123456789abcdef"

// A case lives through its history: opening, alert, note, artifact,
// status; every step is journaled (no content in the ledger) and the case
// is rebuilt identically after a reopening.
func TestCaseLifecycle(t *testing.T) {
	r := newRig(t)
	c, err := r.b.OpenCase(ctx, "acme", "Password guessing on web-1", "high", "analyst-1")
	if err != nil {
		t.Fatal(err)
	}
	if !caseRE.MatchString(c.ID) || c.Status != StatusOpen || c.Owner != "analyst-1" {
		t.Fatalf("%+v", c)
	}
	if _, err := r.b.LinkAlert(ctx, c.ID, alertID, "other", "analyst-1"); err == nil {
		t.Fatal("alert of another organization linked")
	}
	if _, err := r.b.LinkAlert(ctx, c.ID, alertID, "acme", "analyst-1"); err != nil {
		t.Fatal(err)
	}
	r.clk.add(time.Minute)
	if _, err := r.b.AddNote(ctx, c.ID, "Source is a known VPN exit.\nChecking with the client.", "analyst-2"); err != nil {
		t.Fatal(err)
	}
	art, err := r.b.Collect(ctx, c.ID, r.events("acme", 5), "query", "failures from 203.0.113.9", "analyst-2")
	if err != nil {
		t.Fatal(err)
	}
	if art.Events != 5 || len(art.Digest) != 64 || art.ID != "art-"+art.Digest[:16] || art.CollectedBy != "analyst-2" {
		t.Fatalf("%+v", art)
	}
	fi, err := os.Stat(filepath.Join(r.dir, "artifacts", art.Digest+".json"))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("artifact file: %v %v", fi, err)
	}
	if _, err := r.b.SetStatus(ctx, c.ID, StatusContained, "address blocked", "lead"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.SetStatus(ctx, c.ID, StatusClosed, "false positive ruled out", "lead"); err != nil {
		t.Fatal(err)
	}
	// Closed: nothing more until reopened.
	if _, err := r.b.AddNote(ctx, c.ID, "late", "x"); !errors.Is(err, ErrClosed) {
		t.Fatalf("note on a closed case: %v", err)
	}
	if _, err := r.b.SetStatus(ctx, c.ID, StatusContained, "", "x"); !errors.Is(err, ErrClosed) {
		t.Fatal("closed case moved to contained")
	}
	if _, err := r.b.SetStatus(ctx, c.ID, StatusOpen, "new evidence", "lead"); err != nil {
		t.Fatal(err)
	}

	led := r.l.all()
	for _, k := range []string{"blue.case.opened", "blue.case.alert.linked", "blue.case.note", "blue.case.artifact.collected", "blue.case.status"} {
		if !strings.Contains(led, k) {
			t.Fatalf("%s not journaled:\n%s", k, led)
		}
	}
	for _, secret := range []string{"VPN", "secret", "203.0.113.9", "Password guessing", "known"} {
		if strings.Contains(led, secret) {
			t.Fatalf("%q reached the ledger:\n%s", secret, led)
		}
	}
	if !strings.Contains(led, art.Digest) {
		t.Fatal("artifact digest not anchored in the ledger")
	}

	before, _ := r.b.Get(c.ID)
	_ = r.b.Close()
	r.open()
	after, ok := r.b.Get(c.ID)
	if !ok || len(after.History) != 7 || after.Status != StatusOpen || len(after.Notes) != 1 || len(after.Artifacts) != 1 ||
		after.Artifacts[0] != before.Artifacts[0] || after.Notes[0].Text != before.Notes[0].Text {
		t.Fatalf("not rebuilt: %+v", after)
	}
	if l := r.b.List("acme", ""); len(l) != 1 || l[0].Artifacts != 1 || l[0].Alerts != 1 {
		t.Fatalf("%+v", l)
	}
	if l := r.b.List("other", ""); len(l) != 0 {
		t.Fatal("other organization listed")
	}
}

// Nothing is recorded without its ledger entry.
func TestJournalFirst(t *testing.T) {
	r := newRig(t)
	c, _ := r.b.OpenCase(ctx, "acme", "t", "low", "a")
	r.l.fail = true
	if _, err := r.b.AddNote(ctx, c.ID, "x", "a"); err == nil {
		t.Fatal("note without the ledger")
	}
	if _, err := r.b.Collect(ctx, c.ID, r.events("acme", 1), "query", "l", "a"); err == nil {
		t.Fatal("artifact without the ledger")
	}
	if _, err := r.b.OpenCase(ctx, "acme", "t2", "low", "a"); err == nil {
		t.Fatal("case without the ledger")
	}
	r.l.fail = false
	_ = r.b.Close()
	r.open()
	if got, _ := r.b.Get(c.ID); len(got.History) != 1 || len(got.Artifacts) != 0 {
		t.Fatalf("recorded without the ledger: %+v", got)
	}
	if len(r.b.List("", "")) != 1 {
		t.Fatal("case opened without the ledger")
	}
}

// A modified artifact is detected by verification, by reading and by the
// export; a modified or truncated book refuses to open.
func TestIntegrity(t *testing.T) {
	r := newRig(t)
	c, _ := r.b.OpenCase(ctx, "acme", "t", "low", "a")
	art, _ := r.b.Collect(ctx, c.ID, r.events("acme", 3), "alert", "evidence", "a")
	if v, err := r.b.Verify(ctx, c.ID, "auditor"); err != nil || v.OK != 1 || len(v.Failed) != 0 {
		t.Fatalf("%+v %v", v, err)
	}
	p := filepath.Join(r.dir, "artifacts", art.Digest+".json")
	raw, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(raw), "alice", "mallory", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.b.Verify(ctx, c.ID, "auditor"); v.OK != 0 || len(v.Failed) != 1 {
		t.Fatalf("modified artifact verified: %+v", v)
	}
	if _, err := r.b.Content(c.ID, art.ID); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("modified artifact read: %v", err)
	}
	if _, err := r.b.Export(ctx, c.ID, "a"); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("modified artifact exported: %v", err)
	}
	if _, err := r.b.Timeline(c.ID, Sources{}); !errors.Is(err, ErrIntegrity) {
		t.Fatalf("modified artifact in a timeline: %v", err)
	}
	// Collecting the same content again refuses to overwrite the file.
	if _, err := r.b.Collect(ctx, c.ID, nil, "query", "l", "a"); err == nil {
		t.Fatal("empty artifact")
	}
	if err := r.b.writeOnce(art.Digest, raw); err == nil {
		t.Fatal("an altered file was accepted for its digest")
	}
	if !strings.Contains(r.l.all(), "failed:1") {
		t.Fatal("failed verification not journaled")
	}

	_ = r.b.Close()
	bp := filepath.Join(r.dir, "book.jsonl")
	book, _ := os.ReadFile(bp)
	if err := os.WriteFile(bp, []byte(strings.Replace(string(book), `"title":"t"`, `"title":"u"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(Config{Dir: r.dir, Journal: r.l.fn, Clock: r.clk}); err == nil {
		t.Fatal("modified book opened")
	}
}

// The timeline merges artifacts (each event once), alerts, responses and
// the history, in order; the export is verifiable on its own and its
// digest is journaled.
func TestTimelineAndExport(t *testing.T) {
	r := newRig(t)
	c, _ := r.b.OpenCase(ctx, "acme", "t", "medium", "a")
	_, _ = r.b.LinkAlert(ctx, c.ID, alertID, "acme", "a")
	evs := r.events("acme", 4)
	if _, err := r.b.Collect(ctx, c.ID, evs, "alert", "evidence", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.Collect(ctx, c.ID, append(evs[2:], r.events("acme", 2)...), "query", "more", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.b.Collect(ctx, c.ID, r.events("other", 1), "query", "x", "a"); err == nil {
		t.Fatal("event of another organization collected")
	}
	tl, err := r.b.Timeline(c.ID, Sources{
		Alert: func(id string) (detect.Alert, bool) {
			return detect.Alert{ID: id, Rule: "auth.failures.source", Severity: detect.SevHigh, LastSeen: r.clk.Now().Add(2 * time.Second)}, true
		},
		Responses: func(string) []respond.Response {
			return []respond.Response{{ID: "resp-x", Action: respond.ActionAddressBlock, Status: respond.StatusExecuted, Updated: r.clk.Now().Add(time.Hour)}}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]int{}
	for i, it := range tl.Items {
		kinds[it.Kind]++
		if i > 0 && it.At.Before(tl.Items[i-1].At) {
			t.Fatal("timeline not in order")
		}
	}
	if kinds["event"] != 6 || kinds["alert"] != 1 || kinds["response"] != 1 || kinds["case"] != 4 {
		t.Fatalf("%v", kinds)
	}

	bundle, err := r.b.Export(ctx, c.ID, "exporter")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(bundle)
	if err := VerifyBundle(raw); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.l.all(), bundle.Digest) {
		t.Fatal("export digest not journaled")
	}
	tampered := strings.Replace(string(raw), "alice", "mallory", 1)
	if err := VerifyBundle([]byte(tampered)); err == nil {
		t.Fatal("tampered bundle verified")
	}
	var bd Bundle
	_ = json.Unmarshal(raw, &bd)
	bd.Case.Title = "other"
	again, _ := json.Marshal(bd)
	if err := VerifyBundle(again); err == nil {
		t.Fatal("bundle with a changed case verified")
	}
	if got, _ := r.b.Get(c.ID); got.History[len(got.History)-1].Kind != KindExported {
		t.Fatal("export not in the history")
	}
}

func TestValidation(t *testing.T) {
	r := newRig(t)
	for name, f := range map[string]func() error{
		"no org":       func() error { _, err := r.b.OpenCase(ctx, "", "t", "low", "a"); return err },
		"bad severity": func() error { _, err := r.b.OpenCase(ctx, "acme", "t", "urgent", "a"); return err },
		"bidi title":   func() error { _, err := r.b.OpenCase(ctx, "acme", "a\u202eb", "low", "a"); return err },
		"anonymous":    func() error { _, err := r.b.OpenCase(ctx, "acme", "t", "low", ""); return err },
	} {
		if err := f(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	c, _ := r.b.OpenCase(ctx, "acme", "t", "low", "a")
	for name, f := range map[string]func() error{
		"bad alert":      func() error { _, err := r.b.LinkAlert(ctx, c.ID, "x", "acme", "a"); return err },
		"control note":   func() error { _, err := r.b.AddNote(ctx, c.ID, "a\x1bb", "a"); return err },
		"long note":      func() error { _, err := r.b.AddNote(ctx, c.ID, strings.Repeat("x", maxText+1), "a"); return err },
		"bad status":     func() error { _, err := r.b.SetStatus(ctx, c.ID, "gone", "", "a"); return err },
		"bad source":     func() error { _, err := r.b.Collect(ctx, c.ID, r.events("acme", 1), "disk", "l", "a"); return err },
		"unknown case":   func() error { _, err := r.b.AddNote(ctx, "case-0000000000000000", "x", "a"); return err },
		"anonymous note": func() error { _, err := r.b.AddNote(ctx, c.ID, "x", ""); return err },
	} {
		if err := f(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Linking twice is idempotent.
	_, _ = r.b.LinkAlert(ctx, c.ID, alertID, "acme", "a")
	if got, _ := r.b.LinkAlert(ctx, c.ID, alertID, "acme", "a"); len(got.Alerts) != 1 || len(got.History) != 2 {
		t.Fatalf("%+v", got)
	}
}
