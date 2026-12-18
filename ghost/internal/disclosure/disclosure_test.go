// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package disclosure

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var t0 = time.Date(2026, 11, 1, 9, 0, 0, 0, time.UTC)

type ledger struct {
	mu     sync.Mutex
	events []audit.Event
	fail   bool
}

func (l *ledger) Append(_ context.Context, e audit.Event) (audit.Entry, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail {
		return audit.Entry{}, errors.New("down")
	}
	l.events = append(l.events, e)
	return audit.Entry{Seq: uint64(len(l.events)), Event: e}, nil
}
func (l *ledger) Checkpoint(context.Context) (audit.Checkpoint, error) {
	return audit.Checkpoint{}, nil
}

func setup(t *testing.T) (*Tracker, *ledger, *policy.FixedClock) {
	t.Helper()
	store := policy.NewMemStore()
	store.AddApprover("m1", "carol", policy.ClientApprover)
	store.AddApprover("m1", "bob", policy.ProviderApprover)
	l := &ledger{}
	clk := &policy.FixedClock{T: t0}
	tr, err := New(Config{Ledger: l, Approvers: store, Clock: clk})
	if err != nil {
		t.Fatal(err)
	}
	return tr, l, clk
}

func TestFullCoordinatedDisclosure(t *testing.T) {
	ctx := context.Background()
	tr, l, clk := setup(t)
	steps := []func() (model.Disclosure, error){
		func() (model.Disclosure, error) { return tr.Open(ctx, "m1", "d1", "f-12", "vendor-psirt", "alice") },
		func() (model.Disclosure, error) { return tr.ClientAnswer(ctx, "d1", "carol", true) },
		func() (model.Disclosure, error) { return tr.Report(ctx, "d1", "alice") },
		func() (model.Disclosure, error) { return tr.Acknowledge(ctx, "d1", "alice") },
		func() (model.Disclosure, error) { return tr.FixPublished(ctx, "d1", "alice") },
	}
	for i, s := range steps {
		if _, err := s(); err != nil {
			t.Fatalf("step %d: %v", i, err)
		}
	}
	d, _ := tr.Get("d1")
	if d.Stage != model.DisclosureFixPublished || !d.ReportedAt.Equal(t0) || !d.Deadline.Equal(t0.Add(90*24*time.Hour)) {
		t.Fatalf("final state: %+v", d)
	}
	var kinds []string
	for _, e := range l.events {
		kinds = append(kinds, e.Kind)
	}
	want := "disclosure.client_informed disclosure.client_consent disclosure.reported_to_vendor disclosure.vendor_acknowledged disclosure.fix_published"
	if strings.Join(kinds, " ") != want {
		t.Fatalf("ledger events: %v", kinds)
	}
	clk.T = t0.Add(200 * 24 * time.Hour)
	if len(tr.Overdue()) != 0 {
		t.Fatal("a closed case is not overdue")
	}
}

func TestClientIsInformedAndAgreesBeforeAnyReport(t *testing.T) {
	ctx := context.Background()
	tr, l, _ := setup(t)
	if _, err := tr.Report(ctx, "d1", "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("report of an unknown case: %v", err)
	}
	tr.Open(ctx, "m1", "d1", "f-12", "vendor", "alice")
	if _, err := tr.Report(ctx, "d1", "alice"); !errors.Is(err, ErrOrder) {
		t.Fatalf("report before the client agreed: %v", err)
	}
	if _, err := tr.ClientAnswer(ctx, "d1", "bob", true); !errors.Is(err, ErrNotClient) {
		t.Fatalf("a provider approver answered for the client: %v", err)
	}
	if _, err := tr.ClientAnswer(ctx, "d1", "mallory", true); !errors.Is(err, ErrNotClient) {
		t.Fatalf("a stranger answered for the client: %v", err)
	}
	if len(l.events) != 1 {
		t.Fatalf("refused steps were journaled: %d events", len(l.events))
	}
}

func TestClientRefusalIsFinal(t *testing.T) {
	ctx := context.Background()
	tr, _, _ := setup(t)
	tr.Open(ctx, "m1", "d1", "f-12", "vendor", "alice")
	if _, err := tr.ClientAnswer(ctx, "d1", "carol", false); err != nil {
		t.Fatal(err)
	}
	for name, step := range map[string]func() error{
		"report":  func() error { _, err := tr.Report(ctx, "d1", "alice"); return err },
		"consent": func() error { _, err := tr.ClientAnswer(ctx, "d1", "carol", true); return err },
	} {
		if err := step(); !errors.Is(err, ErrOrder) {
			t.Errorf("%s after a refusal: %v", name, err)
		}
	}
}

func TestStepsFollowTheOrderAndRunOnce(t *testing.T) {
	ctx := context.Background()
	tr, _, _ := setup(t)
	tr.Open(ctx, "m1", "d1", "f-12", "vendor", "alice")
	if _, err := tr.Open(ctx, "m1", "d1", "f-12", "vendor", "alice"); !errors.Is(err, ErrExists) {
		t.Fatalf("opened twice: %v", err)
	}
	tr.ClientAnswer(ctx, "d1", "carol", true)
	if _, err := tr.ClientAnswer(ctx, "d1", "carol", true); !errors.Is(err, ErrOrder) {
		t.Fatalf("consent twice: %v", err)
	}
	if _, err := tr.Acknowledge(ctx, "d1", "alice"); !errors.Is(err, ErrOrder) {
		t.Fatalf("acknowledgement before the report: %v", err)
	}
	tr.Report(ctx, "d1", "alice")
	if _, err := tr.Report(ctx, "d1", "alice"); !errors.Is(err, ErrOrder) {
		t.Fatalf("report twice (it would restart the delay): %v", err)
	}
}

func TestDeadlineAndOverdue(t *testing.T) {
	ctx := context.Background()
	tr, _, clk := setup(t)
	tr.Open(ctx, "m1", "d1", "f-12", "vendor", "alice")
	tr.ClientAnswer(ctx, "d1", "carol", true)
	tr.Report(ctx, "d1", "alice")
	clk.T = t0.Add(90*24*time.Hour - time.Second)
	if len(tr.Overdue()) != 0 {
		t.Fatal("overdue before the deadline")
	}
	clk.T = t0.Add(90 * 24 * time.Hour)
	if o := tr.Overdue(); len(o) != 1 || o[0].ID != "d1" {
		t.Fatalf("overdue: %+v", o)
	}
}

func TestJournalFailureLeavesStateUnchanged(t *testing.T) {
	ctx := context.Background()
	tr, l, _ := setup(t)
	l.fail = true
	if _, err := tr.Open(ctx, "m1", "d1", "f-12", "vendor", "alice"); !errors.Is(err, ErrNoJournal) {
		t.Fatalf("open with a broken ledger: %v", err)
	}
	if _, ok := tr.Get("d1"); ok {
		t.Fatal("opened without being journaled")
	}
	l.fail = false
	tr.Open(ctx, "m1", "d1", "f-12", "vendor", "alice")
	tr.ClientAnswer(ctx, "d1", "carol", true)
	l.fail = true
	if _, err := tr.Report(ctx, "d1", "alice"); !errors.Is(err, ErrNoJournal) {
		t.Fatalf("report with a broken ledger: %v", err)
	}
	if d, _ := tr.Get("d1"); d.Stage != model.DisclosureClientConsent || !d.Deadline.IsZero() {
		t.Fatalf("state moved without journal: %+v", d)
	}
}

func TestInvalidInput(t *testing.T) {
	ctx := context.Background()
	tr, _, _ := setup(t)
	bad := []string{"", "  ", "a\nb", "\xff", strings.Repeat("x", 300)}
	for _, b := range bad {
		if _, err := tr.Open(ctx, "m1", b, "f", "vendor", "alice"); !errors.Is(err, ErrInvalid) {
			t.Errorf("id %q: %v", b, err)
		}
		if _, err := tr.Open(ctx, "m1", "d", "f", b, "alice"); !errors.Is(err, ErrInvalid) {
			t.Errorf("vendor %q: %v", b, err)
		}
	}
}

func TestConfigRequiresDependencies(t *testing.T) {
	if _, err := New(Config{}); err == nil {
		t.Fatal("empty config accepted")
	}
}
