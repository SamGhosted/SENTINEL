// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package emergency

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

var t0 = time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)

func signer(t *testing.T) (*audit.Ed25519Signer, []ed25519.PublicKey) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader) // generated at run time, never in Git
	if err != nil {
		t.Fatal(err)
	}
	s, err := audit.NewEd25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, []ed25519.PublicKey{s.Public()}
}

func kill(i int) audit.Event {
	return audit.Event{Time: t0.Add(time.Duration(i) * time.Second), Actor: "carol", Kind: "kill_switch",
		MandateID: "m-1", Data: map[string]string{"scope": "mandate", "id": "m-1"}}
}

type fakeLedger struct {
	events []audit.Event
	fail   bool
}

func (l *fakeLedger) append(_ context.Context, e audit.Event) error {
	if l.fail {
		return errors.New("ledger down")
	}
	l.events = append(l.events, e)
	return nil
}

// Scenario 5 of the report (§10.1): with the ledger down, the stops are
// kept locally, survive a restart, and reach the ledger once it is back.
func TestStopsKeptThenReconciledAfterRestart(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	s, pubs := signer(t)
	j, err := Open(dir, s, pubs)
	if err != nil || j.Verify() != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		if err := j.Record(ctx, kill(i)); err != nil {
			t.Fatal(err)
		}
	}
	// Restart.
	j, err = Open(dir, s, pubs)
	if err != nil || j.Verify() != nil || len(j.Pending()) != 3 {
		t.Fatalf("%v %v %d", err, j.Verify(), len(j.Pending()))
	}
	l := &fakeLedger{fail: true}
	if done, err := j.Reconcile(ctx, l.append, t0.Add(time.Hour)); err == nil || len(done) != 0 || len(j.Pending()) != 3 {
		t.Fatal("reconciled into a ledger that refuses")
	}
	l.fail = false
	done, err := j.Reconcile(ctx, l.append, t0.Add(time.Hour))
	if err != nil || len(done) != 3 || len(l.events) != 3 || len(j.Pending()) != 0 {
		t.Fatalf("%v %d %d", err, len(done), len(l.events))
	}
	e := l.events[0]
	if e.Kind != KindReconciled || e.Data["emergency_kind"] != "kill_switch" || e.Data["scope"] != "mandate" ||
		e.Data["emergency_hash"] != done[0].Hash || e.Data["emergency_time"] != t0.Format(time.RFC3339Nano) || e.MandateID != "m-1" {
		t.Fatalf("%+v", e)
	}
	// After another restart, nothing is copied twice.
	j, _ = Open(dir, s, pubs)
	if len(j.Pending()) != 0 {
		t.Fatal("reconciled records pending again")
	}
	if done, _ := j.Reconcile(ctx, l.append, t0); len(done) != 0 || len(l.events) != 3 {
		t.Fatal("copied twice")
	}
}

func TestPartialReconciliationResumes(t *testing.T) {
	ctx := context.Background()
	s, pubs := signer(t)
	j, _ := Open(t.TempDir(), s, pubs)
	for i := range 3 {
		_ = j.Record(ctx, kill(i))
	}
	n := 0
	flaky := func(ctx context.Context, e audit.Event) error {
		n++
		if n == 2 {
			return errors.New("down again")
		}
		return nil
	}
	if done, err := j.Reconcile(ctx, flaky, t0); err == nil || len(done) != 1 || len(j.Pending()) != 2 {
		t.Fatalf("%d %v", len(done), err)
	}
	if done, err := j.Reconcile(ctx, flaky, t0); err != nil || len(done) != 2 {
		t.Fatalf("%d %v", len(done), err)
	}
}

// Scenario 9 (alteration): any change to the journal is detected, except
// the removal of its last records (like the ledger between checkpoints: the
// reconciled copies in the ledger are the anchor); a broken journal refuses
// to write or reconcile.
func TestTamperingDetected(t *testing.T) {
	ctx := context.Background()
	s, pubs := signer(t)
	other, otherPubs := signer(t)
	for name, tamper := range map[string]func(string) string{
		"changed field":  func(b string) string { return strings.Replace(b, `"id":"m-1"`, `"id":"m-2"`, 1) },
		"removed record": func(b string) string { l := strings.SplitAfter(b, "\n"); return l[0] + l[2] },
		"swapped":        func(b string) string { l := strings.SplitAfter(b, "\n"); return l[1] + l[0] },
		"garbage":        func(b string) string { return b + "{not json\n" },
	} {
		dir := t.TempDir()
		j, _ := Open(dir, s, pubs)
		for i := range 3 {
			_ = j.Record(ctx, kill(i))
		}
		p := filepath.Join(dir, FileName)
		b, _ := os.ReadFile(p)
		if err := os.WriteFile(p, []byte(tamper(string(b))), 0o600); err != nil {
			t.Fatal(err)
		}
		j, err := Open(dir, s, pubs)
		if err != nil || !errors.Is(j.Verify(), ErrInvalid) {
			t.Fatalf("%s: not detected (%v)", name, err)
		}
		if j.Record(ctx, kill(9)) == nil {
			t.Fatalf("%s: broken journal written", name)
		}
		if _, err := j.Reconcile(ctx, (&fakeLedger{}).append, t0); err == nil {
			t.Fatalf("%s: broken journal reconciled", name)
		}
	}
	// Signed with another key: refused.
	dir := t.TempDir()
	j, _ := Open(dir, other, otherPubs)
	_ = j.Record(ctx, kill(0))
	if j, _ := Open(dir, s, pubs); !errors.Is(j.Verify(), ErrInvalid) {
		t.Fatal("foreign key accepted")
	}
}

func TestRecordNeedsAKindAndJournalIsBounded(t *testing.T) {
	s, pubs := signer(t)
	j, _ := Open(t.TempDir(), s, pubs)
	if j.Record(context.Background(), audit.Event{Actor: "x"}) == nil {
		t.Fatal("record without kind")
	}
	big := kill(0)
	big.Data["reason"] = strings.Repeat("x", MaxLine)
	if j.Record(context.Background(), big) == nil {
		t.Fatal("oversized record accepted")
	}
	if _, err := Open(t.TempDir(), nil, pubs); err == nil {
		t.Fatal("journal without signer")
	}
}
