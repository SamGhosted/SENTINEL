// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/emergency"
)

// §5.2 of the November 2026 report: with the ledger down, an emergency stop
// is kept in the local, signed emergency journal; responses stay stopped
// across a restart; they resume only once the journal is reconciled into
// the ledger, and the resume is journaled first.
func TestHaltKeptInEmergencyJournalAndResumeAfterReconciliation(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := audit.NewEd25519Signer(priv)
	pubs := []ed25519.PublicKey{signer.Public()}
	dir := t.TempDir()
	ej, err := emergency.Open(dir, signer, pubs)
	if err != nil {
		t.Fatal(err)
	}
	x := newRig(t)
	x.g.SetEmergency(ej)
	x.l.failOn[JournalHalted] = true
	err = x.g.Halt(ctx, "soc-lead", "ledger down, ransomware suspected")
	if !errors.Is(err, ErrHaltNotJournaled) || !x.g.Halted() {
		t.Fatalf("%v", err)
	}
	if st := x.g.State(); st.Unjournaled != 0 || st.KeptLocally != 1 {
		t.Fatalf("%+v", st)
	}

	// Restart: a new guard, restored from the emergency journal.
	ej, _ = emergency.Open(dir, signer, pubs)
	pending := ej.Pending()
	if len(pending) != 1 || pending[0].Kind != JournalHalted || pending[0].Data["by"] != "soc-lead" {
		t.Fatalf("%+v", pending)
	}
	g := NewGuard(x.l.fn, clock)
	g.SetEmergency(ej)
	g.Restore(pending[0].Data["by"], pending[0].Data["reason"], pending[0].Time)
	if !g.Halted() {
		t.Fatal("stop lost with the restart")
	}
	x.l.failOn[JournalHalted] = false
	if err := g.Resume(ctx, "admin"); !errors.Is(err, ErrResumeRefused) || !g.Halted() {
		t.Fatalf("resumed before reconciliation: %v", err)
	}
	ledgerAppend := func(c context.Context, e audit.Event) error { return x.l.fn(c, e.Kind, e.MandateID, e.Actor, e.Data) }
	if done, err := ej.Reconcile(ctx, ledgerAppend, time.Now()); err != nil || len(done) != 1 {
		t.Fatalf("%d %v", len(done), err)
	}
	if err := g.Resume(ctx, "admin"); err != nil || g.Halted() {
		t.Fatalf("%v", err)
	}
	kinds := x.l.kinds()
	if len(kinds) != 2 || kinds[0] != emergency.KindReconciled || kinds[1] != JournalResumed {
		t.Fatalf("ledger %v", kinds)
	}
}
