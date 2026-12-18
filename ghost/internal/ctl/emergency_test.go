// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/emergency"
)

// §5.2 of the November 2026 report: an emergency stop of the responses
// kept in the emergency journal while the ledger was down (the instance
// then stopped) is reconciled into the ledger at the next start, and stays
// in force: a restart never lifts a stop.
func TestEmergencyJournalReconciledAndStopKeptAtStart(t *testing.T) {
	r := rigBlue(t, []string{"blue"}, oneSource)
	s := r.start() // creates the instance key
	r.stop(s)
	priv, _, err := app.LoadOrCreateKey(r.cfg().KeyPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := audit.NewEd25519Signer(priv)
	ej, err := emergency.Open(filepath.Join(r.data, app.EmergencySubdir), signer, []ed25519.PublicKey{signer.Public()})
	if err != nil {
		t.Fatal(err)
	}
	if err := ej.Record(context.Background(), audit.Event{Time: r.clock.Now(), Actor: "soc-lead", Kind: respond.JournalHalted,
		Data: map[string]string{"by": "soc-lead", "reason": "ledger disk failing"}}); err != nil {
		t.Fatal(err)
	}
	s = r.start()
	defer r.stop(s)
	if !s.guard.Halted() || s.guard.State().By != "soc-lead" {
		t.Fatalf("stop lost with the restart: %+v", s.guard.State())
	}
	if !r.ledgerHas(s, emergency.KindReconciled) || !r.ledgerHas(s, "ledger disk failing") || s.app.Emergency.PendingCount() != 0 {
		t.Fatal("emergency record not reconciled into the ledger at start")
	}
	if n, err := s.ReconcileEmergency(context.Background()); err != nil || n != 0 {
		t.Fatalf("reconciled twice: %d %v", n, err)
	}
}

// A tampered emergency journal refuses the start (scenario 9: alteration
// detected), and the file is left in place for the investigation.
func TestTamperedEmergencyJournalRefusesStart(t *testing.T) {
	r := rigBlue(t, []string{"blue"}, oneSource)
	s := r.start()
	r.stop(s)
	priv, _, _ := app.LoadOrCreateKey(r.cfg().KeyPath)
	signer, _ := audit.NewEd25519Signer(priv)
	dir := filepath.Join(r.data, app.EmergencySubdir)
	ej, _ := emergency.Open(dir, signer, []ed25519.PublicKey{signer.Public()})
	_ = ej.Record(context.Background(), audit.Event{Actor: "a", Kind: "kill_switch", Data: map[string]string{"id": "acme"}})
	_ = ej.Record(context.Background(), audit.Event{Actor: "a", Kind: "kill_switch", Data: map[string]string{"id": "acme"}})
	p := filepath.Join(dir, emergency.FileName)
	b, _ := os.ReadFile(p)
	b[len(b)/4] ^= 1
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := NewServer(context.Background(), r.cfg()); err == nil {
		_ = s.Close(context.Background())
		t.Fatal("started with an altered emergency journal")
	}
	if _, err := os.Stat(p); err != nil {
		t.Fatal("altered journal removed")
	}
}
