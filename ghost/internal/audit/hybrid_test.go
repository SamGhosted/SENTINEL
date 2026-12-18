// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"errors"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
)

// P9/A3: a ledger signed with Ed25519 migrates to hybrid checkpoints; the
// whole history verifies; going back to classical-only is refused.
func TestHybridCheckpointsMigration(t *testing.T) {
	dir, ed := build(t, 8, 4, true)
	hk, err := pqsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	hs := NewHybridSigner(hk)
	l, err := OpenFileLedger(dir, Options{Signer: hs, VerifyKeys: keys(ed), SegmentSize: 4})
	if err != nil {
		t.Fatal(err)
	}
	for i := 9; i <= 12; i++ {
		if _, err := l.Append(ctx, ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	cp, err := l.Checkpoint(ctx)
	if err != nil || !isHybrid(cp.KeyID) {
		t.Fatal(cp.KeyID, err)
	}
	_ = l.Close()
	rep, err := VerifyHybrid(dir, keys(ed), []*pqsig.PublicKey{hs.Public()}, nil)
	if err != nil || rep.Entries != 12 || rep.Checkpoints != 3 {
		t.Fatal(rep, err)
	}
	if _, err := Verify(dir, keys(ed)); !errors.Is(err, ErrInvalid) {
		t.Fatal("hybrid checkpoint accepted without its key", err)
	}
	// Downgrade: reopen with the classical signer and checkpoint again.
	l, err = OpenFileLedger(dir, Options{Signer: ed, HybridVerifyKeys: []*pqsig.PublicKey{hs.Public()}, SegmentSize: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append(ctx, ev(13)); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Checkpoint(ctx); err == nil {
		t.Fatal("classical checkpoint written after a hybrid one")
	}
	_ = l.Close()
	if _, err := VerifyHybrid(dir, keys(ed), []*pqsig.PublicKey{hs.Public()}, nil); err != nil {
		t.Fatal("unanchored entry should still verify", err)
	}
}
