// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package audit

import (
	"errors"
	"path/filepath"
	"testing"
)

// B35: the replica follows the primary byte for byte; a promoted replica
// continues the same signed chain; a rewritten or truncated primary is
// refused and the replica kept.
func TestB35ReplicateAndFailover(t *testing.T) {
	src, s := build(t, 10, 5, true)
	dst := filepath.Join(t.TempDir(), "replica")
	r, err := Replicate(src, dst, keys(s))
	if err != nil || r.After != 10 {
		t.Fatal(r, err)
	}
	l, err := OpenFileLedger(src, Options{Signer: s, SegmentSize: 4})
	if err != nil {
		t.Fatal(err)
	}
	for i := 11; i <= 13; i++ {
		if _, err := l.Append(ctx, ev(i)); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	_ = l.Close()
	if r, err = Replicate(src, dst, keys(s)); err != nil || r.Before != 10 || r.After != 13 {
		t.Fatal(r, err)
	}
	// Failover: the standby opens its replica and goes on with the chain.
	p, err := OpenFileLedger(dst, Options{Signer: s, SegmentSize: 4})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Append(ctx, ev(14)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Checkpoint(ctx); err != nil {
		t.Fatal(err)
	}
	_ = p.Close()
	if rep, err := Verify(dst, keys(s)); err != nil || rep.Entries != 14 {
		t.Fatal(rep, err)
	}
	// The old primary (13 entries) is behind: refused as truncation.
	if _, err := Replicate(src, dst, keys(s)); !errors.Is(err, ErrInvalid) {
		t.Fatal("truncated history accepted", err)
	}
	// A different history signed with the same key is refused.
	other, _ := build(t, 20, 5, true)
	if _, err := Replicate(other, dst, keys(s)); err == nil {
		t.Fatal("foreign history accepted")
	}
	if rep, err := Verify(dst, keys(s)); err != nil || rep.Entries != 14 {
		t.Fatal("replica damaged", rep, err)
	}
}
