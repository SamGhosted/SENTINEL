// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ha

import (
	"errors"
	"testing"
	"time"
)

func TestB35Failover(t *testing.T) {
	d := t.TempDir()
	t0 := time.Date(2026, 12, 9, 0, 0, 0, 0, time.UTC)
	var took []Lease
	j := func(l Lease) error { took = append(took, l); return nil }
	a, err := Acquire(d, "a", t0, time.Minute, j)
	if err != nil || a.Term != 1 {
		t.Fatal(a, err)
	}
	if _, err := Acquire(d, "b", t0.Add(30*time.Second), time.Minute, j); !errors.Is(err, ErrHeld) {
		t.Fatal("standby took a valid lease")
	}
	if a, err = Acquire(d, "a", t0.Add(50*time.Second), time.Minute, j); err != nil || a.Term != 1 {
		t.Fatal("renewal", a, err)
	}
	// a stops renewing: b takes over after expiry with a higher term.
	b, err := Acquire(d, "b", t0.Add(3*time.Minute), time.Minute, j)
	if err != nil || b.Term != 2 {
		t.Fatal(b, err)
	}
	if err := Check(d, "a", 1, t0.Add(3*time.Minute)); !errors.Is(err, ErrFenced) {
		t.Fatal("old primary not fenced")
	}
	if err := Check(d, "b", 2, t0.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if len(took) != 2 {
		t.Fatal(took)
	}
	if _, err := Acquire(d, "c", t0.Add(time.Hour), time.Minute, func(Lease) error { return errors.New("down") }); err == nil {
		t.Fatal("takeover without journal")
	}
	if l, _ := Read(d); l.Holder != "b" {
		t.Fatal(l)
	}
}
