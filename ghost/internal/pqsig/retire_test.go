// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pqsig

import (
	"crypto/ed25519"
	"errors"
	"testing"
	"time"
)

func TestRetirement(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(nil)
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	before := time.Date(2030, 6, 1, 0, 0, 0, 0, time.UTC)
	after := time.Date(2031, 2, 1, 0, 0, 0, 0, time.UTC)
	if err := DefaultRetirement.Check(pub, before); err != nil {
		t.Fatal(err)
	}
	if err := DefaultRetirement.Check(pub, after); !errors.Is(err, ErrRetired) {
		t.Fatalf("ed25519 after 2030: %v", err)
	}
	if err := DefaultRetirement.Check(k.Public().Bytes(), after); err != nil {
		t.Fatalf("hybrid refused: %v", err)
	}
	if err := DefaultRetirement.Check([]byte{1, 2}, before); err == nil {
		t.Fatal("unknown key accepted")
	}
}

func TestTightenOnlyEarlier(t *testing.T) {
	orig := Retired()
	defer func() { retireMu.Lock(); retired = orig; retireMu.Unlock() }()
	Tighten(Retirement{AlgEd25519: time.Date(2040, 1, 1, 0, 0, 0, 0, time.UTC)})
	if !Retired()[AlgEd25519].Equal(orig[AlgEd25519]) {
		t.Fatal("a pack moved a retirement later")
	}
	early := time.Date(2029, 1, 1, 0, 0, 0, 0, time.UTC)
	Tighten(Retirement{AlgEd25519: early})
	if !Retired()[AlgEd25519].Equal(early) {
		t.Fatal("earlier date not applied")
	}
}
