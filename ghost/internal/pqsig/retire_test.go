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
