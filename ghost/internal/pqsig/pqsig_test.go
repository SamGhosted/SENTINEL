// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package pqsig

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
)

func mustKey(t *testing.T) *PrivateKey {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSignVerify(t *testing.T) {
	k := mustKey(t)
	msg := []byte("checkpoint 42")
	sig, err := k.Sign("ghost.audit.checkpoint", msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != SignatureSize {
		t.Fatalf("signature size %d, want %d", len(sig), SignatureSize)
	}
	if err := k.Public().Verify("ghost.audit.checkpoint", msg, sig); err != nil {
		t.Fatalf("valid signature rejected: %v", err)
	}
}

func TestRejects(t *testing.T) {
	k := mustKey(t)
	msg := []byte("payload")
	sig, _ := k.Sign("ctx.a", msg)
	other := mustKey(t)

	cases := map[string]func() error{
		"other context": func() error { return k.Public().Verify("ctx.b", msg, sig) },
		"other message": func() error { return k.Public().Verify("ctx.a", []byte("payloaD"), sig) },
		"other key":     func() error { return other.Public().Verify("ctx.a", msg, sig) },
		"truncated":     func() error { return k.Public().Verify("ctx.a", msg, sig[:len(sig)-1]) },
		"bad version": func() error {
			s := bytes.Clone(sig)
			s[0] = 0x02
			return k.Public().Verify("ctx.a", msg, s)
		},
	}
	for name, f := range cases {
		if err := f(); !errors.Is(err, ErrInvalidSignature) {
			t.Errorf("%s: got %v, want ErrInvalidSignature", name, err)
		}
	}
}

// Each half must be checked: a signature whose Ed25519 part is valid but
// whose ML-DSA part is not (or the reverse) must be refused.
func TestBothComponentsRequired(t *testing.T) {
	k := mustKey(t)
	msg := []byte("payload")
	sig, _ := k.Sign("ctx", msg)

	badML := bytes.Clone(sig)
	badML[len(badML)-10] ^= 0x01
	if err := k.Public().Verify("ctx", msg, badML); err == nil {
		t.Error("corrupted ML-DSA component accepted")
	}

	badED := bytes.Clone(sig)
	badED[5] ^= 0x01
	if err := k.Public().Verify("ctx", msg, badED); err == nil {
		t.Error("corrupted Ed25519 component accepted")
	}

	// A genuine Ed25519 signature from another hybrid signature cannot be
	// spliced in to pass with a forged ML-DSA part.
	other, _ := k.Sign("ctx", []byte("other"))
	splice := bytes.Clone(sig)
	copy(splice[1+ed25519.SignatureSize:], other[1+ed25519.SignatureSize:])
	if err := k.Public().Verify("ctx", msg, splice); err == nil {
		t.Error("spliced signature accepted")
	}
}

func TestSeedRoundTrip(t *testing.T) {
	k := mustKey(t)
	k2, err := NewPrivateKey(k.Seed())
	if err != nil {
		t.Fatal(err)
	}
	if !k.Public().Equal(k2.Public()) || k.Public().KeyID() != k2.Public().KeyID() {
		t.Fatal("seed did not restore the same key")
	}
	pub, err := NewPublicKey(k.Public().Bytes())
	if err != nil || !pub.Equal(k.Public()) {
		t.Fatalf("public key round trip: %v", err)
	}
	sig, _ := k2.Sign("ctx", []byte("m"))
	if err := pub.Verify("ctx", []byte("m"), sig); err != nil {
		t.Fatal(err)
	}
}

func TestInvalidInputs(t *testing.T) {
	if _, err := NewPrivateKey(make([]byte, SeedSize)); !errors.Is(err, ErrInvalidKey) {
		t.Error("seed with wrong version accepted")
	}
	if _, err := NewPublicKey(make([]byte, PublicKeySize-1)); !errors.Is(err, ErrInvalidKey) {
		t.Error("short public key accepted")
	}
	k := mustKey(t)
	if _, err := k.Sign("", []byte("m")); !errors.Is(err, ErrInvalidContext) {
		t.Error("empty context accepted")
	}
	if _, err := k.Sign(string(make([]byte, 300)), []byte("m")); !errors.Is(err, ErrInvalidContext) {
		t.Error("oversized context accepted")
	}
}
