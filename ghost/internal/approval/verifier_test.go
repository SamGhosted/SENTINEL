// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// signedApproval builds an approval of req by approver, signed with priv under
// keyID (the message is the canonical one the verifier expects).
func signedApproval(approver, keyID string, priv ed25519.PrivateKey, req model.ActionRequest) model.Approval {
	d := req.Digest()
	msg := ApprovalSigningMessage(approver, keyID, d)
	return model.Approval{
		RequestDigest: d,
		Approver:      approver,
		ApprovedAt:    time.Unix(1000, 0).UTC(),
		ExpiresAt:     time.Unix(100000, 0).UTC(),
		Signature: model.Signature{
			Signer: approver, KeyID: keyID, SignedAt: time.Unix(1000, 0).UTC(),
			Signature: ed25519.Sign(priv, msg),
		},
	}
}

func reqAt(level model.Level) model.ActionRequest {
	return model.ActionRequest{
		ID: "r1", MandateID: "m1", Engine: "e", Technique: "t",
		RequestedBy: "carol", Targets: []string{"example.com"}, Level: level,
	}
}

func newVerifier(t *testing.T, reg KeyRegistry) *KeyedVerifier {
	t.Helper()
	v, err := NewKeyedVerifier(reg, model.L4)
	if err != nil {
		t.Fatalf("NewKeyedVerifier: %v", err)
	}
	return v
}

func TestKeyedVerifierAcceptsValidSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	reg := NewMemKeyRegistry()
	if err := reg.Add("alice", "k1", pub); err != nil {
		t.Fatalf("Add: %v", err)
	}
	v := newVerifier(t, reg)
	for _, lvl := range []model.Level{model.L1, model.L3, model.L4, model.L5} {
		req := reqAt(lvl)
		a := signedApproval("alice", "k1", priv, req)
		if err := v.VerifyApproval(context.Background(), a, req); err != nil {
			t.Fatalf("level %s: valid signature rejected: %v", lvl, err)
		}
	}
}

func TestKeyedVerifierUnsignedByLevel(t *testing.T) {
	v := newVerifier(t, NewMemKeyRegistry())
	for _, tc := range []struct {
		lvl    model.Level
		accept bool
	}{{model.L1, true}, {model.L2, true}, {model.L3, true}, {model.L4, false}, {model.L5, false}} {
		req := reqAt(tc.lvl)
		a := model.Approval{RequestDigest: req.Digest(), Approver: "alice"} // no signature
		err := v.VerifyApproval(context.Background(), a, req)
		if tc.accept && err != nil {
			t.Fatalf("level %s: unsigned should be accepted, got %v", tc.lvl, err)
		}
		if !tc.accept && err == nil {
			t.Fatalf("level %s: unsigned should be refused", tc.lvl)
		}
	}
}

func TestKeyedVerifierRejectsUnknownAndRevoked(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	reg := NewMemKeyRegistry()
	_ = reg.Add("alice", "k1", pub)
	v := newVerifier(t, reg)
	req := reqAt(model.L4)
	a := signedApproval("alice", "k1", priv, req)

	// Unknown key id.
	bad := a
	bad.Signature.KeyID = "other"
	if err := v.VerifyApproval(context.Background(), bad, req); err == nil {
		t.Fatal("unknown key id accepted")
	}
	// Revoked.
	reg.Revoke("alice", "k1")
	if err := v.VerifyApproval(context.Background(), a, req); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("revoked key: want ErrUnknownKey, got %v", err)
	}
}

func TestKeyedVerifierRejectsWrongKey(t *testing.T) {
	pub1, _, _ := ed25519.GenerateKey(nil)
	_, priv2, _ := ed25519.GenerateKey(nil) // alice signs with the wrong private key
	reg := NewMemKeyRegistry()
	_ = reg.Add("alice", "k1", pub1)
	v := newVerifier(t, reg)
	req := reqAt(model.L4)
	a := signedApproval("alice", "k1", priv2, req)
	if err := v.VerifyApproval(context.Background(), a, req); err == nil {
		t.Fatal("signature by the wrong key accepted")
	}
}

func TestKeyedVerifierBindsToRequestAndApprover(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	reg := NewMemKeyRegistry()
	_ = reg.Add("alice", "k1", pub)
	v := newVerifier(t, reg)

	req := reqAt(model.L4)
	a := signedApproval("alice", "k1", priv, req)

	// Same signature, a different request (different digest) must fail.
	other := reqAt(model.L4)
	other.ID = "r2"
	moved := a
	moved.RequestDigest = other.Digest()
	if err := v.VerifyApproval(context.Background(), moved, other); err == nil {
		t.Fatal("signature replayed onto another request accepted")
	}

	// Signer that is not the approver must fail before any key lookup.
	wrong := a
	wrong.Approver = "bob"
	if err := v.VerifyApproval(context.Background(), wrong, req); err == nil {
		t.Fatal("signer different from approver accepted")
	}
}

// badRegistry hands back a key of the wrong length, which the verifier must
// refuse rather than pass to ed25519.Verify (which would panic).
type badRegistry struct{}

func (badRegistry) ApproverKey(context.Context, string, string) (ed25519.PublicKey, error) {
	return ed25519.PublicKey{1, 2, 3}, nil
}

func TestKeyedVerifierRejectsMalformedRegisteredKey(t *testing.T) {
	v := newVerifier(t, badRegistry{})
	_, priv, _ := ed25519.GenerateKey(nil)
	req := reqAt(model.L4)
	a := signedApproval("alice", "k1", priv, req)
	if err := v.VerifyApproval(context.Background(), a, req); err == nil {
		t.Fatal("malformed registered key accepted")
	}
}

func TestNewKeyedVerifierValidation(t *testing.T) {
	if _, err := NewKeyedVerifier(nil, model.L4); err == nil {
		t.Fatal("nil registry accepted")
	}
	// An invalid level defaults to L4: an unsigned L3 is then accepted, L4 not.
	v, err := NewKeyedVerifier(NewMemKeyRegistry(), model.Level(99))
	if err != nil {
		t.Fatalf("NewKeyedVerifier: %v", err)
	}
	if err := v.VerifyApproval(context.Background(), model.Approval{Approver: "a"}, reqAt(model.L3)); err != nil {
		t.Fatalf("default min level: unsigned L3 should pass, got %v", err)
	}
	if err := v.VerifyApproval(context.Background(), model.Approval{Approver: "a"}, reqAt(model.L4)); err == nil {
		t.Fatal("default min level: unsigned L4 should fail")
	}
}

func TestApprovalSigningMessageIsUnambiguous(t *testing.T) {
	var d1, d2 [32]byte
	d2[0] = 1
	// Different field values must not collide (length-prefixing). "ab"/"c"
	// vs "a"/"bc" would collide under naive concatenation.
	if bytes.Equal(
		ApprovalSigningMessage("ab", "c", d1),
		ApprovalSigningMessage("a", "bc", d1),
	) {
		t.Fatal("approver/keyID boundary is ambiguous")
	}
	if bytes.Equal(
		ApprovalSigningMessage("alice", "k1", d1),
		ApprovalSigningMessage("alice", "k1", d2),
	) {
		t.Fatal("request digest not bound into the message")
	}
}

func TestMemKeyRegistryAddRejectsBadKey(t *testing.T) {
	reg := NewMemKeyRegistry()
	if err := reg.Add("alice", "k1", ed25519.PublicKey{1, 2, 3}); err == nil {
		t.Fatal("short key accepted")
	}
	if err := reg.Add("", "k1", make(ed25519.PublicKey, ed25519.PublicKeySize)); err == nil {
		t.Fatal("empty approver accepted")
	}
}
