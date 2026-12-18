// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package approval

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// This file provides a real SignatureVerifier for approvals (§7), built only
// on the standard library (crypto/ed25519). It replaces AcceptUnsigned for any
// serious use: an approval of a high level must carry a signature from a key
// registered to the approver. A hardware key (FIDO2 / passkey, decision D19)
// plugs in later behind the same KeyRegistry; nothing here is specific to a
// software key.

// ErrUnknownKey is returned by a KeyRegistry when no usable (registered, not
// revoked) key matches the approver and key identifier.
var ErrUnknownKey = errors.New("approval: no such approver key")

// KeyRegistry returns the public key an approver signs with. Development uses
// MemKeyRegistry; production reads the client's registered keys. A revoked or
// unknown key yields ErrUnknownKey.
type KeyRegistry interface {
	// ApproverKey returns the Ed25519 public key registered to approver under
	// keyID. approver is already normalized (policy.NormalizeSubject).
	ApproverKey(ctx context.Context, approver, keyID string) (ed25519.PublicKey, error)
}

// approvalSigningDomain separates these signatures from every other signature
// in GHOST (mandate signatures, execution tokens, ledger checkpoints). A key
// that somehow signed one of those can never be replayed as an approval.
const approvalSigningDomain = "ghost/approval-authorization/v1"

// ApprovalSigningMessage is the exact byte string an approver signs to approve
// a request. It binds the signature to the approver, the key identifier and
// the request digest, so a signature cannot be moved to another approver,
// another key or another request. Fields are length-prefixed, so no field
// value can be confused with another. The signer (an approver's device or key)
// and the verifier must build the message the same way; tests use this helper.
func ApprovalSigningMessage(approver, keyID string, requestDigest [32]byte) []byte {
	var b bytes.Buffer
	writeField(&b, []byte(approvalSigningDomain))
	writeField(&b, []byte(approver))
	writeField(&b, []byte(keyID))
	writeField(&b, requestDigest[:])
	return b.Bytes()
}

func writeField(b *bytes.Buffer, v []byte) {
	// A length is a non-negative int; an 8-byte big-endian prefix holds it
	// without the narrowing conversion a 32-bit prefix would need.
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(v)))
	b.Write(n[:])
	b.Write(v)
}

// KeyedVerifier is a SignatureVerifier that checks an Ed25519 signature against
// a key registered to the approver. An approval at MinSignedLevel or above must
// be signed; below it, an unsigned approval is accepted but any signature that
// is present is still verified (a bad signature is never ignored).
type KeyedVerifier struct {
	registry KeyRegistry
	minLevel model.Level
}

// NewKeyedVerifier builds a verifier. minSigned is the lowest level that must
// carry a valid signature; a zero or out-of-range value defaults to L4, which
// matches §7 (L4 and L5 need a strong approval). registry must not be nil.
func NewKeyedVerifier(registry KeyRegistry, minSigned model.Level) (*KeyedVerifier, error) {
	if registry == nil {
		return nil, errors.New("approval: nil key registry")
	}
	if !minSigned.Valid() {
		minSigned = model.L4
	}
	return &KeyedVerifier{registry: registry, minLevel: minSigned}, nil
}

// VerifyApproval implements SignatureVerifier.
func (v *KeyedVerifier) VerifyApproval(ctx context.Context, a model.Approval, req model.ActionRequest) error {
	sig := a.Signature
	if sig.Signer == "" {
		// Unsigned. The service's checkSignature has already refused a
		// signature without a signer that carries key material, so here the
		// signature is genuinely empty.
		if req.Level >= v.minLevel {
			return fmt.Errorf("a %s approval must be signed", req.Level)
		}
		return nil
	}

	signer, ok := policy.NormalizeSubject(sig.Signer)
	if !ok || signer != a.Approver {
		return errors.New("signature signer is not the approver")
	}
	pub, err := v.registry.ApproverKey(ctx, a.Approver, sig.KeyID)
	if err != nil {
		return err
	}
	if !pqsig.ValidPublicKey(pub) {
		return errors.New("registered approver key has a wrong length")
	}
	msg := ApprovalSigningMessage(a.Approver, sig.KeyID, a.RequestDigest)
	if !pqsig.VerifyAny(pub, "ghost.approval.v1", msg, sig.Signature) {
		return errors.New("approval signature does not verify")
	}
	return nil
}

// MemKeyRegistry is an in-memory KeyRegistry for development and tests. A real
// deployment reads the client's registered approver keys instead. It is safe
// for concurrent use through the service, which holds its own lock, but callers
// that mutate it concurrently must synchronize; here Add/Revoke are expected at
// setup time.
type MemKeyRegistry struct {
	keys map[string]ed25519.PublicKey // approver + "\x00" + keyID -> key
}

// NewMemKeyRegistry returns an empty registry.
func NewMemKeyRegistry() *MemKeyRegistry {
	return &MemKeyRegistry{keys: map[string]ed25519.PublicKey{}}
}

func memKey(approver, keyID string) (string, bool) {
	who, ok := policy.NormalizeSubject(approver)
	if !ok {
		return "", false
	}
	return who + "\x00" + keyID, true
}

// Add registers pub for approver under keyID. It rejects a key of the wrong
// length or an unusable approver identity.
func (r *MemKeyRegistry) Add(approver, keyID string, pub ed25519.PublicKey) error {
	if !pqsig.ValidPublicKey(pub) {
		return errors.New("approval: public key has a wrong length")
	}
	k, ok := memKey(approver, keyID)
	if !ok {
		return ErrInvalidIdentity
	}
	r.keys[k] = append(ed25519.PublicKey(nil), pub...)
	return nil
}

// Revoke removes the key registered for approver under keyID. A later
// ApproverKey then returns ErrUnknownKey.
func (r *MemKeyRegistry) Revoke(approver, keyID string) {
	if k, ok := memKey(approver, keyID); ok {
		delete(r.keys, k)
	}
}

// ApproverKey implements KeyRegistry.
func (r *MemKeyRegistry) ApproverKey(_ context.Context, approver, keyID string) (ed25519.PublicKey, error) {
	k, ok := memKey(approver, keyID)
	if !ok {
		return nil, ErrUnknownKey
	}
	pub, ok := r.keys[k]
	if !ok {
		return nil, ErrUnknownKey
	}
	return pub, nil
}
