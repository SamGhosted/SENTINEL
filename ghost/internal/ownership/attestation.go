// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ownership

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/SamGhosted/SENTINEL/ghost/internal/pqsig"
	"net/netip"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// attestationPrefix is a domain-separation tag: an attestation signature can
// never be mistaken for a mandate signature made with the same key.
const attestationPrefix = "ghost-ownership-attestation-v1\n"

var (
	ErrAttestationInvalid = errors.New("ownership: invalid attestation")
	ErrRegistryRequired   = errors.New("ownership: IP ranges also need a registry (RDAP/WHOIS) check")
)

// Attestation is a statement, signed by a designated officer of the
// organisation, that the organisation owns an asset (architecture §3.2). It
// names the verification token GHOST issued for the asset, so an attestation
// cannot be replayed once the token has been rotated, nor moved to another
// asset or organisation.
type Attestation struct {
	AssetID    string
	OrgID      string
	Kind       model.AssetKind
	Identifier string
	Token      string
	IssuedAt   time.Time
	ExpiresAt  time.Time
	Signature  model.Signature
}

// AttestationStore returns the current attestation for an asset, or an error
// if there is none.
type AttestationStore interface {
	Attestation(ctx context.Context, assetID string) (Attestation, error)
}

// IPRangeRegistry checks that a registry (RDAP/WHOIS) lists orgID as the
// holder of prefix. Architecture §3.2 requires it in addition to the signed
// attestation for IP ranges.
type IPRangeRegistry interface {
	RegisteredTo(ctx context.Context, prefix netip.Prefix, orgID string) error
}

// AttestationMessage returns the bytes an attestation's signature covers
// (every field except Signature). Like mandate.Canonical it refuses input it
// could not encode faithfully.
func AttestationMessage(a Attestation) ([]byte, error) {
	for _, s := range []string{a.AssetID, a.OrgID, string(a.Kind), a.Identifier, a.Token} {
		if !utf8.ValidString(s) {
			return nil, fmt.Errorf("%w: invalid UTF-8", ErrAttestationInvalid)
		}
	}
	for _, t := range []time.Time{a.IssuedAt, a.ExpiresAt} {
		if y := t.UTC().Year(); y < 1 || y > 9999 {
			return nil, fmt.Errorf("%w: year %d out of range", ErrAttestationInvalid, y)
		}
	}
	b, err := json.Marshal(struct {
		AssetID    string    `json:"asset_id"`
		OrgID      string    `json:"org_id"`
		Kind       string    `json:"kind"`
		Identifier string    `json:"identifier"`
		Token      string    `json:"token"`
		IssuedAt   time.Time `json:"issued_at"`
		ExpiresAt  time.Time `json:"expires_at"`
	}{a.AssetID, a.OrgID, string(a.Kind), a.Identifier, a.Token, a.IssuedAt.UTC(), a.ExpiresAt.UTC()})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAttestationInvalid, err)
	}
	return append([]byte(attestationPrefix), b...), nil
}

// SignAttestation signs a. The caller stores the result in a.Signature.
func SignAttestation(a Attestation, signer, keyID string, priv ed25519.PrivateKey, now time.Time) (model.Signature, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return model.Signature{}, errors.New("ownership: invalid Ed25519 private key")
	}
	if signer == "" || keyID == "" {
		return model.Signature{}, fmt.Errorf("%w: signer and key ID required", ErrAttestationInvalid)
	}
	msg, err := AttestationMessage(a)
	if err != nil {
		return model.Signature{}, err
	}
	return model.Signature{Signer: signer, KeyID: keyID, SignedAt: now.UTC(), Signature: ed25519.Sign(priv, msg)}, nil
}

// AttestationVerifier proves ownership of internal hosts and IP ranges by a
// signed attestation. Keys are the organisation's signatories' keys, the same
// ones that sign mandates.
//
// An internal host is proven by the attestation alone. An IP range also needs
// Registry to confirm the holder (§3.2: RDAP/WHOIS entry and attestation);
// without a Registry IP ranges are refused.
type AttestationVerifier struct {
	Attestations AttestationStore // required
	Keys         mandate.KeyStore // required
	Registry     IPRangeRegistry  // required for IP ranges
	Validity     time.Duration    // DefaultValidity if zero; never beyond the attestation's ExpiresAt
	Now          func() time.Time
}

func (v *AttestationVerifier) Verify(ctx context.Context, asset model.Asset, token string) (model.OwnershipProof, error) {
	const method = model.ProofAttested
	fail := func(err error) (model.OwnershipProof, error) { return failed(asset, method, token, err) }
	if err := checkToken(token); err != nil {
		return fail(err)
	}
	var prefix netip.Prefix
	switch asset.Kind {
	case model.AssetHost:
		if asset.Identifier == "" {
			return fail(ErrInvalidIdentity)
		}
	case model.AssetIPRange:
		p, err := netip.ParsePrefix(asset.Identifier)
		if err != nil || p.Masked() != p {
			return fail(ErrInvalidIdentity)
		}
		if v.Registry == nil {
			return fail(ErrRegistryRequired)
		}
		prefix = p
	default:
		return fail(ErrWrongAssetKind)
	}
	if v.Attestations == nil || v.Keys == nil || asset.OrgID == "" {
		return fail(errors.New("ownership: attestation verifier not configured"))
	}

	a, err := v.Attestations.Attestation(ctx, asset.ID)
	if err != nil {
		return fail(fmt.Errorf("ownership: loading attestation for %s: %w", asset.ID, err))
	}
	now := clock(v.Now)
	switch {
	case a.AssetID != asset.ID || a.OrgID != asset.OrgID || a.Kind != asset.Kind || a.Identifier != asset.Identifier:
		return fail(fmt.Errorf("%w: does not describe this asset", ErrAttestationInvalid))
	case subtle.ConstantTimeCompare([]byte(a.Token), []byte(token)) != 1:
		return fail(fmt.Errorf("%w: token mismatch", ErrAttestationInvalid))
	case a.IssuedAt.IsZero() || !a.IssuedAt.Before(a.ExpiresAt) || now.Before(a.IssuedAt) || !now.Before(a.ExpiresAt):
		return fail(fmt.Errorf("%w: outside its validity window", ErrAttestationInvalid))
	}
	if err := v.verifySignature(ctx, a); err != nil {
		return fail(err)
	}
	if asset.Kind == model.AssetIPRange {
		if err := v.Registry.RegisteredTo(ctx, prefix, asset.OrgID); err != nil {
			return fail(fmt.Errorf("ownership: registry check for %s: %w", prefix, err))
		}
	}
	p := succeeded(asset, method, token, now, v.Validity)
	if exp := a.ExpiresAt.UTC(); exp.Before(p.ExpiresAt) {
		p.ExpiresAt = exp
	}
	return p, nil
}

func (v *AttestationVerifier) verifySignature(ctx context.Context, a Attestation) error {
	sig := a.Signature
	key, err := v.Keys.SignerKey(ctx, a.OrgID, sig.KeyID)
	if err != nil {
		return fmt.Errorf("%w: key %q: %v", ErrAttestationInvalid, sig.KeyID, err)
	}
	switch {
	case key.OrgID != a.OrgID:
		return fmt.Errorf("%w: key %q belongs to another organisation", ErrAttestationInvalid, sig.KeyID)
	case key.KeyID != sig.KeyID || key.Signer != sig.Signer:
		return fmt.Errorf("%w: key %q is not registered for signer %q", ErrAttestationInvalid, sig.KeyID, sig.Signer)
	case key.Revoked:
		return fmt.Errorf("%w: key %q is revoked", ErrAttestationInvalid, sig.KeyID)
	case !pqsig.ValidPublicKey(key.PublicKey):
		return fmt.Errorf("%w: key %q is malformed", ErrAttestationInvalid, sig.KeyID)
	}
	msg, err := AttestationMessage(a)
	if err != nil {
		return err
	}
	if !pqsig.VerifyAny(key.PublicKey, "ghost.ownership.v1", msg, sig.Signature) {
		return fmt.Errorf("%w: signature by %q does not verify", ErrAttestationInvalid, sig.Signer)
	}
	return nil
}

// SignAttestationHybrid is SignAttestation with a hybrid key.
func SignAttestationHybrid(a Attestation, signer, keyID string, k *pqsig.PrivateKey, now time.Time) (model.Signature, error) {
	if k == nil || signer == "" || keyID == "" {
		return model.Signature{}, fmt.Errorf("%w: signer, key ID and key required", ErrAttestationInvalid)
	}
	msg, err := AttestationMessage(a)
	if err != nil {
		return model.Signature{}, err
	}
	sig, err := k.Sign("ghost.ownership.v1", msg)
	if err != nil {
		return model.Signature{}, err
	}
	return model.Signature{Signer: signer, KeyID: keyID, SignedAt: now.UTC(), Signature: sig}, nil
}
