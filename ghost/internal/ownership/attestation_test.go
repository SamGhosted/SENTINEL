// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ownership

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

type keyMap map[string]mandate.SignerKey // orgID + "/" + keyID

func (k keyMap) SignerKey(_ context.Context, orgID, keyID string) (mandate.SignerKey, error) {
	if sk, ok := k[orgID+"/"+keyID]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

type attMap map[string]Attestation

func (m attMap) Attestation(_ context.Context, assetID string) (Attestation, error) {
	if a, ok := m[assetID]; ok {
		return a, nil
	}
	return Attestation{}, errors.New("no attestation")
}

type registry struct {
	holder map[netip.Prefix]string
	calls  int
}

func (r *registry) RegisteredTo(_ context.Context, p netip.Prefix, org string) error {
	r.calls++
	if r.holder[p] != org {
		return errors.New("not the registered holder")
	}
	return nil
}

type attFixture struct {
	keys  keyMap
	priv  ed25519.PrivateKey // org-a, signer "alice", key "k1"
	other ed25519.PrivateKey // org-b, signer "bob", key "k2"
	atts  attMap
	reg   *registry
	v     *AttestationVerifier
}

func newAttFixture(t *testing.T) *attFixture {
	t.Helper()
	gen := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader) // throwaway test keys
		if err != nil {
			t.Fatal(err)
		}
		return pub, priv
	}
	pa, a := gen()
	pb, b := gen()
	f := &attFixture{
		keys: keyMap{
			"org-a/k1": {OrgID: "org-a", Signer: "alice", KeyID: "k1", PublicKey: pa},
			"org-b/k2": {OrgID: "org-b", Signer: "bob", KeyID: "k2", PublicKey: pb},
		},
		priv: a, other: b, atts: attMap{},
		reg: &registry{holder: map[netip.Prefix]string{netip.MustParsePrefix("198.51.100.0/24"): "org-a"}},
	}
	f.v = &AttestationVerifier{Attestations: f.atts, Keys: f.keys, Registry: f.reg, Validity: 24 * time.Hour, Now: fixedNow}
	return f
}

// attest builds and signs (as alice/org-a) an attestation for asset.
func (f *attFixture) attest(t *testing.T, asset model.Asset, tok string, mod func(*Attestation)) Attestation {
	t.Helper()
	a := Attestation{
		AssetID: asset.ID, OrgID: asset.OrgID, Kind: asset.Kind, Identifier: asset.Identifier, Token: tok,
		IssuedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(30 * 24 * time.Hour),
	}
	if mod != nil {
		mod(&a)
	}
	sig, err := SignAttestation(a, "alice", "k1", f.priv, t0)
	if err != nil {
		t.Fatal(err)
	}
	a.Signature = sig
	return a
}

var (
	hostAsset  = model.Asset{ID: "h1", OrgID: "org-a", Kind: model.AssetHost, Identifier: "srv-01.corp.internal"}
	rangeAsset = model.Asset{ID: "r1", OrgID: "org-a", Kind: model.AssetIPRange, Identifier: "198.51.100.0/24"}
)

func TestAttestationHost(t *testing.T) {
	f := newAttFixture(t)
	tok := mustToken(t)
	f.atts["h1"] = f.attest(t, hostAsset, tok, nil)
	p, err := f.v.Verify(context.Background(), hostAsset, tok)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Valid || p.Method != model.ProofAttested || !p.ExpiresAt.Equal(t0.Add(24*time.Hour)) {
		t.Fatalf("unexpected proof %+v", p)
	}
	// The proof never outlives the attestation.
	f.atts["h1"] = f.attest(t, hostAsset, tok, func(a *Attestation) { a.ExpiresAt = t0.Add(time.Hour) })
	if p, err := f.v.Verify(context.Background(), hostAsset, tok); err != nil || !p.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("expiry not capped: %+v %v", p, err)
	}
}

func TestAttestationIPRangeNeedsRegistry(t *testing.T) {
	f := newAttFixture(t)
	tok := mustToken(t)
	f.atts["r1"] = f.attest(t, rangeAsset, tok, nil)
	if _, err := f.v.Verify(context.Background(), rangeAsset, tok); err != nil {
		t.Fatal(err)
	}
	// Registry says another holder: refused despite a valid attestation.
	f.reg.holder[netip.MustParsePrefix("198.51.100.0/24")] = "org-b"
	if p, err := f.v.Verify(context.Background(), rangeAsset, tok); err == nil || p.Valid {
		t.Fatal("registry mismatch must fail")
	}
	// No registry configured: IP ranges are refused outright.
	f.v.Registry = nil
	if _, err := f.v.Verify(context.Background(), rangeAsset, tok); !errors.Is(err, ErrRegistryRequired) {
		t.Fatalf("want ErrRegistryRequired, got %v", err)
	}
	// Non-canonical prefix.
	f.v.Registry = f.reg
	bad := rangeAsset
	bad.Identifier = "198.51.100.7/24"
	if _, err := f.v.Verify(context.Background(), bad, tok); !errors.Is(err, ErrInvalidIdentity) {
		t.Fatalf("want ErrInvalidIdentity, got %v", err)
	}
}

func TestAttestationRefusals(t *testing.T) {
	tok := mustToken(t)
	cases := map[string]func(*attFixture, *testing.T) (model.Asset, string){
		"no attestation": func(f *attFixture, t *testing.T) (model.Asset, string) { return hostAsset, tok },
		"other token": func(f *attFixture, t *testing.T) (model.Asset, string) {
			f.atts["h1"] = f.attest(t, hostAsset, mustToken(t), nil)
			return hostAsset, tok
		},
		"reused for another asset": func(f *attFixture, t *testing.T) (model.Asset, string) {
			other := hostAsset
			other.ID, other.Identifier = "h2", "srv-02.corp.internal"
			f.atts["h2"] = f.attest(t, hostAsset, tok, nil) // attestation for h1 stored on h2
			return other, tok
		},
		"other organisation's asset": func(f *attFixture, t *testing.T) (model.Asset, string) {
			victim := hostAsset
			victim.OrgID = "org-b"
			f.atts["h1"] = f.attest(t, victim, tok, nil) // signed by org-a's key, claims org-b
			return victim, tok
		},
		"identifier differs": func(f *attFixture, t *testing.T) (model.Asset, string) {
			f.atts["h1"] = f.attest(t, hostAsset, tok, func(a *Attestation) { a.Identifier = "SRV-01.corp.internal" })
			return hostAsset, tok
		},
		"tampered after signing": func(f *attFixture, t *testing.T) (model.Asset, string) {
			a := f.attest(t, hostAsset, tok, nil)
			a.ExpiresAt = a.ExpiresAt.Add(365 * 24 * time.Hour)
			f.atts["h1"] = a
			return hostAsset, tok
		},
		"expired": func(f *attFixture, t *testing.T) (model.Asset, string) {
			f.atts["h1"] = f.attest(t, hostAsset, tok, func(a *Attestation) { a.ExpiresAt = t0 })
			return hostAsset, tok
		},
		"not yet issued": func(f *attFixture, t *testing.T) (model.Asset, string) {
			f.atts["h1"] = f.attest(t, hostAsset, tok, func(a *Attestation) { a.IssuedAt = t0.Add(time.Minute) })
			return hostAsset, tok
		},
		"signed by another organisation": func(f *attFixture, t *testing.T) (model.Asset, string) {
			a := f.attest(t, hostAsset, tok, nil)
			sig, err := SignAttestation(a, "bob", "k2", f.other, t0)
			if err != nil {
				t.Fatal(err)
			}
			a.Signature = sig
			f.atts["h1"] = a
			return hostAsset, tok
		},
		"revoked key": func(f *attFixture, t *testing.T) (model.Asset, string) {
			f.atts["h1"] = f.attest(t, hostAsset, tok, nil)
			k := f.keys["org-a/k1"]
			k.Revoked = true
			f.keys["org-a/k1"] = k
			return hostAsset, tok
		},
		"wrong asset kind": func(f *attFixture, t *testing.T) (model.Asset, string) {
			d := hostAsset
			d.Kind = model.AssetDomain
			return d, tok
		},
	}
	for name, setup := range cases {
		f := newAttFixture(t)
		asset, tk := setup(f, t)
		if p, err := f.v.Verify(context.Background(), asset, tk); err == nil || p.Valid {
			t.Errorf("%s: must be refused, got %+v", name, p)
		}
	}
}

// An attestation signature is domain-separated from mandate signatures.
func TestAttestationMessageIsDomainSeparated(t *testing.T) {
	msg, err := AttestationMessage(Attestation{AssetID: "x", IssuedAt: t0, ExpiresAt: t0})
	if err != nil {
		t.Fatal(err)
	}
	if string(msg[:len(attestationPrefix)]) != attestationPrefix {
		t.Fatal("missing prefix")
	}
	if _, err := AttestationMessage(Attestation{AssetID: "\xff", IssuedAt: t0, ExpiresAt: t0}); !errors.Is(err, ErrAttestationInvalid) {
		t.Fatalf("invalid UTF-8 must be refused, got %v", err)
	}
	if _, err := AttestationMessage(Attestation{IssuedAt: t0, ExpiresAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}); !errors.Is(err, ErrAttestationInvalid) {
		t.Fatalf("out-of-range year must be refused, got %v", err)
	}
}

func TestSchedulerUsesAttestationVerifier(t *testing.T) {
	f := newAttFixture(t)
	tok := mustToken(t)
	store := &memProofs{records: []Record{{
		Asset: hostAsset,
		Proof: model.OwnershipProof{AssetID: "h1", Method: model.ProofAttested, ExpectedValue: tok, Valid: true, VerifiedAt: t0, ExpiresAt: t0.Add(time.Hour)},
	}}}
	susp := &memSuspender{}
	s := &Scheduler{Proofs: store, Suspender: susp, Verifiers: map[model.ProofMethod]Verifier{model.ProofAttested: f.v}}
	// Attestation withdrawn: the proof is invalidated and mandates suspended.
	if err := s.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.saved) != 1 || store.saved[0].Valid || len(susp.calls) != 1 {
		t.Fatalf("withdrawn attestation must invalidate and suspend: %+v %v", store.saved, susp.calls)
	}
}
