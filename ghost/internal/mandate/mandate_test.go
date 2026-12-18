// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mandate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

var (
	now = time.Date(2026, 10, 30, 12, 0, 0, 0, time.UTC)
	ctx = context.Background()
)

type memKeys map[string]SignerKey // key: orgID + "/" + keyID

func (k memKeys) SignerKey(_ context.Context, orgID, keyID string) (SignerKey, error) {
	if sk, ok := k[orgID+"/"+keyID]; ok {
		return sk, nil
	}
	return SignerKey{}, ErrKeyNotFound
}

type signer struct {
	org, name, keyID string
	priv             ed25519.PrivateKey
}

func newSigner(t *testing.T, keys memKeys, org, name, keyID string) signer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader) // throwaway test key, never persisted
	if err != nil {
		t.Fatal(err)
	}
	keys[org+"/"+keyID] = SignerKey{OrgID: org, Signer: name, KeyID: keyID, PublicKey: pub}
	return signer{org, name, keyID, priv}
}

func (s signer) sign(t *testing.T, m model.Mandate) model.Signature {
	t.Helper()
	sig, err := Sign(m, s.name, s.keyID, s.priv, now)
	if err != nil {
		t.Fatal(err)
	}
	return sig
}

func mustCanonical(t *testing.T, m model.Mandate) []byte {
	t.Helper()
	b, err := Canonical(m)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func baseMandate() model.Mandate {
	return model.Mandate{
		ID: "m1", OrgID: "org-a",
		AssetIDs:   []string{"a2", "a1"},
		Exclusions: []string{"prod-db"},
		MaxLevel:   model.L2,
		NotBefore:  now.Add(-time.Hour),
		NotAfter:   now.Add(24 * time.Hour),
		Rules:      model.RulesOfEngagement{MaxRequestsPerSecond: 10, ForbiddenTechniques: []string{"dos", "bruteforce"}},
		Version:    1,
	}
}

type fixture struct {
	keys  memKeys
	alice signer // org-a
	mallo signer // org-b
	v     *Validator
}

func newFixture(t *testing.T) fixture {
	keys := memKeys{}
	return fixture{
		keys:  keys,
		alice: newSigner(t, keys, "org-a", "alice", "k-alice"),
		mallo: newSigner(t, keys, "org-b", "mallory", "k-mallory"),
		v:     &Validator{Keys: keys},
	}
}

func TestValidMandate(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	m.Signatories = []model.Signature{f.alice.sign(t, m)}
	if err := f.v.Validate(ctx, m, now); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalIgnoresOrderSignaturesAndSuspension(t *testing.T) {
	a := baseMandate()
	b := baseMandate()
	b.AssetIDs = []string{"a1", "a2"}
	b.Rules.ForbiddenTechniques = []string{"bruteforce", "dos"}
	b.Signatories = []model.Signature{{Signer: "x"}}
	b.Suspended = true
	b.NotBefore = b.NotBefore.In(time.FixedZone("x", 3600))
	if string(mustCanonical(t, a)) != string(mustCanonical(t, b)) {
		t.Fatal("canonical form must ignore ordering, signatories, suspension and time zone")
	}
	b.Exclusions = nil
	a.Exclusions = []string{}
	if string(mustCanonical(t, a)) != string(mustCanonical(t, b)) {
		t.Fatal("nil and empty slices must encode alike")
	}
}

func TestCanonicalCoversEveryField(t *testing.T) {
	base := string(mustCanonical(t, baseMandate()))
	changes := map[string]func(*model.Mandate){
		"id":        func(m *model.Mandate) { m.ID = "m2" },
		"org":       func(m *model.Mandate) { m.OrgID = "org-b" },
		"assets":    func(m *model.Mandate) { m.AssetIDs = append(m.AssetIDs, "a3") },
		"exclusion": func(m *model.Mandate) { m.Exclusions = nil },
		"level":     func(m *model.Mandate) { m.MaxLevel = model.L3 },
		"notBefore": func(m *model.Mandate) { m.NotBefore = m.NotBefore.Add(time.Second) },
		"notAfter":  func(m *model.Mandate) { m.NotAfter = m.NotAfter.Add(time.Second) },
		"rate":      func(m *model.Mandate) { m.Rules.MaxRequestsPerSecond++ },
		"forbidden": func(m *model.Mandate) { m.Rules.ForbiddenTechniques = nil },
		"soc":       func(m *model.Mandate) { m.Rules.SOCContact = "soc@x" },
		"blind":     func(m *model.Mandate) { m.Rules.BlindTest = true },
		"fragile":   func(m *model.Mandate) { m.Rules.FragileAllowed = true },
		"version":   func(m *model.Mandate) { m.Version++ },
	}
	for name, change := range changes {
		m := baseMandate()
		change(&m)
		if string(mustCanonical(t, m)) == base {
			t.Errorf("changing %s does not change the canonical form", name)
		}
	}
}

func TestTamperedSignature(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	sig := f.alice.sign(t, m)
	sig.Signature[0] ^= 0xff
	m.Signatories = []model.Signature{sig}
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("want ErrNoValidSignature, got %v", err)
	}
}

func TestModifiedAfterSigning(t *testing.T) {
	f := newFixture(t)
	for name, change := range map[string]func(*model.Mandate){
		"level":  func(m *model.Mandate) { m.MaxLevel = model.L5; m.Rules.SOCContact = "soc@x" },
		"window": func(m *model.Mandate) { m.NotAfter = m.NotAfter.Add(365 * 24 * time.Hour) },
		"assets": func(m *model.Mandate) { m.AssetIDs = append(m.AssetIDs, "extra") },
		"rules":  func(m *model.Mandate) { m.Rules.ForbiddenTechniques = nil },
	} {
		m := baseMandate()
		m.Signatories = []model.Signature{f.alice.sign(t, m)}
		change(&m)
		if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
			t.Errorf("%s: want ErrNoValidSignature, got %v", name, err)
		}
	}
}

func TestSuspensionDoesNotInvalidateSignatures(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	m.Signatories = []model.Signature{f.alice.sign(t, m)}
	m.Suspended = true
	if err := f.v.Validate(ctx, m, now); err != nil {
		t.Fatal(err)
	}
}

func TestSignatoryOfAnotherOrganisation(t *testing.T) {
	f := newFixture(t)
	m := baseMandate() // belongs to org-a
	m.Signatories = []model.Signature{f.mallo.sign(t, m)}
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("want ErrNoValidSignature, got %v", err)
	}
	// A key store that wrongly answers with another organisation's key.
	f.keys["org-a/k-mallory"] = f.keys["org-b/k-mallory"]
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("foreign key returned by store must be refused, got %v", err)
	}
}

func TestSignerNameMustMatchKey(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	sig := f.alice.sign(t, m)
	sig.Signer = "someone-else"
	m.Signatories = []model.Signature{sig}
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("got %v", err)
	}
}

func TestRevokedAndMalformedKeys(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	m.Signatories = []model.Signature{f.alice.sign(t, m)}
	k := f.keys["org-a/k-alice"]
	k.Revoked = true
	f.keys["org-a/k-alice"] = k
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("revoked key: %v", err)
	}
	k.Revoked, k.PublicKey = false, k.PublicKey[:10]
	f.keys["org-a/k-alice"] = k
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("malformed key must not panic: %v", err)
	}
}

func TestUnsignedAndUnknownKey(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("unsigned: %v", err)
	}
	sig := f.alice.sign(t, m)
	sig.KeyID = "unknown"
	m.Signatories = []model.Signature{sig}
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("unknown key: %v", err)
	}
}

func TestOneValidSignatureSuffices(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	bad := f.mallo.sign(t, m)
	m.Signatories = []model.Signature{bad, f.alice.sign(t, m)}
	if err := f.v.Validate(ctx, m, now); err != nil {
		t.Fatal(err)
	}
}

func TestInvertedAndZeroWindow(t *testing.T) {
	f := newFixture(t)
	for name, mod := range map[string]func(*model.Mandate){
		"inverted": func(m *model.Mandate) { m.NotBefore, m.NotAfter = m.NotAfter, m.NotBefore },
		"empty":    func(m *model.Mandate) { m.NotAfter = m.NotBefore },
		"zero":     func(m *model.Mandate) { m.NotBefore = time.Time{} },
	} {
		m := baseMandate()
		mod(&m)
		m.Signatories = []model.Signature{f.alice.sign(t, m)} // validly signed, still refused
		if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrInvalidWindow) {
			t.Errorf("%s: want ErrInvalidWindow, got %v", name, err)
		}
	}
}

func TestExpiredAndFutureMandates(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	m.Signatories = []model.Signature{f.alice.sign(t, m)}
	if err := f.v.Validate(ctx, m, m.NotAfter); !errors.Is(err, ErrExpired) {
		t.Fatalf("want ErrExpired, got %v", err)
	}
	if err := f.v.Validate(ctx, m, m.NotBefore.Add(-time.Hour)); err != nil {
		t.Fatalf("a mandate that has not started yet is valid: %v", err)
	}
}

func TestSOCContactRequiredFromL3(t *testing.T) {
	f := newFixture(t)
	for _, lvl := range []model.Level{model.L1, model.L2, model.L3, model.L4, model.L5} {
		m := baseMandate()
		m.MaxLevel = lvl
		m.Signatories = []model.Signature{f.alice.sign(t, m)}
		err := f.v.Validate(ctx, m, now)
		if lvl >= model.L3 {
			if !errors.Is(err, ErrSOCContactMissing) {
				t.Errorf("%v without SOC contact: got %v", lvl, err)
			}
			m.Rules.SOCContact = "  "
			m.Signatories = []model.Signature{f.alice.sign(t, m)}
			if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrSOCContactMissing) {
				t.Errorf("%v with blank SOC contact: got %v", lvl, err)
			}
			m.Rules.SOCContact = "soc@client.example"
			m.Signatories = []model.Signature{f.alice.sign(t, m)}
			if err := f.v.Validate(ctx, m, now); err != nil {
				t.Errorf("%v with SOC contact: %v", lvl, err)
			}
		} else if err != nil {
			t.Errorf("%v: %v", lvl, err)
		}
	}
}

func TestInvalidLevelAndMissingFields(t *testing.T) {
	f := newFixture(t)
	for _, lvl := range []model.Level{0, 6, -1} {
		m := baseMandate()
		m.MaxLevel = lvl
		m.Signatories = []model.Signature{f.alice.sign(t, m)}
		if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrInvalidLevel) {
			t.Errorf("level %d: %v", lvl, err)
		}
	}
	for name, mod := range map[string]func(*model.Mandate){
		"id":      func(m *model.Mandate) { m.ID = "" },
		"org":     func(m *model.Mandate) { m.OrgID = "" },
		"assets":  func(m *model.Mandate) { m.AssetIDs = nil },
		"version": func(m *model.Mandate) { m.Version = 0 },
	} {
		m := baseMandate()
		mod(&m)
		m.Signatories = []model.Signature{f.alice.sign(t, m)}
		if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrMissingField) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestSignRejectsBadKey(t *testing.T) {
	if _, err := Sign(baseMandate(), "a", "k", ed25519.PrivateKey{1, 2}, now); err == nil {
		t.Fatal("short private key must be rejected, not panic")
	}
}

// --- amendment ---

func TestAmendmentKeepsPreviousVersions(t *testing.T) {
	f := newFixture(t)
	reg := &Registry{Store: &MemoryStore{}, Validator: f.v}

	v1 := baseMandate()
	v1.Signatories = []model.Signature{f.alice.sign(t, v1)}
	if err := reg.Publish(ctx, v1, now); err != nil {
		t.Fatal(err)
	}

	v2, err := Amend(v1, func(m *model.Mandate) {
		m.MaxLevel = model.L3
		m.Rules.SOCContact = "soc@client.example"
		m.AssetIDs = append(m.AssetIDs, "a3")
		m.Version = 99 // ignored
		m.Signatories = v1.Signatories
	})
	if err != nil {
		t.Fatal(err)
	}
	if v2.Version != 2 || len(v2.Signatories) != 0 {
		t.Fatalf("draft must be version 2 and unsigned: %+v", v2)
	}
	if len(v1.AssetIDs) != 2 {
		t.Fatal("Amend modified its input")
	}
	// Unsigned draft and reuse of the v1 signature are both refused.
	if err := reg.Publish(ctx, v2, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("unsigned amendment: %v", err)
	}
	v2.Signatories = v1.Signatories
	if err := reg.Publish(ctx, v2, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("old signature reused on new version: %v", err)
	}
	v2.Signatories = []model.Signature{f.alice.sign(t, v2)}
	if err := reg.Publish(ctx, v2, now); err != nil {
		t.Fatal(err)
	}

	got1, err := reg.Store.Get(ctx, "m1", 1)
	if err != nil || got1.MaxLevel != model.L2 || len(got1.AssetIDs) != 2 {
		t.Fatalf("version 1 must be preserved intact: %+v %v", got1, err)
	}
	if err := f.v.Validate(ctx, got1, now); err != nil {
		t.Fatalf("version 1 must still verify: %v", err)
	}
	latest, _ := reg.Store.Latest(ctx, "m1")
	if latest.Version != 2 || latest.MaxLevel != model.L3 {
		t.Fatalf("latest: %+v", latest)
	}
}

func TestPublishNeverOverwrites(t *testing.T) {
	f := newFixture(t)
	reg := &Registry{Store: &MemoryStore{}, Validator: f.v}
	v1 := baseMandate()
	v1.Signatories = []model.Signature{f.alice.sign(t, v1)}
	if err := reg.Publish(ctx, v1, now); err != nil {
		t.Fatal(err)
	}
	// Re-publishing version 1, even modified and validly signed, is refused.
	evil := baseMandate()
	evil.MaxLevel = model.L1
	evil.Signatories = []model.Signature{f.alice.sign(t, evil)}
	if err := reg.Publish(ctx, evil, now); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("got %v", err)
	}
	if err := reg.Store.Append(ctx, evil); !errors.Is(err, ErrVersionExists) {
		t.Fatalf("store must refuse overwrite, got %v", err)
	}
	got, _ := reg.Store.Get(ctx, "m1", 1)
	if got.MaxLevel != model.L2 {
		t.Fatal("version 1 was overwritten")
	}
	// Skipping a version is refused too.
	skip := baseMandate()
	skip.Version = 3
	skip.Signatories = []model.Signature{f.alice.sign(t, skip)}
	if err := reg.Publish(ctx, skip, now); !errors.Is(err, ErrBadVersion) {
		t.Fatalf("got %v", err)
	}
}

func TestAmendCannotChangeIdentityOrLiftSuspension(t *testing.T) {
	v1 := baseMandate()
	v1.Suspended = true
	if _, err := Amend(v1, func(m *model.Mandate) { m.OrgID = "org-b" }); !errors.Is(err, ErrImmutableField) {
		t.Fatalf("got %v", err)
	}
	if _, err := Amend(v1, func(m *model.Mandate) { m.ID = "other" }); !errors.Is(err, ErrImmutableField) {
		t.Fatalf("got %v", err)
	}
	v2, err := Amend(v1, func(m *model.Mandate) { m.Suspended = false })
	if err != nil || !v2.Suspended {
		t.Fatalf("amendment must not lift suspension: %+v %v", v2, err)
	}
}

func TestStoreIsolation(t *testing.T) {
	f := newFixture(t)
	s := &MemoryStore{}
	reg := &Registry{Store: s, Validator: f.v}
	m := baseMandate()
	m.Signatories = []model.Signature{f.alice.sign(t, m)}
	if err := reg.Publish(ctx, m, now); err != nil {
		t.Fatal(err)
	}
	m.AssetIDs[0] = "tampered"
	m.Signatories[0].Signature[0] ^= 1
	got, _ := s.Get(ctx, "m1", 1)
	got.AssetIDs[0] = "tampered-too"
	again, _ := s.Get(ctx, "m1", 1)
	if again.AssetIDs[0] == "tampered" || again.AssetIDs[0] == "tampered-too" {
		t.Fatal("stored version aliased with caller data")
	}
	if err := f.v.Validate(ctx, again, now); err != nil {
		t.Fatal(err)
	}
}
