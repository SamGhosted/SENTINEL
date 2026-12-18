// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package mandate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// encoding/json replaces invalid UTF-8 with U+FFFD: without a check, two
// different mandates would share one canonical form, so one signature.
func TestCanonicalRefusesInvalidUTF8(t *testing.T) {
	f := newFixture(t)
	a, b := baseMandate(), baseMandate()
	a.AssetIDs = []string{"asset-\xff"}
	b.AssetIDs = []string{"asset-\xfe"}
	if _, err := Canonical(a); !errors.Is(err, ErrNotCanonical) {
		t.Fatalf("want ErrNotCanonical, got %v", err)
	}
	if _, err := Sign(a, "alice", "k-alice", f.alice.priv, now); !errors.Is(err, ErrNotCanonical) {
		t.Fatalf("Sign: want ErrNotCanonical, got %v", err)
	}
	for name, mod := range map[string]func(*model.Mandate){
		"id":        func(m *model.Mandate) { m.ID = "m\xc3" },
		"org":       func(m *model.Mandate) { m.OrgID = "org-a\x80" },
		"exclusion": func(m *model.Mandate) { m.Exclusions = []string{"\xed\xa0\x80"} }, // surrogate
		"forbidden": func(m *model.Mandate) { m.Rules.ForbiddenTechniques = []string{"\xff"} },
		"soc":       func(m *model.Mandate) { m.Rules.SOCContact = "soc\xfe" },
	} {
		m := baseMandate()
		mod(&m)
		m.Signatories = []model.Signature{f.alice.sign(t, baseMandate())}
		if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrNotCanonical) {
			t.Errorf("%s: want ErrNotCanonical, got %v", name, err)
		}
	}
}

// Times outside RFC 3339's range made Canonical panic: a mandate supplied by
// a client could crash the validator.
func TestCanonicalOutOfRangeYearDoesNotPanic(t *testing.T) {
	f := newFixture(t)
	for _, ts := range []time.Time{
		time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC),
		time.Date(9999, 12, 31, 23, 0, 0, 0, time.FixedZone("west", -3*3600)), // year 10000 in UTC
	} {
		m := baseMandate()
		m.NotAfter = ts
		if _, err := Canonical(m); !errors.Is(err, ErrNotCanonical) {
			t.Errorf("%v: want ErrNotCanonical, got %v", ts, err)
		}
		m.NotBefore = time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC)
		m.Signatories = []model.Signature{f.alice.sign(t, baseMandate())}
		if err := f.v.Validate(ctx, m, now); err == nil {
			t.Errorf("%v: must be refused", ts)
		}
	}
}

func TestEmptyAssetIDAndNegativeRate(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	m.AssetIDs = []string{"a1", ""}
	m.Signatories = []model.Signature{f.alice.sign(t, m)}
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrMissingField) {
		t.Errorf("empty asset ID: %v", err)
	}
	m = baseMandate()
	m.Rules.MaxRequestsPerSecond = -1
	m.Signatories = []model.Signature{f.alice.sign(t, m)}
	if err := f.v.Validate(ctx, m, now); !errors.Is(err, ErrInvalidRules) {
		t.Errorf("negative rate: %v", err)
	}
}

// A signature binds the organisation, the mandate ID and the version.
func TestSignatureNotTransferable(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	sig := f.alice.sign(t, m)
	for name, mod := range map[string]func(*model.Mandate){
		"other version": func(m *model.Mandate) { m.Version = 2 },
		"other mandate": func(m *model.Mandate) { m.ID = "m2" },
		// org-b registers alice's public key under the same key ID.
		"other org": func(m *model.Mandate) { m.OrgID = "org-b" },
	} {
		n := baseMandate()
		mod(&n)
		n.Signatories = []model.Signature{sig}
		f.keys["org-b/k-alice"] = SignerKey{OrgID: "org-b", Signer: "alice", KeyID: "k-alice", PublicKey: f.alice.priv.Public().(ed25519.PublicKey)}
		if err := f.v.Validate(ctx, n, now); !errors.Is(err, ErrNoValidSignature) {
			t.Errorf("%s: want ErrNoValidSignature, got %v", name, err)
		}
	}
}

func mandateFrom(id, org, assets, excl, forbidden, soc string, lvl, rate, ver int, nb, na int64, blind, fragile bool) model.Mandate {
	split := func(s string) []string {
		if s == "" {
			return nil
		}
		return bytes2strings(bytes.Split([]byte(s), []byte{0}))
	}
	return model.Mandate{
		ID: id, OrgID: org,
		AssetIDs: split(assets), Exclusions: split(excl),
		MaxLevel:  model.Level(lvl),
		NotBefore: time.Unix(0, nb), NotAfter: time.Unix(0, na),
		Rules: model.RulesOfEngagement{
			MaxRequestsPerSecond: rate, ForbiddenTechniques: split(forbidden),
			SOCContact: soc, BlindTest: blind, FragileAllowed: fragile,
		},
		Version: ver,
	}
}

func bytes2strings(bs [][]byte) []string {
	out := make([]string, len(bs))
	for i, b := range bs {
		out[i] = string(b)
	}
	return out
}

// FuzzCanonical checks that Canonical never panics and is injective on the
// signed content: when it succeeds, the encoding decodes back to exactly the
// mandate's normalised fields, so no two different mandates share an
// encoding.
func FuzzCanonical(f *testing.F) {
	f.Add("m1", "org-a", "a1\x00a2", "prod-db", "dos\x00bruteforce", "soc@x", 3, 10, 1, int64(0), int64(1e18), false, true)
	f.Add("m\xff", "", "", "", "", "", 0, -1, 0, int64(-1e18), int64(9e18), true, false)
	f.Add("<&>", "\u2028", "\x00", "\"", "\\", "\ufffd", 5, 0, 7, int64(1), int64(2), true, true)
	f.Fuzz(func(t *testing.T, id, org, assets, excl, forbidden, soc string, lvl, rate, ver int, nb, na int64, blind, fragile bool) {
		m := mandateFrom(id, org, assets, excl, forbidden, soc, lvl, rate, ver, nb, na, blind, fragile)
		b, err := Canonical(m)
		if err != nil {
			if !errors.Is(err, ErrNotCanonical) {
				t.Fatalf("unexpected error type: %v", err)
			}
			return
		}
		for _, s := range append(append([]string{id, org, soc}, m.AssetIDs...), m.Exclusions...) {
			if !utf8.ValidString(s) {
				t.Fatalf("invalid UTF-8 %q accepted", s)
			}
		}
		if !bytes.HasPrefix(b, []byte(canonicalPrefix)) {
			t.Fatal("missing domain-separation prefix")
		}
		var c canonical
		dec := json.NewDecoder(bytes.NewReader(b[len(canonicalPrefix):]))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			t.Fatalf("encoding does not decode: %v", err)
		}
		norm := func(s []string) []string {
			out := slices.Clone(s)
			slices.Sort(out)
			if out == nil {
				out = []string{}
			}
			return out
		}
		ok := c.ID == m.ID && c.OrgID == m.OrgID &&
			slices.Equal(norm(c.AssetIDs), norm(m.AssetIDs)) &&
			slices.Equal(norm(c.Exclusions), norm(m.Exclusions)) &&
			c.MaxLevel == int(m.MaxLevel) &&
			c.NotBefore.Equal(m.NotBefore) && c.NotAfter.Equal(m.NotAfter) &&
			c.Rules.MaxRequestsPerSecond == m.Rules.MaxRequestsPerSecond &&
			slices.Equal(norm(c.Rules.ForbiddenTechniques), norm(m.Rules.ForbiddenTechniques)) &&
			c.Rules.SOCContact == m.Rules.SOCContact &&
			c.Rules.BlindTest == m.Rules.BlindTest && c.Rules.FragileAllowed == m.Rules.FragileAllowed &&
			c.Version == m.Version
		if !ok {
			t.Fatalf("lossy encoding:\n%+v\n%s", m, b)
		}
		again, err := Canonical(m)
		if err != nil || !bytes.Equal(again, b) {
			t.Fatal("encoding is not deterministic")
		}
	})
}

type failingKeys struct{}

func (failingKeys) SignerKey(context.Context, string, string) (SignerKey, error) {
	return SignerKey{}, errors.New("key store unavailable")
}

// An unavailable key store fails closed.
func TestValidateKeyStoreError(t *testing.T) {
	f := newFixture(t)
	m := baseMandate()
	m.Signatories = []model.Signature{f.alice.sign(t, m)}
	v := &Validator{Keys: failingKeys{}}
	if err := v.Validate(ctx, m, now); !errors.Is(err, ErrNoValidSignature) {
		t.Fatalf("want ErrNoValidSignature, got %v", err)
	}
	reg := &Registry{Store: &MemoryStore{}, Validator: v}
	if err := reg.Publish(ctx, m, now); err == nil {
		t.Fatal("nothing may be published without verified signatures")
	}
	if _, err := reg.Store.Latest(ctx, m.ID); !errors.Is(err, ErrNotFound) {
		t.Fatal("store must stay empty")
	}
}

func TestHistory(t *testing.T) {
	f := newFixture(t)
	s := &MemoryStore{}
	reg := &Registry{Store: s, Validator: f.v}
	if _, err := s.History(ctx, "m1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("empty history: %v", err)
	}
	v1 := baseMandate()
	v1.Signatories = []model.Signature{f.alice.sign(t, v1)}
	if err := reg.Publish(ctx, v1, now); err != nil {
		t.Fatal(err)
	}
	v2, err := Amend(v1, func(m *model.Mandate) { m.MaxLevel = model.L1 })
	if err != nil {
		t.Fatal(err)
	}
	v2.Signatories = []model.Signature{f.alice.sign(t, v2)}
	if err := reg.Publish(ctx, v2, now); err != nil {
		t.Fatal(err)
	}
	h, err := s.History(ctx, "m1")
	if err != nil || len(h) != 2 || h[0].Version != 1 || h[1].Version != 2 || h[0].MaxLevel != model.L2 || h[1].MaxLevel != model.L1 {
		t.Fatalf("history: %+v %v", h, err)
	}
	for _, m := range h {
		if err := f.v.Validate(ctx, m, now); err != nil {
			t.Fatalf("version %d no longer verifies: %v", m.Version, err)
		}
	}
	// Returned versions are copies.
	h[0].AssetIDs[0] = "tampered"
	again, _ := s.History(ctx, "m1")
	if again[0].AssetIDs[0] == "tampered" {
		t.Fatal("history aliases stored data")
	}
}

// A suspension (kill switch, failed ownership proof) is not covered by the
// signatures, so a signed next version must never lift it: lifting is a
// separate human decision. A version drafted and signed before the
// suspension, or built without Amend, would otherwise put a stopped mandate
// back in force when published.
func TestPublishNeverLiftsSuspension(t *testing.T) {
	f := newFixture(t)
	reg := &Registry{Store: &MemoryStore{}, Validator: f.v}
	v1 := baseMandate()
	v1.Signatories = []model.Signature{f.alice.sign(t, v1)}
	v1.Suspended = true // engaged after signing: the signature still verifies
	if err := reg.Publish(ctx, v1, now); err != nil {
		t.Fatal(err)
	}
	v2 := Clone(v1)
	v2.Version, v2.Suspended, v2.Signatories = 2, false, nil
	v2.Signatories = []model.Signature{f.alice.sign(t, v2)}
	if err := reg.Publish(ctx, v2, now); err != nil {
		t.Fatal(err)
	}
	latest, err := reg.Store.Latest(ctx, v1.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !latest.Suspended {
		t.Fatal("publishing a signed amendment lifted the suspension")
	}
}
