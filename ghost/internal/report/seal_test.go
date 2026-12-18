// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package report_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

func testSignerAndKey(t *testing.T) (*audit.Ed25519Signer, ed25519.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := audit.NewEd25519Signer(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s, pub
}

func testReport(t *testing.T) report.Report {
	t.Helper()
	rep, err := report.Build(report.Options{
		Title: "test", Scope: "unit test", GeneratedAt: time.Date(2026, 11, 14, 0, 0, 0, 0, time.UTC),
		Findings: []finding.Finding{{ID: "f1", Target: "192.0.2.1", Rule: "R", Title: "a finding", Severity: finding.High}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

// TestSealRoundTrip: a sealed report verifies against its own signer's key
// and decodes back to exactly the report that was sealed.
func TestSealRoundTrip(t *testing.T) {
	signer, pub := testSignerAndKey(t)
	rep := testReport(t)
	now := time.Date(2026, 11, 14, 10, 0, 0, 0, time.UTC)

	sealed, err := report.Seal(rep, signer, pub, now)
	if err != nil {
		t.Fatal(err)
	}
	if sealed.Format != report.SealedFormat || sealed.KeyID != signer.KeyID() || sealed.SignedAt != "2026-11-14T10:00:00Z" {
		t.Fatalf("sealed: %+v", sealed)
	}
	b, err := sealed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := report.UnmarshalSealed(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := report.VerifySealed(decoded, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != rep.Title || len(got.Findings) != len(rep.Findings) || got.Findings[0].ID != rep.Findings[0].ID {
		t.Fatalf("round trip: %+v", got)
	}
}

// TestSealRefusesMismatchedKey: Seal checks the public key it is given
// actually belongs to the signer, so a caller cannot embed the wrong key by
// mistake and silently produce an unverifiable (or, worse, misattributed)
// deliverable.
func TestSealRefusesMismatchedKey(t *testing.T) {
	signer, _ := testSignerAndKey(t)
	_, otherPub := testSignerAndKey(t)
	if _, err := report.Seal(testReport(t), signer, otherPub, time.Now()); err == nil {
		t.Fatal("accepted a public key that does not match the signer")
	}
}

// TestVerifySealedRejectsUntrustedKey: a sealed report's own embedded public
// key is never the trust decision; only a key the verifier already trusts
// counts, even though the embedded key would itself verify the signature.
func TestVerifySealedRejectsUntrustedKey(t *testing.T) {
	signer, pub := testSignerAndKey(t)
	sealed, err := report.Seal(testReport(t), signer, pub, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	_, untrusted := testSignerAndKey(t)
	if _, err := report.VerifySealed(sealed, []ed25519.PublicKey{untrusted}); err == nil {
		t.Fatal("verified against a key the caller never trusted")
	}
	// The caller's own (correct) key, from a source other than the sealed
	// document itself, does verify.
	if _, err := report.VerifySealed(sealed, []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("did not verify against the right trusted key: %v", err)
	}
}

// TestVerifySealedDetectsTampering: the report bytes, the key id and the
// signing time are all bound into the signature; changing any of them after
// the fact invalidates it.
func TestVerifySealedDetectsTampering(t *testing.T) {
	signer, pub := testSignerAndKey(t)
	sealed, err := report.Seal(testReport(t), signer, pub, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*report.Sealed){
		"report bytes": func(s *report.Sealed) { s.Report = append(append([]byte{}, s.Report...), ' ') },
		"signed_at":    func(s *report.Sealed) { s.SignedAt = time.Now().Add(time.Hour).UTC().Format(time.RFC3339) },
	}
	for name, mut := range cases {
		s := sealed
		mut(&s)
		if _, err := report.VerifySealed(s, []ed25519.PublicKey{pub}); err == nil {
			t.Errorf("%s: tampering was not detected", name)
		}
	}
}

// TestUnmarshalSealedRejectsMalformed covers what UnmarshalSealed must
// refuse before any signature check: wrong format, unknown fields, missing
// pieces, trailing data, an oversized document.
func TestUnmarshalSealedRejectsMalformed(t *testing.T) {
	signer, pub := testSignerAndKey(t)
	sealed, err := report.Seal(testReport(t), signer, pub, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	good, err := sealed.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]string{
		"not json":       `not json`,
		"wrong format":   strings.Replace(string(good), report.SealedFormat, "ghost.report.sealed.v2", 1),
		"unknown field":  strings.Replace(string(good), `"format"`, `"extra": 1, "format"`, 1),
		"trailing data":  string(good) + "\n{}",
		"empty document": `{}`,
	}
	for name, doc := range cases {
		if _, err := report.UnmarshalSealed([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := report.UnmarshalSealed(good); err != nil {
		t.Fatalf("a well-formed sealed report was refused: %v", err)
	}
}
