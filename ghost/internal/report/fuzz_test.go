// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package report_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

// FuzzUnmarshalSealed feeds arbitrary bytes to the sealed-report decoder
// (internal/report.UnmarshalSealed), which runs before any signature check
// on a document that, by design, travels outside GHOST. The property: it
// never panics, and whatever it accepts re-encodes to a stable (idempotent)
// form, exactly like finding.ParseSet's own fuzz test.
func FuzzUnmarshalSealed(f *testing.F) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		f.Fatal(err)
	}
	signer, err := audit.NewEd25519Signer(priv)
	if err != nil {
		f.Fatal(err)
	}
	rep, err := report.Build(report.Options{
		Title: "seed", GeneratedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		Findings: []finding.Finding{{ID: "f1", Target: "192.0.2.1", Rule: "R", Title: "seed finding", Severity: finding.High}},
	})
	if err != nil {
		f.Fatal(err)
	}
	sealed, err := report.Seal(rep, signer, pub, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	if err != nil {
		f.Fatal(err)
	}
	seed, err := sealed.Marshal()
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{"format":"` + report.SealedFormat + `"}`))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, raw []byte) {
		s, err := report.UnmarshalSealed(raw)
		if err != nil {
			return
		}
		once, err := s.Marshal()
		if err != nil {
			t.Fatalf("an accepted sealed report must re-encode: %v", err)
		}
		back, err := report.UnmarshalSealed(once)
		if err != nil {
			t.Fatalf("a re-encoded sealed report must decode: %v", err)
		}
		twice, err := back.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(once, twice) {
			t.Fatalf("re-encoding is not a fixed point:\n%s\nvs\n%s", once, twice)
		}
	})
}
