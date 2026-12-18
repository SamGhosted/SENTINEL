// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func publishedEvidence(t *testing.T, c *x509.Certificate, now time.Time, notInventoried bool) []byte {
	t.Helper()
	ep := Endpoint{Source: SourcePublished, Target: "a.test", SNI: "a.test", Chain: describeChain([]*x509.Certificate{c}, now)}
	if notInventoried {
		ep.NotInventoried = "budget"
	}
	b, err := buildReport("L1", []Endpoint{ep}, Basis{ReferenceYear: 2026, HorizonYear: 2035}, now, Version).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestFindingsMatchTheReport(t *testing.T) {
	expired, _ := selfSigned(t, "a.test", t0.Add(-time.Hour), 0)
	ev := publishedEvidence(t, expired, t0, false)
	var rep Report
	if err := json.Unmarshal(ev, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) == 0 {
		t.Fatal("test needs findings")
	}
	b, err := Findings(ev)
	if err != nil {
		t.Fatal(err)
	}
	if !b.Complete || len(b.Findings) != len(rep.Findings) {
		t.Fatalf("%d findings for a report of %d", len(b.Findings), len(rep.Findings))
	}
	for _, rf := range rep.Findings {
		ok := false
		for _, f := range b.Findings {
			ok = ok || f.Rule == rf.ID && f.Target == rf.Endpoint && f.Title == rf.Title &&
				string(f.Severity) == rf.Severity && f.Evidence.SHA256 == finding.Digest(rf.Evidence) &&
				f.Technique == TechniquePublished && f.ObservedAt == rep.GeneratedAt
		}
		if !ok {
			t.Errorf("%s has no counterpart", rf.ID)
		}
	}
	b2, _ := Findings(ev)
	x, _ := json.Marshal(b.Findings)
	y, _ := json.Marshal(b2.Findings)
	if !bytes.Equal(x, y) {
		t.Fatal("not reproducible")
	}
	if _, err := Findings([]byte(`{"format":"x"}`)); err == nil {
		t.Fatal("foreign report accepted")
	}
}

// The day countdown must not change the identity of an expiry finding, and
// an endpoint that was not inventoried makes the run incomplete.
func TestIdentityIgnoresTheCountdown(t *testing.T) {
	c, _ := selfSigned(t, "a.test", t0.Add(20*24*time.Hour+time.Hour), 0) // one certificate, seen on two days
	a, err := Findings(publishedEvidence(t, c, t0, false))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Findings(publishedEvidence(t, c, t0.Add(48*time.Hour), true))
	if err != nil {
		t.Fatal(err)
	}
	if len(a.Findings) != 1 || len(b.Findings) != 1 || a.Findings[0].ID != b.Findings[0].ID {
		t.Fatalf("%+v / %+v", a.Findings, b.Findings)
	}
	// The evidence digests differ (days remaining), the identity does not.
	if a.Findings[0].Rule != "CBOM-CERT-EXPIRING" || a.Findings[0].Evidence.SHA256 == b.Findings[0].Evidence.SHA256 {
		t.Fatalf("%+v %+v", a.Findings[0], b.Findings[0])
	}
	if !a.Complete || b.Complete {
		t.Fatalf("complete: %v %v", a.Complete, b.Complete)
	}
}
