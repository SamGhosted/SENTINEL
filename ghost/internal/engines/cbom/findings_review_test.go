// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

// Opus review (D16) of the cbom adapter.

import (
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

func activeSet(t *testing.T, suites []string, trust string) finding.Set {
	t.Helper()
	ep := Endpoint{Source: SourceActive, Target: "a.test", Address: "192.0.2.1", Port: 443, SNI: "a.test", Reachable: true,
		Protocols: []ProtocolResult{{Version: "TLS 1.2", Accepted: true, CipherSuites: suites}, {Version: "TLS 1.3", Accepted: true}},
		Trust:     trust, HostnameMatch: "yes"}
	raw, err := buildReport("L2", []Endpoint{ep}, Basis{ReferenceYear: 2026, HorizonYear: 2035}, time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC), Version).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	b, err := Findings(raw)
	if err != nil {
		t.Fatal(err)
	}
	s, err := finding.NewSet(finding.Source{Engine: Name, Technique: TechniqueActive, Targets: []string{"a.test"}, Basis: finding.Digest("x")}, b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// FQ-R1: removing one weak suite out of two leaves the weakness in place;
// the identity was the list of suites, so a partial fix showed as "gone".
// Likewise a reworded trust failure is the same weakness.
func TestPartialFixIsNotAFix(t *testing.T) {
	before := activeSet(t, []string{"TLS_ECDHE_RSA_WITH_RC4_128_SHA", "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_AES_128_GCM_SHA256"},
		"untrusted: x509: certificate signed by unknown authority")
	after := activeSet(t, []string{"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", "TLS_RSA_WITH_AES_256_GCM_SHA384"},
		"untrusted: x509: certificate has expired")
	c, err := finding.Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Gone) != 0 || len(c.New) != 0 || len(c.Unchanged) != 3 {
		t.Fatalf("gone %+v new %+v unchanged %d", c.Gone, c.New, len(c.Unchanged))
	}
	// The real fix still shows.
	c, _ = finding.Compare(before, activeSet(t, []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}, "trusted"))
	if len(c.Gone) != 3 {
		t.Fatalf("fix not seen: %+v", c)
	}
}

// The key of certificate findings is the certificate: a subject that
// imitates the reference format cannot merge two certificates.
func TestCertKeyIsTheCertificate(t *testing.T) {
	if certKey("leaf CN=x (sha256 0000000000000000): not after 2026") != "leaf CN=x (sha256 0000000000000000)" {
		t.Fatal(certKey("leaf CN=x (sha256 0000000000000000): not after 2026"))
	}
	k := certKey("leaf CN=a (sha256 1111111111111111) (sha256 2222222222222222): RSA 1024 bits")
	if k != "leaf CN=a (sha256 1111111111111111) (sha256 2222222222222222)" {
		t.Fatal(k)
	}
}
