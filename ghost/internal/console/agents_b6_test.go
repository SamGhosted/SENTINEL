// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestRenewAndRevoke (B6): an agent renews with its current certificate;
// once revoked it can no longer renew, and a new enrollment gives it a
// certificate issued after the revocation.
func TestRenewAndRevoke(t *testing.T) {
	w, err := OpenWorkspace(t.TempDir(), "Labo")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	blueCA := filepath.Join(t.TempDir(), "ca.crt")
	_ = os.WriteFile(blueCA, []byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), 0o600)
	cfg := AgentsConfig{BlueURL: "https://ghost:6515/v1/agent/events", BlueCA: blueCA}
	now := time.Now().UTC()
	parse := func(s string) *x509.Certificate {
		blk, _ := pem.Decode([]byte(s))
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	tok, _ := w.NewEnrollToken("sam", "pc-1", now)
	out, err := w.Enroll(cfg, EnrollRequest{Token: tok, CSR: csrPEM(t, "x")}, now)
	if err != nil {
		t.Fatal(err)
	}
	cur := parse(out.Certificate)
	if d := cur.NotAfter.Sub(now); d > 8*24*time.Hour {
		t.Fatalf("certificate not short-lived: %v", d)
	}
	later := now.Add(5 * 24 * time.Hour)
	crt, err := w.RenewAgent(cfg, []*x509.Certificate{cur}, csrPEM(t, "y"), later)
	if err != nil {
		t.Fatal(err)
	}
	next := parse(crt)
	if next.DNSNames[0] != "pc-1" || !next.NotAfter.After(cur.NotAfter) {
		t.Fatalf("renewed: %v %v", next.DNSNames, next.NotAfter)
	}
	if _, err := w.RenewAgent(cfg, []*x509.Certificate{cur}, csrPEM(t, "y"), now.Add(8*24*time.Hour)); err == nil {
		t.Fatal("expired certificate renewed")
	}
	if err := w.RevokeAgent("sam", "pc-1", "poste perdu", later.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := w.RenewAgent(cfg, []*x509.Certificate{next}, csrPEM(t, "z"), later.Add(2*time.Minute)); err == nil {
		t.Fatal("revoked agent renewed")
	}
	tok2, _ := w.NewEnrollToken("sam", "pc-1", later.Add(3*time.Minute))
	out2, err := w.Enroll(cfg, EnrollRequest{Token: tok2, CSR: csrPEM(t, "x")}, later.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	rev, _ := w.AgentRevocations()
	if !parse(out2.Certificate).NotBefore.After(rev["pc-1"]) {
		t.Fatal("new certificate predates the revocation")
	}
}
