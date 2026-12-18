// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func csrPEM(t *testing.T, cn string) string {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
}

// The identity of the certificate comes from the token, not from the
// request; an expired token is refused; the certificate is for client
// authentication, signed by the agents' authority.
func TestEnrollIdentityAndExpiry(t *testing.T) {
	w, err := OpenWorkspace(t.TempDir(), "Labo")
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	blueCA := filepath.Join(t.TempDir(), "ca.crt")
	_ = os.WriteFile(blueCA, []byte("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"), 0o600)
	cfg := AgentsConfig{BlueURL: "https://ghost:6515/v1/agent/events", BlueCA: blueCA}
	now := time.Now().UTC()

	old, _ := w.NewEnrollToken("sam", "pc-1", now.Add(-25*time.Hour))
	if _, err := w.Enroll(cfg, EnrollRequest{Token: old, CSR: csrPEM(t, "x")}, now); err == nil {
		t.Fatal("expired token accepted")
	}
	tok, _ := w.NewEnrollToken("sam", "pc-2", now)
	if _, err := w.Enroll(cfg, EnrollRequest{Token: tok, CSR: "not a csr"}, now); err == nil {
		t.Fatal("bad request accepted")
	}
	out, err := w.Enroll(cfg, EnrollRequest{Token: tok, CSR: csrPEM(t, "domain-admin")}, now)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode([]byte(out.Certificate))
	cert, _ := x509.ParseCertificate(blk.Bytes)
	if cert.Subject.CommonName != "pc-2" || len(cert.DNSNames) != 1 || cert.DNSNames[0] != "pc-2" || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("%+v", cert.Subject)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM([]byte(out.AgentsCA))
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.NewEnrollToken("sam", "PC Compta", now); err == nil || !strings.Contains(err.Error(), "nom d'agent") {
		t.Fatalf("bad name: %v", err)
	}
}
