// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package trust

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func leaf(t *testing.T, ca kc, name string, days int) *x509.Certificate {
	return mk(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Duration(days) * 24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, CRLDistributionPoints: []string{"http://crl.lab/ca.crl"}}, &ca).cert
}

func TestB29Book(t *testing.T) {
	ca := root(t, "Lab CA")
	dir := t.TempDir()
	old := leaf(t, ca, "api.lab.local", 5)
	write := func(name string, certs ...*x509.Certificate) {
		var b []byte
		for _, c := range certs {
			b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
		}
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalECPrivateKey(k)
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})...)
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("api.pem", old, ca.cert)
	write("api-copy.crt", old)
	_ = os.WriteFile(filepath.Join(dir, "notes.txt"), []byte("x"), 0o600)

	scan, err := ScanFiles(dir)
	if err != nil || len(scan) != 3 {
		t.Fatalf("%d %v", len(scan), err)
	}
	for _, ci := range scan {
		if ci.Subject == "api.lab.local" && (len(ci.Usages) != 1 || ci.Usages[0] != "server" || len(ci.CRL) != 1) {
			t.Fatalf("%+v", ci)
		}
	}
	b, _ := OpenBook(filepath.Join(dir, "none.json"))
	b.Owners["lab.local"] = "équipe plateforme"
	if r := b.Update(scan, time.Now()); len(r) != 0 {
		t.Fatal("renewal on first scan")
	}
	due := b.Review(time.Now())
	var api *Due
	for i := range due {
		if due[i].Subject == "api.lab.local" {
			api = &due[i]
		}
	}
	if api == nil || api.Owner != "équipe plateforme" || len(api.Locations) != 2 || api.DaysLeft > 5 {
		t.Fatalf("%+v", due)
	}
	rules := map[string]bool{}
	for _, is := range api.Issues {
		rules[is.Rule] = true
	}
	if !rules["CERT-EXPIRES-SOON"] || !rules["CERT-SHARED"] || rules["CERT-NO-OWNER"] {
		t.Fatalf("%+v", api.Issues)
	}

	// Renewal at one location: proof recorded, the old certificate stays
	// due at the other location only.
	write("api.pem", leaf(t, ca, "api.lab.local", 60), ca.cert)
	scan, _ = ScanFiles(dir)
	r := b.Update(scan, time.Now())
	if len(r) != 1 || r[0].Old == r[0].New || !r[0].NewNotAfter.After(r[0].OldNotAfter) {
		t.Fatalf("%+v", r)
	}
	path := filepath.Join(dir, "book.json")
	if err := b.Save(path); err != nil {
		t.Fatal(err)
	}
	b2, err := OpenBook(path)
	if err != nil || len(b2.Renewals) != 1 {
		t.Fatal(err)
	}
	for _, d := range b2.Review(time.Now()) {
		if d.Subject == "api.lab.local" && d.DaysLeft <= 5 && len(d.Locations) != 1 {
			t.Fatalf("%+v", d)
		}
	}
}
