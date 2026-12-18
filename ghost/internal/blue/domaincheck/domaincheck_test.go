// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package domaincheck

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

type fake struct {
	txt     map[string][]string
	mx      bool
	hosts   map[string]bool
	blocked bool // the network refuses TXT and MX queries
}

var errNotFound = &net.DNSError{Err: "no such host", IsNotFound: true}

func (f fake) LookupTXT(_ context.Context, n string) ([]string, error) {
	if f.blocked || len(f.txt[n]) == 0 {
		return nil, errNotFound
	}
	return f.txt[n], nil
}
func (f fake) LookupMX(_ context.Context, n string) ([]*net.MX, error) {
	if f.mx && !f.blocked {
		return []*net.MX{{Host: "mx." + n, Pref: 10}}, nil
	}
	return nil, errNotFound
}
func (f fake) LookupHost(_ context.Context, h string) ([]string, error) {
	if f.hosts[h] {
		return []string{"192.0.2.1"}, nil
	}
	return nil, errors.New("no such host")
}

var now = time.Date(2026, 11, 23, 10, 0, 0, 0, time.UTC)

func cert(t *testing.T, host string, notAfter time.Time) *x509.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: now.Add(-time.Hour), NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c
}

func byID(r Report) map[string]Check {
	m := map[string]Check{}
	for _, c := range r.Checks {
		if _, ok := m[c.ID]; !ok {
			m[c.ID] = c
		}
	}
	return m
}

func TestWeakDomain(t *testing.T) {
	f := fake{txt: map[string][]string{"exemple.fr": {"v=spf1 include:_spf.example.net ?all"}, "_dmarc.exemple.fr": {"v=DMARC1; p=none"}},
		mx: true, hosts: map[string]bool{"exemple.com": true, "exemp1e.fr": true}}
	r, err := Run(context.Background(), "Exemple.FR.", Options{Resolver: f, Now: now,
		Cert: func(_ context.Context, h string) (*x509.Certificate, error) {
			return cert(t, h, now.Add(10*24*time.Hour)), nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	m := byID(r)
	if m["MAIL-SPF"].Level != High || m["MAIL-DMARC"].Level != Medium || m["MAIL-MTA-STS"].Level != Low || m["WEB-CERT"].Level != High || r.EmailOK {
		t.Fatalf("%+v", m)
	}
	if len(r.Lookalikes) != 2 || !strings.Contains(m["BRAND-LOOKALIKE"].Observed, "exemp1e.fr") {
		t.Fatal(r.Lookalikes)
	}
}

func TestStrongDomain(t *testing.T) {
	f := fake{txt: map[string][]string{"exemple.fr": {"v=spf1 mx -all"}, "_dmarc.exemple.fr": {"v=DMARC1; p=reject; rua=mailto:d@exemple.fr"},
		"_mta-sts.exemple.fr": {"v=STSv1; id=1"}}, mx: true}
	r, _ := Run(context.Background(), "exemple.fr", Options{Resolver: f, Now: now,
		Cert: func(_ context.Context, h string) (*x509.Certificate, error) {
			return cert(t, h, now.Add(80*24*time.Hour)), nil
		}})
	for _, c := range r.Checks {
		if c.Level != OK {
			t.Errorf("%+v", c)
		}
	}
	if !r.EmailOK {
		t.Error("email should be ok")
	}
}

func TestVariants(t *testing.T) {
	v := Variants("ghost.fr")
	has := map[string]bool{}
	for _, x := range v {
		has[x] = true
	}
	for _, w := range []string{"gost.fr", "ghsot.fr", "gh0st.fr", "ghost.com", "g-host.fr"} {
		if !has[w] {
			t.Errorf("missing %s", w)
		}
	}
	if has["ghost.fr"] {
		t.Error("contains itself")
	}
}

func TestRejectsBadDomain(t *testing.T) {
	for _, d := range []string{"localhost", "exa mple.fr", "exämple.fr"} {
		if _, err := Run(context.Background(), d, Options{Resolver: fake{}, Now: now}); err == nil {
			t.Error(d)
		}
	}
}

// A network that blocks TXT and MX must not make the domain look unprotected.
func TestBlockedDNSIsNotAbsence(t *testing.T) {
	r, err := Run(context.Background(), "exemple.fr", Options{Resolver: fake{blocked: true}, Now: now})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Checks {
		if c.ID == "MAIL-SPF" || c.ID == "MAIL-DMARC" {
			t.Fatalf("assessed on a blocked network: %+v", c)
		}
	}
	if byID(r)["MAIL-DNS"].Level != Info {
		t.Fatal(r.Checks)
	}
}
