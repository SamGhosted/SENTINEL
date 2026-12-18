// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

var t0 = time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)

func selfSigned(t testing.TB, name string, notAfter time.Time, sigAlg x509.SignatureAlgorithm) (*x509.Certificate, string) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: t0.Add(-time.Hour), NotAfter: notAfter, SignatureAlgorithm: sigAlg,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestParseChainPEMRefusesKeyMaterial(t *testing.T) {
	_, good := selfSigned(t, "a.test", t0.Add(time.Hour), 0)
	if _, err := ParseChainPEM(good); err != nil {
		t.Fatal(err)
	}
	key := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}))
	for name, in := range map[string]string{
		"private key": good + key, "empty": "", "garbage": "not pem", "trailing": good + "junk",
		"too big": strings.Repeat("A", maxPEMBytes+1),
	} {
		if _, err := ParseChainPEM(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDescribeCertAndExpiry(t *testing.T) {
	c, _ := selfSigned(t, "a.test", t0.Add(10*24*time.Hour+time.Hour), 0)
	d := describeCert(c, "leaf", t0)
	if d.DaysRemaining != 10 || d.PublicKeyAlgorithm != "ECDSA" || d.KeyBits != 256 || d.Curve != "P-256" || !d.SelfSigned {
		t.Fatalf("%+v", d)
	}
	if got := describeCert(c, "leaf", t0.Add(30*24*time.Hour)).DaysRemaining; got >= 0 {
		t.Fatalf("expired certificate has %d days", got)
	}
}

func TestFindings(t *testing.T) {
	sha1c, _ := selfSigned(t, "old.test", t0.Add(5*24*time.Hour), x509.ECDSAWithSHA1)
	ep := Endpoint{
		Source: SourceActive, Target: "old.test", Address: "192.0.2.5", Port: 443, Reachable: true,
		Protocols: []ProtocolResult{
			{Version: "TLS 1.0", Accepted: true, CipherSuites: []string{"TLS_RSA_WITH_3DES_EDE_CBC_SHA"}},
			{Version: "TLS 1.2", Accepted: true, CipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}},
		},
		Chain: describeChain([]*x509.Certificate{sha1c}, t0), Trust: "untrusted: x", HostnameMatch: "no",
	}
	got := map[string]bool{}
	for _, f := range findingsFor([]Endpoint{ep}) {
		got[f.ID] = true
	}
	for _, id := range []string{"CBOM-TLS-OBSOLETE", "CBOM-SUITE-WEAK", "CBOM-SUITE-NOFS", "CBOM-TLS-NO13",
		"CBOM-CERT-EXPIRING", "CBOM-SIG-WEAK", "CBOM-CERT-UNTRUSTED", "CBOM-CERT-HOSTNAME"} {
		if !got[id] {
			t.Errorf("missing %s", id)
		}
	}
	// A clean endpoint has none.
	clean := Endpoint{Source: SourceActive, Target: "ok.test", Reachable: true, Trust: "trusted", HostnameMatch: "yes",
		Protocols: []ProtocolResult{{Version: "TLS 1.3", Accepted: true}}}
	if f := findingsFor([]Endpoint{clean}); len(f) != 0 {
		t.Fatalf("%+v", f)
	}
}

func TestPlanPriorityFollowsDataLifetime(t *testing.T) {
	c, _ := selfSigned(t, "a.test", t0.Add(60*24*time.Hour), 0)
	ep := Endpoint{
		Source: SourceActive, Target: "a.test", Address: "192.0.2.5", Port: 443, Reachable: true,
		DefaultGroup: "X25519", Chain: describeChain([]*x509.Certificate{c}, t0),
		Protocols: []ProtocolResult{{Version: "TLS 1.2", Accepted: true}},
	}
	basis := func(life, mig int) Basis {
		return Basis{ReferenceYear: 2026, HorizonYear: DefaultHorizonYear, DataLifetimeYears: life, MigrationYears: mig}
	}
	long := makePlan([]Endpoint{ep}, basis(10, 3))
	if !long.Basis.ExposedToHarvest || long.Items[0].ID != "PQ-KEX-1" || long.Items[0].Priority != "P1" {
		t.Fatalf("%+v", long.Items[0])
	}
	if !strings.Contains(long.Items[0].Actions[0], "Enable TLS 1.3 first") {
		t.Fatalf("TLS 1.3 prerequisite missing: %v", long.Items[0].Actions)
	}
	short := makePlan([]Endpoint{ep}, basis(2, 2))
	if short.Basis.ExposedToHarvest || short.Items[0].Priority != "P2" {
		t.Fatalf("%+v", short.Items[0])
	}
	// A short-lived leaf certificate is P3; it is the only authentication item here.
	last := short.Items[len(short.Items)-1]
	if last.ID != "PQ-AUTH-LEAF" || last.Priority != "P3" {
		t.Fatalf("%+v", last)
	}
	// Already hybrid: no key-establishment item.
	ep.PQHybrid = true
	for _, it := range makePlan([]Endpoint{ep}, basis(10, 3)).Items {
		if it.Category == "key-establishment" {
			t.Fatalf("%+v", it)
		}
	}
	// A published certificate says nothing about key exchange.
	pub := Endpoint{Source: SourcePublished, Target: "a.test", Chain: ep.Chain}
	for _, it := range makePlan([]Endpoint{pub}, basis(10, 3)).Items {
		if it.Category == "key-establishment" {
			t.Fatalf("%+v", it)
		}
	}
}

func TestReportIsDeterministic(t *testing.T) {
	c, _ := selfSigned(t, "a.test", t0.Add(60*24*time.Hour), 0)
	mk := func(order bool) []byte {
		eps := []Endpoint{
			{Source: SourceActive, Target: "a.test", Address: "192.0.2.5", Port: 443, Reachable: true, Chain: describeChain([]*x509.Certificate{c}, t0)},
			{Source: SourceActive, Target: "a.test", Address: "192.0.2.5", Port: 8443, Reachable: true, Chain: describeChain([]*x509.Certificate{c}, t0)},
		}
		if order {
			eps[0], eps[1] = eps[1], eps[0]
		}
		b, err := buildReport("L2", eps, Basis{ReferenceYear: 2026, HorizonYear: 2035, DataLifetimeYears: 5, MigrationYears: 3}, t0, Version).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if string(mk(false)) != string(mk(true)) {
		t.Fatal("report depends on input order")
	}
}

func TestBasisValidation(t *testing.T) {
	e := New(Config{Clock: fixedClock{t0}})
	for _, bad := range []string{"-1", "abc", "101", ""} {
		if _, err := e.basis(map[string]string{ParamDataLifetime: bad}); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	b, err := e.basis(map[string]string{ParamDataLifetime: "7"})
	if err != nil || b.DataLifetimeYears != 7 || b.LifetimeAssumed || !b.MigrationAssumed || b.ReferenceYear != 2026 {
		t.Fatalf("%+v %v", b, err)
	}
}

type fixedClock struct{ t time.Time }

func (c fixedClock) Now() time.Time { return c.t }

func TestPlanDeclaresLevels(t *testing.T) {
	e := New(Config{Clock: fixedClock{t0}})
	_, pemData := selfSigned(t, "a.test", t0.Add(time.Hour), 0)
	reqs, err := e.Plan(context.Background(), orchestrator.Objective{MandateID: "m", RequestedBy: "alice", Targets: []string{"a.test", "b.test"}})
	if err != nil || len(reqs) != 2 || reqs[0].Level != model.L2 || reqs[0].Technique != TechniqueActive || reqs[0].ID == reqs[1].ID || reqs[0].Params["rate_rps"] == "" {
		t.Fatalf("%+v %v", reqs, err)
	}
	reqs, err = e.Plan(context.Background(), orchestrator.Objective{MandateID: "m", RequestedBy: "alice", Targets: []string{"a.test"},
		Params: map[string]string{ParamCertificatePEM: pemData}})
	if err != nil || reqs[0].Level != model.L1 || reqs[0].Technique != TechniquePublished {
		t.Fatalf("%+v %v", reqs, err)
	}
	if _, err := e.Plan(context.Background(), orchestrator.Objective{}); err == nil {
		t.Fatal("empty objective accepted")
	}
	// The declared levels are the catalog's.
	for _, tq := range e.Describe().Techniques {
		if Catalog()[tq.Name].MinLevel != tq.MinLevel {
			t.Fatalf("%s: description and catalog disagree", tq.Name)
		}
	}
}

// Fail closed: active inventory without an egress controller, with a token
// for another request, or at a level below L2, does nothing.
func TestExecuteFailsClosed(t *testing.T) {
	e := New(Config{Clock: fixedClock{t0}})
	req := model.ActionRequest{ID: "r", Engine: Name, Technique: TechniqueActive, Level: model.L2, Targets: []string{"a.test"}}
	tok := model.ExecutionToken{RequestID: "r", RequestDigest: req.Digest(), Addresses: []string{"192.0.2.5"}, Ports: []int{443}, Protocols: []string{"tcp"}}
	if _, err := e.Execute(context.Background(), tok, req); err == nil || !strings.Contains(err.Error(), "no egress") {
		t.Fatalf("no egress controller: %v", err)
	}
	req.Level = model.L1
	tok.RequestDigest = req.Digest()
	if _, err := e.Execute(context.Background(), tok, req); err == nil {
		t.Fatal("active inventory at L1 accepted")
	}
	req.Level, req.Targets = model.L2, []string{"a.test", "b.test"}
	if _, err := e.Execute(context.Background(), tok, req); err == nil {
		t.Fatal("two targets in one request accepted")
	}
	req.Technique, req.Targets = "nope", []string{"a.test"}
	if _, err := e.Execute(context.Background(), tok, req); err == nil {
		t.Fatal("unknown technique accepted")
	}
}

// The engine never reaches the network by itself: its sources contain no
// dial, listen, lookup or HTTP call. Connections only come from the
// egress session.
func TestNoDirectNetworkAccess(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"net.Dial", "net.Listen", "net.Lookup", "net.Resolver", "net/http", "tls.Dial", "net.DefaultResolver"} {
			if strings.Contains(string(b), bad) {
				t.Errorf("%s uses %s", f, bad)
			}
		}
	}
}
