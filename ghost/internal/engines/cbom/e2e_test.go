// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/cbom"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The end-to-end test runs the production assembly (file ledger, decision
// point, orchestrator, egress controller) with the real cbom engine against
// local TLS servers. The egress controller refuses loopback, so the servers
// listen on the sandbox's TEST-NET-1 address when it exists (RFC 5737,
// 192.0.2.0/24: nothing is routed there); otherwise the test is skipped.
const (
	testHost    = "192.0.2.2"
	testRange   = "192.0.2.0/24"
	modernName  = "svc.audit.test"
	legacyName  = "legacy.audit.test"
	outsideName = "other.example.net"
)

// --- test PKI (standard library only) --------------------------------------

type pki struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	pool   *x509.CertPool
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "GHOST test CA"},
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(5 * 365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &pki{caCert: ca, caKey: key, pool: pool}
}

// leaf issues a certificate for name with the given key and validity end.
func (p *pki) leaf(t *testing.T, name string, pub, priv any, serial int64, notAfter time.Time) tls.Certificate {
	t.Helper()
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.caCert, pub, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, p.caCert.Raw}, PrivateKey: priv}
}

func chainPEM(c tls.Certificate) string {
	var b strings.Builder
	for _, der := range c.Certificate {
		b.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	return b.String()
}

// server is a TLS server that counts accepted TCP connections.
type server struct {
	port     int
	accepted atomic.Int64
}

func startServer(t *testing.T, cfg *tls.Config) *server {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s (egress refuses loopback): %v", testHost, err)
	}
	s := &server{port: ln.Addr().(*net.TCPAddr).Port}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepted.Add(1)
			go func() {
				defer c.Close()
				tc := tls.Server(c, cfg)
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				if tc.Handshake() == nil {
					_ = tc.Close()
				}
			}()
		}
	}()
	return s
}

// --- assembly ------------------------------------------------------------

type keys map[string]mandate.SignerKey

func (k keys) SignerKey(_ context.Context, org, id string) (mandate.SignerKey, error) {
	if sk, ok := k[org+"/"+id]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

type env struct {
	t      *testing.T
	a      *app.App
	eng    *cbom.Engine
	modern *server
	legacy *server
	cert   tls.Certificate // modern leaf chain, for the L1 test
}

func newEnv(t *testing.T) *env {
	t.Helper()
	now := time.Now().UTC()
	p := newPKI(t)

	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	modernCert := p.leaf(t, modernName, &ecKey.PublicKey, ecKey, 100, now.Add(300*24*time.Hour))
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	legacyCert := p.leaf(t, legacyName, &rsaKey.PublicKey, rsaKey, 200, now.Add(10*24*time.Hour))

	e := &env{t: t, cert: modernCert}
	e.modern = startServer(t, &tls.Config{Certificates: []tls.Certificate{modernCert}})
	e.legacy = startServer(t, &tls.Config{
		Certificates: []tls.Certificate{legacyCert},
		MinVersion:   tls.VersionTLS10, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, // no post-quantum hybrid
		CipherSuites: []uint16{
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA, tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
		},
	})

	pub, priv, _ := ed25519.GenerateKey(rand.Reader) // throwaway mandate-signing key
	st := policy.NewMemStore()
	for id, ident := range map[string]string{"a-modern": modernName, "a-legacy": legacyName} {
		st.PutAsset(model.Asset{ID: id, OrgID: "org1", Kind: model.AssetDomain, Identifier: ident})
	}
	st.PutAsset(model.Asset{ID: "a-net", OrgID: "org1", Kind: model.AssetIPRange, Identifier: testRange})
	for _, id := range []string{"a-modern", "a-legacy", "a-net"} {
		st.PutProof(model.OwnershipProof{AssetID: id, Method: model.ProofDNSTXT,
			VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	}
	st.AddOperator("m1", "alice")
	cbom.Register(st)

	clock := fixedClock(now)
	dir := t.TempDir()
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), Stores: st,
		MandateKeys: keys{"org1/k1": {OrgID: "org1", Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:      net.Dialer{Timeout: time.Second},
		Resolver:    policy.StaticResolver{modernName: {testHost}, legacyName: {testHost}},
		Engines: []app.EngineFactory{func(c *egress.Controller) orchestrator.Engine {
			e.eng = cbom.New(cbom.Config{Egress: c, Clock: clock, Roots: p.pool, Timeout: 2 * time.Second})
			return e.eng
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	m := model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: []string{"a-modern", "a-legacy", "a-net"}, MaxLevel: model.L2, Version: 1,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		Rules: model.RulesOfEngagement{MaxRequestsPerSecond: 200, SOCContact: "soc@client.invalid"},
	}
	sig, err := mandate.Sign(m, "officer", "k1", priv, now)
	if err != nil {
		t.Fatal(err)
	}
	m.Signatories = []model.Signature{sig}
	if err := a.Mandates.Publish(context.Background(), m, now); err != nil {
		t.Fatal(err)
	}
	return e
}

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

// submit plans through the engine, then submits each planned request.
func (e *env) submit(obj orchestrator.Objective) []orchestrator.Outcome {
	e.t.Helper()
	obj.MandateID, obj.RequestedBy = "m1", "alice"
	reqs, err := e.eng.Plan(context.Background(), obj)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []orchestrator.Outcome
	for _, r := range reqs {
		o, err := e.a.Submit(context.Background(), r)
		if err != nil {
			e.t.Fatalf("submit %s: %v", r.ID, err)
		}
		out = append(out, o)
	}
	return out
}

func decode(t *testing.T, o orchestrator.Outcome) cbom.Report {
	t.Helper()
	if o.Status != orchestrator.StatusExecuted {
		t.Fatalf("status %s, reasons %v", o.Status, o.Decision.Reasons)
	}
	var r cbom.Report
	if err := json.Unmarshal(o.Result.Evidence, &r); err != nil {
		t.Fatal(err)
	}
	return r
}

func (e *env) ledger() []audit.Entry {
	e.t.Helper()
	if err := e.a.Close(context.Background()); err != nil {
		e.t.Fatal(err)
	}
	pemData, err := os.ReadFile(e.a.PubPath)
	if err != nil {
		e.t.Fatal(err)
	}
	ks, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		e.t.Fatal(err)
	}
	var got []audit.Entry
	if _, err := audit.ReadVerified(e.a.Dir, ks, nil, func(en audit.Entry) error { got = append(got, en); return nil }); err != nil {
		e.t.Fatalf("ledger invalid: %v", err)
	}
	return got
}

func hasFinding(r cbom.Report, id string) bool {
	return slices.ContainsFunc(r.Findings, func(f cbom.Finding) bool { return f.ID == id })
}

func portParams(s *server, extra map[string]string) map[string]string {
	p := map[string]string{"ports": strconv.Itoa(s.port), "rate_rps": "40"}
	for k, v := range extra {
		p[k] = v
	}
	return p
}

// --- the test ------------------------------------------------------------

func TestEndToEnd(t *testing.T) {
	e := newEnv(t)

	// L2: modern service. Certificate, versions, suites, post-quantum hybrid.
	outs := e.submit(orchestrator.Objective{Targets: []string{modernName},
		Params: portParams(e.modern, map[string]string{cbom.ParamDataLifetime: "15", cbom.ParamRunID: "1"})})
	modern := decode(t, outs[0])
	if modern.Level != "L2" || modern.Format != cbom.ReportFormat {
		t.Fatalf("unexpected report header %+v", modern)
	}
	if len(modern.Endpoints) != 1 {
		t.Fatalf("%d endpoints", len(modern.Endpoints))
	}
	ep := modern.Endpoints[0]
	if !ep.Reachable || ep.Address != testHost || ep.Port != e.modern.port || ep.SNI != modernName {
		t.Fatalf("endpoint %+v", ep)
	}
	acc := map[string]bool{}
	for _, p := range ep.Protocols {
		acc[p.Version] = p.Accepted
	}
	if acc["TLS 1.0"] || acc["TLS 1.1"] || !acc["TLS 1.2"] || !acc["TLS 1.3"] {
		t.Fatalf("protocols %v", acc)
	}
	if !ep.PQHybrid || ep.DefaultGroup != "X25519MLKEM768" {
		t.Fatalf("expected hybrid KEM, got %q pq=%v", ep.DefaultGroup, ep.PQHybrid)
	}
	if ep.Trust != "trusted" || ep.HostnameMatch != "yes" {
		t.Fatalf("trust %q hostname %q", ep.Trust, ep.HostnameMatch)
	}
	if len(ep.Chain) != 2 || ep.Chain[0].Role != "leaf" || ep.Chain[0].PublicKeyAlgorithm != "ECDSA" ||
		ep.Chain[0].KeyBits != 256 || ep.Chain[0].DaysRemaining < 298 || ep.Chain[1].Role != "root" {
		t.Fatalf("chain %+v", ep.Chain)
	}
	for _, p := range ep.Protocols {
		if p.Version == "TLS 1.2" && !slices.Contains(p.CipherSuites, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256") {
			t.Fatalf("TLS 1.2 suites %v", p.CipherSuites)
		}
	}
	if modern.CBOM.BOMFormat != "CycloneDX" || modern.CBOM.SpecVersion != "1.6" || len(modern.CBOM.Components) == 0 {
		t.Fatalf("cbom header %+v", modern.CBOM.BOMFormat)
	}
	types := map[string]int{}
	for _, c := range modern.CBOM.Components {
		if c.Type != "cryptographic-asset" || c.CryptoProperties == nil {
			t.Fatalf("component %+v", c)
		}
		types[c.CryptoProperties.AssetType]++
	}
	if types["certificate"] != 2 || types["protocol"] != 2 || types["algorithm"] == 0 {
		t.Fatalf("component types %v", types)
	}
	// Hybrid KEM already there: no key-establishment item; authentication items remain.
	for _, it := range modern.Plan.Items {
		if it.Category == "key-establishment" {
			t.Fatalf("unexpected key-establishment item %+v", it)
		}
	}
	if len(modern.Plan.Items) == 0 || modern.Plan.Basis.DataLifetimeYears != 15 || modern.Plan.Basis.LifetimeAssumed {
		t.Fatalf("plan %+v", modern.Plan)
	}

	// L2: legacy service. Obsolete protocol, weak suites, near expiry, no
	// hybrid KEM: key establishment is priority 1 for long-lived data.
	legacy := decode(t, e.submit(orchestrator.Objective{Targets: []string{legacyName},
		Params: portParams(e.legacy, map[string]string{cbom.ParamDataLifetime: "15", cbom.ParamRunID: "1"})})[0])
	for _, id := range []string{"CBOM-TLS-OBSOLETE", "CBOM-SUITE-WEAK", "CBOM-SUITE-NOFS", "CBOM-CERT-EXPIRING"} {
		if !hasFinding(legacy, id) {
			t.Fatalf("missing finding %s in %+v", id, legacy.Findings)
		}
	}
	if legacy.Findings[0].Severity != cbom.SevHigh {
		t.Fatalf("findings not sorted by severity: %+v", legacy.Findings)
	}
	if legacy.Endpoints[0].PQHybrid {
		t.Fatal("legacy server must not offer the hybrid group")
	}
	if len(legacy.Plan.Items) == 0 || legacy.Plan.Items[0].ID != "PQ-KEX-1" || legacy.Plan.Items[0].Priority != "P1" ||
		!legacy.Plan.Basis.ExposedToHarvest {
		t.Fatalf("plan %+v", legacy.Plan)
	}
	// Same service, short-lived data: planned, not urgent.
	short := decode(t, e.submit(orchestrator.Objective{Targets: []string{legacyName},
		Params: portParams(e.legacy, map[string]string{cbom.ParamDataLifetime: "1", cbom.ParamMigrationYears: "1", cbom.ParamRunID: "2"})})[0])
	if short.Plan.Items[0].ID != "PQ-KEX-1" || short.Plan.Items[0].Priority != "P2" || short.Plan.Basis.ExposedToHarvest {
		t.Fatalf("short-lived plan %+v", short.Plan.Items[0])
	}

	// Reproducible (§13): same service, same inputs, same bytes.
	again := e.submit(orchestrator.Objective{Targets: []string{modernName},
		Params: portParams(e.modern, map[string]string{cbom.ParamDataLifetime: "15", cbom.ParamRunID: "2"})})[0]
	if string(again.Result.Evidence) != string(outs[0].Result.Evidence) {
		t.Fatal("two inventories of the same service differ")
	}

	// L1: a certificate chain already public; no connection at all.
	before := e.modern.accepted.Load()
	l1 := e.submit(orchestrator.Objective{Targets: []string{modernName},
		Params: map[string]string{cbom.ParamCertificatePEM: chainPEM(e.cert), cbom.ParamRunID: "1"}})[0]
	pub := decode(t, l1)
	if pub.Level != "L1" || l1.Decision.Outcome != model.Allow || len(pub.Endpoints[0].Chain) != 2 ||
		pub.Endpoints[0].Trust != "trusted" || len(pub.Plan.Items) == 0 {
		t.Fatalf("L1 report %+v", pub)
	}
	if e.modern.accepted.Load() != before {
		t.Fatal("the L1 analysis opened a connection")
	}

	// Out of scope: refused by the decision point, nothing runs, no connection.
	legacyBefore, modernBefore := e.legacy.accepted.Load(), e.modern.accepted.Load()
	for _, target := range []string{outsideName, "192.0.3.9"} {
		o := e.submit(orchestrator.Objective{Targets: []string{target}, Params: map[string]string{"ports": "443", cbom.ParamRunID: "1"}})[0]
		if o.Status != orchestrator.StatusDenied || o.Decision.Outcome != model.Deny || len(o.Result.Evidence) != 0 {
			t.Fatalf("%s: %+v", target, o)
		}
	}
	if e.legacy.accepted.Load() != legacyBefore || e.modern.accepted.Load() != modernBefore {
		t.Fatal("a refused request reached a server")
	}

	// The ledger: every step, in order, journaled before the result; public
	// material only.
	entries := e.ledger()
	var activeReq string
	for _, en := range entries {
		if en.Event.Kind == "execution.finish" && strings.Contains(en.Event.Data["summary"], "cbom L2") {
			activeReq = en.Event.RequestID
			break
		}
	}
	if activeReq == "" {
		t.Fatal("no cbom L2 execution in the ledger")
	}
	var ks []string
	connects := 0
	for _, en := range entries {
		if en.Event.RequestID != activeReq {
			continue
		}
		ks = append(ks, en.Event.Kind)
		if en.Event.Kind == "egress.connect" {
			connects++
		}
	}
	prev := -1
	for _, k := range []string{"request.received", "decision", "token.issued", "execution.start", "egress.session.opened", "egress.connect", "egress.session.closed", "execution.finish"} {
		i := slices.Index(ks, k)
		if i <= prev {
			t.Fatalf("%q missing or out of order in %v", k, ks)
		}
		prev = i
	}
	if connects < 20 {
		t.Fatalf("expected the handshakes to be journaled one by one, got %d", connects)
	}
	for _, en := range entries {
		for k, v := range en.Event.Data {
			if strings.Contains(v, "BEGIN") || strings.Contains(v, "PRIVATE") {
				t.Fatalf("key or certificate material in the ledger: %s=%q", k, v)
			}
		}
		if en.Event.Kind == "execution.finish" && en.Event.RequestID == activeReq {
			sum := sha256.Sum256(outs[0].Result.Evidence)
			if en.Event.Data["evidence_sha256"] != hex.EncodeToString(sum[:]) {
				t.Fatal("the ledger does not bind the evidence it released")
			}
		}
	}
	denied := 0
	for _, en := range entries {
		if en.Event.Kind == "request.denied" {
			denied++
		}
	}
	if denied != 2 {
		t.Fatalf("%d denials journaled, want 2", denied)
	}
}
