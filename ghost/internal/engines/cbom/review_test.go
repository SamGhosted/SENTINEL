// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cbom

// Tests added by the Opus review (D16). Each one reproduces a weakness found
// in the first version of the engine, then guards its correction.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// --- in-memory transport: no socket at all --------------------------------

// pipeDialer stands for the egress session: every dial returns one end of a
// net.Pipe whose other end is served by serve.
type pipeDialer struct {
	serve func(net.Conn)
	err   error                   // returned by DialContext when set
	wrap  func(net.Conn) net.Conn // wraps the client end when set
	dials atomic.Int64
}

func (d *pipeDialer) DialContext(_ context.Context, _, _ string) (net.Conn, error) {
	d.dials.Add(1)
	if d.err != nil {
		return nil, d.err
	}
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		d.serve(s)
	}()
	if d.wrap != nil {
		return d.wrap(c), nil
	}
	return c, nil
}

func tlsServe(cfg *tls.Config) func(net.Conn) {
	return func(s net.Conn) {
		_ = s.SetDeadline(time.Now().Add(5 * time.Second))
		tc := tls.Server(s, cfg)
		if tc.Handshake() == nil {
			_ = tc.Close()
		}
	}
}

func testProber(d dialer, timeout time.Duration) *prober {
	return &prober{d: d, pace: func(context.Context) error { return nil }, timeout: timeout, now: t0, budget: defaultMaxConnections}
}

// issued returns a TLS certificate for name, signed by a throwaway CA, with
// the CA certificate appended extra times.
func issued(t *testing.T, name string, dnsNames []string, org string, extraCA int) tls.Certificate {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "review CA"},
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	subj := pkix.Name{CommonName: name}
	if org != "" {
		subj.Organization = []string{org}
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: subj, DNSNames: append([]string{name}, dnsNames...),
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(200 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	chain := [][]byte{der}
	for i := 0; i <= extraCA; i++ {
		chain = append(chain, caDER)
	}
	return tls.Certificate{Certificate: chain, PrivateKey: key}
}

// --- CBOM-R1: key material hidden around PEM blocks ---------------------

// pem.Decode skips any text before a block and any block it cannot parse.
// The first version therefore accepted (and carried in the request, hence
// in the evidence and the request digest) text or a damaged key block placed
// before or between certificates.
func TestReviewPEMAcceptsOnlyCertificates(t *testing.T) {
	_, good := selfSigned(t, "a.test", t0.Add(time.Hour), 0)
	c, _ := selfSigned(t, "a.test", t0.Add(time.Hour), 0)
	withHeader := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Comment": "SECRETVALUE"}, Bytes: c.Raw}))
	for name, in := range map[string]string{
		"leading text":         "SECRETVALUE\n" + good,
		"text between blocks":  good + "SECRETVALUE\n" + good,
		"damaged block before": "-----BEGIN SECRETVALUE-----\n!!!!\n-----END SECRETVALUE-----\n" + good,
		"damaged block after":  good + "-----BEGIN SECRETVALUE-----\n!!!!\n-----END SECRETVALUE-----\n",
		"damaged key before":   "-----BEGIN RSA PRIVATE KEY-----\n!!!!\n-----END RSA PRIVATE KEY-----\n" + good,
		"key marker as text":   good + "private key follows",
		"header":               withHeader,
		"other block":          good + string(pem.EncodeToMemory(&pem.Block{Type: "SECRETVALUE", Bytes: []byte("x")})),
		"too many":             strings.Repeat(good, maxChain+1),
	} {
		_, err := ParseChainPEM(in)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), "SECRETVALUE") {
			t.Errorf("%s: the error echoes the input: %v", name, err)
		}
	}
	// White space around and between blocks stays accepted.
	if certs, err := ParseChainPEM("\n  " + good + "\r\n\n" + good + "\n"); err != nil || len(certs) != 2 {
		t.Fatalf("%v %d", err, len(certs))
	}
}

// --- CBOM-R2: an invalid token was recorded as an unreachable service ----

// The egress session refuses with ErrTokenInvalid once the token no longer
// verifies (expired, for example). The first version did not treat that
// refusal as fatal: it kept dialing and reported "not reachable", a false
// observation, instead of stopping.
func TestReviewTokenInvalidStopsExecution(t *testing.T) {
	d := &pipeDialer{err: fmt.Errorf("%w: expired", egress.ErrTokenInvalid)}
	_, err := testProber(d, time.Second).inventoryEndpoint(context.Background(), "a.test", "192.0.2.5", 443, "a.test")
	if !errors.Is(err, errFatal) {
		t.Fatalf("err = %v, want errFatal", err)
	}
	if n := d.dials.Load(); n != 1 {
		t.Fatalf("%d dials after a refusal, want 1", n)
	}
}

// endedConn fails every read the way the egress session does once it has
// ended (kill switch, expiry) while a handshake is in progress.
type endedConn struct{ net.Conn }

func (endedConn) Read([]byte) (int, error) {
	return 0, fmt.Errorf("%w: token expired", egress.ErrSessionEnded)
}

func TestReviewSessionEndDuringHandshakeStopsExecution(t *testing.T) {
	d := &pipeDialer{serve: func(s net.Conn) { _, _ = s.Read(make([]byte, 4096)) },
		wrap: func(c net.Conn) net.Conn { return endedConn{c} }}
	_, err := testProber(d, time.Second).inventoryEndpoint(context.Background(), "a.test", "192.0.2.5", 443, "a.test")
	if !errors.Is(err, errFatal) || d.dials.Load() != 1 {
		t.Fatalf("err = %v after %d dial(s), want errFatal after 1", err, d.dials.Load())
	}
}

// --- CBOM-R3: token not bound to the request digest ----------------------

// The first version only compared the token's request identifier: a request
// whose parameters were changed after the decision still ran under the
// token. The token carries the digest the decision point evaluated.
func TestReviewTokenBoundToDigest(t *testing.T) {
	_, pemData := selfSigned(t, "a.test", t0.Add(time.Hour), 0)
	e := New(Config{Clock: fixedClock{t0}})
	req := model.ActionRequest{ID: "r", Engine: Name, Technique: TechniquePublished, Level: model.L1,
		Targets: []string{"a.test"}, Params: map[string]string{ParamCertificatePEM: pemData, ParamDataLifetime: "2"}}
	tok := model.ExecutionToken{RequestID: "r", RequestDigest: req.Digest(), Ports: []int{443}, Protocols: []string{"tcp"}}
	if _, err := e.Execute(context.Background(), tok, req); err != nil {
		t.Fatal(err)
	}
	changed := req
	changed.Params = map[string]string{ParamCertificatePEM: pemData, ParamDataLifetime: "40"}
	if _, err := e.Execute(context.Background(), tok, changed); err == nil {
		t.Fatal("a request changed after the decision ran under its token")
	}
}

// --- CBOM-R4: server name outside the authorized target ------------------

// Params["sni"] was free: at an authorized address it made the engine
// inventory a virtual host (possibly another organisation's) that the
// decision point never evaluated (§4.4).
func TestReviewServerNameIsTheTarget(t *testing.T) {
	e := New(Config{Clock: fixedClock{t0}})
	obj := func(target, sni string) orchestrator.Objective {
		return orchestrator.Objective{MandateID: "m", RequestedBy: "alice", Targets: []string{target},
			Params: map[string]string{ParamSNI: sni}}
	}
	for _, o := range []orchestrator.Objective{obj("a.test", "other.example"), obj("192.0.2.5", "other.example"),
		obj("192.0.2.0/24", "a.test")} {
		if _, err := e.Plan(context.Background(), o); err == nil {
			t.Errorf("planned %v with sni %q", o.Targets, o.Params[ParamSNI])
		}
	}
	if _, err := e.Plan(context.Background(), obj("A.test.", "a.test")); err != nil {
		t.Fatalf("sni equal to the target refused: %v", err)
	}
	// Execute checks it too: a request built without Plan.
	req := model.ActionRequest{ID: "r", Engine: Name, Technique: TechniqueActive, Level: model.L2,
		Targets: []string{"192.0.2.5"}, Params: map[string]string{ParamSNI: "other.example"}}
	tok := model.ExecutionToken{RequestID: "r", RequestDigest: req.Digest(), Addresses: []string{"192.0.2.5"}, Ports: []int{443}, Protocols: []string{"tcp"}}
	if _, err := e.Execute(context.Background(), tok, req); err == nil || !strings.Contains(err.Error(), ParamSNI) {
		t.Fatalf("Execute: %v", err)
	}
}

// --- CBOM-R5: one published chain attributed to several targets ----------

func TestReviewPublishedChainHasOneTarget(t *testing.T) {
	_, pemData := selfSigned(t, "a.test", t0.Add(time.Hour), 0)
	e := New(Config{Clock: fixedClock{t0}})
	_, err := e.Plan(context.Background(), orchestrator.Objective{MandateID: "m", RequestedBy: "alice",
		Targets: []string{"a.test", "b.test"}, Params: map[string]string{ParamCertificatePEM: pemData}})
	if err == nil {
		t.Fatal("one published chain planned for two targets")
	}
	// An empty certificate_pem is not silently turned into active probing.
	if _, err := e.Plan(context.Background(), orchestrator.Objective{MandateID: "m", RequestedBy: "alice",
		Targets: []string{"a.test"}, Params: map[string]string{ParamCertificatePEM: ""}}); err == nil {
		t.Fatal("empty certificate_pem planned (as L2)")
	}
}

// --- CBOM-R6: hostile servers ---------------------------------------------

// The remote service is not trusted: garbage, silence, an enormous chain or
// oversized names must give a bounded report, never a crash or an unbounded
// one.
func TestReviewHostileServers(t *testing.T) {
	ctx := context.Background()

	t.Run("garbage", func(t *testing.T) {
		d := &pipeDialer{serve: func(s net.Conn) {
			buf := make([]byte, 1024)
			_, _ = rand.Read(buf)
			_ = s.SetDeadline(time.Now().Add(time.Second))
			_, _ = s.Write(append([]byte{0x16, 0x03, 0x03, 0xff, 0xff}, buf...))
		}}
		ep, err := testProber(d, time.Second).inventoryEndpoint(ctx, "a.test", "192.0.2.5", 443, "a.test")
		if err != nil || ep.Reachable || len(ep.Notes) == 0 {
			t.Fatalf("%+v %v", ep, err)
		}
		for _, n := range ep.Notes {
			if len(n) > 300 {
				t.Fatalf("unbounded note %q", n)
			}
		}
	})

	t.Run("silence", func(t *testing.T) {
		d := &pipeDialer{serve: func(s net.Conn) { _, _ = s.Read(make([]byte, 1)) }}
		start := time.Now()
		ep, err := testProber(d, 50*time.Millisecond).inventoryEndpoint(ctx, "a.test", "192.0.2.5", 443, "a.test")
		if err != nil || ep.Reachable {
			t.Fatalf("%+v %v", ep, err)
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("timeouts not applied")
		}
	})

	t.Run("enormous chain and names", func(t *testing.T) {
		names := make([]string, 3000)
		for i := range names {
			names[i] = fmt.Sprintf("n%04d.a.test", i)
		}
		cert := issued(t, "a.test", names, strings.Repeat("O", 5000), 30)
		d := &pipeDialer{serve: tlsServe(&tls.Config{Certificates: []tls.Certificate{cert}})}
		ep, err := testProber(d, 2*time.Second).inventoryEndpoint(ctx, "a.test", "192.0.2.5", 443, "a.test")
		if err != nil || !ep.Reachable {
			t.Fatalf("%+v %v", ep, err)
		}
		if len(ep.Chain) != maxChain || !strings.Contains(strings.Join(ep.Notes, " "), "only the first") {
			t.Fatalf("chain of %d, notes %v", len(ep.Chain), ep.Notes)
		}
		leaf := ep.Chain[0]
		if len(leaf.DNSNames) != maxDNSNames || leaf.DNSNamesTotal != 3001 || len(leaf.Subject) > maxField+len("…") {
			t.Fatalf("names %d/%d, subject %d bytes", len(leaf.DNSNames), leaf.DNSNamesTotal, len(leaf.Subject))
		}
		rep := buildReport("L2", []Endpoint{ep}, Basis{ReferenceYear: 2026, HorizonYear: 2035}, t0, Version)
		if b, err := rep.Marshal(); err != nil || len(b) > 1<<20 {
			t.Fatalf("report %d bytes, %v", len(b), err)
		}
	})
}

// --- CBOM-R7: connection budget --------------------------------------------

// The first version stopped the whole execution, losing every observation,
// when the token held more endpoints than the connection budget allows.
func TestReviewBudgetKeepsWhatWasObserved(t *testing.T) {
	cert := issued(t, "a.test", nil, "", 0)
	d := &pipeDialer{serve: tlsServe(&tls.Config{Certificates: []tls.Certificate{cert}})}
	p := testProber(d, 2*time.Second)
	p.budget = 2 * maxHandshakesPerEndpoint()
	tok := model.ExecutionToken{Addresses: []string{"192.0.2.5", "192.0.2.6", "192.0.2.7"}, Ports: []int{443}}
	eps, err := p.inventory(context.Background(), tok, "a.test", "a.test")
	if err != nil || len(eps) != 3 {
		t.Fatalf("%d endpoints, %v", len(eps), err)
	}
	if !eps[0].Reachable || !eps[1].Reachable || eps[2].NotInventoried == "" || eps[2].Reachable {
		t.Fatalf("%+v", eps)
	}
	if int(d.dials.Load()) > 2*maxHandshakesPerEndpoint() {
		t.Fatalf("%d dials beyond the budget", d.dials.Load())
	}
	rep := buildReport("L2", eps, Basis{ReferenceYear: 2026, HorizonYear: 2035}, t0, Version)
	if !strings.Contains(strings.Join(rep.Limits, " "), "not inventoried") {
		t.Fatalf("limits %v", rep.Limits)
	}
	if len(reportLimits) != 5 {
		t.Fatal("the shared limits list was modified")
	}
}

// --- CBOM-R8: CycloneDX serial number ---------------------------------------

// The CycloneDX 1.6 schema requires a serial number shaped as an RFC 4122
// UUID (version and variant bits). The first version used raw hash bits, and
// derived them from component identifiers only: two different inventories
// of the same service shared a serial.
func TestReviewSerialNumber(t *testing.T) {
	re := regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	c, _ := selfSigned(t, "a.test", t0.Add(60*24*time.Hour), 0)
	ep := Endpoint{Source: SourcePublished, Target: "a.test"}
	ep.Chain = describeChain([]*x509.Certificate{c}, t0)
	a := buildBOM([]Endpoint{ep}, t0, Version)
	ep.Chain = describeChain([]*x509.Certificate{c}, t0.Add(48*time.Hour))
	b := buildBOM([]Endpoint{ep}, t0.Add(48*time.Hour), Version)
	if !re.MatchString(a.SerialNumber) || !re.MatchString(b.SerialNumber) {
		t.Fatalf("serials %q %q", a.SerialNumber, b.SerialNumber)
	}
	if a.SerialNumber == b.SerialNumber {
		t.Fatal("two different inventories share a serial number")
	}
}

// --- CBOM-R9: honesty of the plan -------------------------------------------

// An algorithm the engine does not recognize was labeled with a number
// ("0"), counted as "classical" in the plan and given quantum level 0 in the
// CBOM: a claim without basis.
func TestReviewUnknownAlgorithmNoClaim(t *testing.T) {
	d := describeCert(&x509.Certificate{SerialNumber: big.NewInt(1), PublicKeyAlgorithm: x509.UnknownPublicKeyAlgorithm,
		NotAfter: t0.Add(24 * time.Hour)}, "leaf", t0)
	if d.PublicKeyAlgorithm != UnknownAlgorithm || d.SignatureAlgorithm != UnknownAlgorithm {
		t.Fatalf("%+v", d)
	}
	d.SHA256 = strings.Repeat("ab", 32)
	ep := Endpoint{Source: SourcePublished, Target: "a.test", Chain: []Certificate{d}}
	plan := makePlan([]Endpoint{ep}, Basis{ReferenceYear: 2026, HorizonYear: 2035})
	if len(plan.Items) != 1 || plan.Items[0].ID != "PQ-AUTH-UNKNOWN" {
		t.Fatalf("%+v", plan.Items)
	}
	bom := buildBOM([]Endpoint{ep}, t0, Version)
	for _, c := range bom.Components {
		if c.CryptoProperties.AssetType != "algorithm" {
			continue
		}
		if c.CryptoProperties.AlgorithmProperties.NistQuantumSecurityLevel != nil || c.Properties[0].Value != UnknownAlgorithm {
			t.Fatalf("claim about an unknown algorithm: %+v", c)
		}
	}
}

// Default planning inputs are written in the reasoning of the item they
// drive, not only in the basis.
func TestReviewAssumptionsAreStated(t *testing.T) {
	ep := Endpoint{Source: SourceActive, Target: "a.test", Address: "192.0.2.5", Port: 443, Reachable: true,
		Protocols: []ProtocolResult{{Version: "TLS 1.2", Accepted: true}}}
	b := Basis{ReferenceYear: 2026, HorizonYear: 2035, DataLifetimeYears: 10, MigrationYears: 3, LifetimeAssumed: true, MigrationAssumed: true}
	it := makePlan([]Endpoint{ep}, b).Items[0]
	if it.ID != "PQ-KEX-1" || !strings.Contains(it.Why, "Assumption") || !strings.Contains(it.Current, "not observed") {
		t.Fatalf("%+v", it)
	}
	b.LifetimeAssumed, b.MigrationAssumed = false, false
	if strings.Contains(makePlan([]Endpoint{ep}, b).Items[0].Why, "Assumption") {
		t.Fatal("stated inputs reported as assumptions")
	}
}

// --- fuzzing ---------------------------------------------------------------

// FuzzParseChainPEM: whatever the input, no panic; anything accepted holds
// certificates only, and its analysis is bounded and deterministic.
func FuzzParseChainPEM(f *testing.F) {
	_, good := selfSigned(f, "a.test", t0.Add(time.Hour), 0)
	f.Add(good)
	f.Add(good + good)
	f.Add("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
	f.Add("x\n" + good)
	f.Fuzz(func(t *testing.T, in string) {
		certs, err := ParseChainPEM(in)
		if err != nil {
			return
		}
		if strings.Contains(strings.ToUpper(in), "PRIVATE KEY") || len(certs) == 0 || len(certs) > maxChain {
			t.Fatalf("accepted %d certificates from %q", len(certs), in)
		}
		analyze(t, certs)
	})
}

// FuzzCertificateDER: any DER the standard library parses (as a server
// could send it) is described, evaluated and reported without panic.
func FuzzCertificateDER(f *testing.F) {
	c, _ := selfSigned(f, "a.test", t0.Add(time.Hour), x509.ECDSAWithSHA1)
	f.Add(c.Raw)
	f.Add([]byte{0x30, 0x03, 0x02, 0x01, 0x01})
	f.Fuzz(func(t *testing.T, der []byte) {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return
		}
		analyze(t, []*x509.Certificate{cert})
	})
}

func analyze(t *testing.T, certs []*x509.Certificate) {
	t.Helper()
	mk := func() []byte {
		ep := Endpoint{Source: SourcePublished, Target: "a.test", SNI: "a.test", Chain: describeChain(certs, t0)}
		ep.Trust, ep.HostnameMatch = evaluateChain(certs, ep.SNI, x509.NewCertPool(), t0)
		b, err := buildReport("L1", []Endpoint{ep}, Basis{ReferenceYear: 2026, HorizonYear: 2035}, t0, Version).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	a, b := mk(), mk()
	if string(a) != string(b) {
		t.Fatal("analysis not deterministic")
	}
	var r Report
	if err := json.Unmarshal(a, &r); err != nil || len(r.Endpoints[0].Chain) > maxChain {
		t.Fatalf("report: %v", err)
	}
}
