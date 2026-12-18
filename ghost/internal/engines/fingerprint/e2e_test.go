// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package fingerprint_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/fingerprint"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The end-to-end test runs the production assembly with the real fingerprint
// engine against local listeners. The egress controller refuses loopback, so
// they listen on TEST-NET-1 (RFC 5737); the test is skipped when that address
// cannot be bound.
const (
	testHost  = "192.0.2.3"
	testRange = "192.0.2.0/24"
)

type listener struct {
	port     int
	accepted atomic.Int64
}

// listen accepts connections and runs serve on each; it counts them.
func listen(t *testing.T, serve func(net.Conn)) *listener {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s (egress refuses loopback): %v", testHost, err)
	}
	l := &listener{port: ln.Addr().(*net.TCPAddr).Port}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			l.accepted.Add(1)
			go func() {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				serve(c)
			}()
		}
	}()
	return l
}

// closedPort returns a port nobody listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skip(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

func selfSigned(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name, "other." + name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type keys map[string]mandate.SignerKey

func (k keys) SignerKey(_ context.Context, org, id string) (mandate.SignerKey, error) {
	if sk, ok := k[org+"/"+id]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

type env struct {
	t   *testing.T
	a   *app.App
	eng *fingerprint.Engine
}

func newEnv(t *testing.T, cfg fingerprint.Config, extra ...model.Asset) *env {
	t.Helper()
	now := time.Now().UTC()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	st := policy.NewMemStore()
	// Targets are matched against asset identifiers: a host, a small range
	// (two usable addresses, nobody home) and the whole /24.
	for id, ident := range map[string]string{"a-host": testHost + "/32", "a-pair": "192.0.2.4/30", "a-net": testRange} {
		st.PutAsset(model.Asset{ID: id, OrgID: "org1", Kind: model.AssetIPRange, Identifier: ident})
		st.PutProof(model.OwnershipProof{AssetID: id, Method: model.ProofDNSTXT,
			VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	}
	assetIDs := []string{"a-host", "a-pair", "a-net"}
	for _, a := range extra {
		a.OrgID = "org1"
		st.PutAsset(a)
		st.PutProof(model.OwnershipProof{AssetID: a.ID, Method: model.ProofDNSTXT,
			VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
		assetIDs = append(assetIDs, a.ID)
	}
	st.AddOperator("m1", "alice")
	fingerprint.Register(st)

	e := &env{t: t}
	dir := t.TempDir()
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), Stores: st,
		MandateKeys: keys{"org1/k1": {OrgID: "org1", Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:      net.Dialer{Timeout: time.Second},
		Engines: []app.EngineFactory{func(c *egress.Controller) orchestrator.Engine {
			cfg.Clock = fixedClock(now)
			e.eng = fingerprint.Factory(cfg)(c).(*fingerprint.Engine)
			return e.eng
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	m := model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: assetIDs, MaxLevel: model.L2, Version: 1,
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

func (e *env) submit(obj orchestrator.Objective) (orchestrator.Outcome, error) {
	e.t.Helper()
	obj.MandateID, obj.RequestedBy = "m1", "alice"
	reqs, err := e.eng.Plan(context.Background(), obj)
	if err != nil {
		e.t.Fatal(err)
	}
	if len(reqs) != 1 {
		e.t.Fatalf("%d requests", len(reqs))
	}
	return e.a.Submit(context.Background(), reqs[0])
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

func ports(ls ...int) string {
	var s []string
	for _, p := range ls {
		s = append(s, strconv.Itoa(p))
	}
	return strings.Join(s, ",")
}

func TestEndToEnd(t *testing.T) {
	const greeting = "SSH-2.0-OpenSSH_9.6 secret-looking-host.internal"
	var sshRecv, httpLines atomic.Int64
	var headSeen atomic.Bool
	ssh := listen(t, func(c net.Conn) {
		_, _ = c.Write([]byte(greeting + "\r\n"))
		buf := make([]byte, 16)
		_ = c.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, _ := c.Read(buf) // a polite client must not send anything
		sshRecv.Add(int64(n))
	})
	web := listen(t, func(c net.Conn) {
		buf := make([]byte, 2048)
		n, _ := c.Read(buf)
		req := string(buf[:n])
		httpLines.Add(int64(strings.Count(req, "\r\n")))
		headSeen.Store(strings.HasPrefix(req, "HEAD / HTTP/1.1\r\n"))
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nServer: nginx/1.25.3 (Ubuntu)\r\nContent-Length: 11\r\n\r\nBODY-SECRET"))
	})
	cert := selfSigned(t, "svc.audit.test")
	tlsSrv := listen(t, func(c net.Conn) {
		tc := tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}})
		_ = tc.Handshake()
	})
	var silentRecv atomic.Int64
	silent := listen(t, func(c net.Conn) {
		buf := make([]byte, 16)
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _ := c.Read(buf)
		silentRecv.Add(int64(n))
	})
	closed := closedPort(t)

	e := newEnv(t, fingerprint.Config{ReadTimeout: 300 * time.Millisecond, ConnectTimeout: time.Second})
	params := func(run string) map[string]string {
		return map[string]string{
			"ports": ports(ssh.port, web.port, tlsSrv.port, silent.port, closed), "rate_rps": "50",
			// Declared out of order on purpose: Plan canonicalizes.
			fingerprint.ParamProbes: fmt.Sprintf("%d=tls,%d=http,%d=banner,%d=banner", tlsSrv.port, web.port, silent.port, ssh.port),
			fingerprint.ParamRunID:  run,
		}
	}
	out, err := e.submit(orchestrator.Objective{Targets: []string{testHost + "/32"}, Params: params("1")})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status %s, reasons %v", out.Status, out.Decision.Reasons)
	}
	var rep fingerprint.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Level != "L2" || rep.Format != fingerprint.ReportFormat || !rep.Complete || rep.Stats.Addresses != 1 ||
		rep.Stats.Identified != 3 || rep.Stats.Unidentified != 1 || rep.Stats.Closed != 1 || len(rep.Hosts) != 1 {
		t.Fatalf("report %+v", rep)
	}
	by := map[int]fingerprint.Service{}
	for _, s := range rep.Hosts[0].Services {
		by[s.Port] = s
	}
	if s := by[ssh.port]; s.Service != "ssh" || s.Confidence != fingerprint.ConfConfirmed || s.Version != "OpenSSH_9.6" || !strings.HasPrefix(s.Banner, "SSH-2.0-") {
		t.Fatalf("ssh %+v", s)
	}
	if s := by[web.port]; s.Service != "http" || s.Version != "nginx/1.25.3" || s.Banner != "nginx/1.25.3 (Ubuntu)" {
		t.Fatalf("http %+v", s)
	}
	if s := by[tlsSrv.port]; s.Service != "tls" || s.TLS == nil || s.TLS.Subject != "svc.audit.test" || s.TLS.Issuer != "svc.audit.test" || !strings.HasPrefix(s.TLS.Version, "TLS 1.") {
		t.Fatalf("tls %+v", s)
	}
	if s := by[silent.port]; s.Banner != "" || s.Service != "unidentified" {
		t.Fatalf("silent %+v", s)
	}
	if sshRecv.Load() != 0 || silentRecv.Load() != 0 {
		t.Fatalf("the engine sent bytes to banner ports: ssh=%d silent=%d", sshRecv.Load(), silentRecv.Load())
	}
	if !headSeen.Load() || httpLines.Load() != 6 {
		t.Fatalf("HTTP request was not the one fixed HEAD (head=%v, lines=%d)", headSeen.Load(), httpLines.Load())
	}
	if !slices.IsSortedFunc(rep.Hosts[0].Services, func(a, b fingerprint.Service) int { return a.Port - b.Port }) {
		t.Fatal("services not sorted")
	}
	if strings.Contains(string(out.Result.Evidence), "BODY-SECRET") {
		t.Fatal("response body reached the evidence")
	}

	// Findings: one informational finding per identified service.
	batch, err := fingerprint.Findings(out.Result.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 3 || !batch.Complete {
		t.Fatalf("findings %+v", batch)
	}
	for _, f := range batch.Findings {
		if f.Rule != fingerprint.RuleService || f.Severity != "info" {
			t.Fatalf("finding %+v", f)
		}
	}

	// Reproducible (§13): same network, same inputs, same bytes.
	again, err := e.submit(orchestrator.Objective{Targets: []string{testHost + "/32"}, Params: params("2")})
	if err != nil {
		t.Fatal(err)
	}
	if string(again.Result.Evidence) != string(out.Result.Evidence) {
		t.Fatal("two fingerprints of the same network differ")
	}

	// Out of scope: refused by the decision point, no connection at all.
	before := ssh.accepted.Load() + web.accepted.Load() + tlsSrv.accepted.Load() + silent.accepted.Load()
	for _, target := range []string{"192.0.3.9/32", "198.51.100.7/32", "192.0.2.0/23", "192.0.2.9/32"} {
		o, err := e.submit(orchestrator.Objective{Targets: []string{target},
			Params: map[string]string{"ports": ports(ssh.port), fingerprint.ParamRunID: "1"}})
		if err != nil {
			t.Fatalf("%s: %v", target, err)
		}
		if o.Status != orchestrator.StatusDenied || o.Decision.Outcome != model.Deny || len(o.Result.Evidence) != 0 {
			t.Fatalf("%s: %+v", target, o)
		}
	}
	after := ssh.accepted.Load() + web.accepted.Load() + tlsSrv.accepted.Load() + silent.accepted.Load()
	if after != before {
		t.Fatal("a refused request reached a server")
	}

	// A range larger than the cap is refused by the engine, before any
	// connection (fail closed).
	small := newEnv(t, fingerprint.Config{MaxAddresses: 4})
	if _, err = small.submit(orchestrator.Objective{Targets: []string{"192.0.2.0/24"},
		Params: map[string]string{"ports": ports(ssh.port), fingerprint.ParamRunID: "1"}}); err == nil {
		t.Fatal("expected a refusal for an oversized range")
	}
	if got := ssh.accepted.Load() + web.accepted.Load() + tlsSrv.accepted.Load() + silent.accepted.Load(); got != after {
		t.Fatal("an oversized range caused connections")
	}

	// The ledger: every step in order, connections journaled one by one,
	// banner and certificate content never recorded.
	entries := e.ledger()
	var req string
	for _, en := range entries {
		if en.Event.Kind == "execution.finish" && strings.Contains(en.Event.Data["summary"], "fingerprint L2") {
			req = en.Event.RequestID
			break
		}
	}
	if req == "" {
		t.Fatal("no fingerprint execution in the ledger")
	}
	var kinds []string
	connects := 0
	for _, en := range entries {
		if en.Event.RequestID != req {
			continue
		}
		kinds = append(kinds, en.Event.Kind)
		if en.Event.Kind == "egress.connect" {
			connects++
		}
	}
	prev := -1
	for _, k := range []string{"request.received", "decision", "token.issued", "execution.start", "egress.session.opened", "egress.connect", "egress.session.closed", "execution.finish"} {
		i := slices.Index(kinds, k)
		if i <= prev {
			t.Fatalf("%q missing or out of order in %v", k, kinds)
		}
		prev = i
	}
	if connects != 5 {
		t.Fatalf("%d connections journaled, want 5", connects)
	}
	for _, en := range entries {
		for k, v := range en.Event.Data {
			if strings.Contains(v, "OpenSSH") || strings.Contains(v, "secret-looking") || strings.Contains(v, "nginx") || strings.Contains(v, "BEGIN") {
				t.Fatalf("banner or certificate content in the ledger: %s=%q", k, v)
			}
		}
		if en.Event.Kind == "execution.finish" && en.Event.RequestID == req {
			sum := sha256.Sum256(out.Result.Evidence)
			if en.Event.Data["evidence_sha256"] != hex.EncodeToString(sum[:]) {
				t.Fatal("the ledger does not bind the evidence it released")
			}
		}
	}
}
