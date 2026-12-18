// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

//go:build unix

package isolation_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation"
	"github.com/SamGhosted/SENTINEL/ghost/internal/isolation/isotest"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/red"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// childExe is the engine child program, built once, statically: a program
// that can run in an empty root.
var childExe string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "isotest-")
	if err != nil {
		panic(err)
	}
	childExe = filepath.Join(dir, "child")
	cmd := exec.Command("go", "build", "-o", childExe, "./isotest/child")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building the test child: %v\n%s", err, out)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

const (
	testHost  = "192.0.2.2" // TEST-NET-1: nothing is routed there (RFC 5737)
	testRange = "192.0.2.0/24"
	probeName = isotest.Name
)

// --- servers ------------------------------------------------------------------

// pongServer answers "ping" with "pong" and counts accepted connections.
type pongServer struct {
	addr     string
	port     int
	accepted atomic.Int64
}

func startPong(t *testing.T, host string) *pongServer {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", host, err)
	}
	s := &pongServer{addr: ln.Addr().String(), port: ln.Addr().(*net.TCPAddr).Port}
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
				_ = c.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 4)
				if _, err := io.ReadFull(c, buf); err == nil {
					_, _ = c.Write([]byte("pong"))
				}
			}()
		}
	}()
	return s
}

// --- assembly -------------------------------------------------------------------

type keys map[string]mandate.SignerKey

func (k keys) SignerKey(_ context.Context, org, id string) (mandate.SignerKey, error) {
	if sk, ok := k[org+"/"+id]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

type env struct {
	t   *testing.T
	a   *app.App
	dir string
	key string // the ledger signing key file
	n   int
}

// newEnv assembles the production core with the probe engine and the red
// engines, all behind the isolation runner configured by cfg.
func newEnv(t *testing.T, cfg isolation.Config, resolver ...func(model.ActionRequest) (string, string, bool)) *env {
	t.Helper()
	now := time.Now().UTC()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	st := policy.NewMemStore()
	// Targets are matched against asset identifiers.
	for id, ident := range map[string]string{"a-host": testHost + "/32", "a-net": testRange} {
		st.PutAsset(model.Asset{ID: id, OrgID: "org1", Kind: model.AssetIPRange, Identifier: ident})
		st.PutProof(model.OwnershipProof{AssetID: id, Method: model.ProofDNSTXT,
			VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	}
	st.PutAsset(model.Asset{ID: "a-dom", OrgID: "org1", Kind: model.AssetDomain, Identifier: "example.org"})
	st.PutProof(model.OwnershipProof{AssetID: "a-dom", Method: model.ProofDNSTXT,
		VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	st.AddOperator("m1", "alice")
	red.Module{}.Register(st)
	st.PutTechnique(probeName, "run", policy.TechniqueInfo{MinLevel: model.L1, DefaultPorts: []int{443}})

	dir := t.TempDir()
	e := &env{t: t, dir: dir, key: filepath.Join(dir, "k", "dev.key")}
	if cfg.Executable == "" {
		cfg.Executable = childExe
	}
	factories := red.Module{Isolation: &cfg}.Factories()
	factories = append(factories, isolation.Factory(func(*egress.Controller) orchestrator.Engine { return &isotest.Probe{} }, nil, cfg))
	var credResolver func(model.ActionRequest) (string, string, bool)
	if len(resolver) > 0 {
		credResolver = resolver[0]
	}
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: e.key, Stores: st,
		MandateKeys:        keys{"org1/k1": {OrgID: "org1", Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:             net.Dialer{Timeout: time.Second},
		Engines:            factories,
		CredentialResolver: credResolver,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	m := model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: []string{"a-host", "a-net", "a-dom"}, MaxLevel: model.L2, Version: 1,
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

// probeRequest submits a request of the probe engine.
func (e *env) probe(mode string, target string, params map[string]string) (orchestrator.Outcome, error) {
	e.t.Helper()
	e.n++
	p := map[string]string{"mode": mode, "id": fmt.Sprintf("probe-%d", e.n), "rate_rps": "40"}
	for k, v := range params {
		p[k] = v
	}
	reqs, err := (&isotest.Probe{}).Plan(context.Background(), orchestrator.Objective{
		MandateID: "m1", RequestedBy: "alice", Targets: []string{target}, Params: p})
	if err != nil {
		e.t.Fatal(err)
	}
	return e.a.Submit(context.Background(), reqs[0])
}

func (e *env) report(o orchestrator.Outcome) isotest.Report {
	e.t.Helper()
	if o.Status != orchestrator.StatusExecuted {
		e.t.Fatalf("status %s: %v", o.Status, o.Decision.Reasons)
	}
	var r isotest.Report
	if err := json.Unmarshal(o.Result.Evidence, &r); err != nil {
		e.t.Fatal(err)
	}
	return r
}

// ledger closes the assembly and returns the verified ledger.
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

func kinds(es []audit.Entry, reqID string) []string {
	var out []string
	for _, en := range es {
		if en.Event.RequestID == reqID || reqID == "" {
			out = append(out, en.Event.Kind)
		}
	}
	return out
}

// requireIsolation skips a test that needs a real network namespace when the
// environment does not grant one.
func requireIsolation(t *testing.T) {
	t.Helper()
	if !isolation.Available() {
		t.Skip("no network namespace can be created here (no privilege): the fail-closed and fallback tests cover this environment")
	}
}

// submit plans through engine, then submits the planned requests.
func (e *env) submit(eng orchestrator.Engine, obj orchestrator.Objective) []orchestrator.Outcome {
	e.t.Helper()
	obj.MandateID, obj.RequestedBy = "m1", "alice"
	reqs, err := eng.Plan(context.Background(), obj)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []orchestrator.Outcome
	for _, r := range reqs {
		o, err := e.a.Submit(context.Background(), r)
		if err != nil {
			e.t.Fatalf("submit %s: %v", r.ID, err)
		}
		if o.Status != orchestrator.StatusExecuted {
			e.t.Fatalf("%s: status %s, %v", r.ID, o.Status, o.Decision.Reasons)
		}
		out = append(out, o)
	}
	return out
}
