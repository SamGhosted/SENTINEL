// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package active_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/active"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The end-to-end test runs the production assembly (decision point, ledger,
// approval service, egress controller, orchestrator) with the real engine
// against a local HTTP listener. The egress controller refuses loopback, so
// the listener binds to TEST-NET-1 (RFC 5737); the test is skipped when that
// address cannot be bound (a sandboxed CI runner, for instance).
const testHost = "192.0.2.2"

// secretMarker would be the actual content of an exposed secret file. It
// must never appear anywhere the engine writes: the body is never read
// (doc.go), so it can never leak into the report, the finding or the
// ledger.
const secretMarker = "AKIA-DO-NOT-LEAK-THIS-VALUE"

type keys map[string]mandate.SignerKey

func (k keys) SignerKey(_ context.Context, org, id string) (mandate.SignerKey, error) {
	if sk, ok := k[org+"/"+id]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

// server is a minimal HTTP server recording what it was asked, so the test
// can check the engine never sends a body and never uses a method other than
// GET.
type server struct {
	ln       net.Listener
	srv      *http.Server
	port     int
	accepted []recordedRequest
}

type recordedRequest struct {
	method string
	path   string
	body   int // bytes read from the request body
}

func startServer(t *testing.T) *server {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s (egress refuses loopback): %v", testHost, err)
	}
	s := &server{ln: ln, port: ln.Addr().(*net.TCPAddr).Port}
	mux := http.NewServeMux()
	record := func(w http.ResponseWriter, r *http.Request, status int, body string) {
		n, _ := io.Copy(io.Discard, r.Body)
		s.accepted = append(s.accepted, recordedRequest{method: r.Method, path: r.URL.Path, body: int(n)})
		if body != "" {
			w.Header().Set("Content-Type", "text/plain")
		}
		w.WriteHeader(status)
		if body != "" {
			_, _ = w.Write([]byte(body))
		}
	}
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) { record(w, r, 200, secretMarker) })
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) { record(w, r, 404, "") })
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) { record(w, r, 302, "") })
	s.srv = &http.Server{Handler: mux}
	go func() { _ = s.srv.Serve(ln) }()
	t.Cleanup(func() { _ = s.srv.Close() })
	return s
}

type env struct {
	t   *testing.T
	a   *app.App
	eng *active.Engine
}

func newEnv(t *testing.T, now time.Time) *env {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	st := policy.NewMemStore()
	st.PutAsset(model.Asset{ID: "a-host", OrgID: "org1", Kind: model.AssetHost, Identifier: testHost + "/32"})
	st.PutProof(model.OwnershipProof{AssetID: "a-host", Method: model.ProofDNSTXT,
		VerifiedAt: now.Add(-time.Hour), ExpiresAt: now.Add(time.Hour), Valid: true})
	st.AddOperator("m1", "alice")
	st.AddApprover("m1", "bob", policy.ProviderApprover)
	active.Register(st)

	e := &env{t: t}
	dir := t.TempDir()
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), Stores: st,
		MandateKeys: keys{"org1/k1": {OrgID: "org1", Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:      net.Dialer{Timeout: time.Second},
		Clock:       fixedClock(now),
		Engines: []app.EngineFactory{func(c *egress.Controller) orchestrator.Engine {
			e.eng = active.Factory(active.Config{Clock: fixedClock(now)})(c).(*active.Engine)
			return e.eng
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	m := model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: []string{"a-host"}, MaxLevel: model.L3, Version: 1,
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

// announce records the campaign frame an L3 request is judged against
// (§12.1): the technique, a window from..to.
func (e *env) announce(campaign string, from, to time.Time) {
	e.t.Helper()
	e.a.Stores.RecordCampaignNotification(model.Campaign{
		ID: campaign, MandateID: "m1", Techniques: []string{active.TechniqueExposedResource},
		NotBefore: from, NotAfter: to,
	}, policy.NotifySOC)
}

// plan builds one request. Each call needs its own runID: Plan derives the
// request ID from the mandate, technique, target and run ID only (not from
// the paths or the campaign), so two otherwise-different requests on the
// same target would collide without it.
func (e *env) plan(campaign, runID string, port int, paths, scheme string) model.ActionRequest {
	e.t.Helper()
	reqs, err := e.eng.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m1", RequestedBy: "alice", Targets: []string{testHost + "/32"},
		Params: map[string]string{
			active.ParamPaths: paths, active.ParamScheme: scheme, active.ParamHost: testHost,
			active.ParamRunID: runID, "campaign": campaign,
			"ports": strconv.Itoa(port), "rate_rps": "20",
		},
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if len(reqs) != 1 {
		e.t.Fatalf("%d requests", len(reqs))
	}
	return reqs[0]
}

func (e *env) submit(req model.ActionRequest) orchestrator.Outcome {
	e.t.Helper()
	out, err := e.a.Submit(context.Background(), req)
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *env) approve(req model.ActionRequest) {
	e.t.Helper()
	if _, err := e.a.Approvals.Approve(context.Background(), req, "bob", model.Signature{}); err != nil {
		e.t.Fatal(err)
	}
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

func TestEndToEnd(t *testing.T) {
	now := time.Now().UTC()
	srv := startServer(t)
	e := newEnv(t, now)

	// Out of campaign frame: refused before any connection, whatever the
	// decision's detail.
	noFrame := e.plan("unframed", "no-frame", srv.port, "/.env,/missing", "http")
	if out := e.submit(noFrame); out.Status == orchestrator.StatusExecuted {
		t.Fatalf("an unframed L3 request must not execute: %+v", out)
	}
	if len(srv.accepted) != 0 {
		t.Fatalf("an unframed request reached the server: %+v", srv.accepted)
	}

	// Campaign framed, but its window is in the past: refused.
	e.announce("c-past", now.Add(-2*time.Hour), now.Add(-time.Hour))
	pastWindow := e.plan("c-past", "past-window", srv.port, "/.env,/missing", "http")
	if out := e.submit(pastWindow); out.Status == orchestrator.StatusExecuted {
		t.Fatalf("a request outside the campaign window must not execute: %+v", out)
	}
	if len(srv.accepted) != 0 {
		t.Fatalf("a request outside the campaign window reached the server: %+v", srv.accepted)
	}

	// Campaign framed and open, but not approved yet: awaiting approval, not
	// executed, and nothing reached the server.
	e.announce("c1", now.Add(-time.Hour), now.Add(time.Hour))
	req := e.plan("c1", "run-1", srv.port, "/.env,/missing,/admin", "http")
	out := e.submit(req)
	if out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("status = %s (%v), want awaiting approval", out.Status, out.Decision.Reasons)
	}
	if len(srv.accepted) != 0 {
		t.Fatalf("an unapproved request reached the server: %+v", srv.accepted)
	}

	// Approved: it now runs, through the egress controller, to the ledgered
	// finding.
	e.approve(req)
	out = e.submit(req)
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status = %s (%v), want executed", out.Status, out.Decision.Reasons)
	}

	var rep active.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Format != active.ReportFormat || rep.Level != "L3" || !rep.Complete {
		t.Fatalf("report: %+v", rep)
	}
	if rep.Stats.Attempts != 4 || rep.Stats.Responded != 3 || rep.Stats.Exposed != 1 { // 4: the witness path, then the 3 declared
		t.Fatalf("stats: %+v", rep.Stats)
	}
	if len(rep.Addresses) != 1 || len(rep.Addresses[0].Paths) != 3 {
		t.Fatalf("addresses: %+v", rep.Addresses)
	}
	byPath := map[string]active.PathResult{}
	for _, p := range rep.Addresses[0].Paths {
		byPath[p.Path] = p
	}
	if p := byPath["/.env"]; p.Status != 200 || !p.Reachable {
		t.Fatalf("/.env: %+v", p)
	}
	if p := byPath["/missing"]; p.Status != 404 {
		t.Fatalf("/missing: %+v", p)
	}
	if p := byPath["/admin"]; p.Status != 302 {
		t.Fatalf("/admin: %+v", p)
	}

	// Non-destructive, read-only: every request the server saw was a plain
	// GET with no body, and the secret the exposed path actually holds never
	// reached the evidence.
	if len(srv.accepted) != 3 {
		t.Fatalf("%d requests reached the server, want 3", len(srv.accepted))
	}
	for _, r := range srv.accepted {
		if r.method != http.MethodGet {
			t.Fatalf("method %q, want GET", r.method)
		}
		if r.body != 0 {
			t.Fatalf("request to %s carried a body of %d bytes", r.path, r.body)
		}
	}
	if strings.Contains(string(out.Result.Evidence), secretMarker) {
		t.Fatal("the response body leaked into the evidence")
	}

	// Findings: only the confirmed, publicly-reachable path is reported.
	batch, err := active.Findings(out.Result.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 1 {
		t.Fatalf("%d findings, want 1", len(batch.Findings))
	}
	if !strings.HasSuffix(batch.Findings[0].Target, "/.env") {
		t.Fatalf("finding target = %q", batch.Findings[0].Target)
	}
	if batch.Findings[0].Confidence != "confirmed" {
		t.Fatalf("confidence = %q, want confirmed", batch.Findings[0].Confidence)
	}
	findingJSON, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(findingJSON), secretMarker) {
		t.Fatal("the response body leaked into a finding")
	}

	// Reproducible (§13): a second, equally approved confirmation of the
	// same service gives the same bytes, although it is a different request
	// (a fresh token is required per request digest).
	req2 := e.plan("c1", "run-2", srv.port, "/.env,/missing,/admin", "http")
	e.approve(req2)
	out2 := e.submit(req2)
	if out2.Status != orchestrator.StatusExecuted {
		t.Fatalf("second confirmation: status = %s (%v)", out2.Status, out2.Decision.Reasons)
	}
	if string(out2.Result.Evidence) != string(out.Result.Evidence) {
		t.Fatal("two confirmations of the same service differ")
	}

	// The ledger: every step of the executed run, in order, one
	// egress.connect per connection, never the secret.
	entries := e.ledger()
	var kinds []string
	connects := 0
	for _, en := range entries {
		if en.Event.RequestID != req.ID {
			continue
		}
		kinds = append(kinds, en.Event.Kind)
		if en.Event.Kind == "egress.connect" {
			connects++
		}
	}
	prev := -1
	for _, k := range []string{
		"request.received", "decision", "request.awaiting_approval",
		"decision", "token.issued", "execution.start",
		"egress.session.opened", "egress.connect", "egress.session.closed", "execution.finish",
	} {
		i := indexAfter(kinds, k, prev)
		if i <= prev {
			t.Fatalf("%q missing or out of order in %v", k, kinds)
		}
		prev = i
	}
	if connects != 4 { // the witness path, then the 3 declared paths
		t.Fatalf("%d connections journaled for the executed request, want 4", connects)
	}
	for _, en := range entries {
		for k, v := range en.Event.Data {
			if strings.Contains(v, secretMarker) {
				t.Fatalf("secret content in the ledger: %s=%q", k, v)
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
		t.Fatalf("%d denials journaled, want 2 (unframed, outside window)", denied)
	}
}

// indexAfter finds v in s at or after index after+1, to look for a repeated
// kind (e.g. "decision") a second time further in the slice.
func indexAfter(s []string, v string, after int) int {
	for i := after + 1; i < len(s); i++ {
		if s[i] == v {
			return i
		}
	}
	return -1
}
