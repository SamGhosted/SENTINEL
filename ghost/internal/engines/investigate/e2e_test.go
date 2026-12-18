// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate_test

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
	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/investigate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The end-to-end test runs the production assembly (decision point, ledger,
// approval service, egress controller, orchestrator) with the real L4 engine
// against a local HTTP listener. The egress controller refuses loopback, so
// the listener binds to TEST-NET-1 (RFC 5737); the test is skipped when that
// address cannot be bound.
const testHost = "192.0.2.3"

// secretValue is the actual secret an exposed file would hold. The engine
// reads the body to match the operator's declared markers, but the raw value
// must never reach the report, a finding or the ledger (doc.go): the evidence
// keeps only the matched label and a fingerprint.
const secretValue = "sk_live_DO-NOT-LEAK-THIS-VALUE-0123456789"

// declaredMarker is a generic field name the operator declares as the marker
// of a sensitive file. It appears in the request (and its digest), which is
// legitimate; it is not itself a secret.
const declaredMarker = "aws_secret_access_key"

type keys map[string]mandate.SignerKey

func (k keys) SignerKey(_ context.Context, org, id string) (mandate.SignerKey, error) {
	if sk, ok := k[org+"/"+id]; ok {
		return sk, nil
	}
	return mandate.SignerKey{}, mandate.ErrKeyNotFound
}

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

type recordedRequest struct {
	method string
	path   string
	body   int
}

type server struct {
	ln       net.Listener
	srv      *http.Server
	port     int
	accepted []recordedRequest
}

func startServer(t *testing.T) *server {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s (egress refuses loopback): %v", testHost, err)
	}
	s := &server{ln: ln, port: ln.Addr().(*net.TCPAddr).Port}
	mux := http.NewServeMux()
	record := func(w http.ResponseWriter, r *http.Request, status int, ctype, body string) {
		n, _ := io.Copy(io.Discard, r.Body)
		s.accepted = append(s.accepted, recordedRequest{method: r.Method, path: r.URL.Path, body: int(n)})
		if ctype != "" {
			w.Header().Set("Content-Type", ctype)
		}
		w.WriteHeader(status)
		if body != "" {
			_, _ = w.Write([]byte(body))
		}
	}
	// /.env exposes a body that contains both the declared marker and the real
	// secret value.
	mux.HandleFunc("/.env", func(w http.ResponseWriter, r *http.Request) {
		record(w, r, 200, "text/plain", "DB_HOST=db\n"+declaredMarker+" = "+secretValue+"\n")
	})
	// /public answers but holds nothing declared-sensitive.
	mux.HandleFunc("/public", func(w http.ResponseWriter, r *http.Request) {
		record(w, r, 200, "text/html", "<html><body>welcome</body></html>")
	})
	// /missing does not exist.
	mux.HandleFunc("/missing", func(w http.ResponseWriter, r *http.Request) { record(w, r, 404, "", "") })
	s.srv = &http.Server{Handler: mux}
	go func() { _ = s.srv.Serve(ln) }()
	t.Cleanup(func() { _ = s.srv.Close() })
	return s
}

type env struct {
	t *testing.T
	// approverKeys are the approvers' signing keys: L4 approvals must carry a
	// real Ed25519 signature (the development verifier refuses L4/L5).
	approverKeys map[string]ed25519.PrivateKey
	a            *app.App
	eng          *investigate.Engine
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
	// L4 requires two distinct approvers (approval/doc.go).
	st.AddApprover("m1", "bob", policy.ProviderApprover)
	st.AddApprover("m1", "carol", policy.ProviderApprover)
	investigate.Register(st)

	e := &env{t: t, approverKeys: map[string]ed25519.PrivateKey{}}
	reg := approval.NewMemKeyRegistry()
	for _, who := range []string{"bob", "carol"} {
		apub, apriv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		if err := reg.Add(who, "k1", apub); err != nil {
			t.Fatal(err)
		}
		e.approverKeys[who] = apriv
	}
	dir := t.TempDir()
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), Stores: st,
		MandateKeys:  keys{"org1/k1": {OrgID: "org1", Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:       net.Dialer{Timeout: time.Second},
		Clock:        fixedClock(now),
		ApproverKeys: reg,
		Engines: []app.EngineFactory{func(c *egress.Controller) orchestrator.Engine {
			e.eng = investigate.Factory(investigate.Config{Clock: fixedClock(now)})(c).(*investigate.Engine)
			return e.eng
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	m := model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: []string{"a-host"}, MaxLevel: model.L4, Version: 1,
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

func (e *env) announce(campaign string, from, to time.Time) {
	e.t.Helper()
	e.a.Stores.RecordCampaignNotification(model.Campaign{
		ID: campaign, MandateID: "m1", Techniques: []string{investigate.TechniqueResourceCharacterization},
		NotBefore: from, NotAfter: to,
	}, policy.NotifySOC)
}

func (e *env) plan(campaign, runID string, port int, paths, signatures string) model.ActionRequest {
	e.t.Helper()
	reqs, err := e.eng.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m1", RequestedBy: "alice", Targets: []string{testHost + "/32"},
		Params: map[string]string{
			investigate.ParamPaths: paths, investigate.ParamSignatures: signatures,
			investigate.ParamScheme: "http", investigate.ParamHost: testHost,
			investigate.ParamRunID: runID, "campaign": campaign,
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

func (e *env) approve(req model.ActionRequest, who string) {
	e.t.Helper()
	sig := model.Signature{
		Signer: who, KeyID: "k1", SignedAt: time.Now().UTC(),
		Signature: ed25519.Sign(e.approverKeys[who], approval.ApprovalSigningMessage(who, "k1", req.Digest())),
	}
	if _, err := e.a.Approvals.Approve(context.Background(), req, who, sig); err != nil {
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
	const sigDecl = "aws-secret=" + declaredMarker
	const paths = "/.env,/public,/missing"

	// Out of campaign frame: refused before any connection.
	noFrame := e.plan("unframed", "no-frame", srv.port, paths, sigDecl)
	if out := e.submit(noFrame); out.Status == orchestrator.StatusExecuted {
		t.Fatalf("an unframed L4 request must not execute: %+v", out)
	}
	if len(srv.accepted) != 0 {
		t.Fatalf("an unframed request reached the server: %+v", srv.accepted)
	}

	// Framed and open, but unapproved: awaiting approval, nothing reached the
	// server.
	e.announce("c1", now.Add(-time.Hour), now.Add(time.Hour))
	req := e.plan("c1", "run-1", srv.port, paths, sigDecl)
	if out := e.submit(req); out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("status = %s (%v), want awaiting approval", out.Status, out.Decision.Reasons)
	}

	// One approval is not enough at L4: still awaiting.
	e.approve(req, "bob")
	if out := e.submit(req); out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("one approval at L4: status = %s (%v), want still awaiting", out.Status, out.Decision.Reasons)
	}
	if len(srv.accepted) != 0 {
		t.Fatalf("a request with one approval reached the server: %+v", srv.accepted)
	}

	// Two distinct approvals: it runs.
	e.approve(req, "carol")
	out := e.submit(req)
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status = %s (%v), want executed", out.Status, out.Decision.Reasons)
	}

	var rep investigate.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Format != investigate.ReportFormat || rep.Level != "L4" || !rep.Complete {
		t.Fatalf("report: %+v", rep)
	}
	if rep.Stats.Attempts != 3 || rep.Stats.Responded != 3 || rep.Stats.Matched != 1 {
		t.Fatalf("stats: %+v", rep.Stats)
	}
	byPath := map[string]investigate.PathResult{}
	for _, p := range rep.Addresses[0].Paths {
		byPath[p.Path] = p
	}
	if p := byPath["/.env"]; p.Status != 200 || len(p.Matched) != 1 || p.Matched[0] != "aws-secret" || p.ExcerptSHA256 == "" || p.BytesInspected == 0 {
		t.Fatalf("/.env: %+v", p)
	}
	if p := byPath["/public"]; p.Status != 200 || len(p.Matched) != 0 {
		t.Fatalf("/public: %+v", p)
	}
	if p := byPath["/missing"]; p.Status != 404 || len(p.Matched) != 0 {
		t.Fatalf("/missing: %+v", p)
	}

	// Data minimisation: the engine read the body (it had to, to match), but
	// the real secret value never reached the evidence — only the label and a
	// fingerprint did.
	if strings.Contains(string(out.Result.Evidence), secretValue) {
		t.Fatal("the secret value leaked into the evidence")
	}

	// Non-destructive, read-only: every request was a plain GET with no body.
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

	// Findings: only the path whose content matched a declared marker, high
	// severity, confirmed, with no secret value anywhere in it.
	batch, err := investigate.Findings(out.Result.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 1 {
		t.Fatalf("%d findings, want 1", len(batch.Findings))
	}
	if !strings.HasSuffix(batch.Findings[0].Target, "/.env") {
		t.Fatalf("finding target = %q", batch.Findings[0].Target)
	}
	if batch.Findings[0].Severity != "high" || batch.Findings[0].Confidence != "confirmed" {
		t.Fatalf("finding severity/confidence = %q/%q", batch.Findings[0].Severity, batch.Findings[0].Confidence)
	}
	findingJSON, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(findingJSON), secretValue) {
		t.Fatal("the secret value leaked into a finding")
	}

	// Reproducible (§13): a second, equally approved run of the same service
	// gives the same bytes.
	req2 := e.plan("c1", "run-2", srv.port, paths, sigDecl)
	e.approve(req2, "bob")
	e.approve(req2, "carol")
	out2 := e.submit(req2)
	if out2.Status != orchestrator.StatusExecuted {
		t.Fatalf("second run: status = %s (%v)", out2.Status, out2.Decision.Reasons)
	}
	if string(out2.Result.Evidence) != string(out.Result.Evidence) {
		t.Fatal("two runs of the same service differ")
	}

	// The ledger never holds the secret value.
	entries := e.ledger()
	for _, en := range entries {
		for k, v := range en.Event.Data {
			if strings.Contains(v, secretValue) {
				t.Fatalf("secret value in the ledger: %s=%q", k, v)
			}
		}
	}
	connects := 0
	for _, en := range entries {
		if en.Event.RequestID == req.ID && en.Event.Kind == "egress.connect" {
			connects++
		}
	}
	if connects != 3 {
		t.Fatalf("%d connections journaled for the executed request, want 3", connects)
	}
}
