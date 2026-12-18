// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detectcheck_test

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
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/detectcheck"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The end-to-end test runs the production assembly (decision point, ledger,
// approval service, egress controller, orchestrator) with the real L3 engine
// against a local HTTP listener. The egress controller refuses loopback, so
// the listener binds to TEST-NET-1 (RFC 5737); the test is skipped when that
// address cannot be bound.
const testHost = "192.0.2.3"

// secretValue is content the service puts in its response bodies. The engine
// never reads a body, so it must never reach the report, a finding or the
// ledger.
const secretValue = "sk_live_DO-NOT-LEAK-THIS-VALUE-0123456789"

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
	// "/" and "/login" answer; "/admin" is missing.
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		record(w, r, 200, "text/html", "<html>"+secretValue+"</html>")
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			record(w, r, 404, "", "")
			return
		}
		record(w, r, 200, "text/html", "<html>"+secretValue+"</html>")
	})
	s.srv = &http.Server{Handler: mux}
	go func() { _ = s.srv.Serve(ln) }()
	t.Cleanup(func() { _ = s.srv.Close() })
	return s
}

type env struct {
	t *testing.T
	// approverKeys are the approvers' signing keys: approvals must carry a
	// real Ed25519 signature.
	approverKeys map[string]ed25519.PrivateKey
	a            *app.App
	eng          *detectcheck.Engine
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
	// L3 needs a single approver; the approval is still really signed.
	st.AddApprover("m1", "bob", policy.ProviderApprover)
	detectcheck.Register(st)

	e := &env{t: t, approverKeys: map[string]ed25519.PrivateKey{}}
	reg := approval.NewMemKeyRegistry()
	for _, who := range []string{"bob"} {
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
			e.eng = detectcheck.Factory(detectcheck.Config{Clock: fixedClock(now)})(c).(*detectcheck.Engine)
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

func (e *env) announce(campaign string, from, to time.Time) {
	e.t.Helper()
	e.a.Stores.RecordCampaignNotification(model.Campaign{
		ID: campaign, MandateID: "m1", Techniques: []string{detectcheck.TechniqueDetectionReplay},
		NotBefore: from, NotAfter: to,
	}, policy.NotifySOC)
}

func (e *env) plan(campaign, runID string, port int, techniques string) model.ActionRequest {
	e.t.Helper()
	reqs, err := e.eng.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m1", RequestedBy: "alice", Targets: []string{testHost + "/32"},
		Params: map[string]string{
			detectcheck.ParamTechniques: techniques,
			detectcheck.ParamScheme:     "http", detectcheck.ParamHost: testHost,
			detectcheck.ParamRunID: runID, "campaign": campaign,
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
	const techs = "T1046=/;T1190=/login"

	// Out of campaign frame: refused before any connection.
	noFrame := e.plan("unframed", "no-frame", srv.port, techs)
	if out := e.submit(noFrame); out.Status == orchestrator.StatusExecuted {
		t.Fatalf("an unframed L3 request must not execute: %+v", out)
	}
	if len(srv.accepted) != 0 {
		t.Fatalf("an unframed request reached the server: %+v", srv.accepted)
	}

	// Framed and open, but unapproved: awaiting approval, nothing reached the
	// server.
	e.announce("c1", now.Add(-time.Hour), now.Add(time.Hour))
	req := e.plan("c1", "run-1", srv.port, techs)
	if out := e.submit(req); out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("status = %s (%v), want awaiting approval", out.Status, out.Decision.Reasons)
	}
	if len(srv.accepted) != 0 {
		t.Fatalf("an unapproved request reached the server: %+v", srv.accepted)
	}

	// One signed approval is enough at L3: it runs.
	e.approve(req, "bob")
	out := e.submit(req)
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status = %s (%v), want executed", out.Status, out.Decision.Reasons)
	}

	var rep detectcheck.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Format != detectcheck.ReportFormat || rep.Level != "L3" || !rep.Complete {
		t.Fatalf("report: %+v", rep)
	}
	if rep.Stats.Attempts != 2 || rep.Stats.Emitted != 2 || rep.Stats.Responded != 2 {
		t.Fatalf("stats: %+v", rep.Stats)
	}
	byID := map[string]detectcheck.TechniqueResult{}
	for _, r := range rep.Addresses[0].Techniques {
		byID[r.AttckID] = r
	}
	wantAt := now.Format(time.RFC3339)
	if r := byID["T1046"]; r.Path != "/" || !r.Emitted || r.Status != 200 || r.ReplayedAt != wantAt {
		t.Fatalf("T1046: %+v", r)
	}
	if r := byID["T1190"]; r.Path != "/login" || !r.Emitted || r.Status != 200 || r.ReplayedAt != wantAt {
		t.Fatalf("T1190: %+v", r)
	}

	// Benign: exactly one plain GET per declared technique, no body.
	if len(srv.accepted) != 2 {
		t.Fatalf("%d requests reached the server, want 2", len(srv.accepted))
	}
	paths := map[string]bool{}
	for _, r := range srv.accepted {
		if r.method != http.MethodGet || r.body != 0 {
			t.Fatalf("request %+v is not a bodiless GET", r)
		}
		paths[r.path] = true
	}
	if !paths["/"] || !paths["/login"] {
		t.Fatalf("paths requested: %v", paths)
	}

	// Data minimisation: the body content never reaches the evidence.
	if strings.Contains(string(out.Result.Evidence), secretValue) {
		t.Fatal("response content leaked into the evidence")
	}

	// Replay findings: one info/confirmed record per technique.
	batch, err := detectcheck.Findings(out.Result.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 2 {
		t.Fatalf("%d findings, want 2", len(batch.Findings))
	}
	for _, f := range batch.Findings {
		if f.Rule != detectcheck.RuleTechniqueReplayed || f.Severity != "info" || f.Confidence != "confirmed" {
			t.Fatalf("finding: %+v", f)
		}
	}

	// Reproducible (§13): a second, equally approved run gives the same bytes.
	req2 := e.plan("c1", "run-2", srv.port, techs)
	e.approve(req2, "bob")
	out2 := e.submit(req2)
	if out2.Status != orchestrator.StatusExecuted {
		t.Fatalf("second run: status = %s (%v)", out2.Status, out2.Decision.Reasons)
	}
	if string(out2.Result.Evidence) != string(out.Result.Evidence) {
		t.Fatal("two runs of the same service differ")
	}

	// Coverage: the client's SOC detected one technique out of two.
	m, err := detectcheck.Compare(now, out.Result.Evidence, []byte(`{"detections":[{"attck_id":"T1046","detected_at":"`+now.Format(time.RFC3339)+`"}],"weights":{"T1190":"high"}}`))
	if err != nil {
		t.Fatal(err)
	}
	states := map[string]string{}
	for _, te := range m.Techniques {
		states[te.AttckID] = te.State
	}
	if states["T1046"] != detectcheck.StateDetected || states["T1190"] != detectcheck.StateNotDetected {
		t.Fatalf("coverage states: %v", states)
	}
	mb, err := m.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	gaps, err := detectcheck.CoverageFindings(mb)
	if err != nil {
		t.Fatal(err)
	}
	if len(gaps.Findings) != 1 || gaps.Findings[0].Rule != detectcheck.RuleCoverageGap ||
		gaps.Findings[0].Severity != "high" || gaps.Findings[0].Confidence != "confirmed" ||
		!strings.Contains(gaps.Findings[0].Target, "T1190") {
		t.Fatalf("coverage findings: %+v", gaps.Findings)
	}

	// The ledger is the reference list: one egress.connect per request of the
	// executed request, and no response content in it.
	entries := e.ledger()
	connects := 0
	for _, en := range entries {
		for k, v := range en.Event.Data {
			if strings.Contains(v, secretValue) {
				t.Fatalf("response content in the ledger: %s=%q", k, v)
			}
		}
		if en.Event.RequestID == req.ID && en.Event.Kind == "egress.connect" {
			connects++
		}
	}
	if connects != 2 {
		t.Fatalf("%d connections journaled for the executed request, want 2", connects)
	}
}
