// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package remediate_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/approval"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/remediate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/mandate"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// The end-to-end test runs the production assembly (decision point, ledger,
// approval service, egress controller, orchestrator) with the real L5 engine
// against a local HTTP listener. The egress controller refuses loopback, so
// the listener binds to TEST-NET-1 (RFC 5737); the test is skipped when that
// address cannot be bound.
const testHost = "192.0.2.3"

// responseSecret is in every response body the test server sends. The engine
// must never copy a response body into the evidence, a finding or the ledger:
// only status codes and SHA-256 fingerprints.
const responseSecret = "RESP-SECRET-DO-NOT-LEAK-7f3a"

// changeBody is distinctive so a leak of the raw operator body into the
// evidence (which keeps its fingerprint only) is detectable.
const (
	changeBody   = `{"mode":"hardened-xyz"}`
	rollbackBody = `{"mode":"original-abc"}`
)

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
	method, path, body string
}

type server struct {
	srv  *http.Server
	port int

	mu       sync.Mutex
	cfg      string
	accepted []recordedRequest
}

func (s *server) requests() []recordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recordedRequest(nil), s.accepted...)
}

func (s *server) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg, s.accepted = rollbackBody, nil
}

func (s *server) config() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

func startServer(t *testing.T) *server {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s (egress refuses loopback): %v", testHost, err)
	}
	s := &server{port: ln.Addr().(*net.TCPAddr).Port, cfg: rollbackBody}
	mux := http.NewServeMux()
	// handle records method, path and body, then answers; set (when non-nil)
	// runs under the lock with the received body.
	handle := func(path string, status int, set func(body string)) {
		mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
			b, _ := io.ReadAll(r.Body)
			s.mu.Lock()
			s.accepted = append(s.accepted, recordedRequest{method: r.Method, path: r.URL.Path, body: string(b)})
			if set != nil && r.Method != http.MethodGet {
				set(string(b))
			}
			cfg := s.cfg
			s.mu.Unlock()
			w.WriteHeader(status)
			if r.Method == http.MethodGet {
				_, _ = w.Write([]byte("config=" + cfg + " " + responseSecret))
				return
			}
			_, _ = w.Write([]byte("answer " + responseSecret))
		})
	}
	// /cfg is the verify path and the real configuration: PUT replaces it.
	handle("/cfg", 200, func(body string) { s.cfg = body })
	// /broken refuses the change.
	handle("/broken", 500, nil)
	// /noop accepts the change (200) but does nothing.
	handle("/noop", 200, nil)
	s.srv = &http.Server{Handler: mux}
	go func() { _ = s.srv.Serve(ln) }()
	t.Cleanup(func() { _ = s.srv.Close() })
	return s
}

type env struct {
	t *testing.T
	// approverKeys are the approvers' signing keys: L4/L5 approvals must carry
	// a real Ed25519 signature (the development verifier refuses them).
	approverKeys map[string]ed25519.PrivateKey
	a            *app.App
	eng          *remediate.Engine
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
	// L5 requires two distinct approvers, one of them client side
	// (approval/doc.go).
	st.AddApprover("m1", "bob", policy.ProviderApprover)
	st.AddApprover("m1", "carol", policy.ProviderApprover)
	st.AddApprover("m1", "dave", policy.ClientApprover)
	remediate.Register(st)

	e := &env{t: t, approverKeys: map[string]ed25519.PrivateKey{}}
	reg := approval.NewMemKeyRegistry()
	for _, who := range []string{"bob", "carol", "dave"} {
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
			e.eng = remediate.Factory(remediate.Config{Clock: fixedClock(now)})(c).(*remediate.Engine)
			return e.eng
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	e.a = a
	m := model.Mandate{
		ID: "m1", OrgID: "org1", AssetIDs: []string{"a-host"}, MaxLevel: model.L5, Version: 1,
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
		ID: campaign, MandateID: "m1", Techniques: []string{remediate.TechniqueReversibleConfigChange},
		NotBefore: from, NotAfter: to,
	}, policy.NotifySOC)
}

// plan builds the request for a change to endpoint, always rolling back with a
// PUT of rollbackBody on /cfg and verifying on /cfg.
func (e *env) plan(campaign, runID string, port int, endpoint string) model.ActionRequest {
	e.t.Helper()
	reqs, err := e.eng.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m1", RequestedBy: "alice", Targets: []string{testHost + "/32"},
		Params: map[string]string{
			remediate.ParamEndpoint: endpoint, remediate.ParamMethod: "PUT", remediate.ParamChangeBody: changeBody,
			remediate.ParamRollbackMethod: "PUT", remediate.ParamRollbackEndpoint: "/cfg", remediate.ParamRollbackBody: rollbackBody,
			remediate.ParamVerifyPath: "/cfg", remediate.ParamJustification: "tighten the exposed option, agreed with the client",
			remediate.ParamScheme: "http", remediate.ParamHost: testHost,
			remediate.ParamRunID: runID, "campaign": campaign,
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

func (e *env) approveFully(req model.ActionRequest) {
	e.t.Helper()
	e.approve(req, "bob")
	e.approve(req, "dave")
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

func methodsPaths(rs []recordedRequest) string {
	var s []string
	for _, r := range rs {
		s = append(s, r.method+" "+r.path)
	}
	return strings.Join(s, ", ")
}

func decode(t *testing.T, ev []byte) remediate.Report {
	t.Helper()
	var rep remediate.Report
	if err := json.Unmarshal(ev, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Format != remediate.ReportFormat || rep.Level != "L5" || !rep.Complete || rep.Engine != "remediate" {
		t.Fatalf("report: %+v", rep)
	}
	return rep
}

// noLeak fails if any raw response body or raw operator body reached bytes
// that are stored (evidence, findings).
func noLeak(t *testing.T, what string, b []byte) {
	t.Helper()
	for _, s := range []string{responseSecret, "hardened-xyz", "original-abc"} {
		if strings.Contains(string(b), s) {
			t.Fatalf("%q leaked into %s", s, what)
		}
	}
}

func TestEndToEnd(t *testing.T) {
	now := time.Now().UTC()
	srv := startServer(t)
	e := newEnv(t, now)

	// Out of campaign frame: refused before any connection.
	noFrame := e.plan("unframed", "no-frame", srv.port, "/cfg")
	e.approveFully(noFrame)
	if out := e.submit(noFrame); out.Status == orchestrator.StatusExecuted {
		t.Fatalf("an unframed L5 request must not execute: %+v", out)
	}
	if n := len(srv.requests()); n != 0 {
		t.Fatalf("an unframed request reached the server: %v", srv.requests())
	}

	// Framed and open, but unapproved: awaiting approval.
	e.announce("c1", now.Add(-time.Hour), now.Add(time.Hour))
	req := e.plan("c1", "run-1", srv.port, "/cfg")
	if out := e.submit(req); out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("status = %s (%v), want awaiting approval", out.Status, out.Decision.Reasons)
	}
	// One approval is not enough; two provider-side approvals are not enough
	// either (no client side).
	e.approve(req, "bob")
	if out := e.submit(req); out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("one approval at L5: status = %s, want awaiting", out.Status)
	}
	e.approve(req, "carol")
	if out := e.submit(req); out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("two provider approvals at L5: status = %s (%v), want awaiting (no client approver)", out.Status, out.Decision.Reasons)
	}
	if n := len(srv.requests()); n != 0 {
		t.Fatalf("an under-approved request reached the server: %v", srv.requests())
	}

	// The client-side approval completes it.
	e.approve(req, "dave")
	out := e.submit(req)
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status = %s (%v), want executed", out.Status, out.Decision.Reasons)
	}
	rep := decode(t, out.Result.Evidence)

	// The change was sent with the right method and body, between the two
	// state captures; nothing else.
	got := srv.requests()
	want := []recordedRequest{{"GET", "/cfg", ""}, {"PUT", "/cfg", changeBody}, {"GET", "/cfg", ""}}
	if len(got) != len(want) {
		t.Fatalf("requests: %s", methodsPaths(got))
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("request %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if srv.config() != changeBody {
		t.Fatalf("server config = %q, the change did not take effect", srv.config())
	}
	if rep.Outcome != remediate.OutcomeApplied || rep.Rollback.Attempted || rep.Change.Status != 200 || rep.Change.Method != "PUT" || rep.Change.Endpoint != "/cfg" {
		t.Fatalf("report: %+v", rep)
	}
	if !rep.Before.Reachable || !rep.After.Reachable || rep.Before.SHA256 == "" || rep.After.SHA256 == "" || rep.Before.SHA256 == rep.After.SHA256 || !rep.StateChanged {
		t.Fatalf("states: before %+v after %+v changed=%v", rep.Before, rep.After, rep.StateChanged)
	}
	wantSum := sha256.Sum256([]byte(changeBody))
	if rep.Change.BodySHA256 != hex.EncodeToString(wantSum[:]) || rep.Rollback.Plan.BodySHA256 == "" || rep.Rollback.Plan.Method != "PUT" {
		t.Fatalf("fingerprints: change %+v plan %+v", rep.Change, rep.Rollback.Plan)
	}
	// Data minimisation.
	noLeak(t, "the evidence", out.Result.Evidence)
	noLeak(t, "the summary", []byte(out.Result.Summary))

	// Finding: one Info/Confirmed trace of the action.
	batch, err := remediate.Findings(out.Result.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 1 || batch.Findings[0].Severity != "info" || batch.Findings[0].Confidence != "confirmed" ||
		batch.Findings[0].Rule != remediate.RuleChangeApplied || !strings.HasSuffix(batch.Findings[0].Target, "/cfg") {
		t.Fatalf("findings: %+v", batch.Findings)
	}
	fj, _ := json.Marshal(batch)
	noLeak(t, "a finding", fj)

	// Reproducible (§13): the same service state and an equally approved
	// request give the same bytes.
	srv.reset()
	req2 := e.plan("c1", "run-2", srv.port, "/cfg")
	e.approveFully(req2)
	out2 := e.submit(req2)
	if out2.Status != orchestrator.StatusExecuted {
		t.Fatalf("second run: status = %s (%v)", out2.Status, out2.Decision.Reasons)
	}
	if string(out2.Result.Evidence) != string(out.Result.Evidence) {
		t.Fatal("two runs against the same service state differ")
	}

	// The change is refused by the service (500): the declared rollback runs
	// and is recorded.
	srv.reset()
	req3 := e.plan("c1", "run-3", srv.port, "/broken")
	e.approveFully(req3)
	out3 := e.submit(req3)
	if out3.Status != orchestrator.StatusExecuted {
		t.Fatalf("failing change: status = %s (%v)", out3.Status, out3.Decision.Reasons)
	}
	rep3 := decode(t, out3.Result.Evidence)
	got = srv.requests()
	if methodsPaths(got) != "GET /cfg, PUT /broken, GET /cfg, PUT /cfg" || got[3].body != rollbackBody || got[1].body != changeBody {
		t.Fatalf("requests: %+v", got)
	}
	if rep3.Change.Status != 500 || rep3.Outcome != remediate.OutcomeRolledBack || !rep3.Rollback.Attempted ||
		rep3.Rollback.Plan.Status != 200 || rep3.Rollback.Reason == "" || rep3.StateChanged {
		t.Fatalf("report: %+v", rep3)
	}
	noLeak(t, "the evidence", out3.Result.Evidence)
	b3, err := remediate.Findings(out3.Result.Evidence)
	if err != nil || len(b3.Findings) != 1 || b3.Findings[0].Rule != remediate.RuleChangeRolledBack || b3.Findings[0].Severity != "info" {
		t.Fatalf("findings: %+v %v", b3.Findings, err)
	}

	// The service says 200 but the verification shows no effect: rolled back.
	srv.reset()
	req4 := e.plan("c1", "run-4", srv.port, "/noop")
	e.approveFully(req4)
	out4 := e.submit(req4)
	if out4.Status != orchestrator.StatusExecuted {
		t.Fatalf("no-effect change: status = %s (%v)", out4.Status, out4.Decision.Reasons)
	}
	rep4 := decode(t, out4.Result.Evidence)
	if rep4.Change.Status != 200 || rep4.StateChanged || rep4.Outcome != remediate.OutcomeRolledBack || !rep4.Rollback.Attempted ||
		methodsPaths(srv.requests()) != "GET /cfg, PUT /noop, GET /cfg, PUT /cfg" {
		t.Fatalf("report: %+v / %s", rep4, methodsPaths(srv.requests()))
	}

	// The ledger never holds a response body, and journals every connection.
	entries := e.ledger()
	connects := map[string]int{}
	for _, en := range entries {
		for k, v := range en.Event.Data {
			if strings.Contains(v, responseSecret) {
				t.Fatalf("response body in the ledger: %s=%q", k, v)
			}
		}
		if en.Event.Kind == "egress.connect" {
			connects[en.Event.RequestID]++
		}
	}
	if connects[req.ID] != 3 || connects[req3.ID] != 4 || connects[req4.ID] != 4 {
		t.Fatalf("journaled connections: %v (want %s=3, %s=4, %s=4)", connects, req.ID, req3.ID, req4.ID)
	}
}
