// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webcheck_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"html"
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
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/webcheck"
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
const testHost = "192.0.2.3"

// secretMarker stands for real content of a page (a credential in an error
// page, a value in a listing). The engine examines a bounded part of each
// body but stores none of it: it must never appear anywhere the engine
// writes (report, finding, ledger).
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

type recordedRequest struct {
	method   string
	path     string
	rawQuery string
	body     int // bytes read from the request body
}

// server is a deliberately defective web application, recording every
// request so the test can check the engine only sends idempotent GETs.
type server struct {
	ln   net.Listener
	srv  *http.Server
	port int

	mu       sync.Mutex
	accepted []recordedRequest
	// followed counts requests to /landed, where /go would send a client that
	// followed its redirect: it must stay zero.
	followed int
}

func (s *server) requests() []recordedRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]recordedRequest(nil), s.accepted...)
}

func hardened(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", "default-src 'self'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
}

func startServer(t *testing.T) *server {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(testHost, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s (egress refuses loopback): %v", testHost, err)
	}
	s := &server{ln: ln, port: ln.Addr().(*net.TCPAddr).Port}
	mux := http.NewServeMux()
	handle := func(pattern string, h http.HandlerFunc) {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			n, _ := io.Copy(io.Discard, r.Body)
			s.mu.Lock()
			s.accepted = append(s.accepted, recordedRequest{method: r.Method, path: r.URL.Path, rawQuery: r.URL.RawQuery, body: int(n)})
			s.mu.Unlock()
			h(w, r)
		})
	}
	// No security header at all.
	handle("/bare", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html><body>welcome</body></html>"))
	})
	// All reviewed headers present.
	handle("/hardened", func(w http.ResponseWriter, r *http.Request) {
		hardened(w)
		_, _ = w.Write([]byte("<html><body>welcome</body></html>"))
	})
	// Directory listing enabled.
	handle("/files/", func(w http.ResponseWriter, r *http.Request) {
		hardened(w)
		_, _ = w.Write([]byte("<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1><a href=\"" + secretMarker + ".txt\">x</a></body></html>"))
	})
	// Open redirect: sends the client wherever "next" says.
	handle("/go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	// Not an open redirect: ignores the parameter.
	handle("/safe-go", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/landed", http.StatusFound)
	})
	handle("/landed", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.followed++
		s.mu.Unlock()
	})
	// Reflects "q" without output encoding.
	handle("/echo", func(w http.ResponseWriter, r *http.Request) {
		hardened(w)
		_, _ = w.Write([]byte("<html><body><p>you searched " + r.URL.Query().Get("q") + "</p>" + secretMarker + "</body></html>"))
	})
	// Reflects "q" encoded.
	handle("/echo-safe", func(w http.ResponseWriter, r *http.Request) {
		hardened(w)
		_, _ = w.Write([]byte("<html><body><p>you searched " + html.EscapeString(r.URL.Query().Get("q")) + "</p></body></html>"))
	})
	// Verbose error page on a malformed value.
	handle("/err", func(w http.ResponseWriter, r *http.Request) {
		hardened(w)
		if strings.Contains(r.URL.RawQuery, "%ZZ") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte("<pre>Traceback (most recent call last):\n  File \"app.py\", line 3\nDB_PASSWORD=" + secretMarker + "</pre>"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	// Generic error page.
	handle("/err-safe", func(w http.ResponseWriter, r *http.Request) {
		hardened(w)
		if strings.Contains(r.URL.RawQuery, "%ZZ") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("bad request"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	// Time-based SQL injection: pauses when the value carries a SLEEP
	// expression (a real app would do so because the expression ran in the
	// database); otherwise answers at once.
	handle("/item", func(w http.ResponseWriter, r *http.Request) {
		hardened(w)
		if strings.Contains(r.URL.RawQuery, "SLEEP") {
			time.Sleep(3200 * time.Millisecond)
		}
		_, _ = w.Write([]byte("ok"))
	})
	// Not injectable: ignores the value, answers at once.
	handle("/item-safe", func(w http.ResponseWriter, r *http.Request) {
		hardened(w)
		_, _ = w.Write([]byte("ok"))
	})
	s.srv = &http.Server{Handler: mux}
	go func() { _ = s.srv.Serve(ln) }()
	t.Cleanup(func() { _ = s.srv.Close() })
	return s
}

type env struct {
	t   *testing.T
	a   *app.App
	eng *webcheck.Engine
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
	webcheck.Register(st)

	e := &env{t: t}
	dir := t.TempDir()
	a, err := app.New(app.Config{
		DataDir: dir, KeyPath: filepath.Join(dir, "k", "dev.key"), Stores: st,
		MandateKeys: keys{"org1/k1": {OrgID: "org1", Signer: "officer", KeyID: "k1", PublicKey: pub}},
		Dialer:      net.Dialer{Timeout: time.Second},
		Clock:       fixedClock(now),
		Engines: []app.EngineFactory{func(c *egress.Controller) orchestrator.Engine {
			e.eng = webcheck.Factory(webcheck.Config{Clock: fixedClock(now)})(c).(*webcheck.Engine)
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
		ID: campaign, MandateID: "m1", Techniques: []string{webcheck.TechniqueWebExposure},
		NotBefore: from, NotAfter: to,
	}, policy.NotifySOC)
}

// declared is the operator's declaration: every control, on both a defective
// and a sound endpoint.
var declared = map[string]string{
	webcheck.ParamPaths:          "/bare,/hardened,/files/",
	webcheck.ParamRedirectParams: "/go:next,/safe-go:next",
	webcheck.ParamReflectParams:  "/echo:q,/echo-safe:q",
	webcheck.ParamErrorParams:    "/err:id,/err-safe:id",
	webcheck.ParamSQLTimeParams:  "/item:id,/item-safe:id",
}

// plan builds one request. Each call needs its own runID: Plan derives the
// request ID from the mandate, technique, target and run ID only, so two
// otherwise-different requests on the same target would collide without it.
func (e *env) plan(campaign, runID string, port int) model.ActionRequest {
	e.t.Helper()
	params := map[string]string{
		webcheck.ParamScheme: "http", webcheck.ParamHost: testHost,
		webcheck.ParamRunID: runID, "campaign": campaign,
		"ports": strconv.Itoa(port), "rate_rps": "20",
	}
	for k, v := range declared {
		params[k] = v
	}
	reqs, err := e.eng.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m1", RequestedBy: "alice", Targets: []string{testHost + "/32"}, Params: params,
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

	// Out of campaign frame: refused before any connection.
	noFrame := e.plan("unframed", "no-frame", srv.port)
	if out := e.submit(noFrame); out.Status == orchestrator.StatusExecuted {
		t.Fatalf("an unframed L3 request must not execute: %+v", out)
	}
	// Campaign framed, but its window is in the past: refused.
	e.announce("c-past", now.Add(-2*time.Hour), now.Add(-time.Hour))
	pastWindow := e.plan("c-past", "past-window", srv.port)
	if out := e.submit(pastWindow); out.Status == orchestrator.StatusExecuted {
		t.Fatalf("a request outside the campaign window must not execute: %+v", out)
	}
	if n := len(srv.requests()); n != 0 {
		t.Fatalf("%d refused request(s) reached the server", n)
	}

	// Framed and open, not approved yet: awaiting approval, nothing sent.
	e.announce("c1", now.Add(-time.Hour), now.Add(time.Hour))
	req := e.plan("c1", "run-1", srv.port)
	out := e.submit(req)
	if out.Status != orchestrator.StatusAwaitingApproval {
		t.Fatalf("status = %s (%v), want awaiting approval", out.Status, out.Decision.Reasons)
	}
	if n := len(srv.requests()); n != 0 {
		t.Fatalf("an unapproved request reached the server (%d)", n)
	}

	// Approved: it runs, through the egress controller.
	e.approve(req)
	out = e.submit(req)
	if out.Status != orchestrator.StatusExecuted {
		t.Fatalf("status = %s (%v), want executed", out.Status, out.Decision.Reasons)
	}
	// The summary names the level of the request (C12).
	if want := "webcheck " + req.Level.String() + " web-exposure-check:"; !strings.HasPrefix(out.Result.Summary, want) {
		t.Fatalf("summary %q, want prefix %q", out.Result.Summary, want)
	}
	var rep webcheck.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Format != webcheck.ReportFormat || rep.Level != "L3" || !rep.Complete {
		t.Fatalf("report: %+v", rep)
	}
	// 3 paths + 2 redirect + 2 reflect + 2 error parameters = 9 requests.
	if rep.Stats.Attempts != 9 || rep.Stats.Responded != 9 {
		t.Fatalf("stats: %+v", rep.Stats)
	}
	// 4 missing headers on /bare + 1 listing + 1 redirect + 1 encoding + 1 error.
	if rep.Stats.Defects != 8 {
		t.Fatalf("defects: %+v", rep.Stats)
	}
	if len(rep.Addresses) != 1 {
		t.Fatalf("addresses: %+v", rep.Addresses)
	}
	a := rep.Addresses[0]
	pages := map[string]webcheck.PageResult{}
	for _, p := range a.Pages {
		pages[p.Path] = p
	}
	if got := strings.Join(pages["/bare"].MissingHeaders, ","); got != "Content-Security-Policy,X-Content-Type-Options,X-Frame-Options,Referrer-Policy" {
		t.Fatalf("/bare missing headers (HSTS is skipped over http): %q", got)
	}
	if len(pages["/hardened"].MissingHeaders) != 0 || pages["/hardened"].DirectoryListing {
		t.Fatalf("/hardened: %+v", pages["/hardened"])
	}
	if !pages["/files/"].DirectoryListing || pages["/bare"].DirectoryListing {
		t.Fatalf("listing: %+v %+v", pages["/files/"], pages["/bare"])
	}
	redirects := map[string]webcheck.RedirectResult{}
	for _, r := range a.Redirects {
		redirects[r.Path] = r
	}
	if r := redirects["/go"]; !r.RedirectsToWitness || r.Status != 302 || r.LocationHost != "ghost-witness.invalid" {
		t.Fatalf("/go: %+v", r)
	}
	if r := redirects["/safe-go"]; r.RedirectsToWitness || r.Status != 302 {
		t.Fatalf("/safe-go: %+v", r)
	}
	refl := map[string]webcheck.ReflectionResult{}
	for _, r := range a.Reflections {
		refl[r.Path] = r
	}
	if r := refl["/echo"]; !r.Reflected || !r.Unencoded || !r.HTML {
		t.Fatalf("/echo: %+v", r)
	}
	if r := refl["/echo-safe"]; !r.Reflected || r.Unencoded {
		t.Fatalf("/echo-safe: %+v", r)
	}
	errs := map[string]webcheck.ErrorResult{}
	for _, r := range a.Errors {
		errs[r.Path] = r
	}
	if r := errs["/err"]; len(r.Signatures) != 1 || r.Signatures[0] != "python-traceback" || r.Status != 500 {
		t.Fatalf("/err: %+v", r)
	}
	if r := errs["/err-safe"]; len(r.Signatures) != 0 {
		t.Fatalf("/err-safe: %+v", r)
	}

	// Read-only: every request the server saw was a plain GET without a body,
	// nothing but the nine declared checks, and the redirect was not followed.
	seen := srv.requests()
	if len(seen) != 9 {
		t.Fatalf("%d requests reached the server, want 9: %+v", len(seen), seen)
	}
	for _, r := range seen {
		if r.method != http.MethodGet || r.body != 0 {
			t.Fatalf("request %+v is not a bodiless GET", r)
		}
	}
	srv.mu.Lock()
	followed := srv.followed
	srv.mu.Unlock()
	if followed != 0 {
		t.Fatal("the redirect was followed")
	}
	// The values sent are the inert ones, nothing else.
	for _, r := range seen {
		switch r.path {
		case "/echo", "/echo-safe":
			if r.rawQuery != "q=ghostmark9f3a%22ghostmark9f3a" {
				t.Fatalf("reflection value: %q", r.rawQuery)
			}
		case "/err", "/err-safe":
			if r.rawQuery != "id=%ZZ" {
				t.Fatalf("error value: %q", r.rawQuery)
			}
		}
	}

	// No leak: what the pages actually held never reaches the evidence.
	if strings.Contains(string(out.Result.Evidence), secretMarker) {
		t.Fatal("page content leaked into the evidence")
	}

	// Findings: one per detected defect, with the rule and severity of each
	// class, all confirmed; sound endpoints give none.
	batch, err := webcheck.Findings(out.Result.Evidence)
	if err != nil {
		t.Fatal(err)
	}
	if len(batch.Findings) != 8 || !batch.Complete {
		t.Fatalf("%d findings, want 8", len(batch.Findings))
	}
	want := map[string]string{
		webcheck.RuleMissingHeader: "low", webcheck.RuleDirListing: "medium", webcheck.RuleOpenRedirect: "medium",
		webcheck.RuleOutputEncoding: "high", webcheck.RuleErrorDisclosure: "medium", webcheck.RuleSQLInjection: "high",
	}
	count := map[string]int{}
	for _, f := range batch.Findings {
		count[f.Rule]++
		if string(f.Severity) != want[f.Rule] || f.Confidence != "confirmed" || f.Technique != webcheck.TechniqueWebExposure {
			t.Fatalf("finding %+v", f)
		}
		for _, bad := range []string{"/hardened", "/safe-go", "/echo-safe", "/err-safe", "/item-safe"} {
			if strings.Contains(f.Target, bad) {
				t.Fatalf("a sound endpoint produced a finding: %+v", f)
			}
		}
	}
	if count[webcheck.RuleMissingHeader] != 4 || count[webcheck.RuleDirListing] != 1 || count[webcheck.RuleOpenRedirect] != 1 ||
		count[webcheck.RuleOutputEncoding] != 1 || count[webcheck.RuleErrorDisclosure] != 1 || count[webcheck.RuleSQLInjection] != 1 {
		t.Fatalf("findings per rule: %v", count)
	}
	findingJSON, err := json.Marshal(batch)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(findingJSON), secretMarker) {
		t.Fatal("page content leaked into a finding")
	}

	// Reproducible (§13): a second, equally approved review gives the same bytes.
	req2 := e.plan("c1", "run-2", srv.port)
	e.approve(req2)
	out2 := e.submit(req2)
	if out2.Status != orchestrator.StatusExecuted {
		t.Fatalf("second review: status = %s (%v)", out2.Status, out2.Decision.Reasons)
	}
	if string(out2.Result.Evidence) != string(out.Result.Evidence) {
		t.Fatal("two reviews of the same service differ")
	}

	// The ledger: every step in order, one egress.connect per request, no leak.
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
	if connects != 9 {
		t.Fatalf("%d connections journaled, want 9", connects)
	}
	denied := 0
	for _, en := range entries {
		for k, v := range en.Event.Data {
			if strings.Contains(v, secretMarker) {
				t.Fatalf("page content in the ledger: %s=%q", k, v)
			}
		}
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
