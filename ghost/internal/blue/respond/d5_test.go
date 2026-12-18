// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func (x *rig) userAlert(user string, sev detect.Severity) detect.Alert {
	x.alert++
	return detect.Alert{ID: "al-" + strings.Repeat("u", x.alert), Rule: "auth.failures.account", Severity: sev,
		Org: "acme", MandateID: "m-1", Entity: monitor.Key{Org: "acme", Kind: monitor.EntityUser, Value: user}, Count: 10}
}

func (l *ledger) count(kind string) int {
	n := 0
	for _, k := range l.kinds() {
		if k == kind {
			n++
		}
	}
	return n
}

// A chained entry is planned only once its parent was applied, and only
// for alerts at or above its minimum severity.
func TestChainedPlaybook(t *testing.T) {
	x := newRig(t,
		Play{Rule: "auth.failures.account", Action: ActionSessionRevoke, Mode: ModeAuto},
		Play{Rule: "auth.failures.account", Action: ActionAccountDisable, Mode: ModePropose, After: ActionSessionRevoke, MinSeverity: "high"},
	)
	out := x.handle(x.userAlert("alice", detect.SevMedium))
	if len(out) != 1 || out[0].Status != StatusExecuted || out[0].Action != ActionSessionRevoke {
		t.Fatalf("%+v", out)
	}
	if st := x.r.Stats(); st.BelowSeverity != 1 || st.Chained != 0 {
		t.Fatalf("medium alert chained: %+v", st)
	}

	out = x.handle(x.userAlert("bob", detect.SevHigh))
	if len(out) != 1 || out[0].Status != StatusExecuted {
		t.Fatalf("%+v", out)
	}
	list := x.r.List("", 0)
	if len(list) != 3 || list[0].Action != ActionAccountDisable || list[0].Status != StatusProposed || list[0].After != ActionSessionRevoke {
		t.Fatalf("follow-up not planned: %+v", list[0])
	}
	if st := x.r.Stats(); st.Chained != 1 {
		t.Fatalf("%+v", st)
	}

	// A parent waiting for approval chains nothing until it is applied.
	x.c.outcome = model.NeedsApproval
	x.handle(x.userAlert("carol", detect.SevCritical))
	if n := len(x.r.List("", 0)); n != 4 {
		t.Fatalf("chained before the parent was applied: %d", n)
	}
	x.c.outcome = model.Allow
	parent := x.r.List(StatusAwaitingApproval, 0)[0]
	if _, err := x.r.Submit(ctx, parent.ID, "op"); err != nil {
		t.Fatal(err)
	}
	if got := x.r.List("", 0)[0]; got.Action != ActionAccountDisable || got.Request.Params["account"] != "carol" {
		t.Fatalf("follow-up after approval: %+v", got)
	}
}

// A follow-up whose plan cannot be journaled is planned at the next Handle.
func TestChainRetry(t *testing.T) {
	x := newRig(t,
		Play{Rule: "auth.failures.account", Action: ActionSessionRevoke, Mode: ModeAuto},
		Play{Rule: "auth.failures.account", Action: ActionAccountDisable, Mode: ModePropose, After: ActionSessionRevoke},
	)
	var a = x.userAlert("dave", detect.SevHigh)
	// Fail the second plan only: the parent's plan goes through.
	calls := 0
	orig := x.c.engine
	_ = orig
	x.l.mu.Lock()
	x.l.failOn = map[string]bool{}
	x.l.mu.Unlock()
	wrapped := x.r.cfg.Journal
	x.r.cfg.Journal = func(ctx context.Context, kind, m, who string, d map[string]string) error {
		if kind == JournalPlanned {
			calls++
			if calls == 2 {
				return errBoom
			}
		}
		return wrapped(ctx, kind, m, who, d)
	}
	x.handle(a)
	if n := len(x.r.List("", 0)); n != 1 || x.r.cfg.Journal == nil {
		t.Fatalf("%d", n)
	}
	x.handle()
	if l := x.r.List("", 0); len(l) != 2 || l[0].Action != ActionAccountDisable {
		t.Fatalf("follow-up not retried: %+v", l)
	}
}

// An applied response can be lifted before its term by a person, through
// the same path; the release is not held by the emergency stop; a release
// cannot be released, nor a response twice.
func TestReleaseLifecycle(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto, DurationMinutes: 30})
	resp := x.handle(x.srcAlert("203.0.113.9"))[0]
	if resp.Status != StatusExecuted || resp.Ref != "sim-1" || !resp.ExpiresAt.Equal(t0.Add(30*time.Minute)) {
		t.Fatalf("%+v", resp)
	}
	if a := x.r.Active(t0); len(a) != 1 || a[0].ID != resp.ID {
		t.Fatalf("active %+v", a)
	}
	if a := x.r.Active(t0.Add(31 * time.Minute)); len(a) != 0 {
		t.Fatal("expired response still active")
	}
	if _, err := x.r.Release(ctx, resp.ID, "intruder"); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("release by an intruder: %v", err)
	}
	if x.l.count(JournalReleasePlanned) != 0 {
		t.Fatal("refused release planned")
	}
	// The emergency stop holds new responses, not releases.
	if err := x.g.Halt(ctx, "soc", "drill"); err != nil {
		t.Fatal(err)
	}
	rel, err := x.r.Release(ctx, resp.ID, "op")
	if err != nil || rel.Status != StatusExecuted || rel.Releases != resp.ID {
		t.Fatalf("%+v %v", rel, err)
	}
	if req := rel.Request; req.Technique != ReleaseTechnique || req.RequestedBy != "op" || req.Params[ParamRef] != "sim-1" ||
		req.Params["ports"] != "443" || req.Params["address"] != "203.0.113.9" || req.Level != model.L5 {
		t.Fatalf("release request %+v", req)
	}
	orders := x.exec.Orders()
	if last := orders[len(orders)-1]; last.Release != "sim-1" || last.Action != ActionAddressBlock || last.Target != "fw.acme.example" {
		t.Fatalf("%+v", last)
	}
	if got, _ := x.r.Get(resp.ID); got.Released != rel.ID {
		t.Fatalf("original not marked released: %+v", got)
	}
	if len(x.r.Active(t0)) != 0 || x.l.count(JournalReleasePlanned) != 1 {
		t.Fatal("still active, or release not journaled")
	}
	if _, err := x.r.Release(ctx, resp.ID, "op"); err == nil {
		t.Fatal("released twice")
	}
	if _, err := x.r.Release(ctx, rel.ID, "op"); err == nil {
		t.Fatal("a release released")
	}
	// A new response is held meanwhile.
	if out := x.handle(x.srcAlert("203.0.113.10")); out[0].Status != StatusHeld {
		t.Fatalf("%+v", out[0])
	}
	if _, err := x.r.Release(ctx, out0(x), "op"); err == nil {
		t.Fatal("a held response released")
	}
}

func out0(x *rig) string { return x.r.List(StatusHeld, 1)[0].ID }

// The release journal comes first: without it, nothing is submitted.
func TestReleaseJournalFirst(t *testing.T) {
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto})
	resp := x.handle(x.srcAlert("203.0.113.9"))[0]
	x.l.failOn[JournalReleasePlanned] = true
	before := x.c.calls
	if _, err := x.r.Release(ctx, resp.ID, "op"); err == nil {
		t.Fatal("release without the ledger")
	}
	if x.c.calls != before || len(x.exec.Orders()) != 1 {
		t.Fatal("submitted without the ledger")
	}
}

func releaseReq(o Order, mod func(*model.ActionRequest)) (model.ExecutionToken, model.ActionRequest) {
	req := model.ActionRequest{ID: "resp-rel", Engine: EngineName, Technique: ReleaseTechnique, Level: model.L5,
		Targets: []string{"fw.acme.example"}, MandateID: "m-1",
		Params: map[string]string{"campaign": Campaign, ParamReleasedAction: string(ActionAddressBlock), "address": "203.0.113.9",
			ParamRef: "sim-1", ParamReleases: "resp-0123456789abcdef01234567"}}
	if mod != nil {
		mod(&req)
	}
	return model.ExecutionToken{RequestID: req.ID, RequestDigest: req.Digest()}, req
}

func TestEngineRefusesBadReleases(t *testing.T) {
	st := settings(Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto})
	exec := NewSimulatedExecutor(clock)
	e := NewEngine(NewGuard(nil, clock), exec, &st)
	tok, req := releaseReq(Order{}, nil)
	if _, err := e.Execute(ctx, tok, req); err != nil {
		t.Fatal(err)
	}
	for name, mod := range map[string]func(*model.ActionRequest){
		"other target":    func(r *model.ActionRequest) { r.Targets = []string{"other.acme.example"} },
		"bad reference":   func(r *model.ActionRequest) { r.Params[ParamRef] = "../x" },
		"bad response id": func(r *model.ActionRequest) { r.Params[ParamReleases] = "x" },
		"unknown action":  func(r *model.ActionRequest) { r.Params[ParamReleasedAction] = "wipe" },
		"no campaign":     func(r *model.ActionRequest) { delete(r.Params, "campaign") },
		"bad subject":     func(r *model.ActionRequest) { r.Params["address"] = "127.0.0.1" },
		"level":           func(r *model.ActionRequest) { r.Level = model.L3 },
		"two targets":     func(r *model.ActionRequest) { r.Targets = append(r.Targets, "fw.acme.example") },
	} {
		tok, req := releaseReq(Order{}, mod)
		if _, err := e.Execute(ctx, tok, req); err == nil {
			t.Errorf("%s: release accepted", name)
		}
	}
	tok, req = releaseReq(Order{}, nil)
	tok.RequestID = "other"
	if _, err := e.Execute(ctx, tok, req); err == nil {
		t.Fatal("token of another request")
	}
	if _, err := NewEngine(NewGuard(nil, clock), exec, nil).Execute(ctx, tok, req); err == nil {
		t.Fatal("release without playbook")
	}
}

func TestD5SettingsValidate(t *testing.T) {
	base := func(mod func(*Settings)) Settings {
		s := Settings{Responder: "r", Executor: ExecutorAPI,
			Enforcement: map[Action]string{ActionAddressBlock: "fw.acme.example", ActionSessionRevoke: "idp.acme.example", ActionAccountDisable: "idp.acme.example"},
			Endpoints: map[Action]Endpoint{
				ActionAddressBlock:  {URL: "https://fw.acme.example:8443/ghost/v1"},
				ActionSessionRevoke: {URL: "https://idp.acme.example/ghost/v1/"},
				ActionHostIsolate:   {URL: "https://target:9443/agent"},
			},
			Playbook: []Play{
				{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto},
				{Rule: "auth.failures.account", Action: ActionSessionRevoke, Mode: ModeAuto},
			}}
		if mod != nil {
			mod(&s)
		}
		return s
	}
	s, err := base(nil).Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	if s.port(ActionAddressBlock) != 8443 || s.port(ActionSessionRevoke) != 443 || s.port(ActionAccountDisable) != DefaultAPIPort {
		t.Fatal("ports")
	}
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose})
	x.r.cfg.Settings = s
	if out := x.handle(x.srcAlert("203.0.113.9")); out[0].Request.Params["ports"] != "8443" || out[0].Request.Params["protocols"] != "tcp" {
		t.Fatalf("token port not in the request: %+v", out[0].Request.Params)
	}
	for name, mod := range map[string]func(*Settings){
		"http":             func(s *Settings) { s.Endpoints[ActionAddressBlock] = Endpoint{URL: "http://fw.acme.example/x"} },
		"other host":       func(s *Settings) { s.Endpoints[ActionAddressBlock] = Endpoint{URL: "https://evil.example/x"} },
		"credentials":      func(s *Settings) { s.Endpoints[ActionAddressBlock] = Endpoint{URL: "https://u:p@fw.acme.example/x"} },
		"query":            func(s *Settings) { s.Endpoints[ActionAddressBlock] = Endpoint{URL: "https://fw.acme.example/x?a=b"} },
		"dot dot":          func(s *Settings) { s.Endpoints[ActionAddressBlock] = Endpoint{URL: "https://fw.acme.example/a/../b"} },
		"port":             func(s *Settings) { s.Endpoints[ActionAddressBlock] = Endpoint{URL: "https://fw.acme.example:99999/x"} },
		"missing":          func(s *Settings) { delete(s.Endpoints, ActionAddressBlock) },
		"unknown action":   func(s *Settings) { s.Endpoints["wipe"] = Endpoint{URL: "https://target/x"} },
		"not api":          func(s *Settings) { s.Executor = ExecutorSimulated },
		"after unknown":    func(s *Settings) { s.Playbook[1].After = ActionHostIsolate },
		"after itself":     func(s *Settings) { s.Playbook[1].After = ActionSessionRevoke },
		"after other rule": func(s *Settings) { s.Playbook[1].After = ActionAddressBlock },
		"bad severity":     func(s *Settings) { s.Playbook[0].MinSeverity = "urgent" },
		"loop": func(s *Settings) {
			s.Playbook = []Play{
				{Rule: "auth.failures.account", Action: ActionSessionRevoke, Mode: ModeAuto, After: ActionAccountDisable},
				{Rule: "auth.failures.account", Action: ActionAccountDisable, Mode: ModePropose, After: ActionSessionRevoke},
			}
		},
		"after off": func(s *Settings) {
			s.Playbook = []Play{
				{Rule: "auth.failures.account", Action: ActionSessionRevoke, Mode: ModeOff},
				{Rule: "auth.failures.account", Action: ActionAccountDisable, Mode: ModePropose, After: ActionSessionRevoke},
			}
		},
	} {
		if _, err := base(mod).Validate(rules); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// fakeOpener checks that every connection goes to an address and port of
// the token, then reaches the test server.
type fakeOpener struct {
	mu     sync.Mutex
	opened []model.ExecutionToken
	port   string
	fail   error
}

type fakeSession struct {
	o   *fakeOpener
	tok model.ExecutionToken
}

func (f *fakeOpener) Open(_ context.Context, tok model.ExecutionToken) (Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return nil, f.fail
	}
	f.opened = append(f.opened, tok)
	return &fakeSession{o: f, tok: tok}, nil
}

func (s *fakeSession) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, _ := net.SplitHostPort(address)
	if network != "tcp" || !slices.Contains(s.tok.Addresses, host) || port != s.o.port {
		return nil, errors.New("fake egress: outside the token")
	}
	var d net.Dialer
	return d.DialContext(ctx, network, address)
}

func (s *fakeSession) Close() {}

type apiRig struct {
	srv    *httptest.Server
	opener *fakeOpener
	x      *APIExecutor
	mu     sync.Mutex
	got    []*http.Request
	bodies []string
	reply  func(w http.ResponseWriter, r *http.Request)
}

const apiToken = "s3cret-token-value"

func newAPIRig(t *testing.T, path string) *apiRig {
	t.Helper()
	a := &apiRig{}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		a.mu.Lock()
		a.got, a.bodies = append(a.got, r), append(a.bodies, string(b))
		reply := a.reply
		a.mu.Unlock()
		if reply != nil {
			reply(w, r)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ref":"fw-42","expires_at":"2026-11-05T11:00:00Z"}`))
	}))
	t.Cleanup(a.srv.Close)
	u, _ := url.Parse(a.srv.URL)
	a.opener = &fakeOpener{port: u.Port()}
	s, err := Settings{Responder: "r", Executor: ExecutorAPI,
		Enforcement: map[Action]string{ActionAddressBlock: "example.com"},
		Endpoints:   map[Action]Endpoint{ActionAddressBlock: {URL: "https://target:" + u.Port() + path}, ActionHostIsolate: {URL: "https://target:" + u.Port() + path}},
		Playbook:    []Play{{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto}},
	}.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	roots := a.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	a.x, err = NewAPIExecutor(APIConfig{Settings: s, Tokens: map[Action]string{ActionAddressBlock: apiToken, ActionHostIsolate: apiToken},
		Egress: a.opener, Clock: clock, roots: roots, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func apiOrderFor(target string) Order {
	return Order{RequestID: "resp-0123456789abcdef01234567", Action: ActionAddressBlock, Target: target, Subject: "203.0.113.9",
		Duration: time.Hour, Token: model.ExecutionToken{RequestID: "resp-0123456789abcdef01234567", Addresses: []string{"127.0.0.1"}}}
}

func TestAPIExecutorApplyAndRelease(t *testing.T) {
	a := newAPIRig(t, "/ghost/v1")
	rc, err := a.x.Apply(ctx, apiOrderFor("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if rc.Ref != "fw-42" || !rc.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("%+v", rc)
	}
	r := a.got[0]
	if r.Method != http.MethodPost || r.URL.Path != "/ghost/v1/orders" || r.Header.Get("Authorization") != "Bearer "+apiToken ||
		r.Header.Get("Idempotency-Key") != "resp-0123456789abcdef01234567" || r.Host != "example.com:"+a.opener.port {
		t.Fatalf("%s %s %v host=%s", r.Method, r.URL.Path, r.Header, r.Host)
	}
	var body apiOrder
	if err := json.Unmarshal([]byte(a.bodies[0]), &body); err != nil || body.Subject != "203.0.113.9" || body.DurationSeconds != 3600 ||
		body.ExpiresAt != "2026-11-05T11:00:00Z" || body.Target != "example.com" {
		t.Fatalf("%s %v", a.bodies[0], err)
	}
	if len(a.opener.opened) != 1 {
		t.Fatal("no egress session opened with the token")
	}
	o := apiOrderFor("example.com")
	o.Release = "fw-42"
	if err := a.x.Release(ctx, o); err != nil {
		t.Fatal(err)
	}
	if r := a.got[1]; r.Method != http.MethodDelete || r.URL.Path != "/ghost/v1/orders/fw-42" {
		t.Fatalf("%s %s", r.Method, r.URL.Path)
	}
	// A release of an order already gone is not an error.
	a.reply = func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }
	if err := a.x.Release(ctx, o); err != nil {
		t.Fatal(err)
	}
	o.Release = "../../admin"
	if err := a.x.Release(ctx, o); err == nil {
		t.Fatal("unsafe reference sent")
	}
}

func TestAPIExecutorRefusals(t *testing.T) {
	a := newAPIRig(t, "")
	check := func(name string, o Order, reply func(http.ResponseWriter, *http.Request)) {
		t.Helper()
		a.mu.Lock()
		a.reply = reply
		a.mu.Unlock()
		_, err := a.x.Apply(ctx, o)
		if err == nil {
			t.Errorf("%s: accepted", name)
			return
		}
		if strings.Contains(err.Error(), apiToken) {
			t.Errorf("%s: token in the error", name)
		}
	}
	ok := apiOrderFor("example.com")
	check("status", ok, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) })
	check("no reference", ok, func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"ref":"a b"}`)) })
	check("huge answer", ok, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ref":"x","pad":"` + strings.Repeat("a", maxAPIBody) + `"}`))
	})
	check("redirect", ok, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/", http.StatusTemporaryRedirect)
	})
	// The certificate must name the target.
	check("certificate of another name", apiOrderFor("fw.acme.example"), nil)
	// Only the token's addresses.
	out := apiOrderFor("example.com")
	out.Token.Addresses = []string{"192.0.2.1"}
	check("address outside the token", out, nil)
	// No egress session, no call.
	a.opener.fail = errors.New("kill switch engaged")
	before := len(a.got)
	check("egress refused", ok, nil)
	if len(a.got) != before {
		t.Fatal("called without an egress session")
	}
	a.opener.fail = nil
	// No endpoint for the action.
	o := apiOrderFor("example.com")
	o.Action = ActionSessionRevoke
	check("no endpoint", o, nil)
	// A later term announced by the enforcement point is what stays
	// applied: it is kept (the response stays visible to the emergency
	// stop and releasable), bounded by the longest response.
	a.reply = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ref":"x1","expires_at":"2030-01-01T00:00:00Z"}`))
	}
	if rc, err := a.x.Apply(ctx, ok); err != nil || !rc.ExpiresAt.Equal(t0.Add(MaxDuration)) {
		t.Fatalf("later term: %+v %v", rc, err)
	}
	a.reply = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ref":"x1","expires_at":"` + t0.Add(2*time.Hour).Format(time.RFC3339) + `"}`))
	}
	if rc, err := a.x.Apply(ctx, ok); err != nil || !rc.ExpiresAt.Equal(t0.Add(2*time.Hour)) {
		t.Fatalf("later term within bounds: %+v %v", rc, err)
	}
	// An earlier term, or one already past, or none.
	a.reply = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ref":"x1","expires_at":"` + t0.Add(10*time.Minute).Format(time.RFC3339) + `"}`))
	}
	if rc, err := a.x.Apply(ctx, ok); err != nil || !rc.ExpiresAt.Equal(t0.Add(10*time.Minute)) {
		t.Fatalf("earlier term: %+v %v", rc, err)
	}
	a.reply = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ref":"x1","expires_at":"2001-01-01T00:00:00Z"}`))
	}
	if rc, err := a.x.Apply(ctx, ok); err != nil || !rc.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("past term: %+v %v", rc, err)
	}
}

// The emergency stop cancels a call in progress (D20): the executor
// honours its context.
func TestAPIExecutorCancelled(t *testing.T) {
	a := newAPIRig(t, "")
	release := make(chan struct{})
	a.reply = func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}
	defer close(release)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := a.x.Apply(ctx, apiOrderFor("example.com")); done <- err }()
	time.Sleep(100 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "interrupted") {
			t.Fatalf("%v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("call not cancelled")
	}
}

func TestAPIExecutorConfig(t *testing.T) {
	s, err := Settings{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionAddressBlock: "fw.acme.example"},
		Endpoints: map[Action]Endpoint{ActionAddressBlock: {URL: "https://fw.acme.example/x"}},
		Playbook:  []Play{{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto}}}.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAPIExecutor(APIConfig{Settings: s, Egress: &fakeOpener{}, Clock: clock}); err == nil || !strings.Contains(err.Error(), TokenEnv(ActionAddressBlock)) {
		t.Fatalf("missing token: %v", err)
	}
	if TokenEnv(ActionAddressBlock) != "GHOST_BLUE_ENFORCE_TOKEN_ADDRESS_BLOCK" {
		t.Fatal(TokenEnv(ActionAddressBlock))
	}
	if _, err := NewAPIExecutor(APIConfig{Settings: s, Tokens: map[Action]string{ActionAddressBlock: "a b"}, Egress: &fakeOpener{}, Clock: clock}); err == nil {
		t.Fatal("token with a space")
	}
	s.Endpoints = map[Action]Endpoint{ActionAddressBlock: {URL: "https://fw.acme.example/x", CAFile: "/nonexistent/ca.pem"}}
	s2, _ := Settings{Responder: "r", Executor: ExecutorAPI, Enforcement: s.Enforcement, Endpoints: s.Endpoints, Playbook: s.Playbook}.Validate(rules)
	if _, err := NewAPIExecutor(APIConfig{Settings: s2, Tokens: map[Action]string{ActionAddressBlock: "t"}, Egress: &fakeOpener{}, Clock: clock}); err == nil {
		t.Fatal("missing CA file")
	}
	sim := settings(Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto})
	if _, err := NewAPIExecutor(APIConfig{Settings: sim, Egress: &fakeOpener{}, Clock: clock}); err == nil {
		t.Fatal("api executor with simulated settings")
	}
}
