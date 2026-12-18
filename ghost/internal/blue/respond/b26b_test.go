// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func TestB26MailRules(t *testing.T) {
	var mu sync.Mutex
	enabled := map[string]bool{"r-ext": true, "r-int": true, "r-off": false}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		base := "/v1.0/users/alice@acme.example/mailFolders/inbox/messageRules"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == base:
			b := func(id string) string {
				return map[bool]string{true: "true", false: "false"}[enabled[id]]
			}
			_, _ = w.Write([]byte(`{"value":[
{"id":"r-ext","isEnabled":` + b("r-ext") + `,"actions":{"forwardTo":[{"emailAddress":{"address":"drop@evil.test"}}]}},
{"id":"r-int","isEnabled":` + b("r-int") + `,"actions":{"redirectTo":[{"emailAddress":{"address":"bob@acme.example"}}]}},
{"id":"r-off","isEnabled":false,"actions":{"forwardTo":[{"emailAddress":{"address":"x@other.test"}}]}}]}`))
		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, base+"/"):
			enabled[strings.TrimPrefix(r.URL.Path, base+"/")] = false
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	ep := Endpoint{URL: "https://example.com:" + u.Port() + "/v1.0", Protocol: ProtocolGraph}
	s, err := Settings{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionMailRuleDisable: "example.com"},
		Endpoints: map[Action]Endpoint{ActionMailRuleDisable: ep}}.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	x, _ := NewAPIExecutor(APIConfig{Settings: s, Tokens: map[Action]string{ActionMailRuleDisable: "tok"},
		Egress: &fakeOpener{port: u.Port()}, Clock: clock, roots: roots, Timeout: 5 * time.Second})
	o := Order{RequestID: "resp-0123456789abcdef01234567", Action: ActionMailRuleDisable, Target: "example.com", Subject: "alice@acme.example",
		Duration: time.Hour, Token: model.ExecutionToken{Addresses: []string{"127.0.0.1"}}}
	rc, err := x.Apply(ctx, o)
	if err != nil || enabled["r-ext"] || !enabled["r-int"] {
		t.Fatalf("%v %v", err, enabled)
	}
	if ok, _ := x.Verify(ctx, o, rc); !ok {
		t.Fatal("not confirmed")
	}
	o.Release = rc.Ref
	if err := x.Release(ctx, o); err != nil || enabled["r-ext"] {
		t.Fatal("rule re-enabled by the release")
	}
}

func TestB26KeyAndTicket(t *testing.T) {
	if _, ok := checkSubject(Proposal{Param: "key_id"}, "AKIA1234567890ABCDEF"); !ok {
		t.Fatal("key refused")
	}
	for _, bad := range []string{"a b", "../x", "k", strings.Repeat("a", 200)} {
		if _, ok := checkSubject(Proposal{Param: "key_id"}, bad); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
	// An applied response opens a ticket, journaled; a ticket failure
	// never fails the response.
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto, DurationMinutes: 30})
	var asked []string
	r, err := NewResponder(Config{Settings: settings(Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto, DurationMinutes: 30}),
		Journal: x.l.fn, Submit: x.c.submit, Guard: x.g, Clock: clock, Authorize: authorize,
		Ticket: func(_ context.Context, r Response) (string, error) {
			asked = append(asked, r.ID)
			return "glpi:42", nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	out, _ := r.Handle(ctx, []detect.Alert{x.srcAlert("203.0.113.7")})
	if len(out) != 1 || out[0].Ticket != "glpi:42" || len(asked) != 1 || x.l.count(JournalTicket) != 1 {
		t.Fatalf("%+v asked=%v", out, asked)
	}
	_ = monitor.EntityKey
}
