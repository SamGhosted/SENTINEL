// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

type fakeMDE struct {
	mu       sync.Mutex
	isolated bool
	status   string
	calls    []string
}

func (f *fakeMDE) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/machines":
		if r.URL.Query().Get("$filter") == "computerDnsName eq 'ws-12.lab.local'" {
			_, _ = w.Write([]byte(`{"value":[{"id":"abc123"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"value":[]}`))
	case r.Method == http.MethodPost && r.URL.Path == "/api/machines/abc123/isolate":
		f.isolated = true
		_, _ = w.Write([]byte(`{"id":"act-1"}`))
	case r.Method == http.MethodPost && r.URL.Path == "/api/machines/abc123/unisolate":
		f.isolated = false
		_, _ = w.Write([]byte(`{"id":"act-2"}`))
	case r.Method == http.MethodGet && r.URL.Path == "/api/machineactions/act-1":
		_, _ = w.Write([]byte(`{"status":"` + f.status + `"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func TestB25Defender(t *testing.T) {
	f := &fakeMDE{status: "Pending"}
	srv := httptest.NewTLSServer(f)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	ep := Endpoint{URL: "https://example.com:" + u.Port() + "/api", Protocol: ProtocolDefender}
	s, err := Settings{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionEDRIsolate: "example.com"},
		Endpoints: map[Action]Endpoint{ActionEDRIsolate: ep}}.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	x, err := NewAPIExecutor(APIConfig{Settings: s, Tokens: map[Action]string{ActionEDRIsolate: "tok"},
		Egress: &fakeOpener{port: u.Port()}, Clock: clock, roots: roots, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	o := Order{RequestID: "resp-0123456789abcdef01234567", Action: ActionEDRIsolate, Target: "example.com", Subject: "WS-12.lab.local",
		Duration: time.Hour, Token: model.ExecutionToken{Addresses: []string{"127.0.0.1"}}}
	rc, err := x.Apply(ctx, o)
	if err != nil || rc.Ref != "act-1" || !f.isolated {
		t.Fatalf("%v %+v", err, rc)
	}
	if _, err := x.Verify(ctx, o, rc); !errors.Is(err, ErrCannotVerify) {
		t.Fatalf("pending action: %v", err)
	}
	f.status = "Succeeded"
	if ok, err := x.Verify(ctx, o, rc); !ok || err != nil {
		t.Fatal("succeeded action not confirmed")
	}
	f.status = "Failed"
	if ok, _ := x.Verify(ctx, o, rc); ok {
		t.Fatal("failed action confirmed")
	}
	o.Release = rc.Ref
	if err := x.Release(ctx, o); err != nil || f.isolated {
		t.Fatal(err)
	}
	o.Subject = "unknown.lab.local"
	if _, err := x.Apply(ctx, o); err == nil || !strings.Contains(err.Error(), "0 machines") {
		t.Fatal(err)
	}
	o.Subject = "x' or 1 eq 1"
	if _, err := x.Apply(ctx, o); err == nil {
		t.Fatal("unsafe host accepted")
	}
	// edr-isolate needs Defender, and Defender applies only edr-isolate.
	for i, b := range []Settings{
		{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionEDRIsolate: "example.com"}, Endpoints: map[Action]Endpoint{ActionEDRIsolate: {URL: ep.URL}}},
		{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionAddressBlock: "example.com"}, Endpoints: map[Action]Endpoint{ActionAddressBlock: ep}},
	} {
		if _, err := b.Validate(rules); err == nil {
			t.Fatalf("bad settings %d accepted", i)
		}
	}
}
