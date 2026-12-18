// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func TestB25FileQuarantine(t *testing.T) {
	sha := "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	var mu sync.Mutex
	active := map[string]bool{}
	var posted map[string]any
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/indicators":
			_ = json.NewDecoder(r.Body).Decode(&posted)
			active["77"] = true
			_, _ = w.Write([]byte(`{"id":77}`))
		case r.URL.Path == "/api/indicators/77" && r.Method == http.MethodGet:
			if active["77"] {
				_, _ = w.Write([]byte(`{"id":77}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/api/indicators/77" && r.Method == http.MethodDelete:
			delete(active, "77")
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	ep := Endpoint{URL: "https://example.com:" + u.Port() + "/api", Protocol: ProtocolDefender}
	s, err := Settings{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionFileQuarantine: "example.com"},
		Endpoints: map[Action]Endpoint{ActionFileQuarantine: ep}}.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	x, _ := NewAPIExecutor(APIConfig{Settings: s, Tokens: map[Action]string{ActionFileQuarantine: "tok"},
		Egress: &fakeOpener{port: u.Port()}, Clock: clock, roots: roots, Timeout: 5 * time.Second})
	o := Order{RequestID: "resp-0123456789abcdef01234567", Action: ActionFileQuarantine, Target: "example.com", Subject: sha,
		Duration: time.Hour, Token: model.ExecutionToken{Addresses: []string{"127.0.0.1"}}}
	rc, err := x.Apply(ctx, o)
	if err != nil || rc.Ref != "ind-77" || posted["indicatorType"] != "FileSha256" || posted["action"] != "BlockAndRemediate" || posted["indicatorValue"] != sha {
		t.Fatalf("%v %+v %v", err, rc, posted)
	}
	if ok, err := x.Verify(ctx, o, rc); !ok || err != nil {
		t.Fatal("not confirmed")
	}
	o.Release = rc.Ref
	if err := x.Release(ctx, o); err != nil || active["77"] {
		t.Fatal(err)
	}
	if ok, _ := x.Verify(ctx, o, rc); ok {
		t.Fatal("lifted indicator confirmed")
	}
	o.Subject = "not-a-hash"
	if _, err := x.Apply(ctx, o); err == nil {
		t.Fatal("bad hash sent")
	}

	// From a file alert to a proposal.
	if got, ok := checkSubject(Proposal{Param: "sha256"}, "9F86D081884C7D659A2FEAA0C55AD015A3BF4F1B2B0B822CD15D6C15B0F00A08"); !ok || got != sha {
		t.Fatal(got)
	}
	_ = detect.Alert{Entity: monitor.Key{Kind: monitor.EntityFile}}
}
