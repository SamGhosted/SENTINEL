// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// fakeGraph keeps one user's state as Microsoft Graph would.
type fakeGraph struct {
	mu        sync.Mutex
	enabled   bool
	validFrom time.Time
	ignore    bool // acknowledges without applying
	auth      []string
	paths     []string
}

func (g *fakeGraph) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.auth = append(g.auth, r.Header.Get("Authorization"))
	g.paths = append(g.paths, r.Method+" "+r.URL.Path)
	if r.URL.Path != "/v1.0/users/alice@example.org" && r.URL.Path != "/v1.0/users/alice@example.org/revokeSignInSessions" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	switch r.Method {
	case http.MethodPatch:
		var b struct{ AccountEnabled bool }
		raw, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(raw, &b)
		if !g.ignore {
			g.enabled = b.AccountEnabled
		}
		w.WriteHeader(http.StatusNoContent)
	case http.MethodPost:
		if !g.ignore {
			g.validFrom = t0
		}
		_, _ = w.Write([]byte(`{"value":true}`))
	case http.MethodGet:
		if r.URL.Query().Get("$select") == "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"accountEnabled": g.enabled, "signInSessionsValidFromDateTime": g.validFrom.Format(time.RFC3339)})
	}
}

func TestB24Graph(t *testing.T) {
	g := &fakeGraph{enabled: true, validFrom: t0.Add(-48 * time.Hour)}
	srv := httptest.NewTLSServer(g)
	defer srv.Close()
	u, _ := url.Parse(srv.URL)
	tokFile := filepath.Join(t.TempDir(), "graph.token")
	if err := os.WriteFile(tokFile, []byte("tok-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ep := Endpoint{URL: "https://example.com:" + u.Port() + "/v1.0", Protocol: ProtocolGraph}
	s, err := Settings{Responder: "r", Executor: ExecutorAPI,
		Enforcement: map[Action]string{ActionAccountDisable: "example.com", ActionSessionRevoke: "example.com"},
		Endpoints:   map[Action]Endpoint{ActionAccountDisable: ep, ActionSessionRevoke: ep},
	}.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	x, err := NewAPIExecutor(APIConfig{Settings: s, TokenFiles: map[Action]string{ActionAccountDisable: tokFile, ActionSessionRevoke: tokFile},
		Egress: &fakeOpener{port: u.Port()}, Clock: clock, roots: roots, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	order := func(a Action) Order {
		return Order{RequestID: "resp-0123456789abcdef01234567", Action: a, Target: "example.com", Subject: "alice@example.org",
			Duration: time.Hour, Token: model.ExecutionToken{Addresses: []string{"127.0.0.1"}}}
	}

	// Disable, read back, re-enable.
	o := order(ActionAccountDisable)
	rc, err := x.Apply(ctx, o)
	if err != nil || g.enabled {
		t.Fatalf("%v enabled=%v", err, g.enabled)
	}
	if ok, err := x.Verify(ctx, o, rc); !ok || err != nil {
		t.Fatalf("verify %v %v", ok, err)
	}
	if err := os.WriteFile(tokFile, []byte("tok-2"), 0o600); err != nil {
		t.Fatal(err)
	}
	o.Release = rc.Ref
	if err := x.Release(ctx, o); err != nil || !g.enabled {
		t.Fatalf("%v enabled=%v", err, g.enabled)
	}
	if last := g.auth[len(g.auth)-1]; last != "Bearer tok-2" {
		t.Fatalf("renewed token not used: %s", last)
	}

	// Revoke sessions, read back; release changes nothing.
	o = order(ActionSessionRevoke)
	rc, err = x.Apply(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := x.Verify(ctx, o, rc); !ok {
		t.Fatal("revocation not confirmed")
	}
	n := len(g.paths)
	o.Release = rc.Ref
	if err := x.Release(ctx, o); err != nil || len(g.paths) != n {
		t.Fatal("session release reached Graph")
	}

	// A tenant that acknowledges without applying is caught.
	g.ignore, g.enabled = true, true
	o = order(ActionAccountDisable)
	rc, _ = x.Apply(ctx, o)
	if ok, _ := x.Verify(ctx, o, rc); ok {
		t.Fatal("unapplied disable confirmed")
	}

	// Unsafe subjects never reach Graph.
	o.Subject = "../admin"
	if _, err := x.Apply(ctx, o); err == nil || !strings.Contains(err.Error(), "invalid account") {
		t.Fatal(err)
	}
	// Graph applies identity responses only.
	if _, err := (Settings{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{ActionAddressBlock: "example.com"},
		Endpoints: map[Action]Endpoint{ActionAddressBlock: ep}}).Validate(rules); err == nil {
		t.Fatal("graph accepted for address-block")
	}
}
