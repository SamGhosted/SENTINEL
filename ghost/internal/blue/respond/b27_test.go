// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// B27: every integration under the same failures — the enforcement point
// is too slow, the key was revoked, the order names another target, the
// same order comes twice — and nothing is reported applied that was not.
func TestB27Integrations(t *testing.T) {
	type integ struct {
		name    string
		action  Action
		proto   string
		subject string
		path    string
	}
	for _, in := range []integ{
		{"orders", ActionAddressBlock, "", "203.0.113.9", "/ghost/v1"},
		{"graph", ActionAccountDisable, ProtocolGraph, "alice@example.org", "/v1.0"},
		{"defender", ActionEDRIsolate, ProtocolDefender, "ws-12.lab.local", "/api"},
	} {
		t.Run(in.name, func(t *testing.T) {
			var mode atomic.Value
			mode.Store("ok")
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				switch mode.Load() {
				case "slow":
					select {
					case <-r.Context().Done():
					case <-time.After(time.Second):
					}
					return
				case "revoked":
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				switch {
				case strings.HasSuffix(r.URL.Path, "/machines"):
					_, _ = w.Write([]byte(`{"value":[{"id":"m1"}]}`))
				case r.Method == http.MethodPatch:
					w.WriteHeader(http.StatusNoContent)
				default:
					w.WriteHeader(http.StatusCreated)
					_, _ = w.Write([]byte(`{"ref":"fw-1","id":"act-1"}`))
				}
			}))
			defer srv.Close()
			u, _ := url.Parse(srv.URL)
			s, err := Settings{Responder: "r", Executor: ExecutorAPI, Enforcement: map[Action]string{in.action: "example.com"},
				Endpoints: map[Action]Endpoint{in.action: {URL: "https://example.com:" + u.Port() + in.path, Protocol: in.proto}}}.Validate(rules)
			if err != nil {
				t.Fatal(err)
			}
			roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
			x, err := NewAPIExecutor(APIConfig{Settings: s, Tokens: map[Action]string{in.action: "tok"},
				Egress: &fakeOpener{port: u.Port()}, Clock: clock, roots: roots, Timeout: 300 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			o := Order{RequestID: "resp-0123456789abcdef01234567", Action: in.action, Target: "example.com", Subject: in.subject,
				Duration: time.Hour, Token: model.ExecutionToken{Addresses: []string{"127.0.0.1"}}}

			// Nominal, and the same order twice: both answered, same request ID.
			if _, err := x.Apply(ctx, o); err != nil {
				t.Fatal(err)
			}
			if _, err := x.Apply(ctx, o); err != nil {
				t.Fatalf("duplicate: %v", err)
			}
			// Timeout: an error, never a receipt.
			mode.Store("slow")
			start := time.Now()
			if rc, err := x.Apply(ctx, o); err == nil || rc.Ref != "" || time.Since(start) > 2*time.Second {
				t.Fatalf("slow point: %+v %v", rc, err)
			}
			// Cancelled by the caller (emergency stop interrupts).
			cctx, cancel := context.WithCancel(ctx)
			cancel()
			if _, err := x.Apply(cctx, o); err == nil || !strings.Contains(err.Error(), "interrupted") {
				t.Fatalf("cancelled: %v", err)
			}
			// Revoked key: refused, and the token is not in the message.
			mode.Store("revoked")
			if _, err := x.Apply(ctx, o); err == nil || !errors.Is(err, ErrAPI) || strings.Contains(err.Error(), "Bearer") {
				t.Fatalf("revoked: %v", err)
			}
			if err := func() error { o := o; o.Release = "fw-1"; return x.Release(ctx, o) }(); err == nil {
				t.Fatal("release with a revoked key reported done")
			}
			// Modified target: the order names another host than the endpoint.
			mode.Store("ok")
			n := calls.Load()
			o2 := o
			o2.Target = "other.example.com"
			if _, err := x.Apply(ctx, o2); err == nil || calls.Load() != n {
				t.Fatalf("other target reached: %v", err)
			}
		})
	}
}

// The execution token is single-use: apply, read-back and undo of one
// order share one egress session (regression of the lab scenario).
func TestB27OneSessionPerOrder(t *testing.T) {
	a := newAPIRig(t, "/ghost/v1")
	a.reply = func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"ref":"fw-42"}`))
	}
	o := apiOrderFor("example.com")
	end := a.x.Begin(o)
	rc, err := a.x.Apply(ctx, o)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := a.x.Verify(ctx, o, rc); !ok || err != nil {
		t.Fatal(ok, err)
	}
	o.Release = rc.Ref
	if err := a.x.Release(ctx, o); err != nil {
		t.Fatal(err)
	}
	end()
	if n := len(a.opener.opened); n != 1 {
		t.Fatalf("%d egress sessions opened for one order", n)
	}
}
