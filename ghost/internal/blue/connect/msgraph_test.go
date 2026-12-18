// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/connsdk"
)

type gClock struct{ t time.Time }

func (c gClock) Now() time.Time { return c.t }

func graphServer(t *testing.T, pages map[string]string, status *atomic.Int32) (*httptest.Server, *atomic.Int32) {
	var tokens atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/tenant/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("client_secret") != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tokens.Add(1)
		_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if status != nil {
			if s := status.Load(); s != 0 {
				w.Header().Set("Retry-After", "7")
				w.WriteHeader(int(s))
				return
			}
		}
		key := r.URL.Path
		if f := r.URL.Query().Get("$filter"); strings.Contains(f, "2026-12-01T10:05:00Z") {
			key += "?caughtup"
		}
		if r.URL.Query().Get("page") != "" {
			key += "?page=" + r.URL.Query().Get("page")
		}
		body, ok := pages[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(strings.ReplaceAll(body, "BASE", "http://"+r.Host)))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &tokens
}

func newGraph(t *testing.T, srv *httptest.Server, res, secret string) *APISource {
	t.Helper()
	clk := gClock{time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)}
	s, err := NewGraphSource("ms", GraphConfig{Resource: res, Tenant: "tenant", ClientID: "app", Secret: secret, Base: srv.URL, Login: srv.URL},
		connsdk.Config{StateDir: t.TempDir(), Sleep: func(context.Context, time.Duration) error { return nil }}, clk)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestGraphSignInsPagedAndAdapted(t *testing.T) {
	srv, tokens := graphServer(t, map[string]string{
		"/v1.0/auditLogs/signIns":          `{"value":[{"id":"a1","createdDateTime":"2026-12-01T10:00:00Z","userPrincipalName":"Alice@Ex.com","ipAddress":"203.0.113.5","status":{"errorCode":50126,"failureReason":"Invalid password"}}],"@odata.nextLink":"BASE/v1.0/auditLogs/signIns?page=2"}`,
		"/v1.0/auditLogs/signIns?page=2":   `{"value":[{"id":"a2","createdDateTime":"2026-12-01T10:05:00Z","userPrincipalName":"bob@ex.com","status":{"errorCode":0}}]}`,
		"/v1.0/auditLogs/signIns?caughtup": `{"value":[]}`,
	}, nil)
	s := newGraph(t, srv, "entra-signins", "s3cret")
	var got []map[string]any
	for i := 0; i < 2; i++ {
		b, err := s.Next(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range b {
			var m map[string]any
			_ = json.Unmarshal(r, &m)
			got = append(got, m)
		}
	}
	if len(got) < 2 || got[0]["outcome"] != "failure" || got[0]["user"] != "alice@ex.com" || got[1]["outcome"] != "success" {
		t.Fatalf("records: %v", got)
	}
	if tokens.Load() != 1 {
		t.Fatalf("token fetched %d times, want cached", tokens.Load())
	}
}

func TestGraphQuotaAndForbidden(t *testing.T) {
	var st atomic.Int32
	srv, _ := graphServer(t, map[string]string{"/v1.0/security/alerts_v2": `{"value":[]}`}, &st)
	st.Store(http.StatusTooManyRequests)
	f := &graphFetcher{gc: GraphConfig{Tenant: "tenant", ClientID: "app", Secret: "s3cret", Base: srv.URL, Login: srv.URL, Client: srv.Client()},
		res: GraphResources["defender-alerts"], now: time.Now}
	_, err := f.Fetch(context.Background(), "")
	var q *connsdk.QuotaError
	if !errors.As(err, &q) || q.RetryAfter != 7*time.Second {
		t.Fatalf("429: %v", err)
	}
	st.Store(http.StatusForbidden)
	_, err = f.Fetch(context.Background(), "")
	var p *connsdk.PermanentError
	if !errors.As(err, &p) {
		t.Fatalf("403: %v", err)
	}
}

func TestGraphBadSecretAndForeignNextLink(t *testing.T) {
	srv, _ := graphServer(t, nil, nil)
	f := &graphFetcher{gc: GraphConfig{Tenant: "tenant", ClientID: "app", Secret: "wrong", Base: srv.URL, Login: srv.URL, Client: srv.Client()},
		res: GraphResources["entra-audit"], now: time.Now}
	_, err := f.Fetch(context.Background(), "")
	var p *connsdk.PermanentError
	if !errors.As(err, &p) || strings.Contains(err.Error(), "wrong") {
		t.Fatalf("bad secret: %v", err)
	}
	_, err = f.Fetch(context.Background(), `{"next":"https://evil.example/steal"}`)
	if !errors.As(err, &p) {
		t.Fatalf("foreign link followed: %v", err)
	}
}

func TestGraphRejectsPlainHTTP(t *testing.T) {
	_, err := NewGraphSource("ms", GraphConfig{Resource: "entra-risk", Tenant: "t", ClientID: "c", Secret: "s", Base: "http://graph.example"},
		connsdk.Config{StateDir: t.TempDir()}, gClock{time.Now()})
	if err == nil {
		t.Fatal("plain http accepted")
	}
}

func TestAdaptersAndForwardingRules(t *testing.T) {
	c := Context{Now: time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)}
	cases := map[string][]byte{
		"audit":   []byte(`{"id":"d1","activityDateTime":"2026-12-01T01:00:00Z","activityDisplayName":"Add member to role","category":"RoleManagement","result":"success","initiatedBy":{"user":{"userPrincipalName":"adm@ex.com"}},"targetResources":[{"displayName":"Global Administrator","type":"Role"}]}`),
		"risk":    []byte(`{"id":"r1","detectedDateTime":"2026-12-01T01:00:00Z","riskEventType":"unfamiliarFeatures","riskLevel":"high","userPrincipalName":"a@ex.com"}`),
		"consent": []byte(`{"id":"g1","clientId":"c","consentType":"AllPrincipals","scope":"Mail.Read"}`),
		"alert":   []byte(`{"id":"x1","lastUpdateDateTime":"2026-12-01T01:00:00Z","title":"Suspicious PowerShell","severity":"high","evidence":[{"deviceDnsName":"PC1.ex.com"}]}`),
	}
	ads := map[string]Adapter{"audit": adaptDirectoryAudit, "risk": adaptRisk, "consent": adaptConsent, "alert": adaptDefenderAlert}
	for k, raw := range cases {
		if _, ok := ads[k](raw, c); !ok {
			t.Fatalf("%s not adapted", k)
		}
		if _, ok := ads[k]([]byte(`{}`), c); ok {
			t.Fatalf("%s adapted a record without id", k)
		}
	}
	rules := []byte(`{"value":[{"id":"1","displayName":"fw","isEnabled":true,"actions":{"forwardTo":[{"emailAddress":{"address":"x@gmail.com"}}]}},{"id":"2","isEnabled":true,"actions":{}}]}`)
	out, err := ForwardingRules(rules, "alice@ex.com", c.Now)
	if err != nil || len(out) != 1 || !strings.Contains(string(out[0]), `"external":"true"`) {
		t.Fatalf("rules: %v %s", err, out)
	}
}
