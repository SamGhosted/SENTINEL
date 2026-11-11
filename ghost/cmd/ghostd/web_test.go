package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
)

type fakeDaemon struct {
	ops []string
	err error
}

func (f *fakeDaemon) call(_ context.Context, op, as string, p any) (json.RawMessage, error) {
	f.ops = append(f.ops, op)
	if f.err != nil {
		return nil, f.err
	}
	b, _ := json.Marshal(map[string]any{"op": op, "as": as, "payload": p})
	return b, nil
}

func webGet(h http.Handler, method, path, host string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	if host == "" {
		host = "127.0.0.1:8765"
	}
	r.Host = host
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestWebReadRoutes(t *testing.T) {
	f := &fakeDaemon{}
	h := newWebHandler(webConfig{call: f.call, as: "console"})
	for path, op := range map[string]string{
		"/api/engines": ctl.OpEngines, "/api/modules": ctl.OpModules, "/api/mandates": ctl.OpMandateList,
		"/api/blue/status": ctl.OpBlueStatus, "/api/blue/alerts?min=high&limit=5": ctl.OpBlueAlerts, "/api/verify": ctl.OpVerify,
	} {
		w := webGet(h, "GET", path, "127.0.0.1:8765")
		if w.Code != 200 || !strings.Contains(w.Body.String(), `"op":"`+op+`"`) {
			t.Fatalf("%s: %d %s", path, w.Code, w.Body)
		}
	}
	if w := webGet(h, "GET", "/api/coverage", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "by_domain") {
		t.Fatalf("coverage: %d", w.Code)
	}
	if w := webGet(h, "GET", "/", ""); w.Code != 200 || !strings.Contains(w.Body.String(), "GHOST") {
		t.Fatalf("index: %d", w.Code)
	}
	if w := webGet(h, "GET", "/app.js", ""); w.Code != 200 {
		t.Fatalf("app.js: %d", w.Code)
	}
	if w := webGet(h, "GET", "/api/blue/alerts?min=bogus", ""); w.Code != 400 {
		t.Fatalf("bad min: %d", w.Code)
	}
	if w := webGet(h, "GET", "/api/blue/alerts?limit=99999", ""); w.Code != 400 {
		t.Fatalf("bad limit: %d", w.Code)
	}
}

func TestWebHeadersAndReadOnly(t *testing.T) {
	f := &fakeDaemon{}
	h := newWebHandler(webConfig{call: f.call})
	w := webGet(h, "GET", "/", "")
	for k, v := range map[string]string{
		"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
	} {
		if w.Header().Get(k) != v {
			t.Fatalf("header %s = %q", k, w.Header().Get(k))
		}
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") || strings.Contains(csp, "unsafe") {
		t.Fatalf("csp: %q", csp)
	}
	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH"} {
		if w := webGet(h, m, "/api/engines", ""); w.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s: %d", m, w.Code)
		}
	}
	if len(f.ops) != 0 {
		t.Fatalf("a refused method reached the daemon: %v", f.ops)
	}
	// DNS rebinding: a foreign Host is refused.
	if w := webGet(h, "GET", "/api/engines", "evil.example"); w.Code != http.StatusForbidden || len(f.ops) != 0 {
		t.Fatalf("foreign host: %d", w.Code)
	}
}

func TestWebDaemonErrors(t *testing.T) {
	h := newWebHandler(webConfig{call: (&fakeDaemon{err: ctl.ErrNoServer}).call})
	if w := webGet(h, "GET", "/api/engines", ""); w.Code != http.StatusBadGateway {
		t.Fatalf("no server: %d", w.Code)
	}
	h = newWebHandler(webConfig{call: (&fakeDaemon{err: &ctl.RemoteError{Msg: "denied"}}).call})
	if w := webGet(h, "GET", "/api/blue/status", ""); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("remote: %d %s", w.Code, w.Body)
	}
}

func TestWebReport(t *testing.T) {
	h := newWebHandler(webConfig{call: (&fakeDaemon{}).call})
	if w := webGet(h, "GET", "/api/report", ""); w.Code != 404 {
		t.Fatalf("no report: %d", w.Code)
	}
	p := filepath.Join(t.TempDir(), "f.json")
	if err := os.WriteFile(p, []byte(`{"findings":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	h = newWebHandler(webConfig{call: (&fakeDaemon{}).call, reportPath: p})
	if w := webGet(h, "GET", "/api/report.md", ""); w.Code != 200 || w.Body.Len() == 0 {
		t.Fatalf("report.md: %d", w.Code)
	}
	if w := webGet(h, "GET", "/api/report", ""); w.Code != 200 {
		t.Fatalf("report: %d", w.Code)
	}
	_ = os.WriteFile(p, []byte(`nope`), 0o600)
	if w := webGet(h, "GET", "/api/report", ""); w.Code != 422 {
		t.Fatalf("bad report: %d", w.Code)
	}
}

func TestWebRefusesNonLoopback(t *testing.T) {
	for _, a := range []string{"0.0.0.0:8765", ":8765", "192.168.1.5:80", "example.com:80", "[::]:80", "nope"} {
		if checkLoopbackAddr(a) == nil {
			t.Fatalf("%q accepted", a)
		}
	}
	for _, a := range []string{"127.0.0.1:0", "localhost:8080", "[::1]:9000"} {
		if err := checkLoopbackAddr(a); err != nil {
			t.Fatalf("%q: %v", a, err)
		}
	}
	var out, errb strings.Builder
	if code := cmdWeb(context.Background(), []string{"-addr", "0.0.0.0:0"}, &out, &errb); code != exitUsage || !strings.Contains(errb.String(), "loopback") {
		t.Fatalf("cmdWeb: %d %s", code, errb.String())
	}
}
