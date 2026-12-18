// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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

func webPost(h http.Handler, path, contentType, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Host = "127.0.0.1:8765"
	if contentType != "" {
		r.Header.Set("Content-Type", contentType)
	}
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

// TestWebAssessDisabledByDefault: without -allow-assess the console stays
// strictly read-only, including on its own assess route.
func TestWebAssessDisabledByDefault(t *testing.T) {
	h := newWebHandler(webConfig{call: (&fakeDaemon{}).call})
	body := `{"operator":"alice","confirm":true,"range":"192.0.2.0/31","ports":"80"}`
	if w := webPost(h, webAssessRoute, "application/json", body); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("disabled by default: %d %s", w.Code, w.Body)
	}
}

// TestWebAssessContentTypeRequired: a cross-origin page cannot set
// Content-Type: application/json on a "simple" request without a CORS
// preflight, which this server never answers for with an
// Access-Control-Allow-Origin header. Requiring it here is the CSRF defence;
// this checks the server side of it rejects anything else, even a body that
// parses as valid JSON.
func TestWebAssessContentTypeRequired(t *testing.T) {
	h := newWebHandler(webConfig{call: (&fakeDaemon{}).call, allowAssess: true, assessDataDir: t.TempDir()})
	body := `{"operator":"alice","confirm":true,"range":"192.0.2.0/31","ports":"80"}`
	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded", "multipart/form-data"} {
		if w := webPost(h, webAssessRoute, ct, body); w.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("content-type %q: %d %s", ct, w.Code, w.Body)
		}
	}
}

// TestWebAssessRequiresConfirmAndOperator: no default ownership assumption,
// on the web any more than on the CLI ("-i-own-this-network").
func TestWebAssessRequiresConfirmAndOperator(t *testing.T) {
	h := newWebHandler(webConfig{call: (&fakeDaemon{}).call, allowAssess: true, assessDataDir: t.TempDir()})
	for name, body := range map[string]string{
		"no confirm":     `{"operator":"alice","confirm":false}`,
		"no operator":    `{"confirm":true}`,
		"blank operator": `{"operator":"   ","confirm":true}`,
		"unknown field":  `{"operator":"alice","confirm":true,"evil":"x"}`,
		"malformed":      `{not json`,
	} {
		if w := webPost(h, webAssessRoute, "application/json", body); w.Code != http.StatusBadRequest {
			t.Fatalf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}

// TestWebAssessGateSerializes: at most one assess run at a time; a second
// request while the gate is held is refused, not queued. Exercises
// webAssessRun directly, with its own gate already holding a token (as if a
// run were in flight).
func TestWebAssessGateSerializes(t *testing.T) {
	cfg := webConfig{allowAssess: true, assessDataDir: t.TempDir()}
	gate := make(chan struct{}, 1)
	gate <- struct{}{} // simulate a run already in flight
	defer func() { <-gate }()
	req := httptest.NewRequest("POST", webAssessRoute, strings.NewReader(`{"operator":"alice","confirm":true,"range":"192.0.2.0/31","ports":"80"}`))
	req.Host = "127.0.0.1:8765"
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	webAssessRun(w, req, cfg, gate)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("gate: %d %s", w.Code, w.Body)
	}
}

// TestWebAssessRun: a full run, end to end, through the HTTP handler: a
// small range nothing answers on, confirmed and attributed to an operator,
// journaled under its own data directory (never the daemon's).
// AUD-01: the console's assess action is held to the operator's own local
// network, exactly like the command line.
func TestWebAssessRefusesNonLocalRange(t *testing.T) {
	withInterfaces(t, "10.255.255.0/24")
	h := newWebHandler(webConfig{call: (&fakeDaemon{}).call, allowAssess: true, assessDataDir: t.TempDir()})
	for _, r := range []string{"8.8.8.0/30", "10.1.0.0/24", "0.0.0.0/0"} {
		w := webPost(h, webAssessRoute, "application/json", `{"operator":"alice","confirm":true,"range":"`+r+`","ports":"80"}`)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "not a private network directly connected") {
			t.Errorf("%s: got %d %s, want 400 not-local", r, w.Code, w.Body)
		}
	}
}

func TestWebAssessRun(t *testing.T) {
	dir := t.TempDir()
	withInterfaces(t, "10.255.255.0/24")
	h := newWebHandler(webConfig{call: (&fakeDaemon{}).call, allowAssess: true, assessDataDir: dir})
	body := `{"operator":"alice","confirm":true,"range":"10.255.255.254/31","ports":"80"}`
	w := webPost(h, webAssessRoute, "application/json", body)
	if w.Code != http.StatusOK {
		t.Fatalf("assess run: %d %s", w.Code, w.Body)
	}
	var res map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"summary", "report_markdown", "devices", "findings", "partial", "data_dir"} {
		if _, ok := res[k]; !ok {
			t.Errorf("missing %q in %v", k, res)
		}
	}
	if !strings.Contains(res["summary"].(string), "alice") {
		t.Errorf("summary does not attribute the run to the operator: %v", res["summary"])
	}
	if res["data_dir"] != dir {
		t.Errorf("data_dir: got %v, want %s", res["data_dir"], dir)
	}
	// The run is journaled under its own directory; the same no-server
	// fallback "ghostd verify" uses must see a valid, signed ledger there.
	vr, err := ctl.VerifyDir(filepath.Join(dir, "ledger"), filepath.Join(dir, "ledger-pub.pem"))
	if err != nil || !vr.Valid {
		t.Errorf("web-assess ledger not verifiable: %v %+v", err, vr)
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

func TestWebNetmap(t *testing.T) {
	// No map configured: 404, and /api/info reports it as unavailable.
	h := newWebHandler(webConfig{call: (&fakeDaemon{}).call})
	if w := webGet(h, "GET", "/api/netmap", ""); w.Code != 404 {
		t.Fatalf("no netmap: %d", w.Code)
	}
	if w := webGet(h, "GET", "/api/info", ""); !strings.Contains(w.Body.String(), `"netmap_available":false`) {
		t.Fatalf("info without netmap: %s", w.Body.String())
	}

	p := filepath.Join(t.TempDir(), "map.json")
	const good = `{"format":"ghost.netmap.v1","range":"192.0.2.0/30",
"devices":[{"address":"192.0.2.2","state":"up","services":[{"port":443,"service":"https"}]}]}`
	if err := os.WriteFile(p, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	h = newWebHandler(webConfig{call: (&fakeDaemon{}).call, netmapPath: p})
	w := webGet(h, "GET", "/api/netmap", "")
	if w.Code != 200 || !strings.Contains(w.Body.String(), "192.0.2.2") {
		t.Fatalf("netmap: %d %s", w.Code, w.Body.String())
	}
	if w := webGet(h, "GET", "/api/info", ""); !strings.Contains(w.Body.String(), `"netmap_available":true`) {
		t.Fatalf("info with netmap: %s", w.Body.String())
	}

	// A findings set (wrong format) is refused, not served as a map.
	_ = os.WriteFile(p, []byte(`{"format":"ghost.findings.v1"}`), 0o600)
	if w := webGet(h, "GET", "/api/netmap", ""); w.Code != 422 {
		t.Fatalf("wrong format: %d", w.Code)
	}
	// Malformed JSON is refused.
	_ = os.WriteFile(p, []byte(`nope`), 0o600)
	if w := webGet(h, "GET", "/api/netmap", ""); w.Code != 422 {
		t.Fatalf("malformed: %d", w.Code)
	}
}
