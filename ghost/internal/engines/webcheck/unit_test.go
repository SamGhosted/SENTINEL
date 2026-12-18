// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webcheck

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

func TestMissingHeaders(t *testing.T) {
	h := http.Header{}
	if got := strings.Join(missingHeaders(h, true), ","); got != "Strict-Transport-Security,Content-Security-Policy,X-Content-Type-Options,X-Frame-Options,Referrer-Policy" {
		t.Fatalf("https: %q", got)
	}
	if got := missingHeaders(h, false); len(got) != 4 || got[0] == HeaderHSTS {
		t.Fatalf("http must skip HSTS: %v", got)
	}
	h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if got := missingHeaders(h, false); len(got) != 0 {
		t.Fatalf("CSP frame-ancestors satisfies X-Frame-Options: %v", got)
	}
}

func TestDirListing(t *testing.T) {
	if !dirListing([]byte("<HTML><TITLE>Index of /pub</TITLE>")) || !dirListing([]byte("<h1>Directory listing for /x/</h1>")) {
		t.Fatal("index page not detected")
	}
	if dirListing([]byte("<p>the index of our products</p>")) {
		t.Fatal("false positive")
	}
}

func TestRedirectHost(t *testing.T) {
	cases := []struct {
		status int
		loc    string
		want   string
	}{
		{302, "https://Ghost-Witness.invalid:8443/x", "ghost-witness.invalid"},
		{301, "//ghost-witness.invalid/x", "ghost-witness.invalid"},
		{302, "/landed", ""},
		{200, "https://ghost-witness.invalid/", ""},
		{302, "", ""},
		{302, "http://[::1", ""},
	}
	for _, c := range cases {
		if got := redirectHost(c.status, c.loc); got != c.want {
			t.Errorf("redirectHost(%d,%q) = %q, want %q", c.status, c.loc, got, c.want)
		}
	}
}

func TestReflection(t *testing.T) {
	raw := []byte("<p>" + markerValue + "</p>")
	enc := []byte("<p>ghostmark9f3a&#34;ghostmark9f3a</p>")
	if r, u, h := reflection("text/html; charset=utf-8", raw); !r || !u || !h {
		t.Fatalf("raw html: %v %v %v", r, u, h)
	}
	if r, u, _ := reflection("text/html", enc); !r || u {
		t.Fatalf("encoded: %v %v", r, u)
	}
	if r, u, h := reflection("application/json", raw); !r || u || h {
		t.Fatalf("json is not an HTML context: %v %v %v", r, u, h)
	}
	if r, _, _ := reflection("text/html", []byte("nothing")); r {
		t.Fatal("not reflected")
	}
}

func TestMarkerIsInert(t *testing.T) {
	// Letters, digits and one double quote only: no markup, no script.
	for _, c := range markerValue {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '"') {
			t.Fatalf("unexpected character %q in the witness", c)
		}
	}
	if strings.ContainsAny(markerWire+errorWire, "<>'`;& ") {
		t.Fatal("wire values must carry no markup or separator")
	}
}

func TestErrorSignatures(t *testing.T) {
	got := errorSignatures([]byte("Traceback (most recent call last): ... SQLSTATE[42000] ... Traceback (most recent call last)"))
	if strings.Join(got, ",") != "python-traceback,sql-error" {
		t.Fatalf("got %v", got)
	}
	if len(errorSignatures([]byte("bad request"))) != 0 {
		t.Fatal("false positive")
	}
}

func TestOneLine(t *testing.T) {
	got := oneLine("a\r\nb\x00c\t" + strings.Repeat("é", 200))
	if strings.ContainsAny(got, "\r\n\x00") || len(got) > maxHeaderField+len("…") || !strings.HasPrefix(got, "a  bc ") {
		t.Fatalf("not sanitized: %q", got)
	}
	if !utf8.ValidString(oneLine("\xff\xfe")) {
		t.Fatal("the result must be valid UTF-8")
	}
}

func TestParseChecks(t *testing.T) {
	c, err := parseChecks(map[string]string{
		ParamPaths: "/b, /a, /a", ParamRedirectParams: "/go:next", ParamReflectParams: "/e:q,/e:q", ParamErrorParams: "/x:id",
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.paths, ",") != "/a,/b" || len(c.reflects) != 1 || c.count() != 5 || c.witness != defaultWitness {
		t.Fatalf("got %+v", c)
	}
	bad := []map[string]string{
		{},                                 // nothing declared
		{ParamPaths: "relative"},           // not a path
		{ParamRedirectParams: "/go"},       // no parameter
		{ParamRedirectParams: "/go:ne xt"}, // bad parameter
		{ParamReflectParams: "/e:q&x=1"},   // injection through the name
		{ParamPaths: "/a", ParamWitnessDomain: "x"},    // witness is not a name with a dot
		{ParamPaths: "/a", ParamWitnessDomain: "a:80"}, // no port
	}
	for _, p := range bad {
		if _, err := parseChecks(p); err == nil {
			t.Errorf("accepted %v", p)
		}
	}
	var many []string
	for i := 0; i <= hardMaxChecks; i++ {
		many = append(many, "/p"+strings.Repeat("a", i))
	}
	if _, err := parseChecks(map[string]string{ParamPaths: strings.Join(many, ",")}); err == nil {
		t.Fatal("more than hardMaxChecks checks must be refused")
	}
}

func TestPlanCanonicalizes(t *testing.T) {
	e := New(Config{Clock: fixed(time.Unix(1700000000, 0))})
	reqs, err := e.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m", RequestedBy: "alice", Targets: []string{"192.0.2.3/32"},
		Params: map[string]string{ParamPaths: "/b,/a,/a", ParamErrorParams: " /x:id "},
	})
	if err != nil || len(reqs) != 1 {
		t.Fatal(err, reqs)
	}
	p := reqs[0].Params
	if p[ParamPaths] != "/a,/b" || p[ParamErrorParams] != "/x:id" || p[ParamWitnessDomain] != defaultWitness || p["rate_rps"] == "" || p[ParamScheme] != "https" {
		t.Fatalf("params: %v", p)
	}
	if reqs[0].Level != 3 || reqs[0].Engine != Name || reqs[0].Technique != TechniqueWebExposure {
		t.Fatalf("request: %+v", reqs[0])
	}
	if _, err := e.Plan(context.Background(), orchestrator.Objective{Targets: []string{"x"}}); err == nil {
		t.Fatal("a plan without any declared check must be refused")
	}
}

func TestExecuteFailsClosed(t *testing.T) {
	e := New(Config{Clock: fixed(time.Unix(1700000000, 0))})
	reqs, _ := e.Plan(context.Background(), orchestrator.Objective{
		MandateID: "m", RequestedBy: "alice", Targets: []string{"192.0.2.3/32"}, Params: map[string]string{ParamPaths: "/a"},
	})
	// A token that is not the one issued for the request, and no egress.
	if _, err := e.Execute(context.Background(), modelToken(), reqs[0]); err == nil {
		t.Fatal("a mismatching token must be refused")
	}
	other := reqs[0]
	other.Technique = "other"
	if _, err := e.Execute(context.Background(), modelToken(), other); err == nil {
		t.Fatal("a foreign technique must be refused")
	}
}

func TestCatalogIsL3NotFragileSafe(t *testing.T) {
	info := Catalog()[TechniqueWebExposure]
	if info.MinLevel != 3 || info.FragileSafe {
		t.Fatalf("catalog: %+v", info)
	}
}

func TestFindingsRejectsForeignEvidence(t *testing.T) {
	for _, ev := range []string{"", "{}", `{"format":"ghost.active.v1"}`, `{"format":"ghost.webcheck.v1","extra":1}`} {
		if _, err := Findings([]byte(ev)); err == nil {
			t.Errorf("accepted %q", ev)
		}
	}
}

func TestSQLConfirmed(t *testing.T) {
	const s = time.Second
	cases := []struct {
		base, delayed, pause time.Duration
		want                 bool
	}{
		{80 * time.Millisecond, 3100 * time.Millisecond, 3 * s, true},    // clear injection
		{80 * time.Millisecond, 120 * time.Millisecond, 3 * s, false},    // no delay
		{2500 * time.Millisecond, 5600 * time.Millisecond, 3 * s, false}, // slow server, baseline too high
		{80 * time.Millisecond, 2000 * time.Millisecond, 3 * s, false},   // delay below the pause
	}
	for i, c := range cases {
		if got := sqlConfirmed(c.base, c.delayed, c.pause); got != c.want {
			t.Errorf("case %d: got %v, want %v", i, got, c.want)
		}
	}
}

// A request that declares only the time-based SQL proof (E27) is valid,
// and the proof is really part of the checks that will run: before this
// fix, sqltime_params was never parsed and the proof silently never ran.
func TestSQLTimeOnlyDeclaration(t *testing.T) {
	c, err := parseChecks(map[string]string{ParamSQLTimeParams: "/recherche:q"})
	if err != nil {
		t.Fatalf("sqltime-only request refused: %v", err)
	}
	if len(c.sqltimes) != 1 || c.count() != 1 {
		t.Fatalf("sqltime declaration lost: %+v", c)
	}
	p := map[string]string{}
	c.canonicalInto(p)
	if p[ParamSQLTimeParams] == "" {
		t.Fatal("sqltime declaration missing from the canonical request an approver reviews")
	}
}
