// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// secretMarker is the body an exposed object would hold. The engine never
// reads a response body (probe.go), so it must never appear in the evidence,
// the summary or any finding.
const secretMarker = "AKIA-DO-NOT-LEAK-THIS-VALUE"

type fakeDialer struct{}

func (fakeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}
func (fakeDialer) Close() {}

type fakeOpener struct{}

func (fakeOpener) OpenDialer(context.Context, model.ExecutionToken) (egress.Dialer, error) {
	return fakeDialer{}, nil
}

// run plans one request against a local server and executes it, returning the
// decoded report. object and baseline are the two handlers' responses.
func bolaRun(t *testing.T, scheme string, h http.Handler) (Report, orchestrator.Result) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	ta := srv.Listener.Addr().(*net.TCPAddr)

	e := New(Config{Clock: fixed, Egress: fakeOpener{}})
	o := objective()
	o.Targets = []string{ta.IP.String()}
	o.Params[ParamScheme] = scheme
	o.Params[ParamHost] = ta.IP.String()
	reqs, err := e.Plan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	req := reqs[0]
	tok := model.ExecutionToken{
		RequestID: req.ID, RequestDigest: req.Digest(),
		Addresses: []string{ta.IP.String()}, Ports: []int{ta.Port}, Protocols: []string{"tcp"},
		MaxRate: 5, ExpiresAt: time.Time(fixed).Add(time.Minute),
	}
	res, err := e.Execute(context.Background(), tok, req)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	if strings.Contains(string(res.Evidence), secretMarker) || strings.Contains(res.Summary, secretMarker) {
		t.Fatal("response body leaked into the evidence or summary")
	}
	var rep Report
	if err := json.Unmarshal(res.Evidence, &rep); err != nil {
		t.Fatalf("report: %v", err)
	}
	return rep, res
}

func mux(object, baseline http.HandlerFunc) http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("/api/invoices/1001", object)
	m.HandleFunc("/api/invoices/999999999", baseline)
	return m
}

func TestExecuteExposedObject(t *testing.T) {
	rep, _ := bolaRun(t, "http",
		mux(
			func(w http.ResponseWriter, r *http.Request) {
				if n, _ := readBody(r); n != 0 {
					t.Errorf("engine sent a body of %d bytes", n)
				}
				if r.Method != http.MethodGet {
					t.Errorf("engine used method %q", r.Method)
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", strconv.Itoa(len(secretMarker)))
				_, _ = w.Write([]byte(secretMarker))
			},
			func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) },
		))
	if len(rep.Results) != 1 || !rep.Results[0].Exposed {
		t.Fatalf("object should be reported exposed: %+v", rep.Results)
	}
	b, err := Findings(mustMarshal(t, rep))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 1 || b.Findings[0].Rule != RuleBOLAExposed ||
		b.Findings[0].Severity != finding.Medium || b.Findings[0].Confidence != finding.Confirmed {
		t.Fatalf("want one confirmed medium finding, got %+v", b.Findings)
	}
}

func TestExecuteNotExposed(t *testing.T) {
	rep, _ := bolaRun(t, "http",
		mux(
			func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusUnauthorized) },
			func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNotFound) },
		))
	if rep.Results[0].Exposed {
		t.Fatalf("a 401 object must not be reported exposed: %+v", rep.Results[0])
	}
	b, err := Findings(mustMarshal(t, rep))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 0 {
		t.Fatalf("no finding expected, got %+v", b.Findings)
	}
}

func TestExecuteInconclusiveWhenSameAsBaseline(t *testing.T) {
	// The application answers every identifier with the same page.
	same := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Content-Length", "10")
		w.WriteHeader(http.StatusOK)
	}
	rep, _ := bolaRun(t, "http", mux(same, same))
	r0 := rep.Results[0]
	if r0.Exposed || !r0.Inconclusive {
		t.Fatalf("same answer as baseline must be inconclusive, not exposed: %+v", r0)
	}
	b, err := Findings(mustMarshal(t, rep))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 1 || b.Findings[0].Severity != finding.Info || b.Findings[0].Confidence != finding.Theoretical {
		t.Fatalf("want one info/theoretical finding, got %+v", b.Findings)
	}
}

// corsRun plans and executes a cors-witness-check against a local handler on
// /api/me, returning the decoded CORS report.
func corsRun(t *testing.T, h http.HandlerFunc) CORSReport {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	ta := srv.Listener.Addr().(*net.TCPAddr)

	e := New(Config{Clock: fixed, Egress: fakeOpener{}})
	o := orchestrator.Objective{
		MandateID: "m-1", RequestedBy: "op", Targets: []string{ta.IP.String()},
		Params: map[string]string{ParamScheme: "http", ParamHost: ta.IP.String(), ParamCORSPath: "/api/me"},
	}
	reqs, err := e.Plan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	req := reqs[0]
	if req.Technique != TechniqueCORS {
		t.Fatalf("planned technique = %q", req.Technique)
	}
	tok := model.ExecutionToken{
		RequestID: req.ID, RequestDigest: req.Digest(),
		Addresses: []string{ta.IP.String()}, Ports: []int{ta.Port}, Protocols: []string{"tcp"},
		MaxRate: 5, ExpiresAt: time.Time(fixed).Add(time.Minute),
	}
	res, err := e.Execute(context.Background(), tok, req)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	var rep CORSReport
	if err := json.Unmarshal(res.Evidence, &rep); err != nil {
		t.Fatalf("report: %v", err)
	}
	return rep
}

func TestExecuteCORSReflectedWithCredentials(t *testing.T) {
	rep := corsRun(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Origin") != witnessOrigin {
			t.Errorf("engine sent Origin %q, want the witness origin", r.Header.Get("Origin"))
		}
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.WriteHeader(http.StatusOK)
	})
	r0 := rep.Results[0]
	if !r0.Reflected || !r0.Credentials {
		t.Fatalf("want reflected origin with credentials: %+v", r0)
	}
	b, err := Findings(mustMarshalCORS(t, rep))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 1 || b.Findings[0].Rule != RuleCORSReflected || b.Findings[0].Severity != finding.High {
		t.Fatalf("want one high CORS finding, got %+v", b.Findings)
	}
}

func TestExecuteCORSClean(t *testing.T) {
	// A well-behaved endpoint echoes only a same-origin policy, not the
	// arbitrary witness origin.
	rep := corsRun(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "https://app.example")
		w.WriteHeader(http.StatusOK)
	})
	if rep.Results[0].Reflected || rep.Results[0].Wildcard {
		t.Fatalf("a same-origin policy must not be flagged: %+v", rep.Results[0])
	}
	b, err := Findings(mustMarshalCORS(t, rep))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 0 {
		t.Fatalf("no finding expected, got %+v", b.Findings)
	}
}

func mustMarshalCORS(t *testing.T, rep CORSReport) []byte {
	t.Helper()
	b, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// hhRun plans and executes a host-header-check against a local handler on
// /login, returning the decoded report.
func hhRun(t *testing.T, h http.HandlerFunc) HHReport {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	ta := srv.Listener.Addr().(*net.TCPAddr)

	e := New(Config{Clock: fixed, Egress: fakeOpener{}})
	o := orchestrator.Objective{
		MandateID: "m-1", RequestedBy: "op", Targets: []string{ta.IP.String()},
		Params: map[string]string{ParamScheme: "http", ParamHost: ta.IP.String(), ParamHHPath: "/login"},
	}
	reqs, err := e.Plan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	req := reqs[0]
	if req.Technique != TechniqueHostHeader {
		t.Fatalf("planned technique = %q", req.Technique)
	}
	tok := model.ExecutionToken{
		RequestID: req.ID, RequestDigest: req.Digest(),
		Addresses: []string{ta.IP.String()}, Ports: []int{ta.Port}, Protocols: []string{"tcp"},
		MaxRate: 5, ExpiresAt: time.Time(fixed).Add(time.Minute),
	}
	res, err := e.Execute(context.Background(), tok, req)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	var rep HHReport
	if err := json.Unmarshal(res.Evidence, &rep); err != nil {
		t.Fatalf("report: %v", err)
	}
	return rep
}

func TestExecuteHostHeaderReflected(t *testing.T) {
	rep := hhRun(t, func(w http.ResponseWriter, r *http.Request) {
		// Vulnerable app builds the redirect from X-Forwarded-Host.
		w.Header().Set("Location", "https://"+r.Header.Get("X-Forwarded-Host")+"/reset")
		w.WriteHeader(http.StatusFound)
	})
	if !rep.Results[0].Reflected {
		t.Fatalf("witness host should be reflected: %+v", rep.Results[0])
	}
	b, err := Findings(mustMarshalHH(t, rep))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 1 || b.Findings[0].Rule != RuleHostHeaderReflected || b.Findings[0].Severity != finding.Medium {
		t.Fatalf("want one medium host-header finding, got %+v", b.Findings)
	}
}

func TestExecuteHostHeaderClean(t *testing.T) {
	rep := hhRun(t, func(w http.ResponseWriter, r *http.Request) {
		// Safe app redirects to its own fixed host, ignoring the header.
		w.Header().Set("Location", "https://app.example/reset")
		w.WriteHeader(http.StatusFound)
	})
	if rep.Results[0].Reflected {
		t.Fatalf("a fixed-host redirect must not be flagged: %+v", rep.Results[0])
	}
	b, err := Findings(mustMarshalHH(t, rep))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 0 {
		t.Fatalf("no finding expected, got %+v", b.Findings)
	}
}

func mustMarshalHH(t *testing.T, rep HHReport) []byte {
	t.Helper()
	b, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ntlmRun plans and executes an ntlm-info-check against a local handler on
// /ews, returning the decoded report.
func ntlmRun(t *testing.T, h http.HandlerFunc) NTLMReport {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	ta := srv.Listener.Addr().(*net.TCPAddr)

	e := New(Config{Clock: fixed, Egress: fakeOpener{}})
	o := orchestrator.Objective{
		MandateID: "m-1", RequestedBy: "op", Targets: []string{ta.IP.String()},
		Params: map[string]string{ParamScheme: "http", ParamHost: ta.IP.String(), ParamNTLMPath: "/ews"},
	}
	reqs, err := e.Plan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	req := reqs[0]
	if req.Technique != TechniqueNTLM {
		t.Fatalf("planned technique = %q", req.Technique)
	}
	tok := model.ExecutionToken{
		RequestID: req.ID, RequestDigest: req.Digest(),
		Addresses: []string{ta.IP.String()}, Ports: []int{ta.Port}, Protocols: []string{"tcp"},
		MaxRate: 5, ExpiresAt: time.Time(fixed).Add(time.Minute),
	}
	res, err := e.Execute(context.Background(), tok, req)
	if err != nil {
		t.Fatalf("execute: %v", err)
	}
	var rep NTLMReport
	if err := json.Unmarshal(res.Evidence, &rep); err != nil {
		t.Fatalf("report: %v", err)
	}
	return rep
}

func TestExecuteNTLMDisclosure(t *testing.T) {
	type2 := buildType2(t, "CORP", map[uint16]string{
		2: "CORP",   // NetBIOS domain
		1: "EXCH01", // NetBIOS computer
		4: "corp.example.com",
		3: "exch01.corp.example.com",
		5: "corp.example.com",
	})
	rep := ntlmRun(t, func(w http.ResponseWriter, r *http.Request) {
		if a := r.Header.Get("Authorization"); !strings.HasPrefix(a, "NTLM ") {
			t.Errorf("engine sent Authorization %q, want an NTLM Type-1 token", a)
		}
		w.Header().Set("WWW-Authenticate", "NTLM "+type2)
		w.WriteHeader(http.StatusUnauthorized)
	})
	r0 := rep.Results[0]
	if !r0.Disclosed || r0.NetBIOSDomain != "CORP" || r0.DNSComputer != "exch01.corp.example.com" {
		t.Fatalf("want disclosed internal names: %+v", r0)
	}
	b, err := Findings(mustMarshalNTLM(t, rep))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 1 || b.Findings[0].Rule != RuleNTLMDisclosure || b.Findings[0].Severity != finding.Low {
		t.Fatalf("want one low ntlm finding, got %+v", b.Findings)
	}
}

func TestExecuteNTLMClean(t *testing.T) {
	// An endpoint that does not offer NTLM at all.
	rep := ntlmRun(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("WWW-Authenticate", "Basic realm=\"app\"")
		w.WriteHeader(http.StatusUnauthorized)
	})
	if rep.Results[0].Disclosed || rep.Results[0].NTLMOffered {
		t.Fatalf("a non-NTLM endpoint must not be flagged: %+v", rep.Results[0])
	}
	b, err := Findings(mustMarshalNTLM(t, rep))
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Findings) != 0 {
		t.Fatalf("no finding expected, got %+v", b.Findings)
	}
}

func mustMarshalNTLM(t *testing.T, rep NTLMReport) []byte {
	t.Helper()
	b, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// buildType2 encodes a minimal NTLM Type-2 challenge with a target name and a
// target-info AV-pair list (id -> value), base64-encoded as a server sends it.
func buildType2(t *testing.T, targetName string, av map[uint16]string) string {
	t.Helper()
	utf16le := func(s string) []byte {
		out := make([]byte, 0, len(s)*2)
		for _, r := range utf16.Encode([]rune(s)) {
			out = append(out, byte(r), byte(r>>8))
		}
		return out
	}
	// AV-pair payload: for determinism, emit ids in ascending order.
	var ids []int
	for id := range av {
		ids = append(ids, int(id))
	}
	sort.Ints(ids)
	var ti []byte
	for _, id := range ids {
		val := utf16le(av[uint16(id)])
		ti = append(ti, byte(id), byte(uint16(id)>>8), byte(len(val)), byte(len(val)>>8))
		ti = append(ti, val...)
	}
	ti = append(ti, 0, 0, 0, 0) // MsvAvEOL

	tn := utf16le(targetName)
	const headerLen = 48
	msg := make([]byte, headerLen)
	copy(msg, ntlmSignature)
	binary.LittleEndian.PutUint32(msg[8:], 2) // message type 2
	// TargetName security buffer at offset 12.
	tnOff := headerLen
	binary.LittleEndian.PutUint16(msg[12:], uint16(len(tn)))
	binary.LittleEndian.PutUint16(msg[14:], uint16(len(tn)))
	binary.LittleEndian.PutUint32(msg[16:], uint32(tnOff))
	// Flags: NEGOTIATE_TARGET_INFO (0x00800000) so the parser reads offset 40.
	binary.LittleEndian.PutUint32(msg[20:], 0x00800000)
	// challenge (24-31) and reserved (32-39) left zero.
	// TargetInfo security buffer at offset 40.
	tiOff := headerLen + len(tn)
	binary.LittleEndian.PutUint16(msg[40:], uint16(len(ti)))
	binary.LittleEndian.PutUint16(msg[42:], uint16(len(ti)))
	binary.LittleEndian.PutUint32(msg[44:], uint32(tiOff))
	msg = append(msg, tn...)
	msg = append(msg, ti...)
	return base64.StdEncoding.EncodeToString(msg)
}

func readBody(r *http.Request) (int, error) {
	buf := make([]byte, 1024)
	n, _ := r.Body.Read(buf)
	return n, nil
}

func mustMarshal(t *testing.T, rep Report) []byte {
	t.Helper()
	b, err := rep.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
