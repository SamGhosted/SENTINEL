package webactive

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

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
