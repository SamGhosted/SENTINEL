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
func run(t *testing.T, scheme string, h http.Handler) (Report, orchestrator.Result) {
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
	rep, _ := run(t, "http",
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
	rep, _ := run(t, "http",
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
	rep, _ := run(t, "http", mux(same, same))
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
