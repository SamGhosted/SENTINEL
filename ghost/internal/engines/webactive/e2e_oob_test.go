// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package webactive

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/oob"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// TestPlanAutoMintsWitness checks that, with a minter configured, Plan mints a
// distinct witness per request under the collector domain when the objective
// carries none.
func TestPlanAutoMintsWitness(t *testing.T) {
	const domain = "oob.inst.example"
	reg := oob.NewRegistry(nil)
	e := New(Config{Clock: fixed, Egress: fakeOpener{}, Minter: &oob.WitnessSource{Reg: reg, Domain: domain}})
	o := orchestrator.Objective{
		MandateID: "m-1", RequestedBy: "op", Targets: []string{"192.0.2.1", "192.0.2.2"},
		Params: map[string]string{ParamScheme: "http", ParamHost: "192.0.2.1", ParamSSRFParam: "/fetch:url"},
	}
	reqs, err := e.Plan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, req := range reqs {
		w := req.Params[ParamOOBWitness]
		if !strings.HasSuffix(w, "."+domain) {
			t.Fatalf("witness %q not under the collector domain", w)
		}
		if tok, ok := oob.TokenFromWitness(w); !ok {
			t.Fatalf("witness %q carries no valid token", w)
		} else if seen[tok] {
			t.Fatalf("witness token %q reused across requests", tok)
		} else {
			seen[tok] = true
		}
	}
	if len(seen) != 2 {
		t.Fatalf("want two distinct witnesses, got %d", len(seen))
	}
}

// TestInteractionEndToEnd drives the whole out-of-band loop in process:
// the collector mints a witness, the engine places it in a declared parameter,
// a vulnerable target "fetches" it (server-side request forgery) by dialling
// the collector with the witness host, and the collector confirms the
// interaction correlated to the request — none of it done by the engine.
func TestInteractionEndToEnd(t *testing.T) {
	const domain = "oob.test.example"
	reg := oob.NewRegistry(nil)
	token, err := reg.Mint("m-1", "req-oob", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	witness := token + "." + domain

	// The collector's HTTP receiver on a real loopback server.
	collector := httptest.NewServer(oob.NewHTTPReceiver(reg, domain, false))
	defer collector.Close()

	// A vulnerable target: it fetches the URL in the "url" parameter. We model
	// the SSRF + DNS resolution of the witness by dialling the collector while
	// presenting the witness host (what a real resolver pointing at the
	// collector would yield).
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw := r.URL.Query().Get("url")
		if u, perr := url.Parse(raw); perr == nil && u.Host != "" {
			req, _ := http.NewRequest(http.MethodGet, collector.URL+"/", nil)
			req.Host = u.Host // the witness host; resolves (in reality) to the collector
			if resp, derr := collector.Client().Do(req); derr == nil {
				_ = resp.Body.Close()
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	ta := target.Listener.Addr().(*net.TCPAddr)

	// Run the interaction-check technique against the target.
	e := New(Config{Clock: fixed, Egress: fakeOpener{}})
	o := orchestrator.Objective{
		MandateID: "m-1", RequestedBy: "op", Targets: []string{ta.IP.String()},
		Params: map[string]string{
			ParamScheme: "http", ParamHost: ta.IP.String(),
			ParamSSRFParam: "/fetch:url", ParamOOBWitness: witness,
		},
	}
	reqs, err := e.Plan(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	req := reqs[0]
	if req.Technique != TechniqueInteraction {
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

	// The engine produced OOB evidence and makes no finding on its own.
	var rep OOBReport
	if err := json.Unmarshal(res.Evidence, &rep); err != nil {
		t.Fatalf("report: %v", err)
	}
	if rep.Format != OOBReportFormat || rep.Witness != witness {
		t.Fatalf("unexpected OOB report: %+v", rep)
	}
	b, err := Findings(res.Evidence)
	if err != nil || len(b.Findings) != 0 {
		t.Fatalf("engine must produce no finding from OOB evidence alone: %+v / %v", b.Findings, err)
	}

	// The collector, out-of-band, confirms the interaction for this token.
	if !reg.Confirmed(token) {
		t.Fatal("the collector must have recorded the target's callback")
	}
	ins := reg.InteractionsForToken(token)
	if len(ins) != 1 || ins[0].Protocol != oob.ProtoHTTP {
		t.Fatalf("want one HTTP interaction, got %+v", ins)
	}
}
