// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package passive_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/app"
	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/egress"
	"github.com/SamGhosted/SENTINEL/ghost/internal/engines/passive"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// counting wraps the real engine to see whether Execute was reached.
type counting struct {
	orchestrator.Engine
	n *atomic.Int64
}

func (c counting) Execute(ctx context.Context, tok model.ExecutionToken, r model.ActionRequest) (orchestrator.Result, error) {
	c.n.Add(1)
	return c.Engine.Execute(ctx, tok, r)
}

// secretRecord is public-looking data containing a marker: the ledger must
// carry digests only, never this text.
const secretMarker = "MARKER-DO-NOT-JOURNAL"

func setup(t *testing.T) (*app.App, *atomic.Int64) {
	t.Helper()
	n := &atomic.Int64{}
	a, err := app.New(app.Config{
		DataDir: t.TempDir(),
		Engines: []app.EngineFactory{func(c *egress.Controller) orchestrator.Engine {
			return counting{passive.Factory(c), n}
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	passive.Register(a.Stores) // the decision point checks the declared levels
	return a, n
}

func entries(t *testing.T, a *app.App) []audit.Entry {
	t.Helper()
	if err := a.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	pemData, err := os.ReadFile(filepath.Join(filepath.Dir(a.Dir), app.PublicKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := audit.ParsePublicKeysPEM(pemData)
	if err != nil {
		t.Fatal(err)
	}
	var got []audit.Entry
	if _, err := audit.ReadVerified(a.Dir, keys, nil, func(e audit.Entry) error { got = append(got, e); return nil }); err != nil {
		t.Fatalf("ledger invalid: %v", err)
	}
	return got
}

func kinds(es []audit.Entry, id string) []string {
	var out []string
	for _, e := range es {
		if e.Event.RequestID == id {
			out = append(out, e.Event.Kind)
		}
	}
	return out
}

func plan(t *testing.T, subject string, targets []string, params map[string]string) []model.ActionRequest {
	t.Helper()
	p := map[string]string{passive.ParamSubject: subject}
	for k, v := range params {
		p[k] = v
	}
	reqs, err := passive.New().Plan(context.Background(), orchestrator.Objective{
		MandateID: app.DemoMandateID, RequestedBy: app.DemoOperator, Targets: targets, Params: p,
	})
	if err != nil {
		t.Fatal(err)
	}
	return reqs
}

// An authorized L1 analysis runs to the end through the real path, is
// journaled step by step without any connection, and returns a report whose
// digest is the one in the ledger.
func TestAuthorizedAnalysisRunsAndIsJournaled(t *testing.T) {
	a, n := setup(t)
	records := fmt.Sprintf("example.org TXT \"v=spf1 +all\"\nexample.org TXT \"%s\"\nexample.org MX 10 mx.example.org", secretMarker)
	reqs := plan(t, "example.org", []string{"example.org"}, map[string]string{passive.ParamRecords: records, passive.ParamSource: "dns-snapshot"})
	req := reqs[0]
	out, err := a.Submit(context.Background(), req)
	if err != nil || out.Status != orchestrator.StatusExecuted {
		t.Fatalf("submit: %v %+v", err, out)
	}
	if n.Load() != 1 {
		t.Fatal("engine did not run")
	}
	var rep passive.Report
	if err := json.Unmarshal(out.Result.Evidence, &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Technique != passive.TechDNS || rep.Subject != "example.org" || len(rep.Findings) == 0 || rep.InputSHA256 == "" {
		t.Fatalf("report: %+v", rep)
	}
	hasPermissive := false
	for _, f := range rep.Findings {
		hasPermissive = hasPermissive || (f.ID == "DNS-SPF-PERMISSIVE" && f.Confidence == passive.Confirmed && f.Evidence != "")
	}
	if !hasPermissive {
		t.Fatalf("expected a confirmed, evidenced SPF finding: %+v", rep.Findings)
	}

	es := entries(t, a)
	ks := kinds(es, req.ID)
	prev := -1
	for _, k := range []string{"request.received", "decision", "token.issued", "execution.start", "execution.finish"} {
		i := slices.Index(ks, k)
		if i < 0 || i <= prev {
			t.Fatalf("%q missing or out of order in %v", k, ks)
		}
		prev = i
	}
	// Passive: the engine never opened an egress session or connected.
	for _, k := range ks {
		if strings.HasPrefix(k, "egress.") {
			t.Fatalf("a passive analysis touched egress: %v", ks)
		}
	}
	sum := sha256.Sum256(out.Result.Evidence)
	for _, e := range es {
		if e.Event.RequestID == req.ID && e.Event.Kind == "execution.finish" {
			if e.Event.Data["evidence_sha256"] != hex.EncodeToString(sum[:]) {
				t.Fatal("ledger digest does not match the report")
			}
		}
		for k, v := range e.Event.Data {
			if strings.Contains(v, secretMarker) || strings.Contains(k, secretMarker) {
				t.Fatalf("input data reached the ledger (%s)", e.Event.Kind)
			}
		}
	}
}

// A target outside the mandate is refused by the decision point; the engine
// never runs, and the refusal is journaled.
func TestOutOfScopeIsRefused(t *testing.T) {
	a, n := setup(t)
	reqs := plan(t, "other.example.net", []string{"other.example.net"}, map[string]string{passive.ParamRecords: "other.example.net TXT x"})
	out, err := a.Submit(context.Background(), reqs[0])
	if err != nil || out.Status != orchestrator.StatusDenied {
		t.Fatalf("submit: %v %+v", err, out)
	}
	if n.Load() != 0 {
		t.Fatal("engine ran for an out-of-scope target")
	}
	ks := kinds(entries(t, a), reqs[0].ID)
	if !slices.Contains(ks, "decision") || !slices.Contains(ks, "request.denied") || slices.Contains(ks, "execution.start") {
		t.Fatalf("journal: %v", ks)
	}
}

// Above L1 the engine does not act: the request passes the decision point
// (the demo mandate goes up to L2) but the engine refuses it, and the failure
// is journaled. Above the mandate, the decision point refuses first.
func TestEngineStaysAtL1(t *testing.T) {
	a, n := setup(t)
	base := plan(t, "example.org", []string{"example.org"}, map[string]string{passive.ParamRecords: "example.org TXT x"})[0]

	l2 := base
	l2.ID, l2.Level = "l2-attempt", model.L2
	if _, err := a.Submit(context.Background(), l2); err == nil {
		t.Fatal("engine executed an L2 request")
	}
	l3 := base
	l3.ID, l3.Level = "l3-attempt", model.L3
	if out, err := a.Submit(context.Background(), l3); err != nil || out.Status != orchestrator.StatusDenied {
		t.Fatalf("L3: %v %+v", err, out)
	}
	if n.Load() != 1 { // only the L2 one reached Execute, which refused it
		t.Fatalf("Execute reached %d times", n.Load())
	}
	es := entries(t, a)
	if ks := kinds(es, "l2-attempt"); !slices.Contains(ks, "execution.failed") || slices.Contains(ks, "execution.finish") {
		t.Fatalf("L2 journal: %v", ks)
	}
	if ks := kinds(es, "l3-attempt"); slices.Contains(ks, "execution.start") {
		t.Fatalf("L3 journal: %v", ks)
	}
}

// Unparsable input makes the engine fail closed: no report, failure journaled.
func TestUnreadableInputFailsClosed(t *testing.T) {
	a, _ := setup(t)
	pem := "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----"
	reqs := plan(t, "example.org", []string{"example.org"}, map[string]string{passive.ParamCertPEM: pem})
	// Unparsable input: the engine fails closed, journaled, no report.
	if _, err := a.Submit(context.Background(), reqs[0]); err == nil {
		t.Fatal("garbage certificate produced a report")
	}
	if !slices.Contains(kinds(entries(t, a), reqs[0].ID), "execution.failed") {
		t.Fatal("failure not journaled")
	}
}

// Opus review, PAS-01 end to end: a malformed input carrying a credential
// makes the engine fail, and its error is journaled (execution.failed). The
// credential must not be in the ledger.
func TestFailedAnalysisDoesNotJournalInput(t *testing.T) {
	a, _ := setup(t)
	in := "HTTP/1.1 200 OK\nAuthorization: Bearer\n " + secretMarker + "\nCookie " + secretMarker + "\n"
	reqs := plan(t, "example.org", []string{"example.org"}, map[string]string{passive.ParamHeaders: in})
	if _, err := a.Submit(context.Background(), reqs[0]); err == nil {
		t.Fatal("malformed headers produced a report")
	}
	es := entries(t, a)
	if !slices.Contains(kinds(es, reqs[0].ID), "execution.failed") {
		t.Fatal("failure not journaled")
	}
	for _, e := range es {
		for k, v := range e.Event.Data {
			if strings.Contains(v, secretMarker) || strings.Contains(k, secretMarker) {
				t.Fatalf("input data reached the ledger (%s: %s)", e.Event.Kind, k)
			}
		}
	}
}

// Opus review, PAS-05 end to end: a request back-dated by the caller passes
// the decision point (which does not judge CreatedAt) but the engine refuses
// to analyse at a reference time far from its token.
func TestBackdatedRequestFailsClosed(t *testing.T) {
	a, n := setup(t)
	req := plan(t, "example.org", []string{"example.org"}, map[string]string{passive.ParamRecords: "example.org TXT x"})[0]
	req.ID = "backdated"
	req.CreatedAt = req.CreatedAt.AddDate(-1, 0, 0)
	if _, err := a.Submit(context.Background(), req); err == nil {
		t.Fatal("back-dated request analysed")
	}
	if n.Load() != 1 {
		t.Fatalf("Execute reached %d times", n.Load())
	}
	if ks := kinds(entries(t, a), "backdated"); !slices.Contains(ks, "execution.failed") || slices.Contains(ks, "execution.finish") {
		t.Fatalf("journal: %v", ks)
	}
}
