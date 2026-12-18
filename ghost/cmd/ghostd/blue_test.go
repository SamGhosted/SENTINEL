// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules/blue"
)

// TestBlueEndToEnd pushes a JSON Lines file through "ghostd blue ingest" to a
// server running the blue module, in several batches, and reads the counters.
func TestBlueEndToEnd(t *testing.T) {
	data := t.TempDir()
	e := &env{t: t, data: data, sock: filepath.Join(data, "s.sock"), stderr: &syncBuf{}}
	now := time.Now().UTC()
	world := `{
	  "modules": ["blue"],
	  "assets": [{"id": "a-dom", "org": "acme", "kind": "domain", "identifier": "app.acme.example"}],
	  "blue": {"sources": [{"id": "fw-1", "org": "acme", "mandate": "m-1", "rate_per_second": 10000, "burst": 10000}]}
	}`
	if err := os.WriteFile(filepath.Join(data, "world.json"), []byte(world), 0o600); err != nil {
		t.Fatal(err)
	}
	unsigned := `{"ID":"m-1","OrgID":"acme","AssetIDs":["a-dom"],"MaxLevel":1,"Version":1,
	  "NotBefore":"` + now.Add(-time.Hour).Format(time.RFC3339) + `","NotAfter":"` + now.Add(24*time.Hour).Format(time.RFC3339) + `"}`
	in, signed := filepath.Join(data, "m.json"), filepath.Join(data, "m.signed.json")
	if err := os.WriteFile(in, []byte(unsigned), 0o600); err != nil {
		t.Fatal(err)
	}
	e.must("", 2, "mandate", "sign", "-in", in, "-signer", "officer", "-key-id", "k1", "-out", signed)
	stop := e.startServer("")
	defer stop()
	e.must("", 2, "mandate", "publish", "-in", signed, "-as", "officer")

	ts := now.Format(time.RFC3339)
	good := `{"time":"` + ts + `","kind":"auth","action":"login","outcome":"failure","host":"app.acme.example","src_ip":"203.0.113.5"}`
	var lines []string
	for i := 0; i < 1500; i++ { // more than one batch
		lines = append(lines, good)
	}
	lines = append(lines,
		"",
		`{"time":"`+ts+`","kind":"auth","action":"login","host":"elsewhere.example"}`,
		"not json at all \x1b[2J",
	)
	file := filepath.Join(data, "events.jsonl")
	if err := os.WriteFile(file, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := e.must("", 2, "blue", "ingest", "-source", "fw-1", "-in", file, "-as", "forwarder-1")
	var res blue.IngestResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	total := res.Batch
	if total.Received != 1502 || total.Accepted != 1500 || total.Rejected[monitor.ReasonOutOfScope] != 1 || total.Rejected[monitor.ReasonMalformed] != 1 {
		t.Fatalf("%+v", total)
	}

	// 1500 failures from one address: one alert, then suppressed.
	if len(res.Alerts) != 1 || res.Alerts[0].Rule != "auth.failures.source" || res.PendingAlerts != 0 {
		t.Fatalf("alerts: %+v", res.Alerts)
	}
	var listed []detect.Alert
	if err := json.Unmarshal([]byte(e.must("", 2, "blue", "alerts", "-min", "medium")), &listed); err != nil || len(listed) != 1 || listed[0].ID != res.Alerts[0].ID {
		t.Fatalf("listed: %v %+v", err, listed)
	}
	if code, _, _ := e.cli("", 2, "blue", "alerts", "-min", "urgent"); code != exitError {
		t.Fatalf("bad severity: exit %d", code)
	}

	var st ctl.BlueStatus
	if err := json.Unmarshal([]byte(e.must("", 2, "blue", "status")), &st); err != nil {
		t.Fatal(err)
	}
	if len(st.Sources) != 1 || st.Sources[0].Batches != 2 || st.Sources[0].Accepted != 1500 || st.Correlation.Observed != 1500 {
		t.Fatalf("%+v", st)
	}

	// History of the durable event store.
	var hist struct {
		Events []map[string]any `json:"events"`
	}
	out = e.must("", 2, "blue", "query", "-org", "acme", "-as", "analyst", "-src", "203.0.113.0/24", "-kind", "auth", "-limit", "10", "-newest")
	if err := json.Unmarshal([]byte(out), &hist); err != nil || len(hist.Events) != 10 {
		t.Fatalf("query: %v %d", err, len(hist.Events))
	}
	if code, _, _ := e.cli("", 2, "blue", "query", "-org", "acme", "-as", "a", "-from", "yesterday"); code != exitUsage {
		t.Fatal("bad time accepted")
	}

	// Threat hunting (D4) and ATT&CK coverage (D3).
	hyp := filepath.Join(data, "hyp.json")
	if err := os.WriteFile(hyp, []byte(`{"id":"sources","title":"Failure sources","hypothesis":"Addresses failing to log in may be guessing.","org":"acme","stack":["src_ip"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	e.must("", 3, "blue", "hunt", "save", "-in", hyp, "-as", "analyst")
	if out := e.must("", 3, "blue", "hunt", "run", "-id", "sources", "-as", "analyst"); !strings.Contains(out, `"matched"`) || !strings.Contains(out, "203.0.113.") {
		t.Fatalf("hunt run: %s", out)
	}
	if out := e.must("", 3, "blue", "hunt", "list"); !strings.Contains(out, `"sources"`) {
		t.Fatalf("hunt list: %s", out)
	}
	if out := e.must("", 3, "blue", "hunt", "templates"); !strings.Contains(out, "rare-processes") {
		t.Fatalf("templates: %s", out)
	}
	if out := e.must("", 2, "blue", "coverage"); !strings.Contains(out, "TA0006 Credential Access") || !strings.Contains(out, "T1110") {
		t.Fatalf("coverage: %s", out)
	}

	// Investigation case (D6): open with the alert, collect its evidence,
	// export and verify the bundle offline.
	var opened struct {
		ID string `json:"id"`
	}
	out = e.must("", 3, "blue", "case", "open", "-org", "acme", "-title", "Guessing", "-severity", "high", "-alerts", res.Alerts[0].ID, "-as", "analyst")
	if err := json.Unmarshal([]byte(out), &opened); err != nil || opened.ID == "" {
		t.Fatalf("case open: %v %s", err, out)
	}
	if out := e.must("", 3, "blue", "case", "collect", "-id", opened.ID, "-alert", res.Alerts[0].ID, "-as", "analyst"); !strings.Contains(out, `"digest"`) {
		t.Fatalf("collect: %s", out)
	}
	bundle := filepath.Join(data, "case.json")
	e.must("", 3, "blue", "case", "export", "-id", opened.ID, "-out", bundle, "-as", "lead")
	if out := e.must("", 3, "blue", "case", "verify-bundle", "-in", bundle); !strings.Contains(out, "intact") {
		t.Fatalf("verify-bundle: %s", out)
	}
	raw, _ := os.ReadFile(bundle)
	_ = os.WriteFile(bundle+".bad", []byte(strings.Replace(string(raw), `"high"`, `"low"`, 1)), 0o600)
	if code, _, _ := e.cli("", 3, "blue", "case", "verify-bundle", "-in", bundle+".bad"); code != exitError {
		t.Fatal("tampered bundle verified")
	}

	// Continuous improvement (D7): a verdict, then the periodic report.
	if out := e.must("", 2, "blue", "feedback", "-alert", res.Alerts[0].ID, "-verdict", "true_positive", "-as", "analyst"); !strings.Contains(out, "true_positive") {
		t.Fatalf("feedback: %s", out)
	}
	if out := e.must("", 2, "blue", "report", "-org", "acme", "-as", "lead"); !strings.Contains(out, "Rapport de sécurité") || !strings.Contains(out, "A.8.16") {
		t.Fatalf("report: %s", out)
	}
	if out := e.must("", 2, "blue", "tuning", "-as", "lead"); !strings.Contains(out, `"suggestions"`) {
		t.Fatalf("tuning: %s", out)
	}

	// Prometheus text format, written atomically for the textfile collector.
	prom := filepath.Join(data, "ghost.prom")
	e.must("", 2, "blue", "metrics", "-out", prom)
	mb, err := os.ReadFile(prom)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# TYPE ghost_blue_healthy gauge\nghost_blue_healthy 1\n",
		`ghost_blue_source_accepted_total{source="fw-1",org="acme"} 1500`,
		`ghost_blue_source_rejected_total{source="fw-1",org="acme",reason="malformed"} 1`,
		`ghost_blue_check_ok{check="ledger"} 1`,
		"ghost_blue_alerts_journaled_total 1\n",
	} {
		if !strings.Contains(string(mb), want) {
			t.Fatalf("metrics lack %q:\n%s", want, mb)
		}
	}

	// The two refused records: the malformed one with an excerpt, the
	// out-of-scope one as a digest only.
	var q monitor.QuarantineView
	if err := json.Unmarshal([]byte(e.must("", 2, "blue", "quarantine", "-source", "fw-1", "-as", "analyst")), &q); err != nil || len(q.Records) != 2 {
		t.Fatalf("quarantine: %v %+v", err, q)
	}
	if code, _, _ := e.cli("", 2, "blue", "quarantine", "-source", "fw-1"); code != exitUsage {
		t.Fatal("quarantine without -as")
	}

	if out := e.must("", 2, "blue", "health"); !strings.Contains(out, `"status": "ok"`) {
		t.Fatalf("health: %s", out)
	}

	// Investigation and overview.
	inv := e.must("", 2, "blue", "investigate", "-alert", res.Alerts[0].ID, "-as", "analyst")
	if !strings.Contains(inv, `"evidence"`) || !strings.Contains(inv, res.Alerts[0].ID) {
		t.Fatalf("investigate: %s", inv)
	}
	if dash := e.must("", 2, "blue", "dashboard", "-window", "120"); !strings.Contains(dash, "Organisation acme : 1 alerte(s)") || !strings.Contains(dash, "Source fw-1") {
		t.Fatalf("dashboard: %s", dash)
	}
	if code, _, _ := e.cli("", 2, "blue", "investigate", "-alert", "x"); code != exitUsage {
		t.Fatal("investigate without identity")
	}
	// Analysis assistant (§4.7 of the November 2026 report).
	if an := e.must("", 2, "blue", "analyze", "-alert", res.Alerts[0].ID, "-as", "analyst"); !strings.Contains(an, "Facts") ||
		!strings.Contains(an, "Hypotheses (to confirm)") || !strings.Contains(an, "the assistant acts on nothing") {
		t.Fatalf("analyze: %s", an)
	}

	// Emergency stop of the responses, from the command line.
	if out := e.must("", 2, "blue", "halt", "-as", "soc-lead", "-reason", "drill"); !strings.Contains(out, `"halted": true`) {
		t.Fatalf("halt: %s", out)
	}
	if code, _, errs := e.cli("", 2, "blue", "resume", "-as", "soc-lead"); code != exitError || !strings.Contains(errs, "instance administrator") {
		t.Fatalf("resume by a non-administrator: %d %s", code, errs)
	}

	// Unknown source: refused by the server, exit 1.
	if code, _, errs := e.cli("", 2, "blue", "ingest", "-source", "nope", "-in", file, "-as", "f"); code != exitError || !strings.Contains(errs, "unknown source") {
		t.Fatalf("unknown source: %d %s", code, errs)
	}
}

func TestBlueUsage(t *testing.T) {
	data := t.TempDir()
	e := &env{t: t, data: data, sock: filepath.Join(data, "s.sock"), stderr: &syncBuf{}}
	for _, args := range [][]string{
		{"blue"}, {"blue", "what"}, {"blue", "ingest", "-in", "x"}, {"blue", "ingest", "-source", "s", "-in", "x"},
	} {
		if code, _, _ := e.cli("", len(args), args...); code != exitUsage {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
	for _, args := range [][]string{
		{"blue", "respond", "-as", "x"}, {"blue", "respond", "-id", "r"}, {"blue", "halt"}, {"blue", "resume"}, {"blue", "responses", "extra"},
		{"blue", "hunt"}, {"blue", "hunt", "what"}, {"blue", "hunt", "save", "-in", "x"}, {"blue", "hunt", "run", "-id", "x"},
		{"blue", "hunt", "run", "-id", "x", "-as", "a", "-from", "yesterday"}, {"blue", "intel"}, {"blue", "intel", "reload"},
		{"blue", "coverage", "extra"}, {"blue", "case"}, {"blue", "case", "what"}, {"blue", "case", "show", "-as", "a"},
		{"blue", "case", "note", "-id", "x", "-as", "a"}, {"blue", "case", "verify-bundle"},
		{"blue", "feedback", "-alert", "x"}, {"blue", "report", "-as", "a"}, {"blue", "exercise", "what"}, {"blue", "scenario", "save", "-id", "x"},
		{"blue", "regress"}, {"blue", "release", "-as", "x"}, {"blue", "release", "-id", "r"},
	} {
		if code, _, _ := e.cli("", 2, args...); code != exitUsage {
			t.Fatalf("%v: exit %d", args, code)
		}
	}
	if !strings.Contains(helpText, "blue ingest") || !strings.Contains(helpText, "blue alerts") || !strings.Contains(helpText, "blue halt") {
		t.Fatal("help does not mention blue")
	}
}
