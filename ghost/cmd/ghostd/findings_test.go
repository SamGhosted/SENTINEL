// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// A full re-test through the operator interface: get the findings of a
// request, fix the record, replay, compare, export.
func TestFindingsGetExportDiff(t *testing.T) {
	data := t.TempDir()
	e := &env{t: t, data: data, sock: filepath.Join(data, "s.sock"), stderr: &syncBuf{}}
	now := time.Now().UTC()
	world := `{
	  "assets": [{"id": "a-dom", "org": "acme", "kind": "domain", "identifier": "app.acme.example"},
	             {"id": "a-net", "org": "acme", "kind": "ip_range", "identifier": "198.51.100.0/24"}],
	  "proofs": [{"asset": "a-dom"}, {"asset": "a-net"}],
	  "operators": [{"mandate": "m-1", "subject": "alice"}],
	  "resolve": {"app.acme.example": ["198.51.100.7"]}
	}`
	if err := os.WriteFile(filepath.Join(data, "world.json"), []byte(world), 0o600); err != nil {
		t.Fatal(err)
	}
	unsigned := `{"ID":"m-1","OrgID":"acme","AssetIDs":["a-dom","a-net"],"MaxLevel":1,"Version":1,
	  "NotBefore":"` + now.Add(-time.Hour).Format(time.RFC3339) + `","NotAfter":"` + now.Add(24*time.Hour).Format(time.RFC3339) + `",
	  "Rules":{"MaxRequestsPerSecond":10,"SOCContact":"soc@acme.invalid"}}`
	in, signed := filepath.Join(data, "m.json"), filepath.Join(data, "m.signed.json")
	if err := os.WriteFile(in, []byte(unsigned), 0o600); err != nil {
		t.Fatal(err)
	}
	e.must("", 2, "mandate", "sign", "-in", in, "-signer", "officer", "-key-id", "k1", "-out", signed)
	stop := e.startServer("")
	defer stop()
	e.must("", 2, "mandate", "publish", "-in", signed, "-as", "officer")

	request := func(records string) string {
		return jsonOf(t, ctl.RequestJSON{
			Mandate: "m-1", Engine: "passive", Technique: "dns-records", Targets: []string{"app.acme.example"},
			Params: map[string]string{"subject": "app.acme.example", "records": records, "rate_rps": "2"},
			Level:  1, Justification: "re-test",
		})
	}
	beforeF, afterF := filepath.Join(data, "before.json"), filepath.Join(data, "after.json")
	e.must(request("app.acme.example. 300 IN TXT \"v=spf1 +all\"\n"), 2, "findings", "get", "-in", "-", "-as", "alice", "-out", beforeF)
	e.must(request("app.acme.example. 300 IN TXT \"v=spf1 -all\"\n"), 2, "findings", "get", "-in", "-", "-as", "alice", "-out", afterF)
	// Never over an existing baseline.
	if code, _, _ := e.cli(request("x"), 2, "findings", "get", "-in", "-", "-as", "alice", "-out", beforeF); code == 0 {
		t.Fatal("an existing export was overwritten")
	}

	raw, _ := os.ReadFile(beforeF)
	set, err := finding.ParseSet(raw)
	if err != nil || set.Source.Engine != "passive" || !set.Complete {
		t.Fatalf("%v %+v", err, set.Source)
	}
	var permissive bool
	for _, f := range set.Findings {
		permissive = permissive || f.Rule == "DNS-SPF-PERMISSIVE" && f.Severity == finding.High && f.Confidence == finding.Confirmed
	}
	if !permissive {
		t.Fatalf("expected the +all finding: %s", raw)
	}

	// diff and export are offline: they take no -data or -sock.
	offline := func(stdin string, args ...string) (int, string) {
		var out, errb bytes.Buffer
		code := runCtx(context.Background(), args, strings.NewReader(stdin), &out, &errb)
		return code, out.String() + errb.String()
	}
	_, out := offline("", "findings", "diff", "-before", beforeF, "-after", afterF)
	if code, _ := offline("", "findings", "diff", "-before", beforeF, "-after", afterF); code != 0 {
		t.Fatal(out)
	}
	var c finding.Comparison
	if err := json.Unmarshal([]byte(out), &c); err != nil {
		t.Fatal(err)
	}
	gone := ""
	for _, f := range c.Gone {
		gone += f.Rule + " "
	}
	if !strings.Contains(gone, "DNS-SPF-PERMISSIVE") || len(c.New) != 0 {
		t.Fatalf("re-test: %s", out)
	}

	_, sarif := offline("", "findings", "export", "-in", beforeF, "-format", "sarif")
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []struct{ RuleID string } `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal([]byte(sarif), &log); err != nil || log.Version != "2.1.0" || len(log.Runs[0].Results) != len(set.Findings) {
		t.Fatalf("%v %s", err, sarif)
	}
	if _, again := offline("", "findings", "export", "-in", beforeF, "-format", "sarif"); again != sarif {
		t.Fatal("export not stable")
	}

	// Refusals: unknown format, an object that is not a findings set, a
	// comparison across different targets.
	if code, _ := offline("", "findings", "export", "-in", beforeF, "-format", "xml"); code == 0 {
		t.Fatal("unknown format accepted")
	}
	if code, _ := offline("{}", "findings", "export", "-in", "-"); code == 0 {
		t.Fatal("empty object accepted")
	}
	other := set
	other.Source.Targets = []string{"other.example.net"}
	ob, _ := other.Marshal()
	otherF := filepath.Join(data, "other.json")
	if err := os.WriteFile(otherF, ob, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _ := offline("", "findings", "diff", "-before", beforeF, "-after", otherF); code == 0 {
		t.Fatal("different targets compared")
	}
}
