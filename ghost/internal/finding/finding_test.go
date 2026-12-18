// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package finding

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func evid(s string) Evidence {
	return Evidence{Ref: Ref(strings.Repeat("a", 64), "/findings/0"), SHA256: Digest(s)}
}

func draft(rule, target, key string, sev Severity, conf Confidence) Draft {
	return Draft{Engine: "e", Technique: "t", Target: target, Rule: rule, Title: "title " + rule,
		Severity: sev, Confidence: conf, Key: key, EvidenceOf: evid(key), ObservedAt: "2026-11-04T12:00:00Z"}
}

func mk(t *testing.T, d Draft) Finding {
	t.Helper()
	f, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

var src = Source{Engine: "e", Technique: "t", Targets: []string{"b.test", "a.test"}, Basis: strings.Repeat("b", 64)}

func set(t *testing.T, complete bool, fs ...Finding) Set {
	t.Helper()
	s, err := NewSet(src, Batch{Findings: fs, Complete: complete})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIDIsContentDerivedAndStable(t *testing.T) {
	a := mk(t, draft("R1", "a.test", "k", High, Confirmed))
	b := mk(t, draft("R1", "a.test", "k", Low, Probable)) // severity, confidence, time are not identity
	b.ObservedAt = "2030-01-01T00:00:00Z"
	if a.ID != b.ID {
		t.Fatal("identity depends on more than engine, technique, target, rule and key")
	}
	for name, d := range map[string]Draft{
		"rule": draft("R2", "a.test", "k", High, Confirmed), "target": draft("R1", "b.test", "k", High, Confirmed),
		"key": draft("R1", "a.test", "k2", High, Confirmed),
	} {
		if mk(t, d).ID == a.ID {
			t.Errorf("%s does not change the id", name)
		}
	}
	// Length-prefixing: moving a character across fields changes the id.
	if DeriveID("ab", "c", "t", "r", "k") == DeriveID("a", "bc", "t", "r", "k") {
		t.Fatal("ambiguous field boundaries")
	}
}

func TestSetIsReproducibleBytes(t *testing.T) {
	f1 := mk(t, draft("R1", "a.test", "1", Low, Confirmed))
	f2 := mk(t, draft("R2", "a.test", "2", High, Probable))
	f3 := mk(t, draft("R3", "b.test", "3", High, Theoretical))
	x, _ := set(t, true, f1, f2, f3).Marshal()
	y, _ := set(t, true, f3, f1, f2, f2).Marshal() // other order, a duplicate
	if !bytes.Equal(x, y) {
		t.Fatalf("not reproducible:\n%s\n%s", x, y)
	}
	s := set(t, true, f1, f2, f3)
	if s.Findings[0].Severity != High || s.Findings[2].Severity != Low || s.Source.Targets[0] != "a.test" {
		t.Fatalf("not sorted: %+v", s)
	}
	back, err := ParseSet(x)
	if err != nil {
		t.Fatal(err)
	}
	if z, _ := back.Marshal(); !bytes.Equal(x, z) {
		t.Fatal("round trip changed the bytes")
	}
}

func TestParseSetFailsClosed(t *testing.T) {
	good, _ := set(t, true, mk(t, draft("R1", "a.test", "1", Low, Confirmed))).Marshal()
	for name, mutate := range map[string]func(string) string{
		"unknown field":  func(s string) string { return strings.Replace(s, `"rule"`, `"extra": 1, "rule"`, 1) },
		"bad severity":   func(s string) string { return strings.Replace(s, `"low"`, `"critical"`, 1) },
		"bad confidence": func(s string) string { return strings.Replace(s, `"confirmed"`, `"sure"`, 1) },
		"bad format":     func(s string) string { return strings.Replace(s, SetFormat, "other/v1", 1) },
		"bad id":         func(s string) string { return strings.Replace(s, `"F-`, `"G-`, 1) },
		"bad time":       func(s string) string { return strings.Replace(s, `2026-11-04T12:00:00Z`, `yesterday`, 2) },
		"trailing":       func(s string) string { return s + "{}" },
		"not canonical": func(s string) string {
			return strings.Replace(s, `"generated_at": "2026-11-04T12:00:00Z"`, `"generated_at": ""`, 1)
		},
		"empty evidence": func(s string) string { return strings.Replace(s, `"ref": "sha256:`, `"ref": "`, 1) },
	} {
		in := mutate(string(good))
		if in == string(good) {
			t.Fatalf("%s: mutation did nothing", name)
		}
		if name == "empty evidence" {
			in = strings.Replace(string(good), Ref(strings.Repeat("a", 64), "/findings/0"), "", 1)
		}
		if _, err := ParseSet([]byte(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseSet(nil); err == nil {
		t.Error("empty input accepted")
	}
}

func TestNoSensitiveExcerptInFinding(t *testing.T) {
	const secret = "SECRET-COOKIE-VALUE"
	f := mk(t, Draft{Engine: "e", Technique: "t", Target: "a.test", Rule: "R", Title: "static title",
		Severity: Low, Confidence: Confirmed, Key: secret, EvidenceOf: Evidence{Ref: Ref(strings.Repeat("a", 64), "/findings/0"), SHA256: Digest(secret)},
		ObservedAt: "2026-11-04T12:00:00Z"})
	b, _ := set(t, true, f).Marshal()
	s, _ := set(t, true, f).SARIF("v")
	if bytes.Contains(b, []byte(secret)) || bytes.Contains(s, []byte(secret)) {
		t.Fatal("the excerpt reached the output")
	}
}

func TestCompareNewGoneUnchanged(t *testing.T) {
	spf := mk(t, draft("SPF", "a.test", "spf", High, Confirmed))
	dmarc := mk(t, draft("DMARC", "a.test", "dm", Low, Probable))
	hsts := mk(t, draft("HSTS", "a.test", "h", Medium, Confirmed))
	csp := mk(t, draft("CSP", "a.test", "c", Low, Confirmed))

	before := set(t, true, spf, dmarc, hsts)
	// spf fixed (gone), dmarc still there but now confirmed, csp appeared.
	dmarc2 := mk(t, draft("DMARC", "a.test", "dm", Low, Confirmed))
	after := set(t, true, dmarc2, hsts, csp)
	c, err := Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	ids := func(fs []Finding) []string {
		var o []string
		for _, f := range fs {
			o = append(o, f.Rule)
		}
		return o
	}
	if got := ids(c.New); len(got) != 1 || got[0] != "CSP" {
		t.Errorf("new %v", got)
	}
	if got := ids(c.Gone); len(got) != 1 || got[0] != "SPF" {
		t.Errorf("gone %v", got)
	}
	if got := ids(c.Unchanged); len(got) != 2 || got[0] != "HSTS" || got[1] != "DMARC" {
		t.Errorf("unchanged %v", got)
	}
	if len(c.Changed) != 1 || c.Changed[0] != dmarc.ID || len(c.Unverified) != 0 || !c.SameBasis {
		t.Errorf("changed %v unverified %v same basis %v", c.Changed, c.Unverified, c.SameBasis)
	}
	// Same inputs, same bytes.
	c2, _ := Compare(before, after)
	x, _ := c.Marshal()
	y, _ := c2.Marshal()
	if !bytes.Equal(x, y) {
		t.Fatal("comparison not reproducible")
	}
}

func TestCompareIncompleteRunProvesNothing(t *testing.T) {
	a := mk(t, draft("R1", "a.test", "1", High, Confirmed))
	c, err := Compare(set(t, true, a), set(t, false))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Gone) != 0 || len(c.Unverified) != 1 {
		t.Fatalf("an incomplete run reported a fix: %+v", c)
	}
}

func TestCompareRefusesOtherScope(t *testing.T) {
	a := set(t, true)
	other := a
	other.Source.Targets = []string{"c.test"}
	if _, err := Compare(a, other); err == nil {
		t.Fatal("different targets compared")
	}
	other = a
	other.Source.Technique = "u"
	if _, err := Compare(a, other); err == nil {
		t.Fatal("different technique compared")
	}
	other = a
	other.Source.Basis = strings.Repeat("c", 64)
	c, err := Compare(a, other)
	if err != nil || c.SameBasis {
		t.Fatalf("basis difference must be shown, not refused: %v %+v", err, c)
	}
}

func TestSARIFStructureAndStability(t *testing.T) {
	s := set(t, true,
		mk(t, draft("R1", "a.test", "1", High, Confirmed)),
		mk(t, draft("R1", "b.test", "2", Medium, Probable)),
		mk(t, draft("R2", "a.test", "3", Info, Theoretical)))
	b1, err := s.SARIF("1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	b2, _ := s.SARIF("1.2.3")
	if !bytes.Equal(b1, b2) {
		t.Fatal("SARIF not stable")
	}
	var log struct {
		Schema  string `json:"$schema"`
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string `json:"name"`
					Rules []struct {
						ID               string `json:"id"`
						ShortDescription struct {
							Text string `json:"text"`
						} `json:"shortDescription"`
						Properties map[string]string `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string `json:"level"`
				Message   struct {
					Text string `json:"text"`
				} `json:"message"`
				Locations []struct {
					LogicalLocations []struct{ Name, Kind string } `json:"logicalLocations"`
				} `json:"locations"`
				PartialFingerprints map[string]string `json:"partialFingerprints"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(b1, &log); err != nil {
		t.Fatal(err)
	}
	if log.Version != "2.1.0" || !strings.Contains(log.Schema, "sarif-schema-2.1.0") || len(log.Runs) != 1 {
		t.Fatalf("header: %+v", log)
	}
	run := log.Runs[0]
	if run.Tool.Driver.Name != "GHOST" || len(run.Tool.Driver.Rules) != 2 || len(run.Results) != 3 {
		t.Fatalf("rules %d results %d", len(run.Tool.Driver.Rules), len(run.Results))
	}
	rules := run.Tool.Driver.Rules
	if rules[0].ID != "e/R1" || rules[1].ID != "e/R2" || rules[0].Properties["security-severity"] != "8.0" {
		t.Fatalf("rules %+v", rules)
	}
	levels := map[string]string{"error": "", "warning": "", "note": ""}
	for i, r := range run.Results {
		if _, ok := levels[r.Level]; !ok {
			t.Errorf("result %d: level %q", i, r.Level)
		}
		if rules[r.RuleIndex].ID != r.RuleID || r.Message.Text == "" ||
			len(r.Locations) != 1 || r.Locations[0].LogicalLocations[0].Name == "" ||
			r.PartialFingerprints[FingerprintKey] != s.Findings[i].ID {
			t.Errorf("result %d malformed: %+v", i, r)
		}
	}
	if run.Results[0].Level != "error" || run.Results[1].Level != "warning" || run.Results[2].Level != "note" {
		t.Errorf("levels %v %v %v", run.Results[0].Level, run.Results[1].Level, run.Results[2].Level)
	}
	// An empty set is still a valid log with empty arrays, not null.
	e, _ := set(t, true).SARIF("v")
	if !bytes.Contains(e, []byte(`"results": []`)) || !bytes.Contains(e, []byte(`"rules": []`)) {
		t.Fatalf("empty set: %s", e)
	}
}
