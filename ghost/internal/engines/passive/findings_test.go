// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package passive

import (
	"bytes"
	"context"
	"encoding/json"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func evidenceOf(t *testing.T, tech, input string) []byte {
	t.Helper()
	tc, _ := lookup(tech)
	req := model.ActionRequest{ID: "r1", Engine: Name, Technique: tech, Level: model.L1, Targets: []string{"example.org"},
		Params: map[string]string{ParamSubject: "example.org", tc.input: input}, CreatedAt: ref}
	res, err := New().Execute(context.Background(), tokenFor(req), req)
	if err != nil {
		t.Fatal(err)
	}
	return res.Evidence
}

func TestFindingsMatchTheReport(t *testing.T) {
	in := "Server: nginx/1.18.0\r\nStrict-Transport-Security: max-age=300\r\nSet-Cookie: a=SECRETONE; Path=/\r\nSet-Cookie: b=SECRETTWO; Path=/\r\n"
	ev := evidenceOf(t, TechHeaders, in)
	var rep Report
	if err := json.Unmarshal(ev, &rep); err != nil {
		t.Fatal(err)
	}
	b, err := Findings(ev)
	if err != nil {
		t.Fatal(err)
	}
	if !b.Complete || len(b.Findings) != len(rep.Findings) {
		t.Fatalf("%d findings for a report of %d", len(b.Findings), len(rep.Findings))
	}
	byRule := map[string]int{}
	for _, f := range b.Findings {
		byRule[f.Rule]++
		if f.Engine != Name || f.Technique != TechHeaders || f.Target != "example.org" || f.ObservedAt != rep.ReferenceTime {
			t.Errorf("%+v", f)
		}
	}
	for _, rf := range rep.Findings {
		found := false
		for _, f := range b.Findings {
			if f.Rule == rf.ID && f.Title == rf.Title && string(f.Severity) == rf.Severity &&
				string(f.Confidence) == string(rf.Confidence) && f.Evidence.SHA256 == finding.Digest(rf.Evidence) {
				found = true
			}
		}
		if !found {
			t.Errorf("report finding %s has no counterpart", rf.ID)
		}
	}
	// Two cookies without Secure are two findings, not one.
	if byRule["HDR-COOKIE-NO-SECURE"] != 2 {
		t.Errorf("cookies: %v", byRule)
	}
	for _, f := range b.Findings {
		out, _ := json.Marshal(f)
		if bytes.Contains(out, []byte("SECRET")) {
			t.Errorf("sensitive value in %s", out)
		}
	}
	// Reproducible, and the report is unchanged by the adapter.
	b2, _ := Findings(evidenceOf(t, TechHeaders, in))
	x, _ := json.Marshal(b.Findings)
	y, _ := json.Marshal(b2.Findings)
	if !bytes.Equal(x, y) {
		t.Fatal("findings are not reproducible")
	}
	if _, err := Findings([]byte(`{"engine":"other"}`)); err == nil {
		t.Fatal("foreign report accepted")
	}
	if _, err := Findings(nil); err == nil {
		t.Fatal("empty evidence accepted")
	}
}

// A fix is seen as "gone" by a re-test with new input.
func TestRetestFollowsAFix(t *testing.T) {
	src := finding.Source{Engine: Name, Technique: TechHeaders, Targets: []string{"example.org"}, Basis: finding.Digest("x")}
	get := func(in string) finding.Set {
		b, err := Findings(evidenceOf(t, TechHeaders, in))
		if err != nil {
			t.Fatal(err)
		}
		s, err := finding.NewSet(src, b)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := get("Server: nginx/1.18.0\r\nX-Powered-By: PHP/8.1\r\n")
	after := get("Server: nginx\r\nX-Powered-By: PHP/8.1\r\n")
	c, err := finding.Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Gone) != 1 || c.Gone[0].Rule != "HDR-SERVER-VERSION" || len(c.New) != 0 || len(c.Unchanged) == 0 {
		t.Fatalf("%+v", c)
	}
}
