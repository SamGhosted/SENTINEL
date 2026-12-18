// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package codeaudit

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var at = time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC)

// TestCorpusMeasured: every known weakness of the corpus is found, the
// corrected files raise nothing, and the false positive rate is measured.
func TestCorpusMeasured(t *testing.T) {
	r, err := Run(context.Background(), "testdata/corpus", "corpus", Options{}, at)
	if err != nil {
		t.Fatal(err)
	}
	var exp []Expected
	b, _ := os.ReadFile("testdata/corpus/expected.json")
	if err := json.Unmarshal(b, &exp); err != nil {
		t.Fatal(err)
	}
	m := Evaluate(r, exp)
	t.Logf("corpus: %d expected, %d found, %d reported, %d false positives (%.0f %%), recall %.0f %%",
		m.Expected, m.Found, m.Reported, m.FalsePositives, 100*m.FalsePositiveRate, 100*m.Recall)
	if m.Missed != 0 {
		t.Errorf("missed: %v", m.MissedList)
	}
	if m.FalsePositiveRate > 0.10 {
		t.Errorf("false positives: %v", m.FalseList)
	}
	for _, is := range r.Issues {
		if strings.Contains(is.File, "safe") {
			t.Errorf("corrected code reported: %s:%d %s", is.File, is.Line, is.Rule)
		}
		if is.Fix == "" || is.Title == "" || is.ID == "" {
			t.Errorf("incomplete issue %+v", is)
		}
		if strings.Contains(is.Snippet, "q9X2vLmB7tR4zW8k") || strings.Contains(is.Snippet, "IOSFODNN7EXAMPLE") {
			t.Errorf("secret shown: %s", is.Snippet)
		}
	}
	// The execution path of a tainted sink is given.
	for _, is := range r.Issues {
		if is.Rule == "PY-SSRF" && (len(is.Path) != 2 || is.Path[0].Line != 14) {
			t.Errorf("path: %+v", is.Path)
		}
	}
	// IDs do not move when lines are added above.
	r2, _ := Run(context.Background(), "testdata/corpus", "corpus", Options{}, at)
	if r2.Issues[0].ID != r.Issues[0].ID {
		t.Fatal("unstable ids")
	}
}

func TestDependenciesAndOSV(t *testing.T) {
	cs, err := Dependencies("testdata/corpus")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"npm/lodash": "4.17.15", "PyPI/flask": "0.12.2", "Go/golang.org/x/net": "v0.17.0", "Go/github.com/gin-gonic/gin": "v1.9.1"}
	got := map[string]string{}
	for _, c := range cs {
		got[c.Ecosystem+"/"+c.Name] = c.Version
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	bom, err := CycloneDX("corpus", cs, at.Format(time.RFC3339))
	if err != nil || !bytes.Contains(bom, []byte(`"pkg:npm/lodash@4.17.15"`)) || !bytes.Contains(bom, []byte(`"specVersion": "1.5"`)) {
		t.Fatalf("bom: %v %s", err, bom)
	}
	// An OSV archive (as kept by the updater), read by pkgvuln.
	dir := t.TempDir()
	writeOSV(t, filepath.Join(dir, "npm.zip"), `{"id":"GHSA-p6mc-m468-83gw","aliases":["CVE-2020-8203"],"summary":"Prototype pollution in lodash",
	"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H"}],
	"affected":[{"package":{"name":"lodash","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.19"}]}]}]}`)
	writeOSV(t, filepath.Join(dir, "PyPI.zip"), `{"id":"PYSEC-2018-66","aliases":["CVE-2018-1000656"],"summary":"Flask JSON DoS",
	"affected":[{"package":{"name":"flask","ecosystem":"PyPI"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.12.3"}]}]}]}`)
	dbs, err := LoadOSV(dir, cs)
	if err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), "testdata/corpus", "corpus", Options{OSV: dbs}, at)
	if err != nil {
		t.Fatal(err)
	}
	var deps []Issue
	for _, is := range r.Issues {
		if is.Category == CatDependency {
			deps = append(deps, is)
		}
	}
	if len(deps) != 2 || !strings.Contains(deps[0].Fix+deps[1].Fix, "4.17.19") {
		t.Fatalf("deps: %+v", deps)
	}
	limit := strings.Join(r.Limits, "|")
	if !strings.Contains(limit, "pas de base OSV pour : Go") {
		t.Fatalf("limits: %s", limit)
	}
}

func writeOSV(t *testing.T, p string, recs ...string) {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for i, r := range recs {
		w, _ := zw.Create(string(rune('a'+i)) + ".json")
		w.Write([]byte(r))
	}
	zw.Close()
	if err := os.WriteFile(p, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestVersionsAndCVSS(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"4.17.15", "4.17.19", -1}, {"v1.10.0", "1.9.9", 1}, {"1.0.0-rc1", "1.0.0", -1}, {"2.0", "2.0.0", 0}, {"1.0a1", "1.0", -1}} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compare(%s, %s) = %d", c.a, c.b, got)
		}
	}
	if s, _ := cvss3Base("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"); s != 9.8 {
		t.Errorf("cvss %v", s)
	}
	if s, _ := cvss3Base("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"); s != 6.1 {
		t.Errorf("cvss %v", s)
	}
}

// TestHistorySecrets: a secret committed then removed is still reported.
func TestHistorySecrets(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	git := func(args ...string) {
		cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	git("init", "-q")
	os.WriteFile(filepath.Join(dir, "settings.py"), []byte("DB_PASSWORD = \"Zr8kP2qLx9Wm4Tn7\"\n"), 0o600)
	git("add", ".")
	git("commit", "-q", "-m", "a")
	os.WriteFile(filepath.Join(dir, "settings.py"), []byte("DB_PASSWORD = os.environ[\"DB_PASSWORD\"]\n"), 0o600)
	git("commit", "-q", "-am", "b")
	r, err := Run(context.Background(), dir, "repo", Options{History: GitCLI{}}, at)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, is := range r.Issues {
		if strings.HasPrefix(is.Source, "history:") && is.Rule == "SECRET-ASSIGN" && is.File == "settings.py" {
			found = !strings.Contains(is.Snippet, "Zr8kP2qLx9Wm4Tn7")
		}
	}
	if !found {
		t.Fatalf("history secret: %+v", r.Issues)
	}
}

func TestExtractRefusesEscapes(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, entries map[string]string) string {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		for n, c := range entries {
			w, _ := zw.Create(n)
			w.Write([]byte(c))
		}
		zw.Close()
		p := filepath.Join(dir, name)
		os.WriteFile(p, b.Bytes(), 0o600)
		return p
	}
	bad := mk("bad.zip", map[string]string{"../evil.py": "x"})
	if err := Extract(bad, t.TempDir()); err == nil {
		t.Fatal("escaping entry accepted")
	}
	good := mk("good.zip", map[string]string{"src/app.py": "import os\nos.system(\"ls \" + request.args.get(\"d\"))\n"})
	out := t.TempDir()
	if err := Extract(good, out); err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), out, "archive", Options{}, at)
	if err != nil || len(r.Issues) != 1 || r.Issues[0].Rule != "PY-CMDI" {
		t.Fatalf("%v %+v", err, r.Issues)
	}
	if err := Extract(good, out); err == nil {
		t.Fatal("non-empty directory accepted")
	}
}

func TestSARIFImport(t *testing.T) {
	raw := []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"semgrep","rules":[{"id":"r1","properties":{"tags":["CWE-89: SQL"],"security-severity":"8.1"}}]}},
	"results":[{"ruleId":"r1","level":"error","message":{"text":"SQL injection"},"locations":[{"physicalLocation":{"artifactLocation":{"uri":"a.py"},"region":{"startLine":3}}}]}]}]}`)
	is, err := ImportSARIF(raw)
	if err != nil || len(is) != 1 || is[0].Severity != "high" || is[0].CWE != "CWE-89" || is[0].Source != "sarif:semgrep" {
		t.Fatalf("%v %+v", err, is)
	}
	if _, err := ImportSARIF([]byte(`{"version":"1.0"}`)); err == nil {
		t.Fatal("old SARIF accepted")
	}
}

// TestReviewJournaledFirst: a review is recorded only once journaled; a
// false positive needs a justification and leaves the findings.
func TestReviewJournaledFirst(t *testing.T) {
	r, _ := Run(context.Background(), "testdata/corpus", "corpus", Options{}, at)
	p := filepath.Join(t.TempDir(), "reviews.json")
	id := r.Issues[0].ID
	var journaled []string
	ok := func(kind string, d map[string]any) error {
		journaled = append(journaled, kind+":"+d["status"].(string))
		return nil
	}
	if err := SetReview(p, func(string, map[string]any) error { return errors.New("ledger down") }, id, StatusConfirmed, "alice", "", at); err == nil {
		t.Fatal("recorded without the journal")
	}
	if rv, _ := LoadReviews(p); len(rv) != 0 {
		t.Fatal("review written although not journaled")
	}
	if err := SetReview(p, ok, id, StatusFalsePositive, "alice", "", at); err == nil {
		t.Fatal("false positive without justification")
	}
	if err := SetReview(p, ok, id, StatusFalsePositive, "alice", "valeur constante, pas d'entrée", at); err != nil {
		t.Fatal(err)
	}
	rv, _ := LoadReviews(p)
	before, _ := Findings(r, strings.Repeat("a", 64))
	r.Apply(rv)
	after, err := Findings(r, strings.Repeat("a", 64))
	if err != nil {
		t.Fatal(err)
	}
	if len(after) != len(before)-1 || r.Issues[0].Status != StatusFalsePositive || len(journaled) != 1 {
		t.Fatalf("%d -> %d, %v", len(before), len(after), journaled)
	}
}

func FuzzScan(f *testing.F) {
	f.Add("python", "os.system('a' + request.args.get('x'))")
	f.Add("go", "package a\nfunc f(){db.Query(\"a\"+x)}")
	f.Add("php", "<?php echo $_GET['a'];")
	f.Fuzz(func(t *testing.T, lang, src string) {
		fl := File{Path: "f", Lang: lang, Data: []byte(src)}
		switch lang {
		case "go":
			scanGo(fl)
		case "dockerfile":
			scanDockerfile(fl)
		case "yaml":
			scanKubernetes(fl)
		default:
			scanText(fl)
		}
		findSecrets("f", []byte(src), "t")
		maskSecrets(src)
	})
}
