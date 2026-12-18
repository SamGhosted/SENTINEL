// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package finding

// Opus review (D16) of the common finding representation: each test
// reproduces a weakness found in review (FQ-R*), then guards its fix.

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// FQ-R2: a set read from a file must not carry text that a ticketing tool
// would interpret (markup, control or invisible characters) nor unbounded
// strings.
func TestValidateRejectsInjectableText(t *testing.T) {
	base := draft("R1", "a.test", "k", High, Confirmed)
	cases := map[string]func(d *Draft){
		"bidi override in title":  func(d *Draft) { d.Title = "ok \u202egnp.exe" },
		"zero-width in target":    func(d *Draft) { d.Target = "a\u200b.test" },
		"NUL in title":            func(d *Draft) { d.Title = "a\x00b" },
		"newline in title":        func(d *Draft) { d.Title = "a\nb" },
		"line separator":          func(d *Draft) { d.Title = "a b" },
		"invalid UTF-8":           func(d *Draft) { d.Title = "a\xffb" },
		"markup in title":         func(d *Draft) { d.Title = "<img src=x onerror=alert(1)>" },
		"link markup in title":    func(d *Draft) { d.Title = "see [here](javascript:alert(1))" },
		"table markup in title":   func(d *Draft) { d.Title = "a | b" },
		"formula in title":        func(d *Draft) { d.Title = "=HYPERLINK(\"x\")" },
		"formula in target":       func(d *Draft) { d.Target = "=cmd" },
		"space in target":         func(d *Draft) { d.Target = "a.test b" },
		"non-ASCII target":        func(d *Draft) { d.Target = "exämple.test" },
		"huge title":              func(d *Draft) { d.Title = strings.Repeat("a", 10_000) },
		"huge target":             func(d *Draft) { d.Target = strings.Repeat("a", 10_000) },
		"engine charset":          func(d *Draft) { d.Engine = "E vil" },
		"rule charset":            func(d *Draft) { d.Rule = "r<1>" },
		"ref not a pointer":       func(d *Draft) { d.EvidenceOf.Ref = "javascript:alert(1)" },
		"ref with markup":         func(d *Draft) { d.EvidenceOf.Ref = Ref(strings.Repeat("a", 64), "/x<script>") },
		"observed_at not UTC":     func(d *Draft) { d.ObservedAt = "2026-11-04T13:00:00+01:00" },
		"observed_at fractional":  func(d *Draft) { d.ObservedAt = "2026-11-04T12:00:00.5Z" },
		"observed_at lowercase z": func(d *Draft) { d.ObservedAt = "2026-11-04t12:00:00z" },
	}
	for name, mut := range cases {
		d := base
		mut(&d)
		if _, err := New(d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Titles the engines really use stay valid.
	for _, title := range []string{
		"SPF authorises every sender (+all)", "SPF ends with a neutral qualifier (?all)",
		"Several DMARC records: none applies (RFC 7489 §6.6.3)", "CSP allows 'unsafe-inline' or 'unsafe-eval' scripts",
		"X-Content-Type-Options: nosniff not set", "Service reachable on port 443/tcp",
	} {
		d := base
		d.Title = title
		if _, err := New(d); err != nil {
			t.Errorf("%q refused: %v", title, err)
		}
	}
	for _, target := range []string{"example.org", "a.test@192.0.2.1:443", "published/a.test", "[2001:db8::1]:443/tcp", "192.0.2.0/24", "*.example.org"} {
		d := base
		d.Target = target
		if _, err := New(d); err != nil {
			t.Errorf("%q refused: %v", target, err)
		}
	}
}

// FQ-R2: the same checks apply to the source of a set.
func TestNewSetRejectsInjectableSource(t *testing.T) {
	for _, s := range []Source{
		{Engine: "e", Technique: "t", Targets: []string{"a.test\u202e"}, Basis: src.Basis},
		{Engine: "e", Technique: "t", Targets: []string{"a\x00b"}, Basis: src.Basis},
		{Engine: "e<", Technique: "t", Targets: []string{"a.test"}, Basis: src.Basis},
		{Engine: "e", Technique: "t", Targets: []string{"a.test", "a.test"}, Basis: src.Basis},
	} {
		if _, err := NewSet(s, Batch{Complete: true}); err == nil {
			t.Errorf("source %+v accepted", s)
		}
	}
}

// FQ-R3: the latest observation must not depend on how a time is spelled;
// only the canonical UTC form is accepted, so string order is time order.
func TestGeneratedAtIsTimeOrdered(t *testing.T) {
	a := mk(t, draft("R1", "a.test", "k1", High, Confirmed))
	b := mk(t, draft("R2", "a.test", "k2", High, Confirmed))
	b.ObservedAt = "2026-11-04T12:30:00Z"
	s := set(t, true, a, b)
	if s.GeneratedAt != "2026-11-04T12:30:00Z" {
		t.Fatal(s.GeneratedAt)
	}
}

// FQ-R4: a finding that does not belong to the set's engine or technique
// is refused: a comparison by scope would otherwise mix two demands.
func TestNewSetRejectsForeignFinding(t *testing.T) {
	d := draft("R1", "a.test", "k", High, Confirmed)
	d.Engine = "other"
	if _, err := NewSet(src, Batch{Findings: []Finding{mk(t, d)}, Complete: true}); err == nil {
		t.Fatal("finding of another engine accepted")
	}
	d = draft("R1", "a.test", "k", High, Confirmed)
	d.Technique = "other"
	if _, err := NewSet(src, Batch{Findings: []Finding{mk(t, d)}, Complete: true}); err == nil {
		t.Fatal("finding of another technique accepted")
	}
}

// FQ-R4: Compare works on Set values built by hand too: duplicates and
// invalid findings are refused rather than counted twice.
func TestCompareChecksItsInputs(t *testing.T) {
	f := mk(t, draft("R1", "a.test", "k", High, Confirmed))
	good := set(t, true, f)
	dup := good
	dup.Findings = []Finding{f, f}
	if _, err := Compare(good, dup); err == nil {
		t.Fatal("duplicate in after accepted")
	}
	if _, err := Compare(dup, good); err == nil {
		t.Fatal("duplicate in before accepted")
	}
	bad := good
	bad.Findings = []Finding{{ID: f.ID}}
	if _, err := Compare(good, bad); err == nil {
		t.Fatal("invalid finding accepted")
	}
}

// Re-test edge cases: empty sets, identical content on another target,
// a set compared with itself, completeness reported both ways.
func TestCompareEdgeCases(t *testing.T) {
	empty := set(t, true)
	c, err := Compare(empty, empty)
	if err != nil || len(c.New)+len(c.Gone)+len(c.Unchanged)+len(c.Unverified) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	fa := mk(t, draft("R1", "a.test", "k", High, Confirmed))
	fb := mk(t, draft("R1", "b.test", "k", High, Confirmed)) // same content, other target
	c, err = Compare(set(t, true, fa), set(t, true, fb))
	if err != nil || len(c.Gone) != 1 || c.Gone[0].Target != "a.test" || len(c.New) != 1 || c.New[0].Target != "b.test" || len(c.Unchanged) != 0 {
		t.Fatalf("other target: %+v %v", c, err)
	}
	s := set(t, true, fa, fb)
	c, err = Compare(s, s)
	if err != nil || len(c.Unchanged) != 2 || len(c.New)+len(c.Gone) != 0 || len(c.Changed) != 0 {
		t.Fatalf("self: %+v %v", c, err)
	}
	c, _ = Compare(set(t, false, fa), set(t, true))
	if !c.AfterComplete || c.BeforeComplete || len(c.Gone) != 1 {
		t.Fatalf("completeness: %+v", c)
	}
}

// SARIF stays stable whatever the input order, and the text it carries is
// JSON-escaped (no raw markup in the bytes).
func TestSARIFOrderIndependentAndEscaped(t *testing.T) {
	fs := []Finding{
		mk(t, draft("R2", "b.test", "k", Low, Probable)),
		mk(t, draft("R1", "a.test", "k", High, Confirmed)),
		mk(t, draft("R1", "c.test", "k", Medium, Confirmed)),
	}
	d := draft("R3", "a.test", "k", Info, Theoretical)
	d.Title = "Server header & 'version' (§13)"
	fs = append(fs, mk(t, d))
	a, _ := set(t, true, fs...).SARIF("v")
	rev := append([]Finding(nil), fs...)
	for i, j := 0, len(rev)-1; i < j; i, j = i+1, j-1 {
		rev[i], rev[j] = rev[j], rev[i]
	}
	b, _ := set(t, true, rev...).SARIF("v")
	if !bytes.Equal(a, b) {
		t.Fatal("SARIF depends on input order")
	}
	if bytes.Contains(a, []byte("&")) || !json.Valid(a) {
		t.Fatal("ampersand not escaped or invalid JSON")
	}
}

// FQ-R2: the tool version written into SARIF is checked like the rest.
func TestSARIFRejectsBadToolVersion(t *testing.T) {
	s := set(t, true)
	if _, err := s.SARIF("1.0\u202e"); err == nil {
		t.Fatal("bidi in tool version accepted")
	}
}

func FuzzParseSet(f *testing.F) {
	s, _ := NewSet(src, Batch{Complete: true, Findings: []Finding{
		{ID: DeriveID("e", "t", "a.test", "R1", "k"), Engine: "e", Technique: "t", Target: "a.test", Rule: "R1",
			Title: "title", Severity: High, Confidence: Confirmed, ObservedAt: "2026-11-04T12:00:00Z",
			Evidence: Evidence{Ref: Ref(strings.Repeat("a", 64), "/findings/0"), SHA256: Digest("k")}},
	}})
	seed, _ := s.Marshal()
	f.Add(seed)
	f.Add([]byte(`{"format":"ghost.findings/v1"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		set, err := ParseSet(raw)
		if err != nil {
			return
		}
		// Accepted means canonical: the encoding is a fixed point, and the
		// exports are valid JSON.
		once, err := set.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		back, err := ParseSet(once)
		if err != nil {
			t.Fatalf("re-encoded set refused: %v", err)
		}
		twice, _ := back.Marshal()
		if !bytes.Equal(once, twice) {
			t.Fatal("encoding is not a fixed point")
		}
		x, err := set.SARIF("fuzz")
		if err != nil || !json.Valid(x) {
			t.Fatalf("SARIF of an accepted set: %v", err)
		}
		if _, err := Compare(set, set); err != nil {
			t.Fatalf("an accepted set cannot be compared with itself: %v", err)
		}
	})
}
