// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package passive

// Opus review (D16) of the passive adapter.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

func evidenceRequest(param, input string) model.ActionRequest {
	return model.ActionRequest{ID: "r1", Engine: Name, Technique: TechHeaders, Level: model.L1, Targets: []string{"example.org"},
		Params: map[string]string{ParamSubject: "example.org", param: input}, CreatedAt: ref}
}

func headerSet(t *testing.T, in string) finding.Set {
	t.Helper()
	b, err := Findings(evidenceOf(t, TechHeaders, in))
	if err != nil {
		t.Fatal(err)
	}
	s, err := finding.NewSet(finding.Source{Engine: Name, Technique: TechHeaders, Targets: []string{"example.org"}, Basis: finding.Digest("x")}, b)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// FQ-R1: a weakness still present with another value is not a fix. With
// the excerpt as identity, HSTS still too short (300 then 600 s) or a CSP
// still unsafe but rewritten showed as "gone" plus "new": a re-test claimed
// a correction that did not happen.
func TestRetestKeepsAWeaknessWhoseValueChanged(t *testing.T) {
	before := headerSet(t, "Strict-Transport-Security: max-age=300\r\nContent-Security-Policy: script-src 'unsafe-inline'\r\nServer: nginx/1.18.0\r\n")
	after := headerSet(t, "Strict-Transport-Security: max-age=600\r\nContent-Security-Policy: default-src 'self'; script-src 'unsafe-inline' cdn.test\r\nServer: nginx/1.25.3\r\n")
	c, err := finding.Compare(before, after)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Gone) != 0 || len(c.New) != 0 {
		t.Fatalf("value change reported as a fix: gone %+v new %+v", c.Gone, c.New)
	}
}

// Cookies stay distinguished by name, and the value never reaches the set.
func TestCookiesKeepTheirOwnIdentity(t *testing.T) {
	s := headerSet(t, "Set-Cookie: a=SECRETONE\r\nSet-Cookie: b=SECRETTWO\r\n")
	n := 0
	for _, f := range s.Findings {
		if f.Rule == "HDR-COOKIE-NO-SECURE" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d cookie findings", n)
	}
	raw, _ := s.Marshal()
	if strings.Contains(string(raw), "SECRET") {
		t.Fatal("cookie value in the set")
	}
	// A rotated value is the same weakness.
	c, _ := finding.Compare(s, headerSet(t, "Set-Cookie: a=OTHER\r\nSet-Cookie: b=OTHER2\r\n"))
	if len(c.Gone)+len(c.New) != 0 {
		t.Fatalf("%+v", c)
	}
}

// FQ-R5: the proof is checkable: the reference points at the excerpt that
// the digest covers.
func TestEvidenceRefPointsAtTheDigestedExcerpt(t *testing.T) {
	ev := evidenceOf(t, TechHeaders, "Server: nginx/1.18.0\r\nSet-Cookie: a=SECRET\r\n")
	b, err := Findings(ev)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	_ = json.Unmarshal(ev, &doc)
	for _, f := range b.Findings {
		ptr := f.Evidence.Ref[strings.Index(f.Evidence.Ref, "#")+1:]
		v := lookupPointer(t, doc, ptr)
		s, ok := v.(string)
		if !ok || finding.Digest(s) != f.Evidence.SHA256 {
			t.Fatalf("%s: %s does not hold the digested excerpt", f.ID, ptr)
		}
	}
}

func lookupPointer(t *testing.T, doc any, ptr string) any {
	t.Helper()
	for _, tok := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		switch d := doc.(type) {
		case map[string]any:
			doc = d[tok]
		case []any:
			var i int
			for _, c := range tok {
				i = i*10 + int(c-'0')
			}
			doc = d[i]
		default:
			t.Fatalf("pointer %s does not resolve", ptr)
		}
	}
	return doc
}

// Whatever response the engine accepts, its report converts: the
// adapter never loses the findings of an executed request, and the
// conversion is reproducible.
func FuzzHeadersToFindings(f *testing.F) {
	f.Add("Strict-Transport-Security: max-age=300\r\nSet-Cookie: a=b\r\nServer: x/1\r\n")
	f.Add("Set-Cookie: \u202e=x\r\nContent-Security-Policy: <script>|[x](y)\r\n")
	f.Fuzz(func(t *testing.T, in string) {
		tc, _ := lookup(TechHeaders)
		req := evidenceRequest(tc.input, in)
		res, err := New().Execute(context.Background(), tokenFor(req), req)
		if err != nil {
			return
		}
		a, err := Findings(res.Evidence)
		if err != nil {
			t.Fatalf("report of an executed request refused: %v", err)
		}
		b, _ := Findings(res.Evidence)
		ja, _ := json.Marshal(a)
		jb, _ := json.Marshal(b)
		if string(ja) != string(jb) {
			t.Fatal("not reproducible")
		}
	})
}
