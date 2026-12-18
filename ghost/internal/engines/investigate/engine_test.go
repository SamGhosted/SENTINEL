// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate

import (
	"strings"
	"testing"
)

func TestParseSignatures(t *testing.T) {
	sigs, err := parseSignatures("  b=bar ; a=foo ")
	if err != nil {
		t.Fatal(err)
	}
	// Sorted by label, trimmed.
	if len(sigs) != 2 || sigs[0].Label != "a" || sigs[0].Marker != "foo" || sigs[1].Label != "b" {
		t.Fatalf("parsed: %+v", sigs)
	}
	// Canonical round-trip.
	if got := joinSignatures(sigs); got != "a=foo;b=bar" {
		t.Fatalf("join = %q", got)
	}
	// A marker may contain spaces, punctuation and "=".
	if _, err := parseSignatures("key=BEGIN RSA PRIVATE KEY=="); err != nil {
		t.Fatalf("marker with spaces/equals rejected: %v", err)
	}
	// Same label, same marker declared twice: de-duplicated, not an error.
	if s, err := parseSignatures("a=foo;a=foo"); err != nil || len(s) != 1 {
		t.Fatalf("idempotent dup: %+v %v", s, err)
	}
}

func TestParseSignaturesRejects(t *testing.T) {
	for _, bad := range []string{
		"",             // empty
		"nomarker",     // no "="
		"=foo",         // empty label
		"bad label=x",  // space in label
		"a=",           // empty marker
		"a=foo;a=bar",  // same label, different marker: ambiguous
		"a=foo\nb=bar", // control byte in a marker
		"a=" + strings.Repeat("x", maxMarkerBytes+1), // marker too long
	} {
		if _, err := parseSignatures(bad); err == nil {
			t.Fatalf("accepted bad signatures %q", bad)
		}
	}
	// Too many distinct signatures.
	var b strings.Builder
	for i := 0; i < hardMaxSignatures+1; i++ {
		if i > 0 {
			b.WriteByte(';')
		}
		b.WriteString("l")
		b.WriteString(string(rune('a' + i%26)))
		b.WriteString(string(rune('A' + i)))
		b.WriteString("=m")
	}
	if _, err := parseSignatures(b.String()); err == nil {
		t.Fatal("accepted more than hardMaxSignatures")
	}
}

func TestParsePathsRejectsInjection(t *testing.T) {
	for _, bad := range []string{
		"relative",         // no leading /
		"/a b",             // space
		"/a\r\nHost: evil", // CRLF injection
		"/a/../secret",     // ".." segment
		"/%2e%2e",          // percent-encoding not in the unreserved set
		"",                 // empty
	} {
		if _, err := parsePaths(bad); err == nil {
			t.Fatalf("accepted bad path %q", bad)
		}
	}
	got, err := parsePaths("/b,/a,/a")
	if err != nil || len(got) != 2 || got[0] != "/a" || got[1] != "/b" {
		t.Fatalf("parsePaths dedup/sort: %+v %v", got, err)
	}
}

func TestMatch(t *testing.T) {
	p := &prober{signatures: []Signature{
		{Label: "aws", Marker: "AWS_SECRET"},
		{Label: "pem", Marker: "BEGIN PRIVATE KEY"},
		{Label: "absent", Marker: "nowhere"},
	}}
	// Case-insensitive substring; sorted labels; absent marker not reported.
	got := p.match([]byte("... aws_secret=xyz ... -----begin private key-----"))
	if strings.Join(got, ",") != "aws,pem" {
		t.Fatalf("match = %v", got)
	}
	if p.match(nil) != nil || p.match([]byte("nothing here")) != nil {
		t.Fatal("empty or no-match should return nil")
	}
}

func TestFindingsRejectsJunk(t *testing.T) {
	if _, err := Findings(nil); err == nil {
		t.Fatal("accepted empty evidence")
	}
	if _, err := Findings([]byte(`{"format":"ghost.active.v1"}`)); err == nil {
		t.Fatal("accepted a foreign report format")
	}
	if _, err := Findings([]byte(`{"format":"ghost.investigate.v1","unknown":1}`)); err == nil {
		t.Fatal("accepted a report with unknown fields")
	}
}
