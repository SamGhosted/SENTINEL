// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package intel

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

var now = time.Date(2026, 11, 5, 12, 0, 0, 0, time.UTC)

func parse(t *testing.T, format, content string) *List {
	t.Helper()
	l, err := Parse("l", format, strings.NewReader(content), now)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestLines(t *testing.T) {
	sum := strings.Repeat("ab", 32)
	l := parse(t, FormatLines, `# a comment
203.0.113.9
203.0.113.9
198.51.100.0/24, scanner farm
::ffff:192.0.2.7
2001:db8:bad::/48
10.0.0.0/4
*.Bad.Example.
evil.example.org	# trailing
`+strings.ToUpper(sum)+`
localhost
not a thing
fe80::1%eth0
`+strings.Repeat("x", 5000)+`
192.0.2.300
`)
	st := l.Stats()
	if st.Addresses != 2 || st.Ranges != 2 || st.Domains != 2 || st.Hashes != 1 || st.Rejected != 6 {
		t.Fatalf("%+v", st)
	}
	if len(st.Digest) != 64 {
		t.Fatal("digest")
	}
	cases := []struct {
		f    detect.Field
		v    string
		want bool
	}{
		{detect.FieldDstIP, "203.0.113.9", true},
		{detect.FieldSrcIP, "203.0.113.10", false},
		{detect.FieldSrcIP, "198.51.100.77", true},
		{detect.FieldSrcIP, "::ffff:198.51.100.77", true},
		{detect.FieldDstIP, "192.0.2.7", true},
		{detect.FieldDstIP, "2001:db8:bad:1::5", true},
		{detect.FieldDstIP, "2001:db8:bae::5", false},
		{detect.FieldDstIP, "10.1.2.3", false}, // the /4 was refused
		{detect.FieldDomain, "bad.example", true},
		{detect.FieldDomain, "a.b.BAD.example.", true},
		{detect.FieldDomain, "notbad.example", false},
		{detect.FieldDomain, "example", false},
		{detect.FieldDomain, "x.evil.example.org", true},
		{detect.FieldSHA256, sum, true},
		{detect.FieldSHA256, strings.Repeat("cd", 32), false},
		{detect.FieldUser, "203.0.113.9", false},
		{detect.FieldDstIP, "not an address", false},
	}
	for _, c := range cases {
		if got := l.Contains(c.f, c.v); got != c.want {
			t.Errorf("%s %s: %v", c.f, c.v, got)
		}
	}
	set := Set{"l": l}
	if !set.Contains("l", detect.FieldDstIP, "203.0.113.9") || set.Contains("other", detect.FieldDstIP, "203.0.113.9") {
		t.Fatal("set lookup")
	}
}

func TestSTIX(t *testing.T) {
	l := parse(t, FormatSTIX, `{"type":"bundle","id":"bundle--1","objects":[
 {"type":"identity","name":"x"},
 {"type":"indicator","pattern_type":"stix","pattern":"[ipv4-addr:value = '203.0.113.9']"},
 {"type":"indicator","pattern":"[ipv4-addr:value = '198.51.100.0/24'] OR [domain-name:value = 'bad.example']"},
 {"type":"indicator","pattern":"[file:hashes.'SHA-256' = '`+strings.Repeat("ab", 32)+`']"},
 {"type":"indicator","pattern":"[ipv4-addr:value = '192.0.2.1'] AND [domain-name:value = 'x.example']"},
 {"type":"indicator","pattern":"[url:value = 'http://x.example/']"},
 {"type":"indicator","pattern_type":"sigma","pattern":"title: x"},
 {"type":"indicator","pattern":"[domain-name:value = 'old.example']","valid_until":"2025-01-01T00:00:00Z"},
 {"type":"indicator","pattern":"[domain-name:value = 'revoked.example']","revoked":true},
 {"type":"indicator","pattern":"[domain-name:value = 'later.example']","valid_until":"2027-01-01T00:00:00Z"},
 {"type":"indicator","pattern":"[domain-name:value = 'it\\'s.example']"},
 {"type":"indicator","pattern":"[ipv4-addr:value = '203.0.113.9'"}
]}`)
	st := l.Stats()
	if st.Addresses != 1 || st.Ranges != 1 || st.Domains != 2 || st.Hashes != 1 || st.Unsupported != 4 || st.Expired != 2 || st.Rejected != 1 {
		t.Fatalf("%+v", st)
	}
	if !l.Contains(detect.FieldDomain, "a.later.example") || l.Contains(detect.FieldDomain, "old.example") {
		t.Fatal("validity not applied")
	}
	for name, bad := range map[string]string{
		"not json":       `nope`,
		"array":          `[]`,
		"no objects":     `{"type":"bundle"}`,
		"objects twice":  `{"objects":[],"objects":[]}`,
		"broken object":  `{"objects":[{"type":}]}`,
		"objects object": `{"objects":{}}`,
	} {
		if _, err := Parse("l", FormatSTIX, strings.NewReader(bad), now); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestBounds(t *testing.T) {
	if _, err := Parse("l", "csv", strings.NewReader(""), now); err == nil {
		t.Fatal("unknown format")
	}
	big := strings.NewReader(strings.Repeat("#\n", MaxFileBytes/2+1))
	if _, err := Parse("l", FormatLines, big, now); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("size: %v", err)
	}
	var b strings.Builder
	for i := 0; i <= MaxIndicators; i++ {
		b.WriteString("h")
		b.WriteString(itoa(i))
		b.WriteString(".example\n")
	}
	if _, err := Parse("l", FormatLines, strings.NewReader(b.String()), now); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("count: %v", err)
	}
	// The digest covers the whole file, whatever the format.
	a, _ := Parse("l", FormatSTIX, strings.NewReader(`{"objects":[]}`), now)
	c, _ := Parse("l", FormatSTIX, strings.NewReader(`{"objects":[]}  `+"\n"), now)
	if a.Stats().Digest == c.Stats().Digest {
		t.Fatal("digest ignores the end of the file")
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var d []byte
	for ; i > 0; i /= 10 {
		d = append([]byte{byte('0' + i%10)}, d...)
	}
	return string(d)
}
