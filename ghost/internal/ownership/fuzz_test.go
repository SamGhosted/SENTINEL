// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ownership

import (
	"strings"
	"testing"
)

const fuzzToken = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"

// FuzzBodyHasToken checks the response parser: it never panics, and it
// accepts a body only if one of its lines is exactly the token, optionally
// prefixed and surrounded by whitespace.
func FuzzBodyHasToken(f *testing.F) {
	for _, s := range []string{
		fuzzToken, fuzzToken + "\n", "\r\n" + TokenPrefix + fuzzToken + "\r\n",
		fuzzToken[:42], "x" + fuzzToken, "<p>" + fuzzToken + "</p>", "", "\x00\xff\n\n",
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, body []byte) {
		got := bodyHasToken(body, fuzzToken)
		want := false
		for _, line := range strings.Split(string(body), "\n") {
			v := strings.TrimPrefix(strings.TrimSpace(line), TokenPrefix)
			if v == fuzzToken {
				want = true
			}
		}
		if got != want {
			t.Fatalf("bodyHasToken(%q) = %v, want %v", body, got, want)
		}
		if got && !strings.Contains(string(body), fuzzToken) {
			t.Fatal("accepted a body without the full token")
		}
	})
}

// FuzzWellKnownURL checks identifier parsing: never panics, and any accepted
// identifier yields an https URL on the fixed path with an ASCII,
// lower-case, non-IP host.
func FuzzWellKnownURL(f *testing.F) {
	for _, s := range []string{
		"example.com", "https://Example.com:8443/x", "http://a.b", "\u212aexample.com",
		"https://[::1]/", "a@b.com", "localhost:443", "0x7f.1", "https://example.com:0",
		"https://example.com#@evil.test", "https://example.com\\@evil.test",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, in string) {
		u, err := wellKnownURL(in)
		if err != nil {
			return
		}
		if !strings.HasPrefix(u, "https://") || !strings.HasSuffix(u, WellKnownPath) {
			t.Fatalf("%q -> %q", in, u)
		}
		host := strings.TrimSuffix(strings.TrimPrefix(u, "https://"), WellKnownPath)
		if h, _, ok := strings.Cut(host, ":"); ok {
			host = h
		}
		if n, err := normalizeHostname(host); err != nil || n != host {
			t.Fatalf("%q -> host %q not canonical (%v)", in, host, err)
		}
		for i := 0; i < len(u); i++ {
			if u[i] >= 0x80 || u[i] == '@' || u[i] == '\\' {
				t.Fatalf("%q -> %q contains %q", in, u, u[i])
			}
		}
	})
}
