// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package intel

import (
	"bytes"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// Whatever a list file holds, Parse refuses it or returns a list whose
// counts match what it answers, without panicking.
func FuzzParse(f *testing.F) {
	f.Add([]byte("203.0.113.9\n198.51.100.0/24\nbad.example\n"), false)
	f.Add([]byte(`{"objects":[{"type":"indicator","pattern":"[ipv4-addr:value = '203.0.113.9'] OR [domain-name:value = 'a.example']"}]}`), true)
	f.Fuzz(func(t *testing.T, raw []byte, stix bool) {
		format := FormatLines
		if stix {
			format = FormatSTIX
		}
		l, err := Parse("l", format, bytes.NewReader(raw), now)
		if err != nil {
			return
		}
		st := l.Stats()
		if st.Addresses != len(l.addrs) || st.Ranges != len(l.prefixes) || st.Domains != len(l.domains) || st.Hashes != len(l.hashes) {
			t.Fatalf("counts %+v", st)
		}
		for a := range l.addrs {
			if !l.Contains(detect.FieldSrcIP, a.String()) {
				t.Fatalf("listed address %v not found", a)
			}
		}
		for p := range l.prefixes {
			if !l.Contains(detect.FieldDstIP, p.Addr().String()) {
				t.Fatalf("listed range %v not found", p)
			}
		}
		for d := range l.domains {
			if !l.Contains(detect.FieldDomain, "x."+d) {
				t.Fatalf("subdomain of %q not found", d)
			}
		}
		for _, field := range []detect.Field{detect.FieldDomain, detect.FieldSHA256, detect.FieldSrcIP} {
			l.Contains(field, string(raw))
		}
	})
}
