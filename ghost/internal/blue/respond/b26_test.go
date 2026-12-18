// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

func TestB26DomainBlock(t *testing.T) {
	for in, want := range map[string]string{"Evil.Example.COM.": "evil.example.com", "a-b.io": "a-b.io"} {
		if got, ok := checkDomain(in); !ok || got != want {
			t.Fatalf("%q -> %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"com", "*.example.com", "-a.com", "a..com", "exa mple.com", "ex_ample.com", ""} {
		if _, ok := checkDomain(bad); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
	st := Settings{Protected: Protected{Domains: []string{"mail.corp.example"}}}
	var err error
	if st.Protected, err = st.Protected.validate(); err != nil {
		t.Fatal(err)
	}
	p, _ := proposal(ActionDomainBlock)
	for subject, want := range map[string]bool{"mail.corp.example": true, "x.mail.corp.example": true, "corp.example": true, "evil.test": false, "ail.corp.example": false} {
		if got := st.protects(p, subject); got != want {
			t.Fatalf("%s protected=%v", subject, got)
		}
	}

	// From a domain alert to a response, through the playbook.
	x := newRig(t, Play{Rule: "dns.bad.domain", Action: ActionDomainBlock, Mode: ModePropose, DurationMinutes: 30})
	a := detect.Alert{ID: "al-dom", Rule: "dns.bad.domain", Severity: detect.SevHigh, Org: "acme", MandateID: "m-1",
		Entity: monitor.Key{Org: "acme", Kind: monitor.EntityDomain, Value: "Bad.Example.net"}}
	out := x.handle(a)
	if len(out) != 1 || out[0].Request.Params["domain"] != "bad.example.net" {
		t.Fatalf("%+v", out)
	}
}
