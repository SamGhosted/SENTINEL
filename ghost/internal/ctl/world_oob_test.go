// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import "testing"

func TestWorldOOBCheck(t *testing.T) {
	cases := []struct {
		name string
		oob  *WorldOOB
		ok   bool
	}{
		{"absent", nil, true},
		{"valid minimal", &WorldOOB{Domain: "oob.inst.example"}, true},
		{"valid full", &WorldOOB{Domain: "oob.inst.example", DNSAddr: ":53", HTTPAddr: ":80", TTLMinutes: 60}, true},
		{"no domain", &WorldOOB{DNSAddr: ":53"}, false},
		{"blank domain", &WorldOOB{Domain: "   "}, false},
		{"ttl too high", &WorldOOB{Domain: "oob.inst.example", TTLMinutes: 1441}, false},
		{"ttl negative", &WorldOOB{Domain: "oob.inst.example", TTLMinutes: -1}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := World{OOB: c.oob}
			err := w.check()
			if c.ok && err != nil {
				t.Fatalf("want valid, got %v", err)
			}
			if !c.ok && err == nil {
				t.Fatal("want an error, got nil")
			}
		})
	}
}
