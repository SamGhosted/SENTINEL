// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Whatever request reaches the engine, it is applied only if it is a
// response of a known type, at its level, on one target, with a valid
// subject and a bounded duration.
func FuzzOrderOf(f *testing.F) {
	f.Add("address-block", "fw.acme.example", "address", "203.0.113.5", "3600", 5)
	f.Add("host-isolate", "h.acme.example", "host", "h.acme.example", "60", 5)
	f.Add("account-disable", "idp.acme.example", "account", "Admin\u202e", "86400", 5)
	f.Add("session-revoke", "192.0.2.0/24", "account", "x", "59", 4)
	f.Fuzz(func(t *testing.T, technique, target, param, value, duration string, level int) {
		req := model.ActionRequest{ID: "r", Engine: EngineName, Technique: technique, Targets: []string{target},
			Level: model.Level(level), Params: map[string]string{param: value, ParamDuration: duration}}
		o, err := orderOf(model.ExecutionToken{RequestID: "r", RequestDigest: req.Digest()}, req)
		if err != nil {
			return
		}
		p, ok := proposal(o.Action)
		if !ok || req.Level != model.L5 || o.Duration < time.Minute || o.Duration > p.MaxDuration {
			t.Fatalf("%+v", o)
		}
		if s, ok := checkSubject(p, o.Subject); !ok || s != o.Subject {
			t.Fatalf("subject %q", o.Subject)
		}
		if p.OnHost && o.Subject != o.Target {
			t.Fatal("host action elsewhere")
		}
		if n, _ := strconv.Atoi(duration); time.Duration(n)*time.Second != o.Duration {
			t.Fatal("duration")
		}
	})
}

// Whatever the administrator writes, validated settings stay within what
// GHOST offers.
func FuzzSettingsValidate(f *testing.F) {
	f.Add([]byte(`{"responder":"r","enforcement":{"address-block":"fw.acme.example"},"playbook":[{"rule":"auth.failures.source","action":"address-block","mode":"auto"}]}`))
	f.Add([]byte(`{"responder":"r","playbook":[{"rule":"audit.trail-cleared","action":"host-isolate","mode":"propose","duration_minutes":1440}]}`))
	f.Add([]byte(`{"responder":"r","protected":{"addresses":["::ffff:10.0.0.0/104","2001:db8::1"],"accounts":["Admin"],"hosts":["JUMP.acme.example"]}}`))
	f.Add([]byte(`{"responder":"r","executor":"api","enforcement":{"address-block":"fw.acme.example"},"endpoints":{"address-block":{"url":"https://fw.acme.example:8443/g"},"host-isolate":{"url":"https://target/a"}},"playbook":[{"rule":"auth.failures.source","action":"address-block","mode":"auto"},{"rule":"auth.failures.source","action":"host-isolate","mode":"propose","after":"address-block","min_severity":"high"}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var s Settings
		if json.Unmarshal(raw, &s) != nil {
			return
		}
		v, err := s.Validate(rules)
		if err != nil {
			return
		}
		for _, p := range v.Playbook {
			prop, ok := proposal(p.Action)
			if !ok || !prop.allows(p.Mode) || !rules[p.Rule] || p.DurationMinutes < 1 ||
				time.Duration(p.DurationMinutes)*time.Minute > prop.MaxDuration {
				t.Fatalf("%+v", p)
			}
			if !prop.OnHost && p.Mode != ModeOff && v.Enforcement[p.Action] == "" {
				t.Fatal("no enforcement point")
			}
		}
		// Chains follow an active entry of the same rule, without loops;
		// endpoints only reach the enforcement point or the target.
		if err := checkChains(v.Playbook); err != nil {
			t.Fatal(err)
		}
		for a, ep := range v.endpoints {
			if ep.host != TargetHost && ep.host != v.Enforcement[a] {
				t.Fatalf("endpoint of %s on %q", a, ep.host)
			}
		}
		if len(v.Protected.prefixes) != len(s.Protected.Addresses) || len(v.Protected.Accounts) != len(s.Protected.Accounts) ||
			len(v.Protected.Hosts) != len(s.Protected.Hosts) {
			t.Fatal("protected entries lost")
		}
		for _, pfx := range v.Protected.prefixes {
			if !pfx.IsValid() || pfx.Addr().Is4In6() || pfx != pfx.Masked() {
				t.Fatalf("prefix %v", pfx)
			}
		}
	})
}

// Whatever release request reaches the engine, it is applied only when
// well formed: a known action, one target, a valid subject and reference.
func FuzzReleaseOrderOf(f *testing.F) {
	f.Add("address-block", "fw.acme.example", "address", "203.0.113.5", "sim-1", "resp-0123456789abcdef01234567")
	f.Add("host-isolate", "h.acme.example", "host", "h.acme.example", "../x", "resp-x")
	f.Fuzz(func(t *testing.T, action, target, param, value, ref, releases string) {
		req := model.ActionRequest{ID: "r", Engine: EngineName, Technique: ReleaseTechnique, Targets: []string{target}, Level: model.L5,
			Params: map[string]string{param: value, ParamReleasedAction: action, ParamRef: ref, ParamReleases: releases}}
		o, err := releaseOrderOf(model.ExecutionToken{RequestID: "r", RequestDigest: req.Digest()}, req)
		if err != nil {
			return
		}
		p, ok := proposal(o.Action)
		if !ok || !refRE.MatchString(o.Release) || !responseIDRE.MatchString(releases) {
			t.Fatalf("%+v", o)
		}
		if s, ok := checkSubject(p, o.Subject); !ok || s != o.Subject || (p.OnHost && o.Subject != o.Target) {
			t.Fatalf("subject %q", o.Subject)
		}
	})
}
