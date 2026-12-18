// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"
)

// The world file is untrusted input: decoding and checking it never panics,
// and a world that passes the check always applies.
func FuzzWorld(f *testing.F) {
	f.Add([]byte(reviewWorld))
	f.Add([]byte(`{"proof_ttl_hours": 9000000000000}`))
	f.Add([]byte(`{"resolve":{"a.example":["::1%eth0"]}}`))
	f.Add([]byte(`{"assets":[{"id":"a","org":"o","kind":"ip_range","identifier":"10.0.0.0/8"}],"proofs":[{"asset":"a","method":"attested"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var w World
		if strictDecode(b, &w) != nil {
			return
		}
		if w.check() != nil {
			return
		}
		if err := w.Apply(newStore(), time.Now()); err != nil {
			t.Fatalf("checked world does not apply: %v", err)
		}
	})
}

// A mandate decodes strictly and survives its own encoding unchanged (the
// saved file is what a restart verifies).
func FuzzDecodeMandate(f *testing.F) {
	f.Add([]byte(`{"ID":"m-1","OrgID":"acme","AssetIDs":["a"],"MaxLevel":3,"Version":1,"NotBefore":"2026-11-04T00:00:00Z","NotAfter":"2026-11-06T00:00:00Z"}`))
	f.Add([]byte(`{"ID":"m","Signatories":[{"Signer":"s","KeyID":"k","Signature":"AAAA"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := DecodeMandate(b)
		if err != nil {
			return
		}
		enc, err := EncodeMandate(m)
		if err != nil {
			return
		}
		back, err := DecodeMandate(enc)
		if err != nil {
			t.Fatalf("encoded mandate does not decode: %v", err)
		}
		if !reflect.DeepEqual(normMandate(back), normMandate(m)) {
			t.Fatalf("round trip changed the mandate:\n%+v\n%+v", m, back)
		}
	})
}

// An echoed request is the very request: approvals are bound to its digest,
// so Action(RequestOf(Action(r))) must equal Action(r).
func FuzzRequestEcho(f *testing.F) {
	f.Add([]byte(`{"mandate":"m-1","engine":"passive","technique":"dns-records","targets":["a.example"],"level":"L3","justification":"j","params":{"k":"v"}}`))
	f.Add([]byte(`{"id":"x","created_at":"2026-11-04T10:00:00.123456789+02:00","mandate":"m","engine":"e","technique":"t","targets":[],"level":2,"justification":""}`))
	now := time.Date(2026, 11, 4, 12, 0, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, b []byte) {
		var r RequestJSON
		if strictDecode(b, &r) != nil || r.Check() != nil {
			return
		}
		a := r.Action(now, func() string { return "req-fixed" })
		echoed, err := json.Marshal(RequestOf(a))
		if err != nil {
			t.Fatal(err)
		}
		var r2 RequestJSON
		if err := strictDecode(echoed, &r2); err != nil {
			t.Fatalf("echoed request does not decode: %v\n%s", err, echoed)
		}
		a2 := r2.Action(now.Add(time.Hour), func() string { return "req-other" })
		if !reflect.DeepEqual(normAction(a), normAction(a2)) {
			t.Fatalf("echo changed the request:\n%+v\n%+v", a, a2)
		}
	})
}

// kill.jsonl: never a panic; a record accepted is exactly one that was written.
func FuzzKillFile(f *testing.F) {
	f.Add([]byte(`{"scope":"mandate","id":"m-1"}` + "\n" + `{"scope":"instance","id":"*"}` + "\n"))
	f.Add([]byte("not json\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		recs, err := parseKill(b)
		if err != nil {
			return
		}
		for _, r := range recs {
			line, _ := json.Marshal(r)
			back, err := parseKill(line)
			if err != nil || len(back) != 1 || back[0] != r {
				t.Fatalf("record %+v does not round-trip: %v", r, err)
			}
		}
	})
}

func normMandate(m interface{}) string { b, _ := json.Marshal(m); return string(b) }

func normAction(a interface{}) string { b, _ := json.Marshal(a); return string(b) }
