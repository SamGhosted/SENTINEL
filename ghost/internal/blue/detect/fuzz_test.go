// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Whatever the administrator writes, Build either refuses it or returns a
// ruleset the engine accepts.
func FuzzSettings(f *testing.F) {
	f.Add([]byte(`{"disable":["auth.failures.source"],"tune":[{"rule":"auth.failures.account","threshold":3}]}`))
	f.Add([]byte(`{"allow":[{"rule":"*","org":"o","value":"192.0.2.0/24"}],"rules":[{"id":"a.b","version":1,"title":"t","severity":"low","type":"distinct","filter":{"kinds":["auth"]},"group_by":"src_ip","distinct":"user","threshold":2,"window_seconds":5}]}`))
	f.Add([]byte(`{"rules":[{"id":"s","version":1,"title":"t","severity":"high","type":"sequence","filter":{"actions":["x"]},"then":{"actions":["y"]},"group_by":"user","threshold":1,"window_seconds":1}]}`))
	f.Add([]byte(`{"rules":[{"id":"n","version":1,"title":"t","severity":"low","type":"new_value","filter":{"kinds":["auth"]},"group_by":"user","distinct":"host","window_seconds":86400,"learn_seconds":3600,"attack":["T1021"]}]}`))
	f.Add([]byte(`{"rules":[{"id":"p","version":1,"title":"t","severity":"low","type":"spike","filter":{"kinds":["auth"]},"group_by":"host","threshold":5,"window_seconds":600,"learn_seconds":7200,"sigma":3}]}`))
	f.Add([]byte(`{"intel":[{"id":"bad","path":"x","format":"stix","severity":"high"}],"tune":[{"rule":"auth.failures-spike.host","sigma":5,"learn_seconds":86400}]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		var s Settings
		if json.Unmarshal(raw, &s) != nil {
			return
		}
		rs, err := s.Build()
		if err != nil {
			return
		}
		j := &journal{}
		e, err := NewEngine(Config{Ruleset: rs, Journal: j.fn})
		if err != nil {
			t.Fatalf("built ruleset refused by the engine: %v", err)
		}
		if e.Digest() != rs.Digest() || len(e.Rules()) != len(rs.Rules) {
			t.Fatal("ruleset changed")
		}
	})
}

// Whatever the stream of events, the engine stays within its bounds, alerts
// only through known rules, and journals before emitting.
func FuzzEngine(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11})
	f.Add([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"))
	kinds := []monitor.Kind{monitor.KindAuth, monitor.KindNetwork, monitor.KindConfig, monitor.KindSystem}
	actions := []string{"login", "conn.open", "audit.log.cleared", "group.member.add"}
	outcomes := []monitor.Outcome{monitor.OutcomeFailure, monitor.OutcomeSuccess, monitor.OutcomeUnknown}
	f.Fuzz(func(t *testing.T, ops []byte) {
		rs, err := Settings{Tune: []Tune{
			{Rule: "auth.failures.source", Threshold: 3}, {Rule: "auth.failures.account", Threshold: 2},
			{Rule: "auth.many-accounts.source", Threshold: 2}, {Rule: "auth.success-after-failures", Threshold: 1},
			{Rule: "network.many-ports.source", Threshold: 3},
		}}.Build()
		if err != nil {
			t.Fatal(err)
		}
		store := NewStore(0)
		j := &journal{}
		j.onCall = func() {
			if len(store.List(0, 0)) != len(j.entries) {
				t.Error("an alert was emitted without its journal entry")
			}
		}
		e, err := NewEngine(Config{Ruleset: rs, Journal: j.fn, Emitters: []Emitter{store}, MaxEntities: 4, MaxPending: 5})
		if err != nil {
			t.Fatal(err)
		}
		known := map[string]bool{SaturationRule: true}
		for _, r := range rs.Rules {
			known[r.ID] = true
		}
		now := t0
		for i := 0; i+3 < len(ops); i += 4 {
			now = now.Add(time.Duration(ops[i]%64) * time.Second)
			b := ops[i+1]
			ev := monitor.Event{
				Seq: uint64(i/4 + 1), Org: fmt.Sprintf("o%d", b%2), MandateID: "m", Received: now, Time: now,
				Kind: kinds[b%4], Action: actions[(b/4)%4], Outcome: outcomes[ops[i+2]%3], Host: "h.example.test",
				User:    fmt.Sprintf("U%d", ops[i+2]%5),
				SrcIP:   netip.AddrFrom4([4]byte{198, 51, 100, ops[i+3] % 6}),
				DstPort: uint16(ops[i+3]%40) + 1,
				Attrs:   map[string]string{"group": []string{"wheel", "users"}[b%2]},
			}
			e.Observe(ev)
			st := e.Stats()
			if st.Pending > 6 {
				t.Fatalf("pending %d", st.Pending)
			}
			for _, r := range st.Rules {
				if r.Entities > 4 {
					t.Fatalf("entities %d", r.Entities)
				}
			}
			if ops[i]%5 == 0 {
				if _, err := e.Flush(ctx); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := e.Flush(ctx); err != nil {
			t.Fatal(err)
		}
		for _, a := range store.List(0, 0) {
			if !known[a.Rule] || len(a.Evidence) == 0 || len(a.Evidence) > MaxEvidence || a.LastSeen.Before(a.FirstSeen) || !a.Severity.Valid() {
				t.Fatalf("bad alert %+v", a)
			}
			for k := 1; k < len(a.Evidence); k++ {
				if a.Evidence[k] <= a.Evidence[k-1] {
					t.Fatalf("evidence not ordered %v", a.Evidence)
				}
			}
		}
	})
}
