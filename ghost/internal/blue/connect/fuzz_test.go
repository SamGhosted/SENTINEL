// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package connect

import (
	"encoding/json"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Whatever a forwarder sends, every adapter either refuses it or produces
// valid JSON; and what Convert hands the collector never panics it and is
// either an event or a known refusal.
func FuzzAdapters(f *testing.F) {
	f.Add([]byte("<38>1 2026-11-05T09:59:00Z h.acme.example sshd - - - Failed password for x from 203.0.113.5 port 1 ssh2"))
	f.Add([]byte(`{"winlog":{"event_id":4625,"computer_name":"h"}}`))
	f.Add([]byte(`{"eventName":"ConsoleLogin","recipientAccountId":"1","eventTime":"2026-11-05T09:59:00Z"}`))
	f.Add([]byte(`{"ts":1,"id.orig_h":"a","id.resp_h":"b"}`))
	f.Add([]byte(`{"hostname":"h","action":"x"}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, fm := range Formats() {
			a, _ := AdapterFor(fm)
			c := Context{Now: t0, Host: "sensor.acme.example", Sender: "192.0.2.1"}
			if out, ok := a(raw, c); ok && !json.Valid(out) {
				t.Fatalf("%s produced invalid JSON", fm)
			}
			_, err := monitor.Decode(Convert(a, raw, c), t0, lim)
			if err != nil && monitor.ReasonOf(err) == "" {
				t.Fatalf("%s: refusal without a reason: %v", fm, err)
			}
		}
	})
}

// Whatever a datagram holds, NetFlow v5 yields at most 30 records, each an
// event or a known refusal.
func FuzzNetFlow5(f *testing.F) {
	f.Add(nf5(nf5rec([4]byte{203, 0, 113, 5}, [4]byte{192, 0, 2, 10}, 1, 22, 2, 6)))
	f.Add([]byte{0, 5, 0, 1})
	f.Fuzz(func(t *testing.T, d []byte) {
		out := AdaptNetFlow5(d, Context{Now: t0, Sender: "192.0.2.1"})
		if len(out) == 0 || len(out) > nf5Max {
			t.Fatalf("%d records", len(out))
		}
		for _, r := range out {
			if _, err := monitor.Decode(r, t0, lim); err != nil && monitor.ReasonOf(err) == "" {
				t.Fatal(err)
			}
		}
	})
}
