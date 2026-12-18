// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package oob

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
)

// memLedger is a tiny in-memory audit.Ledger for tests.
type memLedger struct {
	events []audit.Event
	seq    uint64
}

func (m *memLedger) Append(_ context.Context, e audit.Event) (audit.Entry, error) {
	m.events = append(m.events, e)
	m.seq++
	return audit.Entry{Seq: m.seq, Event: e}, nil
}
func (m *memLedger) Checkpoint(context.Context) (audit.Checkpoint, error) {
	return audit.Checkpoint{}, nil
}

func TestLedgerSealerSealsContentFree(t *testing.T) {
	l := &memLedger{}
	reg := NewRegistry(nil)
	reg.SetSealer(NewLedgerSealer(l, "oob-collector"))
	tok, _ := reg.Mint("m", "req", time.Hour)

	const secret = "SECRET-BODY-CONTENT"
	// BodyPresent/BodyBytes may be set, but no body content is ever carried.
	if !reg.Record(Interaction{Token: tok, Protocol: ProtoHTTP, Source: "203.0.113.5", Path: "/cb", BodyPresent: true, BodyBytes: len(secret)}) {
		t.Fatal("record should succeed and seal")
	}
	if len(l.events) != 1 {
		t.Fatalf("want one sealed event, got %d", len(l.events))
	}
	ev := l.events[0]
	if ev.Kind != "oob.interaction" || ev.Data["token"] != tok || ev.Data["protocol"] != "http" {
		t.Fatalf("unexpected sealed event: %+v", ev)
	}
	// No field may carry body content.
	for k, v := range ev.Data {
		if strings.Contains(v, secret) {
			t.Fatalf("sealed field %q leaked body content", k)
		}
	}
	if ev.Data["body_present"] != "true" || ev.Data["body_bytes"] != "19" {
		t.Fatalf("body metadata wrong: %+v", ev.Data)
	}
}
