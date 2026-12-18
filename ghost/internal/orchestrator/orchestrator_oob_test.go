// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package orchestrator

import (
	"context"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// fakeConfirmer scripts an out-of-band correlation result.
type fakeConfirmer struct {
	token     string
	confirmed bool
	applies   bool
}

func (f fakeConfirmer) ConfirmFor(model.ActionRequest) (string, bool, bool) {
	return f.token, f.confirmed, f.applies
}

func orchWithCollector(t *testing.T, c InteractionConfirmer, led *fakeLedger) *Orchestrator {
	t.Helper()
	o, err := New(Config{
		PDP: &fakePDP{outcome: model.Allow, ttl: time.Minute}, Ledger: led, Clock: fixedClock{},
		Kill: fakeKill{}, Mandate: fakeMandates{activeMandate()}, TokenKey: testPub,
		KillPoll: 10 * time.Millisecond, Collector: c,
	}, &EchoEngine{Name: "echo"})
	if err != nil {
		t.Fatal(err)
	}
	return o
}

func finishData(t *testing.T, led *fakeLedger) map[string]string {
	t.Helper()
	led.mu.Lock()
	defer led.mu.Unlock()
	for _, e := range led.events {
		if e.Kind == "execution.finish" {
			return e.Data
		}
	}
	t.Fatal("no execution.finish event")
	return nil
}

func TestCollectorRecordsConfirmedInteraction(t *testing.T) {
	led := &fakeLedger{}
	o := orchWithCollector(t, fakeConfirmer{token: "gabc", confirmed: true, applies: true}, led)
	if _, err := o.Submit(context.Background(), testRequest()); err != nil {
		t.Fatal(err)
	}
	d := finishData(t, led)
	if d["oob_confirmed"] != "true" || d["oob_token"] != "gabc" {
		t.Fatalf("finish data missing OOB correlation: %v", d)
	}
}

func TestCollectorSilentWhenNotApplicable(t *testing.T) {
	led := &fakeLedger{}
	o := orchWithCollector(t, fakeConfirmer{applies: false}, led)
	if _, err := o.Submit(context.Background(), testRequest()); err != nil {
		t.Fatal(err)
	}
	d := finishData(t, led)
	if _, ok := d["oob_confirmed"]; ok {
		t.Fatalf("no OOB field expected for a non-witness request: %v", d)
	}
}

func TestNilCollectorIsNoop(t *testing.T) {
	led := &fakeLedger{}
	o := orchWithCollector(t, nil, led)
	if _, err := o.Submit(context.Background(), testRequest()); err != nil {
		t.Fatal(err)
	}
	if _, ok := finishData(t, led)["oob_confirmed"]; ok {
		t.Fatal("a nil collector must add nothing")
	}
}
