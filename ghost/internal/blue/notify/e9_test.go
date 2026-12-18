// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package notify

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// E9: time windows, console link, on-call escalation.

func TestWindows(t *testing.T) {
	ws, err := parseWindows([]Window{{Days: []string{"mon", "tue", "wed", "thu", "fri"}, Start: "08:00", End: "19:00"},
		{Days: []string{"fri"}, Start: "22:00", End: "06:00"}})
	if err != nil {
		t.Fatal(err)
	}
	at := func(s string) time.Time { v, _ := time.Parse("2006-01-02 15:04 Mon", s); return v }
	for when, want := range map[string]bool{
		"2026-11-26 10:00 Thu": true, "2026-11-26 19:00 Thu": false, "2026-11-28 10:00 Sat": false,
		"2026-11-27 23:30 Fri": true, "2026-11-28 05:59 Sat": true, "2026-11-28 06:00 Sat": false, "2026-11-23 03:00 Mon": false,
	} {
		if got := inside(ws, at(when)); got != want {
			t.Errorf("%s: %v", when, got)
		}
	}
	for _, bad := range [][]Window{{{Days: []string{"mon"}, Start: "8:00", End: "19:00"}}, {{Days: []string{"lun"}, Start: "08:00", End: "19:00"}},
		{{Days: nil, Start: "08:00", End: "19:00"}}, {{Days: []string{"mon"}, Start: "08:00", End: "08:00"}}} {
		if _, err := parseWindows(bad); err == nil {
			t.Errorf("%+v accepted", bad)
		}
	}
	if _, err := LoadZone("../../etc/passwd"); err == nil {
		t.Fatal("path accepted as a time zone")
	}
}

func journalNop(context.Context, string, string, string, map[string]string) error { return nil }

func alertOf(id string, sev detect.Severity) detect.Alert {
	return detect.Alert{ID: id, Rule: "auth.failures.source", Title: "t", Severity: sev, Org: "acme", Count: 3}
}

// A route with a window only sends inside it; the message links to the
// alert in the console.
func TestRouteWindowAndLink(t *testing.T) {
	sim := &Simulated{}
	now := time.Date(2026, 11, 28, 10, 0, 0, 0, time.UTC) // a Saturday
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	n, err := New(Config{Routes: []Route{{Channel: ChannelSimulated, MinSeverity: "low",
		Windows: []Window{{Days: []string{"mon", "tue", "wed", "thu", "fri"}, Start: "08:00", End: "19:00"}}}},
		Channels: map[string]Channel{ChannelSimulated: sim}, Journal: journalNop, Clock: clock, ConsoleURL: "https://console.acme.example/"})
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	_ = n.Emit(context.Background(), alertOf("a1", detect.SevHigh))
	mu.Lock()
	now = time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) // Monday
	mu.Unlock()
	_ = n.Emit(context.Background(), alertOf("a2", detect.SevHigh))
	deadline := time.Now().Add(5 * time.Second)
	for len(sim.Messages()) < 1 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond)
	m := sim.Messages()
	if len(m) != 1 || m[0].Alert != "a2" || m[0].Link != "https://console.acme.example/#/alertes/a2" || !strings.Contains(m[0].Body(), "Voir dans la console") {
		t.Fatalf("%+v", m)
	}
	if _, err := New(Config{Routes: []Route{{Channel: ChannelSimulated}}, Channels: map[string]Channel{ChannelSimulated: sim}, Journal: journalNop,
		ConsoleURL: "http://console.example"}); err == nil {
		t.Fatal("http console URL accepted")
	}
}

type pages struct {
	mu  sync.Mutex
	got []string
	err error
}

func (p *pages) pager(_ context.Context, person Person, m Message) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.got = append(p.got, person.ID+":"+m.Alert)
	return p.err
}

type oncallLedger struct {
	mu    sync.Mutex
	kinds []string
}

func (l *oncallLedger) j(_ context.Context, kind, _, who string, d map[string]string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.kinds = append(l.kinds, kind+":"+d["person"]+who)
	return nil
}

var testRota = Rota{
	People: []Person{{ID: "ana", Name: "Ana", Email: "ana@acme.example"}, {ID: "bob", Name: "Bob", Phone: "+33612345678"}, {ID: "eve", Name: "Eve", Email: "eve@acme.example"}},
	// Nights and weekends: Eve first.
	Shifts:     []Shift{{Window: Window{Days: []string{"sat", "sun"}, Start: "00:00", End: "23:59"}, Chain: []string{"eve", "ana"}}},
	Default:    []string{"ana", "bob"},
	AckMinutes: 10,
}

func TestEscalation(t *testing.T) {
	now := time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) // Monday
	p, l := &pages{}, &oncallLedger{}
	state := filepath.Join(t.TempDir(), "oncall.json")
	cfg := EscalatorConfig{Rota: testRota, Journal: l.j, Clock: func() time.Time { return now }, Pager: p.pager, StatePath: state}
	e, err := NewEscalator(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	_ = e.Emit(ctx, alertOf("low", detect.SevMedium)) // below the on-call severity
	_ = e.Emit(ctx, alertOf("a1", detect.SevHigh))
	_ = e.Emit(ctx, alertOf("a1", detect.SevHigh)) // the same alert once
	e.Tick(ctx)
	if fmt.Sprint(p.got) != "[ana:a1]" {
		t.Fatalf("%v", p.got)
	}
	now = now.Add(5 * time.Minute)
	e.Tick(ctx)
	if len(p.got) != 1 {
		t.Fatalf("paged again before the delay: %v", p.got)
	}
	now = now.Add(6 * time.Minute) // 11 minutes: nobody answered
	e.Tick(ctx)
	if fmt.Sprint(p.got) != "[ana:a1 bob:a1]" {
		t.Fatalf("%v", p.got)
	}
	if _, err := e.Ack(ctx, "a1", "eve", nil); !errors.Is(err, ErrNotOnCall) {
		t.Fatalf("someone outside the chain acknowledged: %v", err)
	}
	pg, err := e.Ack(ctx, "a1", "bob", nil)
	if err != nil || !pg.Acked || pg.AckBy != "bob" {
		t.Fatalf("%+v %v", pg, err)
	}
	now = now.Add(time.Hour)
	e.Tick(ctx)
	if len(p.got) != 2 {
		t.Fatalf("paged after the acknowledgement: %v", p.got)
	}
	// Nobody answers: the chain ends, journaled.
	_ = e.Emit(ctx, alertOf("a2", detect.SevCritical))
	for i := 0; i < 4; i++ {
		e.Tick(ctx)
		now = now.Add(11 * time.Minute)
	}
	if v := e.View(false); v.Pages[0].Alert != "a2" || !v.Pages[0].Exhausted || v.Rota.People[0].Email != "" {
		t.Fatalf("%+v", v)
	}
	if !strings.Contains(strings.Join(l.kinds, ","), "blue.oncall.exhausted") || !strings.Contains(strings.Join(l.kinds, ","), "blue.oncall.ack:bob") {
		t.Fatalf("%v", l.kinds)
	}
	// Restart: the pages are kept.
	e2, err := NewEscalator(cfg)
	if err != nil || len(e2.View(true).Pages) != 2 {
		t.Fatalf("%v", err)
	}
	// The weekend shift pages Eve first.
	now = time.Date(2026, 11, 28, 3, 0, 0, 0, time.UTC)
	_ = e2.Emit(ctx, alertOf("a3", detect.SevHigh))
	e2.Tick(ctx)
	if last := p.got[len(p.got)-1]; last != "eve:a3" {
		t.Fatalf("%v", p.got)
	}
	if v := e2.View(false); strings.Join(v.Now, ",") != "Eve,Ana" {
		t.Fatalf("%v", v.Now)
	}
}

func TestRotaChecks(t *testing.T) {
	bad := map[string]Rota{
		"no people":     {Default: []string{"x"}},
		"unknown":       {People: testRota.People, Default: []string{"zoe"}},
		"no contact":    {People: []Person{{ID: "ana", Name: "Ana"}}, Default: []string{"ana"}},
		"bad phone":     {People: []Person{{ID: "ana", Phone: "0612"}}, Default: []string{"ana"}},
		"header inject": {People: []Person{{ID: "ana", Email: "a@b.example\r\nBcc: x@y"}}, Default: []string{"ana"}},
		"ack":           {People: testRota.People, Default: []string{"ana"}, AckMinutes: 1000},
		"zone":          {People: testRota.People, Default: []string{"ana"}, Timezone: "Mars/Base"},
	}
	for name, r := range bad {
		if err := CheckRota(r); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Without a channel able to reach each person, the start is refused.
	if _, err := NewEscalator(EscalatorConfig{Rota: testRota, Journal: monitor.JournalFunc(journalNop)}); err == nil {
		t.Fatal("unreachable people accepted")
	}
	// The simulated channel records the pages.
	sim := &Simulated{}
	e, err := NewEscalator(EscalatorConfig{Rota: testRota, Journal: journalNop, Channels: map[string]Channel{ChannelSimulated: sim},
		Clock: func() time.Time { return time.Date(2026, 11, 30, 10, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	_ = e.Emit(context.Background(), alertOf("a1", detect.SevHigh))
	e.Tick(context.Background())
	if m := sim.Messages(); len(m) != 1 || !strings.HasPrefix(m[0].Title, "[astreinte ana]") || !strings.Contains(m[0].Explain.Action, "ghostd blue ack -alert a1") {
		t.Fatalf("%+v", m)
	}
}
