// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package capacity

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

type ledger struct {
	mu    sync.Mutex
	kinds []string
	fail  bool
}

func (l *ledger) j(_ context.Context, kind string, d map[string]string) error {
	if l.fail {
		return errors.New("down")
	}
	for _, v := range d {
		if strings.HasPrefix(v, "ghost-canary-") {
			panic("marker in the ledger")
		}
	}
	l.mu.Lock()
	l.kinds = append(l.kinds, kind)
	l.mu.Unlock()
	return nil
}

// pipe simulates source → collector → rule: deliver and alert say how far
// the marked record goes.
func pipe(tr *Tracker, deliver, alert bool, rule string) Trigger {
	return TriggerFunc(func(_ context.Context, marker string) error {
		go func() {
			if !deliver {
				return
			}
			tr.Observe(monitor.Event{Seq: 7, Source: "noise", Message: marker}) // wrong source
			tr.Observe(monitor.Event{Seq: 8, Source: "src", Message: "unrelated"})
			tr.Observe(monitor.Event{Seq: 9, Source: "src", Message: "login failed " + marker})
			if alert {
				_ = tr.Emit(context.Background(), detect.Alert{Rule: "other", Evidence: []uint64{9}})
				_ = tr.Emit(context.Background(), detect.Alert{Rule: rule, Evidence: []uint64{8}})
				_ = tr.Emit(context.Background(), detect.Alert{Rule: rule, Evidence: []uint64{5, 9}})
			}
		}()
		return nil
	})
}

func TestStages(t *testing.T) {
	tr := NewTracker(nil)
	l := &ledger{}
	probe := func(id string, trg Trigger, rule string) Probe {
		return Probe{ID: id, Source: "src", ExpectRule: rule, Within: 300 * time.Millisecond, Trigger: trg}
	}
	cases := []struct {
		p    Probe
		want Stage
		pass bool
	}{
		{probe("full", pipe(tr, true, true, "r1"), "r1"), StageDetected, true},
		{probe("no-rule", pipe(tr, true, false, "r1"), "r1"), StageIngested, false},
		{probe("lost", pipe(tr, false, false, "r1"), "r1"), StageSent, false},
		{probe("ingest-only", pipe(tr, true, false, ""), ""), StageIngested, true},
		{probe("broken", TriggerFunc(func(context.Context, string) error { return errors.New("relay down") }), "r1"), StageNone, false},
	}
	for _, c := range cases {
		r, err := tr.Run(context.Background(), c.p, l.j)
		if err != nil {
			t.Fatal(err)
		}
		if r.Reached != c.want || r.Passed != c.pass {
			t.Errorf("%s: reached %s passed %v", c.p.ID, r.Reached, r.Passed)
		}
	}
	if len(l.kinds) != 2*len(cases) || l.kinds[0] != JournalProbe || l.kinds[1] != JournalResult {
		t.Fatalf("journal: %v", l.kinds)
	}
}

func TestFailClosedAndValidation(t *testing.T) {
	tr := NewTracker(nil)
	fired := false
	p := Probe{ID: "x", Source: "src", Within: time.Second, Trigger: TriggerFunc(func(context.Context, string) error { fired = true; return nil })}
	if _, err := tr.Run(context.Background(), p, (&ledger{fail: true}).j); err == nil || fired {
		t.Fatal("probe fired without a journal")
	}
	for _, bad := range []Probe{{ID: "Bad ID", Source: "s", Within: time.Second, Trigger: p.Trigger}, {ID: "x", Within: time.Second, Trigger: p.Trigger}, {ID: "x", Source: "s", Within: 2 * time.Hour, Trigger: p.Trigger}} {
		if _, err := tr.Run(context.Background(), bad, (&ledger{}).j); err == nil {
			t.Errorf("invalid probe accepted: %+v", bad)
		}
	}
}

func TestReportRegressions(t *testing.T) {
	prev := []Result{{Probe: "a", Passed: true}, {Probe: "b", Passed: false}, {Probe: "c", Passed: true}}
	cur := []Result{{Probe: "a", Source: "s", Passed: false, Reached: StageIngested}, {Probe: "b", Source: "s", Passed: true, Reached: StageDetected, DetectIn: time.Second}, {Probe: "c", Passed: true}, {Probe: "d", Passed: false}}
	r := NewReport(time.Date(2026, 12, 3, 8, 0, 0, 0, time.UTC), cur, prev)
	if r.Passed != 2 || r.Total != 4 || len(r.Regressions) != 1 || r.Regressions[0] != "a" || len(r.Recovered) != 1 || r.Recovered[0] != "b" {
		t.Fatalf("%+v", r)
	}
	txt := r.Text()
	for _, want := range []string{"2026-12-03", "RÉGRESSIONS : a", "reçue mais non détectée", "Rétablies : b"} {
		if !strings.Contains(txt, want) {
			t.Errorf("missing %q in\n%s", want, txt)
		}
	}
}

func TestSyslogTrigger(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	tr := SyslogTrigger{Network: "udp", Addr: pc.LocalAddr().String(), Host: "web-1.acme.example"}
	if err := tr.Fire(context.Background(), "ghost-canary-abc"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 512)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil || !strings.HasPrefix(string(buf[:n]), "<13>1 ") || !strings.Contains(string(buf[:n]), "web-1.acme.example ghost-capacity - - - GHOST capacity probe ghost-canary-abc") {
		t.Fatalf("%q %v", buf[:n], err)
	}
	for _, bad := range []SyslogTrigger{{Network: "icmp", Addr: "a:1", Host: "h"}, {Network: "udp", Addr: "nope", Host: "h"}, {Network: "udp", Addr: "a:1", Host: "h h"}} {
		if bad.Check() == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}
