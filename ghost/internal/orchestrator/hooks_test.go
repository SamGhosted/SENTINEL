// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package orchestrator

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

type retirer struct {
	mu   sync.Mutex
	got  [][32]byte
	when []time.Time
}

func (r *retirer) Retire(d [32]byte, until time.Time) {
	r.mu.Lock()
	r.got, r.when = append(r.got, d), append(r.when, until)
	r.mu.Unlock()
}

type starts struct {
	err error
	got [][32]byte
}

func (s *starts) RecordStart(_ context.Context, d [32]byte) error {
	s.got = append(s.got, d)
	return s.err
}

func hookedOrch(t *testing.T, led *fakeLedger, eng Engine, r *retirer, st *starts) *Orchestrator {
	t.Helper()
	o, err := New(Config{
		PDP: &fakePDP{outcome: model.Allow, ttl: time.Minute}, Ledger: led, Clock: fixedClock{},
		Mandate: fakeMandates{activeMandate()}, Kill: fakeKill{}, TokenKey: testPub, Egress: r, Started: st,
	}, eng)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

// The egress of an execution is retired however the execution ends, and the
// start is recorded before the engine runs.
func TestEgressRetiredOnEveryEnd(t *testing.T) {
	for name, eng := range map[string]Engine{
		"finished": &EchoEngine{Name: "echo"},
		"failed":   &EchoEngine{Name: "echo", Fail: errors.New("boom")},
		"panicked": &panicEngine{EchoEngine{Name: "echo"}},
	} {
		t.Run(name, func(t *testing.T) {
			r, st := &retirer{}, &starts{}
			req := testRequest()
			_, _ = hookedOrch(t, &fakeLedger{}, eng, r, st).Submit(context.Background(), req)
			if len(r.got) == 0 || r.got[0] != req.Digest() || !r.when[0].After(t0) {
				t.Fatalf("retired %v until %v", r.got, r.when)
			}
			if len(st.got) != 1 || st.got[0] != req.Digest() {
				t.Fatalf("start recorded %v", st.got)
			}
		})
	}
}

// A start that cannot be recorded stops the request before it runs: the
// approval service could otherwise revoke an approval the action relies on.
func TestStartRecordingFailureStops(t *testing.T) {
	led := &fakeLedger{}
	eng := &EchoEngine{Name: "echo"}
	r := &retirer{}
	_, err := hookedOrch(t, led, eng, r, &starts{err: errors.New("store down")}).Submit(context.Background(), testRequest())
	if err == nil || eng.Executed.Load() != 0 {
		t.Fatalf("err = %v, executed = %d", err, eng.Executed.Load())
	}
	if k := led.kinds(); k[len(k)-1] != "request.stopped" {
		t.Fatalf("journal = %v", k)
	}
	if len(r.got) != 0 {
		t.Fatal("nothing was claimed, yet a token was retired")
	}
}

// The start is recorded before the token is issued, so a revocation can no
// longer slip in between the last count of the approvals and the run.
func TestStartRecordedBeforeIssuance(t *testing.T) {
	st := &starts{}
	pdp := &fakePDP{outcome: model.Allow, ttl: time.Minute}
	pdp.onIssue = func() {
		if len(st.got) != 1 {
			t.Error("token issued before the start was recorded")
		}
	}
	o, err := New(Config{PDP: pdp, Ledger: &fakeLedger{}, Clock: fixedClock{}, Mandate: fakeMandates{activeMandate()},
		Kill: fakeKill{}, TokenKey: testPub, Egress: &retirer{}, Started: st}, &EchoEngine{Name: "echo"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Submit(context.Background(), testRequest()); err != nil {
		t.Fatal(err)
	}
}

// The egress is retired before the end of the execution is journaled.
func TestRetiredBeforeEndJournaled(t *testing.T) {
	led := &fakeLedger{}
	r := &retirer{}
	o, err := New(Config{PDP: &fakePDP{outcome: model.Allow, ttl: time.Minute}, Ledger: led, Clock: fixedClock{},
		Mandate: fakeMandates{activeMandate()}, Kill: fakeKill{}, TokenKey: testPub,
		Egress: retireCheck{r, led, t}}, &EchoEngine{Name: "echo"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Submit(context.Background(), testRequest()); err != nil {
		t.Fatal(err)
	}
	if len(r.got) == 0 {
		t.Fatal("not retired")
	}
}

// retireCheck fails the test if the end of the execution is already
// journaled when Retire is first called.
type retireCheck struct {
	r   *retirer
	led *fakeLedger
	t   *testing.T
}

func (c retireCheck) Retire(d [32]byte, until time.Time) {
	if len(c.r.got) == 0 && last(c.led.kinds()) == "execution.finish" {
		c.t.Error("retired after the end was journaled")
	}
	c.r.Retire(d, until)
}

// A request without a canonical digest is refused and journaled, not a
// panic.
func TestUnencodableRequestRefused(t *testing.T) {
	led := &fakeLedger{}
	eng := &EchoEngine{Name: "echo"}
	req := testRequest()
	req.CreatedAt = time.Date(-1, 1, 1, 0, 0, 0, 0, time.UTC)
	o := hookedOrch(t, led, eng, &retirer{}, &starts{})
	if _, err := o.Submit(context.Background(), req); err == nil || eng.Executed.Load() != 0 {
		t.Fatalf("err = %v", err)
	}
	if k := led.kinds(); len(k) != 1 || k[0] != "request.stopped" {
		t.Fatalf("journal = %v", k)
	}
}

// RequireGuards refuses a configuration that leaves out either hook.
func TestRequireGuards(t *testing.T) {
	base := func() Config {
		return Config{
			PDP: &fakePDP{outcome: model.Allow, ttl: time.Minute}, Ledger: &fakeLedger{}, Clock: fixedClock{},
			Mandate: fakeMandates{activeMandate()}, Kill: fakeKill{}, TokenKey: testPub, RequireGuards: true,
		}
	}
	if _, err := New(base()); err == nil {
		t.Fatal("accepted without hooks")
	}
	c := base()
	c.Egress = &retirer{}
	if _, err := New(c); err == nil {
		t.Fatal("accepted without the start recorder")
	}
	c = base()
	c.Started = &starts{}
	if _, err := New(c); err == nil {
		t.Fatal("accepted without the egress hook")
	}
	c.Egress = &retirer{}
	if _, err := New(c); err != nil {
		t.Fatal(err)
	}
}
