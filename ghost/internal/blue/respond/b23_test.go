// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"strings"
	"testing"
	"time"
)

// B23: a response is confirmed by reading the target back, its phases are
// recorded, a target that acknowledges without applying makes the order
// fail (and is undone), waves bound mass containment, and the dry run
// shows what would happen without reaching anything.
func TestB23Lifecycle(t *testing.T) {
	confirmPause = time.Millisecond
	x := newRig(t, Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModePropose, DurationMinutes: 30})
	resp := x.handle(x.srcAlert("203.0.113.9"))[0]
	if resp.Phase(t0) != PhaseProposed {
		t.Fatalf("phase %s", resp.Phase(t0))
	}
	pv, err := x.r.Preview(resp.ID)
	if err != nil || pv.Subject != "203.0.113.9" || pv.Duration != 30*time.Minute || pv.Level != "L5" ||
		!strings.Contains(pv.Rollback, "automatic release") || len(x.exec.Orders()) != 0 {
		t.Fatalf("preview %+v %v (orders %d)", pv, err, len(x.exec.Orders()))
	}
	done, err := x.r.Submit(ctx, resp.ID, "op")
	if err != nil || done.Confirmation != ConfirmConfirmed || done.Phase(t0) != PhaseMonitored {
		t.Fatalf("%+v %v", done, err)
	}
	if done.Phase(t0.Add(31*time.Minute)) != PhaseEnded {
		t.Fatal("term passed but not ended")
	}
	if h := done.History; len(h) < 2 || h[0].State != PhaseProposed || h[len(h)-1].State != string(StatusExecuted) {
		t.Fatalf("history %+v", h)
	}
	rel, err := x.r.Release(ctx, done.ID, "op")
	if err != nil || rel.Status != StatusExecuted {
		t.Fatal(err)
	}
	if got, _ := x.r.Get(done.ID); got.Phase(t0) != PhaseCancelled {
		t.Fatalf("released response phase %s", got.Phase(t0))
	}

	// A target that acknowledges but does not apply: failed, and undone.
	x.exec.Lie(true)
	lied := x.handle(x.srcAlert("203.0.113.10"))[0]
	out, err := x.r.Submit(ctx, lied.ID, "op")
	if err == nil || out.Status != StatusFailed || !strings.Contains(strings.Join(out.Reasons, " "), "not confirmed") {
		t.Fatalf("%+v %v", out, err)
	}
	orders := x.exec.Orders()
	if last := orders[len(orders)-1]; last.Release == "" {
		t.Fatal("unconfirmed response not undone")
	}
}

func TestB23Waves(t *testing.T) {
	st := settings(Play{Rule: "auth.failures.source", Action: ActionAddressBlock, Mode: ModeAuto, DurationMinutes: 30})
	st.WaveSize = 2
	x := newRig(t, st.Playbook...)
	r, err := NewResponder(Config{Settings: st, Journal: x.l.fn, Submit: x.c.submit, Guard: x.g, Clock: clock, Authorize: authorize})
	if err != nil {
		t.Fatal(err)
	}
	x.r = r
	var held int
	for _, ip := range []string{"203.0.113.1", "203.0.113.2", "203.0.113.3"} {
		out, _ := x.r.Handle(ctx, alertsOf(x.srcAlert(ip)))
		if out[0].Status == StatusHeld && strings.Contains(strings.Join(out[0].Reasons, " "), "wave") {
			held++
		}
	}
	if held != 1 || len(x.r.Active(t0)) != 2 {
		t.Fatalf("held %d, active %d", held, len(x.r.Active(t0)))
	}
	if _, err := (Settings{Responder: "x", WaveSize: -1}).Validate(rules); err == nil {
		t.Fatal("negative wave accepted")
	}
}

func alertsOf(a ...detect.Alert) []detect.Alert { return a }
