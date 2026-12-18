// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"strings"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// §4.4 of the November 2026 report: the behaviour depends on the kind of
// asset. Isolation is automatic on a workstation, proposed only (a human
// submits) on a critical host, never planned on a fragile one.
func TestHostCriticality(t *testing.T) {
	x := newRig(t)
	st := settings(Play{Rule: "auth.failures.source", Action: ActionHostIsolate, Mode: ModeAuto})
	st.Criticality = Criticality{Critical: []string{"dc1.acme.example"}, Fragile: []string{"infusion-pump.acme.example"}}
	st, err := st.Validate(rules)
	if err != nil {
		t.Fatal(err)
	}
	x.c = &core{outcome: model.Allow, engine: NewEngine(x.g, x.exec, &st)}
	if x.r, err = NewResponder(Config{Settings: st, Journal: x.l.fn, Submit: x.c.submit, Guard: x.g, Clock: clock, Authorize: authorize}); err != nil {
		t.Fatal(err)
	}
	hostAlert := func(id, host string) detect.Alert {
		return detect.Alert{ID: id, Rule: "auth.failures.source", Severity: detect.SevHigh, Org: "acme", MandateID: "m-1",
			Entity: monitor.Key{Org: "acme", Kind: monitor.EntityHost, Value: host}, Count: 20}
	}
	out := x.handle(hostAlert("a1", "ws12.acme.example"), hostAlert("a2", "dc1.acme.example"), hostAlert("a3", "infusion-pump.acme.example"))
	if len(out) != 2 {
		t.Fatalf("%+v", out)
	}
	byHost := map[string]Response{}
	for _, r := range out {
		byHost[r.Request.Targets[0]] = r
	}
	if byHost["ws12.acme.example"].Mode != ModeAuto || byHost["ws12.acme.example"].Submissions != 1 {
		t.Fatalf("workstation: %+v", byHost["ws12.acme.example"])
	}
	if dc := byHost["dc1.acme.example"]; dc.Mode != ModePropose || dc.Submissions != 0 {
		t.Fatalf("critical host submitted automatically: %+v", dc)
	}
	if _, ok := byHost["infusion-pump.acme.example"]; ok {
		t.Fatal("response planned on a fragile host")
	}
	if s := x.r.Stats(); s.Fragile != 1 || s.Downgraded != 1 {
		t.Fatalf("%+v", s)
	}
	if !strings.Contains(strings.Join(x.l.kinds(), ","), JournalPlanned) {
		t.Fatal("plans not journaled")
	}
	// The same host listed twice, or a range, is refused.
	bad := settings()
	bad.Criticality = Criticality{Critical: []string{"h.acme.example"}, Fragile: []string{"h.acme.example"}}
	if _, err := bad.Validate(rules); err == nil {
		t.Fatal("host both critical and fragile accepted")
	}
	bad.Criticality = Criticality{Critical: []string{"10.0.0.0/8"}}
	if _, err := bad.Validate(rules); err == nil {
		t.Fatal("range accepted as a host")
	}
}
