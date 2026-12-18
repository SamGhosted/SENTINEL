// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

var (
	ctx = context.Background()
	t0  = time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
)

type fixture struct {
	corr  *monitor.Correlator
	store *detect.Store
	iv    *Investigator
	seq   uint64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	corr, err := monitor.NewCorrelator(monitor.CorrelatorConfig{Window: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{corr: corr, store: detect.NewStore(0)}
	f.iv = &Investigator{Correlator: corr, Alerts: f.store, Assessments: NewAssessments(0)}
	return f
}

func (f *fixture) event(org, host, user, src string, at time.Time) monitor.Event {
	f.seq++
	e := monitor.Event{Seq: f.seq, Org: org, MandateID: "m-1", Host: host, User: user, Received: at, Time: at,
		Kind: monitor.KindAuth, Action: "login", Outcome: monitor.OutcomeFailure}
	if src != "" {
		e.SrcIP = netip.MustParseAddr(src)
	}
	f.corr.Observe(e)
	return e
}

func (f *fixture) alert(id, org string, sev detect.Severity, kind monitor.EntityKind, value string, at time.Time, evidence ...uint64) detect.Alert {
	a := detect.Alert{ID: id, Rule: "auth.failures.source", RuleVersion: 1, Severity: sev, Org: org, MandateID: "m-1",
		Entity: monitor.Key{Org: org, Kind: kind, Value: value}, Count: len(evidence), Evidence: evidence, FirstSeen: at, LastSeen: at}
	_ = f.store.Emit(ctx, a)
	return a
}

func TestCase(t *testing.T) {
	f := newFixture(t)
	e1 := f.event("acme", "web-1.acme.example", "Admin", "203.0.113.5", t0)
	e2 := f.event("acme", "web-2.acme.example", "bob", "203.0.113.5", t0.Add(time.Second))
	rel := f.event("acme", "web-1.acme.example", "carol", "198.51.100.1", t0.Add(2*time.Second)) // same host as e1
	f.event("other", "web-1.acme.example", "Admin", "203.0.113.5", t0)                           // another organization
	a := f.alert("al-1", "acme", detect.SevHigh, monitor.EntitySrcIP, "203.0.113.5", t0.Add(time.Second), e1.Seq, e2.Seq, 999)
	f.alert("al-2", "acme", detect.SevLow, monitor.EntityUser, "admin", t0, e1.Seq)
	f.iv.Assessments.Record(Assessment{RequestID: "req-red", Org: "acme", MandateID: "m-1", Engine: "discovery",
		Technique: "surface-discovery", Targets: []string{"web-2.acme.example"}, Start: t0.Add(-time.Minute), End: t0.Add(-30 * time.Second)})
	f.iv.Assessments.Record(Assessment{RequestID: "req-old", Org: "acme", Start: t0.Add(-time.Hour), End: t0.Add(-50 * time.Minute)})
	f.iv.Assessments.Record(Assessment{RequestID: "req-other", Org: "other", Start: t0, End: t0})

	c, err := f.iv.Case(a.ID, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Evidence) != 2 || c.Evidence[0].Seq != e1.Seq || c.MissingEvidence != 1 {
		t.Fatalf("evidence %+v missing %d", c.Evidence, c.MissingEvidence)
	}
	if len(c.Related) != 1 || c.Related[0].Seq != rel.Seq {
		t.Fatalf("related %+v", c.Related)
	}
	var adminAlerts int
	for _, s := range c.Entities {
		if s.Key.Org != "acme" {
			t.Fatalf("entity of another organization: %+v", s)
		}
		if s.Key.Kind == monitor.EntityUser && s.Key.Value == "Admin" {
			adminAlerts = s.Alerts
		}
	}
	if adminAlerts != 1 {
		t.Fatalf("user alerts not matched case-insensitively: %+v", c.Entities)
	}
	if len(c.Assessments) != 1 || c.Assessments[0].RequestID != "req-red" || !c.Assessments[0].TargetMatch {
		t.Fatalf("assessments %+v", c.Assessments)
	}
	if _, err := f.iv.Case("nope", t0); err != ErrUnknownAlert {
		t.Fatal(err)
	}
}

func TestCaseOfSaturationAlert(t *testing.T) {
	f := newFixture(t)
	f.store.Emit(ctx, detect.Alert{ID: "sat", Rule: detect.SaturationRule, Org: "acme", Severity: detect.SevHigh,
		Entity: monitor.Key{Org: "acme", Kind: detect.EntityEngine, Value: "detect"}, Evidence: []uint64{1}, FirstSeen: t0, LastSeen: t0})
	c, err := f.iv.Case("sat", t0)
	if err != nil || c.MissingEvidence != 0 || len(c.Evidence) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestRelatedIsBounded(t *testing.T) {
	f := newFixture(t)
	e := f.event("acme", "h.acme.example", "", "203.0.113.5", t0)
	for i := 0; i < MaxRelated+50; i++ {
		f.event("acme", "h.acme.example", fmt.Sprintf("u%d", i), "", t0.Add(time.Duration(i)*time.Millisecond))
	}
	f.alert("al", "acme", detect.SevLow, monitor.EntitySrcIP, "203.0.113.5", t0, e.Seq)
	c, _ := f.iv.Case("al", t0.Add(time.Minute))
	if len(c.Related) != MaxRelated || !c.Truncated || c.Related[len(c.Related)-1].Seq != f.seq {
		t.Fatalf("%d %v", len(c.Related), c.Truncated)
	}
}

func TestCaseIncludesResponses(t *testing.T) {
	f := newFixture(t)
	e := f.event("acme", "h.acme.example", "", "203.0.113.5", t0)
	a := f.alert("al", "acme", detect.SevMedium, monitor.EntitySrcIP, "203.0.113.5", t0, e.Seq)
	s, err := respond.Settings{Responder: "r", Enforcement: map[respond.Action]string{respond.ActionAddressBlock: "fw.acme.example"},
		Playbook: []respond.Play{{Rule: "auth.failures.source", Action: respond.ActionAddressBlock, Mode: respond.ModePropose}}}.
		Validate(map[string]bool{"auth.failures.source": true})
	if err != nil {
		t.Fatal(err)
	}
	clock := policy.FixedClock{T: t0}
	journal := func(context.Context, string, string, string, map[string]string) error { return nil }
	r, err := respond.NewResponder(respond.Config{Settings: s, Journal: journal, Guard: respond.NewGuard(journal, clock), Clock: clock,
		Submit: func(context.Context, model.ActionRequest) (orchestrator.Outcome, error) {
			return orchestrator.Outcome{}, nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Handle(ctx, []detect.Alert{a}); err != nil {
		t.Fatal(err)
	}
	f.iv.Responder = r
	c, _ := f.iv.Case("al", t0)
	if len(c.Responses) != 1 || c.Responses[0].Alert != "al" {
		t.Fatalf("%+v", c.Responses)
	}
	d := f.iv.Dashboard(t0.Add(time.Minute), time.Hour)
	if d.Orgs[0].Responses["proposed"] != 1 {
		t.Fatalf("%+v", d.Orgs)
	}
}

func TestDashboard(t *testing.T) {
	f := newFixture(t)
	for i := 0; i < 3; i++ {
		f.alert(fmt.Sprintf("a%d", i), "acme", detect.SevHigh, monitor.EntitySrcIP, "203.0.113.5", t0.Add(time.Duration(i)*time.Minute))
	}
	f.alert("b", "acme", detect.SevLow, monitor.EntityUser, "bob", t0)
	f.alert("old", "acme", detect.SevCritical, monitor.EntityUser, "bob", t0.Add(-3*time.Hour)) // outside the window
	f.alert("c", "beta", detect.SevMedium, monitor.EntityHost, "h\u001b[2J.example", t0)
	f.store.Emit(ctx, detect.Alert{ID: "sat", Rule: detect.SaturationRule, Org: "beta", Severity: detect.SevHigh,
		Entity: monitor.Key{Org: "beta", Kind: detect.EntityEngine, Value: "detect"}, FirstSeen: t0, LastSeen: t0})
	f.iv.Assessments.Record(Assessment{RequestID: "r", Org: "acme", Start: t0.Add(90 * time.Second), End: t0.Add(100 * time.Second)})
	f.iv.Guard = respond.NewGuard(nil, policy.FixedClock{T: t0})
	_ = f.iv.Guard.Halt(ctx, "soc-lead", "drill")

	d := f.iv.Dashboard(t0.Add(5*time.Minute), time.Hour)
	if len(d.Orgs) != 2 || d.Orgs[0].Org != "acme" || d.Orgs[0].Alerts != 4 || d.Orgs[0].BySeverity["high"] != 3 ||
		d.Orgs[0].BySeverity["critical"] != 0 || d.Orgs[0].TopRules[0].Count != 4 || d.Orgs[0].TopEntities[0].Name != "src_ip:203.0.113.5" {
		t.Fatalf("%+v", d.Orgs)
	}
	// Alerts at t0+1m and t0+2m overlap the assessment (with the grace).
	if d.Orgs[0].AlertsDuringAssessments != 4 {
		t.Fatalf("during assessments: %d", d.Orgs[0].AlertsDuringAssessments)
	}
	if d.Detection.Saturation != 1 || !d.Guard.Halted {
		t.Fatalf("%+v %+v", d.Detection, d.Guard)
	}
	txt := d.Text()
	if strings.ContainsRune(txt, 0x1b) || !strings.Contains(txt, "ARRÊT D'URGENCE") || !strings.Contains(txt, "Organisation acme : 4 alerte(s)") {
		t.Fatalf("%s", txt)
	}
	if empty := (&Investigator{Correlator: f.corr, Alerts: detect.NewStore(0)}).Dashboard(t0, time.Hour).Text(); !strings.Contains(empty, "Aucune alerte") {
		t.Fatal(empty)
	}
}

func TestSourceHealth(t *testing.T) {
	stores := policy.NewMemStore()
	stores.PutAsset(model.Asset{ID: "a", OrgID: "acme", Kind: model.AssetHost, Identifier: "web.acme.example"})
	stores.PutMandate(model.Mandate{ID: "m-1", OrgID: "acme", AssetIDs: []string{"a"}, MaxLevel: model.L1, NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour)})
	col, err := monitor.NewCollector(monitor.Config{Clock: policy.FixedClock{T: t0}, Mandates: stores, Assets: stores, Kill: noKill{},
		Journal: func(context.Context, string, string, string, map[string]string) error { return nil },
		Sources: []monitor.SourceSpec{{ID: "live", Org: "acme", MandateID: "m-1"}, {ID: "silent", Org: "acme", MandateID: "m-1"}}})
	if err != nil {
		t.Fatal(err)
	}
	rec := []byte(`{"time":"2026-11-05T10:00:00Z","kind":"auth","action":"login","host":"web.acme.example"}`)
	if _, err := col.Ingest(ctx, "live", "f", [][]byte{rec, []byte("junk")}); err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	f.iv.Collector = col
	d := f.iv.Dashboard(t0.Add(time.Minute), time.Hour)
	if len(d.Sources) != 2 || d.Sources[0].Source != "live" || d.Sources[0].Stale || d.Sources[0].Accepted != 1 || d.Sources[0].Rejected != 1 ||
		d.Sources[0].LastBatchAgeS != 60 || !d.Sources[1].Stale || d.Sources[1].LastBatchAgeS != -1 {
		t.Fatalf("%+v", d.Sources)
	}
	if d := f.iv.Dashboard(t0.Add(StaleAfter+time.Minute), time.Hour); !d.Sources[0].Stale {
		t.Fatal("silent source not flagged")
	}
}

type noKill struct{}

func (noKill) Engaged(context.Context, string) (bool, error) { return false, nil }

func TestAssessmentsBounded(t *testing.T) {
	a := NewAssessments(2)
	for i := 0; i < 3; i++ {
		a.Record(Assessment{RequestID: fmt.Sprint(i), Org: "o", Start: t0, End: t0})
	}
	got := a.Overlapping("o", t0, t0, 0)
	if len(got) != 2 || got[0].RequestID != "1" {
		t.Fatalf("%+v", got)
	}
	got[0].Targets = append(got[0].Targets, "x")
	if len(a.Overlapping("o", t0, t0, 0)[0].Targets) != 0 {
		t.Fatal("shared targets")
	}
}
