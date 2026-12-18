// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package policy

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
)

// Tests of the conduct framework of active assessments (architecture §12):
// the campaign frame (techniques and dates) and the maintenance window of
// fragile systems.

// fragileWindow gives the mandate the explicit mention, a window open at t0
// on the fragile asset, and the responsible person's recorded presence.
func (f *fixture) fragileWindow() {
	f.setMandate(func(m *model.Mandate) {
		m.Rules.FragileAllowed = true
		m.Rules.FragileWindows = []model.MaintenanceWindow{{
			ID: "w1", AssetIDs: []string{"a-plc"}, NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour), Responsible: "plant-manager",
		}}
	})
	f.store.RecordPresence("m1", "w1", "plant-manager", t0.Add(-30*time.Minute), t0.Add(30*time.Minute))
}

func l3(f *fixture, campaign string) model.ActionRequest {
	r := f.req()
	r.Technique, r.Level = "pentest", model.L3
	if campaign != "" {
		r.Params = map[string]string{"campaign": campaign}
	}
	return r
}

func TestCampaignFrame(t *testing.T) {
	campaign := func(f *fixture, id string, techs []string, from, to time.Time) {
		f.store.RecordCampaignNotification(model.Campaign{ID: id, MandateID: "m1", Techniques: techs, NotBefore: from, NotAfter: to}, NotifySOC)
	}
	cases := []struct {
		name string
		prep func(f *fixture) model.ActionRequest
		want model.Outcome
		rule string
	}{
		{"inside the announced frame reaches approval", func(f *fixture) model.ActionRequest {
			campaign(f, "c1", []string{"pentest"}, t0.Add(-time.Hour), t0.Add(time.Hour))
			return l3(f, "c1")
		}, model.NeedsApproval, "approval_l3"},
		{"technique names compare case-insensitively", func(f *fixture) model.ActionRequest {
			campaign(f, "c1", []string{" PenTest "}, t0.Add(-time.Hour), t0.Add(time.Hour))
			return l3(f, "c1")
		}, model.NeedsApproval, "approval_l3"},
		{"technique not announced for the campaign", func(f *fixture) model.ActionRequest {
			campaign(f, "c1", []string{"scan"}, t0.Add(-time.Hour), t0.Add(time.Hour))
			return l3(f, "c1")
		}, model.Deny, "l3_technique_not_announced"},
		{"before the announced dates", func(f *fixture) model.ActionRequest {
			campaign(f, "c1", []string{"pentest"}, t0.Add(time.Minute), t0.Add(time.Hour))
			return l3(f, "c1")
		}, model.Deny, "l3_outside_campaign_window"},
		{"after the announced dates (end is exclusive)", func(f *fixture) model.ActionRequest {
			campaign(f, "c1", []string{"pentest"}, t0.Add(-time.Hour), t0)
			return l3(f, "c1")
		}, model.Deny, "l3_outside_campaign_window"},
		{"another campaign of the same mandate gives nothing", func(f *fixture) model.ActionRequest {
			campaign(f, "other", []string{"pentest"}, t0.Add(-time.Hour), t0.Add(time.Hour))
			return l3(f, "c1")
		}, model.Deny, "l3_deconfliction_missing"},
		{"a bare notification without frame no longer opens L3", func(f *fixture) model.ActionRequest {
			f.store.RecordNotification("m1", "c1", NotifySOC)
			return l3(f, "c1")
		}, model.Deny, "l3_campaign_unframed"},
		{"a frame notified to the client officer does not serve a SOC campaign", func(f *fixture) model.ActionRequest {
			f.store.RecordCampaignNotification(model.Campaign{ID: "c1", MandateID: "m1", Techniques: []string{"pentest"},
				NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour)}, NotifyClientOfficer)
			return l3(f, "c1")
		}, model.Deny, "l3_deconfliction_missing"},
		{"a malformed frame (no technique) authorizes nothing", func(f *fixture) model.ActionRequest {
			campaign(f, "c1", nil, t0.Add(-time.Hour), t0.Add(time.Hour))
			return l3(f, "c1")
		}, model.Deny, "l3_campaign_unframed"},
		{"a frame with an empty window authorizes nothing", func(f *fixture) model.ActionRequest {
			campaign(f, "c1", []string{"pentest"}, t0, t0)
			return l3(f, "c1")
		}, model.Deny, "l3_campaign_unframed"},
		{"L2 is not bound to a campaign", func(f *fixture) model.ActionRequest { return f.req() }, model.Allow, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			expect(t, f.decide(c.prep(f)), c.want, c.rule)
		})
	}
}

// A store that returns a frame of another campaign or mandate than asked is
// not trusted.
type wrongFrameStore struct{ *MemStore }

func (wrongFrameStore) Announced(_ context.Context, _, _ string, _ NotificationKind) (model.Campaign, error) {
	return model.Campaign{ID: "other", MandateID: "m1", Techniques: []string{"pentest"},
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour)}, nil
}

type failingFrameStore struct{ *MemStore }

func (failingFrameStore) Announced(context.Context, string, string, NotificationKind) (model.Campaign, error) {
	return model.Campaign{}, errors.New("down")
}

// wrongMandateFrameStore returns a well-formed frame that belongs to another
// mandate. The engine must reject it (c.MandateID == m.ID), so a frame
// announced for one mandate can never open an L3 on another.
type wrongMandateFrameStore struct{ *MemStore }

func (wrongMandateFrameStore) Announced(context.Context, string, string, NotificationKind) (model.Campaign, error) {
	return model.Campaign{ID: "c1", MandateID: "m2", Techniques: []string{"pentest"},
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour)}, nil
}

func TestCampaignStoreFailsClosed(t *testing.T) {
	for name, set := range map[string]func(*Config){
		"no campaign store":        func(c *Config) { c.Campaigns = nil },
		"frame of another id":      func(c *Config) { c.Campaigns = wrongFrameStore{c.Deconfliction.(*MemStore)} },
		"frame of another mandate": func(c *Config) { c.Campaigns = wrongMandateFrameStore{c.Deconfliction.(*MemStore)} },
		"campaign store failure":   func(c *Config) { c.Campaigns = failingFrameStore{c.Deconfliction.(*MemStore)} },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.announce("c1", NotifySOC, "pentest")
			f.cfgMut = set
			f.build()
			d := f.decide(l3(f, "c1"))
			if d.Outcome != model.Deny {
				t.Fatalf("outcome = %v, want deny (%v)", d.Outcome, d.Reasons)
			}
		})
	}
}

func TestTokenNeverOutlivesCampaignDates(t *testing.T) {
	f := newFixture(t)
	f.store.RecordCampaignNotification(model.Campaign{ID: "c1", MandateID: "m1", Techniques: []string{"pentest"},
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Minute)}, NotifySOC)
	r := l3(f, "c1")
	r.Params["ports"] = "80"
	f.approve(r, "bob", false)
	d := f.decide(r)
	if d.Outcome != model.Allow {
		t.Fatalf("setup: %v %v", d.Outcome, d.Reasons)
	}
	tok, err := f.engine.IssueToken(context.Background(), r, d)
	if err != nil {
		t.Fatal(err)
	}
	if !tok.ExpiresAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("token expires %v, want the end of the announced dates", tok.ExpiresAt)
	}
}

func fragileReq(f *fixture) model.ActionRequest {
	f.store.PutTechnique("net", "scan", TechniqueInfo{MinLevel: model.L2, FragileSafe: true, DefaultPorts: []int{502}})
	r := f.req()
	r.Targets = []string{"plc.example.org"}
	return r
}

func TestFragileMaintenanceWindow(t *testing.T) {
	cases := []struct {
		name string
		prep func(f *fixture)
		want model.Outcome
		rule string
	}{
		{"explicit mention, open window, responsible present", func(f *fixture) { f.fragileWindow() }, model.Allow, ""},
		{"explicit mention alone is not enough", func(f *fixture) {
			f.setMandate(func(m *model.Mandate) { m.Rules.FragileAllowed = true })
		}, model.Deny, "fragile_window_missing"},
		{"a window without the explicit mention does not lift the cap", func(f *fixture) {
			f.fragileWindow()
			f.setMandate(func(m *model.Mandate) { m.Rules.FragileAllowed = false })
		}, model.Deny, "fragile_level_cap"},
		{"window open but responsible not recorded present", func(f *fixture) {
			f.fragileWindow()
			f.store.presence = map[string][]presence{}
		}, model.Deny, "fragile_window_missing"},
		{"another person present", func(f *fixture) {
			f.fragileWindow()
			f.store.presence = map[string][]presence{}
			f.store.RecordPresence("m1", "w1", "someone-else", t0.Add(-time.Hour), t0.Add(time.Hour))
		}, model.Deny, "fragile_window_missing"},
		{"presence recorded for another window", func(f *fixture) {
			f.fragileWindow()
			f.store.presence = map[string][]presence{}
			f.store.RecordPresence("m1", "w2", "plant-manager", t0.Add(-time.Hour), t0.Add(time.Hour))
		}, model.Deny, "fragile_window_missing"},
		{"presence ended", func(f *fixture) {
			f.fragileWindow()
			f.store.presence = map[string][]presence{}
			f.store.RecordPresence("m1", "w1", "plant-manager", t0.Add(-time.Hour), t0)
		}, model.Deny, "fragile_window_missing"},
		{"window closed", func(f *fixture) {
			f.fragileWindow()
			f.clock.T = t0.Add(2 * time.Hour) // mandate still open; window ended at +1h
		}, model.Deny, "fragile_window_missing"},
		{"window not yet open", func(f *fixture) {
			f.fragileWindow()
			f.clock.T = t0.Add(-2 * time.Hour)
		}, model.Deny, "fragile_window_missing"},
		{"window covers another asset", func(f *fixture) {
			f.fragileWindow()
			f.setMandate(func(m *model.Mandate) { m.Rules.FragileWindows[0].AssetIDs = []string{"a-dom"} })
		}, model.Deny, "fragile_window_missing"},
		{"malformed window (no responsible) covers nothing", func(f *fixture) {
			f.fragileWindow()
			f.setMandate(func(m *model.Mandate) { m.Rules.FragileWindows[0].Responsible = "" })
			f.store.RecordPresence("m1", "w1", "", t0.Add(-time.Hour), t0.Add(time.Hour))
		}, model.Deny, "fragile_window_missing"},
		{"unsafe technique still refused inside the window", func(f *fixture) {
			f.fragileWindow()
			f.store.PutTechnique("net", "scan", TechniqueInfo{MinLevel: model.L2})
		}, model.Deny, "fragile_technique_unsafe"},
		{"L1 on a fragile asset needs no window", func(f *fixture) {
			f.store.PutTechnique("net", "scan", TechniqueInfo{MinLevel: model.L1, FragileSafe: true, DefaultPorts: []int{502}})
		}, model.Allow, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			r := fragileReq(f)
			c.prep(f)
			if c.name == "L1 on a fragile asset needs no window" {
				r.Level = model.L1
			}
			expect(t, f.decide(r), c.want, c.rule)
		})
	}
}

func TestFragileWithoutPresenceStoreFailsClosed(t *testing.T) {
	f := newFixture(t)
	f.fragileWindow()
	f.cfgMut = func(c *Config) { c.Presence = nil }
	f.build()
	expect(t, f.decide(fragileReq(f)), model.Deny, "fragile_window_missing")
}

func TestFragileRangeOverlappingFragileAssetNeedsWindow(t *testing.T) {
	f := newFixture(t)
	f.store.PutAsset(model.Asset{ID: "a-ot", OrgID: "org1", Kind: model.AssetIPRange, Identifier: "192.0.2.128/25", Fragile: true})
	f.setMandate(func(m *model.Mandate) { m.AssetIDs = append(m.AssetIDs, "a-ot"); m.Rules.FragileAllowed = true })
	f.store.PutTechnique("net", "scan", TechniqueInfo{MinLevel: model.L2, FragileSafe: true, DefaultPorts: []int{502}})
	r := f.req()
	r.Targets = []string{"192.0.2.0/24"}
	expect(t, f.decide(r), model.Deny, "fragile_window_missing")
}

func TestTokenNeverOutlivesMaintenanceWindow(t *testing.T) {
	f := newFixture(t)
	r := fragileReq(f)
	f.fragileWindow()
	f.setMandate(func(m *model.Mandate) { m.Rules.FragileWindows[0].NotAfter = t0.Add(time.Minute) })
	d := f.decide(r)
	if d.Outcome != model.Allow {
		t.Fatalf("setup: %v %v", d.Outcome, d.Reasons)
	}
	tok, err := f.engine.IssueToken(context.Background(), r, d)
	if err != nil {
		t.Fatal(err)
	}
	if !tok.ExpiresAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("token expires %v, want the end of the maintenance window", tok.ExpiresAt)
	}
}

// A blind test warns a client officer in the SOC's place (§12.1): the frame
// must be the one notified to the client officer, and a SOC frame does not
// serve it.
func TestBlindTestRequiresClientOfficerFrame(t *testing.T) {
	blind := func(f *fixture) { f.setMandate(func(m *model.Mandate) { m.Rules.BlindTest = true }) }
	frame := func(f *fixture, kind NotificationKind) {
		f.store.RecordCampaignNotification(model.Campaign{ID: "c1", MandateID: "m1", Techniques: []string{"pentest"},
			NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Hour)}, kind)
	}

	t.Run("SOC frame does not serve a blind test", func(t *testing.T) {
		f := newFixture(t)
		blind(f)
		frame(f, NotifySOC)
		expect(t, f.decide(l3(f, "c1")), model.Deny, "l3_deconfliction_missing")
	})
	t.Run("client-officer frame serves a blind test", func(t *testing.T) {
		f := newFixture(t)
		blind(f)
		frame(f, NotifyClientOfficer)
		expect(t, f.decide(l3(f, "c1")), model.NeedsApproval, "approval_l3")
	})
	t.Run("client-officer frame does not serve a non-blind campaign", func(t *testing.T) {
		f := newFixture(t) // BlindTest stays false
		frame(f, NotifyClientOfficer)
		expect(t, f.decide(l3(f, "c1")), model.Deny, "l3_deconfliction_missing")
	})
}

// When several fragile assets are touched, every one of them needs an open
// window with its responsible present: covering only some of them refuses the
// whole request (fail closed).
func TestFragilePartialCoverageRefused(t *testing.T) {
	f := newFixture(t)
	f.store.PutAsset(model.Asset{ID: "a-plc2", OrgID: "org1", Kind: model.AssetHost, Identifier: "plc2.example.org", Fragile: true})
	f.store.PutProof(model.OwnershipProof{AssetID: "a-plc2", Method: model.ProofDNSTXT, VerifiedAt: t0.Add(-time.Hour), ExpiresAt: t0.Add(time.Hour), Valid: true})
	f.fragileWindow() // window w1 covers a-plc only, plant-manager present
	f.setMandate(func(m *model.Mandate) { m.AssetIDs = append(m.AssetIDs, "a-plc2") })
	f.store.PutTechnique("net", "scan", TechniqueInfo{MinLevel: model.L2, FragileSafe: true, DefaultPorts: []int{502}})
	r := f.req()
	r.Targets = []string{"plc.example.org", "plc2.example.org"}
	expect(t, f.decide(r), model.Deny, "fragile_window_missing")
}

// An L3 request on a fragile asset is bound by two frames at once: the
// announced campaign dates and the maintenance window. The token never
// outlives the earlier of the two.
func TestTokenBoundedByEarlierOfFrameAndWindow(t *testing.T) {
	f := newFixture(t)
	f.store.PutTechnique("net", "pentest", TechniqueInfo{MinLevel: model.L3, FragileSafe: true, DefaultPorts: []int{502}})
	f.fragileWindow()
	// Window ends at +2 min, campaign ends earlier at +1 min; both are inside
	// the default token TTL so the frame, not the TTL, is the bound.
	f.setMandate(func(m *model.Mandate) { m.Rules.FragileWindows[0].NotAfter = t0.Add(2 * time.Minute) })
	f.store.RecordCampaignNotification(model.Campaign{ID: "c1", MandateID: "m1", Techniques: []string{"pentest"},
		NotBefore: t0.Add(-time.Hour), NotAfter: t0.Add(time.Minute)}, NotifySOC)
	r := l3(f, "c1")
	r.Technique = "pentest"
	r.Targets = []string{"plc.example.org"}
	r.Params["ports"] = "502"
	f.approve(r, "bob", false)
	d := f.decide(r)
	if d.Outcome != model.Allow {
		t.Fatalf("setup: %v %v", d.Outcome, d.Reasons)
	}
	tok, err := f.engine.IssueToken(context.Background(), r, d)
	if err != nil {
		t.Fatal(err)
	}
	if !tok.ExpiresAt.Equal(t0.Add(time.Minute)) {
		t.Fatalf("token expires %v, want the earlier campaign end", tok.ExpiresAt)
	}
}

// FuzzConductFrame stresses the core §12.4 property: an L3 request is never
// authorized (Allow or NeedsApproval) unless a valid campaign frame covers
// both the requested technique and the instant of the request. The frame
// cannot be escaped by a crafted technique name or a degenerate date window.
func FuzzConductFrame(f *testing.F) {
	f.Add("pentest", "pentest", int64(-60), int64(60))
	f.Add("PenTest", "pentest|scan", int64(-60), int64(60))
	f.Add("exploit.x", "pentest", int64(1), int64(60))
	f.Add("scan", "", int64(-60), int64(-1))
	f.Add("pentest", " PenTest ", int64(0), int64(0))
	f.Fuzz(func(t *testing.T, technique, announced string, fromMin, toMin int64) {
		// Keep the offsets well within range: no time or duration overflow.
		if fromMin < -1_000_000 || fromMin > 1_000_000 || toMin < -1_000_000 || toMin > 1_000_000 {
			return
		}
		fx := newFixture(t)
		c := model.Campaign{
			ID: "c1", MandateID: "m1", Techniques: strings.Split(announced, "|"),
			NotBefore: t0.Add(time.Duration(fromMin) * time.Minute),
			NotAfter:  t0.Add(time.Duration(toMin) * time.Minute),
		}
		fx.store.RecordCampaignNotification(c, NotifySOC)
		r := l3(fx, "c1")
		r.Technique = technique
		d := fx.decide(r)
		if d.Outcome == model.Deny {
			return
		}
		// Not denied ⇒ the frame genuinely covers this request (§12.4).
		if !c.ValidCampaign() {
			t.Fatalf("L3 %q authorized against an invalid frame %+v (%v)", technique, c, d.Reasons)
		}
		if !c.Announces(technique, c.NotBefore) {
			t.Fatalf("L3 technique %q authorized but not announced in %q (%v)", technique, announced, d.Reasons)
		}
		if t0.Before(c.NotBefore) || !t0.Before(c.NotAfter) {
			t.Fatalf("L3 %q authorized outside the announced window [%v, %v) (%v)", technique, c.NotBefore, c.NotAfter, d.Reasons)
		}
	})
}
