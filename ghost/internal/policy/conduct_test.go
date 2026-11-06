package policy

import (
	"context"
	"errors"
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

func TestCampaignStoreFailsClosed(t *testing.T) {
	for name, set := range map[string]func(*Config){
		"no campaign store":      func(c *Config) { c.Campaigns = nil },
		"frame of another id":    func(c *Config) { c.Campaigns = wrongFrameStore{c.Deconfliction.(*MemStore)} },
		"campaign store failure": func(c *Config) { c.Campaigns = failingFrameStore{c.Deconfliction.(*MemStore)} },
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
			f.store.PutTechnique("net", "scan", TechniqueInfo{MinLevel: model.L1, FragileSafe: true})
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
