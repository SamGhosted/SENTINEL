// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package investigate is the investigation and overview part of the blue
// module (decision D18, palier C4): the case of one alert (its evidence,
// related events, responses, and the authorized assessments it overlaps),
// and a dashboard per organization.
//
// It reads what the other parts keep (correlator, alert store, responder,
// assessment log) and changes nothing. Opening a case shows client data to
// an operator: the caller journals it first (internal/ctl).
//
// Articulation with the red module (D21): both modules share the
// foundations of the instance (identity, keys, ledger, mandates, decision
// point, kill switch). On top of that, the authorized assessments the red
// module runs are recorded here, so that an alert raised while GHOST itself
// was assessing the same organization is annotated (deconfliction, §12.1).
// Such an alert is never hidden or downgraded: the annotation only tells the
// operator that an authorized assessment was running.
package investigate

import (
	"errors"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Assessment is one authorized assessment the red module executed.
type Assessment struct {
	RequestID string    `json:"request"`
	Org       string    `json:"org"`
	MandateID string    `json:"mandate"`
	Engine    string    `json:"engine"`
	Technique string    `json:"technique"`
	Targets   []string  `json:"targets"` // asset identifiers, as authorized
	Start     time.Time `json:"start"`
	End       time.Time `json:"end"`
	// Completed: the execution ran to its end. False: it was authorized
	// and then failed or was interrupted; it may have sent part of its
	// traffic, so it is recorded all the same.
	Completed bool `json:"completed"`
}

// Assessments is a bounded log of the red module's executions.
type Assessments struct {
	mu   sync.Mutex
	max  int
	list []Assessment // oldest first
}

// NewAssessments keeps at most max entries (default 1000).
func NewAssessments(max int) *Assessments {
	if max <= 0 {
		max = 1000
	}
	return &Assessments{max: max}
}

// Record adds an execution.
func (a *Assessments) Record(x Assessment) {
	x.Targets = append([]string(nil), x.Targets...)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.list = append(a.list, x)
	if over := len(a.list) - a.max; over > 0 {
		a.list = append([]Assessment(nil), a.list[over:]...)
	}
}

// Overlapping returns the assessments of org running in [from-grace,
// to+grace], oldest first.
func (a *Assessments) Overlapping(org string, from, to time.Time, grace time.Duration) []Assessment {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []Assessment
	for _, x := range a.list {
		if x.Org == org && !x.End.Before(from.Add(-grace)) && !x.Start.After(to.Add(grace)) {
			x.Targets = append([]string(nil), x.Targets...)
			out = append(out, x)
		}
	}
	return out
}

// AssessmentGrace extends an assessment's window on both sides when
// matching alerts: logs arrive with some delay.
const AssessmentGrace = 5 * time.Minute

// Investigator assembles cases and dashboards.
type Investigator struct {
	Correlator  *monitor.Correlator
	Alerts      *detect.Store
	Responder   *respond.Responder // optional
	Assessments *Assessments       // optional
	Collector   *monitor.Collector // optional, for the dashboard
	Detector    *detect.Engine     // optional, for the dashboard
	Guard       *respond.Guard     // optional, for the dashboard
}

// Case is the investigation view of one alert.
type Case struct {
	Alert detect.Alert `json:"alert"`
	// Evidence are the events that made the rule fire, still within the
	// correlation window; MissingEvidence counts those already gone.
	Evidence        []monitor.Event `json:"evidence"`
	MissingEvidence int             `json:"missing_evidence"`
	// Related are other recent events sharing an entity with the evidence
	// (at most MaxRelated, most recent kept).
	Related   []monitor.Event `json:"related"`
	Truncated bool            `json:"related_truncated"`
	// Entities are the entities of the evidence, with how many recent
	// events and alerts each has.
	Entities []EntitySummary `json:"entities"`
	// Responses planned for this alert.
	Responses []respond.Response `json:"responses"`
	// Assessments of the red module running for the same organization
	// around the alert (deconfliction). TargetMatch: an evidence host was
	// one of the assessment's targets.
	Assessments []AssessmentNote `json:"assessments"`
}

// EntitySummary describes one entity of a case.
type EntitySummary struct {
	Key          monitor.Key `json:"key"`
	RecentEvents int         `json:"recent_events"`
	Alerts       int         `json:"alerts"`
}

// AssessmentNote is an assessment overlapping an alert.
type AssessmentNote struct {
	Assessment
	TargetMatch bool `json:"target_match"`
}

// MaxRelated bounds the related events of a case.
const MaxRelated = 200

// ErrUnknownAlert: the alert is not (or no longer) kept.
var ErrUnknownAlert = errors.New("investigate: unknown alert (only the most recent alerts are kept)")

// Case builds the case of alert id at now.
func (iv *Investigator) Case(id string, now time.Time) (Case, error) {
	a, ok := iv.Alerts.Get(id)
	if !ok {
		return Case{}, ErrUnknownAlert
	}
	c := Case{Alert: a, Evidence: []monitor.Event{}, Related: []monitor.Event{}, Entities: []EntitySummary{},
		Responses: []respond.Response{}, Assessments: []AssessmentNote{}}
	if a.Entity.Kind != detect.EntityEngine {
		c.Evidence = iv.Correlator.Find(a.Org, a.Evidence, now)
	}
	c.MissingEvidence = len(a.Evidence) - len(c.Evidence)
	if a.Entity.Kind == detect.EntityEngine {
		c.MissingEvidence = 0
	}

	// Related events: union over the evidence, without the evidence itself.
	seen := map[uint64]bool{}
	for _, e := range c.Evidence {
		seen[e.Seq] = true
	}
	var related []monitor.Event
	keys := map[monitor.Key]bool{}
	touched := newTargetSet()
	for _, e := range c.Evidence {
		touched.add(e)
		for _, k := range monitor.Keys(e) {
			keys[k] = true
		}
		for _, r := range iv.Correlator.Related(e, now) {
			if !seen[r.Seq] {
				seen[r.Seq] = true
				related = append(related, r)
			}
		}
	}
	sort.Slice(related, func(i, j int) bool { return related[i].Seq < related[j].Seq })
	if len(related) > MaxRelated {
		related, c.Truncated = related[len(related)-MaxRelated:], true
	}
	if related != nil {
		c.Related = related
	}

	// Entity summaries, in a fixed order.
	alerts := iv.Alerts.List(0, 0)
	ks := make([]monitor.Key, 0, len(keys))
	for k := range keys {
		ks = append(ks, k)
	}
	sort.Slice(ks, func(i, j int) bool {
		if ks[i].Kind != ks[j].Kind {
			return ks[i].Kind < ks[j].Kind
		}
		return ks[i].Value < ks[j].Value
	})
	for _, k := range ks {
		s := EntitySummary{Key: k, RecentEvents: iv.Correlator.Count(k, now, 0, nil)}
		for _, x := range alerts {
			if x.Entity.Org == k.Org && string(x.Entity.Kind) == string(k.Kind) && sameValue(k, x.Entity.Value) {
				s.Alerts++
			}
		}
		c.Entities = append(c.Entities, s)
	}

	if iv.Responder != nil {
		for _, r := range iv.Responder.List("", 0) {
			if r.Alert == a.ID {
				c.Responses = append(c.Responses, r)
			}
		}
	}
	if iv.Assessments != nil {
		for _, x := range iv.Assessments.Overlapping(a.Org, a.FirstSeen, a.LastSeen, AssessmentGrace) {
			n := AssessmentNote{Assessment: x}
			for _, t := range x.Targets {
				n.TargetMatch = n.TargetMatch || touched.matches(t)
			}
			c.Assessments = append(c.Assessments, n)
		}
	}
	return c, nil
}

// targetSet holds what the evidence touched: host names and addresses
// (the host when it is one, the source and the destination).
type targetSet struct {
	names map[string]bool
	addrs []netip.Addr
}

func newTargetSet() *targetSet { return &targetSet{names: map[string]bool{}} }

func (ts *targetSet) add(e monitor.Event) {
	if a, err := netip.ParseAddr(e.Host); err == nil {
		ts.addrs = append(ts.addrs, a.Unmap())
	} else if e.Host != "" {
		ts.names[e.Host] = true
	}
	for _, a := range []netip.Addr{e.SrcIP, e.DstIP} {
		if a.IsValid() {
			ts.addrs = append(ts.addrs, a.Unmap())
		}
	}
}

// matches reports whether an assessment target, in any form the decision
// point accepts (name, address, range), covers something the evidence
// touched. Targets are normalized as the decision point does; one that does
// not normalize matches nothing.
func (ts *targetSet) matches(target string) bool {
	n, err := policy.NormalizeTarget(target)
	if err != nil {
		return false
	}
	if p, err := netip.ParsePrefix(n); err == nil {
		for _, a := range ts.addrs {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	if a, err := netip.ParseAddr(n); err == nil {
		for _, x := range ts.addrs {
			if x == a {
				return true
			}
		}
		return false
	}
	return ts.names[n]
}

// sameValue compares an entity value of the correlator with one of an
// alert: detection folds user names to lower case.
func sameValue(k monitor.Key, alertValue string) bool {
	if k.Kind == monitor.EntityUser {
		return lower(k.Value) == alertValue
	}
	return k.Value == alertValue
}
