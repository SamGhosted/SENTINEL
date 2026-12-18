// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package investigate

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
)

// Dashboard is the overview of the blue module over a period.
type Dashboard struct {
	At            time.Time               `json:"at"`
	WindowSeconds int64                   `json:"window_seconds"`
	Orgs          []OrgView               `json:"orgs"`
	Sources       []SourceHealth          `json:"sources"`
	Detection     DetectionHealth         `json:"detection"`
	Correlation   monitor.CorrelatorStats `json:"correlation"`
	Guard         respond.GuardState      `json:"response_guard"`
}

// OrgView is the overview of one organization.
type OrgView struct {
	Org                     string         `json:"org"`
	Alerts                  int            `json:"alerts"`
	BySeverity              map[string]int `json:"by_severity"`
	TopRules                []Count        `json:"top_rules"`
	TopEntities             []Count        `json:"top_entities"`
	Responses               map[string]int `json:"responses"`
	AlertsDuringAssessments int            `json:"alerts_during_assessments"`
}

// Count is one ranked item.
type Count struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// SourceHealth tells whether a source is alive and clean.
type SourceHealth struct {
	Source        string `json:"source"`
	Org           string `json:"org"`
	Accepted      uint64 `json:"accepted"`
	Rejected      uint64 `json:"rejected"`
	LastBatchAgeS int64  `json:"last_batch_age_seconds"` // -1: never
	Stale         bool   `json:"stale"`                  // nothing received for StaleAfter
}

// DetectionHealth summarizes the engine's pressure.
type DetectionHealth struct {
	Pending      int    `json:"pending"`
	Dropped      uint64 `json:"dropped"`
	Evicted      uint64 `json:"evicted"`
	EmitFailures uint64 `json:"emit_failures"`
	Saturation   int    `json:"saturation_alerts"`
}

// StaleAfter: a source that sent nothing for this long is flagged. A silent
// source may be a broken forwarder, or a monitored system taken over.
const StaleAfter = detect.DefaultSilenceAfter

// TopN bounds the ranked lists.
const TopN = 10

// Dashboard builds the overview of the alerts raised in the window before now.
func (iv *Investigator) Dashboard(now time.Time, window time.Duration) Dashboard {
	d := Dashboard{At: now.UTC(), WindowSeconds: int64(window / time.Second), Orgs: []OrgView{}, Sources: []SourceHealth{}}
	since := now.Add(-window)
	orgs := map[string]*OrgView{}
	rules := map[string]map[string]int{}
	ents := map[string]map[string]int{}
	view := func(org string) *OrgView {
		v, ok := orgs[org]
		if !ok {
			v = &OrgView{Org: org, BySeverity: map[string]int{}, Responses: map[string]int{}}
			orgs[org] = v
			rules[org], ents[org] = map[string]int{}, map[string]int{}
		}
		return v
	}
	for _, a := range iv.Alerts.List(0, 0) {
		if a.LastSeen.Before(since) || a.LastSeen.After(now) {
			continue
		}
		v := view(a.Org)
		v.Alerts++
		v.BySeverity[a.Severity.String()]++
		rules[a.Org][a.Rule]++
		ents[a.Org][string(a.Entity.Kind)+":"+a.Entity.Value]++
		if a.Rule == detect.SaturationRule {
			d.Detection.Saturation++
		}
		if iv.Assessments != nil && len(iv.Assessments.Overlapping(a.Org, a.FirstSeen, a.LastSeen, AssessmentGrace)) > 0 {
			v.AlertsDuringAssessments++
		}
	}
	if iv.Responder != nil {
		for _, r := range iv.Responder.List("", 0) {
			if r.Updated.Before(since) {
				continue
			}
			org := "(alert no longer kept)"
			if a, ok := iv.Alerts.Get(r.Alert); ok {
				org = a.Org
			}
			view(org).Responses[string(r.Status)]++
		}
	}
	for org, v := range orgs {
		v.TopRules, v.TopEntities = top(rules[org]), top(ents[org])
		d.Orgs = append(d.Orgs, *v)
	}
	sort.Slice(d.Orgs, func(i, j int) bool { return d.Orgs[i].Org < d.Orgs[j].Org })

	if iv.Collector != nil {
		for _, s := range iv.Collector.Stats() {
			h := SourceHealth{Source: s.Source, Org: s.Org, Accepted: s.Accepted, LastBatchAgeS: -1}
			for _, n := range s.Rejected {
				h.Rejected += n
			}
			if !s.LastBatch.IsZero() {
				h.LastBatchAgeS = int64(now.Sub(s.LastBatch) / time.Second)
			}
			h.Stale = s.LastBatch.IsZero() || now.Sub(s.LastBatch) > StaleAfter
			d.Sources = append(d.Sources, h)
		}
	}
	if iv.Detector != nil {
		st := iv.Detector.Stats()
		d.Detection.Pending, d.Detection.Dropped, d.Detection.Evicted, d.Detection.EmitFailures = st.Pending, st.Dropped, st.Evicted, st.EmitFailures
	}
	if iv.Correlator != nil {
		d.Correlation = iv.Correlator.Stats()
	}
	if iv.Guard != nil {
		d.Guard = iv.Guard.State()
	}
	return d
}

func top(m map[string]int) []Count {
	out := make([]Count, 0, len(m))
	for k, n := range m {
		out = append(out, Count{Name: k, Count: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Count != out[j].Count {
			return out[i].Count > out[j].Count
		}
		return out[i].Name < out[j].Name
	})
	if len(out) > TopN {
		out = out[:TopN]
	}
	return out
}

// Text renders the dashboard for a terminal. Every value comes from
// validated fields; control characters are replaced all the same, so that
// nothing a source sent can drive the terminal.
func (d Dashboard) Text() string {
	var b strings.Builder
	w := func(format string, a ...any) { b.WriteString(clean(fmt.Sprintf(format, a...)) + "\n") }
	w("GHOST blue — tableau de bord, %s, fenêtre %d min", d.At.Format(time.RFC3339), d.WindowSeconds/60)
	if d.Guard.Halted {
		w("!! ARRÊT D'URGENCE DES RÉPONSES engagé par %s depuis %s", d.Guard.By, d.Guard.Since.Format(time.RFC3339))
	}
	if len(d.Orgs) == 0 {
		w("Aucune alerte sur la période.")
	}
	for _, o := range d.Orgs {
		w("")
		w("Organisation %s : %d alerte(s) — critique %d, haute %d, moyenne %d, basse %d, info %d",
			o.Org, o.Alerts, o.BySeverity["critical"], o.BySeverity["high"], o.BySeverity["medium"], o.BySeverity["low"], o.BySeverity["info"])
		if o.AlertsDuringAssessments > 0 {
			w("  %d alerte(s) pendant une évaluation autorisée de GHOST (à vérifier, non masquées)", o.AlertsDuringAssessments)
		}
		for _, c := range o.TopRules {
			w("  règle    %-40s %d", c.Name, c.Count)
		}
		for _, c := range o.TopEntities {
			w("  entité   %-40s %d", c.Name, c.Count)
		}
		if len(o.Responses) > 0 {
			keys := make([]string, 0, len(o.Responses))
			for k := range o.Responses {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			for _, k := range keys {
				parts = append(parts, fmt.Sprintf("%s %d", k, o.Responses[k]))
			}
			w("  réponses : %s", strings.Join(parts, ", "))
		}
	}
	w("")
	for _, s := range d.Sources {
		state := "active"
		if s.Stale {
			state = "SILENCIEUSE"
		}
		w("Source %s (%s) : %s, %d accepté(s), %d refusé(s)", s.Source, s.Org, state, s.Accepted, s.Rejected)
	}
	w("Détection : %d en attente, %d perdue(s), %d état(s) évincé(s), %d alerte(s) de saturation",
		d.Detection.Pending, d.Detection.Dropped, d.Detection.Evicted, d.Detection.Saturation)
	w("Corrélation : %d entité(s), %d référence(s), %d évincée(s)", d.Correlation.Entities, d.Correlation.References, d.Correlation.EvictedEntities)
	return b.String()
}

// clean replaces control and bidirectional formatting characters, and the
// Unicode line and paragraph separators (some viewers break lines on them:
// a value could fake a dashboard line).
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c || r == 0x2028 || r == 0x2029 {
			return '�'
		}
		return r
	}, s)
}

func lower(s string) string { return strings.ToLower(s) }
