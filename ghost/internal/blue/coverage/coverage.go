// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package coverage builds the coverage table (B14): for each asset and
// each organization, what GHOST sees and what it does not see (absent
// sources, late agents, incomplete logs). The rule that matters: an asset
// is shown as protected only when fresh telemetry about it arrived;
// anything uncertain is shown as such, never as protected.
package coverage

import (
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// States of an asset.
const (
	Protected = "protégé"     // fresh telemetry, nothing missing
	Partial   = "partiel"     // telemetry, but late, incomplete or degraded
	Blind     = "non couvert" // no telemetry, or too old
)

// Asset is one asset to cover: its identifier and the names under which
// events may designate it (host name, addresses, aliases).
type Asset struct {
	ID    string   `json:"id"`
	Label string   `json:"label"`
	Names []string `json:"-"`
}

// Source is what GHOST knows of one source (from blue.sources.health).
type Source struct {
	Source           string                      `json:"source"`
	Org              string                      `json:"org"`
	Status           string                      `json:"status"`
	Covered          bool                        `json:"covered"`
	Rejected         map[string]uint64           `json:"rejected"`
	Accepted         uint64                      `json:"accepted"`
	Connector        string                      `json:"connector,omitempty"`
	ConnectorRunning bool                        `json:"connector_running,omitempty"`
	ConnectorStopped string                      `json:"connector_stopped,omitempty"`
	Hosts            map[string]monitor.HostSeen `json:"hosts,omitempty"`
}

// Policy sets the delays.
type Policy struct {
	Fresh      time.Duration // telemetry younger than this is fresh (default 1 h)
	Stale      time.Duration // older than this, the asset is blind (default 24 h)
	AgentLate  time.Duration // heartbeat older than this: agent late (default 15 min)
	CollectLag int64         // collection lag (s) beyond which the agent is late (default 300)
	RejectRate float64       // share of rejected records meaning incomplete logs (default 0.05)
}

func (p Policy) withDefaults() Policy {
	if p.Fresh <= 0 {
		p.Fresh = time.Hour
	}
	if p.Stale <= 0 {
		p.Stale = 24 * time.Hour
	}
	if p.AgentLate <= 0 {
		p.AgentLate = 15 * time.Minute
	}
	if p.CollectLag <= 0 {
		p.CollectLag = 300
	}
	if p.RejectRate <= 0 {
		p.RejectRate = 0.05
	}
	return p
}

// Row is the coverage of one asset.
type Row struct {
	Asset     string     `json:"asset"`
	Label     string     `json:"label"`
	State     string     `json:"state"`
	Sources   []string   `json:"sources"`
	LastEvent *time.Time `json:"last_event,omitempty"`
	Agent     string     `json:"agent"` // "à jour", "en retard", "absent"
	Gaps      []string   `json:"gaps"`  // why it is not protected
}

// Table is the coverage of one organization.
type Table struct {
	Org       string         `json:"org"`
	At        time.Time      `json:"at"`
	Rows      []Row          `json:"rows"`
	Counts    map[string]int `json:"counts"`
	Unseen    []string       `json:"unseen_sources"`  // declared sources that sent nothing usable
	Unmatched []string       `json:"unmatched_hosts"` // hosts seen in events but not in the inventory
	// Linked is false when the GHOST daemon could not be read: nothing is
	// then shown as protected.
	Linked bool `json:"linked"`
}

// Build computes the table. sources nil with linked false means the
// telemetry is unknown.
func Build(org string, assets []Asset, sources []Source, linked bool, now time.Time, p Policy) Table {
	p = p.withDefaults()
	t := Table{Org: org, At: now, Rows: []Row{}, Counts: map[string]int{Protected: 0, Partial: 0, Blind: 0}, Unseen: []string{}, Unmatched: []string{}, Linked: linked}
	var mine []Source
	for _, s := range sources {
		if org == "" || s.Org == org {
			mine = append(mine, s)
		}
	}
	claimed := map[string]bool{}
	for _, a := range assets {
		r := Row{Asset: a.ID, Label: a.Label, Sources: []string{}, Agent: "absent", Gaps: []string{}}
		names := map[string]bool{}
		for _, n := range append([]string{a.ID}, a.Names...) {
			if n = strings.ToLower(strings.TrimSpace(n)); n != "" {
				names[n] = true
			}
		}
		var last, beat time.Time
		lag := int64(-1)
		degraded := []string{}
		for _, s := range mine {
			for h, seen := range s.Hosts {
				if !names[strings.ToLower(h)] {
					continue
				}
				claimed[s.Source+"\x00"+h] = true
				r.Sources = append(r.Sources, s.Source)
				if seen.LastEvent.After(last) {
					last = seen.LastEvent
				}
				if seen.Heartbeat.After(beat) {
					beat, lag = seen.Heartbeat, seen.CollectLagSeconds
				}
				if s.Connector != "" && !s.ConnectorRunning {
					degraded = append(degraded, "connecteur de "+s.Source+" arrêté")
				}
				if total := s.Accepted + sum(s.Rejected); total > 0 && float64(sum(s.Rejected))/float64(total) > p.RejectRate {
					degraded = append(degraded, "journaux incomplets : "+s.Source+" rejette une part de ses enregistrements")
				}
			}
		}
		sort.Strings(r.Sources)
		r.Sources = uniq(r.Sources)
		switch {
		case !linked:
			r.State = Blind
			r.Gaps = append(r.Gaps, "démon GHOST non relié : télémétrie inconnue")
		case last.IsZero():
			r.State = Blind
			r.Gaps = append(r.Gaps, "aucune source ne remonte d'événement pour cet actif")
		case now.Sub(last) > p.Stale:
			r.State = Blind
			r.Gaps = append(r.Gaps, "dernier événement trop ancien")
		default:
			r.State = Protected
			if now.Sub(last) > p.Fresh {
				r.State = Partial
				r.Gaps = append(r.Gaps, "télémétrie en retard")
			}
		}
		if !last.IsZero() {
			l := last
			r.LastEvent = &l
		}
		switch {
		case beat.IsZero():
			r.Agent = "absent"
		case now.Sub(beat) > p.AgentLate || lag < 0 || lag > p.CollectLag:
			r.Agent = "en retard"
			if r.State == Protected {
				r.State = Partial
			}
			r.Gaps = append(r.Gaps, "agent en retard")
		default:
			r.Agent = "à jour"
		}
		if len(degraded) > 0 && r.State == Protected {
			r.State = Partial
		}
		r.Gaps = append(r.Gaps, uniq(degraded)...)
		t.Counts[r.State]++
		t.Rows = append(t.Rows, r)
	}
	for _, s := range mine {
		if !s.Covered || len(s.Hosts) == 0 {
			t.Unseen = append(t.Unseen, s.Source)
		}
		for h := range s.Hosts {
			if !claimed[s.Source+"\x00"+h] {
				t.Unmatched = append(t.Unmatched, h)
			}
		}
	}
	sort.Strings(t.Unseen)
	sort.Strings(t.Unmatched)
	t.Unmatched = uniq(t.Unmatched)
	order := map[string]int{Blind: 0, Partial: 1, Protected: 2}
	sort.SliceStable(t.Rows, func(i, j int) bool {
		if order[t.Rows[i].State] != order[t.Rows[j].State] {
			return order[t.Rows[i].State] < order[t.Rows[j].State]
		}
		return t.Rows[i].Label < t.Rows[j].Label
	})
	return t
}

func sum(m map[string]uint64) uint64 {
	var n uint64
	for _, v := range m {
		n += v
	}
	return n
}

func uniq(l []string) []string {
	out := l[:0:0]
	seen := map[string]bool{}
	for _, v := range l {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}
