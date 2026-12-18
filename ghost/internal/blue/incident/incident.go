// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package incident groups the alerts of the blue module into incidents
// (B17): alerts of one organization whose evidence shares an entity
// (account, host, address) within a time window are one incident, across
// domains (identity, endpoint, network, cloud, mail, application). The
// original alerts are never hidden: an incident lists every alert it
// covers, including those a suppression applied to. Suppressions are
// versioned and each application is journaled before it takes effect.
package incident

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Domain is the area an alert comes from.
type Domain string

const (
	Identity    Domain = "identity"
	Endpoint    Domain = "endpoint"
	Network     Domain = "network"
	Cloud       Domain = "cloud"
	Mail        Domain = "mail"
	Application Domain = "application"
	Other       Domain = "other"
)

// DomainOf classifies a rule by its identifier.
func DomainOf(rule string) Domain {
	p, _, _ := strings.Cut(rule, ".")
	switch p {
	case "auth", "account", "identity", "entra":
		return Identity
	case "agent", "file", "audit", "process", "edr":
		return Endpoint
	case "network", "dns", "firewall", "vpn", "proxy":
		return Network
	case "cloud", "aws", "azure", "gcp", "k8s":
		return Cloud
	case "mail", "m365":
		return Mail
	case "web", "app", "api":
		return Application
	}
	return Other
}

// Input is one alert with the events of its evidence.
type Input struct {
	Alert  detect.Alert
	Events []monitor.Event
}

// Suppression lowers the noise of a known benign pattern: matching alerts
// stay in their incident (Suppressed) but do not open or extend one.
type Suppression struct {
	ID     string       `json:"id"`
	Rule   string       `json:"rule"`
	Entity *monitor.Key `json:"entity,omitempty"` // nil: every entity
	Reason string       `json:"reason"`
	By     string       `json:"by"`
	Until  time.Time    `json:"until"`
}

// Suppressions is the versioned set in use.
type Suppressions struct {
	Version int           `json:"version"`
	Items   []Suppression `json:"items"`
}

// Digest identifies the set, recorded with each application.
func (s Suppressions) Digest() string {
	b, _ := json.Marshal(s)
	d := sha256.Sum256(b)
	return hex.EncodeToString(d[:8])
}

func (s Suppressions) validate() error {
	for _, it := range s.Items {
		if it.ID == "" || it.Rule == "" || it.Reason == "" || it.By == "" || it.Until.IsZero() {
			return fmt.Errorf("incident: suppression %q needs id, rule, reason, by and until", it.ID)
		}
	}
	return nil
}

// Incident is a group of alerts.
type Incident struct {
	ID         string        `json:"id"`
	Org        string        `json:"org"`
	Severity   string        `json:"severity"`
	Alerts     []string      `json:"alerts"`
	Suppressed []string      `json:"suppressed,omitempty"`
	Rules      []string      `json:"rules"`
	Domains    []Domain      `json:"domains"`
	Entities   []monitor.Key `json:"entities"`
	Attack     []string      `json:"attack,omitempty"`
	First      time.Time     `json:"first"`
	Last       time.Time     `json:"last"`
}

// JournalSuppressed is the ledger kind of a suppression applied.
const JournalSuppressed = "blue.incident.suppressed"

// Grouper builds incidents.
type Grouper struct {
	Window   time.Duration // alerts further apart than this are not joined (default 1 h)
	Suppress Suppressions
	Journal  monitor.JournalFunc // required when Suppress has items
	Now      func() time.Time
}

var sevRank = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

// keys are the entities an alert is about: its own entity and those of its
// evidence. A sensor reporting network flows is not an entity of them.
func keys(in Input) []monitor.Key {
	seen := map[monitor.Key]bool{}
	var out []monitor.Key
	add := func(k monitor.Key) {
		if k.Value != "" && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	add(in.Alert.Entity)
	for _, ev := range in.Events {
		for _, k := range monitor.Keys(ev) {
			if k.Kind == monitor.EntityHost && ev.Kind == monitor.KindNetwork {
				continue
			}
			add(k)
		}
	}
	return out
}

func (g Grouper) suppressed(in Input, now time.Time) *Suppression {
	for i, s := range g.Suppress.Items {
		if s.Rule != in.Alert.Rule || !now.Before(s.Until) {
			continue
		}
		if s.Entity == nil || *s.Entity == in.Alert.Entity {
			return &g.Suppress.Items[i]
		}
	}
	return nil
}

// Group returns the incidents of in, oldest first.
func (g Grouper) Group(ctx context.Context, in []Input) ([]Incident, error) {
	if err := g.Suppress.validate(); err != nil {
		return nil, err
	}
	if len(g.Suppress.Items) > 0 && g.Journal == nil {
		return nil, errors.New("incident: suppressions need a journal")
	}
	win := g.Window
	if win <= 0 {
		win = time.Hour
	}
	now := time.Now()
	if g.Now != nil {
		now = g.Now()
	}
	sort.SliceStable(in, func(i, j int) bool { return in[i].Alert.FirstSeen.Before(in[j].Alert.FirstSeen) })
	parent := make([]int, len(in))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(i int) int {
		if parent[i] != i {
			parent[i] = find(parent[i])
		}
		return parent[i]
	}
	sup := make([]*Suppression, len(in))
	for i := range in {
		sup[i] = g.suppressed(in[i], now)
		if sup[i] != nil {
			s := sup[i]
			if err := g.Journal(ctx, JournalSuppressed, "", s.By, map[string]string{
				"alert": in[i].Alert.ID, "rule": s.Rule, "suppression": s.ID,
				"set_version": fmt.Sprint(g.Suppress.Version), "set_digest": g.Suppress.Digest()}); err != nil {
				return nil, err // fail closed: no journal, no suppression
			}
		}
	}
	// Join alerts sharing an entity within the window; a suppressed alert
	// joins an incident but cannot bridge two.
	last := map[monitor.Key]int{}
	for i := range in {
		joined := false
		for _, k := range keys(in[i]) {
			if j, ok := last[k]; ok && in[i].Alert.FirstSeen.Sub(in[j].Alert.LastSeen) <= win && (sup[i] == nil || !joined) {
				parent[find(i)] = find(j)
				joined = true
			}
			if sup[i] == nil {
				last[k] = i
			}
		}
	}
	groups := map[int]*Incident{}
	var order []int
	for i, x := range in {
		r := find(i)
		inc, ok := groups[r]
		if !ok {
			inc = &Incident{Org: x.Alert.Org, First: x.Alert.FirstSeen}
			groups[r] = inc
			order = append(order, r)
		}
		if sup[i] != nil {
			inc.Suppressed = append(inc.Suppressed, x.Alert.ID)
		}
		inc.Alerts = append(inc.Alerts, x.Alert.ID)
		inc.Rules = appendU(inc.Rules, x.Alert.Rule)
		inc.Domains = appendU(inc.Domains, DomainOf(x.Alert.Rule))
		inc.Attack = appendU(inc.Attack, x.Alert.Attack...)
		for _, k := range keys(x) {
			inc.Entities = appendU(inc.Entities, k)
		}
		if x.Alert.LastSeen.After(inc.Last) {
			inc.Last = x.Alert.LastSeen
		}
		if sup[i] == nil && sevRank[x.Alert.Severity.String()] > sevRank[inc.Severity] {
			inc.Severity = x.Alert.Severity.String()
		}
	}
	out := make([]Incident, 0, len(order))
	for _, r := range order {
		inc := groups[r]
		if len(inc.Suppressed) == len(inc.Alerts) {
			inc.Severity = "low"
		}
		d := sha256.Sum256([]byte(inc.Org + "\x00" + inc.Alerts[0]))
		inc.ID = "inc-" + hex.EncodeToString(d[:6])
		out = append(out, *inc)
	}
	return out, nil
}

func appendU[T comparable](s []T, vs ...T) []T {
	for _, v := range vs {
		dup := false
		for _, x := range s {
			dup = dup || x == v
		}
		if !dup {
			s = append(s, v)
		}
	}
	return s
}
