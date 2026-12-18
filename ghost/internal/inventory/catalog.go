// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package inventory

import (
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Criticality and environment values a person may declare.
var (
	Criticalities = map[string]bool{"low": true, "medium": true, "high": true, "critical": true}
	Environments  = map[string]bool{"production": true, "staging": true, "test": true, "lab": true}
)

// Journal records a manual correction before it is applied (fail closed).
type Journal func(kind string, data map[string]string) error

// Correct applies a manual correction to a device: owner, criticality,
// environment, alias (added), or merge (the device absorbs another one
// that is the same machine). It is journaled first; nothing changes if the
// journal refuses.
func (inv *Inventory) Correct(devID, field, value, by string, at time.Time, j Journal) error {
	d := inv.Devices[devID]
	if d == nil {
		return fmt.Errorf("inventory: unknown device %q", devID)
	}
	if by == "" || j == nil {
		return errors.New("inventory: a correction needs its author and the journal")
	}
	value = strings.TrimSpace(value)
	switch field {
	case "owner", "alias":
		if value == "" || len(value) > 200 {
			return fmt.Errorf("inventory: invalid %s", field)
		}
	case "criticality":
		if !Criticalities[value] {
			return errors.New("inventory: criticality is low, medium, high or critical")
		}
	case "environment":
		if !Environments[value] {
			return errors.New("inventory: environment is production, staging, test or lab")
		}
	case "merge":
		if value == devID || inv.Devices[value] == nil {
			return errors.New("inventory: merge needs another known device")
		}
	default:
		return fmt.Errorf("inventory: field %q cannot be corrected", field)
	}
	if err := j("inventory.correct", map[string]string{"device": devID, "field": field, "value": value, "by": by}); err != nil {
		return fmt.Errorf("inventory: correction not journaled, nothing changed: %w", err)
	}
	old := ""
	switch field {
	case "owner":
		old, d.Owner = d.Owner, value
	case "criticality":
		old, d.Criticality = d.Criticality, value
	case "environment":
		old, d.Environment = d.Environment, value
	case "alias":
		d.Aliases = union(d.Aliases, []string{value})
	case "merge":
		inv.merge(devID, inv.Devices[value])
		delete(inv.Devices, value)
		d.Match = Confirmed // a person confirmed it
	}
	inv.History = append(inv.History, Change{At: at, Device: devID, What: field + " (manuel, " + by + ")", From: old, To: value})
	return nil
}

// HealthConfig bounds what counts as silent or stale.
type HealthConfig struct {
	Now          time.Time
	Silent       time.Duration // a present device unseen for longer is silent (default 7 days)
	AgentOffline time.Duration // an agent silent for longer is offline (default 1 hour)
	SourceStale  time.Duration // a source with nothing newer is stale (default 2 days)
}

// Alert kinds raised by Health.
const (
	AlertUnknown      = "asset.unknown"       // seen, but nobody declared owner and criticality
	AlertAgentOffline = "asset.agent-offline" // its agent stopped reporting
	AlertSourceStale  = "source.stale"        // a source no longer brings anything new
)

// HealthAlert is one catalogue alert.
type HealthAlert struct {
	Kind   string `json:"kind"`
	Device string `json:"device,omitempty"`
	Source string `json:"source,omitempty"`
	Detail string `json:"detail"`
}

// Health is the state of the catalogue.
type Health struct {
	Devices    int           `json:"devices"`
	Reconciled int           `json:"reconciled"` // match confirmed or probable
	Unknown    int           `json:"unknown"`    // no owner or no criticality
	Silent     int           `json:"silent"`
	Alerts     []HealthAlert `json:"alerts"`
}

// Rate returns part/total as a percentage.
func Rate(part, total int) int {
	if total == 0 {
		return 0
	}
	return part * 100 / total
}

// Health measures the catalogue and raises its alerts.
func (inv *Inventory) Health(c HealthConfig) Health {
	if c.Silent <= 0 {
		c.Silent = 7 * 24 * time.Hour
	}
	if c.AgentOffline <= 0 {
		c.AgentOffline = time.Hour
	}
	if c.SourceStale <= 0 {
		c.SourceStale = 48 * time.Hour
	}
	h := Health{}
	latest := map[string]time.Time{}
	for _, d := range inv.List() {
		h.Devices++
		if d.Match == Confirmed || d.Match == Probable {
			h.Reconciled++
		}
		if d.Owner == "" || d.Criticality == "" {
			h.Unknown++
			h.Alerts = append(h.Alerts, HealthAlert{Kind: AlertUnknown, Device: d.ID, Detail: "actif observé sans propriétaire ni criticité déclarés"})
		}
		if d.Present && c.Now.Sub(d.LastSeen) > c.Silent {
			h.Silent++
		}
		if t, ok := d.Sources["agent"]; ok && c.Now.Sub(t) > c.AgentOffline {
			h.Alerts = append(h.Alerts, HealthAlert{Kind: AlertAgentOffline, Device: d.ID, Source: "agent",
				Detail: "agent silencieux depuis " + c.Now.Sub(t).Round(time.Minute).String()})
		}
		for src, t := range d.Sources {
			if t.After(latest[src]) {
				latest[src] = t
			}
		}
	}
	var srcs []string
	for s := range latest {
		srcs = append(srcs, s)
	}
	sort.Strings(srcs)
	for _, s := range srcs {
		if age := c.Now.Sub(latest[s]); age > c.SourceStale {
			h.Alerts = append(h.Alerts, HealthAlert{Kind: AlertSourceStale, Source: s, Detail: "aucune observation nouvelle depuis " + age.Round(time.Hour).String()})
		}
	}
	return h
}
