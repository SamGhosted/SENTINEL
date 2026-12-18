// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// SilenceRule is the engine's rule for a loss of visibility: a declared
// source that delivered nothing for too long. A silent source may be a
// broken forwarder, a stopped sensor, or a monitored system whose logging
// was turned off by whoever controls it: in every case GHOST no longer sees
// it, and saying so is part of the detection (§10.1, scenario 4).
const SilenceRule = "ghost.source.silent"

// EntitySource is the entity of a silence alert: the declared source.
const EntitySource monitor.EntityKind = "source"

// DefaultSilenceAfter is how long a source may stay silent before a
// visibility-loss alert. A noisy source (a firewall) can be checked with a
// shorter delay, a quiet one (a backup system) with a longer one.
const DefaultSilenceAfter = 15 * time.Minute

// MinSilenceAfter and MaxSilenceAfter bound the administrator's choice.
const (
	MinSilenceAfter = time.Minute
	MaxSilenceAfter = 7 * 24 * time.Hour
)

func silenceRule() Rule {
	return Rule{
		ID: SilenceRule, Version: 1, Severity: SevHigh, Type: TypeMatch,
		Title:   "Loss of visibility: a declared source delivered nothing",
		Filter:  Filter{Kinds: []monitor.Kind{monitor.KindSystem}},
		GroupBy: FieldHost, Cooldown: DefaultCooldown,
	}
}

// Silence tracks, per declared source, whether its silence was already
// reported. It is safe for concurrent use.
type Silence struct {
	mu       sync.Mutex
	started  time.Time            // when watching began: a source that never sent is silent from there
	reported map[string]time.Time // source -> last batch time at the moment it was reported
}

// NewSilence starts watching at start.
func NewSilence(start time.Time) *Silence {
	return &Silence{started: start, reported: map[string]time.Time{}}
}

// Check raises one alert per source silent for longer than after (its own
// delay in perSource, else after), queued on e like every alert (journaled
// at the next Flush, before any emission). A source is reported once per
// silence: a new batch re-arms it. It returns the sources reported now.
func (s *Silence) Check(e *Engine, now time.Time, sources []monitor.SourceStats, after time.Duration, perSource map[string]time.Duration) []string {
	if after <= 0 {
		after = DefaultSilenceAfter
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for _, st := range sources {
		limit := after
		if d, ok := perSource[st.Source]; ok && d > 0 {
			limit = d
		}
		last := st.LastBatch
		if last.IsZero() {
			last = s.started
		}
		if now.Sub(last) < limit {
			delete(s.reported, st.Source) // alive (again): re-armed
			continue
		}
		if prev, ok := s.reported[st.Source]; ok && prev.Equal(st.LastBatch) {
			continue // this silence is already reported
		}
		if e.silent(st, now, last) {
			s.reported[st.Source] = st.LastBatch
			out = append(out, st.Source)
		}
	}
	return out
}

// silent queues the visibility-loss alert of one source. Like the
// saturation alert, it may exceed MaxPending: the engine must be able to
// say it is blind. The excess is bounded by the declared sources, each
// reported once per silence.
func (e *Engine) silent(st monitor.SourceStats, now, last time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := silenceRule()
	k := monitor.Key{Org: st.Org, Kind: EntitySource, Value: st.Source}
	a := Alert{
		Rule: r.ID, RuleVersion: r.Version, Title: r.Title, Severity: r.Severity,
		Org: st.Org, MandateID: st.Mandate, Entity: k, Count: 1,
		Evidence: []uint64{}, FirstSeen: last.UTC(), LastSeen: now.UTC(),
	}
	a.ID = alertID(a.Rule, a.RuleVersion, k, uint64(last.UnixNano())) // #nosec G115 -- identifier only
	e.pending = append(e.pending, a)
	return true
}
