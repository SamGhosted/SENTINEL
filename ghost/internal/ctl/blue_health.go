// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Source health (A4): what GHOST sees of each declared source, and what it
// does not see. For every source: the last event received, the delay the
// administrator expects between two (the silence delay), the lag, the
// rate, what was refused or set aside, and the connector's errors. The
// counters are kept on disk (DATA/blue-health.json) and survive restarts:
// a restart neither resets a source's history nor hides its silence. A
// source beyond its delay is "silent" (and alerted, rule ghost.source.silent);
// one that never delivered is "never": neither is ever shown as covered.

// OpBlueSourcesHealth returns the health of the sources.
const OpBlueSourcesHealth = "blue.sources.health"

// Health states.
const (
	HealthOK     = "ok"     // delivered within half its delay
	HealthLate   = "late"   // past half its delay: watch it
	HealthSilent = "silent" // past its delay: GHOST no longer sees it
	HealthNever  = "never"  // nothing received since it was declared
)

// rateWindow is the period the rate is measured over.
const rateWindow = 15 * time.Minute

// SourceHealth is one source's health.
type SourceHealth struct {
	Source          string            `json:"source"`
	Org             string            `json:"org"`
	Mandate         string            `json:"mandate"`
	Status          string            `json:"status"`
	Covered         bool              `json:"covered"`
	LastEvent       *time.Time        `json:"last_event,omitempty"`
	ExpectedSeconds int64             `json:"expected_seconds"`
	LagSeconds      int64             `json:"lag_seconds,omitempty"`
	RatePerMinute   float64           `json:"rate_per_minute"`
	Received        uint64            `json:"received"`
	Accepted        uint64            `json:"accepted"`
	Rejected        map[string]uint64 `json:"rejected"`
	BatchesRefused  uint64            `json:"batches_refused"`
	Quarantined     int               `json:"quarantined"`
	// Connector, when one feeds the source: its kind, whether it runs,
	// why it stopped, and its errors (bad senders, records too long or
	// dropped, unreadable records, poll and position errors).
	Connector        string `json:"connector,omitempty"`
	ConnectorRunning bool   `json:"connector_running,omitempty"`
	ConnectorStopped string `json:"connector_stopped,omitempty"`
	ConnectorErrors  uint64 `json:"connector_errors,omitempty"`
	// Hosts is the telemetry of each host this run (coverage, B14).
	Hosts map[string]monitor.HostSeen `json:"hosts,omitempty"`
	// Since is when the counters started (first start of the instance
	// with this data directory).
	Since time.Time `json:"since"`
}

// SourcesHealth is the answer of blue.sources.health.
type SourcesHealth struct {
	At      time.Time      `json:"at"`
	Sources []SourceHealth `json:"sources"`
	// Blind counts the sources not covered (silent or never seen).
	Blind int `json:"blind"`
}

type healthTotals struct {
	Received       uint64            `json:"received"`
	Accepted       uint64            `json:"accepted"`
	Rejected       map[string]uint64 `json:"rejected"`
	BatchesRefused uint64            `json:"batches_refused"`
	LastEvent      time.Time         `json:"last_event,omitzero"`
}

type healthFile struct {
	Since   time.Time               `json:"since"`
	Sources map[string]healthTotals `json:"sources"`
}

type rateSample struct {
	at       time.Time
	accepted uint64
}

// healthBook keeps the counters of previous runs (base) and adds those of
// this run (the collector's, which start at zero).
type healthBook struct {
	mu      sync.Mutex
	path    string
	since   time.Time
	base    map[string]healthTotals
	samples map[string][]rateSample
}

func openHealth(path string, now time.Time) (*healthBook, error) {
	h := &healthBook{path: path, since: now, base: map[string]healthTotals{}, samples: map[string][]rateSample{}}
	raw, err := os.ReadFile(path) // #nosec G304 -- inside the data directory
	if errors.Is(err, os.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return nil, err
	}
	var f healthFile
	if err := json.Unmarshal(raw, &f); err != nil {
		// A damaged record is set aside (kept for review), not fatal: the
		// monitoring itself does not depend on it; the history restarts.
		_ = os.Rename(path, path+".damaged-"+now.UTC().Format("20060102T150405"))
		return h, nil
	}
	if !f.Since.IsZero() {
		h.since = f.Since
	}
	for k, v := range f.Sources {
		h.base[k] = v
	}
	return h, nil
}

// priorLast is the last event of each source before this run.
func (h *healthBook) priorLast() map[string]time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]time.Time{}
	for k, v := range h.base {
		if !v.LastEvent.IsZero() {
			out[k] = v.LastEvent
		}
	}
	return out
}

// totals adds this run's counters to the base.
func (h *healthBook) totals(live []monitor.SourceStats) map[string]healthTotals {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := map[string]healthTotals{}
	for k, v := range h.base {
		out[k] = v
	}
	for _, st := range live {
		t := out[st.Source]
		rej := map[string]uint64{}
		for r, n := range t.Rejected {
			rej[r] = n
		}
		for r, n := range st.Rejected {
			rej[string(r)] += n
		}
		t.Received += st.Received
		t.Accepted += st.Accepted
		t.BatchesRefused += st.BatchesRefused
		t.Rejected = rej
		if st.LastBatch.After(t.LastEvent) {
			t.LastEvent = st.LastBatch
		}
		out[st.Source] = t
	}
	return out
}

// sample records the accepted total of each source, for the rate.
func (h *healthBook) sample(now time.Time, totals map[string]healthTotals) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for src, t := range totals {
		s := append(h.samples[src], rateSample{at: now, accepted: t.Accepted})
		for len(s) > 1 && now.Sub(s[0].at) > rateWindow {
			s = s[1:]
		}
		h.samples[src] = s
	}
}

func (h *healthBook) rate(src string, now time.Time, accepted uint64) float64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.samples[src]
	if len(s) == 0 {
		return 0
	}
	first := s[0]
	mins := now.Sub(first.at).Minutes()
	if mins < 0.5 || accepted < first.accepted {
		return 0
	}
	return float64(accepted-first.accepted) / mins
}

// save writes the totals (new file, synced, renamed).
func (h *healthBook) save(totals map[string]healthTotals) error {
	h.mu.Lock()
	since := h.since
	h.mu.Unlock()
	raw, err := json.MarshalIndent(healthFile{Since: since, Sources: totals}, "", " ")
	if err != nil {
		return err
	}
	tmp := h.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- GHOST's own data directory
	if err != nil {
		return err
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, h.path)
}

func healthPath(dataDir string) string { return filepath.Join(dataDir, "blue-health.json") }

// RecordHealth samples the rates and saves the counters (every minute, with
// the silence check, and at shutdown).
func (s *Server) RecordHealth() error {
	if s.blue == nil || s.health == nil {
		return nil
	}
	totals := s.health.totals(s.blue.Collector.Stats())
	s.health.sample(s.clock.Now().UTC(), totals)
	return s.health.save(totals)
}

// sourcesHealth computes the health of the sources the caller may read.
func (s *Server) sourcesHealth(ctx context.Context, who string) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	now := s.clock.Now().UTC()
	live := mon.Collector.Stats()
	totals := s.health.totals(live)
	conns := map[string]ConnectorStatus{}
	for _, c := range s.connectorStatus() {
		conns[c.Source] = c
	}
	orgs := s.readableOrgs(who)
	out := SourcesHealth{At: now, Sources: []SourceHealth{}}
	for _, st := range live {
		if orgs != nil && !orgs[st.Org] {
			continue
		}
		t := totals[st.Source]
		delay := mon.SilenceDelay(st.Source)
		h := SourceHealth{Source: st.Source, Org: st.Org, Mandate: st.Mandate, ExpectedSeconds: int64(delay / time.Second),
			Received: t.Received, Accepted: t.Accepted, Rejected: t.Rejected, BatchesRefused: t.BatchesRefused,
			RatePerMinute: s.health.rate(st.Source, now, t.Accepted), Since: s.health.since, Hosts: st.Hosts}
		if h.Rejected == nil {
			h.Rejected = map[string]uint64{}
		}
		if q, ok := mon.Collector.Quarantine(st.Source); ok {
			h.Quarantined = len(q.Records)
		}
		if t.LastEvent.IsZero() {
			h.Status = HealthNever
		} else {
			last := t.LastEvent
			h.LastEvent = &last
			lag := now.Sub(last)
			h.LagSeconds = int64(lag / time.Second)
			switch {
			case lag >= delay:
				h.Status = HealthSilent
			case lag >= delay/2:
				h.Status = HealthLate
			default:
				h.Status = HealthOK
			}
		}
		h.Covered = h.Status == HealthOK || h.Status == HealthLate
		if c, ok := conns[st.Source]; ok {
			h.Connector, h.ConnectorRunning, h.ConnectorStopped = string(c.Kind), c.Running, c.Stopped
			h.ConnectorErrors = c.Stats.Unread + c.Stats.DroppedFull + c.Stats.RefusedSender + c.Stats.TooLong + c.PollErrors + c.PositionErrors
			if !c.Running {
				h.Covered = false // a stopped connector feeds nothing, whatever arrived before
			}
		}
		if !h.Covered {
			out.Blind++
		}
		out.Sources = append(out.Sources, h)
	}
	sort.Slice(out.Sources, func(i, j int) bool {
		// The blind ones first.
		if out.Sources[i].Covered != out.Sources[j].Covered {
			return !out.Sources[i].Covered
		}
		return strings.Compare(out.Sources[i].Source, out.Sources[j].Source) < 0
	})
	return out, nil
}
