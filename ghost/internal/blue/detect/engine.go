// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package detect

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// EntityEngine is the entity of the engine's own alerts.
const EntityEngine monitor.EntityKind = "engine"

// actor of the ledger entries written by the engine.
const actor = "ghost.blue.detect"

// Engine defaults and ceilings.
const (
	DefaultMaxEntities = 50_000
	DefaultMaxPending  = 10_000
	maxCeiling         = 1_000_000
)

// Config configures an Engine.
type Config struct {
	Ruleset  Ruleset
	Journal  monitor.JournalFunc // required: alerts are journaled before emission
	Emitters []Emitter
	// MaxEntities bounds the entities tracked per rule (default 50000).
	MaxEntities int
	// MaxPending bounds the alerts waiting to be journaled (default 10000).
	MaxPending int
	// Intel holds the indicator lists of the indicator rules (D3); nil:
	// they match nothing until SetIntel.
	Intel Indicators
}

// Indicators answers whether a value of an event field is in a list of
// threat intelligence indicators. It must be safe for concurrent use and
// fast: it is asked for every event.
type Indicators interface {
	Contains(list string, f Field, v string) bool
}

// Engine evaluates the rules on each event. It implements monitor.Sink.
type Engine struct {
	cfg    Config
	intel  Indicators // guarded by mu
	rules  []*ruleState
	allow  []Allow
	sat    Rule
	digest string
	loc    *time.Location // hours of time_slot and seasonal baselines

	mu        sync.Mutex
	pending   []Alert
	satQueued int       // saturation alerts in pending
	clock     time.Time // latest reception time seen: windows never run backwards
	lastSat   time.Time
	satLoss   uint64 // losses since the last saturation alert
	stats     EngineStats

	flushMu sync.Mutex
}

type ruleState struct {
	rule     Rule
	entities map[string]*list.Element // value: *entityState
	lru      *list.List               // front = most recently active
	stats    RuleStats
}

type hit struct {
	t   time.Time
	seq uint64
}

type entityState struct {
	key       string
	hits      []hit          // threshold, sequence: most recent first-step events; spike: the current bucket's
	distinct  map[string]hit // distinct: last event per distinct value
	lastAlert time.Time
	last      time.Time
	first     time.Time // new_value, spike: when the entity was first observed

	known map[string]time.Time // new_value: value -> last seen

	// spike: current bucket and the moving baseline of past buckets.
	bucket     time.Time
	count      int
	sum        float64 // measuring rule: the bucket's total
	buckets    int64
	mean, vari float64
	season     *[48]slotBaseline // seasonal rule: one baseline per week slot
}

// slotBaseline is the baseline of one week slot of a seasonal rule.
type slotBaseline struct {
	mean, vari float64
	n          int32
}

// minSlotBuckets is how many past buckets of its week slot a seasonal rule
// needs before it may fire.
const minSlotBuckets = 2

// Bounds of the behavioural state.
const (
	// maxKnownValues bounds the values a new_value rule remembers per
	// entity; beyond, the least recently seen are forgotten.
	maxKnownValues = 1024
	// spikeAlpha weighs the latest bucket in the moving baseline (about
	// the last 20 buckets count).
	spikeAlpha = 0.1
	// maxIdleBuckets bounds the empty buckets folded into a baseline at
	// once; after a longer silence the baseline has decayed to nothing.
	maxIdleBuckets = 10_000
)

// RuleStats are the counters of one rule.
type RuleStats struct {
	Rule       string `json:"rule"`
	Matched    uint64 `json:"matched"`    // events that passed a filter of the rule
	Fired      uint64 `json:"fired"`      // alerts raised
	Suppressed uint64 `json:"suppressed"` // alerts not raised within the cooldown
	Allowed    uint64 `json:"allowed"`    // events of allowed entities
	Excluded   uint64 `json:"excluded"`   // events exempted by the rule's own exclusion (Rule.Except)
	Entities   int    `json:"entities"`
}

// EngineStats are the counters of the engine.
type EngineStats struct {
	RulesetDigest string      `json:"ruleset_digest"`
	Rules         []RuleStats `json:"rules"`
	Pending       int         `json:"pending"`
	Journaled     uint64      `json:"journaled"`
	Dropped       uint64      `json:"dropped"` // alerts not queued (pending full)
	Evicted       uint64      `json:"evicted"` // live entity states evicted
	EmitFailures  uint64      `json:"emit_failures"`
}

// NewEngine checks the configuration and the rules.
func NewEngine(cfg Config) (*Engine, error) {
	if cfg.Journal == nil {
		return nil, errors.New("detect: Journal is required")
	}
	if cfg.MaxEntities == 0 {
		cfg.MaxEntities = DefaultMaxEntities
	}
	if cfg.MaxPending == 0 {
		cfg.MaxPending = DefaultMaxPending
	}
	if cfg.MaxEntities < 1 || cfg.MaxEntities > maxCeiling || cfg.MaxPending < 1 || cfg.MaxPending > maxCeiling {
		return nil, fmt.Errorf("detect: entity and pending bounds must be between 1 and %d", maxCeiling)
	}
	e := &Engine{cfg: cfg, intel: cfg.Intel, allow: cfg.Ruleset.Allow, sat: saturationRule(), digest: cfg.Ruleset.Digest(), loc: cfg.Ruleset.Location()}
	seen := map[string]bool{}
	for _, r := range cfg.Ruleset.Rules {
		if err := r.validate(true); err != nil {
			return nil, err
		}
		if seen[r.ID] || r.ID == SaturationRule || r.ID == SilenceRule {
			return nil, fmt.Errorf("detect: rule %q declared twice or reserved", r.ID)
		}
		seen[r.ID] = true
		e.rules = append(e.rules, &ruleState{rule: r, entities: map[string]*list.Element{}, lru: list.New(), stats: RuleStats{Rule: r.ID}})
	}
	return e, nil
}

// Ruleset returns the ruleset in use (rules and allow entries): what a
// detection regression replays (palier D7).
func (e *Engine) Ruleset() Ruleset {
	rs := e.cfg.Ruleset
	return Ruleset{Rules: append([]Rule(nil), rs.Rules...), Allow: append([]Allow(nil), rs.Allow...)}
}

// Digest identifies the ruleset in use.
func (e *Engine) Digest() string { return e.digest }

// Rules returns the rules in evaluation order.
func (e *Engine) Rules() []Rule {
	out := make([]Rule, len(e.rules))
	for i, rs := range e.rules {
		out[i] = rs.rule
	}
	return out
}

// SetIntel replaces the indicator lists (a reload): the following events
// are compared with the new lists.
func (e *Engine) SetIntel(in Indicators) {
	e.mu.Lock()
	e.intel = in
	e.mu.Unlock()
}

// Observe evaluates ev against every rule. It implements monitor.Sink.
func (e *Engine) Observe(ev monitor.Event) { e.observe(ev, false) }

// Learn feeds the baselines of the behavioural rules (new_value, spike)
// with a past event, without raising anything: after a restart, the stored
// history restores what the engine had learned. Other rules ignore it
// (replaying them would raise again alerts already raised). Events must be
// given oldest first, before live ones.
func (e *Engine) Learn(ev monitor.Event) { e.observe(ev, true) }

// Baseline reports whether a rule needs a history (new_value, spike), and
// how far back.
func (r Rule) Baseline() (time.Duration, bool) {
	switch r.Type {
	case TypeNewValue:
		return r.Window, true
	case TypeSpike:
		return r.Learn, true
	}
	return 0, false
}

func (e *Engine) observe(ev monitor.Event, learning bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	// The windows run on the GHOST clock. Should the wall clock step back,
	// the engine keeps its latest time: the per-entity history stays in
	// order, so an adjusted clock cannot make events fall out of a window.
	if ev.Received.After(e.clock) {
		e.clock = ev.Received
	}
	now := e.clock
	ev.Received = now
	for _, rs := range e.rules {
		r := rs.rule
		if _, baseline := r.Baseline(); learning && !baseline {
			continue
		}
		first := r.Filter.Match(ev)
		closing := r.Type == TypeSequence && !first && r.Then.Match(ev)
		if !first && !closing {
			continue
		}
		gv, ok := e.value(ev, r.GroupBy)
		if !ok {
			continue
		}
		if r.Except != nil && r.Except.Match(ev) {
			if !learning {
				rs.stats.Excluded++
			}
			continue
		}
		var matched Field
		if r.Type == TypeIndicator {
			if matched = e.indicator(r, ev); matched == "" {
				continue
			}
		}
		if !learning {
			rs.stats.Matched++
		}
		if e.allowed(r, ev.Org, gv) {
			if !learning {
				rs.stats.Allowed++
			}
			continue
		}
		st := e.entity(rs, ev, gv, learning)
		st.last = now
		cutoff := now.Add(-r.Window)
		switch r.Type {
		case TypeMatch:
			e.fire(rs, st, ev, gv, 1, []hit{{now, ev.Seq}})
		case TypeThreshold:
			st.hits = recent(append(st.hits, hit{now, ev.Seq}), cutoff, r.Threshold)
			if len(st.hits) >= r.Threshold {
				e.fire(rs, st, ev, gv, len(st.hits), st.hits)
			}
		case TypeDistinct:
			dv, ok := e.value(ev, r.Distinct)
			if !ok {
				break
			}
			st.distinctAdd(dv, hit{now, ev.Seq}, cutoff, r.Threshold)
			if len(st.distinct) >= r.Threshold {
				e.fire(rs, st, ev, gv, len(st.distinct), st.distinctHits())
			}
		case TypeSequence:
			st.hits = recent(st.hits, cutoff, r.Threshold)
			if first {
				st.hits = recent(append(st.hits, hit{now, ev.Seq}), cutoff, r.Threshold)
			} else if len(st.hits) >= r.Threshold {
				hs := append(append([]hit(nil), st.hits...), hit{now, ev.Seq})
				if e.fire(rs, st, ev, gv, len(hs), hs) {
					st.hits = nil
				}
			}
		case TypeNewValue:
			dv, ok := e.value(ev, r.Distinct)
			if !ok {
				break
			}
			if st.first.IsZero() {
				st.first = now
			}
			seen, known := st.known[dv]
			fresh := !known || !seen.After(cutoff)
			learned := now.Sub(st.first) >= r.Learn
			st.remember(dv, now, cutoff)
			if fresh && learned && !learning {
				e.fire(rs, st, ev, gv, 1, []hit{{now, ev.Seq}})
			}
		case TypeSpike:
			if r.Measure != "" {
				n, err := strconv.ParseUint(ev.Attrs[r.Measure], 10, 64)
				if err != nil || n == 0 {
					break // nothing to add up
				}
				st.advance(now, r, e.loc)
				st.sum += float64(min(n, uint64(MaxMeasureThreshold)))
			} else {
				st.advance(now, r, e.loc)
			}
			st.count++
			if len(st.hits) < MaxEvidence {
				st.hits = append(st.hits, hit{now, ev.Seq})
			} else {
				st.hits[MaxEvidence-1] = hit{now, ev.Seq}
			}
			if spike, usual := st.spiking(r, e.loc); !learning && spike {
				if e.fire(rs, st, ev, gv, st.count, st.hits) && r.Measure != "" {
					a := &e.pending[len(e.pending)-1]
					a.Measure, a.Volume, a.Usual = r.Measure, uint64(st.sum), uint64(max(usual, 0))
				}
			}
		case TypeIndicator:
			if e.fire(rs, st, ev, gv, 1, []hit{{now, ev.Seq}}) {
				e.pending[len(e.pending)-1].Matched = matched
			}
		}
	}
}

// value reads a field of ev; time_slot is computed in the ruleset's time
// zone, from the time the source gives (bounded by the collector).
func (e *Engine) value(ev monitor.Event, f Field) (string, bool) {
	if f == FieldTimeSlot {
		t := ev.Time
		if t.IsZero() {
			t = ev.Received
		}
		return timeSlot(t, e.loc), true
	}
	return value(ev, f)
}

// indicator returns the first Lookup field of ev found in the rule's list.
func (e *Engine) indicator(r Rule, ev monitor.Event) Field {
	if e.intel == nil {
		return ""
	}
	for _, f := range r.Lookup {
		if v, ok := e.value(ev, f); ok && e.intel.Contains(r.List, f, v) {
			return f
		}
	}
	return ""
}

// remember records a value of a new_value rule; when the entity remembers
// too many, the expired ones go first, then the least recently seen.
func (st *entityState) remember(v string, now, cutoff time.Time) {
	if st.known == nil {
		st.known = map[string]time.Time{}
	}
	if _, ok := st.known[v]; !ok && len(st.known) >= maxKnownValues {
		for k, t := range st.known {
			if !t.After(cutoff) {
				delete(st.known, k)
			}
		}
		for len(st.known) >= maxKnownValues {
			var oldK string
			var old time.Time
			for k, t := range st.known {
				if old.IsZero() || t.Before(old) || (t.Equal(old) && k < oldK) {
					oldK, old = k, t
				}
			}
			delete(st.known, oldK)
		}
	}
	st.known[v] = now
}

// advance closes the buckets of a spike rule that ended before now and
// folds their amounts (and the empty ones) into the baseline: the rule's
// one baseline, or the baseline of each bucket's week slot (seasonal).
func (st *entityState) advance(now time.Time, r Rule, loc *time.Location) {
	width := r.Window
	if st.bucket.IsZero() {
		st.bucket, st.first = now, now
		if r.Seasonal {
			st.season = &[48]slotBaseline{}
		}
		return
	}
	if now.Before(st.bucket.Add(width)) {
		return
	}
	n := int64(now.Sub(st.bucket) / width)
	x := float64(st.count)
	if r.Measure != "" {
		x = st.sum
	}
	if st.season != nil {
		st.season[seasonSlot(st.bucket, loc)].fold(x)
		// Idle buckets: at most one week of them matters (each slot then
		// holds an empty bucket); a longer silence resets nothing more.
		for i := int64(1); i < n && i <= int64(7*24*time.Hour/width); i++ {
			st.season[seasonSlot(st.bucket.Add(time.Duration(i)*width), loc)].fold(0)
		}
	} else {
		st.fold(x)
		for i := int64(1); i < n && i < maxIdleBuckets; i++ {
			st.fold(0)
		}
		if n >= maxIdleBuckets {
			st.mean, st.vari = 0, 0
		}
	}
	st.buckets = min(st.buckets+n, math.MaxInt32)
	st.bucket = st.bucket.Add(time.Duration(n) * width)
	st.count, st.sum, st.hits = 0, 0, st.hits[:0]
}

// fold adds one bucket count to the exponentially weighted mean and
// variance.
func (st *entityState) fold(x float64) {
	if st.buckets == 0 && st.mean == 0 && st.vari == 0 {
		st.mean = x
		return
	}
	d := x - st.mean
	inc := spikeAlpha * d
	st.mean += inc
	st.vari = (1 - spikeAlpha) * (st.vari + d*inc)
}

// fold adds one bucket amount to a week slot's baseline (the first one
// starts it).
func (sb *slotBaseline) fold(x float64) {
	if sb.n == 0 {
		sb.mean, sb.n = x, 1
		return
	}
	d := x - sb.mean
	inc := spikeAlpha * d
	sb.mean += inc
	sb.vari = (1 - spikeAlpha) * (sb.vari + d*inc)
	if sb.n < math.MaxInt32 {
		sb.n++
	}
}

// spiking reports whether the current bucket stands out, and the usual
// amount it is compared with: enough history, at least Threshold (events,
// or units of the measure), and above the mean by Sigma deviations. The
// deviation is at least one event, or a tenth of the usual amount for a
// measure: a perfectly flat baseline must not make every extra byte an
// anomaly.
func (st *entityState) spiking(r Rule, loc *time.Location) (bool, float64) {
	if st.buckets < int64(r.Learn/r.Window) {
		return false, 0
	}
	x := float64(st.count)
	if r.Measure != "" {
		x = st.sum
	}
	if x < float64(r.Threshold) {
		return false, 0
	}
	mean, vari := st.mean, st.vari
	if st.season != nil {
		sb := st.season[seasonSlot(st.bucket, loc)]
		if sb.n < minSlotBuckets {
			return false, 0
		}
		mean, vari = sb.mean, sb.vari
	}
	floor := 1.0
	if r.Measure != "" {
		floor = math.Max(1, mean/10)
	}
	sd := math.Max(math.Sqrt(vari), floor)
	return x > mean+float64(r.Sigma)*sd, mean
}

// recent keeps the hits after cutoff, at most the last n.
func recent(h []hit, cutoff time.Time, n int) []hit {
	i := sort.Search(len(h), func(i int) bool { return h[i].t.After(cutoff) })
	h = h[i:]
	if len(h) > n {
		h = h[len(h)-n:]
	}
	return h
}

func (st *entityState) distinctAdd(v string, h hit, cutoff time.Time, n int) {
	if st.distinct == nil {
		st.distinct = map[string]hit{}
	}
	for k, x := range st.distinct {
		if !x.t.After(cutoff) {
			delete(st.distinct, k)
		}
	}
	st.distinct[v] = h
	for len(st.distinct) > n { // keep the n most recent values
		var oldK string
		var old hit
		first := true
		for k, x := range st.distinct {
			if first || x.seq < old.seq {
				oldK, old, first = k, x, false
			}
		}
		delete(st.distinct, oldK)
	}
}

func (st *entityState) distinctHits() []hit {
	out := make([]hit, 0, len(st.distinct))
	for _, h := range st.distinct {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].seq < out[j].seq })
	return out
}

func (e *Engine) allowed(r Rule, org, v string) bool {
	for _, a := range e.allow {
		if a.allows(r.ID, org, r.GroupBy, v) {
			return true
		}
	}
	return false
}

// entity returns the state of (org, value) for a rule, creating it. When the
// rule tracks too many entities, the least recently active goes; if it was
// still live, the loss is counted and, unless learning, reported
// (saturation alert).
func (e *Engine) entity(rs *ruleState, ev monitor.Event, gv string, learning bool) *entityState {
	k := ev.Org + "\x00" + gv
	if el, ok := rs.entities[k]; ok {
		rs.lru.MoveToFront(el)
		return el.Value.(*entityState)
	}
	if len(rs.entities) >= e.cfg.MaxEntities {
		back := rs.lru.Back()
		old := back.Value.(*entityState)
		// A behavioural baseline is live as long as it is useful: losing it
		// would silence the rule for its learning time.
		horizon, _ := rs.rule.Baseline()
		horizon = max(horizon, rs.rule.Window, rs.rule.cooldown())
		live := old.last.After(ev.Received.Add(-horizon))
		delete(rs.entities, old.key)
		rs.lru.Remove(back)
		if live {
			e.stats.Evicted++
			// While learning (Learn: the stored history after a restart)
			// nothing is raised: the loss is counted, not alerted on again
			// at every restart.
			if !learning {
				e.saturation(ev)
			}
		}
	}
	st := &entityState{key: k}
	rs.entities[k] = rs.lru.PushFront(st)
	return st
}

// fire raises an alert unless the entity is within its cooldown. It reports
// whether an alert was queued.
func (e *Engine) fire(rs *ruleState, st *entityState, ev monitor.Event, gv string, count int, hits []hit) bool {
	r := rs.rule
	now := hits[len(hits)-1].t
	if !st.lastAlert.IsZero() && now.Before(st.lastAlert.Add(r.cooldown())) {
		rs.stats.Suppressed++
		return false
	}
	if len(e.pending) >= e.cfg.MaxPending {
		e.stats.Dropped++
		e.saturation(ev)
		return false
	}
	a := Alert{
		Rule: r.ID, RuleVersion: r.Version, Title: r.Title, Severity: r.Severity,
		Org: ev.Org, MandateID: ev.MandateID,
		Entity: monitor.Key{Org: ev.Org, Kind: monitor.EntityKind(r.GroupBy), Value: gv},
		Count:  count, Evidence: evidence(hits), FirstSeen: hits[0].t, LastSeen: now,
		Attack: r.Attack,
	}
	a.ID = alertID(a.Rule, a.RuleVersion, a.Entity, hits[len(hits)-1].seq)
	e.pending = append(e.pending, a)
	st.lastAlert = now
	rs.stats.Fired++
	return true
}

// saturation raises the engine's own alert, at most once per cooldown. It
// may exceed MaxPending by one: the engine must be able to say it is blind.
func (e *Engine) saturation(ev monitor.Event) {
	e.satLoss++
	now := ev.Received
	if !e.lastSat.IsZero() && now.Before(e.lastSat.Add(e.sat.cooldown())) {
		return
	}
	if e.satQueued > 0 { // one is already waiting for the ledger
		return
	}
	k := monitor.Key{Org: ev.Org, Kind: EntityEngine, Value: "detect"}
	a := Alert{
		Rule: e.sat.ID, RuleVersion: e.sat.Version, Title: e.sat.Title, Severity: e.sat.Severity,
		Org: ev.Org, MandateID: ev.MandateID, Entity: k, Count: int(min(e.satLoss, uint64(MaxThreshold))), // #nosec G115 -- bounded
		Evidence: []uint64{ev.Seq}, FirstSeen: now, LastSeen: now,
	}
	a.ID = alertID(a.Rule, a.RuleVersion, k, ev.Seq)
	e.pending = append(e.pending, a)
	e.satQueued++
	e.lastSat = now
	e.satLoss = 0
}

// evidence keeps the event numbers, at most MaxEvidence: the first ones and
// the last one.
func evidence(hits []hit) []uint64 {
	out := make([]uint64, 0, min(len(hits), MaxEvidence))
	for i, h := range hits {
		if i < MaxEvidence-1 || i == len(hits)-1 {
			out = append(out, h.seq)
		}
	}
	return out
}

// Pending is the number of alerts waiting to be journaled.
func (e *Engine) Pending() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.pending)
}

// Flush journals the pending alerts, in order, and hands each one to the
// emitters once it is journaled. It stops at the first journal failure:
// that alert and the following ones stay pending (never emitted without a
// ledger entry, never lost). It returns the alerts delivered.
func (e *Engine) Flush(ctx context.Context) ([]Alert, error) {
	e.flushMu.Lock()
	defer e.flushMu.Unlock()
	var delivered []Alert
	for {
		e.mu.Lock()
		if len(e.pending) == 0 {
			e.mu.Unlock()
			return delivered, nil
		}
		a := e.pending[0]
		e.mu.Unlock()
		if err := e.cfg.Journal(ctx, JournalAlert, a.MandateID, actor, a.journalData()); err != nil {
			return delivered, fmt.Errorf("detect: alert not journaled, kept pending: %w", err)
		}
		e.mu.Lock()
		e.pending = e.pending[1:]
		if a.Rule == SaturationRule {
			e.satQueued--
		}
		e.stats.Journaled++
		e.mu.Unlock()
		for _, em := range e.cfg.Emitters {
			if err := em.Emit(ctx, a); err != nil {
				e.mu.Lock()
				e.stats.EmitFailures++
				e.mu.Unlock()
			}
		}
		delivered = append(delivered, a)
	}
}

// Stats returns the counters.
func (e *Engine) Stats() EngineStats {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.stats
	s.RulesetDigest = e.digest
	s.Pending = len(e.pending)
	s.Rules = make([]RuleStats, len(e.rules))
	for i, rs := range e.rules {
		s.Rules[i] = rs.stats
		s.Rules[i].Entities = len(rs.entities)
	}
	return s
}
