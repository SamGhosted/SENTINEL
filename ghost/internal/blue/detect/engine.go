package detect

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"sort"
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
}

// Engine evaluates the rules on each event. It implements monitor.Sink.
type Engine struct {
	cfg    Config
	rules  []*ruleState
	allow  []Allow
	sat    Rule
	digest string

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
	hits      []hit          // threshold, sequence: most recent first-step events
	distinct  map[string]hit // distinct: last event per distinct value
	lastAlert time.Time
	last      time.Time
}

// RuleStats are the counters of one rule.
type RuleStats struct {
	Rule       string `json:"rule"`
	Matched    uint64 `json:"matched"`    // events that passed a filter of the rule
	Fired      uint64 `json:"fired"`      // alerts raised
	Suppressed uint64 `json:"suppressed"` // alerts not raised within the cooldown
	Allowed    uint64 `json:"allowed"`    // events of allowed entities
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
	e := &Engine{cfg: cfg, allow: cfg.Ruleset.Allow, sat: saturationRule(), digest: cfg.Ruleset.Digest()}
	seen := map[string]bool{}
	for _, r := range cfg.Ruleset.Rules {
		if err := r.validate(true); err != nil {
			return nil, err
		}
		if seen[r.ID] || r.ID == SaturationRule {
			return nil, fmt.Errorf("detect: rule %q declared twice or reserved", r.ID)
		}
		seen[r.ID] = true
		e.rules = append(e.rules, &ruleState{rule: r, entities: map[string]*list.Element{}, lru: list.New(), stats: RuleStats{Rule: r.ID}})
	}
	return e, nil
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

// Observe evaluates ev against every rule. It implements monitor.Sink.
func (e *Engine) Observe(ev monitor.Event) {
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
		first := r.Filter.Match(ev)
		closing := r.Type == TypeSequence && !first && r.Then.Match(ev)
		if !first && !closing {
			continue
		}
		gv, ok := value(ev, r.GroupBy)
		if !ok {
			continue
		}
		rs.stats.Matched++
		if e.allowed(r, ev.Org, gv) {
			rs.stats.Allowed++
			continue
		}
		st := e.entity(rs, ev, gv)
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
			dv, ok := value(ev, r.Distinct)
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
		}
	}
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
// still live, the loss is counted and reported (saturation alert).
func (e *Engine) entity(rs *ruleState, ev monitor.Event, gv string) *entityState {
	k := ev.Org + "\x00" + gv
	if el, ok := rs.entities[k]; ok {
		rs.lru.MoveToFront(el)
		return el.Value.(*entityState)
	}
	if len(rs.entities) >= e.cfg.MaxEntities {
		back := rs.lru.Back()
		old := back.Value.(*entityState)
		live := old.last.After(ev.Received.Add(-rs.rule.Window)) || old.last.After(ev.Received.Add(-rs.rule.cooldown()))
		delete(rs.entities, old.key)
		rs.lru.Remove(back)
		if live {
			e.stats.Evicted++
			e.saturation(ev)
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
