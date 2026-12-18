// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package monitor

import (
	"container/list"
	"errors"
	"sort"
	"sync"
	"time"
)

// EntityKind is a dimension events are correlated on.
type EntityKind string

const (
	EntityHost  EntityKind = "host"
	EntityUser  EntityKind = "user"
	EntitySrcIP EntityKind = "src_ip"
	EntityDstIP EntityKind = "dst_ip"
	// EntityDomain is a DNS name (alerts grouped by domain, B26); events
	// are not correlated on it.
	EntityDomain EntityKind = "domain"
	// EntityFile is a file's SHA-256 (alerts grouped by file, B25).
	EntityFile EntityKind = "sha256"
	// EntityKey is an API or access key identifier (B26).
	EntityKey EntityKind = "key_id"
)

// Key identifies an entity within one organization: events of two
// organizations are never correlated together.
type Key struct {
	Org   string     `json:"org"`
	Kind  EntityKind `json:"kind"`
	Value string     `json:"value"`
}

// Keys returns the entities an event is about, in a fixed order.
func Keys(ev Event) []Key {
	ks := []Key{{Org: ev.Org, Kind: EntityHost, Value: ev.Host}}
	if ev.User != "" {
		ks = append(ks, Key{Org: ev.Org, Kind: EntityUser, Value: ev.User})
	}
	if ev.SrcIP.IsValid() {
		ks = append(ks, Key{Org: ev.Org, Kind: EntitySrcIP, Value: ev.SrcIP.String()})
	}
	if ev.DstIP.IsValid() {
		ks = append(ks, Key{Org: ev.Org, Kind: EntityDstIP, Value: ev.DstIP.String()})
	}
	return ks
}

// CorrelatorConfig bounds the correlator. Zero fields take the defaults.
type CorrelatorConfig struct {
	Window    time.Duration // how long events stay correlated (default 15 min, at most 24 h)
	MaxPerKey int           // events kept per entity (default 1024, at most 65536)
	MaxKeys   int           // entities tracked (default 100000, at most 1000000)
	// MaxRefs bounds the event references kept across all entities
	// (default 500000, at most 10000000): the memory of the correlator
	// stays bounded whatever the sources send.
	MaxRefs int
	// MaxBytes bounds the estimated memory held by the event references
	// (default 256 MiB, at most 8 GiB). References are bounded in number by
	// MaxRefs, but a reference can be up to a record's size: without this
	// budget, large events would make the bound in bytes far above what an
	// instance can hold. An event referenced by several entities is counted
	// once per reference (an upper bound).
	MaxBytes int64
}

// Correlator defaults and ceilings.
const (
	DefaultWindow    = 15 * time.Minute
	MaxWindow        = 24 * time.Hour
	DefaultMaxPerKey = 1024
	DefaultMaxKeys   = 100_000
	DefaultMaxRefs   = 500_000
	DefaultMaxBytes  = 256 << 20
	MaxBytesCeiling  = 8 << 30
)

// Correlator indexes recent events by entity, on the GHOST clock (Received).
// Memory is bounded: expired events are dropped as their entity is updated;
// per entity, the oldest events beyond MaxPerKey are dropped; beyond MaxKeys
// entities, expired ones go first, then the least recently active; beyond
// MaxRefs references in all, the least recently active entities go. Losses
// of live data are counted (Stats), so that pressure, which an unauthorized
// actor could create on purpose to push an entity out, is visible rather
// than silent.
type Correlator struct {
	cfg CorrelatorConfig

	mu      sync.Mutex
	entries map[Key]*list.Element // value: *entity
	lru     *list.List            // front = most recently active
	refs    int                   // event references held by all entities
	bytes   int64                 // estimated size of those references
	stats   CorrelatorStats
}

type entity struct {
	key    Key
	events []*Event // Seq order
	last   time.Time
}

// CorrelatorStats are the correlator's counters.
type CorrelatorStats struct {
	Entities        int    `json:"entities"`
	References      int    `json:"references"`
	Bytes           int64  `json:"bytes"` // estimated memory of the references
	Observed        uint64 `json:"observed"`
	EvictedEntities uint64 `json:"evicted_entities"` // active entities pushed out by MaxKeys, MaxRefs or MaxBytes
	DroppedEvents   uint64 `json:"dropped_events"`   // events pushed out by MaxPerKey
}

// NewCorrelator checks cfg and applies the defaults.
func NewCorrelator(cfg CorrelatorConfig) (*Correlator, error) {
	if cfg.Window == 0 {
		cfg.Window = DefaultWindow
	}
	if cfg.MaxPerKey == 0 {
		cfg.MaxPerKey = DefaultMaxPerKey
	}
	if cfg.MaxKeys == 0 {
		cfg.MaxKeys = DefaultMaxKeys
	}
	if cfg.MaxRefs == 0 {
		cfg.MaxRefs = DefaultMaxRefs
	}
	if cfg.MaxBytes == 0 {
		cfg.MaxBytes = DefaultMaxBytes
	}
	switch {
	case cfg.Window < time.Second || cfg.Window > MaxWindow:
		return nil, errors.New("monitor: correlation window must be between 1 s and 24 h")
	case cfg.MaxPerKey < 1 || cfg.MaxPerKey > 65536:
		return nil, errors.New("monitor: events per entity must be between 1 and 65536")
	case cfg.MaxKeys < 1 || cfg.MaxKeys > 1_000_000:
		return nil, errors.New("monitor: entities must be between 1 and 1000000")
	case cfg.MaxRefs < cfg.MaxPerKey || cfg.MaxRefs > 10_000_000:
		return nil, errors.New("monitor: event references must be between the events per entity and 10000000")
	case cfg.MaxBytes < 1 || cfg.MaxBytes > MaxBytesCeiling:
		return nil, errors.New("monitor: correlation memory must be positive and at most 8 GiB")
	}
	return &Correlator{cfg: cfg, entries: map[Key]*list.Element{}, lru: list.New()}, nil
}

// Window is the configured correlation window.
func (c *Correlator) Window() time.Duration { return c.cfg.Window }

// Observe indexes ev under each of its entities. It implements Sink.
func (c *Correlator) Observe(ev Event) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.stats.Observed++
	ev.Attrs = cloneAttrs(ev.Attrs) // the caller keeps its own map
	p := &ev
	size := eventSize(&ev)
	now := ev.Received
	for _, k := range Keys(ev) {
		el, ok := c.entries[k]
		if !ok {
			c.makeRoom(now)
			el = c.lru.PushFront(&entity{key: k})
			c.entries[k] = el
		} else {
			c.lru.MoveToFront(el)
		}
		e := el.Value.(*entity)
		// Expired events of this entity go first; they are no loss.
		cutoff := now.Add(-c.cfg.Window)
		if i := sort.Search(len(e.events), func(i int) bool { return e.events[i].Received.After(cutoff) }); i > 0 {
			c.drop(e, i)
		}
		e.events = append(e.events, p)
		c.refs++
		c.bytes += size
		if over := len(e.events) - c.cfg.MaxPerKey; over > 0 {
			c.drop(e, over)
			c.stats.DroppedEvents += uint64(over) // #nosec G115 -- over > 0
		}
		e.last = now
	}
	for (c.refs > c.cfg.MaxRefs || c.bytes > c.cfg.MaxBytes) && c.lru.Len() > 0 {
		c.remove(c.lru.Back())
		c.stats.EvictedEntities++
	}
}

// makeRoom frees one slot when the table is full: expired entities first,
// then the least recently active one.
func (c *Correlator) makeRoom(now time.Time) {
	if len(c.entries) < c.cfg.MaxKeys {
		return
	}
	cutoff := now.Add(-c.cfg.Window)
	for el := c.lru.Back(); el != nil && len(c.entries) >= c.cfg.MaxKeys; {
		prev := el.Prev()
		if e := el.Value.(*entity); !e.last.After(cutoff) {
			c.remove(el)
		}
		el = prev
	}
	if len(c.entries) >= c.cfg.MaxKeys {
		c.remove(c.lru.Back())
		c.stats.EvictedEntities++
	}
}

// drop forgets the n oldest events of e. Their slots are cleared so that
// the backing array does not keep them reachable.
func (c *Correlator) drop(e *entity, n int) {
	for i, old := range e.events[:n] {
		c.bytes -= eventSize(old)
		e.events[i] = nil
	}
	c.refs -= n
	e.events = e.events[n:]
}

func (c *Correlator) remove(el *list.Element) {
	e := el.Value.(*entity)
	for _, old := range e.events {
		c.bytes -= eventSize(old)
	}
	c.refs -= len(e.events)
	delete(c.entries, e.key)
	c.lru.Remove(el)
}

// within returns the events of k received in (now-window, now], oldest first.
func (c *Correlator) within(k Key, now time.Time, window time.Duration) []*Event {
	if window <= 0 || window > c.cfg.Window {
		window = c.cfg.Window
	}
	el, ok := c.entries[k]
	if !ok {
		return nil
	}
	evs := el.Value.(*entity).events
	cutoff := now.Add(-window)
	i := sort.Search(len(evs), func(i int) bool { return evs[i].Received.After(cutoff) })
	var out []*Event
	for _, e := range evs[i:] {
		if !e.Received.After(now) {
			out = append(out, e)
		}
	}
	return out
}

// Recent returns copies of the events of k received within the window
// before now, oldest first.
func (c *Correlator) Recent(k Key, now time.Time) []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	return copies(c.within(k, now, c.cfg.Window))
}

// Count returns how many events of k received within window before now
// match (all of them when match is nil). A window of zero, negative, or
// longer than the configured one uses the configured one.
func (c *Correlator) Count(k Key, now time.Time, window time.Duration, match func(Event) bool) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, e := range c.within(k, now, window) {
		if match == nil || match(*e) {
			n++
		}
	}
	return n
}

// Find returns the events of org with the given numbers that are still
// within the window before now, in Seq order. It scans the index: it is
// meant for an operator's investigation, not for the event path. Events
// already out of the window are simply absent.
func (c *Correlator) Find(org string, seqs []uint64, now time.Time) []Event {
	want := make(map[uint64]bool, len(seqs))
	for _, s := range seqs {
		want[s] = true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	cutoff := now.Add(-c.cfg.Window)
	found := map[uint64]*Event{}
	for k, el := range c.entries {
		if k.Org != org {
			continue
		}
		for _, e := range el.Value.(*entity).events {
			if want[e.Seq] && e.Received.After(cutoff) && !e.Received.After(now) {
				found[e.Seq] = e
			}
		}
	}
	out := make([]*Event, 0, len(found))
	for _, e := range found {
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return copies(out)
}

// Related returns the events within the window before now that share at
// least one entity with ev, other than ev itself, in Seq order.
func (c *Correlator) Related(ev Event, now time.Time) []Event {
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := map[uint64]bool{ev.Seq: true}
	var out []*Event
	for _, k := range Keys(ev) {
		for _, e := range c.within(k, now, c.cfg.Window) {
			if !seen[e.Seq] {
				seen[e.Seq] = true
				out = append(out, e)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq < out[j].Seq })
	return copies(out)
}

// Stats returns the counters.
func (c *Correlator) Stats() CorrelatorStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.Entities = len(c.entries)
	s.References = c.refs
	s.Bytes = c.bytes
	return s
}

func copies(in []*Event) []Event {
	out := make([]Event, len(in))
	for i, e := range in {
		out[i] = *e
		out[i].Attrs = cloneAttrs(e.Attrs)
	}
	return out
}

func cloneAttrs(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// eventOverhead approximates the fixed memory of an event and of its
// reference (struct, pointer, map header).
const eventOverhead = 320

// eventSize estimates the memory of one event reference.
func eventSize(e *Event) int64 {
	n := eventOverhead + len(e.Source) + len(e.SourceEventID) + len(e.Org) + len(e.MandateID) + len(e.AssetID) +
		len(e.Action) + len(e.Host) + len(e.User) + len(e.Process) + len(e.Message)
	for k, v := range e.Attrs {
		n += len(k) + len(v) + 32
	}
	return int64(n)
}
