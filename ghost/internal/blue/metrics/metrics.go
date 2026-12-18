// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package metrics keeps the time series of the network operations view
// (NOC, evolution E4): what each monitored address sends and receives, and
// what each source delivers, aggregated by minute, hour and day.
//
// It is built in, simple and bounded: no external database. Each series
// holds three rings (24 hours of minutes, 30 days of hours, 400 days of
// days) and the number of series is bounded; beyond it, the least recently
// fed series is forgotten and counted. The series live in memory and are
// rebuilt from the event store at start-up, like the behavioural baselines:
// the store remains the reference.
//
// The series name addresses and sources, never event content. They are
// organization data: reading them is subject to the same isolation as the
// events (ctl).
package metrics

import (
	"container/list"
	"errors"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Metric names.
const (
	BytesSent     = "bytes_sent"     // by an internal address, in flows (attribute "bytes")
	BytesReceived = "bytes_received" // by an internal address
	BytesInternet = "bytes_internet" // sent by an internal address to an external one
	Flows         = "flows"          // flows started by an internal address
	Events        = "events"         // events delivered by a source
)

// Resolution of a query.
type Resolution string

const (
	Minute Resolution = "minute"
	Hour   Resolution = "hour"
	Day    Resolution = "day"
)

// Ring sizes and bounds.
const (
	minutesKept = 24 * 60
	hoursKept   = 30 * 24
	daysKept    = 400
	// DefaultMaxSeries bounds the series (each holds about 20 KiB: 40 MiB
	// at most by default).
	DefaultMaxSeries = 2048
	maxSeriesCeiling = 100_000
	// MaxPoints bounds the points of one query.
	MaxPoints = 2000
)

// Key names a series.
type Key struct {
	Org    string `json:"org"`
	Entity string `json:"entity"` // an address, or a source ID for "events"
	Metric string `json:"metric"`
}

// ring holds the sums of consecutive slots of one width; head is the
// number (Unix time / width) of the latest slot.
type ring struct {
	width time.Duration
	vals  []float64
	head  int64
	set   bool
}

func newRing(width time.Duration, n int) ring {
	return ring{width: width, vals: make([]float64, n)}
}

func (r *ring) slot(t time.Time) int64 { return t.Unix() / int64(r.width/time.Second) }

func (r *ring) add(t time.Time, v float64) {
	s := r.slot(t)
	n := int64(len(r.vals))
	if s < 0 {
		return
	}
	switch {
	case !r.set:
		r.head, r.set = s, true
	case s > r.head:
		// Clear the slots skipped since the latest one (at most the ring).
		for i := r.head + 1; i <= s && i <= r.head+n; i++ {
			r.vals[i%n] = 0
		}
		r.head = s
	case s <= r.head-n:
		return // older than the ring keeps
	}
	r.vals[s%n] += v
}

func (r *ring) get(s int64) float64 {
	n := int64(len(r.vals))
	if !r.set || s > r.head || s <= r.head-n || s < 0 {
		return 0
	}
	return r.vals[s%n]
}

type series struct {
	key                  Key
	minutes, hours, days ring
	last                 time.Time
}

// Config configures the store of series.
type Config struct {
	MaxSeries int // default DefaultMaxSeries
}

// Store keeps the series. It implements monitor.Sink and is safe for
// concurrent use.
type Store struct {
	mu      sync.Mutex
	max     int
	series  map[Key]*list.Element // value: *series
	lru     *list.List            // front: most recently fed
	evicted uint64
}

// New returns an empty store.
func New(cfg Config) (*Store, error) {
	if cfg.MaxSeries == 0 {
		cfg.MaxSeries = DefaultMaxSeries
	}
	if cfg.MaxSeries < 1 || cfg.MaxSeries > maxSeriesCeiling {
		return nil, errors.New("metrics: the series bound must be between 1 and 100000")
	}
	return &Store{max: cfg.MaxSeries, series: map[Key]*list.Element{}, lru: list.New()}, nil
}

// Observe feeds the series from one accepted event. The event time is the
// source's (bounded by the collector), so a replay of the store rebuilds
// the same series.
func (s *Store) Observe(ev monitor.Event) {
	t := ev.Time
	if t.IsZero() {
		t = ev.Received
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ev.Source != "" {
		s.add(Key{ev.Org, ev.Source, Events}, t, 1)
	}
	if ev.Kind != monitor.KindNetwork {
		return
	}
	bytes, _ := strconv.ParseUint(ev.Attrs["bytes"], 10, 64)
	v := float64(min(bytes, 1<<50))
	if ev.SrcIP.IsValid() && detect.Internal(ev.SrcIP) {
		src := ev.SrcIP.String()
		s.add(Key{ev.Org, src, Flows}, t, 1)
		if v > 0 {
			s.add(Key{ev.Org, src, BytesSent}, t, v)
			if ev.DstIP.IsValid() && !detect.Internal(ev.DstIP) {
				s.add(Key{ev.Org, src, BytesInternet}, t, v)
			}
		}
	}
	if v > 0 && ev.DstIP.IsValid() && detect.Internal(ev.DstIP) {
		s.add(Key{ev.Org, ev.DstIP.String(), BytesReceived}, t, v)
	}
}

func (s *Store) add(k Key, t time.Time, v float64) {
	var se *series
	if el, ok := s.series[k]; ok {
		s.lru.MoveToFront(el)
		se = el.Value.(*series)
	} else {
		if len(s.series) >= s.max {
			back := s.lru.Back()
			delete(s.series, back.Value.(*series).key)
			s.lru.Remove(back)
			s.evicted++
		}
		se = &series{key: k, minutes: newRing(time.Minute, minutesKept), hours: newRing(time.Hour, hoursKept), days: newRing(24*time.Hour, daysKept)}
		s.series[k] = s.lru.PushFront(se)
	}
	se.minutes.add(t, v)
	se.hours.add(t, v)
	se.days.add(t, v)
	if t.After(se.last) {
		se.last = t
	}
}

// Point is one slot of a series.
type Point struct {
	At    time.Time `json:"at"`
	Value float64   `json:"value"`
}

// Query asks for one series.
type Query struct {
	Key
	Resolution Resolution `json:"resolution"`
	From       time.Time  `json:"from"`
	To         time.Time  `json:"to"`
}

// Result is a series over a period; slots without data are zero.
type Result struct {
	Key        Key        `json:"key"`
	Resolution Resolution `json:"resolution"`
	Points     []Point    `json:"points"`
}

// ErrUnknownSeries is returned for a series that is not kept.
var ErrUnknownSeries = errors.New("metrics: no such series (never fed, or forgotten)")

// Get returns the points of a series between From (included) and To
// (excluded), at most MaxPoints.
func (s *Store) Get(q Query) (Result, error) {
	if q.To.Before(q.From) || q.From.IsZero() {
		return Result{}, errors.New("metrics: a period (from, to) is required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	el, ok := s.series[q.Key]
	if !ok {
		return Result{}, ErrUnknownSeries
	}
	se := el.Value.(*series)
	var r *ring
	switch q.Resolution {
	case Minute:
		r = &se.minutes
	case Hour, "":
		q.Resolution, r = Hour, &se.hours
	case Day:
		r = &se.days
	default:
		return Result{}, errors.New("metrics: resolution must be minute, hour or day")
	}
	from, to := r.slot(q.From), r.slot(q.To.Add(-time.Second))
	if q.To.Equal(q.From) {
		to = from - 1
	}
	if to-from+1 > MaxPoints {
		return Result{}, errors.New("metrics: period too long for the resolution (at most 2000 points)")
	}
	out := Result{Key: q.Key, Resolution: q.Resolution, Points: []Point{}}
	for i := from; i <= to; i++ {
		out.Points = append(out.Points, Point{At: time.Unix(i*int64(r.width/time.Second), 0).UTC(), Value: r.get(i)})
	}
	return out, nil
}

// Info describes a kept series.
type Info struct {
	Key
	Last time.Time `json:"last"`
}

// List returns the kept series of the organizations accepted by keep (nil:
// all), sorted.
func (s *Store) List(keep func(org string) bool) []Info {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Info{}
	for k, el := range s.series {
		if keep == nil || keep(k.Org) {
			out = append(out, Info{Key: k, Last: el.Value.(*series).last})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].Key, out[j].Key
		if a.Org != b.Org {
			return a.Org < b.Org
		}
		if a.Entity != b.Entity {
			return a.Entity < b.Entity
		}
		return a.Metric < b.Metric
	})
	return out
}

// Stats are the store's counters.
type Stats struct {
	Series    int    `json:"series"`
	MaxSeries int    `json:"max_series"`
	Evicted   uint64 `json:"evicted"` // series forgotten to make room
}

// Stats returns the counters.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{Series: len(s.series), MaxSeries: s.max, Evicted: s.evicted}
}
