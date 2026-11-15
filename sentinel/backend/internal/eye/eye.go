// Package eye aggregates public event sources for SENTINEL EYE
// (architecture §7.2, §9): events, never people.
//
// Every event carries its source, its nature (official, modelled,
// unverified) and its observation time; phones compute confidence and
// freshness (sentinel-modules::eye). The event kinds are a closed list:
// there is no way to represent a person, a vehicle track or a camera.
package eye

import (
	"context"
	"errors"
	"math"
	"sort"
	"sync"
	"time"
)

// Kinds (closed list, mirrors sentinel_modules::eye::EventKind).
const (
	Earthquake  = "Earthquake"
	Fire        = "Fire"
	Flood       = "Flood"
	Storm       = "Storm"
	RoadClosure = "RoadClosure"
	Outage      = "Outage"
	ShelterOpen = "ShelterOpen"
	WaterPoint  = "WaterPoint"
	Other       = "Other"
)

// Origins (mirrors sentinel_modules::eye::Origin).
const (
	Official   = "Official"
	Modelled   = "Modelled"
	Unverified = "Unverified"
)

var kinds = map[string]bool{Earthquake: true, Fire: true, Flood: true, Storm: true, RoadClosure: true, Outage: true, ShelterOpen: true, WaterPoint: true, Other: true}
var origins = map[string]bool{Official: true, Modelled: true, Unverified: true}

// Event mirrors sentinel_modules::eye::Event (same JSON).
type Event struct {
	ID             string  `json:"id"`
	Kind           string  `json:"kind"`
	Origin         string  `json:"origin"`
	Source         string  `json:"source"`
	ObservedAt     uint64  `json:"observed_at"`
	Lat            float64 `json:"lat"`
	Lon            float64 `json:"lon"`
	Summary        string  `json:"summary"`
	Corroborations uint32  `json:"corroborations"`
}

// Valid reports whether an event is well-formed and of an allowed kind.
func (e Event) Valid() bool {
	return kinds[e.Kind] && origins[e.Origin] && e.ID != "" && len(e.ID) <= 128 &&
		e.Source != "" && len(e.Source) <= 64 && len(e.Summary) <= 280 &&
		!math.IsNaN(e.Lat) && !math.IsNaN(e.Lon) && e.Lat >= -90 && e.Lat <= 90 && e.Lon >= -180 && e.Lon <= 180
}

// Provider is one source of events.
type Provider interface {
	Name() string
	Fetch(ctx context.Context, now time.Time) ([]Event, error)
}

// Aggregator refreshes providers and serves merged events.
type Aggregator struct {
	Providers []Provider
	MaxAge    time.Duration
	mu        sync.RWMutex
	events    []Event
	errors    map[string]string
}

// Refresh fetches every provider once; a failing provider does not remove
// the others' events.
func (a *Aggregator) Refresh(ctx context.Context, now time.Time) {
	var all []Event
	errs := map[string]string{}
	for _, p := range a.Providers {
		evs, err := p.Fetch(ctx, now)
		if err != nil {
			errs[p.Name()] = err.Error()
			continue
		}
		for _, e := range evs {
			if e.Valid() && e.ObservedAt <= uint64(now.Add(5*time.Minute).Unix()) &&
				now.Sub(time.Unix(int64(e.ObservedAt), 0)) <= a.maxAge() {
				all = append(all, e)
			}
		}
	}
	merged := Merge(all)
	a.mu.Lock()
	a.events, a.errors = merged, errs
	a.mu.Unlock()
}

func (a *Aggregator) maxAge() time.Duration {
	if a.MaxAge <= 0 {
		return 48 * time.Hour
	}
	return a.MaxAge
}

// Near returns events within radiusKm of a point, newest first (max 500).
func (a *Aggregator) Near(lat, lon, radiusKm float64) ([]Event, error) {
	if math.IsNaN(lat) || math.IsNaN(lon) || lat < -90 || lat > 90 || lon < -180 || lon > 180 || !(radiusKm > 0 && radiusKm <= 500) {
		return nil, errors.New("eye: bad area")
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := []Event{}
	for _, e := range a.events {
		if Distance(lat, lon, e.Lat, e.Lon) <= radiusKm {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ObservedAt > out[j].ObservedAt })
	if len(out) > 500 {
		out = out[:500]
	}
	return out, nil
}

// Status returns provider errors of the last refresh (diagnostics).
func (a *Aggregator) Status() map[string]string {
	a.mu.RLock()
	defer a.mu.RUnlock()
	out := map[string]string{}
	for k, v := range a.errors {
		out[k] = v
	}
	return out
}

// Merge clusters reports of the same kind within 5 km and 2 h: the
// cluster keeps the best origin and counts independent sources as
// corroborations (unverified reports never become official by number).
func Merge(evs []Event) []Event {
	rank := map[string]int{Official: 0, Modelled: 1, Unverified: 2}
	sort.Slice(evs, func(i, j int) bool {
		if rank[evs[i].Origin] != rank[evs[j].Origin] {
			return rank[evs[i].Origin] < rank[evs[j].Origin]
		}
		return evs[i].ID < evs[j].ID
	})
	var out []Event
	sources := []map[string]bool{}
	for _, e := range evs {
		merged := false
		for i := range out {
			c := &out[i]
			dt := int64(c.ObservedAt) - int64(e.ObservedAt)
			if c.Kind == e.Kind && Distance(c.Lat, c.Lon, e.Lat, e.Lon) <= 5 && dt <= 7200 && dt >= -7200 {
				if !sources[i][e.Source] {
					sources[i][e.Source] = true
					c.Corroborations++
				}
				if e.ObservedAt > c.ObservedAt {
					c.ObservedAt = e.ObservedAt
				}
				merged = true
				break
			}
		}
		if !merged {
			e.Corroborations = 1
			out = append(out, e)
			sources = append(sources, map[string]bool{e.Source: true})
		}
	}
	return out
}

// Distance is the haversine distance in km.
func Distance(la1, lo1, la2, lo2 float64) float64 {
	r := math.Pi / 180
	dla, dlo := (la2-la1)*r, (lo2-lo1)*r
	h := math.Pow(math.Sin(dla/2), 2) + math.Cos(la1*r)*math.Cos(la2*r)*math.Pow(math.Sin(dlo/2), 2)
	return 2 * 6371.0088 * math.Asin(math.Min(1, math.Sqrt(h)))
}

// Confidence mirrors sentinel_modules::eye::confidence (shared vectors in
// sentinel/testdata/eye-vectors.json): base by origin, raised by
// independent corroborations, lowered with age, capped below the next
// better origin.
func Confidence(e Event, now uint64) float64 {
	base, cap := 0.25, 0.55
	switch e.Origin {
	case Official:
		base, cap = 0.9, 0.99
	case Modelled:
		base, cap = 0.6, 0.85
	}
	n := 0
	if e.Corroborations > 1 {
		n = int(e.Corroborations) - 1
	}
	if n > 10 {
		n = 10
	}
	corr := 1 - (1-base)*math.Pow(0.7, float64(n))
	var age uint64
	if now > e.ObservedAt {
		age = now - e.ObservedAt
	}
	decay := math.Min(math.Max(1-float64(age)/3600/48, 0.3), 1)
	return math.Min(math.Max(math.Min(corr, cap)*decay, 0), 1)
}

// Freshness mirrors sentinel_modules::eye::freshness.
func Freshness(e Event, now uint64) string {
	var age uint64
	if now > e.ObservedAt {
		age = now - e.ObservedAt
	}
	switch {
	case age < 15*60:
		return "Live"
	case age < 2*3600:
		return "Recent"
	case age < 24*3600:
		return "Old"
	default:
		return "Stale"
	}
}

// Rated is an event with its confidence index and freshness.
type Rated struct {
	Event
	Confidence float64 `json:"confidence"`
	Freshness  string  `json:"freshness"`
}

// Rate adds confidence and freshness, best first (origin, then confidence).
func Rate(evs []Event, now uint64) []Rated {
	rank := map[string]int{Official: 0, Modelled: 1, Unverified: 2}
	out := make([]Rated, 0, len(evs))
	for _, e := range evs {
		out = append(out, Rated{Event: e, Confidence: Confidence(e, now), Freshness: Freshness(e, now)})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if rank[out[i].Origin] != rank[out[j].Origin] {
			return rank[out[i].Origin] < rank[out[j].Origin]
		}
		return out[i].Confidence > out[j].Confidence
	})
	return out
}
