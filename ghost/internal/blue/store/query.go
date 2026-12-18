// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Query selects stored events. Org is required: a query never crosses
// organizations. Empty criteria match everything; within a list, any value
// matches.
type Query struct {
	Org      string            `json:"org"`
	From     time.Time         `json:"from,omitempty"` // reception time, inclusive; zero: no lower bound
	To       time.Time         `json:"to,omitempty"`   // reception time, inclusive; zero: now
	Kinds    []monitor.Kind    `json:"kinds,omitempty"`
	Actions  []string          `json:"actions,omitempty"`
	Outcomes []monitor.Outcome `json:"outcomes,omitempty"`
	Source   string            `json:"source,omitempty"`
	Host     string            `json:"host,omitempty"`   // normalized identifier
	User     string            `json:"user,omitempty"`   // compared without regard to case
	SrcIP    string            `json:"src_ip,omitempty"` // address or prefix
	DstIP    string            `json:"dst_ip,omitempty"` // address or prefix
	DstPort  uint16            `json:"dst_port,omitempty"`
	Process  string            `json:"process,omitempty"` // compared without regard to case
	// Attrs requires each attribute to have the value (without regard to
	// case); "*" requires only its presence.
	Attrs  map[string]string `json:"attrs,omitempty"`
	Limit  int               `json:"limit,omitempty"`  // default 1000, at most 10000
	Newest bool              `json:"newest,omitempty"` // most recent first
}

// Result is the answer to a Query.
type Result struct {
	Events    []monitor.Event `json:"events"`
	Truncated bool            `json:"truncated"` // more events matched than Limit
	walkStats
}

// Query bounds.
const (
	DefaultLimit = 1000
	MaxLimit     = 10_000
	// MaxScan bounds the events one query examines.
	MaxScan = 2_000_000
)

var orgRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ErrQuery refuses a malformed query.
var ErrQuery = errors.New("store: invalid query")

type matcher struct {
	q        Query
	host     string
	user     string
	src, dst netip.Prefix
}

func compile(q Query, now time.Time) (matcher, Query, error) {
	bad := func(why string) (matcher, Query, error) { return matcher{}, q, fmt.Errorf("%w: %s", ErrQuery, why) }
	if !orgRE.MatchString(q.Org) {
		return bad("an organization is required")
	}
	if q.Limit == 0 {
		q.Limit = DefaultLimit
	}
	if q.Limit < 0 || q.Limit > MaxLimit {
		return bad(fmt.Sprintf("limit must be between 1 and %d", MaxLimit))
	}
	if q.To.IsZero() {
		q.To = now
	}
	if !q.From.IsZero() && q.To.Before(q.From) {
		return bad("the period ends before it starts")
	}
	if len(q.Kinds) > 32 || len(q.Actions) > 32 || len(q.Outcomes) > 3 || len(q.Attrs) > 8 {
		return bad("too many criteria")
	}
	if len(q.Process) > 1024 {
		return bad("process too long")
	}
	for k, v := range q.Attrs {
		if k == "" || len(k) > 64 || len(v) > 1024 {
			return bad("invalid attribute criterion")
		}
	}
	m := matcher{q: q}
	if q.Host != "" {
		n, err := policy.NormalizeTarget(q.Host)
		if err != nil || strings.Contains(n, "/") {
			return bad("host must be one identifier")
		}
		m.host = n
	}
	if q.User != "" {
		if len(q.User) > 256 {
			return bad("user too long")
		}
		m.user = strings.ToLower(q.User)
	}
	var err error
	if m.src, err = prefixOf(q.SrcIP); err != nil {
		return bad("src_ip must be an address or a prefix")
	}
	if m.dst, err = prefixOf(q.DstIP); err != nil {
		return bad("dst_ip must be an address or a prefix")
	}
	return m, q, nil
}

// CheckQuery validates a query without running it (a hunt's saved query:
// refused when saved rather than at every run).
func CheckQuery(q Query) error {
	_, _, err := compile(q, time.Now().UTC())
	return err
}

func prefixOf(s string) (netip.Prefix, error) {
	if s == "" {
		return netip.Prefix{}, nil
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil || a.Zone() != "" {
		return netip.Prefix{}, errors.New("bad address")
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

func (m matcher) match(e monitor.Event) bool {
	q := m.q
	switch {
	case e.Org != q.Org,
		!q.From.IsZero() && e.Received.Before(q.From),
		e.Received.After(q.To),
		len(q.Kinds) > 0 && !has(q.Kinds, e.Kind),
		len(q.Actions) > 0 && !has(q.Actions, e.Action),
		len(q.Outcomes) > 0 && !has(q.Outcomes, e.Outcome),
		q.Source != "" && e.Source != q.Source,
		m.host != "" && e.Host != m.host,
		m.user != "" && strings.ToLower(e.User) != m.user,
		m.src.IsValid() && !(e.SrcIP.IsValid() && m.src.Contains(e.SrcIP)),
		m.dst.IsValid() && !(e.DstIP.IsValid() && m.dst.Contains(e.DstIP)),
		q.DstPort != 0 && e.DstPort != q.DstPort,
		q.Process != "" && !strings.EqualFold(e.Process, q.Process):
		return false
	}
	for k, want := range q.Attrs {
		v, ok := e.Attrs[k]
		if !ok || (want != "*" && !strings.EqualFold(v, want)) {
			return false
		}
	}
	return true
}

func has[T comparable](list []T, v T) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// Query runs q. Sealed segments that can match are re-verified as they are
// read: a segment whose chain, count or head hash no longer matches its
// sealed manifest makes the query fail (ErrIntegrity). A segment expired
// while the query ran is skipped.
func (s *Store) Query(ctx context.Context, q Query) (Result, error) {
	if q.Limit == 0 {
		q.Limit = DefaultLimit // compile checks the bounds
	}
	res := Result{Events: []monitor.Event{}}
	_, err := s.walk(ctx, q, &res.walkStats, func(e monitor.Event) bool {
		if len(res.Events) == q.Limit {
			res.Truncated = true
			return false
		}
		res.Events = append(res.Events, e)
		return true
	})
	if err != nil {
		return Result{}, err
	}
	return res, nil
}

// walkStats are the counters of a walk through the segments.
type walkStats struct {
	Incomplete      bool      `json:"incomplete"`       // the scan budget stopped the search
	SegmentsRead    int       `json:"segments_read"`    // segments that could match and were read
	EventsScanned   int       `json:"events_scanned"`   // events examined
	OldestAvailable time.Time `json:"oldest_available"` // older events are expired
}

// walk hands visit the events matching q, in order (newest first with
// q.Newest), until visit returns false or the scan budget is spent.
func (s *Store) walk(ctx context.Context, q Query, st *walkStats, visit func(monitor.Event) bool) (Query, error) {
	m, q, err := compile(q, s.cfg.Clock.Now().UTC())
	if err != nil {
		return q, err
	}
	s.mu.Lock()
	sealed := append([]*segment(nil), s.sealed...)
	var active *segment
	var recent []monitor.Event
	if s.active != nil {
		// A copy: Append keeps updating the active segment.
		a := *s.active
		a.orgs = make(map[string]bool, len(s.active.orgs))
		for o := range s.active.orgs {
			a.orgs[o] = true
		}
		active, recent = &a, s.recent
	}
	s.mu.Unlock()

	if len(sealed) > 0 {
		st.OldestAvailable = sealed[0].MinReceived
	} else if active != nil {
		st.OldestAvailable = active.MinReceived
	}
	type part struct {
		seg    *segment
		events []monitor.Event // nil: read from disk
	}
	parts := make([]part, 0, len(sealed)+1)
	for _, seg := range sealed {
		parts = append(parts, part{seg: seg})
	}
	if active != nil {
		parts = append(parts, part{seg: active, events: recent})
	}
	if q.Newest {
		for i, j := 0, len(parts)-1; i < j; i, j = i+1, j-1 {
			parts[i], parts[j] = parts[j], parts[i]
		}
	}
	for _, p := range parts {
		if err := ctx.Err(); err != nil {
			return q, err
		}
		seg := p.seg
		if !seg.orgs[q.Org] || seg.MinReceived.After(q.To) || (!q.From.IsZero() && seg.MaxReceived.Before(q.From)) {
			continue
		}
		evs := p.events
		if evs == nil {
			evs, err = s.readSealed(seg)
			if errors.Is(err, os.ErrNotExist) && s.expired(seg) {
				continue
			}
			if err != nil {
				return q, err
			}
		}
		st.SegmentsRead++
		for k := range evs {
			i := k
			if q.Newest {
				i = len(evs) - 1 - k
			}
			if st.EventsScanned >= MaxScan {
				st.Incomplete = true
				return q, nil
			}
			st.EventsScanned++
			if m.match(evs[i]) && !visit(evs[i]) {
				return q, nil
			}
		}
	}
	return q, nil
}

// expired reports whether seg left the store (removed by retention).
func (s *Store) expired(seg *segment) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.sealed {
		if x == seg {
			return false
		}
	}
	return true
}

// readSealed reads and re-verifies a sealed segment against its manifest.
func (s *Store) readSealed(seg *segment) ([]monitor.Event, error) {
	payloads, n, head, err := persist.ReadVerified(filepath.Join(s.cfg.Dir, seg.Segment+".jsonl"), label(seg.Segment))
	if errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIntegrity, err)
	}
	if n != uint64(seg.Count) || hex.EncodeToString(head[:]) != seg.Head { // #nosec G115 -- Count >= 1
		return nil, fmt.Errorf("%w: segment %s no longer matches its sealed head", ErrIntegrity, seg.Segment)
	}
	out := make([]monitor.Event, 0, len(payloads))
	got := segment{manifest: manifest{Segment: seg.Segment}, orgs: map[string]bool{}}
	for i, p := range payloads {
		e, err := decode(p)
		if err != nil || e.Seq != seg.First+uint64(i) { // #nosec G115 -- i >= 0
			return nil, fmt.Errorf("%w: segment %s has a bad record", ErrIntegrity, seg.Segment)
		}
		got.note(e)
		out = append(out, e)
	}
	// The manifest decides which segments a query reads and when one
	// expires: it must describe the segment exactly.
	if got.Last != seg.Last || !got.MinReceived.Equal(seg.MinReceived) || !got.MaxReceived.Equal(seg.MaxReceived) ||
		strings.Join(got.Orgs, ",") != strings.Join(seg.Orgs, ",") {
		return nil, fmt.Errorf("%w: segment %s does not match its manifest", ErrIntegrity, seg.Segment)
	}
	return out, nil
}

// Recent returns the events received after since, oldest first, at most
// limit: what a restarted correlator needs to cover its window again.
func (s *Store) Recent(ctx context.Context, since time.Time, limit int) ([]monitor.Event, error) {
	var out []monitor.Event
	err := s.Scan(ctx, since, func(e monitor.Event) bool {
		if len(out) == limit {
			return false
		}
		out = append(out, e)
		return true
	})
	return out, err
}

// Scan hands fn the events received after since, oldest first, one segment
// in memory at a time, until fn returns false: what restores the learned
// baselines of the detection after a restart (D3). Sealed segments are
// verified as for any read.
func (s *Store) Scan(ctx context.Context, since time.Time, fn func(monitor.Event) bool) error {
	s.mu.Lock()
	sealed := append([]*segment(nil), s.sealed...)
	recent := append([]monitor.Event(nil), s.recent...)
	s.mu.Unlock()
	feed := func(evs []monitor.Event) bool {
		for _, e := range evs {
			if e.Received.After(since) && !fn(e) {
				return false
			}
		}
		return true
	}
	for _, seg := range sealed {
		if !seg.MaxReceived.After(since) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		evs, err := s.readSealed(seg)
		if errors.Is(err, os.ErrNotExist) && s.expired(seg) {
			continue
		}
		if err != nil {
			return err
		}
		if !feed(evs) {
			return nil
		}
	}
	feed(recent)
	return nil
}
