// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package store

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// Ledger kinds written by the store.
const (
	JournalSealed  = "blue.store.sealed"
	JournalExpired = "blue.store.expired"
	actor          = "ghost.blue.store"
)

// Defaults and ceilings.
const (
	DefaultSegmentEvents = 50_000
	MaxSegmentEvents     = 1_000_000
	DefaultSegmentSpan   = time.Hour
	MaxSegmentSpan       = 24 * time.Hour
	DefaultMaxAge        = 30 * 24 * time.Hour
	MaxMaxAge            = 3650 * 24 * time.Hour
	DefaultMaxBytes      = int64(10) << 30
	MaxMaxBytes          = int64(16) << 40
	minMaxBytes          = int64(1) << 20
)

// Config configures a Store.
type Config struct {
	// Dir holds the segments (created 0700).
	Dir string
	// Journal writes to the audit ledger: seals and expirations are
	// anchored there. Required.
	Journal monitor.JournalFunc
	// Clock drives segment spans and retention. Required.
	Clock monitor.Clock
	// SegmentEvents and SegmentSpan seal the active segment when it holds
	// that many events or spans that much reception time.
	SegmentEvents int
	SegmentSpan   time.Duration
	// MaxAge and MaxBytes bound what is kept (retention).
	MaxAge   time.Duration
	MaxBytes int64
}

func (c *Config) defaults() error {
	if c.Dir == "" || c.Journal == nil || c.Clock == nil {
		return errors.New("store: Dir, Journal and Clock are required")
	}
	if c.SegmentEvents == 0 {
		c.SegmentEvents = DefaultSegmentEvents
	}
	if c.SegmentSpan == 0 {
		c.SegmentSpan = DefaultSegmentSpan
	}
	if c.MaxAge == 0 {
		c.MaxAge = DefaultMaxAge
	}
	if c.MaxBytes == 0 {
		c.MaxBytes = DefaultMaxBytes
	}
	switch {
	case c.SegmentEvents < 1 || c.SegmentEvents > MaxSegmentEvents:
		return fmt.Errorf("store: events per segment must be between 1 and %d", MaxSegmentEvents)
	case c.SegmentSpan < time.Minute || c.SegmentSpan > MaxSegmentSpan:
		return fmt.Errorf("store: segment span must be between 1 min and %v", MaxSegmentSpan)
	case c.MaxAge < time.Hour || c.MaxAge > MaxMaxAge:
		return fmt.Errorf("store: retention must be between 1 h and %v", MaxMaxAge)
	case c.MaxBytes < minMaxBytes || c.MaxBytes > MaxMaxBytes:
		return fmt.Errorf("store: disk budget must be between %d and %d bytes", minMaxBytes, MaxMaxBytes)
	}
	return nil
}

// manifest describes a sealed segment; it is written when the segment is
// sealed and its head hash is anchored in the ledger.
type manifest struct {
	Segment     string    `json:"segment"`
	First       uint64    `json:"first_seq"`
	Last        uint64    `json:"last_seq"`
	Count       int       `json:"count"`
	MinReceived time.Time `json:"min_received"`
	MaxReceived time.Time `json:"max_received"`
	Bytes       int64     `json:"bytes"`
	Orgs        []string  `json:"orgs"`
	Head        string    `json:"head"`
}

type segment struct {
	manifest
	orgs map[string]bool
}

func (s *segment) note(e monitor.Event) {
	if s.Count == 0 || e.Received.Before(s.MinReceived) {
		s.MinReceived = e.Received
	}
	if s.Count == 0 || e.Received.After(s.MaxReceived) {
		s.MaxReceived = e.Received
	}
	if s.Count == 0 {
		s.First = e.Seq
	}
	s.Last = e.Seq
	s.Count++
	if !s.orgs[e.Org] {
		s.orgs[e.Org] = true
		s.Orgs = append(s.Orgs, e.Org)
		sort.Strings(s.Orgs)
	}
}

// Errors of the store.
var (
	ErrIntegrity = errors.New("store: integrity check failed")
	ErrSequence  = errors.New("store: events out of sequence")
	ErrBroken    = errors.New("store: unusable after a failed write")
)

// Store is the durable event store.
type Store struct {
	cfg Config

	mu      sync.Mutex
	sealed  []*segment // oldest first
	active  *segment
	aj      *persist.Journal
	recent  []monitor.Event // the active segment's events
	lastSeq uint64
	broken  error
	closed  bool
	stats   Stats
}

// Stats are the store's counters.
type Stats struct {
	Segments      int       `json:"segments"`
	Events        int       `json:"events"`
	Bytes         int64     `json:"bytes"`
	Oldest        time.Time `json:"oldest,omitempty"`
	Newest        time.Time `json:"newest,omitempty"`
	LastSeq       uint64    `json:"last_seq"`
	Expired       uint64    `json:"expired_segments"`
	ExpiredEvents uint64    `json:"expired_events"`
	ExpireError   string    `json:"expire_error,omitempty"`
	// Broken: a write failed; the store refuses every write until the
	// next start (palier D8: reported by the health check).
	Broken string `json:"broken,omitempty"`
}

var segRE = regexp.MustCompile(`^seg-([0-9]{20})\.(jsonl|manifest\.json)$`)

func segName(first uint64) string { return fmt.Sprintf("seg-%020d", first) }
func label(name string) string    { return "ghost-blue-events/" + name }

// Open opens (or creates) the store in cfg.Dir, verifies what it can at
// once (manifests, sizes, sequence continuity, the whole active segment) and
// reseals a segment left unsealed by a crash. Any defect refuses the start.
func Open(ctx context.Context, cfg Config) (*Store, error) {
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, err
	}
	if err := checkPrivate(cfg.Dir, true); err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(cfg.Dir)
	if err != nil {
		return nil, err
	}
	files := map[uint64]bool{}
	manifests := map[uint64]bool{}
	for _, e := range entries {
		m := segRE.FindStringSubmatch(e.Name())
		if m == nil {
			continue // lock sidecars, temporary files
		}
		first, _ := strconv.ParseUint(m[1], 10, 64)
		if m[2] == "jsonl" {
			files[first] = true
		} else {
			manifests[first] = true
		}
	}
	s := &Store{cfg: cfg}
	// A manifest without its segment: an expiry interrupted after the
	// removal of the data (already journaled). The manifest goes too.
	for first := range manifests {
		if !files[first] {
			if err := os.Remove(filepath.Join(cfg.Dir, segName(first)+".manifest.json")); err != nil {
				return nil, err
			}
		}
	}
	firsts := make([]uint64, 0, len(files))
	for f := range files {
		firsts = append(firsts, f)
	}
	sort.Slice(firsts, func(i, j int) bool { return firsts[i] < firsts[j] })
	for i, first := range firsts {
		last := i == len(firsts)-1
		var seg *segment
		if manifests[first] {
			if seg, err = s.readManifest(first); err != nil {
				return nil, err
			}
		} else if !last {
			// Left unsealed by a crash while a newer segment was started:
			// verify it fully and seal it now.
			if seg, err = s.rebuild(first); err != nil {
				return nil, err
			}
			if err := s.seal(ctx, seg, nil); err != nil {
				return nil, err
			}
		} else {
			if err := s.openActive(first); err != nil {
				return nil, err
			}
			seg = s.active
		}
		if prev := s.lastSeq; prev != 0 && seg.Count > 0 && seg.First != prev+1 {
			s.closeActive()
			return nil, fmt.Errorf("%w: segment %s starts at %d after %d", ErrIntegrity, seg.Segment, seg.First, prev)
		}
		if seg.Count > 0 {
			s.lastSeq = seg.Last
		}
		if seg != s.active {
			s.sealed = append(s.sealed, seg)
		}
	}
	return s, nil
}

func checkPrivate(path string, dir bool) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("store: %s: a symbolic link is refused", path)
	case dir != fi.IsDir() || (!dir && !fi.Mode().IsRegular()):
		return fmt.Errorf("store: %s: unexpected file type", path)
	case runtime.GOOS != "windows" && fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("store: %s: writable by other users (mode %v)", path, fi.Mode().Perm())
	}
	return nil
}

func (s *Store) readManifest(first uint64) (*segment, error) {
	name := segName(first)
	p := filepath.Join(s.cfg.Dir, name+".manifest.json")
	if err := checkPrivate(p, false); err != nil {
		return nil, err
	}
	b, err := os.ReadFile(p) // #nosec G304 -- store directory
	if err != nil {
		return nil, err
	}
	var m manifest
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil || dec.More() {
		return nil, fmt.Errorf("%w: manifest %s unreadable", ErrIntegrity, name)
	}
	if !validOrgs(m.Orgs) {
		return nil, fmt.Errorf("%w: manifest %s inconsistent", ErrIntegrity, name)
	}
	fi, err := os.Lstat(filepath.Join(s.cfg.Dir, name+".jsonl"))
	if err != nil {
		return nil, err
	}
	head, herr := hex.DecodeString(m.Head)
	switch {
	case m.Segment != name, m.First != first, m.Count < 1, m.Last != m.First+uint64(m.Count)-1, // #nosec G115 -- Count >= 1
		herr != nil || len(head) != 32, m.MaxReceived.Before(m.MinReceived):
		return nil, fmt.Errorf("%w: manifest %s inconsistent", ErrIntegrity, name)
	case fi.Size() != m.Bytes:
		return nil, fmt.Errorf("%w: segment %s is %d bytes, sealed at %d", ErrIntegrity, name, fi.Size(), m.Bytes)
	}
	seg := &segment{manifest: m, orgs: map[string]bool{}}
	for _, o := range m.Orgs {
		seg.orgs[o] = true
	}
	return seg, nil
}

// validOrgs: a manifest's organizations are sorted, distinct and valid.
func validOrgs(orgs []string) bool {
	if len(orgs) == 0 {
		return false
	}
	for i, o := range orgs {
		if !orgRE.MatchString(o) || (i > 0 && orgs[i-1] >= o) {
			return false
		}
	}
	return true
}

// rebuild verifies a segment file fully and computes its manifest.
func (s *Store) rebuild(first uint64) (*segment, error) {
	name := segName(first)
	payloads, n, head, err := persist.ReadVerified(filepath.Join(s.cfg.Dir, name+".jsonl"), label(name))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrIntegrity, err)
	}
	seg := &segment{manifest: manifest{Segment: name, Head: hex.EncodeToString(head[:])}, orgs: map[string]bool{}}
	for _, p := range payloads {
		e, err := decode(p)
		if err != nil || (seg.Count > 0 && e.Seq != seg.Last+1) || (seg.Count == 0 && e.Seq != first) {
			return nil, fmt.Errorf("%w: segment %s has a bad or out-of-sequence record", ErrIntegrity, name)
		}
		seg.note(e)
	}
	if uint64(seg.Count) != n || seg.Count == 0 { // #nosec G115 -- Count >= 0
		return nil, fmt.Errorf("%w: segment %s is empty or inconsistent", ErrIntegrity, name)
	}
	fi, err := os.Lstat(filepath.Join(s.cfg.Dir, name+".jsonl"))
	if err != nil {
		return nil, err
	}
	seg.Bytes = fi.Size()
	return seg, nil
}

func (s *Store) openActive(first uint64) error {
	name := segName(first)
	j, payloads, err := persist.Open(filepath.Join(s.cfg.Dir, name+".jsonl"), label(name))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrIntegrity, err)
	}
	seg := &segment{manifest: manifest{Segment: name, First: first}, orgs: map[string]bool{}}
	var recent []monitor.Event
	for _, p := range payloads {
		e, err := decode(p)
		if err != nil || (seg.Count > 0 && e.Seq != seg.Last+1) || (seg.Count == 0 && e.Seq != first) {
			_ = j.Close()
			return fmt.Errorf("%w: segment %s has a bad or out-of-sequence record", ErrIntegrity, name)
		}
		seg.note(e)
		recent = append(recent, e)
	}
	seg.Bytes = j.Size()
	s.active, s.aj, s.recent = seg, j, recent
	return nil
}

func (s *Store) closeActive() {
	if s.aj != nil {
		_ = s.aj.Close()
	}
}

// LastSeq is the number of the last event stored (0 when empty): the
// collector resumes its numbering after it.
func (s *Store) LastSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lastSeq
}

// Append records a batch, in Seq order and contiguous with what is stored,
// with one write and one fsync. It seals the active segment first when it
// is full or its span has passed. Any failure leaves nothing recorded; a
// failed write makes the store refuse every later append (fail closed).
func (s *Store) Append(ctx context.Context, evs []monitor.Event) error {
	if len(evs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closed:
		return errors.New("store: closed")
	case s.broken != nil:
		return fmt.Errorf("%w: %w", ErrBroken, s.broken)
	}
	for i, e := range evs {
		if e.Seq != s.lastSeq+uint64(i)+1 || e.Org == "" || e.Received.IsZero() { // #nosec G115 -- i >= 0
			return fmt.Errorf("%w: expected %d", ErrSequence, s.lastSeq+uint64(i)+1) // #nosec G115 -- i >= 0
		}
	}
	now := s.cfg.Clock.Now().UTC()
	sealedOne := false
	if s.active != nil && s.active.Count > 0 &&
		(s.active.Count+len(evs) > s.cfg.SegmentEvents || now.Sub(s.active.MinReceived) >= s.cfg.SegmentSpan) {
		if err := s.seal(ctx, s.active, s.aj); err != nil {
			return err
		}
		sealedOne = true
	}
	if s.active == nil {
		if err := s.openActive(evs[0].Seq); err != nil {
			return err
		}
	}
	payloads := make([][]byte, len(evs))
	for i, e := range evs {
		b, err := encode(e)
		if err != nil {
			return err
		}
		payloads[i] = b
	}
	if err := s.aj.AppendBatch(payloads); err != nil {
		s.broken = err
		return err
	}
	for _, e := range evs {
		s.active.note(e)
		s.recent = append(s.recent, e)
	}
	s.active.Bytes = s.aj.Size()
	s.lastSeq = evs[len(evs)-1].Seq
	if sealedOne {
		// Retention runs when a segment is sealed. Its failure keeps the
		// data (nothing is removed unjournaled) and is visible in Stats.
		if err := s.expireLocked(ctx, now); err != nil {
			s.stats.ExpireError = err.Error()
		}
	}
	return nil
}

// seal anchors a segment's head hash in the ledger, then writes its
// manifest. j is the segment's open journal (nil when rebuilt at open).
func (s *Store) seal(ctx context.Context, seg *segment, j *persist.Journal) error {
	if j != nil {
		n, head := j.Head()
		if n != uint64(seg.Count) { // #nosec G115 -- Count >= 0
			return fmt.Errorf("%w: active segment count", ErrIntegrity)
		}
		seg.Head, seg.Bytes = hex.EncodeToString(head[:]), j.Size()
	}
	if err := s.cfg.Journal(ctx, JournalSealed, "", actor, map[string]string{
		"segment": seg.Segment, "first_seq": strconv.FormatUint(seg.First, 10), "last_seq": strconv.FormatUint(seg.Last, 10),
		"count": strconv.Itoa(seg.Count), "head": seg.Head, "bytes": strconv.FormatInt(seg.Bytes, 10),
		"orgs": strings.Join(seg.Orgs, ","), "min_received": seg.MinReceived.UTC().Format(time.RFC3339Nano),
		"max_received": seg.MaxReceived.UTC().Format(time.RFC3339Nano),
	}); err != nil {
		return fmt.Errorf("store: seal of %s not journaled: %w", seg.Segment, err)
	}
	b, err := json.Marshal(seg.manifest)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(s.cfg.Dir, seg.Segment+".manifest.json"), b); err != nil {
		return err
	}
	if j != nil {
		_ = j.Close()
		s.sealed = append(s.sealed, seg)
		s.active, s.aj, s.recent = nil, nil, nil
	}
	return nil
}

func writeAtomic(path string, b []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) // #nosec G304 -- store directory
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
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
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	return syncDir(filepath.Dir(path))
}

func syncDir(dir string) error {
	d, err := os.Open(dir) // #nosec G304 -- store directory
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	if err := d.Sync(); err != nil && runtime.GOOS != "windows" {
		return err
	}
	return nil
}

// Maintain is the periodic upkeep of the store, independent of the flow
// of events: it seals the active segment once its span is over, then
// applies the retention. Without it, a source falling silent would keep
// its events beyond the retention (sealing and expiry otherwise run only
// when a batch arrives). Its errors are also kept in Stats.
func (s *Store) Maintain(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case s.closed:
		return errors.New("store: closed")
	case s.broken != nil:
		return fmt.Errorf("%w: %w", ErrBroken, s.broken)
	}
	now := s.cfg.Clock.Now().UTC()
	var err error
	if s.active != nil && s.active.Count > 0 && now.Sub(s.active.MinReceived) >= s.cfg.SegmentSpan {
		err = s.seal(ctx, s.active, s.aj)
	}
	if err == nil {
		err = s.expireLocked(ctx, now)
	}
	if err != nil {
		s.stats.ExpireError = err.Error()
	} else {
		s.stats.ExpireError = ""
	}
	return err
}

// Expire applies the retention now: sealed segments older than MaxAge go,
// then the oldest while the store is above MaxBytes. Each removal is
// journaled first; if the ledger refuses, nothing more is removed.
func (s *Store) Expire(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := s.expireLocked(ctx, s.cfg.Clock.Now().UTC())
	if err != nil {
		s.stats.ExpireError = err.Error()
	} else {
		s.stats.ExpireError = ""
	}
	return err
}

func (s *Store) expireLocked(ctx context.Context, now time.Time) error {
	total := int64(0)
	for _, seg := range s.sealed {
		total += seg.Bytes
	}
	if s.active != nil {
		total += s.active.Bytes
	}
	for len(s.sealed) > 0 {
		seg := s.sealed[0]
		reason := ""
		switch {
		case seg.MaxReceived.Before(now.Add(-s.cfg.MaxAge)):
			reason = "age"
		case total > s.cfg.MaxBytes:
			reason = "size"
		default:
			return nil
		}
		if err := s.cfg.Journal(ctx, JournalExpired, "", actor, map[string]string{
			"segment": seg.Segment, "first_seq": strconv.FormatUint(seg.First, 10), "last_seq": strconv.FormatUint(seg.Last, 10),
			"count": strconv.Itoa(seg.Count), "head": seg.Head, "reason": reason,
		}); err != nil {
			return fmt.Errorf("store: expiry of %s not journaled, kept: %w", seg.Segment, err)
		}
		base := filepath.Join(s.cfg.Dir, seg.Segment)
		for _, p := range []string{base + ".jsonl", base + ".jsonl.lock", base + ".manifest.json"} {
			if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
		if err := syncDir(s.cfg.Dir); err != nil {
			return err
		}
		s.sealed = s.sealed[1:]
		total -= seg.Bytes
		s.stats.Expired++
		s.stats.ExpiredEvents += uint64(seg.Count) // #nosec G115 -- Count >= 1
	}
	return nil
}

// Stats returns the counters.
func (s *Store) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := s.stats
	st.LastSeq = s.lastSeq
	if s.broken != nil {
		st.Broken = s.broken.Error()
	}
	segs := append([]*segment(nil), s.sealed...)
	if s.active != nil {
		segs = append(segs, s.active)
	}
	for i, seg := range segs {
		st.Segments++
		st.Events += seg.Count
		st.Bytes += seg.Bytes
		if i == 0 || seg.MinReceived.Before(st.Oldest) {
			st.Oldest = seg.MinReceived
		}
		if seg.MaxReceived.After(st.Newest) {
			st.Newest = seg.MaxReceived
		}
	}
	return st
}

// Close releases the active segment.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	if s.aj != nil {
		return s.aj.Close()
	}
	return nil
}
