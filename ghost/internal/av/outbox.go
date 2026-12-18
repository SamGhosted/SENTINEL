// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package av

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// The outbox (A1) holds the events the agent must deliver to GHOST Blue
// until the collector acknowledges them. It survives a restart, a network
// cut and a full collector:
//   - every change is appended to a local file and synced to disk before
//     it is reported done (a crash loses at most the line being written,
//     which is then ignored as torn);
//   - it is bounded (records and bytes): a record that does not fit is
//     refused, counted as lost with its reason, and the detection stays in
//     the agent's signed ledger;
//   - its counters (pending, sent, lost per reason) are part of the file,
//     so they survive restarts too.
//
// The identifiers are stable: a record is sent again with the same
// identifier until it is acknowledged, and the collector refuses the
// second copy as a duplicate.

// Loss reasons.
const (
	LostQueueFull     = "queue_full"     // outbox bounds reached
	LostQueueWrite    = "queue_write"    // the outbox file could not be written (disk full...)
	LostJournal       = "journal_failed" // the agent's ledger refused: nothing was sent (fail closed)
	LostQueueDamaged  = "queue_damaged"  // a damaged outbox was set aside at start
	DefaultMaxPending = 10_000
	DefaultMaxBytes   = 32 << 20
	compactAbove      = 4 << 20
)

// ErrQueueFull: the outbox is at its bounds.
var ErrQueueFull = errors.New("outbox full")

// Record is one event waiting for its acknowledgement.
type Record struct {
	ID       string          `json:"id"`
	Severity int             `json:"severity"` // syslog severity
	Line     string          `json:"line"`     // syslog message (without header)
	Event    json.RawMessage `json:"event"`    // GHOST v1 record (agent connector)
	Queued   time.Time       `json:"queued"`
}

// Counters are the outbox's figures.
type Counters struct {
	Pending int            `json:"pending"`
	Sent    uint64         `json:"sent"`
	Lost    map[string]int `json:"lost"`
	// OldestPending is when the oldest waiting record was queued.
	OldestPending *time.Time `json:"oldest_pending,omitempty"`
}

type outboxEntry struct {
	Op      string         `json:"op"` // add, ack, lost, state
	Rec     *Record        `json:"rec,omitempty"`
	IDs     []string       `json:"ids,omitempty"`
	N       int            `json:"n,omitempty"`
	Reason  string         `json:"reason,omitempty"`
	Sent    uint64         `json:"sent,omitempty"`
	LostMap map[string]int `json:"lost,omitempty"`
}

// Outbox is the durable queue.
type Outbox struct {
	path       string
	maxPending int
	maxBytes   int

	mu      sync.Mutex
	f       *os.File
	size    int64
	order   []string
	pending map[string]Record
	bytes   int
	sent    uint64
	lost    map[string]int
}

// OpenOutbox opens (creating) the outbox in dir. A damaged file is set
// aside (renamed), counted as lost and reported: the agent keeps working
// with an empty outbox rather than stop detecting.
func OpenOutbox(dir string, maxPending, maxBytes int) (*Outbox, error) {
	if maxPending <= 0 {
		maxPending = DefaultMaxPending
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	o := &Outbox{path: filepath.Join(dir, "outbox.jsonl"), maxPending: maxPending, maxBytes: maxBytes,
		pending: map[string]Record{}, lost: map[string]int{}}
	damaged, err := o.replay()
	if err != nil {
		return nil, err
	}
	if damaged != "" {
		aside := o.path + ".damaged-" + time.Now().UTC().Format("20060102T150405")
		if err := os.Rename(o.path, aside); err != nil {
			return nil, fmt.Errorf("outbox damaged (%s) and not set aside: %w", damaged, err)
		}
		lost := o.lost
		o.order, o.pending, o.bytes, o.lost = nil, map[string]Record{}, 0, map[string]int{}
		for k, v := range lost {
			o.lost[k] = v
		}
		o.lost[LostQueueDamaged]++ // at least one record; the file is kept aside for review
	}
	f, err := os.OpenFile(o.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	o.f = f
	if fi, err := f.Stat(); err == nil {
		o.size = fi.Size()
	}
	if damaged != "" || o.size > compactAbove {
		if err := o.compactLocked(); err != nil {
			_ = f.Close()
			return nil, err
		}
	}
	return o, nil
}

// ReadCounters reads the outbox of dir without writing anything (safe
// while the agent runs: no lock, no compaction, no file created).
func ReadCounters(dir string) (Counters, error) {
	o := &Outbox{path: filepath.Join(dir, "outbox.jsonl"), pending: map[string]Record{}, lost: map[string]int{}}
	damaged, err := o.replay()
	if err != nil {
		return Counters{}, err
	}
	if damaged != "" {
		return Counters{}, fmt.Errorf("outbox damaged (%s): the agent sets it aside at its next start", damaged)
	}
	return o.countersLocked(), nil
}

// replay reads the file. A torn last line (crash while writing) is
// ignored; any other unreadable line makes the file damaged.
func (o *Outbox) replay() (damaged string, err error) {
	raw, err := os.ReadFile(o.path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	lines := bytes.Split(raw, []byte("\n"))
	for i, ln := range lines {
		if len(ln) == 0 {
			continue
		}
		var e outboxEntry
		if json.Unmarshal(ln, &e) != nil || !o.apply(e) {
			if i == len(lines)-1 {
				return "", nil // torn tail: the write was never reported done
			}
			return fmt.Sprintf("line %d unreadable", i+1), nil
		}
	}
	return "", nil
}

// apply applies one entry; false if it makes no sense.
func (o *Outbox) apply(e outboxEntry) bool {
	switch e.Op {
	case "add":
		if e.Rec == nil || e.Rec.ID == "" {
			return false
		}
		if _, dup := o.pending[e.Rec.ID]; !dup {
			o.order = append(o.order, e.Rec.ID)
			o.pending[e.Rec.ID] = *e.Rec
			o.bytes += recSize(*e.Rec)
		}
	case "ack":
		for _, id := range e.IDs {
			if r, ok := o.pending[id]; ok {
				delete(o.pending, id)
				o.bytes -= recSize(r)
				o.sent++
			}
		}
	case "lost":
		if e.Reason == "" || e.N <= 0 {
			return false
		}
		o.lost[e.Reason] += e.N
	case "state":
		o.sent = e.Sent
		o.lost = map[string]int{}
		for k, v := range e.LostMap {
			o.lost[k] = v
		}
	default:
		return false
	}
	return true
}

func recSize(r Record) int { return len(r.ID) + len(r.Line) + len(r.Event) + 64 }

// write appends and syncs one entry. A write cut short (disk full) leaves
// a fragment: the file is cut back to its last good size, so the next
// entry never follows a fragment (which would make the file unreadable at
// the next start). The check is made before each write too, in case an
// earlier cut failed.
func (o *Outbox) write(e outboxEntry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if fi, err := o.f.Stat(); err != nil {
		return err
	} else if fi.Size() != o.size {
		if err := o.f.Truncate(o.size); err != nil {
			return fmt.Errorf("outbox: a fragment of an earlier write cannot be removed: %w", err)
		}
	}
	if _, err := o.f.Write(b); err != nil {
		_ = o.f.Truncate(o.size)
		return err
	}
	if err := o.f.Sync(); err != nil {
		_ = o.f.Truncate(o.size)
		return err
	}
	o.size += int64(len(b))
	return nil
}

// Add queues r durably. ErrQueueFull or a write error mean r is not
// queued; the loss is counted (best effort when the disk refuses).
func (o *Outbox) Add(r Record) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, dup := o.pending[r.ID]; dup {
		return nil
	}
	if len(o.pending) >= o.maxPending || o.bytes+recSize(r) > o.maxBytes {
		o.lostLocked(LostQueueFull, 1)
		return ErrQueueFull
	}
	if err := o.write(outboxEntry{Op: "add", Rec: &r}); err != nil {
		o.lostLocked(LostQueueWrite, 1)
		return fmt.Errorf("outbox: %w", err)
	}
	o.apply(outboxEntry{Op: "add", Rec: &r})
	return nil
}

// Lost counts records that never reached the outbox (for instance a
// detection the ledger refused, hence never sent).
func (o *Outbox) Lost(reason string, n int) {
	if n <= 0 {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.lostLocked(reason, n)
}

func (o *Outbox) lostLocked(reason string, n int) {
	o.lost[reason] += n // counted in memory even if the file refuses
	_ = o.write(outboxEntry{Op: "lost", N: n, Reason: reason})
}

// Peek returns up to max waiting records, oldest first.
func (o *Outbox) Peek(max int) []Record {
	o.mu.Lock()
	defer o.mu.Unlock()
	var out []Record
	for _, id := range o.order {
		if r, ok := o.pending[id]; ok {
			out = append(out, r)
			if len(out) == max {
				break
			}
		}
	}
	return out
}

// Ack removes acknowledged records. The acknowledgement is synced before
// they leave the queue: a crash in between only resends them (duplicates
// the collector refuses).
func (o *Outbox) Ack(ids []string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	var known []string
	for _, id := range ids {
		if _, ok := o.pending[id]; ok {
			known = append(known, id)
		}
	}
	if len(known) == 0 {
		return nil
	}
	if err := o.write(outboxEntry{Op: "ack", IDs: known}); err != nil {
		return fmt.Errorf("outbox: %w", err)
	}
	o.apply(outboxEntry{Op: "ack", IDs: known})
	if o.size > compactAbove {
		return o.compactLocked()
	}
	return nil
}

// compactLocked rewrites the file with the counters and the waiting
// records only (written to a new file, synced, then renamed).
func (o *Outbox) compactLocked() error {
	// Drop acknowledged identifiers from the order.
	kept := o.order[:0]
	for _, id := range o.order {
		if _, ok := o.pending[id]; ok {
			kept = append(kept, id)
		}
	}
	o.order = kept
	tmp := o.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600) // #nosec G304 -- the agent's own state or quarantine directory; ids generated by the agent
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	enc := json.NewEncoder(w)
	err = enc.Encode(outboxEntry{Op: "state", Sent: o.sent, LostMap: o.lost})
	for _, id := range o.order {
		if err != nil {
			break
		}
		r := o.pending[id]
		err = enc.Encode(outboxEntry{Op: "add", Rec: &r})
	}
	if err == nil {
		err = w.Flush()
	}
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, o.path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(o.path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	nf, err := os.OpenFile(o.path, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_ = o.f.Close()
	o.f = nf
	if fi, err := nf.Stat(); err == nil {
		o.size = fi.Size()
	}
	return nil
}

// Counters returns the figures.
func (o *Outbox) Counters() Counters {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.countersLocked()
}

func (o *Outbox) countersLocked() Counters {
	c := Counters{Pending: len(o.pending), Sent: o.sent, Lost: map[string]int{}}
	for k, v := range o.lost {
		c.Lost[k] = v
	}
	var oldest time.Time
	for _, r := range o.pending {
		if oldest.IsZero() || r.Queued.Before(oldest) {
			oldest = r.Queued
		}
	}
	if !oldest.IsZero() {
		c.OldestPending = &oldest
	}
	return c
}

// LostTotal sums the losses.
func (c Counters) LostTotal() int {
	n := 0
	keys := make([]string, 0, len(c.Lost))
	for k := range c.Lost {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		n += c.Lost[k]
	}
	return n
}

// Close closes the file.
func (o *Outbox) Close() error {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.f.Close()
}
