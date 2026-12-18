// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package hunt is the threat hunting of the blue module (palier D4):
// hypotheses an analyst writes down, saves, and runs against the stored
// history of events.
//
// A hypothesis is a statement to test ("a program run on a single host may
// have been brought in by an unauthorized actor"), its MITRE ATT&CK
// techniques, and how to test it: a query of the event store over a
// look-back period, and fields to stack (count values, rarest first). It
// is data, never code: nothing in a hypothesis is executed.
//
// The book of hypotheses is a hash-chained journal: every save is a new
// version, a retired hypothesis stays in the book (no erasure), and the
// book is verified when it is opened. Each save is journaled in the GHOST
// ledger before it is written; each run is journaled before its results
// are shown. A hunt reads the history; it changes no monitored system.
package hunt

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// Ledger kinds.
const (
	JournalSaved = "blue.hunt.saved"
	JournalRun   = "blue.hunt.run"
)

// Hypothesis is one saved hunt. Version, Author and Saved are set by the
// book.
type Hypothesis struct {
	ID         string   `json:"id"`
	Version    int      `json:"version"`
	Title      string   `json:"title"`
	Hypothesis string   `json:"hypothesis"`
	Attack     []string `json:"attack,omitempty"`
	Org        string   `json:"org"`
	// Query selects the events; its period comes from LookbackHours at
	// each run (From and To must be empty), and Limit bounds the events
	// shown (default 100).
	Query         store.Query `json:"query"`
	LookbackHours int         `json:"lookback_hours"` // default 168 (7 days)
	Stack         []string    `json:"stack,omitempty"`
	Top           int         `json:"top,omitempty"`
	Retired       bool        `json:"retired,omitempty"`
	Author        string      `json:"author"`
	Saved         time.Time   `json:"saved"`
}

// Bounds of a hypothesis.
const (
	MaxLookbackHours = 24 * 365
	maxTitle         = 160
	maxStatement     = 2000
	maxHypotheses    = 10_000
	DefaultShown     = 100
)

var (
	idRE        = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	orgRE       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	techniqueRE = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)
)

// ErrInvalid refuses a malformed hypothesis.
var ErrInvalid = errors.New("hunt: invalid hypothesis")

func printable(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f || r == 0x061c {
			return false
		}
	}
	return true
}

// Validate checks a hypothesis before it is saved.
func (h *Hypothesis) Validate() error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w %q: %s", ErrInvalid, h.ID, fmt.Sprintf(format, a...))
	}
	if !idRE.MatchString(h.ID) {
		return fmt.Errorf("%w: the identifier must be 1 to 64 of a-z 0-9 . _ -", ErrInvalid)
	}
	if h.Title == "" || !printable(h.Title, maxTitle) {
		return bad("title must be 1 to %d printable bytes", maxTitle)
	}
	if h.Hypothesis == "" || !printable(h.Hypothesis, maxStatement) {
		return bad("the hypothesis must be 1 to %d printable bytes", maxStatement)
	}
	if len(h.Attack) > 8 {
		return bad("at most 8 ATT&CK techniques")
	}
	for _, t := range h.Attack {
		if !techniqueRE.MatchString(t) {
			return bad("invalid ATT&CK technique %q", t)
		}
	}
	if !orgRE.MatchString(h.Org) {
		return bad("an organization is required")
	}
	if h.Query.Org != "" && h.Query.Org != h.Org {
		return bad("the query belongs to another organization")
	}
	h.Query.Org = h.Org
	if !h.Query.From.IsZero() || !h.Query.To.IsZero() {
		return bad("the period is given by lookback_hours, not by from/to")
	}
	if h.LookbackHours == 0 {
		h.LookbackHours = 24 * 7
	}
	if h.LookbackHours < 1 || h.LookbackHours > MaxLookbackHours {
		return bad("lookback_hours must be between 1 and %d", MaxLookbackHours)
	}
	if h.Query.Limit == 0 {
		h.Query.Limit = DefaultShown
	}
	if h.Query.Limit < 1 || h.Query.Limit > store.MaxLimit {
		return bad("the query limit must be between 1 and %d", store.MaxLimit)
	}
	if err := store.CheckQuery(h.Query); err != nil {
		return bad("%v", err)
	}
	if len(h.Stack) > store.MaxStackFields {
		return bad("at most %d fields to stack", store.MaxStackFields)
	}
	for _, f := range h.Stack {
		if !store.ValidStackField(f) {
			return bad("field %q cannot be stacked", f)
		}
	}
	if h.Top < 0 || h.Top > store.MaxTop {
		return bad("top must be between 0 and %d", store.MaxTop)
	}
	return nil
}

// Querier is what a hunt reads: the event store.
type Querier interface {
	Query(ctx context.Context, q store.Query) (store.Result, error)
	Stack(ctx context.Context, sq store.StackQuery) (store.StackResult, error)
}

// Config configures a Book.
type Config struct {
	Dir     string // the book's directory (created 0700)
	Journal monitor.JournalFunc
	Clock   monitor.Clock
	Store   Querier // nil: hypotheses can be saved, not run
}

// Book holds the hypotheses.
type Book struct {
	cfg  Config
	mu   sync.Mutex
	j    *persist.Journal
	hyps map[string]Hypothesis // latest version
	runs map[string]RunSummary // last run, in memory
}

const label = "ghost-blue-hunts"

// Open opens (or creates) the book and verifies it.
func Open(cfg Config) (*Book, error) {
	if cfg.Journal == nil || cfg.Clock == nil || cfg.Dir == "" {
		return nil, errors.New("hunt: a directory, a journal and a clock are required")
	}
	j, datas, err := persist.Open(filepath.Join(cfg.Dir, "book.jsonl"), label)
	if err != nil {
		return nil, fmt.Errorf("hunt: book: %w", err)
	}
	b := &Book{cfg: cfg, j: j, hyps: map[string]Hypothesis{}, runs: map[string]RunSummary{}}
	for i, d := range datas {
		var h Hypothesis
		// Re-validated as when saved: the book is chained, not signed, and
		// a hypothesis never changes organization.
		if err := json.Unmarshal(d, &h); err != nil || h.Validate() != nil || h.Author == "" {
			_ = j.Close()
			return nil, fmt.Errorf("hunt: book entry %d is not a valid hypothesis", i+1)
		}
		if prev, exists := b.hyps[h.ID]; h.Version != prev.Version+1 || (exists && prev.Org != h.Org) {
			_ = j.Close()
			return nil, fmt.Errorf("hunt: book entry %d is not a valid next version", i+1)
		}
		b.hyps[h.ID] = h
	}
	return b, nil
}

// Close releases the book.
func (b *Book) Close() error { return b.j.Close() }

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Save validates h and stores it as the next version of its ID. The save
// is journaled first: if the ledger refuses, nothing is saved.
func (b *Book) Save(ctx context.Context, h Hypothesis, who string) (Hypothesis, error) {
	if who == "" {
		return Hypothesis{}, errors.New("hunt: a hypothesis needs its author")
	}
	if err := h.Validate(); err != nil {
		return Hypothesis{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	prev, exists := b.hyps[h.ID]
	if !exists && len(b.hyps) >= maxHypotheses {
		return Hypothesis{}, fmt.Errorf("hunt: the book is full (%d hypotheses)", maxHypotheses)
	}
	if exists && prev.Org != h.Org {
		return Hypothesis{}, fmt.Errorf("%w %q: it belongs to another organization", ErrInvalid, h.ID)
	}
	h.Version, h.Author, h.Saved = prev.Version+1, who, b.cfg.Clock.Now().UTC()
	return h, b.write(ctx, h, who)
}

// Retire keeps the hypothesis in the book, marked retired (a new version).
func (b *Book) Retire(ctx context.Context, id, who string) (Hypothesis, error) {
	if who == "" {
		return Hypothesis{}, errors.New("hunt: retiring needs who retires")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	h, ok := b.hyps[id]
	if !ok {
		return Hypothesis{}, fmt.Errorf("hunt: unknown hypothesis %q", id)
	}
	if h.Retired {
		return h, nil
	}
	h.Version, h.Retired, h.Author, h.Saved = h.Version+1, true, who, b.cfg.Clock.Now().UTC()
	return h, b.write(ctx, h, who)
}

func (b *Book) write(ctx context.Context, h Hypothesis, who string) error {
	raw, err := json.Marshal(h)
	if err != nil {
		return err
	}
	data := map[string]string{"hunt": h.ID, "version": strconv.Itoa(h.Version), "org": h.Org, "digest": digest(raw),
		"retired": strconv.FormatBool(h.Retired)}
	if err := b.cfg.Journal(ctx, JournalSaved, "", who, data); err != nil {
		return fmt.Errorf("hunt: save not journaled, nothing saved: %w", err)
	}
	if err := b.j.Append(raw); err != nil {
		return fmt.Errorf("hunt: book: %w", err)
	}
	b.hyps[h.ID] = h
	return nil
}

// Entry is a hypothesis and its last run (since the start).
type Entry struct {
	Hypothesis
	LastRun *RunSummary `json:"last_run,omitempty"`
}

// List returns the hypotheses, by ID; retired ones only on request.
func (b *Book) List(org string, retired bool) []Entry {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Entry{}
	for _, h := range b.hyps {
		if (org != "" && h.Org != org) || (h.Retired && !retired) {
			continue
		}
		e := Entry{Hypothesis: h}
		if r, ok := b.runs[h.ID]; ok {
			e.LastRun = &r
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get returns the latest version of a hypothesis.
func (b *Book) Get(id string) (Hypothesis, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	h, ok := b.hyps[id]
	return h, ok
}

// RunRequest runs a hypothesis; From and To replace the look-back period.
type RunRequest struct {
	ID   string    `json:"id"`
	From time.Time `json:"from,omitempty"`
	To   time.Time `json:"to,omitempty"`
}

// RunSummary is what a run found, in short.
type RunSummary struct {
	Hunt       string    `json:"hunt"`
	Version    int       `json:"version"`
	By         string    `json:"by"`
	At         time.Time `json:"at"`
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	Matched    int       `json:"matched"`    // events matching (stacked)
	Shown      int       `json:"shown"`      // events returned
	Incomplete bool      `json:"incomplete"` // the scan budget stopped it
}

// RunResult is a run: the summary, the events (bounded) and the stacks.
type RunResult struct {
	Summary RunSummary        `json:"summary"`
	Events  store.Result      `json:"events"`
	Stacks  store.StackResult `json:"stacks"`
}

// Run tests a hypothesis against the history. The run is journaled before
// its results are returned; a retired hypothesis does not run.
func (b *Book) Run(ctx context.Context, r RunRequest, who string) (RunResult, error) {
	if who == "" {
		return RunResult{}, errors.New("hunt: a run needs who hunts")
	}
	if b.cfg.Store == nil {
		return RunResult{}, errors.New("hunt: the event store is disabled: there is no history to hunt in")
	}
	h, ok := b.Get(r.ID)
	if !ok {
		return RunResult{}, fmt.Errorf("hunt: unknown hypothesis %q", r.ID)
	}
	if h.Retired {
		return RunResult{}, fmt.Errorf("hunt: hypothesis %q is retired", r.ID)
	}
	now := b.cfg.Clock.Now().UTC()
	q := h.Query
	q.Org = h.Org
	q.From, q.To = now.Add(-time.Duration(h.LookbackHours)*time.Hour), now
	if !r.From.IsZero() {
		q.From = r.From
	}
	if !r.To.IsZero() {
		q.To = r.To
	}
	if q.To.Before(q.From) || q.To.Sub(q.From) > MaxLookbackHours*time.Hour {
		return RunResult{}, fmt.Errorf("hunt: the period must end after it starts and last at most %d hours", MaxLookbackHours)
	}
	var res RunResult
	var err error
	if res.Events, err = b.cfg.Store.Query(ctx, q); err != nil {
		return RunResult{}, err
	}
	matched := len(res.Events.Events)
	incomplete := res.Events.Incomplete
	if len(h.Stack) > 0 {
		if res.Stacks, err = b.cfg.Store.Stack(ctx, store.StackQuery{Query: q, Fields: h.Stack, Top: h.Top}); err != nil {
			return RunResult{}, err
		}
		matched, incomplete = res.Stacks.Matched, incomplete || res.Stacks.Incomplete
	}
	res.Summary = RunSummary{Hunt: h.ID, Version: h.Version, By: who, At: now, From: q.From, To: q.To,
		Matched: matched, Shown: len(res.Events.Events), Incomplete: incomplete}
	data := map[string]string{
		"hunt": h.ID, "version": strconv.Itoa(h.Version), "org": h.Org,
		"from": q.From.Format(time.RFC3339), "to": q.To.Format(time.RFC3339),
		"matched": strconv.Itoa(matched), "shown": strconv.Itoa(res.Summary.Shown), "incomplete": strconv.FormatBool(incomplete),
	}
	if err := b.cfg.Journal(ctx, JournalRun, "", who, data); err != nil {
		return RunResult{}, errors.Join(errors.New("hunt: run not journaled, nothing shown"), err)
	}
	b.mu.Lock()
	b.runs[h.ID] = res.Summary
	b.mu.Unlock()
	return res, nil
}
