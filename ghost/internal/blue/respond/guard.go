// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/audit"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Ledger kinds of the emergency stop.
const (
	JournalHalted  = "blue.response.halted"
	JournalResumed = "blue.response.resumed"
)

var (
	// ErrHalted refuses a response while the emergency stop is engaged.
	ErrHalted = errors.New("respond: responses are halted (emergency stop)")
	// ErrHaltNotJournaled: the stop is in force but not yet in the ledger;
	// it will be journaled as soon as the ledger accepts it.
	ErrHaltNotJournaled = errors.New("respond: emergency stop in force, not journaled yet")
	// ErrResumeRefused: resuming is journaled before it takes effect, and
	// only once every stop is journaled.
	ErrResumeRefused = errors.New("respond: resume refused")
)

// Guard is the emergency stop of the responses (study of D20).
//
// The kill switch of the core is journaled before it takes effect: while the
// ledger is down it cannot be engaged, and a token already issued stays
// valid until it expires (D20). For defensive responses, which act on the
// client's systems during an incident, the guard adds a local stop that
// takes effect at once, in memory, without the ledger: every response is
// then refused before it is submitted and again right before it is applied.
// Stopping only refuses, so acting before journaling is safe; the stop is
// journaled as soon as the ledger accepts it (RetryJournal). Resuming
// re-enables actions: it is journaled first, and refused while a stop is
// still unjournaled, so the ledger never shows a resume without its stop.
type Guard struct {
	// journalMu serialises ledger writes; mu is only held briefly, never
	// during a write, so that Halt and Halted never wait for the ledger.
	journalMu   sync.Mutex
	mu          sync.Mutex
	halted      bool
	gen         uint64 // incremented by every Halt
	by, reason  string
	since       time.Time
	unjournaled []map[string]string
	stop        chan struct{} // closed while halted; replaced on resume
	journal     monitor.JournalFunc
	clock       monitor.Clock
	emergency   EmergencyJournal
}

// EmergencyJournal keeps the stops the ledger could not record (package
// emergency): durable, signed, reconciled into the ledger later.
type EmergencyJournal interface {
	Record(ctx context.Context, ev audit.Event) error
	PendingCount() int
}

// SetEmergency sets the local emergency journal.
func (g *Guard) SetEmergency(e EmergencyJournal) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.emergency = e
}

// Restore puts the guard in the halted state after a restart, for a stop
// that only the emergency journal held when the instance stopped: a stop
// never disappears with a restart. Nothing is journaled here (the stop is
// reconciled into the ledger by the emergency journal).
func (g *Guard) Restore(by, reason string, since time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.halted {
		return
	}
	g.halted, g.by, g.reason, g.since = true, by, reason, since.UTC()
	if g.stop == nil {
		g.stop = make(chan struct{})
	}
	close(g.stop)
	g.gen++
}

// GuardState is the visible state of the guard.
type GuardState struct {
	Halted      bool      `json:"halted"`
	By          string    `json:"by,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Since       time.Time `json:"since,omitempty"`
	Unjournaled int       `json:"unjournaled_stops"`
	// KeptLocally counts the records of the emergency journal not yet
	// reconciled into the ledger.
	KeptLocally int `json:"kept_locally,omitempty"`
}

// NewGuard returns a guard, not halted. journal may be set later
// (SetJournal); until then every stop stays unjournaled and resuming is
// refused.
func NewGuard(journal monitor.JournalFunc, clock monitor.Clock) *Guard {
	return &Guard{journal: journal, clock: clock, stop: make(chan struct{})}
}

// watch returns a channel closed when the guard is halted, and whether it
// is halted now. A nil guard is halted.
func (g *Guard) watch() (<-chan struct{}, bool) {
	if g == nil {
		c := make(chan struct{})
		close(c)
		return c, true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.stop == nil {
		g.stop = make(chan struct{})
	}
	return g.stop, g.halted
}

// SetJournal sets the ledger writer (once the ledger is open).
func (g *Guard) SetJournal(j monitor.JournalFunc) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.journal = j
}

// Halted reports whether responses are stopped. A nil guard is halted:
// without a guard, nothing is applied.
func (g *Guard) Halted() bool {
	if g == nil {
		return true
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.halted
}

// State returns the visible state.
func (g *Guard) State() GuardState {
	g.mu.Lock()
	st := GuardState{Halted: g.halted, By: g.by, Reason: g.reason, Since: g.since, Unjournaled: len(g.unjournaled)}
	em := g.emergency
	g.mu.Unlock()
	if em != nil {
		st.KeptLocally = em.PendingCount()
	}
	return st
}

// Halt stops every response at once, then journals the stop. If the ledger
// refuses, the stop stays in force and its entry is kept for RetryJournal;
// the error says so. Halting an already halted guard journals the new
// request too.
func (g *Guard) Halt(ctx context.Context, who, reason string) error {
	who, ok := policy.NormalizeSubject(who)
	if !ok {
		return errors.New("respond: an emergency stop needs a valid identity of who engages it")
	}
	if !utf8.ValidString(reason) || len(reason) > 200 || !printable(reason) {
		reason = "(reason not recorded: invalid text)"
	}
	g.mu.Lock()
	now := g.clock.Now().UTC()
	if !g.halted {
		g.halted, g.by, g.reason, g.since = true, who, reason, now
		if g.stop == nil {
			g.stop = make(chan struct{})
		}
		close(g.stop)
	}
	g.gen++
	entry := map[string]string{"by": who, "reason": reason, "at": now.Format(time.RFC3339Nano)}
	g.unjournaled = append(g.unjournaled, entry)
	g.mu.Unlock()
	if err := g.RetryJournal(ctx); err != nil {
		if kept := g.keepLocally(ctx); kept != "" {
			return fmt.Errorf("%w (%s): %w", ErrHaltNotJournaled, kept, err)
		}
		return fmt.Errorf("%w: %w", ErrHaltNotJournaled, err)
	}
	return nil
}

// keepLocally moves the stops the ledger refused into the emergency
// journal, so that a restart does not lose them. It says what it did.
func (g *Guard) keepLocally(ctx context.Context) string {
	g.journalMu.Lock()
	defer g.journalMu.Unlock()
	g.mu.Lock()
	em := g.emergency
	g.mu.Unlock()
	if em == nil {
		return ""
	}
	for {
		g.mu.Lock()
		if len(g.unjournaled) == 0 {
			g.mu.Unlock()
			return "kept in the emergency journal"
		}
		e := g.unjournaled[0]
		g.mu.Unlock()
		at, _ := time.Parse(time.RFC3339Nano, e["at"])
		if err := em.Record(context.WithoutCancel(ctx), audit.Event{Time: at, Actor: e["by"], Kind: JournalHalted, Data: e}); err != nil {
			return "emergency journal refused it too: " + err.Error()
		}
		g.mu.Lock()
		g.unjournaled = g.unjournaled[1:]
		g.mu.Unlock()
	}
}

// RetryJournal journals the stops not yet in the ledger, in order.
func (g *Guard) RetryJournal(ctx context.Context) error {
	g.journalMu.Lock()
	defer g.journalMu.Unlock()
	return g.retryLocked(ctx)
}

// retryLocked needs journalMu. Only it removes entries, from the front.
func (g *Guard) retryLocked(ctx context.Context) error {
	for {
		g.mu.Lock()
		if len(g.unjournaled) == 0 {
			g.mu.Unlock()
			return nil
		}
		e, j := g.unjournaled[0], g.journal
		g.mu.Unlock()
		if j == nil {
			return errors.New("respond: ledger not available")
		}
		if err := j(ctx, JournalHalted, "", e["by"], e); err != nil {
			return err
		}
		g.mu.Lock()
		g.unjournaled = g.unjournaled[1:]
		g.mu.Unlock()
	}
}

// Resume re-enables responses. Every stop must be journaled first, and the
// resume is journaled before it takes effect (fail closed: on any error the
// guard stays halted).
func (g *Guard) Resume(ctx context.Context, who string) error {
	who, ok := policy.NormalizeSubject(who)
	if !ok {
		return fmt.Errorf("%w: a valid identity is required", ErrResumeRefused)
	}
	g.journalMu.Lock()
	defer g.journalMu.Unlock()
	if err := g.retryLocked(ctx); err != nil {
		return fmt.Errorf("%w: a stop is not journaled yet: %w", ErrResumeRefused, err)
	}
	g.mu.Lock()
	halted, gen, haltedBy, j, em := g.halted, g.gen, g.by, g.journal, g.emergency
	g.mu.Unlock()
	if em != nil && em.PendingCount() > 0 {
		// Reactivation only once every stop kept locally is in the ledger
		// (integrity checked, reconciled): §5.2 of the November 2026 report.
		return fmt.Errorf("%w: %d record(s) of the emergency journal not reconciled into the ledger yet", ErrResumeRefused, em.PendingCount())
	}
	if !halted {
		return nil
	}
	if j == nil {
		return fmt.Errorf("%w: ledger not available", ErrResumeRefused)
	}
	if err := j(ctx, JournalResumed, "", who, map[string]string{"by": who, "halted_by": haltedBy}); err != nil {
		return fmt.Errorf("%w: not journaled: %w", ErrResumeRefused, err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	// A stop engaged while the resume was being written wins: it is newer.
	if g.gen != gen || len(g.unjournaled) > 0 {
		return fmt.Errorf("%w: a new stop was engaged meanwhile", ErrResumeRefused)
	}
	g.halted, g.by, g.reason, g.since = false, "", "", time.Time{}
	g.stop = make(chan struct{})
	return nil
}

func printable(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			return false
		}
	}
	return true
}
