// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package improve is the continuous improvement of the blue module
// (palier D7): the feedback loop of the analysts on alerts and the tuning
// it suggests, the verification of the detection against declared
// exercises (the blue side of §15.2), the detection regression suite, and
// the periodic report.
//
// GHOST proposes, the administrator decides: a tuning suggestion is a
// snippet of world.json the administrator may apply; nothing here changes a
// rule by itself. Every record (verdict, exercise, scenario) is journaled
// in the GHOST ledger before it is written to a hash-chained book; the
// ledger receives identifiers, rules, verdicts and counts, never the
// analyst's comment, an entity value or event content. Nothing here acts
// on a monitored system.
package improve

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"unicode/utf8"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/persist"
)

// Record kinds of the book.
const (
	kindFeedback = "feedback"
	kindExercise = "exercise"
	kindScenario = "scenario"
)

type record struct {
	Kind string          `json:"kind"`
	Data json.RawMessage `json:"data"`
}

// Config configures a Book.
type Config struct {
	Dir     string // created 0700: book.jsonl and scenarios/
	Journal monitor.JournalFunc
	Clock   monitor.Clock
}

// Book holds the verdicts, exercises and regression scenarios.
type Book struct {
	cfg       Config
	mu        sync.Mutex
	j         *persist.Journal
	feedback  []Feedback
	byAlert   map[string]int // alert -> index of its latest verdict
	exercises map[string]Exercise
	scenarios map[string]Scenario
}

const label = "ghost-blue-improve"

var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Bounds.
const (
	MaxFeedback  = 200_000
	MaxExercises = 1000
	MaxScenarios = 500
	maxComment   = 1000
	maxTitle     = 160
)

// ErrInvalid refuses malformed input.
var ErrInvalid = errors.New("improve: invalid input")

// Open opens (or creates) the book and verifies it.
func Open(cfg Config) (*Book, error) {
	if cfg.Dir == "" || cfg.Journal == nil || cfg.Clock == nil {
		return nil, errors.New("improve: a directory, a journal and a clock are required")
	}
	if err := os.MkdirAll(filepath.Join(cfg.Dir, "scenarios"), 0o700); err != nil {
		return nil, err
	}
	j, datas, err := persist.Open(filepath.Join(cfg.Dir, "book.jsonl"), label)
	if err != nil {
		return nil, fmt.Errorf("improve: book: %w", err)
	}
	b := &Book{cfg: cfg, j: j, byAlert: map[string]int{}, exercises: map[string]Exercise{}, scenarios: map[string]Scenario{}}
	for i, d := range datas {
		var r record
		if err := json.Unmarshal(d, &r); err != nil {
			_ = j.Close()
			return nil, fmt.Errorf("improve: book entry %d unreadable", i+1)
		}
		if err := b.apply(r); err != nil {
			_ = j.Close()
			return nil, fmt.Errorf("improve: book entry %d: %w", i+1, err)
		}
	}
	return b, nil
}

// Close releases the book.
func (b *Book) Close() error { return b.j.Close() }

func (b *Book) apply(r record) error {
	switch r.Kind {
	case kindFeedback:
		var f Feedback
		if err := json.Unmarshal(r.Data, &f); err != nil {
			return err
		}
		if f.Alert == "" || !orgRE.MatchString(f.Org) {
			return errors.New("invalid verdict")
		}
		b.byAlert[f.Alert] = len(b.feedback)
		b.feedback = append(b.feedback, f)
	case kindExercise:
		var x Exercise
		if err := json.Unmarshal(r.Data, &x); err != nil {
			return err
		}
		if !idRE.MatchString(x.ID) || !orgRE.MatchString(x.Org) {
			return errors.New("invalid exercise")
		}
		b.exercises[x.ID] = x
	case kindScenario:
		var s Scenario
		if err := json.Unmarshal(r.Data, &s); err != nil {
			return err
		}
		// The digest names a file: it must be one (no path).
		if !idRE.MatchString(s.ID) || !digestRE.MatchString(s.Digest) || (s.Org != "" && !orgRE.MatchString(s.Org)) {
			return errors.New("invalid scenario")
		}
		b.scenarios[s.ID] = s
	default:
		return fmt.Errorf("unknown kind %q", r.Kind)
	}
	return nil
}

// write journals (ledger first), writes to the book and applies. b.mu is
// held.
func (b *Book) write(ctx context.Context, kind, ledgerKind, who string, v any, ledgerData map[string]string) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := b.cfg.Journal(ctx, ledgerKind, "", who, ledgerData); err != nil {
		return fmt.Errorf("improve: not journaled, nothing recorded: %w", err)
	}
	rec, err := json.Marshal(record{Kind: kind, Data: raw})
	if err != nil {
		return err
	}
	if err := b.j.Append(rec); err != nil {
		return fmt.Errorf("improve: book: %w", err)
	}
	return b.apply(record{Kind: kind, Data: raw})
}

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
