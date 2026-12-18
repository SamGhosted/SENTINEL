// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package queue is the analysts' alert queue (evolution E17): who takes an
// alert in charge and when, escalations to the client, the time spent per
// alert, and the service commitments (time to take in charge, by
// severity), for the contracts and the invoicing.
//
// The qualification (true or false positive) stays the improvement book's
// verdict (palier D7): it feeds the tuning of the rules; the queue reads it
// to show what is still to qualify.
package queue

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
)

// SLA gives the time to take an alert in charge, by severity (minutes).
type SLA struct {
	Critical int `json:"critical_minutes,omitempty"` // default 15
	High     int `json:"high_minutes,omitempty"`     // default 60
	Medium   int `json:"medium_minutes,omitempty"`   // default 240
	Low      int `json:"low_minutes,omitempty"`      // default 1440
}

func (s SLA) of(sev detect.Severity) time.Duration {
	pick := func(v, d int) time.Duration {
		if v <= 0 {
			v = d
		}
		return time.Duration(v) * time.Minute
	}
	switch sev {
	case detect.SevCritical:
		return pick(s.Critical, 15)
	case detect.SevHigh:
		return pick(s.High, 60)
	case detect.SevMedium:
		return pick(s.Medium, 240)
	case detect.SevLow:
		return pick(s.Low, 1440)
	}
	return 0 // info: no commitment
}

// Check validates the commitments (0: default; at most 30 days).
func (s SLA) Check() error {
	for _, v := range []int{s.Critical, s.High, s.Medium, s.Low} {
		if v < 0 || v > 30*24*60 {
			return errors.New("queue: commitments must be 0 (default) to 43200 minutes")
		}
	}
	return nil
}

// Work is one time entry.
type Work struct {
	By      string    `json:"by"`
	At      time.Time `json:"at"`
	Minutes int       `json:"minutes"`
	Note    string    `json:"note,omitempty"`
}

// Escalation is one escalation to the client.
type Escalation struct {
	By   string    `json:"by"`
	At   time.Time `json:"at"`
	Note string    `json:"note"`
}

// Entry is the queue state of one alert.
type Entry struct {
	Alert       string          `json:"alert"`
	Org         string          `json:"org"`
	Rule        string          `json:"rule"`
	Severity    detect.Severity `json:"severity"`
	Raised      time.Time       `json:"raised"`
	ClaimedBy   string          `json:"claimed_by,omitempty"`
	ClaimedAt   time.Time       `json:"claimed_at,omitempty"`
	Escalations []Escalation    `json:"escalations,omitempty"`
	Work        []Work          `json:"work,omitempty"`
}

// Journal records a change before it is applied (fail closed).
type Journal func(ctx context.Context, kind, who string, data map[string]string) error

// Book holds the queue.
type Book struct {
	mu      sync.Mutex
	path    string
	journal Journal
	sla     SLA
	entries map[string]*Entry
}

// MaxEntries bounds the book (the oldest closed go first).
const MaxEntries = 50_000

// Open reads the book.
func Open(path string, sla SLA, j Journal) (*Book, error) {
	if j == nil {
		return nil, errors.New("queue: a journal is required")
	}
	if err := sla.Check(); err != nil {
		return nil, err
	}
	b := &Book{path: path, journal: j, sla: sla, entries: map[string]*Entry{}}
	raw, err := os.ReadFile(path) // #nosec G304 -- the instance's own file
	if err == nil {
		var list []*Entry
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, errors.New("queue: damaged book")
		}
		for _, e := range list {
			b.entries[e.Alert] = e
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return b, nil
}

func (b *Book) save() error {
	list := make([]*Entry, 0, len(b.entries))
	for _, e := range b.entries {
		list = append(list, e)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Alert < list[j].Alert })
	raw, _ := json.Marshal(list)
	f, err := os.CreateTemp(filepath.Dir(b.path), ".queue-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, b.path)
}

func (b *Book) entry(a detect.Alert) *Entry {
	e, ok := b.entries[a.ID]
	if !ok {
		e = &Entry{Alert: a.ID, Org: a.Org, Rule: a.Rule, Severity: a.Severity, Raised: a.LastSeen}
		b.entries[a.ID] = e
	}
	return e
}

// ErrTaken refuses taking an alert someone else already holds.
var ErrTaken = errors.New("queue: the alert is already taken in charge by someone else")

// Claim takes an alert in charge (journaled). Taking over from someone
// else needs reassign.
func (b *Book) Claim(ctx context.Context, a detect.Alert, who string, reassign bool, now time.Time) (Entry, error) {
	if who == "" {
		return Entry{}, errors.New("queue: who takes the alert is required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.entries[a.ID]; !ok && len(b.entries) >= MaxEntries {
		return Entry{}, errors.New("queue: the book is full")
	}
	e := b.entry(a)
	if e.ClaimedBy != "" && e.ClaimedBy != who && !reassign {
		return *e, ErrTaken
	}
	if err := b.journal(ctx, "blue.queue.claim", who, map[string]string{"alert": a.ID, "org": a.Org, "previous": e.ClaimedBy}); err != nil {
		return Entry{}, errors.Join(errors.New("queue: not journaled, nothing changed"), err)
	}
	if e.ClaimedAt.IsZero() {
		e.ClaimedAt = now.UTC()
	}
	e.ClaimedBy = who
	return *e, b.save()
}

// Escalate records an escalation to the client (the caller notifies).
func (b *Book) Escalate(ctx context.Context, a detect.Alert, who, note string, now time.Time) (Entry, error) {
	note = strings.TrimSpace(note)
	if who == "" || note == "" || len(note) > 2000 {
		return Entry{}, errors.New("queue: an escalation needs who and a note (at most 2000 characters)")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entry(a)
	if len(e.Escalations) >= 50 {
		return Entry{}, errors.New("queue: too many escalations")
	}
	if err := b.journal(ctx, "blue.queue.escalate", who, map[string]string{"alert": a.ID, "org": a.Org}); err != nil {
		return Entry{}, errors.Join(errors.New("queue: not journaled, nothing changed"), err)
	}
	e.Escalations = append(e.Escalations, Escalation{By: who, At: now.UTC(), Note: note})
	return *e, b.save()
}

// LogTime records time spent on an alert (1 minute to 24 hours).
func (b *Book) LogTime(ctx context.Context, a detect.Alert, who string, minutes int, note string, now time.Time) (Entry, error) {
	if who == "" || minutes < 1 || minutes > 24*60 || len(note) > 500 {
		return Entry{}, errors.New("queue: time entries are 1 to 1440 minutes, with who")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	e := b.entry(a)
	if len(e.Work) >= 500 {
		return Entry{}, errors.New("queue: too many time entries")
	}
	if err := b.journal(ctx, "blue.queue.time", who, map[string]string{"alert": a.ID, "org": a.Org, "minutes": fmt.Sprint(minutes)}); err != nil {
		return Entry{}, errors.Join(errors.New("queue: not journaled, nothing changed"), err)
	}
	e.Work = append(e.Work, Work{By: who, At: now.UTC(), Minutes: minutes, Note: strings.TrimSpace(note)})
	return *e, b.save()
}

// Item is one alert of the queue view.
type Item struct {
	Entry
	Title    string    `json:"title"`
	Verdict  string    `json:"verdict,omitempty"` // from the improvement book (D7)
	Due      time.Time `json:"take_by,omitempty"`
	SLAState string    `json:"sla"` // waiting, met, late, breached (taken late), none
}

// View lists the alerts with their queue state at now: the alerts not yet
// qualified first, the most urgent first. verdicts maps an alert to its
// verdict.
func (b *Book) View(alerts []detect.Alert, verdicts map[string]string, now time.Time) []Item {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := []Item{}
	for _, a := range alerts {
		e, ok := b.entries[a.ID]
		var x Entry
		if ok {
			x = *e
		} else {
			x = Entry{Alert: a.ID, Org: a.Org, Rule: a.Rule, Severity: a.Severity, Raised: a.LastSeen}
		}
		it := Item{Entry: x, Title: a.Title, Verdict: verdicts[a.ID], SLAState: "none"}
		if d := b.sla.of(a.Severity); d > 0 {
			it.Due = x.Raised.Add(d)
			switch {
			case !x.ClaimedAt.IsZero() && !x.ClaimedAt.After(it.Due):
				it.SLAState = "met"
			case !x.ClaimedAt.IsZero():
				it.SLAState = "breached"
			case now.After(it.Due):
				it.SLAState = "late"
			default:
				it.SLAState = "waiting"
			}
		}
		out = append(out, it)
	}
	sort.SliceStable(out, func(i, j int) bool {
		qi, qj := out[i].Verdict == "", out[j].Verdict == ""
		if qi != qj {
			return qi
		}
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].Raised.Before(out[j].Raised)
	})
	return out
}

// Line is one line of the activity report (per organisation and expert).
type Line struct {
	Org      string `json:"org"`
	Expert   string `json:"expert"`
	Minutes  int    `json:"minutes"`
	Alerts   int    `json:"alerts"`
	Claimed  int    `json:"claimed"`
	Met      int    `json:"sla_met"`
	Breached int    `json:"sla_breached"`
}

// Report sums up the time spent and the commitments kept from from to to,
// both included (for invoicing and the service reviews).
func (b *Book) Report(from, to time.Time) []Line {
	b.mu.Lock()
	defer b.mu.Unlock()
	acc := map[[2]string]*Line{}
	line := func(org, who string) *Line {
		k := [2]string{org, who}
		if acc[k] == nil {
			acc[k] = &Line{Org: org, Expert: who}
		}
		return acc[k]
	}
	for _, e := range b.entries {
		seen := map[string]bool{}
		for _, w := range e.Work {
			if w.At.Before(from) || w.At.After(to) {
				continue
			}
			l := line(e.Org, w.By)
			l.Minutes += w.Minutes
			if !seen[w.By] {
				seen[w.By] = true
				l.Alerts++
			}
		}
		if e.ClaimedBy != "" && !e.ClaimedAt.Before(from) && !e.ClaimedAt.After(to) {
			l := line(e.Org, e.ClaimedBy)
			l.Claimed++
			if d := b.sla.of(e.Severity); d > 0 {
				if e.ClaimedAt.After(e.Raised.Add(d)) {
					l.Breached++
				} else {
					l.Met++
				}
			}
		}
	}
	out := []Line{}
	for _, l := range acc {
		out = append(out, *l)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Org != out[j].Org {
			return out[i].Org < out[j].Org
		}
		return out[i].Expert < out[j].Expert
	})
	return out
}
