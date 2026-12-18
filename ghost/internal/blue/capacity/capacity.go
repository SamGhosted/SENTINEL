// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package capacity is the continuous test of the defensive capability (B40,
// axis F): benign, marked probes are replayed regularly through the real
// sources, and GHOST checks that each one still goes all the way through
// (source → collector → detection rule → alert) within its deadline.
// A probe that used to pass and now fails is a regression, reported in a
// dated coverage report.
//
// A probe is harmless by construction: its trigger produces one ordinary,
// benign record carrying a random marker (a log line, a failed login on a
// dedicated test account...). Nothing here changes a monitored system, and
// the probe's record is just as untrusted as any other: the marker only lets
// GHOST recognise the record, it grants nothing.
//
// Every run is journaled before its trigger fires (fail closed: no journal,
// no probe), and its result after; the ledger receives the probe ID, the
// source, the marker digest and the stages reached, never event content.
package capacity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
)

// Ledger kinds.
const (
	JournalProbe  = "blue.capacity.probe"
	JournalResult = "blue.capacity.result"
)

// Stage is how far a probe got.
type Stage int

// Stages, in order.
const (
	StageNone     Stage = iota // the trigger failed
	StageSent                  // triggered, never seen by the collector
	StageIngested              // the collector accepted the marked record
	StageDetected              // the expected rule raised an alert on it
)

func (s Stage) String() string {
	return [...]string{"none", "sent", "ingested", "detected"}[s]
}

// Trigger makes a source produce one benign record carrying marker.
type Trigger interface {
	Fire(ctx context.Context, marker string) error
}

// Probe is one declared capability test.
type Probe struct {
	ID         string        // stable identifier, e.g. "ssh-failed-login"
	Source     string        // declared monitor source expected to deliver it
	ExpectRule string        // rule that must alert; empty: ingestion only
	Within     time.Duration // deadline for the whole path
	Trigger    Trigger
}

var idRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// MaxWithin bounds a probe deadline.
const MaxWithin = time.Hour

func (p Probe) check() error {
	if !idRE.MatchString(p.ID) || p.Source == "" || p.Trigger == nil {
		return fmt.Errorf("capacity: probe %q: invalid identifier, source or trigger", p.ID)
	}
	if p.Within <= 0 || p.Within > MaxWithin {
		return fmt.Errorf("capacity: probe %q: deadline must be in (0, %s]", p.ID, MaxWithin)
	}
	return nil
}

// Result is the outcome of one probe run.
type Result struct {
	Probe     string        `json:"probe"`
	Source    string        `json:"source"`
	Rule      string        `json:"rule,omitempty"`
	Started   time.Time     `json:"started"`
	Reached   Stage         `json:"reached"`
	Passed    bool          `json:"passed"`
	IngestIn  time.Duration `json:"ingest_in,omitempty"`
	DetectIn  time.Duration `json:"detect_in,omitempty"`
	Error     string        `json:"error,omitempty"`
	markerSum string
}

// JournalFunc writes one ledger event; an error means it was not recorded.
type JournalFunc func(ctx context.Context, kind string, data map[string]string) error

// Tracker watches the collector output and the alerts for markers. Plug it
// in as a monitor.Sink and as the last detect.Emitter.
type Tracker struct {
	clock func() time.Time
	mu    sync.Mutex
	live  map[string]*pending // by marker
}

type pending struct {
	probe     Probe
	marker    string
	seq       uint64 // Seq of the marked event, 0 until seen
	ingested  time.Time
	detected  time.Time
	done      chan struct{}
	closeOnce sync.Once
}

// NewTracker returns a tracker using clock (time.Now when nil).
func NewTracker(clock func() time.Time) *Tracker {
	if clock == nil {
		clock = time.Now
	}
	return &Tracker{clock: clock, live: map[string]*pending{}}
}

// MaxLive bounds the probes in flight.
const MaxLive = 256

// contains reports whether the event carries marker in its message, its
// source event ID or an attribute value.
func contains(ev monitor.Event, marker string) bool {
	if strings.Contains(ev.Message, marker) || ev.SourceEventID == marker {
		return true
	}
	for _, v := range ev.Attrs {
		if strings.Contains(v, marker) {
			return true
		}
	}
	return false
}

// Observe implements monitor.Sink.
func (t *Tracker) Observe(ev monitor.Event) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range t.live {
		if p.seq != 0 || ev.Source != p.probe.Source || !contains(ev, p.marker) {
			continue
		}
		p.seq, p.ingested = ev.Seq, t.clock()
		if p.probe.ExpectRule == "" {
			p.closeOnce.Do(func() { close(p.done) })
		}
	}
}

// Emit implements detect.Emitter.
func (t *Tracker) Emit(_ context.Context, a detect.Alert) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range t.live {
		if p.seq == 0 || !p.detected.IsZero() || a.Rule != p.probe.ExpectRule {
			continue
		}
		for _, s := range a.Evidence {
			if s == p.seq {
				p.detected = t.clock()
				p.closeOnce.Do(func() { close(p.done) })
				break
			}
		}
	}
	return nil
}

func newMarker() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "ghost-canary-" + hex.EncodeToString(b[:]), nil
}

// Run fires p once and waits for it to go through, at most p.Within. The
// error is non-nil only when the run could not be journaled; a failed probe
// is a Result with Passed false.
func (t *Tracker) Run(ctx context.Context, p Probe, journal JournalFunc) (Result, error) {
	if err := p.check(); err != nil {
		return Result{}, err
	}
	if journal == nil {
		return Result{}, errors.New("capacity: no journal")
	}
	marker, err := newMarker()
	if err != nil {
		return Result{}, err
	}
	sum := sha256.Sum256([]byte(marker))
	res := Result{Probe: p.ID, Source: p.Source, Rule: p.ExpectRule, Started: t.clock(), markerSum: hex.EncodeToString(sum[:])}

	pd := &pending{probe: p, marker: marker, done: make(chan struct{})}
	t.mu.Lock()
	if len(t.live) >= MaxLive {
		t.mu.Unlock()
		return Result{}, errors.New("capacity: too many probes in flight")
	}
	t.live[marker] = pd
	t.mu.Unlock()
	defer func() {
		t.mu.Lock()
		delete(t.live, marker)
		t.mu.Unlock()
	}()

	// Journaled before the trigger fires: no journal, no probe.
	if err := journal(ctx, JournalProbe, map[string]string{
		"probe": p.ID, "source": p.Source, "rule": p.ExpectRule, "marker_digest": res.markerSum,
	}); err != nil {
		return Result{}, fmt.Errorf("capacity: journal: %w", err)
	}

	if err := p.Trigger.Fire(ctx, marker); err != nil {
		res.Error = truncate(err.Error())
	} else {
		res.Reached = StageSent
		timer := time.NewTimer(p.Within)
		select {
		case <-pd.done:
		case <-timer.C:
		case <-ctx.Done():
			res.Error = "interrupted"
		}
		timer.Stop()
	}

	t.mu.Lock()
	if !pd.ingested.IsZero() {
		res.Reached, res.IngestIn = StageIngested, pd.ingested.Sub(res.Started)
	}
	if !pd.detected.IsZero() {
		res.Reached, res.DetectIn = StageDetected, pd.detected.Sub(res.Started)
	}
	t.mu.Unlock()
	res.Passed = res.Reached == StageDetected || (p.ExpectRule == "" && res.Reached == StageIngested)

	data := map[string]string{
		"probe": p.ID, "marker_digest": res.markerSum, "reached": res.Reached.String(),
		"passed": strconv.FormatBool(res.Passed),
	}
	if res.Error != "" {
		data["error"] = res.Error
	}
	if err := journal(context.WithoutCancel(ctx), JournalResult, data); err != nil {
		return res, fmt.Errorf("capacity: journal: %w", err)
	}
	return res, nil
}

// RunAll runs the probes one after the other (sequentially, so that probes
// on the same rule cannot answer for each other).
func (t *Tracker) RunAll(ctx context.Context, probes []Probe, journal JournalFunc) ([]Result, error) {
	out := make([]Result, 0, len(probes))
	for _, p := range probes {
		r, err := t.Run(ctx, p, journal)
		if err != nil {
			return out, err
		}
		out = append(out, r)
	}
	return out, nil
}

func truncate(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

// Report is the dated coverage report of one run, compared with the
// previous one.
type Report struct {
	Date        time.Time `json:"date"`
	Results     []Result  `json:"results"`
	Passed      int       `json:"passed"`
	Total       int       `json:"total"`
	Regressions []string  `json:"regressions"` // probes that passed last time and fail now
	Recovered   []string  `json:"recovered"`   // probes that failed last time and pass now
}

// NewReport builds the report of cur, compared with prev (may be nil).
func NewReport(date time.Time, cur, prev []Result) Report {
	r := Report{Date: date.UTC(), Results: cur, Total: len(cur)}
	before := map[string]bool{}
	for _, p := range prev {
		before[p.Probe] = p.Passed
	}
	for _, c := range cur {
		if c.Passed {
			r.Passed++
		}
		was, known := before[c.Probe]
		switch {
		case known && was && !c.Passed:
			r.Regressions = append(r.Regressions, c.Probe)
		case known && !was && c.Passed:
			r.Recovered = append(r.Recovered, c.Probe)
		}
	}
	sort.Strings(r.Regressions)
	sort.Strings(r.Recovered)
	return r
}

// Text renders the report in French for the weekly mail or the console.
func (r Report) Text() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Capacité défensive – %s\n", r.Date.Format("2006-01-02 15:04 MST"))
	fmt.Fprintf(&b, "Sondes réussies : %d / %d\n", r.Passed, r.Total)
	if len(r.Regressions) > 0 {
		fmt.Fprintf(&b, "RÉGRESSIONS : %s\n", strings.Join(r.Regressions, ", "))
	}
	if len(r.Recovered) > 0 {
		fmt.Fprintf(&b, "Rétablies : %s\n", strings.Join(r.Recovered, ", "))
	}
	labels := map[Stage]string{
		StageNone: "déclenchement impossible", StageSent: "jamais reçue par le collecteur",
		StageIngested: "reçue mais non détectée", StageDetected: "détectée",
	}
	for _, c := range r.Results {
		state := "OK"
		if !c.Passed {
			state = "ÉCHEC – " + labels[c.Reached]
		}
		fmt.Fprintf(&b, "- %s (source %s", c.Probe, c.Source)
		if c.Rule != "" {
			fmt.Fprintf(&b, ", règle %s", c.Rule)
		}
		fmt.Fprintf(&b, ") : %s", state)
		if c.Passed {
			d := c.IngestIn
			if c.DetectIn > 0 {
				d = c.DetectIn
			}
			fmt.Fprintf(&b, " en %s", d.Round(time.Millisecond))
		}
		if c.Error != "" {
			fmt.Fprintf(&b, " (%s)", c.Error)
		}
		b.WriteByte('\n')
	}
	return b.String()
}

// TriggerFunc adapts a function to Trigger.
type TriggerFunc func(ctx context.Context, marker string) error

// Fire implements Trigger.
func (f TriggerFunc) Fire(ctx context.Context, marker string) error { return f(ctx, marker) }
