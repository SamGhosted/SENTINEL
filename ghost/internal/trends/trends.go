// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package trends keeps one snapshot of the security state per day
// (evolution E11): the global score, a score per machine and per domain,
// and the findings present. From them come the curves over twelve months
// and the comparison of two dates (new, fixed, persistent findings).
//
// Snapshots are small JSON files, one per day (the latest of the day
// wins), written atomically; at most MaxDays are kept.
package trends

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"
)

// MaxDays bounds the history (a bit more than a year).
const MaxDays = 400

// MaxFindings bounds the findings of one snapshot.
const MaxFindings = 20000

// Finding is what a snapshot keeps of a finding.
type Finding struct {
	Title    string `json:"title"`
	Target   string `json:"target"`
	Severity string `json:"severity"`
}

// Snapshot is the state of one day.
type Snapshot struct {
	Day      string             `json:"day"` // 2006-01-02 (UTC)
	At       time.Time          `json:"at"`
	Global   int                `json:"global"`  // 0..100, higher is better
	Hosts    map[string]int     `json:"hosts"`   // machine -> score
	Domains  map[string]int     `json:"domains"` // domain -> score
	Findings map[string]Finding `json:"findings"`
}

// Store keeps the snapshots in a directory.
type Store struct{ dir string }

// Open opens (and creates) the directory.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir: dir}, nil
}

var dayRE = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}$`)

// Record writes the snapshot of its day (replacing an earlier one of the
// same day) and drops the days beyond MaxDays.
func (s *Store) Record(sn Snapshot) error {
	sn.At = sn.At.UTC()
	sn.Day = sn.At.Format("2006-01-02")
	if len(sn.Findings) > MaxFindings {
		return errors.New("trends: too many findings in one snapshot")
	}
	b, _ := json.Marshal(sn)
	f, err := os.CreateTemp(s.dir, ".snap-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(s.dir, sn.Day+".json")); err != nil {
		return err
	}
	days := s.days()
	for len(days) > MaxDays {
		_ = os.Remove(filepath.Join(s.dir, days[0]+".json"))
		days = days[1:]
	}
	return nil
}

func (s *Store) days() []string {
	files, _ := filepath.Glob(filepath.Join(s.dir, "*.json"))
	var out []string
	for _, f := range files {
		d := filepath.Base(f[:len(f)-5])
		if dayRE.MatchString(d) {
			out = append(out, d)
		}
	}
	sort.Strings(out)
	return out
}

// Get reads the snapshot of a day.
func (s *Store) Get(day string) (Snapshot, error) {
	if !dayRE.MatchString(day) {
		return Snapshot{}, errors.New("trends: a day is YYYY-MM-DD")
	}
	raw, err := os.ReadFile(filepath.Join(s.dir, day+".json")) // #nosec G304 -- a validated day in the store
	if err != nil {
		return Snapshot{}, fmt.Errorf("trends: no snapshot for %s", day)
	}
	var sn Snapshot
	if err := json.Unmarshal(raw, &sn); err != nil {
		return Snapshot{}, errors.New("trends: damaged snapshot")
	}
	return sn, nil
}

// Days lists the recorded days, oldest first.
func (s *Store) Days() []string { return s.days() }

// At returns the latest snapshot on or before day ("" for none).
func (s *Store) At(day string) (Snapshot, bool) {
	ds := s.days()
	i := sort.SearchStrings(ds, day)
	if i < len(ds) && ds[i] == day {
		sn, err := s.Get(ds[i])
		return sn, err == nil
	}
	if i == 0 {
		return Snapshot{}, false
	}
	sn, err := s.Get(ds[i-1])
	return sn, err == nil
}

// Curve is one score over the months: one point per month (the month's
// last snapshot), NaN when the month has none.
type Curve struct {
	Labels []string  `json:"labels"` // "2026-01"
	Values []float64 `json:"-"`
	// Points is Values for JSON (null for a month without data).
	Points []*float64 `json:"points"`
}

// What selects the score of a curve: "" for the global score, or a machine
// or a domain name.
type What struct {
	Host   string
	Domain string
}

// Months returns the curve over the n months ending with the month of now.
func (s *Store) Months(w What, n int, now time.Time) Curve {
	if n < 1 || n > 36 {
		n = 12
	}
	end := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	var c Curve
	for i := n - 1; i >= 0; i-- {
		m := end.AddDate(0, -i, 0)
		last := m.AddDate(0, 1, -1).Format("2006-01-02")
		c.Labels = append(c.Labels, m.Format("2006-01"))
		v := math.NaN()
		if sn, ok := s.At(last); ok && sn.Day >= m.Format("2006-01-02") {
			v = pick(sn, w)
		}
		c.Values = append(c.Values, v)
		if math.IsNaN(v) {
			c.Points = append(c.Points, nil)
		} else {
			x := v
			c.Points = append(c.Points, &x)
		}
	}
	return c
}

func pick(sn Snapshot, w What) float64 {
	switch {
	case w.Host != "":
		if v, ok := sn.Hosts[w.Host]; ok {
			return float64(v)
		}
		return math.NaN()
	case w.Domain != "":
		if v, ok := sn.Domains[w.Domain]; ok {
			return float64(v)
		}
		return math.NaN()
	}
	return float64(sn.Global)
}

// Item is one finding in a comparison.
type Item struct {
	ID string `json:"id"`
	Finding
}

// Comparison is the difference between two snapshots.
type Comparison struct {
	From       string `json:"from"`
	To         string `json:"to"`
	FromScore  int    `json:"from_score"`
	ToScore    int    `json:"to_score"`
	New        []Item `json:"new"`
	Fixed      []Item `json:"fixed"`
	Persistent []Item `json:"persistent"`
}

// Compare compares the snapshots in force on two days.
func (s *Store) Compare(from, to string) (Comparison, error) {
	a, ok := s.At(from)
	if !ok {
		return Comparison{}, fmt.Errorf("trends: no snapshot on or before %s", from)
	}
	b, ok := s.At(to)
	if !ok {
		return Comparison{}, fmt.Errorf("trends: no snapshot on or before %s", to)
	}
	c := Comparison{From: a.Day, To: b.Day, FromScore: a.Global, ToScore: b.Global, New: []Item{}, Fixed: []Item{}, Persistent: []Item{}}
	for id, f := range b.Findings {
		if _, ok := a.Findings[id]; ok {
			c.Persistent = append(c.Persistent, Item{id, f})
		} else {
			c.New = append(c.New, Item{id, f})
		}
	}
	for id, f := range a.Findings {
		if _, ok := b.Findings[id]; !ok {
			c.Fixed = append(c.Fixed, Item{id, f})
		}
	}
	for _, l := range [][]Item{c.New, c.Fixed, c.Persistent} {
		sort.Slice(l, func(i, j int) bool {
			if rank(l[i].Severity) != rank(l[j].Severity) {
				return rank(l[i].Severity) > rank(l[j].Severity)
			}
			return l[i].ID < l[j].ID
		})
	}
	return c, nil
}

func rank(s string) int {
	return map[string]int{"high": 3, "medium": 2, "low": 1}[s]
}
