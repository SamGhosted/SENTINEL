// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package remediation follows the correction of every finding (evolution
// E10): an action per finding, with an owner, a due date proposed from the
// severity, and a status; the proof of correction is a later evaluation of
// the same scope that no longer finds it.
//
// Statuses:
//
//   - todo, in_progress: work to do;
//   - declared_fixed: someone (or a ticket system) says it is fixed, not
//     verified yet;
//   - fixed: a later, complete evaluation of the same scope (engine,
//     technique, targets) no longer finds it — the only way to reach it;
//   - accepted: risk accepted, with a justification and a review date (the
//     action comes back to todo at that date).
//
// A finding seen again after "fixed" reopens its action (regression).
// Every change is journaled before it is applied; the book is a JSON file
// written atomically.
package remediation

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

	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
)

// Status of an action.
type Status string

const (
	Todo          Status = "todo"
	InProgress    Status = "in_progress"
	DeclaredFixed Status = "declared_fixed"
	Fixed         Status = "fixed"
	Accepted      Status = "accepted"
)

// Policy gives the due delays by severity (E10: high 7 days, medium 30,
// low 90; adjustable). Info findings get no action.
type Policy struct {
	HighDays   int `json:"high_days,omitempty"`
	MediumDays int `json:"medium_days,omitempty"`
	LowDays    int `json:"low_days,omitempty"`
	// RemindDays is how long before the due date the first reminder goes
	// (default 3).
	RemindDays int `json:"remind_days,omitempty"`
}

func (p Policy) withDefaults() Policy {
	if p.HighDays == 0 {
		p.HighDays = 7
	}
	if p.MediumDays == 0 {
		p.MediumDays = 30
	}
	if p.LowDays == 0 {
		p.LowDays = 90
	}
	if p.RemindDays == 0 {
		p.RemindDays = 3
	}
	return p
}

// Check validates a policy.
func (p Policy) Check() error {
	for _, d := range []int{p.HighDays, p.MediumDays, p.LowDays, p.RemindDays} {
		if d < 0 || d > 3650 {
			return errors.New("remediation: delays must be 0 (default) to 3650 days")
		}
	}
	return nil
}

func (p Policy) due(s finding.Severity, from time.Time) (time.Time, bool) {
	p = p.withDefaults()
	switch s {
	case finding.High:
		return from.AddDate(0, 0, p.HighDays), true
	case finding.Medium:
		return from.AddDate(0, 0, p.MediumDays), true
	case finding.Low:
		return from.AddDate(0, 0, p.LowDays), true
	}
	return time.Time{}, false
}

// Ticket links an action to an external ticket.
type Ticket struct {
	System string `json:"system"` // glpi, jira, servicenow, webhook
	Key    string `json:"key"`
	URL    string `json:"url,omitempty"`
	Status string `json:"status,omitempty"` // as the system names it, last read
}

// Change is one line of an action's history.
type Change struct {
	At     time.Time `json:"at"`
	By     string    `json:"by"`
	What   string    `json:"what"`
	Detail string    `json:"detail,omitempty"`
}

// Action is the correction of one finding.
type Action struct {
	ID            string           `json:"id"` // the finding's stable ID
	Scope         string           `json:"scope"`
	Engine        string           `json:"engine"`
	Target        string           `json:"target"`
	Rule          string           `json:"rule"`
	Title         string           `json:"title"`
	Severity      finding.Severity `json:"severity"`
	Owner         string           `json:"owner,omitempty"`
	Status        Status           `json:"status"`
	Opened        time.Time        `json:"opened"`
	Due           time.Time        `json:"due"`
	LastSeen      time.Time        `json:"last_seen"` // latest evaluation that found it
	Closed        time.Time        `json:"closed,omitempty"`
	Justification string           `json:"justification,omitempty"`
	ReviewAt      time.Time        `json:"review_at,omitempty"`
	Ticket        *Ticket          `json:"ticket,omitempty"`
	Reminded      []string         `json:"reminded,omitempty"` // reminder stages sent
	// Exception is why an accepted action is not corrected (B28): risk
	// (accepted), unfixable (the asset cannot be corrected), end_of_life
	// (no correction is published any more).
	Exception string `json:"exception,omitempty"`
	// DeclaredAt is when the correction was last declared; Refuted counts
	// declarations a later evaluation contradicted, Reopened the
	// regressions after a verified correction.
	DeclaredAt time.Time `json:"declared_at,omitempty"`
	Refuted    int       `json:"refuted,omitempty"`
	Reopened   int       `json:"reopened,omitempty"`
	// Confirmed: the verified correction followed a declaration.
	Confirmed bool     `json:"confirmed,omitempty"`
	History   []Change `json:"history"`
}

// Open reports whether work remains.
func (a Action) Open() bool {
	return a.Status == Todo || a.Status == InProgress || a.Status == DeclaredFixed
}

// Overdue reports whether an open action is past its due date.
func (a Action) Overdue(now time.Time) bool { return a.Open() && !a.Due.IsZero() && now.After(a.Due) }

// Journal records a change before it is applied (fail closed).
type Journal func(ctx context.Context, kind string, data map[string]string) error

// Book holds the actions.
type Book struct {
	mu      sync.Mutex
	path    string
	journal Journal
	policy  Policy
	actions map[string]*Action
}

// MaxActions bounds the book.
const MaxActions = 100_000

// Open reads (or creates) the book at path.
func Open(path string, policy Policy, j Journal) (*Book, error) {
	if j == nil {
		return nil, errors.New("remediation: a journal is required")
	}
	if err := policy.Check(); err != nil {
		return nil, err
	}
	b := &Book{path: path, journal: j, policy: policy, actions: map[string]*Action{}}
	raw, err := os.ReadFile(path) // #nosec G304 -- the workspace's own file
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*Action
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, errors.New("remediation: damaged book")
	}
	for _, a := range list {
		b.actions[a.ID] = a
	}
	return b, nil
}

func (b *Book) save() error {
	list := make([]*Action, 0, len(b.actions))
	for _, a := range b.actions {
		list = append(list, a)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	raw, _ := json.Marshal(list)
	if err := os.MkdirAll(filepath.Dir(b.path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(b.path), ".remediation-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() { _ = os.Remove(tmp) }()
	if _, err := f.Write(raw); err != nil {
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
	return os.Rename(tmp, b.path)
}

func scopeOf(s finding.Source) string {
	t := append([]string(nil), s.Targets...)
	sort.Strings(t)
	return s.Engine + "|" + s.Technique + "|" + strings.Join(t, ",")
}

// SyncResult counts what a synchronisation changed.
type SyncResult struct {
	Created  int `json:"created"`
	Verified int `json:"verified"` // proven fixed by a later evaluation
	Reopened int `json:"reopened"` // seen again after fixed
	Reviewed int `json:"reviewed"` // accepted risks whose review date came
	Refuted  int `json:"refuted"`  // declared fixed, found again (B28)
}

// Sync creates an action for every new finding, proves the corrections
// (a later complete evaluation of the same scope without the finding) and
// reopens regressions. It is journaled as one entry.
func (b *Book) Sync(ctx context.Context, sets []finding.Set, now time.Time) (SyncResult, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	var res SyncResult
	type change struct {
		a    *Action
		what string
		new  bool
	}
	var changes []change
	present := map[string]map[string]bool{} // scope -> finding IDs
	evaluated := map[string]time.Time{}     // scope -> evaluation time (complete sets only)
	seenAt := map[string]time.Time{}
	refuted := map[string]bool{}
	for _, s := range sets {
		sc := scopeOf(s.Source)
		at, err := time.Parse(time.RFC3339, s.GeneratedAt)
		if err != nil {
			at = now
		}
		if present[sc] == nil {
			present[sc] = map[string]bool{}
		}
		if s.Complete && at.After(evaluated[sc]) {
			evaluated[sc] = at
		}
		for _, f := range s.Findings {
			present[sc][f.ID] = true
			if at.After(seenAt[f.ID]) {
				seenAt[f.ID] = at
			}
			a, ok := b.actions[f.ID]
			if !ok {
				due, track := b.policy.due(f.Severity, now)
				if !track || len(b.actions) >= MaxActions {
					continue
				}
				a = &Action{ID: f.ID, Scope: sc, Engine: f.Engine, Target: f.Target, Rule: f.Rule, Title: f.Title, Severity: f.Severity,
					Status: Todo, Opened: now.UTC(), Due: due.UTC()}
				changes = append(changes, change{a, "created", true})
				res.Created++
				continue
			}
			if a.Status == Fixed && at.After(a.Closed) {
				changes = append(changes, change{a, "reopened", false})
				res.Reopened++
			}
			if a.Status == DeclaredFixed && s.Complete && at.After(a.DeclaredAt) && !refuted[a.ID] {
				refuted[a.ID] = true
				changes = append(changes, change{a, "refuted", false})
				res.Refuted++
			}
		}
	}
	for _, a := range b.actions {
		if a.Status == Accepted && !a.ReviewAt.IsZero() && !now.Before(a.ReviewAt) {
			changes = append(changes, change{a, "review", false})
			res.Reviewed++
			continue
		}
		if !a.Open() {
			continue
		}
		ev, ok := evaluated[a.Scope]
		if ok && !present[a.Scope][a.ID] && ev.After(a.LastSeen) {
			changes = append(changes, change{a, "verified", false})
			res.Verified++
		}
	}
	if len(changes) == 0 {
		for id, t := range seenAt {
			if a, ok := b.actions[id]; ok && t.After(a.LastSeen) {
				a.LastSeen = t.UTC()
			}
		}
		return res, b.save()
	}
	if err := b.journal(ctx, "remediation.sync", map[string]string{"created": fmt.Sprint(res.Created), "verified": fmt.Sprint(res.Verified),
		"reopened": fmt.Sprint(res.Reopened), "refuted": fmt.Sprint(res.Refuted), "reviewed": fmt.Sprint(res.Reviewed)}); err != nil {
		return SyncResult{}, errors.Join(errors.New("remediation: synchronisation not journaled, nothing changed"), err)
	}
	for _, c := range changes {
		a := c.a
		switch c.what {
		case "created":
			b.actions[a.ID] = a
			a.History = append(a.History, Change{At: now.UTC(), By: "ghost", What: "created", Detail: "échéance " + a.Due.Format("2006-01-02")})
		case "verified":
			a.Confirmed = a.Status == DeclaredFixed
			a.Status, a.Closed = Fixed, now.UTC()
			a.History = append(a.History, Change{At: now.UTC(), By: "ghost", What: "fixed", Detail: "une nouvelle évaluation ne retrouve plus le constat"})
		case "reopened":
			due, _ := b.policy.due(a.Severity, now)
			a.Status, a.Closed, a.Due, a.Reminded, a.Confirmed = Todo, time.Time{}, due.UTC(), nil, false
			a.Reopened++
			a.History = append(a.History, Change{At: now.UTC(), By: "ghost", What: "reopened", Detail: "le constat est de nouveau présent"})
		case "refuted":
			a.Status, a.Refuted = InProgress, a.Refuted+1
			a.History = append(a.History, Change{At: now.UTC(), By: "ghost", What: "refuted", Detail: "corrigé déclaré, mais une nouvelle évaluation retrouve le constat"})
		case "review":
			due, _ := b.policy.due(a.Severity, now)
			a.Exception = ""
			a.Status, a.Due, a.ReviewAt, a.Reminded = Todo, due.UTC(), time.Time{}, nil
			a.History = append(a.History, Change{At: now.UTC(), By: "ghost", What: "review", Detail: "date de réexamen du risque accepté atteinte"})
		}
	}
	for id, t := range seenAt {
		if a, ok := b.actions[id]; ok && t.After(a.LastSeen) {
			a.LastSeen = t.UTC()
		}
	}
	return res, b.save()
}

// Exceptions of an accepted action (B28).
const (
	ExceptionRisk      = "risk"
	ExceptionUnfixable = "unfixable"
	ExceptionEndOfLife = "end_of_life"
)

// Update is a change asked by a person.
type Update struct {
	Owner         *string    `json:"owner,omitempty"`
	Status        Status     `json:"status,omitempty"` // in_progress, declared_fixed, accepted, todo
	Justification string     `json:"justification,omitempty"`
	ReviewAt      *time.Time `json:"review_at,omitempty"`
	// Exception with Accepted: risk (default), unfixable, end_of_life.
	Exception string     `json:"exception,omitempty"`
	Due       *time.Time `json:"due,omitempty"`
}

// ErrUnknown: no such action.
var ErrUnknown = errors.New("remediation: unknown action")

// Apply changes an action. "fixed" cannot be set by hand: only an
// evaluation proves it. Accepting a risk needs a justification and a
// review date within three years.
func (b *Book) Apply(ctx context.Context, id string, u Update, who string, now time.Time) (Action, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.actions[id]
	if !ok {
		return Action{}, ErrUnknown
	}
	if who == "" {
		return Action{}, errors.New("remediation: who changes the action is required")
	}
	next := *a
	var what []string
	if u.Owner != nil {
		if len(*u.Owner) > 80 || strings.ContainsAny(*u.Owner, "\r\n") {
			return Action{}, errors.New("remediation: invalid owner")
		}
		next.Owner = *u.Owner
		what = append(what, "owner")
	}
	if u.Due != nil {
		if u.Due.Before(now.Add(-24*time.Hour)) || u.Due.After(now.AddDate(3, 0, 0)) {
			return Action{}, errors.New("remediation: due date out of range")
		}
		next.Due, next.Reminded = u.Due.UTC(), nil
		what = append(what, "due")
	}
	switch u.Status {
	case "":
	case Fixed:
		return Action{}, errors.New("remediation: \"fixed\" is set by a new evaluation, not by hand: declare it fixed (declared_fixed)")
	case Todo, InProgress, DeclaredFixed:
		if a.Status == Fixed {
			return Action{}, errors.New("remediation: a verified correction is reopened by an evaluation only")
		}
		next.Status = u.Status
		if u.Status == DeclaredFixed {
			next.DeclaredAt = now.UTC()
		}
		what = append(what, string(u.Status))
	case Accepted:
		j := strings.TrimSpace(u.Justification)
		if len(j) < 10 || len(j) > 2000 {
			return Action{}, errors.New("remediation: accepting a risk needs a justification (10 to 2000 characters)")
		}
		if u.ReviewAt == nil || !u.ReviewAt.After(now) || u.ReviewAt.After(now.AddDate(3, 0, 0)) {
			return Action{}, errors.New("remediation: accepting a risk needs a review date within three years")
		}
		ex := u.Exception
		if ex == "" {
			ex = ExceptionRisk
		}
		if ex != ExceptionRisk && ex != ExceptionUnfixable && ex != ExceptionEndOfLife {
			return Action{}, fmt.Errorf("remediation: unknown exception %q (risk, unfixable, end_of_life)", u.Exception)
		}
		next.Status, next.Justification, next.ReviewAt, next.Exception = Accepted, j, u.ReviewAt.UTC(), ex
		what = append(what, "accepted")
	default:
		return Action{}, fmt.Errorf("remediation: unknown status %q", u.Status)
	}
	if len(what) == 0 {
		return *a, nil
	}
	if err := b.journal(ctx, "remediation.update", map[string]string{"action": id, "by": who, "change": strings.Join(what, ","),
		"status": string(next.Status)}); err != nil {
		return Action{}, errors.Join(errors.New("remediation: change not journaled, nothing changed"), err)
	}
	next.History = append(append([]Change(nil), a.History...), Change{At: now.UTC(), By: who, What: strings.Join(what, ","), Detail: next.Justification})
	*a = next
	return *a, b.save()
}

// Note records in an action's history something done about it outside
// Apply (a retest asked, its request), journaled first.
func (b *Book) Note(ctx context.Context, id, who, what, detail string, now time.Time) (Action, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.actions[id]
	if !ok {
		return Action{}, ErrUnknown
	}
	if who == "" || what == "" {
		return Action{}, errors.New("remediation: who and what are required")
	}
	if err := b.journal(ctx, "remediation."+what, map[string]string{"action": id, "by": who, "detail": detail}); err != nil {
		return Action{}, errors.Join(errors.New("remediation: not journaled, nothing changed"), err)
	}
	a.History = append(a.History, Change{At: now.UTC(), By: who, What: what, Detail: detail})
	return *a, b.save()
}

// List returns the actions, the open and overdue first.
func (b *Book) List() []Action {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Action, 0, len(b.actions))
	for _, a := range b.actions {
		out = append(out, *a)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Open() != out[j].Open() {
			return out[i].Open()
		}
		if !out[i].Due.Equal(out[j].Due) {
			return out[i].Due.Before(out[j].Due)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// Get returns one action.
func (b *Book) Get(id string) (Action, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	a, ok := b.actions[id]
	if !ok {
		return Action{}, false
	}
	return *a, true
}

// Indicators sum up the follow-up (E10).
type Indicators struct {
	Open          int            `json:"open"`
	Overdue       int            `json:"overdue"`
	Accepted      int            `json:"accepted"`
	Fixed         int            `json:"fixed"`
	Declared      int            `json:"declared_not_verified"`
	MeanDaysToFix float64        `json:"mean_days_to_fix"` // over the verified corrections
	OpenBySev     map[string]int `json:"open_by_severity"`
	// B28: regressions, retests that confirmed or contradicted a declared
	// correction, and the accepted actions by exception.
	Reopened   int            `json:"reopened"`
	Confirmed  int            `json:"retests_confirmed"`
	Refuted    int            `json:"retests_refuted"`
	RetestRate float64        `json:"retest_confirmation_rate"` // confirmed / (confirmed + refuted), 0..1
	Exceptions map[string]int `json:"exceptions"`
}

// Indicators computes the indicators at now.
func (b *Book) Indicators(now time.Time) Indicators {
	b.mu.Lock()
	defer b.mu.Unlock()
	in := Indicators{OpenBySev: map[string]int{}, Exceptions: map[string]int{}}
	var days float64
	for _, a := range b.actions {
		switch {
		case a.Status == Fixed:
			in.Fixed++
			days += a.Closed.Sub(a.Opened).Hours() / 24
		case a.Status == Accepted:
			in.Accepted++
			ex := a.Exception
			if ex == "" {
				ex = ExceptionRisk
			}
			in.Exceptions[ex]++
		}
		in.Reopened += a.Reopened
		in.Refuted += a.Refuted
		if a.Confirmed {
			in.Confirmed++
		}
		if a.Status == DeclaredFixed {
			in.Declared++
		}
		if a.Open() {
			in.Open++
			in.OpenBySev[string(a.Severity)]++
			if a.Overdue(now) {
				in.Overdue++
			}
		}
	}
	if n := in.Confirmed + in.Refuted; n > 0 {
		in.RetestRate = float64(int(float64(in.Confirmed)/float64(n)*1000)) / 1000
	}
	if in.Fixed > 0 {
		in.MeanDaysToFix = float64(int(days/float64(in.Fixed)*10)) / 10
	}
	return in
}

// Reminder is one reminder of a due date (E10, sent through E9).
type Reminder struct {
	Action Action `json:"action"`
	Stage  string `json:"stage"` // soon (before the due date), late
}

// Reminders returns the reminders due at now and marks them sent (once
// per stage). It is journaled with the stages it marks.
func (b *Book) Reminders(ctx context.Context, now time.Time) ([]Reminder, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	p := b.policy.withDefaults()
	var out []Reminder
	for _, a := range b.actions {
		if !a.Open() || a.Due.IsZero() {
			continue
		}
		stage := ""
		switch {
		case now.After(a.Due):
			stage = "late"
		case !now.Before(a.Due.AddDate(0, 0, -p.RemindDays)):
			stage = "soon"
		}
		if stage == "" || contains(a.Reminded, stage) {
			continue
		}
		out = append(out, Reminder{Action: *a, Stage: stage})
	}
	if len(out) == 0 {
		return nil, nil
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Action.ID < out[j].Action.ID })
	if err := b.journal(ctx, "remediation.reminders", map[string]string{"count": fmt.Sprint(len(out))}); err != nil {
		return nil, err
	}
	for _, r := range out {
		a := b.actions[r.Action.ID]
		a.Reminded = append(a.Reminded, r.Stage)
	}
	return out, b.save()
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
