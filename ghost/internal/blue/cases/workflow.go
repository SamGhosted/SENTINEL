// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package cases

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

// Incident workflow (B18): assignment, tasks, hypotheses, justified
// priority, merge and split, SLA. Every change is an entry of the book,
// journaled first like the others.
const (
	KindAssigned   = "assigned"
	KindTask       = "task"
	KindHypothesis = "hypothesis"
	KindPriority   = "priority"
	KindMerged     = "merged"   // this case was merged into another
	KindAbsorbed   = "absorbed" // alerts received from a merged or split case
	KindUnlinked   = "alert.unlinked"
	KindTicket     = "ticket" // ITSM ticket of the incident (B22)
)

// TicketRef is the incident's ticket in the client's tool.
type TicketRef struct {
	System string `json:"system"`
	Key    string `json:"key"`
	URL    string `json:"url,omitempty"`
	State  string `json:"state"` // open, resolved (in the tool), solved (by GHOST)
}

var ticketStates = map[string]bool{"open": true, "resolved": true, "solved": true}

// Workflow is the incident part of a case.
type Workflow struct {
	Assignee   string       `json:"assignee,omitempty"`
	AssignedAt time.Time    `json:"assigned_at,omitempty"`
	Priority   string       `json:"priority,omitempty"` // P1 … P4
	Why        string       `json:"priority_why,omitempty"`
	Tasks      []Task       `json:"tasks"`
	Hypotheses []Hypothesis `json:"hypotheses"`
	MergedInto string       `json:"merged_into,omitempty"`
	Ticket     *TicketRef   `json:"ticket,omitempty"`
}

// Task is a piece of work in an incident.
type Task struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	State string `json:"state"` // todo, doing, done
	Owner string `json:"owner,omitempty"`
}

// Hypothesis is what the analysts believe may have happened.
type Hypothesis struct {
	ID    string `json:"id"`
	Text  string `json:"text"`
	State string `json:"state"` // open, confirmed, refuted
}

var (
	taskStates = map[string]bool{"todo": true, "doing": true, "done": true}
	hypStates  = map[string]bool{"open": true, "confirmed": true, "refuted": true}
	priorities = map[string]bool{"P1": true, "P2": true, "P3": true, "P4": true}
)

func (b *Book) applyWorkflow(c *Case, e Entry) error {
	d := e.Data
	switch e.Kind {
	case KindAssigned:
		if !printable(d["to"], 128, false) || d["to"] == "" {
			return errors.New("invalid assignment")
		}
		c.Assignee, c.AssignedAt = d["to"], e.At
	case KindPriority:
		if !priorities[d["priority"]] || d["why"] == "" || !printable(d["why"], 500, false) {
			return errors.New("invalid priority")
		}
		c.Priority, c.Why = d["priority"], d["why"]
	case KindTask:
		if !taskStates[d["state"]] || !printable(d["title"], maxTitle, false) {
			return errors.New("invalid task")
		}
		for i := range c.Tasks {
			if c.Tasks[i].ID == d["task"] {
				c.Tasks[i].State, c.Tasks[i].Owner = d["state"], d["owner"]
				return nil
			}
		}
		if d["title"] == "" {
			return errors.New("invalid task")
		}
		c.Tasks = append(c.Tasks, Task{ID: d["task"], Title: d["title"], State: d["state"], Owner: d["owner"]})
	case KindHypothesis:
		if !hypStates[d["state"]] || !printable(d["text"], maxText, false) {
			return errors.New("invalid hypothesis")
		}
		for i := range c.Hypotheses {
			if c.Hypotheses[i].ID == d["hypothesis"] {
				c.Hypotheses[i].State = d["state"]
				return nil
			}
		}
		if d["text"] == "" {
			return errors.New("invalid hypothesis")
		}
		c.Hypotheses = append(c.Hypotheses, Hypothesis{ID: d["hypothesis"], Text: d["text"], State: d["state"]})
	case KindMerged:
		if !caseRE.MatchString(d["into"]) {
			return errors.New("invalid merge")
		}
		c.MergedInto, c.Status = d["into"], StatusClosed
	case KindAbsorbed:
		if !alertRE.MatchString(d["alert"]) {
			return errors.New("invalid alert")
		}
		for _, a := range c.Alerts {
			if a == d["alert"] {
				return nil
			}
		}
		c.Alerts = append(c.Alerts, d["alert"])
	case KindTicket:
		if !ticketStates[d["state"]] || d["system"] == "" || d["key"] == "" || !printable(d["key"], 128, false) || !printable(d["url"], 500, false) {
			return errors.New("invalid ticket")
		}
		c.Ticket = &TicketRef{System: d["system"], Key: d["key"], URL: d["url"], State: d["state"]}
	case KindUnlinked:
		kept := c.Alerts[:0]
		for _, a := range c.Alerts {
			if a != d["alert"] {
				kept = append(kept, a)
			}
		}
		c.Alerts = kept
	default:
		return fmt.Errorf("unknown kind %q", e.Kind)
	}
	return nil
}

func (b *Book) change(ctx context.Context, id, kind, who string, data, ledger map[string]string) (Case, error) {
	if who == "" {
		return Case{}, fmt.Errorf("%w: who acts is required", ErrInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.caseFor(id, true)
	if err != nil {
		return Case{}, err
	}
	if err := b.record(ctx, b.entry(c, id, kind, who, data), ledger); err != nil {
		return Case{}, err
	}
	return cloneCase(c), nil
}

// Assign gives the incident to an analyst.
func (b *Book) Assign(ctx context.Context, id, to, who string) (Case, error) {
	if to == "" || !printable(to, 128, false) {
		return Case{}, fmt.Errorf("%w: an assignee is required", ErrInvalid)
	}
	return b.change(ctx, id, KindAssigned, who, map[string]string{"to": to}, map[string]string{"to": to})
}

// SetPriority sets the priority with its justification.
func (b *Book) SetPriority(ctx context.Context, id, p, why, who string) (Case, error) {
	if !priorities[p] || why == "" || !printable(why, 500, false) {
		return Case{}, fmt.Errorf("%w: priority P1 to P4 with a justification", ErrInvalid)
	}
	return b.change(ctx, id, KindPriority, who, map[string]string{"priority": p, "why": why}, map[string]string{"priority": p})
}

func shortID(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p + "\x00"))
	}
	return prefix + hex.EncodeToString(h.Sum(nil))[:10]
}

// AddTask adds a task (state todo); SetTask changes its state or owner.
func (b *Book) AddTask(ctx context.Context, id, title, owner, who string) (Case, error) {
	if title == "" || !printable(title, maxTitle, false) {
		return Case{}, fmt.Errorf("%w: a task title is required", ErrInvalid)
	}
	tid := shortID("task-", id, title, who, b.cfg.Clock.Now().String())
	return b.change(ctx, id, KindTask, who, map[string]string{"task": tid, "title": title, "state": "todo", "owner": owner},
		map[string]string{"task": tid, "state": "todo"})
}

func (b *Book) SetTask(ctx context.Context, id, task, state, owner, who string) (Case, error) {
	if !taskStates[state] {
		return Case{}, fmt.Errorf("%w: task state todo, doing or done", ErrInvalid)
	}
	b.mu.Lock()
	c, ok := b.cases[id]
	found := false
	if ok {
		for _, t := range c.Tasks {
			found = found || t.ID == task
		}
	}
	b.mu.Unlock()
	if !found {
		return Case{}, fmt.Errorf("%w: unknown task", ErrInvalid)
	}
	return b.change(ctx, id, KindTask, who, map[string]string{"task": task, "state": state, "owner": owner},
		map[string]string{"task": task, "state": state})
}

// AddHypothesis records a hypothesis (open); SetHypothesis confirms or
// refutes it. Hypothesis text stays out of the ledger.
func (b *Book) AddHypothesis(ctx context.Context, id, text, who string) (Case, error) {
	if text == "" || !printable(text, maxText, false) {
		return Case{}, fmt.Errorf("%w: a hypothesis text is required", ErrInvalid)
	}
	hid := shortID("hyp-", id, text, who, b.cfg.Clock.Now().String())
	return b.change(ctx, id, KindHypothesis, who, map[string]string{"hypothesis": hid, "text": text, "state": "open"},
		map[string]string{"hypothesis": hid, "state": "open"})
}

func (b *Book) SetHypothesis(ctx context.Context, id, hyp, state, who string) (Case, error) {
	if !hypStates[state] {
		return Case{}, fmt.Errorf("%w: hypothesis state open, confirmed or refuted", ErrInvalid)
	}
	return b.change(ctx, id, KindHypothesis, who, map[string]string{"hypothesis": hyp, "state": state},
		map[string]string{"hypothesis": hyp, "state": state})
}

// Merge moves every alert of from into into (same organization) and closes
// from, which keeps its history and names the case it went to.
func (b *Book) Merge(ctx context.Context, from, into, who string) (Case, error) {
	if who == "" || from == into {
		return Case{}, fmt.Errorf("%w: two different cases, by someone", ErrInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	src, err := b.caseFor(from, true)
	if err != nil {
		return Case{}, err
	}
	dst, err := b.caseFor(into, true)
	if err != nil {
		return Case{}, err
	}
	if src.Org != dst.Org {
		return Case{}, fmt.Errorf("%w: cases of two organizations are never merged", ErrInvalid)
	}
	for _, a := range append([]string(nil), src.Alerts...) {
		if err := b.record(ctx, b.entry(dst, into, KindAbsorbed, who, map[string]string{"alert": a, "from": from}),
			map[string]string{"alert": a, "from": from}); err != nil {
			return Case{}, err
		}
	}
	if err := b.record(ctx, b.entry(src, from, KindMerged, who, map[string]string{"into": into}), map[string]string{"into": into}); err != nil {
		return Case{}, err
	}
	return cloneCase(dst), nil
}

// Split opens a new case of the same organization with some alerts of id,
// which leave id.
func (b *Book) Split(ctx context.Context, id string, alerts []string, title, who string) (Case, error) {
	b.mu.Lock()
	src, err := b.caseFor(id, true)
	if err != nil {
		b.mu.Unlock()
		return Case{}, err
	}
	org, sev := src.Org, src.Severity
	have := map[string]bool{}
	for _, a := range src.Alerts {
		have[a] = true
	}
	b.mu.Unlock()
	if len(alerts) == 0 {
		return Case{}, fmt.Errorf("%w: alerts to split are required", ErrInvalid)
	}
	for _, a := range alerts {
		if !have[a] {
			return Case{}, fmt.Errorf("%w: alert %s is not in the case", ErrInvalid, a)
		}
	}
	nc, err := b.OpenCase(ctx, org, title, sev, who)
	if err != nil {
		return Case{}, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	dst := b.cases[nc.ID]
	for _, a := range alerts {
		if err := b.record(ctx, b.entry(dst, nc.ID, KindAbsorbed, who, map[string]string{"alert": a, "from": id}),
			map[string]string{"alert": a, "from": id}); err != nil {
			return Case{}, err
		}
		if err := b.record(ctx, b.entry(src, id, KindUnlinked, who, map[string]string{"alert": a, "to": nc.ID}),
			map[string]string{"alert": a, "to": nc.ID}); err != nil {
			return Case{}, err
		}
	}
	return cloneCase(dst), nil
}

// SLA deadlines per severity: taking the incident in charge (assignment)
// and containing it.
var slaTargets = map[string][2]time.Duration{
	"critical": {15 * time.Minute, 4 * time.Hour},
	"high":     {time.Hour, 24 * time.Hour},
	"medium":   {4 * time.Hour, 72 * time.Hour},
	"low":      {24 * time.Hour, 7 * 24 * time.Hour},
	"info":     {72 * time.Hour, 30 * 24 * time.Hour},
}

// SLA is where a case stands against its deadlines.
type SLA struct {
	AckDue        time.Time `json:"ack_due"`
	AckMet        *bool     `json:"ack_met,omitempty"` // nil: not yet assigned and not yet late
	ContainDue    time.Time `json:"contain_due"`
	ContainMet    *bool     `json:"contain_met,omitempty"`
	Breached      bool      `json:"breached"`
	AckTarget     string    `json:"ack_target"`
	ContainTarget string    `json:"contain_target"`
}

// SLAOf computes the SLA of c at now.
func SLAOf(c Case, now time.Time) SLA {
	t, ok := slaTargets[c.Severity]
	if !ok {
		t = slaTargets["medium"]
	}
	s := SLA{AckDue: c.Opened.Add(t[0]), ContainDue: c.Opened.Add(t[1]), AckTarget: t[0].String(), ContainTarget: t[1].String()}
	met := func(at time.Time, due time.Time) *bool {
		v := !at.After(due)
		return &v
	}
	if !c.AssignedAt.IsZero() {
		s.AckMet = met(c.AssignedAt, s.AckDue)
	} else if now.After(s.AckDue) {
		f := false
		s.AckMet = &f
	}
	var contained time.Time
	for _, e := range c.History {
		if e.Kind == KindStatus && (e.Data["status"] == string(StatusContained) || e.Data["status"] == string(StatusClosed)) {
			contained = e.At
			break
		}
	}
	if !contained.IsZero() {
		s.ContainMet = met(contained, s.ContainDue)
	} else if now.After(s.ContainDue) {
		f := false
		s.ContainMet = &f
	}
	s.Breached = (s.AckMet != nil && !*s.AckMet) || (s.ContainMet != nil && !*s.ContainMet)
	return s
}

// SetTicket records the incident's ticket or its new state. A closed
// incident still records the state of its ticket.
func (b *Book) SetTicket(ctx context.Context, id string, t TicketRef, who string) (Case, error) {
	if who == "" || t.System == "" || t.Key == "" || !ticketStates[t.State] {
		return Case{}, fmt.Errorf("%w: a ticket system, key and state", ErrInvalid)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	c, err := b.caseFor(id, false)
	if err != nil {
		return Case{}, err
	}
	if err := b.record(ctx, b.entry(c, id, KindTicket, who, map[string]string{"system": t.System, "key": t.Key, "url": t.URL, "state": t.State}),
		map[string]string{"system": t.System, "key": t.Key, "state": t.State}); err != nil {
		return Case{}, err
	}
	return cloneCase(c), nil
}
