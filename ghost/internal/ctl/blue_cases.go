// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/store"
)

// Operations of the digital investigation (palier D6).
const (
	OpBlueCaseOpen     = "blue.case.open"
	OpBlueCaseList     = "blue.case.list"
	OpBlueCaseShow     = "blue.case.show"
	OpBlueCaseLink     = "blue.case.link"
	OpBlueCaseNote     = "blue.case.note"
	OpBlueCaseStatus   = "blue.case.status"
	OpBlueCaseCollect  = "blue.case.collect"
	OpBlueCaseVerify   = "blue.case.verify"
	OpBlueCaseTimeline = "blue.case.timeline"
	OpBlueCaseExport   = "blue.case.export"
	// Incident response (E16).
	OpBlueCasePlaybooks = "blue.case.playbooks" // the guides
	OpBlueCasePlaybook  = "blue.case.playbook"  // follow a guide in a case
	OpBlueCaseStep      = "blue.case.step"      // tick a step
	OpBlueCaseEvidence  = "blue.case.evidence"  // freeze an element read on a machine
	OpBlueCaseIncident  = "blue.case.incident"  // incident view, report and authority drafts
	// Incident workflow (B18).
	OpBlueCaseAssign     = "blue.case.assign"
	OpBlueCasePriority   = "blue.case.priority"
	OpBlueCaseTask       = "blue.case.task"
	OpBlueCaseHypothesis = "blue.case.hypothesis"
	OpBlueCaseMerge      = "blue.case.merge"
	OpBlueCaseSplit      = "blue.case.split"
	OpBlueCaseSLA        = "blue.case.sla"
	// ITSM (B22): open the incident's ticket; synchronise both ways.
	OpBlueCaseTicket     = "blue.case.ticket"
	OpBlueCaseTicketSync = "blue.case.ticket.sync"

	// JournalCaseViewed: someone read a case (notes, artifacts, timeline):
	// client data shown, journaled before.
	JournalCaseViewed = "blue.case.viewed"
)

// CasesSubdir holds the cases inside the data directory.
const CasesSubdir = "blue-cases"

// BlueCaseRequest carries every case operation's fields; each operation
// reads the ones it needs.
type BlueCaseRequest struct {
	ID       string       `json:"id,omitempty"`
	Org      string       `json:"org,omitempty"`
	Title    string       `json:"title,omitempty"`
	Severity string       `json:"severity,omitempty"`
	Alert    string       `json:"alert,omitempty"`
	Alerts   []string     `json:"alerts,omitempty"`
	Text     string       `json:"text,omitempty"`
	Status   cases.Status `json:"status,omitempty"`
	Reason   string       `json:"reason,omitempty"`
	Label    string       `json:"label,omitempty"`
	// Query collects stored events (its organization is the case's).
	Query *store.Query `json:"query,omitempty"`
	// Incident response (E16).
	Playbook string `json:"playbook,omitempty"`
	Step     string `json:"step,omitempty"`
	State    string `json:"state,omitempty"`
	Comment  string `json:"comment,omitempty"`
	Element  string `json:"element,omitempty"`
	Origin   string `json:"origin,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Content  []byte `json:"content,omitempty"`
	// Incident workflow (B18).
	To       string `json:"to,omitempty"`       // assignee
	Priority string `json:"priority,omitempty"` // P1 … P4 (Reason: why)
	Task     string `json:"task,omitempty"`     // existing task; empty: Text is a new one
	Hyp      string `json:"hypothesis,omitempty"`
	Into     string `json:"into,omitempty"` // merge target
}

// BlueIncident is the incident view of a case.
type BlueIncident struct {
	cases.Incident
	Report string            `json:"report"` // Markdown, the source of the PDF export (E11)
	Drafts map[string]string `json:"drafts"` // declarations to the authorities, by kind
}

func (s *Server) openCases() (*cases.Book, error) {
	return cases.Open(cases.Config{Dir: filepath.Join(s.cfg.DataDir, CasesSubdir), Journal: s.blueJournal, Clock: s.clock})
}

// blueCase runs a case operation. Every one needs the identity of who
// acts; reading a case (show, timeline, export) is journaled before
// anything is returned.
func (s *Server) blueCase(ctx context.Context, op, who string, r BlueCaseRequest) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New(op + " needs the identity of who acts (-as)")
	}
	b := s.cases
	if b == nil {
		return nil, errors.New("blue investigation is not available")
	}
	viewed := func(c cases.Case) error {
		if err := s.journal(ctx, JournalCaseViewed, "", "", who, map[string]string{"case": c.ID, "org": c.Org, "op": op}); err != nil {
			return errors.Join(errors.New("access not journaled, nothing shown"), err)
		}
		return nil
	}
	// Multi-client isolation: a case is read and changed only by who may
	// read its organization.
	switch op {
	case OpBlueCaseList, OpBlueCasePlaybooks, OpBlueCaseTicketSync:
	case OpBlueCaseOpen:
		if err := s.mayRead(ctx, who, r.Org); err != nil {
			return nil, err
		}
	default:
		if c, ok := b.Get(r.ID); ok {
			if err := s.mayRead(ctx, who, c.Org); err != nil {
				return nil, err
			}
		}
	}
	switch op {
	case OpBlueCaseList:
		list := b.List(r.Org, r.Status)
		if orgs := s.readableOrgs(who); orgs != nil {
			kept := list[:0]
			for _, c := range list {
				if orgs[c.Org] {
					kept = append(kept, c)
				}
			}
			list = kept
		}
		return list, nil
	case OpBlueCaseOpen:
		c, err := b.OpenCase(ctx, r.Org, r.Title, r.Severity, who)
		if err != nil {
			return nil, err
		}
		for _, a := range r.Alerts {
			if c, err = s.linkAlert(ctx, mon.Alerts, c.ID, a, who); err != nil {
				return c, err
			}
		}
		return c, nil
	case OpBlueCaseLink:
		return s.linkAlert(ctx, mon.Alerts, r.ID, r.Alert, who)
	case OpBlueCaseNote:
		return b.AddNote(ctx, r.ID, r.Text, who)
	case OpBlueCaseAssign:
		return b.Assign(ctx, r.ID, r.To, who)
	case OpBlueCasePriority:
		return b.SetPriority(ctx, r.ID, r.Priority, r.Reason, who)
	case OpBlueCaseTask:
		if r.Task == "" {
			return b.AddTask(ctx, r.ID, r.Text, r.To, who)
		}
		return b.SetTask(ctx, r.ID, r.Task, r.State, r.To, who)
	case OpBlueCaseHypothesis:
		if r.Hyp == "" {
			return b.AddHypothesis(ctx, r.ID, r.Text, who)
		}
		return b.SetHypothesis(ctx, r.ID, r.Hyp, r.State, who)
	case OpBlueCaseMerge:
		if c, ok := b.Get(r.Into); ok {
			if err := s.mayRead(ctx, who, c.Org); err != nil {
				return nil, err
			}
		}
		return b.Merge(ctx, r.ID, r.Into, who)
	case OpBlueCaseSplit:
		return b.Split(ctx, r.ID, r.Alerts, r.Title, who)
	case OpBlueCaseTicket:
		return s.caseTicket(ctx, b, r.ID, who)
	case OpBlueCaseTicketSync:
		return s.caseTicketSync(ctx, b, who)
	case OpBlueCaseSLA:
		c, ok := b.Get(r.ID)
		if !ok {
			return nil, cases.ErrUnknownCase
		}
		return cases.SLAOf(c, s.clock.Now()), nil
	case OpBlueCaseStatus:
		return b.SetStatus(ctx, r.ID, r.Status, r.Reason, who)
	case OpBlueCaseVerify:
		return b.Verify(ctx, r.ID, who)
	case OpBlueCaseCollect:
		return s.collect(ctx, mon.Alerts, mon.Correlator, r, who)
	case OpBlueCaseShow:
		c, ok := b.Get(r.ID)
		if !ok {
			return nil, cases.ErrUnknownCase
		}
		if err := viewed(c); err != nil {
			return nil, err
		}
		return c, nil
	case OpBlueCaseTimeline:
		c, ok := b.Get(r.ID)
		if !ok {
			return nil, cases.ErrUnknownCase
		}
		if err := viewed(c); err != nil {
			return nil, err
		}
		src := cases.Sources{Alert: mon.Alerts.Get}
		if mon.Responder != nil {
			src.Responses = func(alert string) []respond.Response {
				var out []respond.Response
				for _, x := range mon.Responder.List("", 0) {
					if x.Alert == alert {
						out = append(out, x)
					}
				}
				return out
			}
		}
		return b.Timeline(r.ID, src)
	case OpBlueCaseExport:
		return b.Export(ctx, r.ID, who) // journaled (export entry) before returning
	case OpBlueCasePlaybooks:
		return cases.Playbooks(), nil
	case OpBlueCasePlaybook:
		return b.StartPlaybook(ctx, r.ID, r.Playbook, who)
	case OpBlueCaseStep:
		return b.MarkStep(ctx, r.ID, r.Step, r.State, r.Comment, who)
	case OpBlueCaseEvidence:
		return b.AddEvidence(ctx, r.ID, r.Element, r.Content, r.Origin, r.Tool, who)
	case OpBlueCaseIncident:
		c, ok := b.Get(r.ID)
		if !ok {
			return nil, cases.ErrUnknownCase
		}
		if err := viewed(c); err != nil {
			return nil, err
		}
		var props []cases.Proposal
		if mon.Responder != nil {
			linked := map[string]bool{}
			for _, a := range c.Alerts {
				linked[a] = true
			}
			for _, x := range mon.Responder.List("", 0) {
				if linked[x.Alert] {
					props = append(props, cases.Proposal{Response: x.ID, Action: string(x.Action), Target: strings.Join(x.Request.Targets, ","), Status: string(x.Status)})
				}
			}
		}
		now := s.clock.Now().UTC()
		inc := cases.IncidentOf(c, props, now)
		src := cases.Sources{Alert: mon.Alerts.Get}
		tl, err := b.Timeline(r.ID, src)
		if err != nil {
			return nil, err
		}
		return BlueIncident{Incident: inc, Report: cases.Report(inc, tl, c.Org, now), Drafts: cases.Drafts(inc, c.Org, now)}, nil
	}
	return nil, errors.New("unknown case operation")
}

func (s *Server) linkAlert(ctx context.Context, alerts *detect.Store, id, alert, who string) (cases.Case, error) {
	a, ok := alerts.Get(alert)
	if !ok {
		return cases.Case{}, errors.New("blue.case: unknown alert (only the most recent alerts are kept)")
	}
	return s.cases.LinkAlert(ctx, id, a.ID, a.Org, who)
}

// collect freezes events into an artifact: the evidence of an alert
// (from the correlation window, completed from the store), or the result
// of a query of the store, always within the case's organization.
func (s *Server) collect(ctx context.Context, alerts *detect.Store, corr *monitor.Correlator, r BlueCaseRequest, who string) (any, error) {
	c, ok := s.cases.Get(r.ID)
	if !ok {
		return nil, cases.ErrUnknownCase
	}
	switch {
	case r.Alert != "" && r.Query == nil:
		a, ok := alerts.Get(r.Alert)
		if !ok || a.Org != c.Org {
			return nil, errors.New("blue.case.collect: unknown alert, or of another organization")
		}
		now := s.clock.Now().UTC()
		evs := corr.Find(a.Org, a.Evidence, now)
		if len(evs) < len(a.Evidence) && s.store != nil {
			have := map[uint64]bool{}
			for _, e := range evs {
				have[e.Seq] = true
			}
			want := map[uint64]bool{}
			for _, seq := range a.Evidence {
				if !have[seq] {
					want[seq] = true
				}
			}
			res, err := s.store.Query(ctx, store.Query{Org: a.Org, From: a.FirstSeen.Add(-time.Minute), To: a.LastSeen.Add(time.Minute), Limit: store.MaxLimit})
			if err != nil {
				return nil, err
			}
			for _, e := range res.Events {
				if want[e.Seq] {
					evs = append(evs, e)
				}
			}
		}
		if r.Label == "" {
			r.Label = "evidence of alert " + a.ID
		}
		return s.cases.Collect(ctx, c.ID, evs, "alert", r.Label, who)
	case r.Query != nil && r.Alert == "":
		if s.store == nil {
			return nil, errors.New("blue.case.collect: the event store is disabled")
		}
		q := *r.Query
		if q.Org != "" && q.Org != c.Org {
			return nil, errors.New("blue.case.collect: the query must stay in the case's organization")
		}
		q.Org = c.Org
		res, err := s.store.Query(ctx, q)
		if err != nil {
			return nil, err
		}
		if r.Label == "" {
			r.Label = "query"
		}
		return s.cases.Collect(ctx, c.ID, res.Events, "query", r.Label, who)
	}
	return nil, errors.New("blue.case.collect: give either an alert or a query")
}
