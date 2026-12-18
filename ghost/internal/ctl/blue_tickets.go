// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/remediation"
)

var errNoTickets = errors.New("no ticket system configured (GHOST_TICKET_SYSTEM)")

func caseSeverity(s string) finding.Severity {
	switch s {
	case "critical", "high":
		return finding.High
	case "medium":
		return finding.Medium
	case "low":
		return finding.Low
	}
	return finding.Info
}

func caseTicketRef(t remediation.Ticket, state string) cases.TicketRef {
	return cases.TicketRef{System: t.System, Key: t.Key, URL: t.URL, State: state}
}

// caseTicket opens the incident's ticket in the client's tool (once).
func (s *Server) caseTicket(ctx context.Context, b *cases.Book, id, who string) (any, error) {
	if s.tickets == nil {
		return nil, errNoTickets
	}
	c, ok := b.Get(id)
	if !ok {
		return nil, cases.ErrUnknownCase
	}
	if c.Ticket != nil {
		return c, nil
	}
	t, err := s.tickets.Create(ctx, remediation.Action{ID: c.ID, Scope: "blue.incident", Engine: "ghost-blue", Target: c.Org, Rule: "incident",
		Title: "Incident " + c.Title, Severity: caseSeverity(c.Severity), Status: remediation.InProgress, Opened: c.Opened,
		Due: cases.SLAOf(c, s.clock.Now()).ContainDue})
	if err != nil {
		return nil, err
	}
	return b.SetTicket(ctx, id, caseTicketRef(t, "open"), who)
}

// TicketSync is what one synchronisation did.
type TicketSync struct {
	Solved   []string `json:"solved"`   // incidents closed in GHOST whose ticket was solved
	Resolved []string `json:"resolved"` // tickets resolved in the tool, noted in the incident
	Errors   []string `json:"errors,omitempty"`
}

// caseTicketSync synchronises both ways the tickets of the incidents the
// person may read. An incident closed in GHOST solves its ticket; a
// ticket resolved in the tool is noted in the incident, which a person
// then closes (the tool's word is not proof).
func (s *Server) caseTicketSync(ctx context.Context, b *cases.Book, who string) (any, error) {
	if s.tickets == nil {
		return nil, errNoTickets
	}
	out := TicketSync{Solved: []string{}, Resolved: []string{}}
	orgs := s.readableOrgs(who)
	for _, sum := range b.List("", "") {
		if orgs != nil && !orgs[sum.Org] {
			continue
		}
		c, ok := b.Get(sum.ID)
		if !ok || c.Ticket == nil || c.Ticket.State == "solved" {
			continue
		}
		t := remediation.Ticket{System: c.Ticket.System, Key: c.Ticket.Key, URL: c.Ticket.URL}
		if c.Status == cases.StatusClosed {
			if err := s.tickets.Solve(ctx, t, "Incident clos dans GHOST."); err != nil {
				out.Errors = append(out.Errors, c.ID+": "+err.Error())
				continue
			}
			if _, err := b.SetTicket(ctx, c.ID, caseTicketRef(t, "solved"), who); err != nil {
				return out, err
			}
			out.Solved = append(out.Solved, c.ID)
			continue
		}
		if c.Ticket.State == "resolved" {
			continue
		}
		done, status, err := s.tickets.Resolved(ctx, t)
		if err != nil {
			out.Errors = append(out.Errors, c.ID+": "+err.Error())
			continue
		}
		if !done {
			continue
		}
		if _, err := b.SetTicket(ctx, c.ID, caseTicketRef(t, "resolved"), who); err != nil {
			return out, err
		}
		note := fmt.Sprintf("Ticket %s %s marqué « %s » dans l'outil : à confirmer avant de clore l'incident.", t.System, t.Key, strings.TrimSpace(status))
		if _, err := b.AddNote(ctx, c.ID, note, who); err != nil {
			return out, err
		}
		out.Resolved = append(out.Resolved, c.ID)
	}
	return out, nil
}
