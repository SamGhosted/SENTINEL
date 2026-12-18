// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/cases"
	"github.com/SamGhosted/SENTINEL/ghost/internal/remediation"
)

type fakeTickets struct {
	created  []remediation.Action
	resolved map[string]bool
	solved   []string
}

func (f *fakeTickets) Name() string { return "glpi" }
func (f *fakeTickets) Create(_ context.Context, a remediation.Action) (remediation.Ticket, error) {
	f.created = append(f.created, a)
	return remediation.Ticket{System: "glpi", Key: "T-1", URL: "https://glpi.lab.test/ticket/1"}, nil
}
func (f *fakeTickets) Resolved(_ context.Context, t remediation.Ticket) (bool, string, error) {
	return f.resolved[t.Key], "Résolu", nil
}
func (f *fakeTickets) Solve(_ context.Context, t remediation.Ticket, _ string) error {
	f.solved = append(f.solved, t.Key)
	return nil
}

// B22: an incident's ticket is opened once, its resolution in the tool is
// noted in the incident (not taken as proof), and closing the incident in
// GHOST solves the ticket.
func TestB22IncidentTicketBothWays(t *testing.T) {
	r := rigBlue(t, []string{"red", "blue"}, oneSource)
	s := r.start()
	defer r.stop(s)
	ft := &fakeTickets{resolved: map[string]bool{}}
	s.tickets = ft
	raw, err := r.op(s, OpBlueCaseOpen, "alice", BlueCaseRequest{Org: "acme", Title: "Force brute", Severity: "high"})
	if err != nil {
		t.Fatal(err)
	}
	var c cases.Case
	_ = json.Unmarshal(raw, &c)
	for i := 0; i < 2; i++ {
		if _, err := r.op(s, OpBlueCaseTicket, "alice", BlueCaseRequest{ID: c.ID}); err != nil {
			t.Fatal(err)
		}
	}
	if len(ft.created) != 1 {
		t.Fatalf("%d tickets created", len(ft.created))
	}
	ft.resolved["T-1"] = true
	raw, _ = r.op(s, OpBlueCaseTicketSync, "alice", nil)
	var sy TicketSync
	_ = json.Unmarshal(raw, &sy)
	if len(sy.Resolved) != 1 {
		t.Fatalf("%s", raw)
	}
	raw, _ = r.op(s, OpBlueCaseShow, "alice", BlueCaseRequest{ID: c.ID})
	_ = json.Unmarshal(raw, &c)
	if c.Status != cases.StatusOpen || len(c.Notes) != 1 || c.Ticket.State != "resolved" {
		t.Fatalf("%+v", c)
	}
	if _, err := r.op(s, OpBlueCaseStatus, "alice", BlueCaseRequest{ID: c.ID, Status: cases.StatusClosed, Reason: "confirmé"}); err != nil {
		t.Fatal(err)
	}
	raw, _ = r.op(s, OpBlueCaseTicketSync, "alice", nil)
	_ = json.Unmarshal(raw, &sy)
	if len(sy.Solved) != 1 || len(ft.solved) != 1 {
		t.Fatalf("%s %v", raw, ft.solved)
	}
}
