// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

// Package msp is the provider's view (evolution E17): every client of a
// managed security provider on one board, with their alerts and what is
// late. Each client stays strictly separate: its own instance (ghostd),
// workspace, keys and ledger; the view only asks each instance, with the
// expert's identity, what that instance lets the expert read (its
// analysts' organisations and the time-limited grants of the client), and
// keeps nothing.
package msp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"sync"
	"time"
)

// Client is one client instance.
type Client struct {
	Name   string `json:"name"`
	Socket string `json:"socket"` // the instance's control socket
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$`)

// LoadClients reads the provider's list of clients.
func LoadClients(path string) ([]Client, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- chosen by the provider
	if err != nil {
		return nil, err
	}
	var cs []Client
	if err := json.Unmarshal(raw, &cs); err != nil {
		return nil, errors.New("msp: the client list is not valid JSON")
	}
	if len(cs) == 0 || len(cs) > 500 {
		return nil, errors.New("msp: 1 to 500 clients")
	}
	seen := map[string]bool{}
	for _, c := range cs {
		if !nameRE.MatchString(c.Name) || c.Socket == "" || seen[c.Name] {
			return nil, fmt.Errorf("msp: invalid or repeated client %q", c.Name)
		}
		seen[c.Name] = true
	}
	return cs, nil
}

// Caller asks one instance (ctl.Call in production).
type Caller func(ctx context.Context, socket, op, as string, payload any) (json.RawMessage, error)

// Row is one client on the board.
type Row struct {
	Client     string         `json:"client"`
	Reachable  bool           `json:"reachable"`
	Error      string         `json:"error,omitempty"` // refused (no grant) or unreachable
	Health     string         `json:"health,omitempty"`
	Alerts     map[string]int `json:"alerts_by_severity,omitempty"`
	Unhandled  int            `json:"not_taken"`     // alerts nobody took in charge
	Late       int            `json:"late"`          // past the commitment, not taken
	Breached   int            `json:"taken_late"`    // taken after the commitment
	Unverified int            `json:"not_qualified"` // without a verdict
}

// Board asks every client in parallel (bounded) and returns one row each,
// the clients needing attention first.
func Board(ctx context.Context, clients []Client, as string, call Caller, timeout time.Duration) []Row {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	rows := make([]Row, len(clients))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, c := range clients {
		wg.Add(1)
		go func(i int, c Client) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			cctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			rows[i] = row(cctx, c, as, call)
		}(i, c)
	}
	wg.Wait()
	sort.SliceStable(rows, func(i, j int) bool {
		si := rows[i].Late*1000 + rows[i].Unhandled
		sj := rows[j].Late*1000 + rows[j].Unhandled
		if si != sj {
			return si > sj
		}
		return rows[i].Client < rows[j].Client
	})
	return rows
}

func row(ctx context.Context, c Client, as string, call Caller) Row {
	r := Row{Client: c.Name}
	if raw, err := call(ctx, c.Socket, "blue.health", "", nil); err == nil {
		var h struct {
			Status string `json:"status"`
		}
		if json.Unmarshal(raw, &h) == nil {
			r.Health = h.Status
		}
	}
	raw, err := call(ctx, c.Socket, "blue.queue", as, map[string]any{})
	if err != nil {
		r.Error = err.Error()
		return r
	}
	var items []struct {
		Severity  string `json:"severity"`
		ClaimedBy string `json:"claimed_by"`
		SLA       string `json:"sla"`
		Verdict   string `json:"verdict"`
	}
	if err := json.Unmarshal(raw, &items); err != nil {
		r.Error = "unreadable answer"
		return r
	}
	r.Reachable, r.Alerts = true, map[string]int{}
	for _, it := range items {
		r.Alerts[it.Severity]++
		if it.ClaimedBy == "" {
			r.Unhandled++
		}
		switch it.SLA {
		case "late":
			r.Late++
		case "breached":
			r.Breached++
		}
		if it.Verdict == "" {
			r.Unverified++
		}
	}
	return r
}
