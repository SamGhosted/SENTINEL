// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package ctl

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/queue"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Operations of the analysts' queue and of the experts' access (E17).
const (
	OpBlueQueue         = "blue.queue"          // the alerts with their queue state
	OpBlueQueueClaim    = "blue.queue.claim"    // take an alert in charge
	OpBlueQueueEscalate = "blue.queue.escalate" // escalate to the client (notified)
	OpBlueQueueTime     = "blue.queue.time"     // time spent
	OpBlueQueueReport   = "blue.queue.report"   // time and commitments, for invoicing
	OpBlueAccessGrant   = "blue.access.grant"   // the client grants an expert a time-limited access
	OpBlueAccessRevoke  = "blue.access.revoke"
	OpBlueAccessList    = "blue.access.list"
)

// Files in the data directory.
const (
	queueFile  = "blue-queue.json"
	grantsFile = "blue-access-grants.json"
)

// MaxGrant is the longest access a client may grant at once.
const MaxGrant = 90 * 24 * time.Hour

// Grant is a time-limited access of an expert to organisations.
type Grant struct {
	ID      string    `json:"id"`
	Subject string    `json:"subject"`
	Orgs    []string  `json:"orgs"`
	From    time.Time `json:"from"`
	Until   time.Time `json:"until"`
	By      string    `json:"granted_by"`
	Reason  string    `json:"reason"`
	Revoked time.Time `json:"revoked,omitempty"`
	RevokBy string    `json:"revoked_by,omitempty"`
}

func (g Grant) validAt(t time.Time) bool {
	return g.Revoked.IsZero() && !t.Before(g.From) && t.Before(g.Until)
}

type grantBook struct {
	mu   sync.Mutex
	list []Grant
}

// grantedOrgs returns the organisations a valid grant gives who at now.
func (s *Server) grantedOrgs(who string, now time.Time) map[string]bool {
	n, ok := policy.NormalizeSubject(who)
	if !ok {
		return nil
	}
	s.grants.mu.Lock()
	defer s.grants.mu.Unlock()
	var out map[string]bool
	for _, g := range s.grants.list {
		if g.Subject == n && g.validAt(now) {
			if out == nil {
				out = map[string]bool{}
			}
			for _, o := range g.Orgs {
				out[o] = true
			}
		}
	}
	return out
}

func (s *Server) loadGrants() error {
	raw, err := os.ReadFile(filepath.Join(s.cfg.DataDir, grantsFile)) // #nosec G304 -- the instance's data directory
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var l []Grant
	if err := json.Unmarshal(raw, &l); err != nil {
		return errors.New("ctl: the expert access grants are damaged")
	}
	s.grants.mu.Lock()
	s.grants.list = l
	s.grants.mu.Unlock()
	return nil
}

func (s *Server) saveGrants() error {
	b, _ := json.Marshal(s.grants.list)
	return writeFileAtomic(filepath.Join(s.cfg.DataDir, grantsFile), b, 0o600)
}

func (s *Server) queueBook() (*queue.Book, error) {
	s.queueOnce.Do(func() {
		j := func(ctx context.Context, kind, who string, data map[string]string) error {
			return s.journal(ctx, kind, "", "", who, data)
		}
		s.queue, s.queueErr = queue.Open(filepath.Join(s.cfg.DataDir, queueFile), queue.SLA{}, j)
	})
	return s.queue, s.queueErr
}

// BlueQueueRequest carries the queue operations' fields.
type BlueQueueRequest struct {
	Alert    string    `json:"alert,omitempty"`
	Reassign bool      `json:"reassign,omitempty"`
	Note     string    `json:"note,omitempty"`
	Minutes  int       `json:"minutes,omitempty"`
	From     time.Time `json:"from,omitempty"`
	To       time.Time `json:"to,omitempty"`
	// Access grants.
	Subject string   `json:"subject,omitempty"`
	Orgs    []string `json:"orgs,omitempty"`
	Days    int      `json:"days,omitempty"`
	Reason  string   `json:"reason,omitempty"`
	ID      string   `json:"id,omitempty"`
}

func (s *Server) blueQueue(ctx context.Context, op, who string, r BlueQueueRequest) (any, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New(op + " needs the identity of who acts (-as)")
	}
	now := s.clock.Now().UTC()
	n, _ := policy.NormalizeSubject(who)
	admin := s.blueAdmins[n]
	switch op {
	case OpBlueAccessGrant, OpBlueAccessRevoke:
		if !admin {
			return nil, errors.New(op + " is reserved to the client's instance administrators")
		}
		return s.accessChange(ctx, op, who, r, now)
	case OpBlueAccessList:
		if !admin {
			return nil, errors.New("blue.access.list is reserved to the instance administrators")
		}
		s.grants.mu.Lock()
		defer s.grants.mu.Unlock()
		return append([]Grant{}, s.grants.list...), nil
	}
	b, err := s.queueBook()
	if err != nil {
		return nil, err
	}
	alertOf := func() (detect.Alert, error) {
		a, ok := mon.Alerts.Get(r.Alert)
		if !ok {
			return detect.Alert{}, errors.New("unknown alert (only the most recent alerts are kept)")
		}
		if err := s.mayRead(ctx, who, a.Org); err != nil {
			return detect.Alert{}, err
		}
		return a, nil
	}
	switch op {
	case OpBlueQueue:
		orgs := s.readableOrgs(who)
		var as []detect.Alert
		verdicts := map[string]string{}
		for _, a := range mon.Alerts.List(detect.SevInfo, 0) {
			if orgs == nil || orgs[a.Org] {
				as = append(as, a)
				if s.improve != nil {
					if fs := s.improve.Feedbacks(a.ID); len(fs) > 0 {
						verdicts[a.ID] = string(fs[len(fs)-1].Verdict)
					}
				}
			}
		}
		return b.View(as, verdicts, now), nil
	case OpBlueQueueClaim:
		a, err := alertOf()
		if err != nil {
			return nil, err
		}
		return b.Claim(ctx, a, who, r.Reassign, now)
	case OpBlueQueueTime:
		a, err := alertOf()
		if err != nil {
			return nil, err
		}
		return b.LogTime(ctx, a, who, r.Minutes, r.Note, now)
	case OpBlueQueueEscalate:
		a, err := alertOf()
		if err != nil {
			return nil, err
		}
		e, err := b.Escalate(ctx, a, who, r.Note, now)
		if err != nil {
			return nil, err
		}
		if s.notifier != nil {
			m := notify.Message{Alert: a.ID, Rule: a.Rule, Title: "Escalade de l'équipe de surveillance : " + a.Title, Severity: a.Severity.String(), Org: a.Org,
				Count: a.Count, FirstSeen: a.FirstSeen, LastSeen: a.LastSeen, Explain: notify.Explain(a.Rule)}
			m.Explain.Action = "Message de l'analyste " + who + " : " + oneLineText(r.Note) + " — " + m.Explain.Action
			s.notifier.Broadcast(m)
		}
		return e, nil
	case OpBlueQueueReport:
		if !admin {
			return nil, errors.New("blue.queue.report is reserved to the instance administrators")
		}
		from, to := r.From, r.To
		if to.IsZero() {
			to = now
		}
		if from.IsZero() {
			from = to.AddDate(0, -1, 0)
		}
		return b.Report(from, to), nil
	}
	return nil, errors.New("unknown queue operation")
}

func oneLineText(s string) string { return strings.Join(strings.Fields(s), " ") }

func (s *Server) accessChange(ctx context.Context, op, who string, r BlueQueueRequest, now time.Time) (any, error) {
	s.grants.mu.Lock()
	defer s.grants.mu.Unlock()
	if op == OpBlueAccessRevoke {
		for i := range s.grants.list {
			g := &s.grants.list[i]
			if g.ID == r.ID && g.Revoked.IsZero() {
				if err := s.journal(ctx, "blue.access.revoked", "", "", who, map[string]string{"grant": g.ID, "subject": g.Subject}); err != nil {
					return nil, errors.Join(errors.New("revocation not journaled, nothing changed"), err)
				}
				g.Revoked, g.RevokBy = now, who
				return *g, s.saveGrants()
			}
		}
		return nil, errors.New("unknown or already revoked grant")
	}
	sub, ok := policy.NormalizeSubject(r.Subject)
	if !ok || len(r.Orgs) == 0 || r.Days < 1 || time.Duration(r.Days)*24*time.Hour > MaxGrant || len(strings.TrimSpace(r.Reason)) < 5 {
		return nil, errors.New("a grant needs the expert's identity, the organisations, 1 to 90 days and a reason")
	}
	for _, o := range r.Orgs {
		if o == "" || len(o) > 64 {
			return nil, errors.New("invalid organisation")
		}
	}
	if len(s.grants.list) >= 10_000 {
		return nil, errors.New("too many grants kept")
	}
	sort.Strings(r.Orgs)
	g := Grant{ID: "G-" + now.Format("20060102T150405Z") + "-" + sub, Subject: sub, Orgs: r.Orgs, From: now, Until: now.Add(time.Duration(r.Days) * 24 * time.Hour),
		By: who, Reason: strings.TrimSpace(r.Reason)}
	if err := s.journal(ctx, "blue.access.granted", "", "", who, map[string]string{"grant": g.ID, "subject": sub, "orgs": strings.Join(g.Orgs, ","),
		"until": g.Until.Format(time.RFC3339)}); err != nil {
		return nil, errors.Join(errors.New("grant not journaled, nothing changed"), err)
	}
	s.grants.list = append(s.grants.list, g)
	return g, s.saveGrants()
}
