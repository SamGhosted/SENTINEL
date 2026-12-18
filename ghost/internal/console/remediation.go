// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
	"github.com/SamGhosted/SENTINEL/ghost/internal/ctl"
	"github.com/SamGhosted/SENTINEL/ghost/internal/remediation"
)

// Remediation tracking in the console (E10): every finding of the
// workspace becomes an action; the view lists them with the indicators;
// analysts set the owner, the status, accept a risk; the watcher proves the
// corrections from the latest evaluations, reminds of the due dates (E9
// channels) and synchronises the ticket tool.

// Remediation opens the workspace's book (once).
func (w *Workspace) Remediation() (*remediation.Book, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.rem != nil {
		return w.rem, nil
	}
	b, err := remediation.Open(w.path("remediation.json"), w.RemediationPolicy, func(_ context.Context, kind string, data map[string]string) error {
		actor := data["by"]
		if actor == "" {
			actor = "ghost"
		}
		return w.Journal(actor, kind, data) // the book's calls never hold w.mu
	})
	if err != nil {
		return nil, err
	}
	w.rem = b
	return b, nil
}

// SyncRemediation brings the book in line with the stored findings.
func (w *Workspace) SyncRemediation(ctx context.Context, now time.Time) (remediation.SyncResult, error) {
	b, err := w.Remediation()
	if err != nil {
		return remediation.SyncResult{}, err
	}
	return b.Sync(ctx, w.Sets(), now)
}

func (s *Server) remediationGet(w http.ResponseWriter, r *http.Request) {
	now := s.cfg.Now()
	if _, err := s.w.SyncRemediation(r.Context(), now); err != nil {
		fail(w, http.StatusServiceUnavailable, "suivi des corrections indisponible : "+err.Error())
		return
	}
	b, _ := s.w.Remediation()
	writeJSON(w, http.StatusOK, map[string]any{"actions": b.List(), "indicators": b.Indicators(now)})
}

func (s *Server) remediationPost(w http.ResponseWriter, r *http.Request) {
	var u remediation.Update
	if err := readJSON(r, 8192, &u); err != nil {
		fail(w, http.StatusBadRequest, "requête invalide")
		return
	}
	b, err := s.w.Remediation()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	a, err := b.Apply(r.Context(), r.PathValue("id"), u, sessionOf(r).User, s.cfg.Now())
	switch {
	case errors.Is(err, remediation.ErrUnknown):
		fail(w, http.StatusNotFound, "action inconnue")
	case err != nil:
		fail(w, http.StatusBadRequest, err.Error())
	default:
		writeJSON(w, http.StatusOK, a)
	}
}

// RemediationRound synchronises, reminds and updates the tickets once.
func (w *Workspace) RemediationRound(ctx context.Context, channels map[string]notify.Channel, tickets remediation.TicketSystem, now time.Time) error {
	if _, err := w.SyncRemediation(ctx, now); err != nil {
		return err
	}
	b, _ := w.Remediation()
	rs, err := b.Reminders(ctx, now)
	if err != nil {
		return err
	}
	var errs []error
	for _, r := range rs {
		m := remediationMessage(w.Org, r, now)
		for _, ch := range channels {
			if err := ch.Send(ctx, m); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if tickets != nil {
		if _, _, _, err := b.SyncTickets(ctx, tickets, now); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func remediationMessage(org string, r remediation.Reminder, now time.Time) notify.Message {
	a := r.Action
	what := fmt.Sprintf("Correction à faire avant le %s : %s (%s).", a.Due.Format("2006-01-02"), a.Title, a.Target)
	sev, urg := "medium", "avant l'échéance"
	if r.Stage == "late" {
		what = fmt.Sprintf("Correction en retard depuis le %s : %s (%s).", a.Due.Format("2006-01-02"), a.Title, a.Target)
		sev, urg = "high", "dans la semaine"
	}
	if a.Owner != "" {
		what += " Responsable : " + a.Owner + "."
	}
	return notify.Message{Alert: "remediation-" + a.ID + "-" + r.Stage, Rule: "remediation." + r.Stage, Title: what, Severity: sev, Org: org,
		Count: 1, FirstSeen: now, LastSeen: now, Explain: notify.Plain{What: what,
			Consequence: "Tant que la correction n'est pas faite, la faiblesse reste exploitable.",
			Action:      "Appliquer la correction indiquée dans la vue Corrections de la console ; GHOST la vérifiera à la prochaine évaluation.",
			Urgency:     urg}}
}

// WatchRemediation runs RemediationRound every 5 minutes until ctx ends.
func (w *Workspace) WatchRemediation(ctx context.Context, channels map[string]notify.Channel, tickets remediation.TicketSystem, now func() time.Time, warn func(error)) {
	t := time.NewTicker(5 * time.Minute)
	defer t.Stop()
	for {
		if err := w.RemediationRound(ctx, channels, tickets, now()); err != nil && warn != nil {
			warn(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// remediationRetest asks for a new test of a correction declared made: it
// replays, under the signed-in analyst's identity, the latest recorded
// evaluation of the action's scope (same mandate, engine, technique,
// targets, level and parameters). The replay goes through the decision
// point and its approvals like any request; when it runs, its findings
// replace the earlier set of the same scope and the next synchronisation
// proves the correction, or keeps the action open (B47).
func (s *Server) remediationRetest(w http.ResponseWriter, r *http.Request) {
	b, err := s.w.Remediation()
	if err != nil {
		fail(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	a, ok := b.Get(r.PathValue("id"))
	if !ok {
		fail(w, http.StatusNotFound, "action inconnue")
		return
	}
	if a.Status != remediation.DeclaredFixed && a.Status != remediation.InProgress && a.Status != remediation.Todo {
		fail(w, http.StatusBadRequest, "un nouveau test se demande pour une correction déclarée ou en cours")
		return
	}
	orig, ok := s.w.redLatestOfScope(a.Scope)
	if !ok {
		fail(w, http.StatusNotFound, "aucune évaluation de cette portée n'a été lancée depuis la console : relancez-la depuis Évaluer")
		return
	}
	user := sessionOf(r).User
	next := ctl.RequestJSON{Mandate: orig.Mandate, Engine: orig.Engine, Technique: orig.Technique,
		Targets: append([]string(nil), orig.Targets...), Level: orig.Level, Params: map[string]string{},
		Justification: fmt.Sprintf("Nouveau test après la correction déclarée : %s (action %.12s)", a.Title, a.ID)}
	for k, v := range orig.Params {
		next.Params[k] = v
	}
	s.act(w, r, "remediation.retest", map[string]string{"action": a.ID, "from": orig.ID}, func() (any, error) {
		res, err := s.redSubmitAs(r.Context(), user, next)
		if err != nil {
			return nil, err
		}
		if _, err := b.Note(r.Context(), a.ID, user, "retest", res.Request.ID+" "+res.Status, s.cfg.Now()); err != nil {
			return nil, err
		}
		if _, err := s.w.SyncRemediation(r.Context(), s.cfg.Now()); err != nil {
			return nil, err
		}
		return res, nil
	})
}
