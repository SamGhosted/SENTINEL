package console

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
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
