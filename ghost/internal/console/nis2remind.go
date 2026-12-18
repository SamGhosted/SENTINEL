// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/nis2"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
)

// NIS2 deadline reminders (E9): before each deadline of the register (24 h,
// 72 h, one month) and once when it is passed, a reminder is journaled and
// sent to the notification channels. Each reminder goes out once.

const remindersFile = "nis2-reminders.json"

// RemindNIS2 sends the reminders due at now and returns them.
func (w *Workspace) RemindNIS2(ctx context.Context, channels map[string]notify.Channel, now time.Time) ([]nis2.Reminder, error) {
	reg, err := w.Register()
	if err != nil {
		return nil, err
	}
	sent := map[string]bool{}
	if raw, err := os.ReadFile(w.path(remindersFile)); err == nil {
		_ = json.Unmarshal(raw, &sent)
	}
	due := nis2.Reminders(reg, now, sent)
	var out []nis2.Reminder
	for _, r := range due {
		if err := w.Journal("ghost-console", "nis2.reminder", map[string]string{"incident": r.Incident, "kind": r.Kind, "stage": r.Stage,
			"due": r.Due.UTC().Format(time.RFC3339)}); err != nil {
			return out, err
		}
		m := reminderMessage(w.Org, r, now)
		var errs []error
		for _, ch := range channels {
			if err := ch.Send(ctx, m); err != nil {
				errs = append(errs, err)
			}
		}
		if len(channels) > 0 && len(errs) == len(channels) {
			return out, errors.Join(errs...) // nobody reached: retried at the next call
		}
		sent[r.Key] = true
		out = append(out, r)
	}
	if len(out) > 0 {
		raw, _ := json.Marshal(sent)
		if err := writeAtomic(w.path(remindersFile), raw); err != nil {
			return out, err
		}
	}
	return out, nil
}

func reminderMessage(org string, r nis2.Reminder, now time.Time) notify.Message {
	sev, urg := "high", "dans l'heure"
	what := fmt.Sprintf("Échéance NIS2 : %s pour l'incident « %s », à remettre avant le %s (UTC).", r.Label, r.Title, r.Due.UTC().Format("2006-01-02 15:04"))
	if r.Stage == "late" {
		sev, urg = "critical", "immédiatement"
		what = fmt.Sprintf("Échéance NIS2 dépassée : %s pour l'incident « %s » était due le %s (UTC).", r.Label, r.Title, r.Due.UTC().Format("2006-01-02 15:04"))
	} else if r.Stage == "6h" {
		urg = "dans la journée"
	}
	return notify.Message{Alert: "nis2-" + r.Key, Rule: "nis2.deadline." + r.Stage, Title: what, Severity: sev, Org: org, Count: 1,
		FirstSeen: now, LastSeen: now, Explain: notify.Plain{
			What:        what,
			Consequence: "La directive NIS2 impose ces déclarations à l'autorité (en France, l'ANSSI) dans des délais fixés ; un retard peut être sanctionné.",
			Action:      "Ouvrir le registre NIS2 de la console, préparer le brouillon de déclaration et l'envoyer, puis marquer l'envoi dans le registre.",
			Urgency:     urg,
		}}
}

// WatchNIS2 runs RemindNIS2 every minute until ctx ends.
func (w *Workspace) WatchNIS2(ctx context.Context, channels map[string]notify.Channel, now func() time.Time, warn func(error)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		if _, err := w.RemindNIS2(ctx, channels, now()); err != nil && warn != nil {
			warn(err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
