// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package console

import (
	"context"
	"errors"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/notify"
)

// SetBreakGlass marks (or unmarks) a local account as the emergency
// account used when the directory is down (E18). Journaled by the caller.
func (a *Accounts) SetBreakGlass(name string, on bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	us, err := a.load()
	if err != nil {
		return err
	}
	u, ok := us[name]
	if !ok {
		return errors.New("console: unknown user")
	}
	u.BreakGlass = on
	us[name] = u
	return a.save(us)
}

// breakGlassAlert tells the people on duty that the emergency account was
// used (E9 channels).
func (s *Server) breakGlassAlert(ctx context.Context, user string) {
	now := time.Now().UTC()
	what := "Le compte de secours local « " + user + " » vient d'être utilisé pour se connecter à la console GHOST."
	m := notify.Message{Alert: "breakglass-" + now.Format("20060102T150405Z"), Rule: "console.login.breakglass", Title: what, Severity: "high",
		Org: s.w.Org, Count: 1, FirstSeen: now, LastSeen: now, Explain: notify.Plain{What: what,
			Consequence: "Ce compte ne sert que si l'annuaire est indisponible ; une connexion inattendue peut signaler un accès non autorisé.",
			Action:      "Vérifier auprès de son détenteur que la connexion est légitime ; sinon désactiver le compte et changer son mot de passe.",
			Urgency:     "immédiatement"}}
	for _, ch := range s.cfg.Channels {
		_ = ch.Send(ctx, m)
	}
}
