// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"strconv"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Stage is one state a response went through (B23).
type Stage struct {
	State string    `json:"state"`
	At    time.Time `json:"at"`
}

// maxHistory bounds a response's history.
const maxHistory = 32

func (x *Response) record(state string, at time.Time) {
	if len(x.History) >= maxHistory {
		return
	}
	x.History = append(x.History, Stage{State: state, At: at})
}

// Phases of a response's life (B23), as the console shows them:
//
//	proposed → awaiting_approval → sent → confirmed → monitored → ended
//	                                                            ↘ cancelled
//
// with denied, held and failed as explicit failures.
const (
	PhaseProposed  = "proposed"
	PhaseApproval  = "awaiting_approval"
	PhaseSent      = "sent"      // applied, the target cannot be read back
	PhaseMonitored = "monitored" // confirmed by the target and in force
	PhaseEnded     = "ended"     // its term has passed
	PhaseCancelled = "cancelled" // lifted before its term
	PhaseDenied    = "denied"
	PhaseHeld      = "held"
	PhaseFailed    = "failed"
)

// Phase is where the response stands at now.
func (x Response) Phase(now time.Time) string {
	switch x.Status {
	case StatusProposed:
		return PhaseProposed
	case StatusAwaitingApproval:
		return PhaseApproval
	case StatusDenied:
		return PhaseDenied
	case StatusHeld:
		return PhaseHeld
	case StatusFailed:
		return PhaseFailed
	}
	switch {
	case x.Released != "":
		return PhaseCancelled
	case !x.ExpiresAt.IsZero() && !now.Before(x.ExpiresAt):
		return PhaseEnded
	case x.Confirmation == ConfirmConfirmed:
		return PhaseMonitored
	}
	return PhaseSent
}

// Preview is the dry run of a response: what it would do, on what, for how
// long, how it is undone, and what the decision point will require. It
// reaches no system.
type Preview struct {
	Response string        `json:"response"`
	Action   Action        `json:"action"`
	Level    string        `json:"level"`
	Target   string        `json:"target"`
	Subject  string        `json:"subject"`
	Duration time.Duration `json:"duration_ns"`
	Impact   string        `json:"impact"`
	Rollback string        `json:"rollback"`
	Phase    string        `json:"phase"`
}

// Preview returns the dry run of response id (B23: dry run by default, the
// operator sees it before submitting).
func (r *Responder) Preview(id string) (Preview, error) {
	x, ok := r.Get(id)
	if !ok {
		return Preview{}, ErrUnknownResponse
	}
	p, _ := proposal(x.Action)
	req := x.Request
	subject := req.Params[p.Param]
	secs, _ := strconv.Atoi(req.Params[ParamDuration])
	d := time.Duration(secs) * time.Second
	target := ""
	if len(req.Targets) > 0 {
		target = req.Targets[0]
	}
	return Preview{
		Response: x.ID, Action: x.Action, Level: req.Level.String(), Target: target, Subject: subject,
		Duration: d, Impact: p.Impact, Rollback: req.Params[policy.ParamRollbackPlan],
		Phase: x.Phase(r.cfg.Clock.Now()),
	}, nil
}
