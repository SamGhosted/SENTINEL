package ctl

import (
	"context"
	"errors"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/respond"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/modules"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
)

// Operations of the blue responses (palier C3).
const (
	OpBlueResponses = "blue.responses"
	OpBlueRespond   = "blue.response.submit"
	OpBlueHalt      = "blue.response.halt"
	OpBlueResume    = "blue.response.resume"
)

// BlueResponsesRequest selects responses (most recent first).
type BlueResponsesRequest struct {
	Status string `json:"status,omitempty"`
	Limit  int    `json:"limit,omitempty"` // default 100, at most 1000
}

// BlueResponseID names one response.
type BlueResponseID struct {
	ID string `json:"id"`
}

// BlueHaltRequest engages the emergency stop of the responses.
type BlueHaltRequest struct {
	Reason string `json:"reason,omitempty"`
}

// ResponseJSON is a response as shown to operators and approvers. Request
// is the exact request to approve (ghostd approval approve -in) and to
// submit again: any change to it invalidates the approvals.
type ResponseJSON struct {
	ID          string         `json:"id"`
	Alert       string         `json:"alert"`
	Rule        string         `json:"rule"`
	Action      respond.Action `json:"action"`
	Mode        respond.Mode   `json:"mode"`
	Status      respond.Status `json:"status"`
	Reasons     []string       `json:"reasons,omitempty"`
	Summary     string         `json:"summary,omitempty"`
	Submissions int            `json:"submissions"`
	Updated     time.Time      `json:"updated"`
	Request     RequestJSON    `json:"request"`
}

func responseOf(r respond.Response) ResponseJSON {
	return ResponseJSON{
		ID: r.ID, Alert: r.Alert, Rule: r.Rule, Action: r.Action, Mode: r.Mode, Status: r.Status,
		Reasons: r.Reasons, Summary: r.Summary, Submissions: r.Submissions, Updated: r.Updated,
		Request: RequestOf(r.Request),
	}
}

func responsesOf(rs []respond.Response) []ResponseJSON {
	out := make([]ResponseJSON, 0, len(rs))
	for _, r := range rs {
		out = append(out, responseOf(r))
	}
	return out
}

// BlueResponseStatus is the response part of "blue.status".
type BlueResponseStatus struct {
	Configured bool               `json:"configured"`
	Executor   string             `json:"executor"`
	Guard      respond.GuardState `json:"guard"`
	Stats      respond.Stats      `json:"stats"`
	Playbook   []respond.Play     `json:"playbook"`
	Catalog    []respond.Proposal `json:"catalog"`
}

// blueSubmit is the responder's path into the core: the module access
// control, then the orchestrator (decision point, approvals, token,
// execution journaled first, kill switch). It is the same path as
// "submit".
func (s *Server) blueSubmit(ctx context.Context, req model.ActionRequest) (orchestrator.Outcome, error) {
	if err := s.gate(ctx, req, req.RequestedBy); err != nil {
		return orchestrator.Outcome{}, err
	}
	return s.app.Submit(ctx, req)
}

func (s *Server) responder(ctx context.Context, who string) (*respond.Responder, error) {
	mon, err := s.requireBlue(ctx, who)
	if err != nil {
		return nil, err
	}
	if mon.Responder == nil {
		return nil, errors.New("blue module: no response playbook configured (world.json blue.response)")
	}
	return mon.Responder, nil
}

func (s *Server) blueResponses(ctx context.Context, who string, r BlueResponsesRequest) (any, error) {
	rp, err := s.responder(ctx, who)
	if err != nil {
		return nil, err
	}
	if r.Limit < 0 || r.Limit > 1000 {
		return nil, errors.New("blue.responses: limit must be between 1 and 1000")
	}
	if r.Limit == 0 {
		r.Limit = 100
	}
	return responsesOf(rp.List(respond.Status(r.Status), r.Limit)), nil
}

// blueRespond submits a proposed response, or one whose approvals are now
// given, on behalf of who (journaled).
func (s *Server) blueRespond(ctx context.Context, who string, r BlueResponseID) (any, error) {
	rp, err := s.responder(ctx, who)
	if err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New("blue.response.submit needs the identity of who submits (-as)")
	}
	resp, err := rp.Submit(ctx, r.ID, who)
	if resp.ID == "" {
		return nil, err
	}
	return responseOf(resp), err
}

// blueMaySubmit is the responder's check of who submits a response by
// hand: an operator of the response's mandate, or an instance
// administrator. Otherwise the "propose" mode, whose point is that a person
// in charge decides, would let any declared identity submit.
func (s *Server) blueMaySubmit(ctx context.Context, mandateID, who string) error {
	n, ok := policy.NormalizeSubject(who)
	if !ok {
		return errors.New("invalid identity")
	}
	if s.blueAdmins[n] {
		return nil
	}
	isOp, err := s.app.Stores.IsOperator(ctx, mandateID, n)
	if err != nil {
		return err
	}
	if !isOp {
		return errors.New("not an operator of the mandate")
	}
	return nil
}

// blueHalt engages the emergency stop: at once, then journaled (D20). Any
// declared identity may stop; stopping only refuses. It needs the module
// enabled, not the monitoring running: a stop must always be possible.
func (s *Server) blueHalt(ctx context.Context, who string, r BlueHaltRequest) (any, error) {
	if err := s.RequireModule(ctx, modules.Blue, "", "", who); err != nil {
		return nil, err
	}
	err := s.guard.Halt(ctx, who, r.Reason)
	return s.guard.State(), err
}

// blueResume lifts the emergency stop. Only an instance administrator may,
// and the resume is journaled before it takes effect.
func (s *Server) blueResume(ctx context.Context, who string) (any, error) {
	if _, err := s.requireBlue(ctx, who); err != nil {
		return nil, err
	}
	if n, ok := policy.NormalizeSubject(who); !ok || !s.blueAdmins[n] {
		return nil, errors.New("blue.response.resume: only an instance administrator (world.json instance_admins) may resume")
	}
	err := s.guard.Resume(ctx, who)
	return s.guard.State(), err
}

func (s *Server) blueResponseStatus() BlueResponseStatus {
	st := BlueResponseStatus{Guard: s.guard.State(), Catalog: respond.Catalog(), Playbook: []respond.Play{}, Executor: "none"}
	if s.simulated != nil {
		st.Executor = respond.ExecutorSimulated
	}
	if s.blue != nil && s.blue.Responder != nil {
		st.Configured = true
		st.Stats = s.blue.Responder.Stats()
		st.Playbook = s.blue.Responder.Plays()
	}
	return st
}
