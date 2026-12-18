// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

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
	// OpBlueRelease lifts an applied response before its term (D5).
	OpBlueRelease = "blue.response.release"
	// OpBluePreview is the dry run of a response (B23): what it would do,
	// for how long and how it is undone, without reaching anything.
	OpBluePreview = "blue.response.preview"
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
	After       respond.Action `json:"after,omitempty"`
	Ref         string         `json:"ref,omitempty"`
	ExpiresAt   time.Time      `json:"expires_at,omitempty"`
	Releases    string         `json:"releases,omitempty"`
	Released    string         `json:"released,omitempty"`
	Org         string         `json:"org,omitempty"`
	// Phase, Confirmation and History are the lifecycle (B23).
	Phase        string          `json:"phase"`
	Confirmation string          `json:"confirmation,omitempty"`
	History      []respond.Stage `json:"history,omitempty"`
}

func responseOf(r respond.Response) ResponseJSON {
	return ResponseJSON{
		ID: r.ID, Alert: r.Alert, Rule: r.Rule, Action: r.Action, Mode: r.Mode, Status: r.Status,
		Reasons: r.Reasons, Summary: r.Summary, Submissions: r.Submissions, Updated: r.Updated,
		Request: RequestOf(r.Request),
		After:   r.After, Ref: r.Ref, ExpiresAt: r.ExpiresAt, Releases: r.Releases, Released: r.Released,
		Org: r.Org, Phase: r.Phase(time.Now().UTC()), Confirmation: r.Confirmation, History: r.History,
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
	// Active are the applied responses still in force: what an emergency
	// stop leaves in place until their term or a release (D20, D5).
	Active []ResponseJSON `json:"active"`
}

// BlueHaltResult is the emergency stop's state and what stays applied.
type BlueHaltResult struct {
	respond.GuardState
	Active []ResponseJSON `json:"active"`
}

// blueRelease asks to lift an applied response (operators of its mandate
// and instance administrators; journaled; through the decision point).
func (s *Server) blueRelease(ctx context.Context, who string, r BlueResponseID) (any, error) {
	rp, err := s.responder(ctx, who)
	if err != nil {
		return nil, err
	}
	if who == "" {
		return nil, errors.New("blue.response.release needs the identity of who asks (-as)")
	}
	resp, err := rp.Release(ctx, r.ID, who)
	if resp.ID == "" {
		return nil, err
	}
	return responseOf(resp), err
}

// activeResponses lists the responses in force that who may read.
func (s *Server) activeResponses(who string) []ResponseJSON {
	if s.blue == nil || s.blue.Responder == nil {
		return []ResponseJSON{}
	}
	return responsesOf(s.readableResponses(who, s.blue.Responder.Active(s.clock.Now().UTC()), 0))
}

// readableResponses keeps the responses of the organizations who may read
// (multi-client, palier D8: a response names an address, an account or a
// host of its client), at most limit (all when limit <= 0).
func (s *Server) readableResponses(who string, rs []respond.Response, limit int) []respond.Response {
	orgs := s.readableOrgs(who)
	out := rs[:0:0]
	for _, r := range rs {
		if limit > 0 && len(out) >= limit {
			break
		}
		if orgs == nil || orgs[r.Org] {
			out = append(out, r)
		}
	}
	return out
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
	return responsesOf(s.readableResponses(who, rp.List(respond.Status(r.Status), 0), r.Limit)), nil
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
	return BlueHaltResult{GuardState: s.guard.State(), Active: s.activeResponses(who)}, err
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

// blueResponseStatus is the response state; Active holds only the
// responses who may read.
func (s *Server) blueResponseStatus(who string) BlueResponseStatus {
	st := BlueResponseStatus{Guard: s.guard.State(), Catalog: respond.Catalog(), Playbook: []respond.Play{}, Executor: "none",
		Active: s.activeResponses(who)}
	if s.simulated != nil {
		st.Executor = respond.ExecutorSimulated
	}
	if s.apiExecutor {
		st.Executor = respond.ExecutorAPI
	}
	if s.blue != nil && s.blue.Responder != nil {
		st.Configured = true
		st.Stats = s.blue.Responder.Stats()
		st.Playbook = s.blue.Responder.Plays()
	}
	return st
}

// bluePreview returns the dry run of a response its reader may see.
func (s *Server) bluePreview(ctx context.Context, who string, r BlueResponseID) (any, error) {
	rp, err := s.responder(ctx, who)
	if err != nil {
		return nil, err
	}
	resp, ok := rp.Get(r.ID)
	if !ok || len(s.readableResponses(who, []respond.Response{resp}, 0)) == 0 {
		return nil, errors.New("blue.response.preview: unknown response")
	}
	return rp.Preview(r.ID)
}
