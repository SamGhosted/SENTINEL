package respond

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/detect"
	"github.com/SamGhosted/SENTINEL/ghost/internal/blue/monitor"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
)

// Ledger kinds written by the responder (the core journals the decision and
// the execution itself).
const (
	JournalPlanned   = "blue.response.planned"
	JournalSubmitted = "blue.response.submitted"
	JournalHeld      = "blue.response.held"    // not submitted: emergency stop
	JournalRefused   = "blue.response.refused" // not submitted: who asked may not
)

// Authorizer says whether who may submit a response of the mandate by hand
// (an operator of the mandate, or an instance administrator). A nil error
// allows.
type Authorizer func(ctx context.Context, mandateID, who string) error

// Submitter is the one authorized path of the core: module access control,
// then the orchestrator (decision point, approvals, token, journaled
// execution).
type Submitter func(ctx context.Context, req model.ActionRequest) (orchestrator.Outcome, error)

// Status of a response.
type Status string

const (
	StatusProposed         Status = "proposed"          // prepared, waiting for an operator
	StatusAwaitingApproval Status = "awaiting_approval" // decision point: approvals required
	StatusDenied           Status = "denied"            // decision point: refused
	StatusExecuted         Status = "executed"          // applied and journaled
	StatusFailed           Status = "failed"            // refused by the core, or failed while applying
	StatusHeld             Status = "held"              // not submitted: emergency stop
)

// Response is one planned response and what happened to it.
type Response struct {
	ID          string              `json:"id"`
	Alert       string              `json:"alert"`
	Rule        string              `json:"rule"`
	Action      Action              `json:"action"`
	Mode        Mode                `json:"mode"`
	Status      Status              `json:"status"`
	Reasons     []string            `json:"reasons,omitempty"`
	Summary     string              `json:"summary,omitempty"`
	Request     model.ActionRequest `json:"request"`
	Submissions int                 `json:"submissions"`
	Updated     time.Time           `json:"updated"`
}

// Config configures a Responder.
type Config struct {
	Settings Settings // validated (Settings.Validate)
	Journal  monitor.JournalFunc
	Submit   Submitter
	Guard    *Guard
	Clock    monitor.Clock
	// Authorize checks who submits a response by hand (Submit); nil refuses
	// every such submission (fail closed). The responder's own automatic
	// submissions are checked by the decision point, which requires the
	// responder to be an operator.
	Authorize Authorizer
	// MaxTracked bounds the responses kept (default 10000); the oldest
	// finished ones are forgotten first.
	MaxTracked int
}

// Errors of the responder.
var (
	ErrUnknownResponse = errors.New("respond: unknown response")
	ErrNotSubmittable  = errors.New("respond: response cannot be submitted in its current state")
	ErrFull            = errors.New("respond: too many responses in progress")
	ErrBusy            = errors.New("respond: response already being submitted")
	ErrNotAuthorized   = errors.New("respond: not authorized to submit this response")
)

// Responder turns journaled alerts into response requests following the
// administrator's playbook, and submits them through the core.
type Responder struct {
	cfg   Config
	plays map[string][]Play

	mu    sync.Mutex
	byID  map[string]*Response
	busy  map[string]bool // responses being submitted
	plan  map[string]bool // responses being planned (journal in progress)
	order []string        // planning order
	retry []detect.Alert  // alerts whose planning could not be journaled
	stats Stats
}

// Stats are the responder's counters.
type Stats struct {
	Planned      uint64 `json:"planned"`
	Submitted    uint64 `json:"submitted"`
	Inapplicable uint64 `json:"inapplicable"` // playbook entries that did not apply to an alert
	Protected    uint64 `json:"protected"`    // not planned: the subject is protected by the administrator
	Refused      uint64 `json:"refused"`      // submissions refused: who asked may not
	Held         uint64 `json:"held"`
	Dropped      uint64 `json:"dropped"` // not planned: too many responses in progress
	Tracked      int    `json:"tracked"`
	RetryAlerts  int    `json:"retry_alerts"`
}

// NewResponder checks the configuration.
func NewResponder(cfg Config) (*Responder, error) {
	if cfg.Journal == nil || cfg.Submit == nil || cfg.Guard == nil || cfg.Clock == nil {
		return nil, errors.New("respond: Journal, Submit, Guard and Clock are required")
	}
	if cfg.Settings.Responder == "" {
		return nil, errors.New("respond: settings not validated")
	}
	if cfg.MaxTracked == 0 {
		cfg.MaxTracked = 10_000
	}
	if cfg.MaxTracked < 1 || cfg.MaxTracked > 1_000_000 {
		return nil, errors.New("respond: tracked responses must be between 1 and 1000000")
	}
	r := &Responder{cfg: cfg, plays: map[string][]Play{}, byID: map[string]*Response{}, busy: map[string]bool{}, plan: map[string]bool{}}
	for _, p := range cfg.Settings.Playbook {
		if p.Mode != ModeOff {
			r.plays[p.Rule] = append(r.plays[p.Rule], p)
		}
	}
	return r, nil
}

const maxRetryAlerts = 1000

// Handle plans the responses of journaled alerts (and of alerts whose
// planning failed before), journals each plan before keeping it, and submits
// those in auto mode. It returns the responses planned now. On a journal
// failure it stops: the remaining alerts are kept and planned again at the
// next call.
func (r *Responder) Handle(ctx context.Context, alerts []detect.Alert) ([]Response, error) {
	r.mu.Lock()
	queue := append(r.retry, alerts...)
	r.retry = nil
	r.mu.Unlock()
	var out []Response
	for i, a := range queue {
		planned, err := r.handleOne(ctx, a)
		out = append(out, planned...)
		if err != nil {
			r.mu.Lock()
			rest := append([]detect.Alert(nil), queue[i:]...)
			if len(rest) > maxRetryAlerts {
				r.stats.Dropped += uint64(len(rest) - maxRetryAlerts) // #nosec G115 -- positive
				rest = rest[:maxRetryAlerts]
			}
			r.retry = rest
			r.mu.Unlock()
			return out, err
		}
	}
	return out, nil
}

func (r *Responder) handleOne(ctx context.Context, a detect.Alert) ([]Response, error) {
	var out []Response
	for _, p := range r.plays[a.Rule] {
		prop, _ := proposal(p.Action)
		req, why := plan(r.cfg.Settings, p, prop, a, r.cfg.Clock.Now())
		r.mu.Lock()
		switch why {
		case inapplicable:
			r.stats.Inapplicable++
			r.mu.Unlock()
			continue
		case protectedSubject:
			r.stats.Protected++
			r.mu.Unlock()
			continue
		}
		// One plan per request, even when the same alert is handled twice
		// at once: the ID is reserved before the plan is journaled.
		if _, dup := r.byID[req.ID]; dup || r.plan[req.ID] {
			r.mu.Unlock()
			continue
		}
		if !r.makeRoom() {
			r.stats.Dropped++
			r.mu.Unlock()
			return out, ErrFull
		}
		r.plan[req.ID] = true
		r.mu.Unlock()
		d := req.Digest()
		if err := r.cfg.Journal(ctx, JournalPlanned, req.MandateID, r.cfg.Settings.Responder, map[string]string{
			"response": req.ID, "alert": a.ID, "rule": a.Rule, "action": string(p.Action), "mode": string(p.Mode),
			"request_digest": hex.EncodeToString(d[:]),
		}); err != nil {
			r.mu.Lock()
			delete(r.plan, req.ID)
			r.mu.Unlock()
			return out, fmt.Errorf("respond: plan not journaled, nothing done: %w", err)
		}
		resp := &Response{ID: req.ID, Alert: a.ID, Rule: a.Rule, Action: p.Action, Mode: p.Mode,
			Status: StatusProposed, Request: req, Updated: r.cfg.Clock.Now().UTC()}
		r.mu.Lock()
		delete(r.plan, req.ID)
		r.byID[req.ID] = resp
		r.order = append(r.order, req.ID)
		r.stats.Planned++
		r.mu.Unlock()
		if p.Mode == ModeAuto {
			// A refusal or failure is recorded on the response; only a
			// journal failure stops the handling.
			if _, err := r.submit(ctx, req.ID, r.cfg.Settings.Responder); err != nil && errors.Is(err, errJournal) {
				return append(out, r.copyOf(req.ID)), err
			}
		}
		out = append(out, r.copyOf(req.ID))
	}
	return out, nil
}

// makeRoom keeps the tracked responses (and those being planned) under
// MaxTracked by forgetting the oldest finished ones. It needs r.mu.
func (r *Responder) makeRoom() bool {
	if len(r.byID)+len(r.plan) < r.cfg.MaxTracked {
		return true
	}
	for i, id := range r.order {
		switch r.byID[id].Status {
		case StatusExecuted, StatusDenied, StatusFailed, StatusHeld:
			if r.busy[id] {
				continue
			}
			delete(r.byID, id)
			r.order = append(r.order[:i:i], r.order[i+1:]...)
			return true
		}
	}
	return false
}

// Submit sends a proposed response (or one awaiting approval, once the
// approvals are given, or one that failed) through the core, on behalf of
// who. who must be allowed by Config.Authorize; a refusal is journaled.
func (r *Responder) Submit(ctx context.Context, id, who string) (Response, error) {
	if who == "" {
		return Response{}, errors.New("respond: submitting a response needs the identity of who asks")
	}
	r.mu.Lock()
	resp, ok := r.byID[id]
	var mandateID string
	if ok {
		mandateID = resp.Request.MandateID
	}
	r.mu.Unlock()
	if !ok {
		return Response{}, ErrUnknownResponse
	}
	authorize := r.cfg.Authorize
	if authorize == nil {
		authorize = func(context.Context, string, string) error { return errors.New("no submitter is authorized") }
	}
	if aerr := authorize(ctx, mandateID, who); aerr != nil {
		r.mu.Lock()
		r.stats.Refused++
		r.mu.Unlock()
		err := fmt.Errorf("%w: %w", ErrNotAuthorized, aerr)
		if jerr := r.cfg.Journal(ctx, JournalRefused, mandateID, who, map[string]string{
			"response": id, "reason": truncate(aerr.Error()),
		}); jerr != nil {
			err = errors.Join(err, fmt.Errorf("refusal not journaled: %w", jerr))
		}
		return r.copyOf(id), err
	}
	return r.submit(ctx, id, who)
}

var errJournal = errors.New("respond: not journaled")

func (r *Responder) submit(ctx context.Context, id, who string) (Response, error) {
	r.mu.Lock()
	resp, ok := r.byID[id]
	if !ok {
		r.mu.Unlock()
		return Response{}, ErrUnknownResponse
	}
	switch resp.Status {
	case StatusProposed, StatusAwaitingApproval, StatusFailed, StatusHeld:
	default:
		r.mu.Unlock()
		return clone(*resp), ErrNotSubmittable
	}
	if r.busy[id] {
		r.mu.Unlock()
		return clone(*resp), ErrBusy
	}
	r.busy[id] = true
	req := resp.Request
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.busy, id)
		r.mu.Unlock()
	}()

	if r.cfg.Guard.Halted() {
		r.update(id, func(x *Response) { x.Status, x.Reasons = StatusHeld, []string{ErrHalted.Error()} })
		r.mu.Lock()
		r.stats.Held++
		r.mu.Unlock()
		// Best effort: the refusal is the safe outcome either way.
		_ = r.cfg.Journal(ctx, JournalHeld, req.MandateID, who, map[string]string{"response": id})
		return r.copyOf(id), ErrHalted
	}
	if err := r.cfg.Journal(ctx, JournalSubmitted, req.MandateID, who, map[string]string{"response": id}); err != nil {
		return r.copyOf(id), fmt.Errorf("%w: %w", errJournal, err)
	}
	r.mu.Lock()
	r.stats.Submitted++
	resp.Submissions++
	r.mu.Unlock()
	out, err := r.cfg.Submit(ctx, req)
	r.update(id, func(x *Response) {
		switch {
		case err != nil:
			x.Status, x.Reasons = StatusFailed, []string{truncate(err.Error())}
		case out.Status == orchestrator.StatusExecuted:
			x.Status, x.Summary, x.Reasons = StatusExecuted, out.Result.Summary, nil
		case out.Status == orchestrator.StatusDenied:
			x.Status, x.Reasons = StatusDenied, append([]string(nil), out.Decision.Reasons...)
		case out.Status == orchestrator.StatusAwaitingApproval:
			x.Status, x.Reasons = StatusAwaitingApproval, append([]string(nil), out.Decision.Reasons...)
		default:
			x.Status, x.Reasons = StatusFailed, []string{"unknown outcome"}
		}
	})
	return r.copyOf(id), err
}

func (r *Responder) update(id string, f func(*Response)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if x, ok := r.byID[id]; ok {
		f(x)
		x.Updated = r.cfg.Clock.Now().UTC()
	}
}

func (r *Responder) copyOf(id string) Response {
	r.mu.Lock()
	defer r.mu.Unlock()
	x, ok := r.byID[id]
	if !ok {
		return Response{}
	}
	return clone(*x)
}

func clone(x Response) Response {
	x.Reasons = append([]string(nil), x.Reasons...)
	x.Request.Targets = append([]string(nil), x.Request.Targets...)
	params := make(map[string]string, len(x.Request.Params))
	for k, v := range x.Request.Params {
		params[k] = v
	}
	x.Request.Params = params
	return x
}

// Get returns one response.
func (r *Responder) Get(id string) (Response, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	x, ok := r.byID[id]
	if !ok {
		return Response{}, false
	}
	return clone(*x), true
}

// List returns the responses with the given status (all when empty), most
// recently planned first, at most limit (all when limit <= 0).
func (r *Responder) List(status Status, limit int) []Response {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []Response{}
	for i := len(r.order) - 1; i >= 0 && (limit <= 0 || len(out) < limit); i-- {
		x := r.byID[r.order[i]]
		if status == "" || x.Status == status {
			out = append(out, clone(*x))
		}
	}
	return out
}

// Stats returns the counters.
func (r *Responder) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stats
	s.Tracked = len(r.byID)
	s.RetryAlerts = len(r.retry)
	return s
}

// Plays returns the active playbook entries, sorted by rule.
func (r *Responder) Plays() []Play {
	var out []Play
	for _, ps := range r.plays {
		out = append(out, ps...)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Rule != out[j].Rule {
			return out[i].Rule < out[j].Rule
		}
		return out[i].Action < out[j].Action
	})
	return out
}

func truncate(s string) string {
	if len(s) > 300 {
		return strings.ToValidUTF8(s[:300], "") + "…"
	}
	return s
}
