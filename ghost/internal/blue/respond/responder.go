// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package respond

import (
	"context"
	"encoding/hex"
	"encoding/json"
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
	JournalTicket    = "blue.response.ticket"  // ITSM ticket opened for an applied response (B26)
	JournalRefused   = "blue.response.refused" // not submitted: who asked may not
	// JournalReleasePlanned: a person asked to lift an applied response
	// (palier D5); the release then follows the same path.
	JournalReleasePlanned = "blue.response.release.planned"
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
	// Palier D5.
	After     Action    `json:"after,omitempty"`      // planned once this response of the alert was applied
	Ref       string    `json:"ref,omitempty"`        // executor's reference, once applied
	ExpiresAt time.Time `json:"expires_at,omitempty"` // term of the applied response
	Releases  string    `json:"releases,omitempty"`   // for a release: the response it lifts
	Released  string    `json:"released,omitempty"`   // the release that lifted this response
	// Org is the client organization of the alert (multi-client, palier
	// D8): the control interface shows a response only to who may read it.
	Org string `json:"org,omitempty"`
	// B23: how the application is established (confirmed or sent), and
	// every state the response went through, in order.
	Confirmation string `json:"confirmation,omitempty"`
	// Ticket is the ITSM ticket opened for the applied response (B26).
	Ticket  string  `json:"ticket,omitempty"`
	History []Stage `json:"history,omitempty"`

	alert detect.Alert // kept to plan the follow-ups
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
	// Ticket opens a ticket in the client's ITSM for an applied response
	// (B26); nil: no tickets. A failure is journaled, never blocking.
	Ticket func(ctx context.Context, r Response) (string, error)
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

	mu         sync.Mutex
	byID       map[string]*Response
	busy       map[string]bool // responses being submitted
	plan       map[string]bool // responses being planned (journal in progress)
	order      []string        // planning order
	retry      []detect.Alert  // alerts whose planning could not be journaled
	chainRetry []string        // applied responses whose follow-ups could not be planned
	stats      Stats
}

// Stats are the responder's counters.
type Stats struct {
	Planned       uint64 `json:"planned"`
	Submitted     uint64 `json:"submitted"`
	Inapplicable  uint64 `json:"inapplicable"` // playbook entries that did not apply to an alert
	Protected     uint64 `json:"protected"`    // not planned: the subject is protected by the administrator
	Fragile       uint64 `json:"fragile"`      // not planned: a response on a host declared fragile (medical, industrial)
	Downgraded    uint64 `json:"downgraded"`   // planned in "propose" instead of "auto": the host is critical
	Refused       uint64 `json:"refused"`      // submissions refused: who asked may not
	Held          uint64 `json:"held"`
	Dropped       uint64 `json:"dropped"`        // not planned: too many responses in progress
	BelowSeverity uint64 `json:"below_severity"` // playbook entries not planned: alert below their minimum severity
	Chained       uint64 `json:"chained"`        // follow-ups planned after a response was applied
	Releases      uint64 `json:"releases"`       // releases planned
	Tracked       int    `json:"tracked"`
	RetryAlerts   int    `json:"retry_alerts"`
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
	chains := r.chainRetry
	r.chainRetry = nil
	r.mu.Unlock()
	var out []Response
	for i, id := range chains {
		planned, err := r.followUps(ctx, id)
		out = append(out, planned...)
		if err != nil {
			r.mu.Lock()
			r.chainRetry = append(r.chainRetry, chains[i:]...)
			r.mu.Unlock()
			return out, err
		}
	}
	for i, a := range queue {
		planned, err := r.handleOne(ctx, a, "")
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

// handleOne plans the playbook entries of an alert that follow after (""
// for the first ones: those that follow nothing).
func (r *Responder) handleOne(ctx context.Context, a detect.Alert, after Action) ([]Response, error) {
	var out []Response
	for _, p := range r.plays[a.Rule] {
		if p.After != after {
			continue
		}
		if p.MinSeverity != "" {
			if min, err := detect.ParseSeverity(p.MinSeverity); err != nil || a.Severity < min {
				r.mu.Lock()
				r.stats.BelowSeverity++
				r.mu.Unlock()
				continue
			}
		}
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
		case fragileSubject:
			r.stats.Fragile++
			r.mu.Unlock()
			continue
		}
		// On a critical host, a human always submits (B3, never automatic).
		mode := p.Mode
		if mode == ModeAuto && prop.OnHost && r.cfg.Settings.hostClass(req.Targets[0]) == ClassCritical {
			mode = ModePropose
			r.stats.Downgraded++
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
			"response": req.ID, "alert": a.ID, "rule": a.Rule, "action": string(p.Action), "mode": string(mode),
			"request_digest": hex.EncodeToString(d[:]),
		}); err != nil {
			r.mu.Lock()
			delete(r.plan, req.ID)
			r.mu.Unlock()
			return out, fmt.Errorf("respond: plan not journaled, nothing done: %w", err)
		}
		resp := &Response{ID: req.ID, Alert: a.ID, Rule: a.Rule, Action: p.Action, Mode: mode, After: p.After, Org: a.Org,
			Status: StatusProposed, Request: req, Updated: r.cfg.Clock.Now().UTC(), alert: a}
		resp.record(PhaseProposed, resp.Updated)
		r.mu.Lock()
		delete(r.plan, req.ID)
		r.byID[req.ID] = resp
		r.order = append(r.order, req.ID)
		r.stats.Planned++
		if after != "" {
			r.stats.Chained++
		}
		r.mu.Unlock()
		if mode == ModeAuto {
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
// MaxTracked by forgetting the oldest finished ones. A response still in
// force is never forgotten: it is what an emergency stop must show and what
// an operator may need to release (a flood of alerts must not hide an
// applied containment). It needs r.mu.
func (r *Responder) makeRoom() bool {
	if len(r.byID)+len(r.plan) < r.cfg.MaxTracked {
		return true
	}
	now := r.cfg.Clock.Now()
	for i, id := range r.order {
		x := r.byID[id]
		switch x.Status {
		case StatusExecuted, StatusDenied, StatusFailed, StatusHeld:
			if r.busy[id] || x.inForce(now) {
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

	// A release only undoes what GHOST applied: the emergency stop does not
	// hold it (D20); the kill switch of the core still refuses it.
	if resp.Releases == "" && r.cfg.Guard.Halted() {
		r.update(id, func(x *Response) { x.Status, x.Reasons = StatusHeld, []string{ErrHalted.Error()} })
		r.mu.Lock()
		r.stats.Held++
		r.mu.Unlock()
		// Best effort: the refusal is the safe outcome either way.
		_ = r.cfg.Journal(ctx, JournalHeld, req.MandateID, who, map[string]string{"response": id})
		return r.copyOf(id), ErrHalted
	}
	// B23, waves: at most WaveSize responses of one type in force at once;
	// the next ones wait until earlier ones end or are confirmed harmless.
	if resp.Releases == "" && r.cfg.Settings.WaveSize > 0 && r.inForceCount(resp.Action) >= r.cfg.Settings.WaveSize {
		r.update(id, func(x *Response) { x.Status, x.Reasons = StatusHeld, []string{ErrWaveFull.Error()} })
		_ = r.cfg.Journal(ctx, JournalHeld, req.MandateID, who, map[string]string{"response": id, "reason": "wave"})
		return r.copyOf(id), ErrWaveFull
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
			x.Ref, x.ExpiresAt, x.Confirmation = receiptOf(out.Result.Evidence)
		case out.Status == orchestrator.StatusDenied:
			x.Status, x.Reasons = StatusDenied, append([]string(nil), out.Decision.Reasons...)
		case out.Status == orchestrator.StatusAwaitingApproval:
			x.Status, x.Reasons = StatusAwaitingApproval, append([]string(nil), out.Decision.Reasons...)
		default:
			x.Status, x.Reasons = StatusFailed, []string{"unknown outcome"}
		}
	})
	done := r.copyOf(id)
	if err != nil || done.Status != StatusExecuted {
		return done, err
	}
	if done.Releases != "" {
		r.update(done.Releases, func(x *Response) { x.Released = id })
		return done, nil
	}
	if r.cfg.Ticket != nil {
		key, terr := r.cfg.Ticket(ctx, done)
		data := map[string]string{"response": id, "ticket": key}
		if terr != nil {
			data["error"] = truncate(terr.Error())
		} else {
			r.update(id, func(x *Response) { x.Ticket = key })
			done.Ticket = key
		}
		_ = r.cfg.Journal(ctx, JournalTicket, req.MandateID, who, data)
	}
	// Applied: plan what the playbook chains after it. A follow-up that
	// cannot be journaled is planned again at the next Handle.
	if _, ferr := r.followUps(ctx, id); ferr != nil {
		r.mu.Lock()
		r.chainRetry = append(r.chainRetry, id)
		r.mu.Unlock()
	}
	return done, nil
}

// followUps plans the playbook entries chained after an applied response.
func (r *Responder) followUps(ctx context.Context, id string) ([]Response, error) {
	r.mu.Lock()
	x, ok := r.byID[id]
	var a detect.Alert
	var action Action
	if ok {
		a, action = x.alert, x.Action
	}
	r.mu.Unlock()
	if !ok || a.ID == "" {
		return nil, nil
	}
	return r.handleOne(ctx, a, action)
}

// receiptOf reads the executor's receipt from the result evidence.
func receiptOf(evidence []byte) (string, time.Time, string) {
	var e struct {
		Receipt Receipt `json:"receipt"`
	}
	if json.Unmarshal(evidence, &e) != nil || !refRE.MatchString(e.Receipt.Ref) {
		return "", time.Time{}, ""
	}
	state := e.Receipt.State
	if state != ConfirmConfirmed {
		state = ConfirmSent
	}
	return e.Receipt.Ref, e.Receipt.ExpiresAt.UTC(), state
}

// Release asks to lift an applied response before its term, on behalf of
// who (an operator of the mandate or an instance administrator, like
// Submit). The release is a request of its own, L5, journaled when
// planned, then submitted through the core like any response: approvals,
// token, journaled execution. It is not held by the emergency stop.
func (r *Responder) Release(ctx context.Context, id, who string) (Response, error) {
	if who == "" {
		return Response{}, errors.New("respond: a release needs the identity of who asks")
	}
	r.mu.Lock()
	orig, ok := r.byID[id]
	var o Response
	if ok {
		o = clone(*orig)
	}
	r.mu.Unlock()
	switch {
	case !ok:
		return Response{}, ErrUnknownResponse
	case o.Releases != "":
		return o, errors.New("respond: a release cannot be released")
	case o.Status != StatusExecuted || o.Ref == "":
		return o, errors.New("respond: only an applied response can be released")
	case o.Released != "":
		return o, errors.New("respond: response already released")
	}
	relID := requestID(o.ID, ReleaseTechnique)
	r.mu.Lock()
	_, exists := r.byID[relID]
	r.mu.Unlock()
	if !exists {
		authorize := r.cfg.Authorize
		if authorize == nil {
			authorize = func(context.Context, string, string) error { return errors.New("no submitter is authorized") }
		}
		if aerr := authorize(ctx, o.Request.MandateID, who); aerr != nil {
			return r.Submit(ctx, id, who) // journals and returns the refusal
		}
		req, err := releaseRequest(r.cfg.Settings, o, relID, who, r.cfg.Clock.Now())
		if err != nil {
			return o, err
		}
		d := req.Digest()
		if err := r.cfg.Journal(ctx, JournalReleasePlanned, req.MandateID, who, map[string]string{
			"response": relID, "releases": o.ID, "action": string(o.Action), "request_digest": hex.EncodeToString(d[:]),
		}); err != nil {
			return o, fmt.Errorf("respond: release not journaled, nothing done: %w", err)
		}
		r.mu.Lock()
		if _, dup := r.byID[relID]; !dup {
			if !r.makeRoom() {
				r.mu.Unlock()
				return o, ErrFull
			}
			rel := &Response{ID: relID, Alert: o.Alert, Rule: o.Rule, Action: o.Action, Mode: ModePropose, Org: o.Org,
				Status: StatusProposed, Request: req, Releases: o.ID, Updated: r.cfg.Clock.Now().UTC()}
			rel.record(PhaseProposed, rel.Updated)
			r.byID[relID] = rel
			r.order = append(r.order, relID)
			r.stats.Releases++
		}
		r.mu.Unlock()
	}
	return r.Submit(ctx, relID, who)
}

// Active returns the applied responses still in force at now (not lifted,
// before their term), most recent first: what an emergency stop leaves in
// place, and what can be released.
func (r *Responder) Active(now time.Time) []Response {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := []Response{}
	for i := len(r.order) - 1; i >= 0; i-- {
		if x := r.byID[r.order[i]]; x.inForce(now) {
			out = append(out, clone(*x))
		}
	}
	return out
}

// inForce: applied, not a release, not lifted, before its term.
func (x *Response) inForce(now time.Time) bool {
	return x.Status == StatusExecuted && x.Releases == "" && x.Released == "" && x.ExpiresAt.After(now)
}

func (r *Responder) update(id string, f func(*Response)) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if x, ok := r.byID[id]; ok {
		before := x.Status
		f(x)
		x.Updated = r.cfg.Clock.Now().UTC()
		if x.Status != before {
			x.record(string(x.Status), x.Updated)
		}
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

// ErrWaveFull holds a response while its wave is full (B23).
var ErrWaveFull = errors.New("respond: the wave of this response type is full; earlier responses must end first")

// inForceCount counts the responses of action a in force now.
func (r *Responder) inForceCount(a Action) int {
	now := r.cfg.Clock.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	n := 0
	for _, x := range r.byID {
		if x.Action == a && x.inForce(now) {
			n++
		}
	}
	return n
}
