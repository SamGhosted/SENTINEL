// Copyright (c) 2026 SamGhosted. All rights reserved.
// Part of SENTINEL / GHOST. Proprietary: no copy, modification or distribution
// without the author's written permission (see LICENSE at the repository root).

package autorun

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/SamGhosted/SENTINEL/ghost/internal/attackpath"
	"github.com/SamGhosted/SENTINEL/ghost/internal/catalog"
	"github.com/SamGhosted/SENTINEL/ghost/internal/finding"
	"github.com/SamGhosted/SENTINEL/ghost/internal/idgraph"
	"github.com/SamGhosted/SENTINEL/ghost/internal/model"
	"github.com/SamGhosted/SENTINEL/ghost/internal/orchestrator"
	"github.com/SamGhosted/SENTINEL/ghost/internal/policy"
	"github.com/SamGhosted/SENTINEL/ghost/internal/report"
)

// Guard is the guarded path: app.App implements it. Every request goes
// through it (decision point, ledger, token, egress); the Runner holds no
// other way to act.
type Guard interface {
	Submit(ctx context.Context, req model.ActionRequest) (orchestrator.Outcome, error)
}

// Approver records the human approval the decision point asked for on req.
// The Runner never approves by itself: with a nil Approver it halts on the
// first request that needs approval.
type Approver func(ctx context.Context, req model.ActionRequest) error

// Planner is the part of an engine the Runner uses: Plan only, which builds
// requests and executes nothing.
type Planner interface {
	Plan(ctx context.Context, obj orchestrator.Objective) ([]model.ActionRequest, error)
}

// Config assembles a Runner.
type Config struct {
	Guard Guard
	// Engines maps an engine name to its planner.
	Engines map[string]Planner
	// Approve answers "awaiting approval"; nil halts instead.
	Approve Approver
	Clock   policy.Clock
	// Specs is the chain of techniques; nil means DefaultSpecs.
	Specs []Spec
	// Resume holds requests saved when an earlier run halted for approval
	// (by ID): a planned request with the same ID and the same content apart
	// from its date is replaced by the saved one, whose digest the approvers
	// signed off out of band (lab correction C24). Nothing is approved here.
	Resume map[string]model.ActionRequest
	// OnAwaiting receives the request that halted the run for approval, so
	// the operator can have it approved out of band ("ghostd approval").
	OnAwaiting func(model.ActionRequest)
}

// Runner runs autonomous assessments.
type Runner struct {
	cfg   Config
	specs []Spec
}

// New validates the configuration.
func New(cfg Config) (*Runner, error) {
	if cfg.Guard == nil || cfg.Clock == nil {
		return nil, errors.New("autorun: a guard and a clock are required")
	}
	specs := cfg.Specs
	if specs == nil {
		specs = DefaultSpecs()
	}
	for _, s := range specs {
		if s.Engine == "" || s.Technique == "" || s.Params == nil || s.Findings == nil || s.Phase == "" ||
			!s.Level.Valid() || s.Level > MaxLevel {
			return nil, fmt.Errorf("autorun: invalid spec %q/%q (level must be at most %s)", s.Engine, s.Technique, MaxLevel)
		}
	}
	return &Runner{cfg: cfg, specs: append([]Spec(nil), specs...)}, nil
}

// Step statuses.
const (
	StatusExecuted   = "executed"
	StatusIncomplete = "incomplete" // ran, but the engine did not cover everything asked
	StatusSkipped    = "skipped"
	StatusDenied     = "denied"
	StatusFailed     = "failed"
	StatusNotRun     = "not_run" // after a halt
)

// StepResult is one planned engine step.
type StepResult struct {
	Phase     string `json:"phase"`
	Engine    string `json:"engine"`
	Technique string `json:"technique"`
	Level     string `json:"level"`
	Status    string `json:"status"`
	// Reason explains a skip, a denial or a failure.
	Reason string `json:"reason,omitempty"`
	// Requests is the number of guarded requests the step made (one per
	// target); Findings the number of findings it produced.
	Requests int `json:"requests"`
	Findings int `json:"findings"`
}

// Halt says where and why the run stopped, fail closed.
type Halt struct {
	Engine    string `json:"engine"`
	Technique string `json:"technique"`
	Reason    string `json:"reason"`
}

// Composition summarises the offline composition (zero without identities).
type Composition struct {
	Performed   bool `json:"performed"`
	Paths       int  `json:"escalation_paths"`
	Scenarios   int  `json:"attack_path_scenarios"`
	PathsCutoff bool `json:"truncated"`
}

// Result is the outcome of a run.
type Result struct {
	Steps       []StepResult
	Findings    []finding.Finding
	Composition Composition
	// Exercised lists the catalogue techniques actually run.
	Exercised []string
	// Halted is non-nil when the run stopped fail closed.
	Halted *Halt
	// Complete is false when the run halted or an engine returned an
	// incomplete result.
	Complete bool
	Report   report.Report
}

// ErrHalted is returned by Result.Err for a run that stopped fail closed.
var ErrHalted = errors.New("autorun: the assessment halted (fail closed)")

// Err is nil for a run that went through, ErrHalted (wrapped with the reason)
// for one that stopped.
func (r Result) Err() error {
	if r.Halted != nil {
		return fmt.Errorf("%w at %s/%s: %s", ErrHalted, r.Halted.Engine, r.Halted.Technique, r.Halted.Reason)
	}
	return nil
}

// Prepare plans, without submitting anything, the requests of the steps
// that need a human approval (L3 and above), so that every approval can be
// given before a single run (lab correction C24): a run that halts at each
// approval cannot be resumed, since an executed request is never replayed.
func (r *Runner) Prepare(ctx context.Context, obj Objective) ([]model.ActionRequest, error) {
	if err := obj.validate(); err != nil {
		return nil, err
	}
	announced := map[string]bool{}
	for _, t := range obj.CampaignTechniques {
		announced[t] = true
	}
	var out []model.ActionRequest
	for _, s := range r.specs {
		if s.Level < model.L3 || r.skipReason(s, obj, announced) != "" {
			continue
		}
		params, ok := s.Params(obj.Declaration)
		if !ok {
			continue
		}
		reqs, err := r.cfg.Engines[s.Engine].Plan(ctx, orchestrator.Objective{
			MandateID: obj.MandateID, RequestedBy: obj.RequestedBy, Targets: obj.Targets, Params: r.commonParams(obj, s, params),
		})
		if err != nil {
			return nil, fmt.Errorf("autorun: plan %s: %w", s.Technique, err)
		}
		for _, req := range reqs {
			if req.Level > obj.MaxLevel || req.Technique != s.Technique || req.Engine != s.Engine {
				return nil, errors.New("autorun: planned request outside the objective")
			}
			out = append(out, req)
		}
	}
	return out, nil
}

// Run executes the objective. The returned error is for a malformed objective
// or a cancelled context before anything ran; a run that stops fail closed
// returns its partial Result with a nil error (see Result.Err).
func (r *Runner) Run(ctx context.Context, obj Objective) (Result, error) {
	if err := obj.validate(); err != nil {
		return Result{}, err
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	d := obj.Declaration
	announced := map[string]bool{}
	for _, t := range obj.CampaignTechniques {
		announced[t] = true
	}

	var res Result
	res.Complete = true
	ran := map[string]bool{}
	seen := map[string]bool{}
	budget := maxSteps
	halted := false

	for _, s := range r.specs {
		sr := StepResult{Phase: s.Phase, Engine: s.Engine, Technique: s.Technique, Level: s.Level.String()}
		if halted {
			sr.Status, sr.Reason = StatusNotRun, "the run halted before this step"
			res.Steps = append(res.Steps, sr)
			continue
		}
		if reason := r.skipReason(s, obj, announced); reason != "" {
			sr.Status, sr.Reason = StatusSkipped, reason
			res.Steps = append(res.Steps, sr)
			continue
		}
		params, ok := s.Params(d)
		if !ok {
			sr.Status, sr.Reason = StatusSkipped, "nothing declared for this engine"
			res.Steps = append(res.Steps, sr)
			continue
		}
		params = r.commonParams(obj, s, params)

		reqs, err := r.cfg.Engines[s.Engine].Plan(ctx, orchestrator.Objective{
			MandateID: obj.MandateID, RequestedBy: obj.RequestedBy, Targets: obj.Targets, Params: params,
		})
		if err != nil {
			halted = r.halt(&res, &sr, StatusFailed, fmt.Sprintf("plan: %v", err))
			continue
		}
		if len(reqs) > budget {
			halted = r.halt(&res, &sr, StatusFailed, "step budget exceeded")
			continue
		}
		budget -= len(reqs)

		complete := true
		for _, req := range reqs {
			// Defence in depth: whatever an engine plans, nothing above the
			// objective's level, nor a technique other than the one chosen,
			// is ever submitted.
			if req.Level > obj.MaxLevel || req.Technique != s.Technique || req.Engine != s.Engine {
				halted = r.halt(&res, &sr, StatusFailed, "planned request outside the objective")
				break
			}
			if saved, ok := r.cfg.Resume[req.ID]; ok && sameButDate(saved, req) {
				req = saved
			}
			batch, status, reason := r.submit(ctx, req, s)
			sr.Requests++
			if status != StatusExecuted && status != StatusIncomplete {
				halted = r.halt(&res, &sr, status, reason)
				break
			}
			if status == StatusIncomplete {
				complete = false
			}
			for _, f := range batch.Findings {
				if !seen[f.ID] {
					seen[f.ID] = true
					res.Findings = append(res.Findings, f)
					sr.Findings++
				}
			}
		}
		if halted {
			continue
		}
		sr.Status = StatusExecuted
		if !complete {
			sr.Status, sr.Reason = StatusIncomplete, "an engine did not cover everything asked"
			res.Complete = false
		}
		ran[s.Engine+"/"+s.Technique] = true
		res.Steps = append(res.Steps, sr)
	}
	if halted {
		res.Complete = false
	}
	res.Exercised = exercised(ran)

	now := r.cfg.Clock.Now().UTC()
	if !halted && len(obj.Identities) > 0 {
		if err := r.compose(&res, obj, now); err != nil {
			return Result{}, err
		}
	}
	rep, err := r.buildReport(res, obj, now)
	if err != nil {
		return Result{}, err
	}
	res.Report = rep
	return res, nil
}

// skipReason says why a spec is not planned ("" when it is).
func (r *Runner) skipReason(s Spec, obj Objective, announced map[string]bool) string {
	switch {
	case s.Level > obj.MaxLevel:
		return fmt.Sprintf("level %s is above the mandate's %s", s.Level, obj.MaxLevel)
	case r.cfg.Engines[s.Engine] == nil:
		return "engine not available"
	case s.Level >= model.L3 && (obj.CampaignID == "" || !announced[s.Technique]):
		return "technique not announced in the campaign"
	}
	return ""
}

func (r *Runner) commonParams(obj Objective, s Spec, p map[string]string) map[string]string {
	d := obj.Declaration
	out := map[string]string{}
	for k, v := range p {
		if v != "" {
			out[k] = v
		}
	}
	rate := d.RateRPS
	if rate == 0 {
		rate = 20
	}
	out["rate_rps"] = strconv.Itoa(rate)
	run := obj.RunID
	if run == "" {
		run = "autorun"
	}
	out["run_id"] = run
	if s.Level >= model.L3 {
		scheme := d.Scheme
		if scheme == "" {
			scheme = "http"
		}
		out["scheme"], out["campaign"] = scheme, obj.CampaignID
		if d.Host != "" {
			out["host"] = d.Host
		}
	}
	return out
}

// submit drives one request through the guard: Submit, then, if the decision
// point asks for an approval, the Approver and a second Submit. It returns the
// findings, or a non-executed status and the reason (the run then halts).
func (r *Runner) submit(ctx context.Context, req model.ActionRequest, s Spec) (finding.Batch, string, string) {
	out, err := r.cfg.Guard.Submit(ctx, req)
	if err != nil {
		return finding.Batch{}, StatusFailed, fmt.Sprintf("guard: %v", err)
	}
	if out.Status == orchestrator.StatusAwaitingApproval {
		if r.cfg.Approve == nil {
			if r.cfg.OnAwaiting != nil {
				r.cfg.OnAwaiting(req)
			}
			return finding.Batch{}, StatusDenied, "approval required: have the saved request approved (ghostd approval approve), then run again with -resume"
		}
		if err := r.cfg.Approve(ctx, req); err != nil {
			return finding.Batch{}, StatusDenied, fmt.Sprintf("approval: %v", err)
		}
		if out, err = r.cfg.Guard.Submit(ctx, req); err != nil {
			return finding.Batch{}, StatusFailed, fmt.Sprintf("guard: %v", err)
		}
	}
	switch out.Status {
	case orchestrator.StatusExecuted:
	case orchestrator.StatusDenied:
		return finding.Batch{}, StatusDenied, strings.Join(out.Decision.Reasons, "; ")
	default:
		return finding.Batch{}, StatusDenied, fmt.Sprintf("not executed: %s", out.Status)
	}
	batch, err := s.Findings(out.Result.Evidence)
	if err != nil {
		return finding.Batch{}, StatusFailed, fmt.Sprintf("findings: %v", err)
	}
	if !batch.Complete {
		return batch, StatusIncomplete, ""
	}
	return batch, StatusExecuted, ""
}

func (r *Runner) halt(res *Result, sr *StepResult, status, reason string) bool {
	sr.Status, sr.Reason = status, reason
	res.Steps = append(res.Steps, *sr)
	res.Halted = &Halt{Engine: sr.Engine, Technique: sr.Technique, Reason: status + ": " + reason}
	return true
}

func exercised(ran map[string]bool) []string {
	out := []string{}
	for _, t := range catalog.Catalog() {
		if t.Covered() && ran[t.Engine+"/"+t.EngineTechnique] {
			out = append(out, t.ID)
		}
	}
	sort.Strings(out)
	return out
}

// compose relates the exposures found to escalation paths toward critical
// assets, from the client's own identity export. Offline: nothing is sent.
func (r *Runner) compose(res *Result, obj Objective, now time.Time) error {
	exp, err := idgraph.ParseExport(obj.Identities)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrObjective, err)
	}
	idRep := idgraph.Analyze(exp, now)
	idEv, err := idRep.Marshal()
	if err != nil {
		return err
	}
	idBatch, err := idgraph.Findings(idEv)
	if err != nil {
		return err
	}
	res.Composition = Composition{Performed: true, Paths: len(idRep.Paths), PathsCutoff: !idRep.Complete}

	principals := map[string]bool{}
	for _, p := range exp.Principals {
		principals[p.ID] = true
	}
	var bindings []attackpath.Binding
	for _, b := range obj.Bindings {
		h := strings.ToLower(strings.TrimSpace(b.Host))
		if h == "" || !principals[b.Principal] {
			return fmt.Errorf("%w: binding to an unknown principal or empty host", ErrObjective)
		}
		bindings = append(bindings, attackpath.Binding{Host: h, Principal: b.Principal})
	}
	// attackpath.Parse insists on a single-engine set; the exposures here come
	// from several engines, so the parsed form is built directly, from findings
	// that were each validated by their adapter.
	apRep := attackpath.Analyze(attackpath.Parsed{
		Findings: finding.Set{Format: finding.SetFormat, Complete: res.Complete, Findings: res.Findings},
		Graph:    exp, Bindings: bindings,
	}, now)
	apEv, err := apRep.Marshal()
	if err != nil {
		return err
	}
	apBatch, err := attackpath.Findings(apEv)
	if err != nil {
		return err
	}
	res.Composition.Scenarios = len(apRep.Scenarios)
	res.Findings = append(res.Findings, idBatch.Findings...)
	res.Findings = append(res.Findings, apBatch.Findings...)
	res.Exercised = append(res.Exercised, "identity-graph", "attack-path-composition")
	return nil
}

func (r *Runner) buildReport(res Result, obj Objective, now time.Time) (report.Report, error) {
	cov := catalog.Coverage(catalog.Catalog())
	var ran, skipped []string
	for _, s := range res.Steps {
		switch s.Status {
		case StatusExecuted, StatusIncomplete:
			ran = append(ran, s.Engine)
		case StatusSkipped, StatusNotRun:
			skipped = append(skipped, s.Engine+" ("+s.Reason+")")
		}
	}
	sum := sha256.Sum256([]byte(strings.Join(obj.Targets, ",") + "|" + obj.MandateID))
	title := obj.Title
	if title == "" {
		title = "GHOST autonomous assessment " + hex.EncodeToString(sum[:4])
	}
	scope := fmt.Sprintf("targets: %s; mandate %s, maximum level %s; engines run: %s",
		strings.Join(obj.Targets, ", "), obj.MandateID, obj.MaxLevel, strings.Join(ran, ", "))
	if len(skipped) > 0 {
		scope += "; not run: " + strings.Join(skipped, ", ")
	}
	rep, err := report.Build(report.Options{
		Title: title, Scope: scope, GeneratedAt: now, Findings: res.Findings, Coverage: &cov,
	})
	if err != nil {
		return report.Report{}, err
	}
	if res.Halted != nil {
		rep.Limits = append(rep.Limits, fmt.Sprintf("PARTIAL: the assessment halted (fail closed) at %s/%s: %s",
			res.Halted.Engine, res.Halted.Technique, res.Halted.Reason))
	} else if !res.Complete {
		rep.Limits = append(rep.Limits, "PARTIAL: at least one engine did not cover everything asked")
	}
	if res.Composition.Performed {
		rep.Limits = append(rep.Limits, "attack-path scenarios are hypotheses composed offline from the client's identity export, not proven paths")
	}
	return rep, nil
}

// sameButDate reports whether two requests are the same apart from their
// creation date: a resumed request must be exactly what is planned now.
func sameButDate(a, b model.ActionRequest) bool {
	a.CreatedAt, b.CreatedAt = time.Time{}, time.Time{}
	return a.Digest() == b.Digest()
}
